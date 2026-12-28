use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use rusqlite::Connection;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_adapters::host_checks::{
    CheckStatus, GIB_BYTES, SIGNING_RECEIPT_MAX_AGE_MS, SigningKeychainVerificationReceipt,
    SigningReceiptExpectation, check_agy_credentials, check_codex_credentials,
    check_free_ssd_floor, check_gh_auth_status, check_keychain_read, check_softnet_suid,
    check_temporal_endpoint, check_temporal_sqlite_wal, evaluate_softnet_permissions,
    evaluate_ssd_floor, free_bytes_at, load_and_verify_signing_keychain_receipt_with_expectation,
    signing_keychain_receipt_path,
};
use tsf_adapters::keychain::FactoryKeychain;

#[test]
fn softnet_suid_evaluation_requires_root_and_suid_bit() {
    let p = Path::new("/opt/homebrew/Cellar/softnet/0.26.0/bin/softnet");

    // Non-root without SUID -> Fail
    let non_root = evaluate_softnet_permissions(501, 20, 0o100555, p);
    assert_eq!(non_root.status, CheckStatus::Fail);

    // Non-root with SUID -> Fail
    let non_root_suid = evaluate_softnet_permissions(501, 0, 0o104755, p);
    assert_eq!(non_root_suid.status, CheckStatus::Fail);

    // Root without SUID -> Fail
    let root_no_suid = evaluate_softnet_permissions(0, 0, 0o100755, p);
    assert_eq!(root_no_suid.status, CheckStatus::Fail);

    // Round-3 #15: Root with wrong group (gid != 0 / not wheel) -> Fail!
    let wrong_gid = evaluate_softnet_permissions(0, 20, 0o104755, p);
    assert_eq!(wrong_gid.status, CheckStatus::Fail);
    assert!(wrong_gid.detail.contains("gid=20"));

    // Round-3 #15: Root:wheel with overly permissive SUID modes (04777, 04775, 06755) -> Fail!
    for bad_mode in [0o104777, 0o104775, 0o106755, 0o104555, 0o104700] {
        let res = evaluate_softnet_permissions(0, 0, bad_mode, p);
        assert_eq!(
            res.status,
            CheckStatus::Fail,
            "mode {:04o} MUST fail exact 04755 check",
            bad_mode & 0o7777
        );
    }

    // Root:wheel (uid=0, gid=0) with exact 0o4755 -> Pass
    let ok = evaluate_softnet_permissions(0, 0, 0o104755, p);
    assert_eq!(ok.status, CheckStatus::Pass);

    // Real non-root file in tempdir fails check_softnet_suid
    let dir = TempDir::new().unwrap();
    let fake_softnet = dir.path().join("softnet");
    fs::write(&fake_softnet, b"bin").unwrap();
    fs::set_permissions(&fake_softnet, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(check_softnet_suid(&fake_softnet).status, CheckStatus::Fail);
}

#[test]
fn signing_receipt_enforces_freshness_and_payload_p12_binding() {
    use std::collections::BTreeMap;
    use tsf_policy::config::{AppleSigningMode, ProjectTestFlightConfig, ReleaseStagingTrigger};

    let dir = TempDir::new().unwrap();
    let kc_path = "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db";
    let tf = ProjectTestFlightConfig {
        enabled: true,
        trigger: ReleaseStagingTrigger::Explicit,
        signing_user: "tsf-signer".into(),
        team_id: "TEAM123456".into(),
        asc_app_id: "1234567890".into(),
        bundle_id: "org.acme.Demo".into(),
        scheme: "Demo".into(),
        signing_mode: AppleSigningMode::Manual,
        internal_only: true,
        internal_group_ids: vec!["grp-1".into()],
        processing_timeout_minutes: 30,
        build_number_floor: 1,
        profiles: BTreeMap::from([("org.acme.Demo".into(), "Acme Demo".into())]),
        asc_key_id: Some("ABC1234567".into()),
        asc_issuer_id: Some("11111111-2222-3333-4444-555555555555".into()),
        asc_key_keychain_account: Some("asc-key-acme".into()),
        signing_identity: "Apple Distribution".into(),
        signing_keychain_path: Some(kc_path.into()),
        export_method: "app-store-connect".into(),
    };

    let receipt_path = signing_keychain_receipt_path(dir.path(), "acme-app", kc_path);
    fs::create_dir_all(receipt_path.parent().unwrap()).unwrap();
    let now_ms = 1_800_000_000_000_i64;
    let payload_sha = "a".repeat(64);
    let p12_sha = "b".repeat(64);
    let ops = vec!["op-fresh-1".to_string()];

    let base_receipt = SigningKeychainVerificationReceipt {
        project_id: "acme-app".into(),
        keychain_path: kc_path.into(),
        signer_user: "tsf-signer".into(),
        signing_identity: Some("Apple Distribution".into()),
        team_id: Some("TEAM123456".into()),
        identity_fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        operation_id: "op-fresh-1".into(),
        payload_sha256: payload_sha.clone(),
        p12_sha256: Some(p12_sha.clone()),
        verified_at_ms: now_ms - 5_000,
    };

    let expect_ok = SigningReceiptExpectation {
        allowed_operation_ids: Some(&ops),
        expected_payload_sha256: Some(&payload_sha),
        expected_p12_sha256: Some(&p12_sha),
        require_p12_sha256: true,
        min_verified_at_ms: Some(now_ms - 60_000),
        now_ms: Some(now_ms),
        max_age_ms: None,
    };

    // 1. Fresh matching receipt passes.
    fs::write(
        &receipt_path,
        serde_json::to_vec_pretty(&base_receipt).unwrap(),
    )
    .unwrap();
    let ok = load_and_verify_signing_keychain_receipt_with_expectation(
        dir.path(),
        "acme-app",
        &tf,
        &expect_ok,
    )
    .expect("fresh bound receipt must pass");
    assert!(ok.is_some());

    // 2. Stale receipt (> 24h old) rejected.
    let mut stale = base_receipt.clone();
    stale.verified_at_ms = now_ms - SIGNING_RECEIPT_MAX_AGE_MS - 1_000;
    fs::write(&receipt_path, serde_json::to_vec_pretty(&stale).unwrap()).unwrap();
    let err_stale = load_and_verify_signing_keychain_receipt_with_expectation(
        dir.path(),
        "acme-app",
        &tf,
        &expect_ok,
    )
    .expect_err("stale >24h receipt MUST be rejected");
    assert!(err_stale.contains("stale"), "got: {err_stale}");

    // 3. Receipt predating approval creation timestamp (`min_verified_at_ms`) rejected.
    let mut predates = base_receipt.clone();
    predates.verified_at_ms = now_ms - 120_000;
    fs::write(&receipt_path, serde_json::to_vec_pretty(&predates).unwrap()).unwrap();
    let err_pre = load_and_verify_signing_keychain_receipt_with_expectation(
        dir.path(),
        "acme-app",
        &tf,
        &expect_ok,
    )
    .expect_err("receipt predating approval creation MUST be rejected");
    assert!(err_pre.contains("predates"), "got: {err_pre}");

    // 4. Future-skewed receipt (> 60s) rejected.
    let mut future = base_receipt.clone();
    future.verified_at_ms = now_ms + 120_000;
    fs::write(&receipt_path, serde_json::to_vec_pretty(&future).unwrap()).unwrap();
    let err_fut = load_and_verify_signing_keychain_receipt_with_expectation(
        dir.path(),
        "acme-app",
        &tf,
        &expect_ok,
    )
    .expect_err("future-skewed receipt MUST be rejected");
    assert!(err_fut.contains("future"), "got: {err_fut}");

    // 5. Mismatched p12_sha256 rejected.
    let mut bad_p12 = base_receipt.clone();
    bad_p12.p12_sha256 = Some("c".repeat(64));
    fs::write(&receipt_path, serde_json::to_vec_pretty(&bad_p12).unwrap()).unwrap();
    let err_p12 = load_and_verify_signing_keychain_receipt_with_expectation(
        dir.path(),
        "acme-app",
        &tf,
        &expect_ok,
    )
    .expect_err("mismatched p12_sha256 MUST be rejected");
    assert!(err_p12.contains("p12_sha256"), "got: {err_p12}");

    // 6. Mismatched payload_sha256 rejected.
    let mut bad_payload = base_receipt;
    bad_payload.payload_sha256 = "d".repeat(64);
    fs::write(
        &receipt_path,
        serde_json::to_vec_pretty(&bad_payload).unwrap(),
    )
    .unwrap();
    let err_pay = load_and_verify_signing_keychain_receipt_with_expectation(
        dir.path(),
        "acme-app",
        &tf,
        &expect_ok,
    )
    .expect_err("mismatched payload_sha256 MUST be rejected");
    assert!(err_pay.contains("payload_sha256"), "got: {err_pay}");
}

#[test]
fn ssd_floor_evaluation_and_statvfs_probe_work() {
    assert_eq!(
        evaluate_ssd_floor(79 * GIB_BYTES, 80).status,
        CheckStatus::Fail
    );
    assert_eq!(
        evaluate_ssd_floor(80 * GIB_BYTES, 80).status,
        CheckStatus::Pass
    );
    assert_eq!(
        evaluate_ssd_floor(250 * GIB_BYTES, 80).status,
        CheckStatus::Pass
    );

    let avail = free_bytes_at(Path::new("/")).expect("statvfs('/') should succeed");
    assert!(avail > 0, "root volume must report positive free bytes");

    let huge_floor = check_free_ssd_floor(Path::new("/"), u64::MAX / GIB_BYTES);
    assert_eq!(huge_floor.status, CheckStatus::Fail);
}

#[test]
fn gh_auth_status_and_agy_credentials_checks() {
    let dir = TempDir::new().unwrap();

    // Passing stub gh
    let gh_ok = dir.path().join("gh-ok");
    fs::write(&gh_ok, "#!/bin/sh\necho 'Logged in to github.com account mikeacjones'\nexit 0\n")
        .unwrap();
    fs::set_permissions(&gh_ok, fs::Permissions::from_mode(0o755)).unwrap();
    let ok_res = check_gh_auth_status(&gh_ok);
    assert_eq!(ok_res.status, CheckStatus::Pass);

    // Failing stub gh
    let gh_fail = dir.path().join("gh-fail");
    fs::write(&gh_fail, "#!/bin/sh\necho 'You are not logged in' >&2\nexit 1\n").unwrap();
    fs::set_permissions(&gh_fail, fs::Permissions::from_mode(0o755)).unwrap();
    let fail_res = check_gh_auth_status(&gh_fail);
    assert_eq!(fail_res.status, CheckStatus::Fail);

    // agy credentials missing -> Fail
    assert_eq!(check_agy_credentials(dir.path()).status, CheckStatus::Fail);

    // agy credentials present with 0600 -> Pass
    let agy_dir = dir.path().join("auth").join("agy-runner");
    fs::create_dir_all(&agy_dir).unwrap();
    let tok = agy_dir.join("antigravity-oauth-token");
    let scope = agy_dir.join("credential-user-scope");
    fs::write(&tok, b"token").unwrap();
    fs::write(&scope, b"scope").unwrap();
    fs::set_permissions(&tok, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&scope, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(check_agy_credentials(dir.path()).status, CheckStatus::Pass);

    // codex credentials missing -> Fail (#100)
    assert_eq!(check_codex_credentials(dir.path()).status, CheckStatus::Fail);

    // codex credentials wrong mode (0644) -> Fail
    let codex_dir = dir.path().join("auth").join("codex-runner");
    fs::create_dir_all(&codex_dir).unwrap();
    let codex_auth = codex_dir.join("auth.json");
    fs::write(
        &codex_auth,
        r#"{"auth_mode":"chatgpt","tokens":{"access_token":"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJleHAiOjQxMDI0NDQ4MDB9.sig","refresh_token":"rt-test","id_token":"id-test","account_id":"acct-test"}}"#,
    )
    .unwrap();
    fs::set_permissions(&codex_auth, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(check_codex_credentials(dir.path()).status, CheckStatus::Fail);

    // codex credentials valid 0600 -> Pass
    fs::set_permissions(&codex_auth, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(check_codex_credentials(dir.path()).status, CheckStatus::Pass);
}

#[cfg(target_os = "macos")]
#[test]
fn keychain_read_check_verifies_isolated_temp_keychain() {
    let dir = TempDir::new().unwrap();
    let kc = FactoryKeychain::in_dir(dir.path());

    // Missing keychain fails
    assert_eq!(
        check_keychain_read(&kc, "github-ssh-signing-ed25519").status,
        CheckStatus::Fail
    );

    // Initialized keychain with secret passes
    kc.init().unwrap();
    let exe = std::env::current_exe().unwrap();
    kc.set_generic_password(
        "github-ssh-signing-ed25519",
        b"test-secret-value",
        &[exe.as_path()],
    )
    .unwrap();
    let res = check_keychain_read(&kc, "github-ssh-signing-ed25519");
    assert_eq!(res.status, CheckStatus::Pass, "detail: {}", res.detail);
}

#[test]
fn temporal_sqlite_wal_check_verifies_missing_non_wal_and_wal_dbs() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("temporal.db");

    // Missing DB -> Fail
    let missing = check_temporal_sqlite_wal(&db_path);
    assert_eq!(missing.name, "temporal_db_wal");
    assert_eq!(missing.status, CheckStatus::Fail);

    // Non-WAL (DELETE mode) DB -> Fail
    {
        let conn = Connection::open(&db_path).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode = DELETE;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "delete");
        conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY);", [])
            .unwrap();
    }
    let non_wal = check_temporal_sqlite_wal(&db_path);
    assert_eq!(non_wal.status, CheckStatus::Fail);
    assert!(
        non_wal.detail.contains("delete"),
        "expected non-WAL detail, got: {}",
        non_wal.detail
    );

    // WAL mode DB -> Pass
    {
        let conn = Connection::open(&db_path).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_ascii_lowercase(), "wal");
    }
    let wal = check_temporal_sqlite_wal(&db_path);
    assert_eq!(wal.status, CheckStatus::Pass, "detail: {}", wal.detail);
}

#[tokio::test]
async fn temporal_endpoint_check_probes_tcp_reachability() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Live listener -> Pass (both bare host:port and http://host:port)
    let pass_bare = check_temporal_endpoint(&addr.to_string(), Duration::from_secs(2)).await;
    assert_eq!(pass_bare.name, "temporal_grpc_endpoint");
    assert_eq!(pass_bare.status, CheckStatus::Pass, "detail: {}", pass_bare.detail);

    let pass_url = check_temporal_endpoint(&format!("http://{addr}"), Duration::from_secs(2)).await;
    assert_eq!(pass_url.status, CheckStatus::Pass, "detail: {}", pass_url.detail);

    // Drop listener so port is closed -> Fail (briefly yield so any sibling test thread's
    // concurrent `fork()->exec()` finishes closing CLOEXEC FDs).
    drop(listener);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let fail = check_temporal_endpoint(&addr.to_string(), Duration::from_secs(2)).await;
    assert_eq!(fail.status, CheckStatus::Fail);
}

#[test]
fn tart_base_image_check_verifies_tsf_macos_xcode_27_2_presence() {
    use tsf_adapters::host_checks::{check_tart_base_image, evaluate_tart_image_list};

    // Exact match in `tart list -q` output -> Pass
    let pass_quiet = evaluate_tart_image_list(
        "tsf-macos-xcode-27.2\ntsf-run-01jqxk7g2m8v9n3p4r5s6t7w8y\n",
        "tsf-macos-xcode-27.2",
    );
    assert_eq!(pass_quiet.name, "tart_base_image");
    assert_eq!(pass_quiet.status, CheckStatus::Pass);

    // Substring / prefix without exact match -> Fail
    let fail_missing = evaluate_tart_image_list(
        "tsf-macos-xcode-26.0\nother-vm\n",
        "tsf-macos-xcode-27.2",
    );
    assert_eq!(fail_missing.status, CheckStatus::Fail);
    assert!(fail_missing.detail.contains("tsf-macos-xcode-27.2"));

    // Stub tart CLI integration check
    let dir = TempDir::new().unwrap();
    let tart_ok = dir.path().join("tart-ok");
    fs::write(&tart_ok, "#!/bin/sh\necho 'tsf-macos-xcode-27.2'\nexit 0\n").unwrap();
    fs::set_permissions(&tart_ok, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        check_tart_base_image(&tart_ok, "tsf-macos-xcode-27.2").status,
        CheckStatus::Pass
    );

    let tart_missing_img = dir.path().join("tart-empty");
    fs::write(&tart_missing_img, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&tart_missing_img, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        check_tart_base_image(&tart_missing_img, "tsf-macos-xcode-27.2").status,
        CheckStatus::Fail
    );
}

#[test]
fn release_staging_readiness_skips_when_disabled_and_verifies_asc_key_and_signing_when_enabled() {
    use std::collections::BTreeMap;
    use std::process::Command;
    use tsf_adapters::app_store_connect::{StoredAscKey, asc_keychain_account};
    use tsf_adapters::host_checks::{
        check_release_staging_readiness, evaluate_codesign_identity_output,
    };
    use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
    use tsf_policy::config::{
        AppleSigningMode, AutonomyMode, ProjectEntry, ProjectRepoEntry, ProjectTestFlightConfig,
        ProjectsConfig, ReleaseStagingTrigger, RepoRole, ScheduledTicketPolicy,
    };
    use zeroize::Zeroizing;

    let store = InMemorySecretStore::new();
    let dir = TempDir::new().unwrap();

    // 1. Pure codesign identity evaluation
    let good_identities = r#"  1) AABBCCDDEEFF00112233445566778899AABBCCDD "Apple Distribution: Michael Jones (TEAM123456)"
     1 valid identities found
"#;
    assert_eq!(
        evaluate_codesign_identity_output(good_identities, "Apple Distribution", "TEAM123456"),
        Ok(1)
    );
    let expired_identities = r#"  1) AABBCCDDEEFF00112233445566778899AABBCCDD "Apple Distribution: Michael Jones (TEAM123456)" (CSSMERR_TP_CERT_EXPIRED)
"#;
    assert!(
        evaluate_codesign_identity_output(expired_identities, "Apple Distribution", "TEAM123456")
            .is_err()
    );

    // 2. No projects / disabled testflight -> Skip
    let fake_sec_ok = dir.path().join("security-ok");
    fs::write(
        &fake_sec_ok,
        "#!/bin/sh\necho '  1) AABB \"Apple Distribution: Michael Jones (TEAM123456)\"'\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&fake_sec_ok, fs::Permissions::from_mode(0o755)).unwrap();

    let skipped = check_release_staging_readiness(&store, None, &fake_sec_ok, 1_750_000_000);
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].status, CheckStatus::Skip);

    // 3. Enabled testflight project -> Fail when ASC key missing or login.keychain-db used
    let isolated_kc = dir.path().join("tsf-release-signing.keychain-db");
    fs::write(&isolated_kc, b"fake-kc").unwrap();

    let mut profiles = BTreeMap::new();
    profiles.insert("SpokenShelf".into(), "SpokenShelf AppStore".into());
    let mut tf = ProjectTestFlightConfig {
        enabled: true,
        trigger: ReleaseStagingTrigger::Explicit,
        signing_user: "tsf-signer".into(),
        team_id: "TEAM123456".into(),
        asc_app_id: "6500000001".into(),
        bundle_id: "com.example.SpokenShelf".into(),
        scheme: "SpokenShelf".into(),
        signing_mode: AppleSigningMode::Manual,
        internal_only: false,
        internal_group_ids: vec!["group-1".into()],
        processing_timeout_minutes: 45,
        build_number_floor: 1,
        profiles,
        asc_key_id: Some("ABC1234DEF".into()),
        asc_issuer_id: Some("11111111-2222-3333-4444-555555555555".into()),
        asc_key_keychain_account: None,
        signing_identity: "Apple Distribution".into(),
        signing_keychain_path: Some("/Users/mike/Library/Keychains/login.keychain-db".into()),
        export_method: "app-store-connect".into(),
    };
    let make_cfg = |tf: ProjectTestFlightConfig| ProjectsConfig {
        version: 1,
        projects: vec![ProjectEntry {
            project_id: "audiobookshelf-ios".into(),
            enabled: true,
            autonomy_mode: AutonomyMode::HumanMerge,
            max_timeout_minutes: 60,
            max_concurrent_workitems: 2,
            explore_auto_ready: false,
            schedules_enabled: false,
            max_scheduled_runs_per_day: 4,
            scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
            repos: vec![ProjectRepoEntry {
                owner: "mikeacjones".into(),
                name: "audiobookshelf-ios".into(),
                role: RepoRole::Primary,
                git_host: None,
                repository: None,
            }],
            public_sanitization: None,
            testflight: Some(tf),
            feature_planning: None,
            ci: Default::default(),
            ticket_tracker: None,
            ticket_tracker_repository: None,
            operator_acknowledged_protection_limitations: false,
            models: None,
        }],
    };

    let fail_checks = check_release_staging_readiness(
        &store,
        Some(&make_cfg(tf.clone())),
        &fake_sec_ok,
        1_750_000_000,
    );
    assert_eq!(fail_checks.len(), 2);
    assert_eq!(fail_checks[0].name, "release_staging_asc_key:audiobookshelf-ios");
    assert_eq!(fail_checks[0].status, CheckStatus::Fail);
    assert_eq!(fail_checks[1].name, "release_staging_signing:audiobookshelf-ios");
    assert_eq!(fail_checks[1].status, CheckStatus::Fail);
    assert!(fail_checks[1].detail.contains("login.keychain-db"));

    // 4. Provision valid ES256 .p8 key in store + isolated signing keychain -> both Pass!
    let ec_path = dir.path().join("ec.pem");
    let p8_path = dir.path().join("asc.p8");
    assert!(
        Command::new("/usr/bin/openssl")
            .args(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ec_path.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("/usr/bin/openssl")
            .args(["pkcs8", "-topk8", "-nocrypt", "-in", ec_path.to_str().unwrap(), "-out", p8_path.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    let p8_pem = Zeroizing::new(fs::read_to_string(&p8_path).unwrap());
    let stored = StoredAscKey::new(
        "ABC1234DEF",
        "11111111-2222-3333-4444-555555555555",
        p8_pem,
    )
    .unwrap();
    store
        .set_secret(
            &asc_keychain_account("audiobookshelf-ios"),
            stored.to_keychain_bytes().unwrap().as_slice(),
        )
        .unwrap();

    tf.signing_keychain_path = Some(isolated_kc.display().to_string());
    let pass_checks = check_release_staging_readiness(
        &store,
        Some(&make_cfg(tf)),
        &fake_sec_ok,
        1_750_000_000,
    );
    assert_eq!(pass_checks.len(), 2);
    assert_eq!(pass_checks[0].status, CheckStatus::Pass, "detail: {}", pass_checks[0].detail);
    assert_eq!(pass_checks[1].status, CheckStatus::Pass, "detail: {}", pass_checks[1].detail);
    // Ensure key bytes never appear in doctor detail.
    assert!(!pass_checks[0].detail.contains("BEGIN PRIVATE KEY"));
}

#[test]
fn round4_finding_9_readable_keychain_with_old_identity_still_requires_fresh_p12_receipt() {
    use std::collections::BTreeMap;
    use tsf_adapters::host_checks::{
        check_release_staging_signing_with_expectation, signing_keychain_receipt_path,
    };
    use tsf_policy::config::{
        AppleSigningMode, ProjectTestFlightConfig, ReleaseStagingTrigger,
    };

    let dir = TempDir::new().unwrap();
    let readable_kc = dir.path().join("tsf-release-signing.keychain-db");
    fs::write(&readable_kc, b"readable-keychain-with-old-cert").unwrap();
    fs::set_permissions(&readable_kc, fs::Permissions::from_mode(0o600)).unwrap();

    // Fake `security` binary reports an OLD matching Apple Distribution identity already present!
    let fake_sec = dir.path().join("fake-security-old-id.sh");
    fs::write(
        &fake_sec,
        "#!/bin/sh\necho '  1) AABBCCDDEEFF00112233445566778899AABBCCDD \"Apple Distribution: Acme Corp (TEAM123456)\"'\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&fake_sec, fs::Permissions::from_mode(0o755)).unwrap();

    let tf = ProjectTestFlightConfig {
        enabled: true,
        trigger: ReleaseStagingTrigger::Explicit,
        signing_user: "tsf-signer".into(),
        signing_keychain_path: Some(readable_kc.display().to_string()),
        signing_identity: "Apple Distribution".into(),
        team_id: "TEAM123456".into(),
        asc_app_id: "6500000001".into(),
        asc_key_id: None,
        asc_issuer_id: None,
        asc_key_keychain_account: None,
        bundle_id: "org.acme.DemoApp".into(),
        scheme: "DemoApp".into(),
        signing_mode: AppleSigningMode::Manual,
        profiles: BTreeMap::from([("org.acme.DemoApp".into(), "Acme AppStore".into())]),
        internal_only: false,
        internal_group_ids: vec![],
        processing_timeout_minutes: 45,
        build_number_floor: 1,
        export_method: "app-store-connect".into(),
    };

    let now_ms = 1_800_000_000_000i64;
    let payload_sha = "a".repeat(64);
    let p12_sha = "b".repeat(64);
    let allowed_ops = vec!["op-r4-9".to_string()];
    let expect_p12 = SigningReceiptExpectation {
        allowed_operation_ids: Some(&allowed_ops),
        expected_payload_sha256: Some(&payload_sha),
        expected_p12_sha256: Some(&p12_sha),
        require_p12_sha256: true,
        min_verified_at_ms: Some(now_ms - 10_000),
        now_ms: Some(now_ms),
        max_age_ms: None,
    };

    // 1. Readable Keychain with existing identity WITHOUT a fresh replacement .p12 receipt
    //    MUST NOT pass (returns Warn `replacement_p12_receipt_required`)!
    let without_receipt = check_release_staging_signing_with_expectation(
        "acme-app",
        &tf,
        &fake_sec,
        false,
        Some(dir.path()),
        &expect_p12,
    );
    assert_eq!(
        without_receipt.status,
        CheckStatus::Warn,
        "readable keychain without fresh replacement .p12 receipt MUST NOT pass: {without_receipt:?}"
    );
    assert!(without_receipt.detail.contains("replacement_p12_receipt_required"));

    // 2. Round-6 P1 #5: A fresh receipt whose `identity_fingerprint` (`01234567...`) does NOT
    //    match the live `find-identity` row (`AABBCCDD...`) MUST be rejected (`Warn`)!
    let receipt_path =
        signing_keychain_receipt_path(dir.path(), "acme-app", &readable_kc.display().to_string());
    fs::create_dir_all(receipt_path.parent().unwrap()).unwrap();
    let mismatched_receipt = SigningKeychainVerificationReceipt {
        project_id: "acme-app".into(),
        keychain_path: readable_kc.display().to_string(),
        signer_user: "tsf-signer".into(),
        signing_identity: Some("Apple Distribution".into()),
        team_id: Some("TEAM123456".into()),
        identity_fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        operation_id: "op-r4-9".into(),
        payload_sha256: payload_sha.clone(),
        p12_sha256: Some(p12_sha.clone()),
        verified_at_ms: now_ms,
    };
    fs::write(
        &receipt_path,
        serde_json::to_vec_pretty(&mismatched_receipt).unwrap(),
    )
    .unwrap();

    let with_mismatched = check_release_staging_signing_with_expectation(
        "acme-app",
        &tf,
        &fake_sec,
        false,
        Some(dir.path()),
        &expect_p12,
    );
    assert_eq!(
        with_mismatched.status,
        CheckStatus::Warn,
        "readable keychain with receipt fingerprint mismatching live find-identity MUST NOT pass: {with_mismatched:?}"
    );
    assert!(
        with_mismatched
            .detail
            .contains("replacement_p12_fingerprint_mismatch"),
        "expected replacement_p12_fingerprint_mismatch detail, got: {}",
        with_mismatched.detail
    );

    // 3. Once the fresh receipt's `identity_fingerprint` matches the EXACT live `find-identity`
    //    row (`AABBCCDDEEFF00112233445566778899AABBCCDD`, case-insensitive), verification passes!
    let matching_receipt = SigningKeychainVerificationReceipt {
        identity_fingerprint: "aabbccddeeff00112233445566778899aabbccdd".into(),
        ..mismatched_receipt
    };
    fs::write(
        &receipt_path,
        serde_json::to_vec_pretty(&matching_receipt).unwrap(),
    )
    .unwrap();

    let with_receipt = check_release_staging_signing_with_expectation(
        "acme-app",
        &tf,
        &fake_sec,
        false,
        Some(dir.path()),
        &expect_p12,
    );
    assert_eq!(
        with_receipt.status,
        CheckStatus::Pass,
        "readable keychain WITH matching fresh .p12 receipt MUST pass: {with_receipt:?}"
    );
}

#[test]
fn round4_finding_12_orbstack_runtime_and_readiness_summary_evaluate_orbstack_and_ingress() {
    use tsf_adapters::host_checks::{
        HostCheckResult, check_orbstack_runtime_with_bins, evaluate_host_readiness_summary,
    };

    let dir = TempDir::new().unwrap();
    let fake_orb_ok = dir.path().join("orb-ok.sh");
    fs::write(&fake_orb_ok, "#!/bin/sh\necho 'Running'\nexit 0\n").unwrap();
    fs::set_permissions(&fake_orb_ok, fs::Permissions::from_mode(0o755)).unwrap();

    let fake_fail = dir.path().join("fail.sh");
    fs::write(&fake_fail, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&fake_fail, fs::Permissions::from_mode(0o755)).unwrap();

    let fake_docker_ok = dir.path().join("docker-ok.sh");
    fs::write(&fake_docker_ok, "#!/bin/sh\necho '27.5.1'\nexit 0\n").unwrap();
    fs::set_permissions(&fake_docker_ok, fs::Permissions::from_mode(0o755)).unwrap();

    assert_eq!(
        check_orbstack_runtime_with_bins(&fake_orb_ok, &fake_fail).status,
        CheckStatus::Pass
    );
    assert_eq!(
        check_orbstack_runtime_with_bins(&fake_fail, &fake_docker_ok).status,
        CheckStatus::Pass
    );
    assert_eq!(
        check_orbstack_runtime_with_bins(&fake_fail, &fake_fail).status,
        CheckStatus::Fail
    );

    // `evaluate_host_readiness_summary` MUST treat failing `orbstack` or non-Pass `ingress_health`
    // (including `Skip` on an unbootstrapped host without `host.toml`) as `infrastructure_ready = false`!
    let base = |orb: CheckStatus, ingress: CheckStatus| {
        vec![
            HostCheckResult {
                name: "temporal_grpc_endpoint".into(),
                status: CheckStatus::Pass,
                detail: "ok".into(),
            },
            HostCheckResult {
                name: "keychain_read".into(),
                status: CheckStatus::Pass,
                detail: "ok".into(),
            },
            HostCheckResult {
                name: "orbstack".into(),
                status: orb,
                detail: "orb".into(),
            },
            HostCheckResult {
                name: "ingress_health".into(),
                status: ingress,
                detail: "ingress".into(),
            },
        ]
    };
    assert!(evaluate_host_readiness_summary(&base(CheckStatus::Pass, CheckStatus::Pass)).infrastructure_ready);
    assert!(!evaluate_host_readiness_summary(&base(CheckStatus::Pass, CheckStatus::Skip)).infrastructure_ready);
    assert!(!evaluate_host_readiness_summary(&base(CheckStatus::Fail, CheckStatus::Pass)).infrastructure_ready);
    assert!(!evaluate_host_readiness_summary(&base(CheckStatus::Pass, CheckStatus::Fail)).infrastructure_ready);
}

#[test]
fn round5_finding_6_signing_receipt_requires_exact_40_hex_sha1_identity_fingerprint() {
    use std::collections::BTreeMap;
    use tsf_adapters::host_checks::{
        SigningKeychainVerificationReceipt, SigningReceiptExpectation,
        load_and_verify_signing_keychain_receipt_with_expectation, signing_keychain_receipt_path,
    };
    use tsf_policy::config::{AppleSigningMode, ProjectTestFlightConfig, ReleaseStagingTrigger};

    let dir = TempDir::new().unwrap();
    let kc_path = "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db";
    let tf = ProjectTestFlightConfig {
        enabled: true,
        trigger: ReleaseStagingTrigger::Explicit,
        signing_user: "tsf-signer".into(),
        signing_keychain_path: Some(kc_path.into()),
        signing_identity: "Apple Distribution".into(),
        team_id: "TEAM123456".into(),
        asc_app_id: "6500000001".into(),
        asc_key_id: None,
        asc_issuer_id: None,
        asc_key_keychain_account: None,
        bundle_id: "com.acme.App".into(),
        scheme: "App".into(),
        signing_mode: AppleSigningMode::Manual,
        profiles: BTreeMap::from([("com.acme.App".into(), "Acme AppStore".into())]),
        internal_only: false,
        internal_group_ids: vec![],
        processing_timeout_minutes: 45,
        build_number_floor: 1,
        export_method: "app-store-connect".into(),
    };
    let receipt_path = signing_keychain_receipt_path(dir.path(), "acme-app", kc_path);
    fs::create_dir_all(receipt_path.parent().unwrap()).unwrap();
    let now_ms = 1_765_500_000_000_i64;
    let payload_sha = "a".repeat(64);
    let p12_sha = "b".repeat(64);
    let allowed_ops = vec!["op-r5-6".to_string()];
    let expect = SigningReceiptExpectation {
        allowed_operation_ids: Some(&allowed_ops),
        expected_payload_sha256: Some(&payload_sha),
        expected_p12_sha256: Some(&p12_sha),
        require_p12_sha256: true,
        min_verified_at_ms: Some(now_ms - 1_000),
        now_ms: Some(now_ms),
        max_age_ms: None,
    };

    let bad_sha256_len = "0".repeat(64);
    let bad_non_hex = "Z".repeat(40);
    for bad_fp in ["", "   ", "0123456789abcdef", bad_sha256_len.as_str(), bad_non_hex.as_str()] {
        let receipt = SigningKeychainVerificationReceipt {
            project_id: "acme-app".into(),
            keychain_path: kc_path.into(),
            signer_user: "tsf-signer".into(),
            signing_identity: Some("Apple Distribution".into()),
            team_id: Some("TEAM123456".into()),
            identity_fingerprint: bad_fp.into(),
            operation_id: "op-r5-6".into(),
            payload_sha256: payload_sha.clone(),
            p12_sha256: Some(p12_sha.clone()),
            verified_at_ms: now_ms,
        };
        fs::write(&receipt_path, serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();
        let err = load_and_verify_signing_keychain_receipt_with_expectation(
            dir.path(),
            "acme-app",
            &tf,
            &expect,
        )
        .expect_err(&format!(
            "non-40-hex identity_fingerprint '{bad_fp}' MUST be rejected"
        ));
        assert!(
            err.contains("40-hex SHA-1"),
            "unexpected error for '{bad_fp}': {err}"
        );
    }

    // Exact 40-hex SHA-1 passes!
    let valid = SigningKeychainVerificationReceipt {
        project_id: "acme-app".into(),
        keychain_path: kc_path.into(),
        signer_user: "tsf-signer".into(),
        signing_identity: Some("Apple Distribution".into()),
        team_id: Some("TEAM123456".into()),
        identity_fingerprint: "ABCDEF0123456789ABCDEF0123456789ABCDEF01".into(),
        operation_id: "op-r5-6".into(),
        payload_sha256: payload_sha.clone(),
        p12_sha256: Some(p12_sha.clone()),
        verified_at_ms: now_ms,
    };
    fs::write(&receipt_path, serde_json::to_vec_pretty(&valid).unwrap()).unwrap();
    let verified = load_and_verify_signing_keychain_receipt_with_expectation(
        dir.path(),
        "acme-app",
        &tf,
        &expect,
    )
    .expect("valid 40-hex SHA-1 receipt must verify")
    .expect("receipt present");
    assert_eq!(
        verified.identity_fingerprint,
        "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
    );
}

#[test]
fn round5_finding_13_evaluate_host_readiness_summary_rejects_ingress_skip_and_missing_host_toml() {
    use tsf_adapters::host_checks::{HostCheckResult, evaluate_host_readiness_summary};

    let make = |ingress: CheckStatus, host_toml: CheckStatus| {
        vec![
            HostCheckResult {
                name: "temporal_grpc_endpoint".into(),
                status: CheckStatus::Pass,
                detail: "ok".into(),
            },
            HostCheckResult {
                name: "keychain_read".into(),
                status: CheckStatus::Pass,
                detail: "ok".into(),
            },
            HostCheckResult {
                name: "ingress_health".into(),
                status: ingress,
                detail: "ingress".into(),
            },
            HostCheckResult {
                name: "host_toml".into(),
                status: host_toml,
                detail: "host.toml".into(),
            },
        ]
    };
    assert!(evaluate_host_readiness_summary(&make(CheckStatus::Pass, CheckStatus::Pass)).infrastructure_ready);
    assert!(!evaluate_host_readiness_summary(&make(CheckStatus::Skip, CheckStatus::Pass)).infrastructure_ready);
    assert!(!evaluate_host_readiness_summary(&make(CheckStatus::Warn, CheckStatus::Pass)).infrastructure_ready);
    assert!(!evaluate_host_readiness_summary(&make(CheckStatus::Fail, CheckStatus::Pass)).infrastructure_ready);
    assert!(!evaluate_host_readiness_summary(&make(CheckStatus::Pass, CheckStatus::Fail)).infrastructure_ready);
    assert!(!evaluate_host_readiness_summary(&make(CheckStatus::Pass, CheckStatus::Skip)).infrastructure_ready);
}

#[test]
fn round7_p1_1_nonexistent_signer_keychain_with_fresh_receipt_fails_closed() {
    use std::collections::BTreeMap;
    use tsf_adapters::host_checks::{
        SigningKeychainVerificationReceipt, check_release_staging_signing_with_expectation,
        signing_keychain_receipt_path,
    };
    use tsf_policy::config::{
        AppleSigningMode, ProjectTestFlightConfig, ReleaseStagingTrigger,
    };

    let dir = TempDir::new().unwrap();
    let fake_sec = dir.path().join("fake-security-never-run.sh");
    fs::write(&fake_sec, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&fake_sec, fs::Permissions::from_mode(0o755)).unwrap();

    let now_ms = 1_800_000_000_000i64;
    let payload_sha = "c".repeat(64);
    let p12_sha = "d".repeat(64);
    let allowed_ops = vec!["op-r7-p1-1".to_string()];
    let expect = SigningReceiptExpectation {
        allowed_operation_ids: Some(&allowed_ops),
        expected_payload_sha256: Some(&payload_sha),
        expected_p12_sha256: Some(&p12_sha),
        require_p12_sha256: true,
        min_verified_at_ms: Some(now_ms - 5_000),
        now_ms: Some(now_ms),
        max_age_ms: None,
    };

    // 1. Nonexistent Keychain path (even under `/Users/tsf-signer*`) MUST return `CheckStatus::Fail`
    //    unconditionally even when a fresh, validly-bound receipt exists on disk!
    let missing_kc = "/Users/tsf-signer-nonexistent-r7-test/Library/Keychains/tsf-release.keychain-db";
    let tf_missing = ProjectTestFlightConfig {
        enabled: true,
        trigger: ReleaseStagingTrigger::Explicit,
        signing_user: "tsf-signer-nonexistent-r7-test".into(),
        signing_keychain_path: Some(missing_kc.into()),
        signing_identity: "Apple Distribution".into(),
        team_id: "TEAM123456".into(),
        asc_app_id: "6500000001".into(),
        asc_key_id: None,
        asc_issuer_id: None,
        asc_key_keychain_account: None,
        bundle_id: "org.acme.DemoApp".into(),
        scheme: "DemoApp".into(),
        signing_mode: AppleSigningMode::Manual,
        profiles: BTreeMap::from([("org.acme.DemoApp".into(), "Acme AppStore".into())]),
        internal_only: false,
        internal_group_ids: vec![],
        processing_timeout_minutes: 45,
        build_number_floor: 1,
        export_method: "app-store-connect".into(),
    };
    let receipt_path = signing_keychain_receipt_path(dir.path(), "acme-app", missing_kc);
    fs::create_dir_all(receipt_path.parent().unwrap()).unwrap();
    let fresh_receipt = SigningKeychainVerificationReceipt {
        project_id: "acme-app".into(),
        keychain_path: missing_kc.into(),
        signer_user: "tsf-signer-nonexistent-r7-test".into(),
        signing_identity: Some("Apple Distribution".into()),
        team_id: Some("TEAM123456".into()),
        identity_fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        operation_id: "op-r7-p1-1".into(),
        payload_sha256: payload_sha.clone(),
        p12_sha256: Some(p12_sha.clone()),
        verified_at_ms: now_ms,
    };
    fs::write(&receipt_path, serde_json::to_vec_pretty(&fresh_receipt).unwrap()).unwrap();

    let missing_res = check_release_staging_signing_with_expectation(
        "acme-app",
        &tf_missing,
        &fake_sec,
        false,
        Some(dir.path()),
        &expect,
    );
    assert_eq!(
        missing_res.status,
        CheckStatus::Fail,
        "nonexistent Keychain MUST fail closed even with a fresh receipt: {missing_res:?}"
    );
    assert!(
        missing_res.detail.contains("does not exist"),
        "expected missing Keychain error detail, got: {}",
        missing_res.detail
    );

    // 2. Existing INACCESSIBLE (`0000` -> PermissionDenied) regular Keychain file WITH a fresh
    //    matching receipt IS allowed to verify via operator receipt!
    let locked_kc = dir.path().join("tsf-release-locked.keychain-db");
    fs::write(&locked_kc, b"existing-inaccessible-keychain").unwrap();
    fs::set_permissions(&locked_kc, fs::Permissions::from_mode(0o000)).unwrap();
    let locked_kc_str = locked_kc.display().to_string();
    let mut tf_locked = tf_missing;
    tf_locked.signing_user = "tsf-signer".into();
    tf_locked.signing_keychain_path = Some(locked_kc_str.clone());
    let locked_receipt_path = signing_keychain_receipt_path(dir.path(), "acme-app", &locked_kc_str);
    let locked_receipt = SigningKeychainVerificationReceipt {
        keychain_path: locked_kc_str,
        signer_user: "tsf-signer".into(),
        ..fresh_receipt
    };
    fs::write(
        &locked_receipt_path,
        serde_json::to_vec_pretty(&locked_receipt).unwrap(),
    )
    .unwrap();

    let locked_res = check_release_staging_signing_with_expectation(
        "acme-app",
        &tf_locked,
        &fake_sec,
        false,
        Some(dir.path()),
        &expect,
    );
    // Restore perms so TempDir cleanup succeeds cleanly.
    let _ = fs::set_permissions(&locked_kc, fs::Permissions::from_mode(0o600));
    assert_eq!(
        locked_res.status,
        CheckStatus::Pass,
        "existing inaccessible (PermissionDenied) Keychain with valid fresh receipt MUST pass: {locked_res:?}"
    );
}

#[test]
fn round7_p2_7_sync_host_readiness_aligns_with_b5_temporal_ssd_floor_tls_health_orbstack_and_softnet()
{
    use std::net::TcpListener;
    use tsf_adapters::host_checks::collect_sync_host_readiness_checks_with_options;

    let dir = TempDir::new().unwrap();

    // Start a live local TCP listener for the custom Temporal profile endpoint.
    let temporal_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let temporal_addr = temporal_listener.local_addr().unwrap();

    // Start a raw non-TLS TCP listener on the ingress port to prove `ingress_health` probes
    // actual TLS `GET /ui/health -> 200 OK` (NEVER passing on a raw TCP connect!).
    let raw_ingress_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let raw_ingress_port = raw_ingress_listener.local_addr().unwrap().port();
    let _accept_raw = std::thread::spawn(move || {
        if let Ok((mut s, _)) = raw_ingress_listener.accept() {
            use std::io::Write as _;
            let _ = s.write_all(b"NOT_TLS_RAW_TCP\r\n");
        }
    });

    // Write `host.toml` with custom Temporal profile, custom impossible `free_ssd_floor_gib`, and raw port.
    let host_toml = format!(
        r#"version = 1

[temporal]
profile = "custom_r7"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:{raw_ingress_port}"
trusted_webhook_proxies = ["127.0.0.1/32"]
ui_allowed_cidrs = ["127.0.0.1/32"]

[capacity]
total_ram_gib = 64
host_reserve_gib = 16
linux_pool_gib = 24
macos_slot_gib = 12
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 50
free_ssd_floor_gib = 999999
max_concurrent_agy = 2
max_concurrent_claude = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15

[signing]
committer_name = "Test Operator"
committer_email = "test@example.com"
ssh_signing_keychain_account = "tsf-git-ssh-signing"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]
[github.apps]

[observability]
ops_repo = "acme/tsf-ops"
desktop_notifications = true
"#
    );
    fs::write(dir.path().join("host.toml"), host_toml).unwrap();

    // Write custom `temporal.toml` resolving `[profile.custom_r7]` to our ephemeral listener.
    let temporal_toml_path = dir.path().join("temporal.toml");
    fs::write(
        &temporal_toml_path,
        format!("[profile.custom_r7]\naddress = \"{temporal_addr}\"\n"),
    )
    .unwrap();

    let missing_softnet = dir.path().join("missing-softnet");
    let (summary, checks) = collect_sync_host_readiness_checks_with_options(
        Some(dir.path()),
        true,
        Some(&temporal_toml_path),
        &missing_softnet,
    );

    let find = |n: &str| {
        checks
            .iter()
            .find(|c| c.name == n)
            .unwrap_or_else(|| panic!("expected check '{n}' in {checks:?}"))
    };

    // 1. Temporal endpoint resolved from `host.toml` profile -> `temporal.toml` (not hardcoded default)!
    let temp_check = find("temporal_grpc_endpoint");
    assert_eq!(temp_check.status, CheckStatus::Pass, "{temp_check:?}");
    assert!(temp_check.detail.contains(&temporal_addr.to_string()));

    // 2. Raw TCP listener without TLS `GET /ui/health -> 200 OK` MUST FAIL `ingress_health`!
    let ing_check = find("ingress_health");
    assert_eq!(
        ing_check.status,
        CheckStatus::Fail,
        "raw TCP listener without TLS GET /ui/health MUST fail ingress_health: {ing_check:?}"
    );

    // 3. `free_ssd_floor` honors `host.toml`'s `capacity.free_ssd_floor_gib = 999999` and fails!
    let ssd_check = find("free_ssd_floor");
    assert_eq!(ssd_check.status, CheckStatus::Fail, "{ssd_check:?}");
    assert!(ssd_check.detail.contains("999999"));

    // 4. `orbstack` and `softnet_suid` are included to align with B5!
    let _orb = find("orbstack");
    let softnet = find("softnet_suid");
    assert_eq!(softnet.status, CheckStatus::Fail, "{softnet:?}");

    assert!(!summary.infrastructure_ready);
}

#[test]
fn round8_p2_7_temporal_endpoint_precedence_ignores_stray_state_dir_temporal_toml() {
    use std::net::TcpListener;
    use tsf_adapters::host_checks::{
        collect_sync_host_readiness_checks_with_options, resolve_temporal_profile_endpoint,
    };
    use tsf_policy::config::HostConfig;

    let dir = TempDir::new().unwrap();
    let live_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let live_addr = live_listener.local_addr().unwrap();

    // Write `host.toml` selecting `[profile.factory]`.
    let host_toml = r#"
version = 1
[temporal]
profile = "factory"
[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]
[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 1
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 1
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
reserve_pct_codex_chatgpt = 0
[signing]
committer_name = "TSF Bot"
committer_email = "bot@example.com"
ssh_signing_keychain_account = "github-ssh-signing-ed25519"
codesign_cert_sha1 = ""
[github]
[observability]
ops_repo = "acme/tsf-ops"
desktop_notifications = true
"#;
    fs::write(dir.path().join("host.toml"), host_toml).unwrap();
    let host_cfg = HostConfig::from_toml_str(host_toml).unwrap();

    // Plant a STRAY `<state_dir>/temporal.toml` pointing at a dead port (which B5 never writes!)
    // AND an authoritative `temporal.toml` pointing at `live_addr`.
    fs::write(
        dir.path().join("temporal.toml"),
        "[profile.factory]\naddress = \"127.0.0.1:1\"\n",
    )
    .unwrap();
    let authoritative_temporal = dir.path().join("authoritative-temporal.toml");
    fs::write(
        &authoritative_temporal,
        format!("[profile.factory]\naddress = \"{live_addr}\"\n"),
    )
    .unwrap();

    // Shared helper and `collect_sync_host_readiness_checks_with_options` MUST resolve the exact
    // same endpoint (ignoring `<state_dir>/temporal.toml`).
    let resolved = resolve_temporal_profile_endpoint(
        None,
        Some(&authoritative_temporal),
        Some(&host_cfg),
    );
    assert_eq!(resolved, live_addr.to_string());

    let missing_softnet = dir.path().join("missing-softnet");
    let (_summary, checks) = collect_sync_host_readiness_checks_with_options(
        Some(dir.path()),
        true,
        Some(&authoritative_temporal),
        &missing_softnet,
    );
    let temp_check = checks
        .iter()
        .find(|c| c.name == "temporal_grpc_endpoint")
        .unwrap();
    assert_eq!(
        temp_check.status,
        CheckStatus::Pass,
        "MCP readiness MUST match doctor/B5 Temporal precedence and ignore stray state_dir/temporal.toml: {temp_check:?}"
    );
    assert!(temp_check.detail.contains(&live_addr.to_string()));
}

#[test]
fn round8_p1_3_isolated_signing_account_and_keychain_path_enforcement() {
    use tsf_adapters::host_checks::{
        current_operator_usernames, validate_isolated_signing_account_and_keychain,
    };

    // Valid dedicated signer + Keychain under `/Users/<signer>/Library/Keychains/<name>.keychain-db`
    assert!(
        validate_isolated_signing_account_and_keychain(
            "tsf-signer",
            "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db"
        )
        .is_ok()
    );

    // Reject privileged/system accounts (case-insensitive)
    for forbidden_user in ["root", "ROOT", "Root", "wheel", "admin", "ADMIN", "nobody", "daemon"] {
        let kc = format!("/Users/{forbidden_user}/Library/Keychains/tsf-release.keychain-db");
        assert!(
            validate_isolated_signing_account_and_keychain(forbidden_user, &kc).is_err(),
            "signing_user '{forbidden_user}' MUST be rejected"
        );
    }

    // Reject current operator username
    let ops = current_operator_usernames();
    assert!(!ops.is_empty(), "expected at least one current operator username");
    for op in &ops {
        let kc = format!("/Users/{op}/Library/Keychains/tsf-release.keychain-db");
        assert!(
            validate_isolated_signing_account_and_keychain(op, &kc).is_err(),
            "current operator account '{op}' MUST be rejected as signing_user"
        );
    }

    // Reject login/System/cross-user/nested/traversal/non-keychain-db paths
    for bad_kc in [
        "/Users/tsf-signer/Library/Keychains/login.keychain-db",
        "/Users/tsf-signer/Library/Keychains/login.keychain",
        "/Library/Keychains/System.keychain",
        "/Users/tsf-signer/Library/Keychains/System.keychain-db",
        "/Users/other-user/Library/Keychains/tsf-release.keychain-db",
        "/tmp/tsf-release.keychain-db",
        "/Users/tsf-signer/Library/Keychains/sub/tsf-release.keychain-db",
        "/Users/tsf-signer/Library/Keychains/../tsf-release.keychain-db",
        "/Users/tsf-signer/Library/Keychains/tsf-release.keychain",
    ] {
        assert!(
            validate_isolated_signing_account_and_keychain("tsf-signer", bad_kc).is_err(),
            "unsafe or non-isolated Keychain path '{bad_kc}' MUST be rejected"
        );
    }
}

#[test]
fn resolve_host_binary_finds_orbstack_docker_under_stripped_launchd_path() {
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt as _;
    use tsf_adapters::host_checks::resolve_host_binary_with;

    let tmp = TempDir::new().unwrap();
    let orb_bin_dir = tmp.path().join(".orbstack/bin");
    fs::create_dir_all(&orb_bin_dir).unwrap();
    let orb_docker = orb_bin_dir.join("docker");
    fs::write(&orb_docker, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&orb_docker, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Under a stripped launchd PATH (`/usr/bin:/bin`), finds `$HOME/.orbstack/bin/docker`.
    let resolved = resolve_host_binary_with(
        None,
        Some(OsStr::new("/usr/bin:/bin")),
        Some(tmp.path()),
        "docker",
    );
    assert_eq!(resolved, orb_docker);

    // 2. Explicit env override takes precedence over everything.
    let override_path = tmp.path().join("custom-docker");
    let resolved_override = resolve_host_binary_with(
        Some(override_path.as_os_str()),
        Some(OsStr::new("/usr/bin:/bin")),
        Some(tmp.path()),
        "docker",
    );
    assert_eq!(resolved_override, override_path);

    // 3. Executable on PATH takes precedence over `$HOME/.orbstack/bin`.
    let path_dir = tmp.path().join("path-bin");
    fs::create_dir_all(&path_dir).unwrap();
    let path_docker = path_dir.join("docker");
    fs::write(&path_docker, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&path_docker, fs::Permissions::from_mode(0o755)).unwrap();
    let resolved_path = resolve_host_binary_with(
        None,
        Some(path_dir.as_os_str()),
        Some(tmp.path()),
        "docker",
    );
    assert_eq!(resolved_path, path_docker);
}
