use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use tempfile::TempDir;
use tsf_adapters::host_checks::{
    CheckStatus, GIB_BYTES, check_agy_credentials, check_free_ssd_floor, check_gh_auth_status,
    check_keychain_read, check_softnet_suid, evaluate_softnet_permissions, evaluate_ssd_floor,
    free_bytes_at,
};
use tsf_adapters::keychain::FactoryKeychain;

#[test]
fn softnet_suid_evaluation_requires_root_and_suid_bit() {
    let p = Path::new("/opt/homebrew/Cellar/softnet/0.26.0/bin/softnet");

    // Non-root without SUID -> Fail
    let non_root = evaluate_softnet_permissions(501, 0o100555, p);
    assert_eq!(non_root.status, CheckStatus::Fail);

    // Non-root with SUID -> Fail
    let non_root_suid = evaluate_softnet_permissions(501, 0o104755, p);
    assert_eq!(non_root_suid.status, CheckStatus::Fail);

    // Root without SUID -> Fail
    let root_no_suid = evaluate_softnet_permissions(0, 0o100755, p);
    assert_eq!(root_no_suid.status, CheckStatus::Fail);

    // Root with SUID (0o4755) -> Pass
    let ok = evaluate_softnet_permissions(0, 0o104755, p);
    assert_eq!(ok.status, CheckStatus::Pass);

    // Real non-root file in tempdir fails check_softnet_suid
    let dir = TempDir::new().unwrap();
    let fake_softnet = dir.path().join("softnet");
    fs::write(&fake_softnet, b"bin").unwrap();
    fs::set_permissions(&fake_softnet, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(check_softnet_suid(&fake_softnet).status, CheckStatus::Fail);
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
