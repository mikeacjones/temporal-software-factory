#![cfg(target_os = "macos")]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use tempfile::TempDir;
use tsf_adapters::keychain::{FactoryKeychain, KeychainError};

#[test]
fn init_creates_isolated_0600_keychain_and_0400_pass_idempotently() {
    let dir = TempDir::new().unwrap();
    let kc = FactoryKeychain::in_dir(dir.path());

    kc.init().expect("first init should succeed");

    let kc_meta = fs::metadata(kc.keychain_path()).expect("keychain file should exist");
    let pass_meta = fs::metadata(kc.pass_path()).expect("pass file should exist");

    assert_eq!(
        kc_meta.permissions().mode() & 0o777,
        0o600,
        "tsf.keychain-db must be mode 0600"
    );
    assert_eq!(
        pass_meta.permissions().mode() & 0o777,
        0o400,
        "keychain.pass must be mode 0400"
    );

    let pass_first = fs::read_to_string(kc.pass_path()).unwrap();
    assert_eq!(
        pass_first.trim().len(),
        64,
        "keychain.pass must hold 32 random bytes encoded as 64 hex chars"
    );

    // Second init must be idempotent and preserve the existing unlock key
    kc.init().expect("second init should be idempotent");
    let pass_second = fs::read_to_string(kc.pass_path()).unwrap();
    assert_eq!(pass_first, pass_second);
}

#[test]
fn ensure_codesign_identity_is_idempotent_and_roundtrips_multiline_secret() {
    let dir = TempDir::new().unwrap();
    let kc = FactoryKeychain::in_dir(dir.path());
    kc.init().unwrap();

    let sha1_a = kc
        .ensure_codesign_identity()
        .expect("should generate tsf-local-codesign cert");
    assert_eq!(sha1_a.len(), 40);
    assert!(sha1_a.bytes().all(|b| b.is_ascii_hexdigit()));

    let sha1_b = kc
        .ensure_codesign_identity()
        .expect("second call should reuse existing cert");
    assert_eq!(sha1_a, sha1_b);

    let current_exe = std::env::current_exe().unwrap();
    let multiline_pem = "-----BEGIN TEST KEY-----\nLINE1\nLINE2\n-----END TEST KEY-----\n";
    kc.set_generic_password(
        "test-multiline-pem",
        multiline_pem.as_bytes(),
        &[current_exe.as_path()],
    )
    .expect("should store multiline secret with partition list");

    let read_back = kc
        .read_generic_password("test-multiline-pem")
        .expect("should read back secret headlessly");
    assert_eq!(read_back.as_slice(), multiline_pem.as_bytes());
}

/// Host integration regression proof for errSecAuthFailed (-25293):
/// Proves that a rebuilt Mach-O binary on a fresh inode (distinct SHA-256 and CDHash)
/// signed with the dedicated factory Keychain's `tsf-local-codesign` identity reads
/// secrets headlessly with `SecKeychainSetUserInteractionAllowed(0)` and zero GUI prompts,
/// while an ad-hoc signed binary fails closed with `-25293`.
#[test]
fn rebuilt_binary_on_fresh_macho_inode_reads_secret_while_adhoc_fails_closed() {
    let dir = TempDir::new().unwrap();
    let kc = FactoryKeychain::in_dir(dir.path());
    kc.init().unwrap();
    let cert_sha1 = kc.ensure_codesign_identity().unwrap();

    let bin_v1 = dir.path().join("tsf-probe-v1");
    let bin_v2 = dir.path().join("tsf-probe-v2");
    let bin_adhoc = dir.path().join("tsf-probe-adhoc");

    compile_keychain_probe(&bin_v1, "BUILD_V1_UNIQUE_BYTES_ALPHA");
    compile_keychain_probe(&bin_v2, "BUILD_V2_UNIQUE_BYTES_OMEGA_DIFFERENT_LENGTH");
    compile_keychain_probe(&bin_adhoc, "BUILD_ADHOC_UNIQUE_BYTES_GAMMA");

    // Verify distinct Mach-O inodes
    let ino_v1 = fs::metadata(&bin_v1).unwrap().ino();
    let ino_v2 = fs::metadata(&bin_v2).unwrap().ino();
    assert_ne!(ino_v1, ino_v2, "v1 and v2 must occupy distinct Mach-O inodes");

    // Sign v1 and v2 with the dedicated factory Keychain's tsf-local-codesign identity
    kc.codesign_binary(&cert_sha1, &bin_v1)
        .expect("codesign v1 should succeed without GUI prompt");
    kc.codesign_binary(&cert_sha1, &bin_v2)
        .expect("codesign v2 should succeed without GUI prompt");

    // Sign bin_adhoc with an ad-hoc signature (`codesign -f -s -`)
    let adhoc_status = Command::new("/usr/bin/codesign")
        .args(["-f", "-s", "-", bin_adhoc.to_str().unwrap()])
        .status()
        .expect("codesign adhoc failed to spawn");
    assert!(adhoc_status.success(), "ad-hoc codesign failed");

    // Store secret granting ACL strictly to bin_v1 (+ generic-password partition list)
    let expected_secret = "tsf-cross-inode-secret-payload-42";
    kc.set_generic_password(
        "cross-inode-test",
        expected_secret.as_bytes(),
        &[bin_v1.as_path()],
    )
    .expect("set_generic_password with -T bin_v1 should succeed");

    // 1. bin_v1 reads secret headlessly with exit 0
    let out_v1 = run_probe(&bin_v1, kc.keychain_path(), kc.pass_path(), "cross-inode-test");
    assert!(
        out_v1.status.success(),
        "v1 probe failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out_v1.stdout),
        String::from_utf8_lossy(&out_v1.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_v1.stdout).trim(),
        expected_secret
    );

    // 2. Rebuilt bin_v2 (fresh Mach-O inode, new CDHash, same Designated Requirement) reads secret headlessly!
    let out_v2 = run_probe(&bin_v2, kc.keychain_path(), kc.pass_path(), "cross-inode-test");
    assert!(
        out_v2.status.success(),
        "rebuilt v2 probe failed (regression -25293?): stdout={} stderr={}",
        String::from_utf8_lossy(&out_v2.stdout),
        String::from_utf8_lossy(&out_v2.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&out_v2.stdout).trim(),
        expected_secret
    );

    // 3. Ad-hoc signed binary fails closed with errSecAuthFailed (-25293) and zero GUI prompt
    let out_adhoc = run_probe(
        &bin_adhoc,
        kc.keychain_path(),
        kc.pass_path(),
        "cross-inode-test",
    );
    assert!(
        !out_adhoc.status.success(),
        "ad-hoc binary MUST fail closed when reading protected factory Keychain secret"
    );
    let stderr_adhoc = String::from_utf8_lossy(&out_adhoc.stderr);
    assert!(
        stderr_adhoc.contains("-25293"),
        "expected errSecAuthFailed (-25293) for ad-hoc binary, got: {stderr_adhoc}"
    );
}

#[test]
fn missing_secret_returns_item_not_found() {
    let dir = TempDir::new().unwrap();
    let kc = FactoryKeychain::in_dir(dir.path());
    kc.init().unwrap();

    let err = kc
        .read_generic_password("does-not-exist-account")
        .expect_err("missing account must fail");
    assert!(
        matches!(err, KeychainError::NotFound(_)),
        "expected KeychainError::NotFound, got: {err:?}"
    );
}

fn compile_keychain_probe(out_bin: &Path, build_marker: &str) {
    let src_path = out_bin.with_extension("rs");
    let src = format!(
        r#"
use std::ffi::{{CString, c_char, c_void}};
use std::fs;
use std::process::ExitCode;

#[used]
static BUILD_MARKER: &str = "{build_marker}";

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {{
    fn SecKeychainSetUserInteractionAllowed(state: u8) -> i32;
    fn SecKeychainOpen(path_name: *const c_char, keychain: *mut *mut c_void) -> i32;
    fn SecKeychainUnlock(keychain: *mut c_void, password_length: u32, password_data: *const c_void, use_password: u8) -> i32;
    fn SecKeychainFindGenericPassword(
        keychain_or_array: *const c_void,
        service_name_length: u32,
        service_name: *const c_char,
        account_name_length: u32,
        account_name: *const c_char,
        password_length: *mut u32,
        password_data: *mut *mut c_void,
        item_ref: *mut *mut c_void,
    ) -> i32;
    fn SecKeychainItemFreeContent(attr_list: *const c_void, data: *mut c_void) -> i32;
}}

fn main() -> ExitCode {{
    let _ = BUILD_MARKER.len();
    let args: Vec<String> = std::env::args().collect();
    let kc_path = CString::new(args[1].as_str()).unwrap();
    let pass = fs::read_to_string(&args[2]).unwrap();
    let pass_trimmed = pass.trim();
    let service = "com.mikeacjones.tsf";
    let account = &args[3];

    unsafe {{
        let st = SecKeychainSetUserInteractionAllowed(0);
        if st != 0 {{
            eprintln!("SecKeychainSetUserInteractionAllowed failed: {{st}}");
            return ExitCode::FAILURE;
        }}
        let mut kc: *mut c_void = std::ptr::null_mut();
        let st = SecKeychainOpen(kc_path.as_ptr(), &mut kc);
        if st != 0 {{
            eprintln!("SecKeychainOpen failed: {{st}}");
            return ExitCode::FAILURE;
        }}
        let st = SecKeychainUnlock(
            kc,
            pass_trimmed.len() as u32,
            pass_trimmed.as_ptr() as *const c_void,
            1,
        );
        if st != 0 {{
            eprintln!("SecKeychainUnlock failed: {{st}}");
            return ExitCode::FAILURE;
        }}
        let mut pw_len: u32 = 0;
        let mut pw_data: *mut c_void = std::ptr::null_mut();
        let st = SecKeychainFindGenericPassword(
            kc as *const c_void,
            service.len() as u32,
            service.as_ptr() as *const c_char,
            account.len() as u32,
            account.as_ptr() as *const c_char,
            &mut pw_len,
            &mut pw_data,
            std::ptr::null_mut(),
        );
        if st != 0 {{
            eprintln!("SecKeychainFindGenericPassword failed: {{st}}");
            return ExitCode::FAILURE;
        }}
        let slice = std::slice::from_raw_parts(pw_data as *const u8, pw_len as usize);
        println!("{{}}", String::from_utf8_lossy(slice));
        SecKeychainItemFreeContent(std::ptr::null(), pw_data);
    }}
    ExitCode::SUCCESS
}}
"#
    );
    fs::write(&src_path, src).unwrap();

    let output = Command::new("rustc")
        .args([
            "--edition=2024",
            src_path.to_str().unwrap(),
            "-o",
            out_bin.to_str().unwrap(),
        ])
        .output()
        .expect("rustc failed to spawn");
    assert!(
        output.status.success(),
        "rustc probe build failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_probe(
    bin: &Path,
    kc_path: &Path,
    pass_path: &Path,
    account: &str,
) -> std::process::Output {
    Command::new(bin)
        .args([
            kc_path.to_str().unwrap(),
            pass_path.to_str().unwrap(),
            account,
        ])
        .output()
        .expect("probe binary failed to spawn")
}
