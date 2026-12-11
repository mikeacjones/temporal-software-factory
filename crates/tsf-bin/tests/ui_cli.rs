use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_bin::auth::DEFAULT_UI_SECRET_ACCOUNT;
use tsf_bin::ui::cli::{
    ConsolePairArgs, UrlSchemeOpener, build_console_pair_uri, execute_console_pair_with_store,
    percent_encode_query_component, select_console_lan_host,
};
use tsf_bin::ui::qr::{encode_qr_matrix, render_qr_unicode};
use tsf_policy::webhook::CidrAllowlist;

struct RecordingUrlOpener {
    recorded_urls: Mutex<Vec<String>>,
    fail_with: Option<String>,
}

impl RecordingUrlOpener {
    fn succeeding() -> Self {
        Self {
            recorded_urls: Mutex::new(Vec::new()),
            fail_with: None,
        }
    }

    fn failing(msg: impl Into<String>) -> Self {
        Self {
            recorded_urls: Mutex::new(Vec::new()),
            fail_with: Some(msg.into()),
        }
    }
}

impl UrlSchemeOpener for RecordingUrlOpener {
    fn open_url(&self, url: &str) -> Result<(), std::io::Error> {
        self.recorded_urls.lock().unwrap().push(url.to_string());
        if let Some(reason) = &self.fail_with {
            return Err(std::io::Error::other(format!("{reason}: {url}")));
        }
        Ok(())
    }
}

#[test]
fn tsf_console_pair_auto_provisions_secret_opens_deep_link_writes_zero_html_and_handles_missing_app() {
    let dir = TempDir::new().unwrap();
    let secrets = InMemorySecretStore::new();

    // 1. First run on an empty SecretStore auto-generates & stores 256-bit `tsf-ui-operator-secret`
    let opener = Arc::new(RecordingUrlOpener::succeeding());
    let mut stdout_buf = Vec::new();
    execute_console_pair_with_store(
        ConsolePairArgs {
            qr: false,
            lan_host: Some("192.168.101.201".into()),
            port: Some(7334),
            state_dir: Some(dir.path().to_path_buf()),
            opener: None,
        },
        &secrets,
        Some(opener.clone()),
        &mut stdout_buf,
    )
    .unwrap();

    let stored_bytes = secrets.read_secret(DEFAULT_UI_SECRET_ACCOUNT).unwrap();
    let provisioned_secret = String::from_utf8(stored_bytes.to_vec()).unwrap();
    assert_eq!(provisioned_secret.len(), 64);
    assert!(provisioned_secret.chars().all(|c| c.is_ascii_hexdigit()));

    let urls = opener.recorded_urls.lock().unwrap().clone();
    assert_eq!(urls.len(), 1);
    assert_eq!(
        urls[0],
        format!(
            "tsf-console://pair?lan=192.168.101.201:7334&local=127.0.0.1:7334&token={provisioned_secret}"
        )
    );

    // Zero .html trampoline files written anywhere in state_dir, and zero http:// URLs or raw secrets on stdout!
    for entry in fs::read_dir(dir.path()).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            !name.ends_with(".html") && !name.starts_with(".ui-launch-"),
            "unexpected browser trampoline file in state_dir: {name}"
        );
    }
    let stdout_text = String::from_utf8(stdout_buf).unwrap();
    assert!(
        !stdout_text.contains("http://") && !stdout_text.contains("https://"),
        "tsf console pair must never emit http(s) browser URLs: {stdout_text}"
    );
    assert!(
        !stdout_text.contains(&provisioned_secret),
        "stdout must not leak the raw bearer secret: {stdout_text}"
    );

    // 2. When `/usr/bin/open` fails because `TSFConsole.app` is not installed yet, returns an
    //    actionable error suggesting `TSFConsole.app` or `--qr` WITHOUT leaking the secret!
    let failing_opener = Arc::new(RecordingUrlOpener::failing(
        "No application knows how to open URL",
    ));
    let mut err_stdout = Vec::new();
    let err = execute_console_pair_with_store(
        ConsolePairArgs {
            qr: false,
            lan_host: Some("192.168.101.201".into()),
            port: Some(7334),
            state_dir: Some(dir.path().to_path_buf()),
            opener: None,
        },
        &secrets,
        Some(failing_opener),
        &mut err_stdout,
    )
    .expect_err("expected failure when TSFConsole.app is absent");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("TSFConsole.app") && err_msg.contains("--qr"),
        "error must guide operator to install TSFConsole.app or use --qr: {err_msg}"
    );
    assert!(
        !err_msg.contains(&provisioned_secret),
        "error output must redact bearer token: {err_msg}"
    );
}

#[test]
fn tsf_console_pair_prefers_lan_192_168_101_subnet_percent_encodes_tokens_and_renders_qr() {
    let allowlist = CidrAllowlist::from_strings(&[
        "127.0.0.0/8".into(),
        "192.168.3.0/24".into(),
        "192.168.101.0/24".into(),
    ])
    .unwrap();

    // Home LAN (192.168.101.x, reachable from both Wi-Fi and UDM Pro WireGuard) is preferred first;
    // container bridges (192.168.138.x) are ignored.
    let chosen_lan = select_console_lan_host(
        None,
        "0.0.0.0:7334",
        &allowlist,
        &[
            Ipv4Addr::new(192, 168, 138, 1),
            Ipv4Addr::new(192, 168, 3, 1),
            Ipv4Addr::new(192, 168, 101, 201),
        ],
    );
    assert_eq!(chosen_lan, "192.168.101.201");

    // Falls back to WireGuard interface IP if LAN interface is absent, then 127.0.0.1
    let chosen_wg = select_console_lan_host(
        None,
        "0.0.0.0:7334",
        &allowlist,
        &[Ipv4Addr::new(192, 168, 3, 1)],
    );
    assert_eq!(chosen_wg, "192.168.3.1");

    let chosen_loopback = select_console_lan_host(
        None,
        "0.0.0.0:7334",
        &allowlist,
        &[Ipv4Addr::new(192, 168, 138, 4)],
    );
    assert_eq!(chosen_loopback, "127.0.0.1");

    // Percent-encoding handles RFC 3986 reserved characters safely
    assert_eq!(
        percent_encode_query_component("sec+ret/with=chars&more?ok").as_str(),
        "sec%2Bret%2Fwith%3Dchars%26more%3Fok"
    );
    let uri = build_console_pair_uri("192.168.101.201", 7334, "a+b=c");
    assert_eq!(
        uri.as_str(),
        "tsf-console://pair?lan=192.168.101.201:7334&local=127.0.0.1:7334&token=a%2Bb%3Dc"
    );

    // Accidental `:port` suffix on `--lan-host` is stripped cleanly without bracket-wrapping IPv4/hostnames;
    // actual IPv6 addresses are wrapped in `[...]`.
    assert_eq!(
        select_console_lan_host(
            Some("192.168.101.201:7334"),
            "0.0.0.0:7334",
            &allowlist,
            &[],
        ),
        "192.168.101.201"
    );
    assert_eq!(
        build_console_pair_uri("192.168.101.201:7334", 7334, "tok").as_str(),
        "tsf-console://pair?lan=192.168.101.201:7334&local=127.0.0.1:7334&token=tok"
    );
    assert_eq!(
        build_console_pair_uri("mac-mini.local:7334", 7334, "tok").as_str(),
        "tsf-console://pair?lan=mac-mini.local:7334&local=127.0.0.1:7334&token=tok"
    );
    assert_eq!(
        build_console_pair_uri("::1", 7334, "tok").as_str(),
        "tsf-console://pair?lan=[::1]:7334&local=127.0.0.1:7334&token=tok"
    );
    assert_eq!(
        build_console_pair_uri("[::1]:7334", 7334, "tok").as_str(),
        "tsf-console://pair?lan=[::1]:7334&local=127.0.0.1:7334&token=tok"
    );

    let dir = TempDir::new().unwrap();
    let secrets = InMemorySecretStore::new();
    let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    secrets
        .set_secret(DEFAULT_UI_SECRET_ACCOUNT, secret.as_bytes())
        .unwrap();

    let mut qr_stdout = Vec::new();
    execute_console_pair_with_store(
        ConsolePairArgs {
            qr: true,
            lan_host: Some("192.168.101.201".into()),
            port: Some(7334),
            state_dir: Some(dir.path().to_path_buf()),
            opener: None,
        },
        &secrets,
        None,
        &mut qr_stdout,
    )
    .unwrap();

    let rendered_out = String::from_utf8(qr_stdout).unwrap();
    assert!(rendered_out.contains("192.168.101.201:7334"));
    assert!(rendered_out.contains("127.0.0.1:7334"));
    assert!(rendered_out.contains('█'));
    assert!(
        !rendered_out.contains("http://") && !rendered_out.contains("https://"),
        "QR output must never emit an http(s) browser URL: {rendered_out}"
    );
    assert!(
        !rendered_out.contains(secret),
        "QR output must not print the raw plaintext token outside the QR code: {rendered_out}"
    );

    let expected_uri = build_console_pair_uri("192.168.101.201", 7334, secret);
    let matrix = encode_qr_matrix(expected_uri.as_str()).expect("encode 135-byte tsf-console:// URI");
    assert!(matrix.size >= 41);
    let unicode = render_qr_unicode(&matrix);
    assert!(unicode.lines().count() >= 22);
}

#[cfg(target_os = "macos")]
#[test]
fn cli_binary_tsf_console_pair_and_qr_roundtrip_with_factory_keychain_and_apple_vision_qr_decoder() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    let signed_tsf = dir.path().join("tsf");
    fs::copy(env!("CARGO_BIN_EXE_tsf"), &signed_tsf).unwrap();
    fs::set_permissions(&signed_tsf, fs::Permissions::from_mode(0o755)).unwrap();

    // 0. Legacy `tsf ui` command has been removed
    let legacy_ui = std::process::Command::new(&signed_tsf)
        .args(["ui", "open"])
        .output()
        .expect("invoke removed tsf ui");
    assert!(
        !legacy_ui.status.success(),
        "legacy `tsf ui` subcommand must no longer exist"
    );

    // 1. Provision real isolated tsf.keychain-db + codesign temporary `tsf` binary
    let boot = std::process::Command::new(&signed_tsf)
        .args([
            "auth",
            "bootstrap",
            "--init-keychain",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--bin-path",
            signed_tsf.to_str().unwrap(),
        ])
        .output()
        .expect("run tsf auth bootstrap --init-keychain");
    assert!(
        boot.status.success(),
        "bootstrap failed: {}",
        String::from_utf8_lossy(&boot.stderr)
    );

    // 2. Run `tsf console pair` subprocess with a fake LaunchServices opener capturing the URL
    let argv_log = dir.path().join("opener-argv.txt");
    let fake_opener = dir.path().join("fake-open.sh");
    fs::write(
        &fake_opener,
        format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\n", argv_log.display()),
    )
    .unwrap();
    fs::set_permissions(&fake_opener, fs::Permissions::from_mode(0o755)).unwrap();

    let pair_out = std::process::Command::new(&signed_tsf)
        .args([
            "console",
            "pair",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--lan-host",
            "192.168.101.201",
            "--port",
            "7334",
            "--opener",
            fake_opener.to_str().unwrap(),
        ])
        .output()
        .expect("run tsf console pair");
    assert!(
        pair_out.status.success(),
        "tsf console pair failed: {}",
        String::from_utf8_lossy(&pair_out.stderr)
    );

    let captured_uri = fs::read_to_string(&argv_log).unwrap();
    let captured_uri = captured_uri.trim();
    let prefix = "tsf-console://pair?lan=192.168.101.201:7334&local=127.0.0.1:7334&token=";
    let expected_secret = captured_uri
        .strip_prefix(prefix)
        .expect("opener must receive tsf-console://pair?... deep link")
        .to_string();
    assert_eq!(expected_secret.len(), 64);
    assert!(expected_secret.chars().all(|c| c.is_ascii_hexdigit()));

    let pair_stdout = String::from_utf8_lossy(&pair_out.stdout);
    assert!(!pair_stdout.contains(&expected_secret));
    assert!(!pair_stdout.contains("http://"));

    // 3. Verify non-zero LaunchServices exit (missing TSFConsole.app) prints actionable guidance without leaking token
    let failing_opener = dir.path().join("fail-open.sh");
    fs::write(
        &failing_opener,
        "#!/bin/sh\necho \"No application knows how to open URL $1\" >&2\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&failing_opener, fs::Permissions::from_mode(0o755)).unwrap();

    let fail_out = std::process::Command::new(&signed_tsf)
        .args([
            "console",
            "pair",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--opener",
            failing_opener.to_str().unwrap(),
        ])
        .output()
        .expect("run tsf console pair with missing app");
    assert!(!fail_out.status.success());
    let fail_stderr = String::from_utf8_lossy(&fail_out.stderr);
    assert!(fail_stderr.contains("TSFConsole.app") && fail_stderr.contains("--qr"));
    assert!(!fail_stderr.contains(&expected_secret));

    // 4. Run `tsf console pair --qr` subprocess and decode the terminal Unicode QR art via Apple Vision
    let qr_out = std::process::Command::new(&signed_tsf)
        .args([
            "console",
            "pair",
            "--qr",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--lan-host",
            "192.168.101.201",
            "--port",
            "7334",
        ])
        .output()
        .expect("run tsf console pair --qr");
    assert!(
        qr_out.status.success(),
        "tsf console pair --qr failed: {}",
        String::from_utf8_lossy(&qr_out.stderr)
    );
    let qr_stdout = String::from_utf8(qr_out.stdout).unwrap();
    assert!(!qr_stdout.contains("http://"));
    assert!(!qr_stdout.contains(&expected_secret));

    let qr_lines: Vec<Vec<char>> = qr_stdout
        .lines()
        .filter(|l| l.contains('█') || l.contains('▀') || l.contains('▄'))
        .map(|l| l.chars().collect())
        .collect();
    assert!(!qr_lines.is_empty(), "expected Unicode QR block lines");

    let cols = qr_lines[0].len();
    let rows = qr_lines.len() * 2;
    let scale = 8usize;
    let img_w = cols * scale;
    let img_h = rows * scale;
    let mut pgm = Vec::with_capacity(64 + img_w * img_h);
    pgm.extend_from_slice(format!("P5\n{img_w} {img_h}\n255\n").as_bytes());
    for r in 0..rows {
        let ch_row = &qr_lines[r / 2];
        let is_top = (r % 2) == 0;
        for _ in 0..scale {
            for &ch in ch_row.iter().take(cols) {
                let dark = match (ch, is_top) {
                    (' ', _) => true,
                    ('▄', true) => true,
                    ('▄', false) => false,
                    ('▀', true) => false,
                    ('▀', false) => true,
                    _ => false,
                };
                let pix = if dark { 0u8 } else { 255u8 };
                for _ in 0..scale {
                    pgm.push(pix);
                }
            }
        }
    }

    let pgm_path = dir.path().join("console-pair-qr.pgm");
    fs::write(&pgm_path, &pgm).unwrap();

    let png_path = dir.path().join("console-pair-qr.png");
    let sips = std::process::Command::new("/usr/bin/sips")
        .args([
            "-s",
            "format",
            "png",
            pgm_path.to_str().unwrap(),
            "--out",
            png_path.to_str().unwrap(),
        ])
        .output()
        .expect("sips convert pgm to png");
    assert!(sips.status.success(), "sips failed");

    let swift_decoder = r#"
import Foundation
import Vision
import ImageIO

let url = URL(fileURLWithPath: CommandLine.arguments[1])
guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
      let cgImg = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
    fputs("failed to load png\n", stderr)
    exit(2)
}
let req = VNDetectBarcodesRequest()
req.symbologies = [.qr]
let handler = VNImageRequestHandler(cgImage: cgImg, options: [:])
try handler.perform([req])
if let payload = req.results?.first?.payloadStringValue {
    print(payload)
    exit(0)
}
fputs("no QR barcode detected\n", stderr)
exit(1)
"#;
    let swift_out = std::process::Command::new("/usr/bin/swift")
        .args(["-e", swift_decoder, png_path.to_str().unwrap()])
        .output()
        .expect("run swift Vision QR decoder");
    assert!(
        swift_out.status.success(),
        "Apple Vision failed to decode QR: {}",
        String::from_utf8_lossy(&swift_out.stderr)
    );
    let decoded_url = String::from_utf8(swift_out.stdout).unwrap();
    assert_eq!(decoded_url.trim(), captured_uri);
}
