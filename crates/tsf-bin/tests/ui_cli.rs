use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_bin::auth::DEFAULT_UI_SECRET_ACCOUNT;
use tsf_bin::ui::cli::{
    BrowserOpener, UiOpenArgs, execute_ui_open_with_store, select_mobile_pairing_host,
};
use tsf_bin::ui::qr::{encode_qr_matrix, render_qr_unicode};
use tsf_policy::webhook::CidrAllowlist;

struct RecordingOpener {
    recorded_args: Mutex<Vec<String>>,
    captured_trampoline_mode: Mutex<Option<u32>>,
    captured_trampoline_html: Mutex<Option<String>>,
}

impl RecordingOpener {
    fn new() -> Self {
        Self {
            recorded_args: Mutex::new(Vec::new()),
            captured_trampoline_mode: Mutex::new(None),
            captured_trampoline_html: Mutex::new(None),
        }
    }
}

impl BrowserOpener for RecordingOpener {
    fn open_path(&self, trampoline_file: &std::path::Path) -> Result<(), std::io::Error> {
        self.recorded_args
            .lock()
            .unwrap()
            .push(trampoline_file.to_string_lossy().into_owned());
        let meta = fs::metadata(trampoline_file)?;
        *self.captured_trampoline_mode.lock().unwrap() = Some(meta.permissions().mode() & 0o777);
        *self.captured_trampoline_html.lock().unwrap() =
            Some(fs::read_to_string(trampoline_file)?);
        Ok(())
    }
}

#[test]
fn tsf_ui_open_launches_0600_trampoline_without_leaking_token_to_argv_or_stdout_and_shreds_file() {
    let dir = TempDir::new().unwrap();
    let secrets = InMemorySecretStore::new();
    let secret = "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef";
    secrets
        .set_secret(DEFAULT_UI_SECRET_ACCOUNT, secret.as_bytes())
        .unwrap();

    let opener = Arc::new(RecordingOpener::new());
    let mut stdout_buf = Vec::new();

    execute_ui_open_with_store(
        UiOpenArgs {
            qr: false,
            state_dir: Some(dir.path().to_path_buf()),
            host: None,
            port: Some(7334),
            opener: None,
            cleanup_delay_ms: Some(0),
        },
        &secrets,
        Some(opener.clone()),
        &mut stdout_buf,
    )
    .unwrap();

    // 1. Opener argv contains ONLY the file path — ZERO token in process argument list!
    let argv = opener.recorded_args.lock().unwrap().clone();
    assert_eq!(argv.len(), 1);
    assert!(
        !argv[0].contains(secret),
        "process argv must never contain the operator token: {:?}",
        argv
    );

    // 2. Trampoline file was created with 0600 mode inside state_dir and carried #token redirect
    assert_eq!(*opener.captured_trampoline_mode.lock().unwrap(), Some(0o600));
    let html = opener
        .captured_trampoline_html
        .lock()
        .unwrap()
        .clone()
        .unwrap();
    assert!(html.contains(&format!("http://127.0.0.1:7334/#token={secret}")));

    // 3. Trampoline file was shredded & deleted after launch
    assert!(!PathBuf::from(&argv[0]).exists());

    // 4. Standard output prints local URL without leaking the secret token
    let stdout_text = String::from_utf8(stdout_buf).unwrap();
    assert!(stdout_text.contains("http://127.0.0.1:7334/"));
    assert!(
        !stdout_text.contains(secret),
        "stdout must not leak the raw bootstrap secret: {stdout_text}"
    );
}

#[test]
fn tsf_ui_open_qr_prefers_wireguard_subnet_and_renders_scannable_iso18004_qr() {
    let allowlist = CidrAllowlist::from_strings(&[
        "127.0.0.0/8".into(),
        "192.168.3.0/24".into(),
        "192.168.101.0/24".into(),
    ])
    .unwrap();

    // WireGuard (192.168.3.x) wins over home LAN (192.168.101.x) and container bridges (192.168.138.x ignored)
    let chosen_wg = select_mobile_pairing_host(
        None,
        "0.0.0.0:7334",
        &allowlist,
        &[
            Ipv4Addr::new(192, 168, 138, 1),
            Ipv4Addr::new(192, 168, 101, 201),
            Ipv4Addr::new(192, 168, 3, 1),
        ],
    );
    assert_eq!(chosen_wg, "192.168.3.1");

    // Falls back to home LAN when WireGuard interface is absent
    let chosen_lan = select_mobile_pairing_host(
        None,
        "0.0.0.0:7334",
        &allowlist,
        &[Ipv4Addr::new(192, 168, 101, 201)],
    );
    assert_eq!(chosen_lan, "192.168.101.201");

    let dir = TempDir::new().unwrap();
    let secrets = InMemorySecretStore::new();
    let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    secrets
        .set_secret(DEFAULT_UI_SECRET_ACCOUNT, secret.as_bytes())
        .unwrap();

    let mut qr_stdout = Vec::new();
    execute_ui_open_with_store(
        UiOpenArgs {
            qr: true,
            state_dir: Some(dir.path().to_path_buf()),
            host: Some("192.168.3.1".into()),
            port: Some(7334),
            opener: None,
            cleanup_delay_ms: Some(0),
        },
        &secrets,
        None,
        &mut qr_stdout,
    )
    .unwrap();

    let rendered_out = String::from_utf8(qr_stdout).unwrap();
    assert!(rendered_out.contains("192.168.3.1:7334"));
    assert!(rendered_out.contains('█'));

    // Direct QR matrix & Unicode block rendering checks
    let pairing_url = format!("http://192.168.3.1:7334/#token={secret}");
    let matrix = encode_qr_matrix(&pairing_url).expect("encode 95-byte pairing URL");
    assert!(matrix.size >= 37); // Version 5 (37x37) fits 95-byte URL
    // Verify top-left, top-right, and bottom-left 7x7 finder corners are dark
    assert!(matrix.is_dark(0, 0) && matrix.is_dark(0, 6) && matrix.is_dark(6, 0) && matrix.is_dark(3, 3));
    assert!(!matrix.is_dark(1, 1));
    assert!(matrix.is_dark(0, matrix.size - 1));
    assert!(matrix.is_dark(matrix.size - 1, 0));

    let unicode = render_qr_unicode(&matrix);
    assert!(unicode.lines().count() >= 20);
}

#[cfg(target_os = "macos")]
#[test]
fn cli_binary_tsf_ui_open_and_qr_roundtrip_with_factory_keychain_and_apple_vision_qr_decoder() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    let signed_tsf = dir.path().join("tsf");
    fs::copy(env!("CARGO_BIN_EXE_tsf"), &signed_tsf).unwrap();
    fs::set_permissions(&signed_tsf, fs::Permissions::from_mode(0o755)).unwrap();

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

    // 2. Run `tsf ui open` subprocess with a shell opener recording its argv AND capturing the 0600 trampoline HTML
    let argv_log = dir.path().join("opener-argv.txt");
    let captured_html = dir.path().join("captured-trampoline.html");
    let fake_opener = dir.path().join("fake-open.sh");
    fs::write(
        &fake_opener,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\ncp \"$1\" \"{}\"\n",
            argv_log.display(),
            captured_html.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_opener, fs::Permissions::from_mode(0o755)).unwrap();

    let open_out = std::process::Command::new(&signed_tsf)
        .args([
            "ui",
            "open",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--opener",
            fake_opener.to_str().unwrap(),
            "--cleanup-delay-ms",
            "0",
        ])
        .output()
        .expect("run tsf ui open");
    assert!(
        open_out.status.success(),
        "tsf ui open failed: {}",
        String::from_utf8_lossy(&open_out.stderr)
    );

    // Extract the ground-truth 64-hex token from the captured trampoline HTML
    let trampoline_body = fs::read_to_string(&captured_html).unwrap();
    let (_, after_tok) = trampoline_body
        .split_once("#token=")
        .expect("trampoline must redirect with #token=");
    let expected_secret = after_tok[..64].to_string();
    assert!(expected_secret.chars().all(|c| c.is_ascii_hexdigit()));

    let recorded_argv = fs::read_to_string(&argv_log).unwrap();
    assert!(!recorded_argv.contains(&expected_secret));
    assert!(
        !String::from_utf8_lossy(&open_out.stdout).contains(&expected_secret),
        "tsf ui open stdout leaked secret"
    );

    // 3. Run `tsf ui open --qr` subprocess and decode the terminal Unicode QR art via Apple Vision
    let qr_out = std::process::Command::new(&signed_tsf)
        .args([
            "ui",
            "open",
            "--qr",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--host",
            "192.168.3.1",
            "--port",
            "7334",
        ])
        .output()
        .expect("run tsf ui open --qr");
    assert!(
        qr_out.status.success(),
        "tsf ui open --qr failed: {}",
        String::from_utf8_lossy(&qr_out.stderr)
    );
    let qr_stdout = String::from_utf8(qr_out.stdout).unwrap();

    // Rasterize the printed terminal Unicode half-blocks (`█`, `▀`, `▄`, ` `) into a Netpbm PGM image
    // (dark module = 0 black, light module = 255 white, 8x8 pixels per module) and scan with Apple Vision!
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

    let pgm_path = dir.path().join("wireguard-qr.pgm");
    fs::write(&pgm_path, &pgm).unwrap();

    // Convert PGM -> PNG via macOS `sips` and decode with Apple Vision `VNDetectBarcodesRequest`
    let png_path = dir.path().join("wireguard-qr.png");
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
    assert_eq!(
        decoded_url.trim(),
        format!("http://192.168.3.1:7334/#token={expected_secret}")
    );
}

