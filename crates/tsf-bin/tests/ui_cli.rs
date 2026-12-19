use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use tempfile::TempDir;
use tokio::sync::oneshot;
use tsf_activities::webhook::StaticProjectsProvider;
use tsf_adapters::console_auth::ensure_console_tls_identity;
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_bin::ui::cli::{
    ConsolePairArgs, UrlSchemeOpener, build_console_pair_v2_uri,
    execute_console_pair_via_control_socket, percent_encode_query_component,
    select_console_lan_host,
};
use tsf_bin::ui::ingress_control::{
    default_ingress_control_socket_path, spawn_ingress_control_server,
};
use tsf_bin::ui::qr::{encode_qr_matrix, render_qr_unicode};
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState};
use tsf_policy::config::ProjectsConfig;
use tsf_policy::harness::QuotaReserves;
use tsf_policy::webhook::CidrAllowlist;

fn test_control_console_state(spki_pin: String) -> Arc<UiConsoleState> {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(ProjectsConfig {
        version: 1,
        projects: Vec::new(),
    }));
    let secrets = Arc::new(InMemorySecretStore::new());
    let allowlist = CidrAllowlist::from_strings(&["127.0.0.0/8".into()]).unwrap();
    Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger,
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist,
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_tls_spki_pin(spki_pin),
    )
}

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

#[tokio::test]
async fn tsf_console_pair_emits_v2_challenge_and_spki_pin_never_reusable_token_and_handles_missing_app() {
    let dir = TempDir::new().unwrap();
    let tls_id = ensure_console_tls_identity(
        &dir.path().join("tls"),
        &["127.0.0.1".into()],
        &["localhost".into()],
    )
    .unwrap();
    let control_sock = default_ingress_control_socket_path(dir.path());
    let console = test_control_console_state(tls_id.spki_pin_sha256.clone());
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound_ctrl =
        spawn_ingress_control_server(control_sock.clone(), Arc::clone(&console), shutdown_rx)
            .unwrap();

    // 1. First run emits a live ingress-owned v=2 single-use challenge + TLS SPKI pin deep link (ZERO reusable token!)
    let opener = Arc::new(RecordingUrlOpener::succeeding());
    let mut stdout_buf = Vec::new();
    execute_console_pair_via_control_socket(
        ConsolePairArgs {
            qr: false,
            name: "Mac Studio".into(),
            lan_host: Some("192.168.1.201".into()),
            port: Some(7334),
            state_dir: Some(dir.path().to_path_buf()),
            control_socket: Some(control_sock.clone()),
            opener: None,
        },
        &control_sock,
        Some(opener.clone()),
        &mut stdout_buf,
    )
    .await
    .unwrap();

    let urls = opener.recorded_urls.lock().unwrap().clone();
    assert_eq!(urls.len(), 1);
    let uri = &urls[0];
    assert!(
        uri.starts_with("tsf-console://pair?v=2&lan=192.168.1.201:7334&local=127.0.0.1:7334&challenge="),
        "unexpected v=2 pair URI: {uri}"
    );
    assert!(uri.contains("&pin="), "v=2 URI must carry TLS SPKI pin: {uri}");
    assert!(
        !uri.contains("token="),
        "Phase 3 v=2 pairing URI must NEVER carry a reusable Bearer token: {uri}"
    );
    let challenge_val = uri
        .split("challenge=")
        .nth(1)
        .and_then(|s| s.split('&').next())
        .unwrap();
    assert_eq!(challenge_val.len(), 64);

    // Verify the challenge is genuinely redeemable in ingress's PairingChallengeStore!
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    assert!(
        console
            .pairing_challenges
            .consume_challenge(challenge_val, now_ms)
            .is_ok(),
        "challenge emitted by `tsf console pair` must be owned and redeemable by ingress"
    );

    // Zero .html trampoline files written anywhere in state_dir, and zero http:// URLs or challenges on stdout!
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
        !stdout_text.contains(challenge_val),
        "stdout must not leak the raw challenge secret: {stdout_text}"
    );

    // 2. When `/usr/bin/open` fails because `TSFConsole.app` is not installed yet, returns an
    //    actionable error suggesting `TSFConsole.app` or `--qr` WITHOUT leaking the challenge!
    let failing_opener = Arc::new(RecordingUrlOpener::failing(
        "No application knows how to open URL",
    ));
    let mut err_stdout = Vec::new();
    let err = execute_console_pair_via_control_socket(
        ConsolePairArgs {
            qr: false,
            name: "Mac Studio".into(),
            lan_host: Some("192.168.1.201".into()),
            port: Some(7334),
            state_dir: Some(dir.path().to_path_buf()),
            control_socket: Some(control_sock.clone()),
            opener: None,
        },
        &control_sock,
        Some(failing_opener.clone()),
        &mut err_stdout,
    )
    .await
    .expect_err("expected failure when TSFConsole.app is absent");
    let err_msg = err.to_string();
    assert!(
        err_msg.contains("TSFConsole.app") && err_msg.contains("--qr"),
        "error must guide operator to install TSFConsole.app or use --qr: {err_msg}"
    );
    let failed_uri = failing_opener.recorded_urls.lock().unwrap()[0].clone();
    let failed_challenge = failed_uri
        .split("challenge=")
        .nth(1)
        .and_then(|s| s.split('&').next())
        .unwrap();
    assert!(
        !err_msg.contains(failed_challenge),
        "error output must redact challenge secret: {err_msg}"
    );

    let _ = shutdown_tx.send(());
    let _ = bound_ctrl.task.await;
}

#[tokio::test]
async fn tsf_console_pair_prefers_lan_192_168_101_subnet_percent_encodes_and_renders_v2_qr() {
    let allowlist = CidrAllowlist::from_strings(&[
        "127.0.0.0/8".into(),
        "192.168.3.0/24".into(),
        "192.168.1.0/24".into(),
    ])
    .unwrap();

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
    assert_eq!(chosen_lan, "192.168.1.201");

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

    assert_eq!(
        percent_encode_query_component("sec+ret/with=chars&more?ok").as_str(),
        "sec%2Bret%2Fwith%3Dchars%26more%3Fok"
    );
    let uri = build_console_pair_v2_uri("192.168.1.201", 7334, "chal123", "pin456");
    assert_eq!(
        uri,
        "tsf-console://pair?v=2&lan=192.168.1.201:7334&local=127.0.0.1:7334&challenge=chal123&pin=pin456"
    );
    assert_eq!(
        build_console_pair_v2_uri("192.168.1.201:7334", 7334, "c", "p"),
        "tsf-console://pair?v=2&lan=192.168.1.201:7334&local=127.0.0.1:7334&challenge=c&pin=p"
    );
    assert_eq!(
        build_console_pair_v2_uri("mac-mini.local:7334", 7334, "c", "p"),
        "tsf-console://pair?v=2&lan=mac-mini.local:7334&local=127.0.0.1:7334&challenge=c&pin=p"
    );
    assert_eq!(
        build_console_pair_v2_uri("::1", 7334, "c", "p"),
        "tsf-console://pair?v=2&lan=[::1]:7334&local=127.0.0.1:7334&challenge=c&pin=p"
    );
    assert_eq!(
        build_console_pair_v2_uri("[::1]:7334", 7334, "c", "p"),
        "tsf-console://pair?v=2&lan=[::1]:7334&local=127.0.0.1:7334&challenge=c&pin=p"
    );

    let dir = TempDir::new().unwrap();
    let control_sock = default_ingress_control_socket_path(dir.path());
    let console = test_control_console_state(
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".into(),
    );
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound_ctrl =
        spawn_ingress_control_server(control_sock.clone(), Arc::clone(&console), shutdown_rx)
            .unwrap();
    let mut qr_stdout = Vec::new();
    execute_console_pair_via_control_socket(
        ConsolePairArgs {
            qr: true,
            name: "iPhone".into(),
            lan_host: Some("192.168.1.201".into()),
            port: Some(7334),
            state_dir: Some(dir.path().to_path_buf()),
            control_socket: Some(control_sock.clone()),
            opener: None,
        },
        &control_sock,
        None,
        &mut qr_stdout,
    )
    .await
    .unwrap();
    let _ = shutdown_tx.send(());
    let _ = bound_ctrl.task.await;

    let rendered_out = String::from_utf8(qr_stdout).unwrap();
    assert!(rendered_out.contains("192.168.1.201:7334"));
    assert!(rendered_out.contains("127.0.0.1:7334"));
    assert!(rendered_out.contains('█'));
    assert!(
        !rendered_out.contains("http://") && !rendered_out.contains("https://"),
        "QR output must never emit an http(s) browser URL: {rendered_out}"
    );

    let sample_uri = build_console_pair_v2_uri(
        "192.168.1.201",
        7334,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    );
    let matrix = encode_qr_matrix(&sample_uri).expect("encode v=2 tsf-console:// URI");
    assert!(matrix.size >= 41);
    let unicode = render_qr_unicode(&matrix);
    assert!(unicode.lines().count() >= 22);
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn cli_binary_tsf_console_pair_v2_and_qr_roundtrip_with_apple_vision_qr_decoder() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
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

    // 0b. Without a running `tsf ingress` (`ingress-control.sock` absent), `tsf console pair`
    //     MUST fail cleanly instead of minting an unredeemable short-lived offline challenge!
    let offline_pair = std::process::Command::new(&signed_tsf)
        .args([
            "console",
            "pair",
            "--qr",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--lan-host",
            "192.168.1.201",
            "--port",
            "7334",
        ])
        .output()
        .expect("run offline tsf console pair");
    assert!(
        !offline_pair.status.success(),
        "tsf console pair must refuse to mint unusable offline challenges when ingress-control.sock is absent"
    );

    // Start live `ingress-control.sock` owned by ingress for the pairing subprocesses.
    let tls_id = ensure_console_tls_identity(
        &state_dir.join("tls"),
        &["127.0.0.1".into()],
        &["localhost".into()],
    )
    .unwrap();
    let control_sock = default_ingress_control_socket_path(&state_dir);
    let console = test_control_console_state(tls_id.spki_pin_sha256.clone());
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound_ctrl =
        spawn_ingress_control_server(control_sock.clone(), Arc::clone(&console), shutdown_rx)
            .unwrap();

    // 1. Run `tsf console pair` subprocess with a fake LaunchServices opener capturing the v=2 URL
    let argv_log = dir.path().join("opener-argv.txt");
    let fake_opener = dir.path().join("fake-open.sh");
    fs::write(
        &fake_opener,
        format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\n", argv_log.display()),
    )
    .unwrap();
    fs::set_permissions(&fake_opener, fs::Permissions::from_mode(0o755)).unwrap();

    let pair_out = tokio::task::spawn_blocking({
        let signed_tsf = signed_tsf.clone();
        let state_dir = state_dir.clone();
        let fake_opener = fake_opener.clone();
        move || {
            std::process::Command::new(&signed_tsf)
                .args([
                    "console",
                    "pair",
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                    "--lan-host",
                    "192.168.1.201",
                    "--port",
                    "7334",
                    "--opener",
                    fake_opener.to_str().unwrap(),
                ])
                .output()
                .expect("run tsf console pair")
        }
    })
    .await
    .unwrap();
    assert!(
        pair_out.status.success(),
        "tsf console pair failed: {}",
        String::from_utf8_lossy(&pair_out.stderr)
    );

    let captured_uri = fs::read_to_string(&argv_log).unwrap();
    let captured_uri = captured_uri.trim();
    assert!(
        captured_uri.starts_with(
            "tsf-console://pair?v=2&lan=192.168.1.201:7334&local=127.0.0.1:7334&challenge="
        ),
        "opener must receive v=2 tsf-console://pair?... deep link: {captured_uri}"
    );
    assert!(captured_uri.contains("&pin="));
    assert!(!captured_uri.contains("token="));

    let spki_pin = captured_uri.split("&pin=").nth(1).unwrap().to_string();
    assert_eq!(spki_pin, tls_id.spki_pin_sha256);

    // 2. Run `tsf console pair --qr` subprocess and decode the terminal Unicode QR art via Apple Vision
    let qr_out = tokio::task::spawn_blocking({
        let signed_tsf = signed_tsf.clone();
        let state_dir = state_dir.clone();
        move || {
            std::process::Command::new(&signed_tsf)
                .args([
                    "console",
                    "pair",
                    "--qr",
                    "--state-dir",
                    state_dir.to_str().unwrap(),
                    "--lan-host",
                    "192.168.1.201",
                    "--port",
                    "7334",
                ])
                .output()
                .expect("run tsf console pair --qr")
        }
    })
    .await
    .unwrap();
    let _ = shutdown_tx.send(());
    let _ = bound_ctrl.task.await;
    assert!(
        qr_out.status.success(),
        "tsf console pair --qr failed: {}",
        String::from_utf8_lossy(&qr_out.stderr)
    );
    let qr_stdout = String::from_utf8(qr_out.stdout).unwrap();
    assert!(!qr_stdout.contains("http://"));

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
    let decoded_url = decoded_url.trim();
    assert!(decoded_url.starts_with(
        "tsf-console://pair?v=2&lan=192.168.1.201:7334&local=127.0.0.1:7334&challenge="
    ));
    assert!(decoded_url.ends_with(&format!("&pin={spki_pin}")));
    assert!(!decoded_url.contains("token="));
}
