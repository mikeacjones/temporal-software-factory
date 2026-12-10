//! `tsf ui open [--qr]` CLI command (`#43`, Spec §3.1, ADR-0012):
//! - launches the authenticated local `:7334` session via an ephemeral `0600` redirect trampoline
//!   inside `state_dir` so `#token` NEVER appears in `argv` (`ps aux`) or `stdout`, and
//! - renders a scannable ISO/IEC 18004 terminal QR pairing block for iPhone WireGuard access.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use clap::{Args, Subcommand};
use thiserror::Error;
use tsf_adapters::keychain::{FactoryKeychain, KeychainError, SecretStore, default_state_dir, random_hex};
use tsf_policy::config::HostConfig;
use tsf_policy::webhook::{CidrAllowlist, CidrRange};
use zeroize::Zeroizing;

use crate::auth::DEFAULT_UI_SECRET_ACCOUNT;
use crate::ui::qr::{QrError, encode_qr_matrix, render_qr_unicode};

/// Default macOS LaunchServices opener binary (`/usr/bin/open`).
pub const DEFAULT_MACOS_OPEN_BIN: &str = "/usr/bin/open";
/// Default delay (`750ms`) before zero-shredding & unlinking the local `0600` trampoline HTML.
pub const DEFAULT_TRAMPOLINE_CLEANUP_DELAY_MS: u64 = 750;
/// Filename prefix for ephemeral `0600` local browser redirect files inside `state_dir`.
const TRAMPOLINE_PREFIX: &str = ".ui-launch-";

#[derive(Debug, Error)]
pub enum UiCliError {
    #[error("unable to resolve state directory: {0}")]
    StateDir(String),

    #[error("keychain error reading '{DEFAULT_UI_SECRET_ACCOUNT}': {0}")]
    Keychain(#[from] KeychainError),

    #[error("operator UI secret '{DEFAULT_UI_SECRET_ACCOUNT}' is empty; run `tsf auth bootstrap --init-keychain`")]
    EmptySecret,

    #[error("QR encoding failed: {0}")]
    Qr(#[from] QrError),

    #[error("browser launch failed: {0}")]
    Launch(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Args)]
pub struct UiArgs {
    #[command(subcommand)]
    pub command: UiCommands,
}

#[derive(Debug, Subcommand)]
pub enum UiCommands {
    /// Open the authenticated `:7334` `tsf ui` Board console locally or print a WireGuard QR pairing code.
    Open(UiOpenArgs),
}

#[derive(Debug, Clone, Args)]
pub struct UiOpenArgs {
    /// Print a terminal QR pairing link for WireGuard / LAN mobile access instead of opening a local browser.
    #[arg(long)]
    pub qr: bool,

    /// Override host state directory (defaults to `~/Library/Application Support/tsf`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Explicit target host/IP override (e.g. `192.168.3.1` for WireGuard `--qr` or `127.0.0.1` for local).
    #[arg(long)]
    pub host: Option<String>,

    /// Explicit UI listener port override (defaults to `host.toml` `[ingress].ui_bind` port or `7334`).
    #[arg(long)]
    pub port: Option<u16>,

    /// Override browser launcher executable (defaults to `/usr/bin/open`).
    #[arg(long, hide = true)]
    pub opener: Option<PathBuf>,

    /// Delay in milliseconds before shredding the temporary `0600` browser trampoline file.
    #[arg(long, hide = true)]
    pub cleanup_delay_ms: Option<u64>,
}

/// Trait seam for launching a local `0600` HTML trampoline file without leaking `#token` into `argv`.
pub trait BrowserOpener: Send + Sync {
    fn open_path(&self, trampoline_file: &Path) -> Result<(), std::io::Error>;
}

/// Production macOS `/usr/bin/open` launcher passing strictly the local `0600` trampoline path.
pub struct CommandBrowserOpener {
    program: PathBuf,
}

impl CommandBrowserOpener {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

impl BrowserOpener for CommandBrowserOpener {
    fn open_path(&self, trampoline_file: &Path) -> Result<(), std::io::Error> {
        let status = Command::new(&self.program).arg(trampoline_file).status()?;
        if !status.success() {
            return Err(std::io::Error::other(format!(
                "'{}' exited with status {status}",
                self.program.display()
            )));
        }
        Ok(())
    }
}

/// Entrypoint dispatched by `tsf ui ...`.
pub fn run_ui_command(args: UiArgs) -> Result<(), UiCliError> {
    match args.command {
        UiCommands::Open(open_args) => {
            let state_dir = match &open_args.state_dir {
                Some(d) => d.clone(),
                None => default_state_dir().map_err(|e| UiCliError::StateDir(e.to_string()))?,
            };
            let kc = FactoryKeychain::in_dir(&state_dir);
            let opener_bin = open_args
                .opener
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_MACOS_OPEN_BIN));
            let opener: Arc<dyn BrowserOpener> = Arc::new(CommandBrowserOpener::new(opener_bin));
            let mut stdout = std::io::stdout();
            execute_ui_open_with_store(open_args, &kc, Some(opener), &mut stdout)
        }
    }
}

/// Testable execution core for `tsf ui open [--qr]`.
pub fn execute_ui_open_with_store(
    args: UiOpenArgs,
    secret_store: &dyn SecretStore,
    opener: Option<Arc<dyn BrowserOpener>>,
    out: &mut dyn Write,
) -> Result<(), UiCliError> {
    let state_dir = match &args.state_dir {
        Some(d) => d.clone(),
        None => default_state_dir().map_err(|e| UiCliError::StateDir(e.to_string()))?,
    };
    fs::create_dir_all(&state_dir)?;
    let _ = fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700));

    let raw_secret = secret_store.read_secret(DEFAULT_UI_SECRET_ACCOUNT)?;
    let token = Zeroizing::new(
        String::from_utf8_lossy(raw_secret.as_slice())
            .trim()
            .to_string(),
    );
    if token.is_empty() {
        return Err(UiCliError::EmptySecret);
    }

    let host_cfg = fs::read_to_string(state_dir.join("host.toml"))
        .ok()
        .and_then(|raw| HostConfig::from_toml_str(&raw).ok());
    let ui_bind = host_cfg
        .as_ref()
        .map(|c| c.ingress.ui_bind.as_str())
        .unwrap_or("0.0.0.0:7334");
    let port = args
        .port
        .or_else(|| parse_bind_port(ui_bind))
        .unwrap_or(7334);

    if args.qr {
        let cidrs = host_cfg
            .as_ref()
            .map(|c| c.ingress.ui_allowed_cidrs.clone())
            .unwrap_or_else(|| {
                vec![
                    "127.0.0.0/8".into(),
                    "192.168.3.0/24".into(),
                    "192.168.101.0/24".into(),
                ]
            });
        let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap_or_else(|_| {
            CidrAllowlist::from_strings(&["127.0.0.0/8".into()]).expect("loopback CIDR")
        });
        let detected_ips = detect_active_ipv4_addrs();
        let target_host =
            select_mobile_pairing_host(args.host.as_deref(), ui_bind, &allowlist, &detected_ips);
        let pairing_url = Zeroizing::new(format!(
            "http://{}:{}/#token={}",
            format_url_host(&target_host),
            port,
            token.as_str()
        ));

        let matrix = encode_qr_matrix(pairing_url.as_str())?;
        let qr_art = render_qr_unicode(&matrix);

        writeln!(
            out,
            "tsf ui WireGuard / LAN mobile pairing — http://{}:{}/",
            format_url_host(&target_host),
            port
        )?;
        writeln!(
            out,
            "Scan with iPhone Camera while connected to WireGuard (#token exchanges into HttpOnly cookie & scrubs URL):\n"
        )?;
        write!(out, "{qr_art}")?;
        out.flush()?;
        return Ok(());
    }

    // Local desktop open: use a 0600 redirect trampoline inside 0700 state_dir so `#token=...`
    // NEVER appears in `argv` (`ps aux`) or terminal scrollback!
    sweep_previous_trampolines(&state_dir);

    let local_host = args
        .host
        .clone()
        .unwrap_or_else(|| select_local_desktop_host(ui_bind));
    let display_url = format!("http://{}:{}/", format_url_host(&local_host), port);
    let target_url = Zeroizing::new(format!("{display_url}#token={}", token.as_str()));
    let escaped_url_json = Zeroizing::new(
        serde_json::to_string(target_url.as_str())
            .map_err(|e| UiCliError::Launch(e.to_string()))?,
    );

    let nonce = random_hex(8)?;
    let trampoline_path = state_dir.join(format!("{TRAMPOLINE_PREFIX}{}.html", nonce.as_str()));
    let trampoline_html = Zeroizing::new(format!(
        "<!doctype html>\n<meta charset=\"utf-8\">\n<meta name=\"referrer\" content=\"no-referrer\">\n<title>tsf ui</title>\n<script>window.location.replace({});</script>\n",
        escaped_url_json.as_str()
    ));

    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&trampoline_path)?;
        f.write_all(trampoline_html.as_bytes())?;
        f.sync_all()?;
    }

    let opener = opener.ok_or_else(|| UiCliError::Launch("no browser opener configured".into()))?;
    let launch_res = opener.open_path(&trampoline_path);
    if let Err(err) = launch_res {
        shred_and_remove(&trampoline_path);
        return Err(UiCliError::Launch(err.to_string()));
    }

    writeln!(out, "Opened tsf ui at {display_url}")?;
    out.flush()?;

    let delay_ms = args
        .cleanup_delay_ms
        .unwrap_or(DEFAULT_TRAMPOLINE_CLEANUP_DELAY_MS);
    if delay_ms > 0 {
        thread::sleep(Duration::from_millis(delay_ms));
    }
    shred_and_remove(&trampoline_path);

    Ok(())
}

/// Choose the optimal host/IP for `tsf ui open --qr`, prioritizing:
/// 1. Explicit `--host` CLI override,
/// 2. Non-wildcard non-loopback `ui_bind` IP in `host.toml`,
/// 3. Active WireGuard interface IP (`192.168.3.0/24`) within `ui_allowed_cidrs`,
/// 4. Active home LAN interface IP (`192.168.101.0/24`) within `ui_allowed_cidrs`,
/// 5. Any other active non-loopback IPv4 within `ui_allowed_cidrs`,
/// 6. `"127.0.0.1"` fallback.
pub fn select_mobile_pairing_host(
    explicit_host: Option<&str>,
    ui_bind: &str,
    allowed_cidrs: &CidrAllowlist,
    detected_ipv4s: &[Ipv4Addr],
) -> String {
    if let Some(h) = explicit_host.map(str::trim).filter(|s| !s.is_empty()) {
        return h.to_string();
    }

    if let Ok(sock) = ui_bind.parse::<SocketAddr>() {
        let ip = sock.ip();
        if !ip.is_unspecified() && !ip.is_loopback() && allowed_cidrs.contains(ip) {
            return ip.to_string();
        }
    }

    let wg_cidr = CidrRange::parse("192.168.3.0/24").expect("valid WireGuard CIDR");
    for &ip in detected_ipv4s {
        let addr = IpAddr::V4(ip);
        if wg_cidr.contains(addr) && allowed_cidrs.contains(addr) {
            return ip.to_string();
        }
    }

    let lan_cidr = CidrRange::parse("192.168.101.0/24").expect("valid LAN CIDR");
    for &ip in detected_ipv4s {
        let addr = IpAddr::V4(ip);
        if lan_cidr.contains(addr) && allowed_cidrs.contains(addr) {
            return ip.to_string();
        }
    }

    for &ip in detected_ipv4s {
        let addr = IpAddr::V4(ip);
        if !ip.is_loopback() && !ip.is_unspecified() && allowed_cidrs.contains(addr) {
            return ip.to_string();
        }
    }

    "127.0.0.1".to_string()
}

fn select_local_desktop_host(ui_bind: &str) -> String {
    if let Ok(sock) = ui_bind.parse::<SocketAddr>() {
        let ip = sock.ip();
        if !ip.is_unspecified() {
            return ip.to_string();
        }
    }
    "127.0.0.1".to_string()
}

fn parse_bind_port(ui_bind: &str) -> Option<u16> {
    if let Ok(sock) = ui_bind.parse::<SocketAddr>() {
        return Some(sock.port());
    }
    ui_bind
        .rsplit_once(':')
        .and_then(|(_, p)| p.trim().parse::<u16>().ok())
}

fn format_url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

fn sweep_previous_trampolines(state_dir: &Path) {
    let Ok(entries) = fs::read_dir(state_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(s) = name.to_str()
            && s.starts_with(TRAMPOLINE_PREFIX)
            && s.ends_with(".html")
        {
            shred_and_remove(&entry.path());
        }
    }
}

fn shred_and_remove(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let len = meta.len() as usize;
        if len > 0
            && let Ok(mut f) = OpenOptions::new().write(true).open(path)
        {
            let zeros = vec![0u8; len];
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
    }
    let _ = fs::remove_file(path);
}

fn detect_active_ipv4_addrs() -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    // SAFETY: `getifaddrs` allocates a linked list of interface descriptors owned until `freeifaddrs`.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            let is_up = (ifa.ifa_flags as i32 & libc::IFF_UP) != 0;
            if is_up && !ifa.ifa_addr.is_null() {
                let family = i32::from((*ifa.ifa_addr).sa_family);
                if family == libc::AF_INET {
                    let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                    if !ip.is_loopback() && !ip.is_unspecified() && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}
