//! `tsf console pair [--qr]` CLI command (`#56`, Spec §3.1, ADR-0014):
//! - loads (or provisions in `tsf.keychain-db` when absent) `tsf-ui-operator-secret`,
//! - builds `tsf-console://pair?lan=<lan_ip>:<port>&local=127.0.0.1:<port>&token=<percent_encoded_secret>`
//!   (never writing `.html` disk trampolines and never emitting `http://` browser URLs),
//! - opens the `tsf-console://pair?...` deep link via LaunchServices (`/usr/bin/open`) locally
//!   without `--qr`, or renders an ISO/IEC 18004 terminal Unicode QR code with `--qr`.

use std::fmt::Write as _;
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use clap::{Args, Subcommand};
use thiserror::Error;
use tsf_adapters::keychain::{
    FactoryKeychain, KeychainError, SecretStore, default_state_dir, random_hex,
};
use tsf_policy::config::HostConfig;
use tsf_policy::webhook::{CidrAllowlist, CidrRange};
use zeroize::Zeroizing;

use crate::auth::DEFAULT_UI_SECRET_ACCOUNT;
use crate::ui::qr::{QrError, encode_qr_matrix, render_qr_unicode};

/// Default macOS LaunchServices opener binary (`/usr/bin/open`).
pub const DEFAULT_MACOS_OPEN_BIN: &str = "/usr/bin/open";

#[derive(Debug, Error)]
pub enum ConsoleCliError {
    #[error("unable to resolve state directory: {0}")]
    StateDir(String),

    #[error("keychain error accessing '{DEFAULT_UI_SECRET_ACCOUNT}': {0}")]
    Keychain(#[from] KeychainError),

    #[error("QR encoding failed: {0}")]
    Qr(#[from] QrError),

    #[error("failed to launch TSFConsole.app via `tsf-console://pair` ({0}); install TSFConsole.app or run `tsf console pair --qr` to pair iPhone/iPad via Camera")]
    Launch(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Args)]
pub struct ConsoleArgs {
    #[command(subcommand)]
    pub command: ConsoleCommands,
}

#[derive(Debug, Subcommand)]
pub enum ConsoleCommands {
    /// Pair TSFConsole (native macOS / iOS / iPadOS Operator console) with `:7334`.
    Pair(ConsolePairArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ConsolePairArgs {
    /// Render a terminal Unicode QR code for iPhone/iPad Camera pairing instead of invoking LaunchServices.
    #[arg(long)]
    pub qr: bool,

    /// Explicit LAN/WireGuard IPv4 or host override (defaults to auto-detected `192.168.101.0/24` LAN IP).
    #[arg(long)]
    pub lan_host: Option<String>,

    /// Explicit `:7334` Operator console API port override (defaults to `host.toml` `[ingress].ui_bind` port or `7334`).
    #[arg(long)]
    pub port: Option<u16>,

    /// Override host state directory (defaults to `~/Library/Application Support/tsf`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Override URL-scheme launcher executable (defaults to `/usr/bin/open`).
    #[arg(long, hide = true)]
    pub opener: Option<PathBuf>,
}

/// Injectable seam for opening custom `tsf-console://` URL schemes via LaunchServices.
pub trait UrlSchemeOpener: Send + Sync {
    fn open_url(&self, url: &str) -> Result<(), std::io::Error>;
}

/// Production macOS `/usr/bin/open` URL-scheme launcher.
pub struct CommandUrlSchemeOpener {
    program: PathBuf,
}

impl CommandUrlSchemeOpener {
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
        }
    }
}

impl UrlSchemeOpener for CommandUrlSchemeOpener {
    fn open_url(&self, url: &str) -> Result<(), std::io::Error> {
        let output = Command::new(&self.program).arg(url).output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let detail = if stderr.is_empty() {
                format!("'{}' exited with {}", self.program.display(), output.status)
            } else {
                format!(
                    "'{}' exited with {}: {}",
                    self.program.display(),
                    output.status,
                    stderr
                )
            };
            return Err(std::io::Error::other(detail));
        }
        Ok(())
    }
}

/// Entrypoint dispatched by `tsf console ...`.
pub fn run_console_command(args: ConsoleArgs) -> Result<(), ConsoleCliError> {
    match args.command {
        ConsoleCommands::Pair(pair_args) => {
            let state_dir = match &pair_args.state_dir {
                Some(d) => d.clone(),
                None => default_state_dir().map_err(|e| ConsoleCliError::StateDir(e.to_string()))?,
            };
            let mut kc = FactoryKeychain::in_dir(&state_dir);
            if let Ok(exe) = std::env::current_exe() {
                kc = kc.with_trusted_bin(exe);
            }
            if !kc.keychain_path().exists() {
                kc.init()?;
            }
            let opener_bin = pair_args
                .opener
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_MACOS_OPEN_BIN));
            let opener: Arc<dyn UrlSchemeOpener> = Arc::new(CommandUrlSchemeOpener::new(opener_bin));
            let mut stdout = std::io::stdout();
            execute_console_pair_with_store(pair_args, &kc, Some(opener), &mut stdout)
        }
    }
}

/// Testable execution core for `tsf console pair [--qr]`.
pub fn execute_console_pair_with_store(
    args: ConsolePairArgs,
    secret_store: &dyn SecretStore,
    opener: Option<Arc<dyn UrlSchemeOpener>>,
    out: &mut dyn Write,
) -> Result<(), ConsoleCliError> {
    let state_dir = match &args.state_dir {
        Some(d) => d.clone(),
        None => default_state_dir().map_err(|e| ConsoleCliError::StateDir(e.to_string()))?,
    };
    fs::create_dir_all(&state_dir)?;
    let _ = fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700));

    let token = load_or_provision_operator_secret(secret_store)?;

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
    let lan_host =
        select_console_lan_host(args.lan_host.as_deref(), ui_bind, &allowlist, &detected_ips);
    let formatted_lan = format_url_host(&lan_host);
    let pair_uri = build_console_pair_uri(&lan_host, port, token.as_str());

    if args.qr {
        let matrix = encode_qr_matrix(pair_uri.as_str())?;
        let qr_art = render_qr_unicode(&matrix);

        writeln!(
            out,
            "TSFConsole pairing QR (lan={formatted_lan}:{port}, local=127.0.0.1:{port})"
        )?;
        writeln!(
            out,
            "Scan with iPhone or iPad Camera to pair TSFConsole over home Wi-Fi or WireGuard:\n"
        )?;
        write!(out, "{qr_art}")?;
        out.flush()?;
        return Ok(());
    }

    let opener =
        opener.ok_or_else(|| ConsoleCliError::Launch("no URL scheme opener configured".into()))?;
    if let Err(err) = opener.open_url(pair_uri.as_str()) {
        let encoded_tok = percent_encode_query_component(token.as_str());
        let sanitized = err
            .to_string()
            .replace(token.as_str(), "<redacted>")
            .replace(encoded_tok.as_str(), "<redacted>");
        return Err(ConsoleCliError::Launch(sanitized));
    }

    writeln!(
        out,
        "Opened TSFConsole pairing deep link (lan={formatted_lan}:{port}, local=127.0.0.1:{port})"
    )?;
    out.flush()?;
    Ok(())
}

/// Build the canonical `tsf-console://pair?lan=<lan_ip>:<port>&local=127.0.0.1:<port>&token=<percent_encoded_secret>` URI.
pub fn build_console_pair_uri(lan_host: &str, port: u16, raw_secret: &str) -> Zeroizing<String> {
    let encoded_token = percent_encode_query_component(raw_secret);
    Zeroizing::new(format!(
        "tsf-console://pair?lan={}:{port}&local=127.0.0.1:{port}&token={}",
        format_url_host(lan_host),
        encoded_token.as_str()
    ))
}

/// Percent-encode a query parameter value according to RFC 3986 §2.3 unreserved characters.
pub fn percent_encode_query_component(raw: &str) -> Zeroizing<String> {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    Zeroizing::new(out)
}

/// Choose the optimal LAN host/IP for `tsf console pair`, prioritizing:
/// 1. Explicit `--lan-host` CLI override,
/// 2. Non-wildcard non-loopback `ui_bind` IP in `host.toml` within `ui_allowed_cidrs`,
/// 3. Active home LAN interface IP (`192.168.101.0/24`, e.g. `192.168.101.201`) within `ui_allowed_cidrs`,
/// 4. Active WireGuard interface IP (`192.168.3.0/24`) within `ui_allowed_cidrs`,
/// 5. Any other active non-loopback IPv4 within `ui_allowed_cidrs`,
/// 6. `"127.0.0.1"` fallback.
pub fn select_console_lan_host(
    explicit_lan_host: Option<&str>,
    ui_bind: &str,
    allowed_cidrs: &CidrAllowlist,
    detected_ipv4s: &[Ipv4Addr],
) -> String {
    if let Some(h) = explicit_lan_host.map(str::trim).filter(|s| !s.is_empty()) {
        return strip_host_port(h);
    }

    if let Ok(sock) = ui_bind.parse::<SocketAddr>() {
        let ip = sock.ip();
        if !ip.is_unspecified() && !ip.is_loopback() && allowed_cidrs.contains(ip) {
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

    let wg_cidr = CidrRange::parse("192.168.3.0/24").expect("valid WireGuard CIDR");
    for &ip in detected_ipv4s {
        let addr = IpAddr::V4(ip);
        if wg_cidr.contains(addr) && allowed_cidrs.contains(addr) {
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

fn load_or_provision_operator_secret(
    secret_store: &dyn SecretStore,
) -> Result<Zeroizing<String>, ConsoleCliError> {
    match secret_store.read_secret(DEFAULT_UI_SECRET_ACCOUNT) {
        Ok(raw) => {
            let trimmed = Zeroizing::new(
                String::from_utf8_lossy(raw.as_slice())
                    .trim()
                    .to_string(),
            );
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
        Err(KeychainError::NotFound(_)) => {}
        Err(other) => return Err(ConsoleCliError::Keychain(other)),
    }

    let generated = random_hex(32)?;
    secret_store.set_secret(DEFAULT_UI_SECRET_ACCOUNT, generated.as_bytes())?;
    Ok(generated)
}

fn parse_bind_port(ui_bind: &str) -> Option<u16> {
    if let Ok(sock) = ui_bind.parse::<SocketAddr>() {
        return Some(sock.port());
    }
    ui_bind
        .rsplit_once(':')
        .and_then(|(_, p)| p.trim().parse::<u16>().ok())
}

fn strip_host_port(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return sock.ip().to_string();
    }
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']'))
        && inner.parse::<std::net::Ipv6Addr>().is_ok()
    {
        return inner.to_string();
    }
    if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        return trimmed.to_string();
    }
    if let Some((host_part, port_part)) = trimmed.rsplit_once(':')
        && !host_part.is_empty()
        && !host_part.contains(':')
        && port_part.parse::<u16>().is_ok()
    {
        return host_part.to_string();
    }
    trimmed.to_string()
}

fn format_url_host(host: &str) -> String {
    let clean = strip_host_port(host);
    if clean.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{clean}]")
    } else {
        clean
    }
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
