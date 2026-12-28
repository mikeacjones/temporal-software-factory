//! Host readiness checks for `tsf doctor` (Keychain partition-list read test, `softnet` root SUID,
//! `statvfs` `80 GiB` free-SSD floor, GitHub App JWT/installation health, `gh auth status`,
//! and factory `agy` credentials).

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream as StdTcpStream, ToSocketAddrs as _};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tsf_policy::config::{
    CapacityHostConfig, GitHubHostConfig, HostConfig, IngressHostConfig, ObservabilityHostConfig,
    ProjectEntry, ProjectTestFlightConfig, ProjectsConfig, RepoConfig, SigningHostConfig,
    TemporalHostConfig,
};
use tsf_policy::console_contracts::ACTIVE_ROUTING_POLICY_VERSION;
use tsf_policy::webhook::CidrAllowlist;

use crate::app_store_connect::{
    ASC_JWT_DEFAULT_TTL_SECS, AppStoreConnectClient, asc_keychain_account,
    load_asc_key_from_store, mint_asc_jwt,
};
use crate::crypto::sha256_hex;
use crate::gh_rulesets::RepoProtectionReport;
use crate::github::GitHubAppClient;
use crate::keychain::{FactoryKeychain, SecretStore};
use crate::tart_runner::DEFAULT_TART_BASE_IMAGE;

pub const DEFAULT_SOFTNET_PATH: &str = "/opt/homebrew/opt/softnet/bin/softnet";
pub const DEFAULT_TART_BIN: &str = "/opt/homebrew/bin/tart";
pub const DEFAULT_GH_BIN: &str = "/opt/homebrew/bin/gh";
pub const DEFAULT_SECURITY_BIN: &str = "/usr/bin/security";
pub const DEFAULT_SSD_FLOOR_GIB: u64 = 80;
/// Default SWAG webhook URL for `tsf doctor --verify-live` when neither `--swag-webhook-url`
/// nor `host.toml` `[ingress].webhook_url` is configured (empty = skip live SWAG probe).
pub const DEFAULT_SWAG_WEBHOOK_URL: &str = "";
pub const DEFAULT_TEMPORAL_ADDR: &str = "127.0.0.1:7333";
pub const GIB_BYTES: u64 = 1024 * 1024 * 1024;

pub use tsf_policy::console_contracts_v2::{CheckStatus, HostCheckResult};

/// Unified host readiness summary consumed identically by `tsf doctor` (`doctor_host.rs`)
/// and Clean-Host Bootstrap (`bootstrap_ops.rs`) (#15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostReadinessSummary {
    pub temporal_ok: bool,
    pub keychain_ok: bool,
    pub infrastructure_ready: bool,
    pub agent_providers_ready: bool,
    pub active_providers: Vec<String>,
}

/// Return `true` iff `check_name` belongs to an optional/active CLI agent provider rather than
/// core factory infrastructure.
pub fn is_agent_provider_check_name(check_name: &str) -> bool {
    let lower = check_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "agy_credentials" | "codex_credentials" | "codex_quota_live"
    ) || lower.starts_with("agy_")
        || lower.starts_with("codex_")
        || lower.contains("claude")
}

/// Single shared readiness predicate consumed by BOTH `bootstrap_ops.rs` and `doctor_host.rs` (#15).
///
/// - `temporal_ok`: `temporal_grpc_endpoint` (or legacy `temporal_endpoint`) == `CheckStatus::Pass`.
/// - `keychain_ok`: `keychain_read` == `CheckStatus::Pass` (requires real headless unlock/read,
///   NEVER satisfied by mere `tsf.keychain-db` file existence!).
/// - `active_providers`: active routing providers (`agy`, `codex`) whose credential check passed.
/// - `agent_providers_ready`: `!active_providers.is_empty()`.
/// - `infrastructure_ready`: `temporal_ok && keychain_ok` and zero `CheckStatus::Fail` outcomes
///   across all non-provider infrastructure checks (100% independent of `agent_providers_ready`).
pub fn evaluate_host_readiness_summary(checks: &[HostCheckResult]) -> HostReadinessSummary {
    let temporal_ok = checks.iter().any(|c| {
        matches!(
            c.name.as_str(),
            "temporal_grpc_endpoint" | "temporal_endpoint"
        ) && c.status == CheckStatus::Pass
    });
    let keychain_ok = checks
        .iter()
        .any(|c| c.name == "keychain_read" && c.status == CheckStatus::Pass);

    let mut active_providers = Vec::new();
    if checks
        .iter()
        .any(|c| c.name == "agy_credentials" && c.status == CheckStatus::Pass)
    {
        active_providers.push("agy".to_string());
    }
    if checks
        .iter()
        .any(|c| c.name == "claude_credentials" && c.status == CheckStatus::Pass)
    {
        active_providers.push("claude".to_string());
    }
    if checks
        .iter()
        .any(|c| c.name == "codex_credentials" && c.status == CheckStatus::Pass)
    {
        active_providers.push("codex".to_string());
    }
    let agent_providers_ready = !active_providers.is_empty();

    // Round-5 #13: Whenever `ingress_health` or `host_toml` is present in `checks`, require
    // explicit `CheckStatus::Pass` (NEVER allowing `Skip` or `Warn` on an unbootstrapped host
    // without `host.toml` to falsely report `infrastructure_ready = true`!).
    let ingress_ok = checks
        .iter()
        .filter(|c| c.name == "ingress_health")
        .all(|c| c.status == CheckStatus::Pass);
    let host_toml_ok = checks
        .iter()
        .filter(|c| c.name == "host_toml")
        .all(|c| c.status == CheckStatus::Pass);
    let no_infra_failures = checks
        .iter()
        .filter(|c| !is_agent_provider_check_name(&c.name))
        .all(|c| c.status != CheckStatus::Fail);
    let infrastructure_ready =
        temporal_ok && keychain_ok && ingress_ok && host_toml_ok && no_infra_failures;

    HostReadinessSummary {
        temporal_ok,
        keychain_ok,
        infrastructure_ready,
        agent_providers_ready,
        active_providers,
    }
}

/// Default Keychain account name probed when `host.toml` is not yet configured.
const DEFAULT_SSH_SIGNING_ACCOUNT_NAME: &str = "tsf-git-ssh-signing";

fn parse_bind_port_sync(bind: &str) -> Option<u16> {
    let trimmed = bind.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return (sock.port() != 0).then_some(sock.port());
    }
    let (_, port_str) = trimmed.rsplit_once(':')?;
    let port: u16 = port_str.trim().parse().ok()?;
    (port != 0).then_some(port)
}

fn tcp_reachable_sync(addr_str: &str, timeout: Duration) -> bool {
    let Ok(addrs) = addr_str.to_socket_addrs() else {
        return false;
    };
    for addr in addrs {
        if StdTcpStream::connect_timeout(&addr, timeout).is_ok() {
            return true;
        }
    }
    false
}

#[derive(Debug)]
struct SyncLoopbackHealthProbeVerifier;

impl rustls::client::danger::ServerCertVerifier for SyncLoopbackHealthProbeVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Synchronously probe `https://127.0.0.1:<port>/ui/health` over loopback TLS, requiring an
/// actual `HTTP/1.x 200` status line (matching `doctor_host::probe_local_ingress_health_port`,
/// Round-7 P2 #7).
pub fn probe_local_ingress_health_port_sync(port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(tcp) = StdTcpStream::connect_timeout(&addr, timeout) else {
        return false;
    };
    let io_timeout = timeout.max(Duration::from_millis(500));
    let _ = tcp.set_read_timeout(Some(io_timeout));
    let _ = tcp.set_write_timeout(Some(io_timeout));

    let Ok(builder) = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions() else {
        return false;
    };
    let tls_cfg = builder
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SyncLoopbackHealthProbeVerifier))
        .with_no_client_auth();
    let Ok(server_name) = rustls_pki_types::ServerName::try_from("127.0.0.1".to_string()) else {
        return false;
    };
    let Ok(conn) = rustls::ClientConnection::new(Arc::new(tls_cfg), server_name) else {
        return false;
    };
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let req = format!(
        "GET /ui/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    if tls.write_all(req.as_bytes()).is_err() || tls.flush().is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    let Ok(n) = tls.read(&mut buf) else {
        return false;
    };
    if n == 0 {
        return false;
    }
    let head = String::from_utf8_lossy(&buf[..n]);
    head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")
}

/// Canonical default SSH signing Keychain account matching `tsf-bin/src/auth.rs` & `bootstrap_ops.rs`.
pub const DEFAULT_SSH_SIGNING_KEYCHAIN_ACCOUNT: &str = "github-ssh-signing-ed25519";

/// Resolve the single authoritative `temporal.toml` file path with identical precedence across
/// `tsf doctor` (`doctor_host.rs`), B5 (`bootstrap_ops.rs`), `temporal.rs`, and MCP
/// `get_host_facts` (`collect_sync_host_readiness_checks`) (Round-8 P2 #7):
/// 1. Explicit `temporal_config_override` (`--temporal-config-path` / test override)
/// 2. `TEMPORAL_CONFIG_FILE` environment variable (when non-empty)
/// 3. `$HOME/.config/temporalio/temporal.toml` (canonical path written by B5 / `tsf auth`)
///
/// Never checks `<state_dir>/temporal.toml` so stray files cannot make MCP readiness diverge from
/// B5 / `tsf doctor`.
pub fn resolve_temporal_config_file_path(
    temporal_config_override: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(p) = temporal_config_override {
        return Some(p.to_path_buf());
    }
    if let Some(env_p) = std::env::var_os("TEMPORAL_CONFIG_FILE")
        && !env_p.is_empty()
    {
        return Some(PathBuf::from(env_p));
    }
    std::env::var_os("HOME").map(|home| {
        PathBuf::from(home)
            .join(".config")
            .join("temporalio")
            .join("temporal.toml")
    })
}

/// Resolve and return an exact absolute `temporal_config_path` string to pin inside a B5
/// `host.install_and_start_services` proposal at creation time (P2 #10), so restarting the helper
/// with a different `TEMPORAL_CONFIG_FILE` environment variable can never redirect an approved write.
pub fn resolve_pinned_temporal_config_path_str(explicit: Option<&str>) -> Result<String, String> {
    let default_path = resolve_temporal_config_file_path(None);
    resolve_pinned_temporal_config_path_str_with_default(explicit, default_path.as_deref())
}

/// Variant of [`resolve_pinned_temporal_config_path_str`] accepting an explicit injected default
/// path so callers and tests need not mutate process-global `TEMPORAL_CONFIG_FILE` (P2 #5).
pub fn resolve_pinned_temporal_config_path_str_with_default(
    explicit: Option<&str>,
    default_path: Option<&Path>,
) -> Result<String, String> {
    let resolved = match explicit.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => PathBuf::from(p),
        None => default_path.map(Path::to_path_buf).ok_or_else(|| {
            "HOME / TEMPORAL_CONFIG_FILE unavailable to resolve temporal_config_path".to_string()
        })?,
    };
    let abs = if resolved.is_absolute() {
        resolved
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to resolve current directory for temporal_config_path: {e}"))?
            .join(resolved)
    };
    abs.to_str()
        .map(str::to_string)
        .ok_or_else(|| "resolved temporal_config_path is not valid UTF-8".to_string())
}

/// Resolve the Temporal gRPC endpoint for a specific profile using the canonical single-source-of-truth
/// precedence shared identically across `doctor_host.rs`, `bootstrap_ops.rs`, and `host_checks.rs`
/// (Round-8 P2 #7).
pub fn resolve_temporal_endpoint_for_profile(
    explicit_address: Option<&str>,
    temporal_config_override: Option<&Path>,
    profile: &str,
) -> String {
    if let Some(addr) = explicit_address {
        let trimmed = addr.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    if let Some(path) = resolve_temporal_config_file_path(temporal_config_override)
        && let Ok(raw) = fs::read_to_string(&path)
        && let Ok(table) = toml::from_str::<toml::Table>(&raw)
        && let Some(addr) = table
            .get("profile")
            .and_then(|v| v.as_table())
            .and_then(|profiles| profiles.get(profile))
            .and_then(|v| v.as_table())
            .and_then(|prof| prof.get("address"))
            .and_then(|v| v.as_str())
    {
        let trimmed = addr.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    DEFAULT_TEMPORAL_ADDR.to_string()
}

/// Resolve the Temporal gRPC endpoint from `host_cfg`'s configured profile (defaulting to
/// `"factory"`), using the exact same precedence as `doctor_host.rs` and B5 (`bootstrap_ops.rs`)
/// (Round-8 P2 #7).
pub fn resolve_temporal_profile_endpoint(
    explicit_address: Option<&str>,
    temporal_config_override: Option<&Path>,
    host_cfg: Option<&HostConfig>,
) -> String {
    let profile = host_cfg
        .map(|c| c.temporal.profile.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("factory");
    resolve_temporal_endpoint_for_profile(explicit_address, temporal_config_override, profile)
}

/// Resolve the Temporal gRPC endpoint from `temporal.toml` (`[profile.<profile>].address`)
/// using the canonical precedence shared with `doctor_host.rs` and B5 (`bootstrap_ops.rs`),
/// falling back to `DEFAULT_TEMPORAL_ADDR`.
pub fn resolve_temporal_address_sync(
    _state_dir: Option<&Path>,
    temporal_config_override: Option<&Path>,
    profile: &str,
) -> String {
    resolve_temporal_endpoint_for_profile(None, temporal_config_override, profile)
}

/// Collect synchronous, unprivileged host readiness checks aligned with B5 & `tsf doctor`
/// (`host_toml`, `keychain_read`, `temporal_grpc_endpoint`, `ingress_health` via real
/// `GET /ui/health`, `free_ssd_floor`, `orbstack`, `softnet_suid`, `runs_ledger_integrity`,
/// and optional provider checks) and evaluate them via [`evaluate_host_readiness_summary`]
/// (Round-6 P2 #14, Round-7 P2 #7).
///
/// Guarantees a clean host missing `host.toml`, Factory Keychain, Temporal, local ingress,
/// SSD headroom, OrbStack, or SUID `softnet` ALWAYS reports `infrastructure_ready = false`
/// (never satisfied solely by SQLite integrity).
pub fn collect_sync_host_readiness_checks(
    state_dir: Option<&Path>,
    ledger_ok: bool,
) -> (HostReadinessSummary, Vec<HostCheckResult>) {
    collect_sync_host_readiness_checks_with_options(
        state_dir,
        ledger_ok,
        None,
        Path::new(DEFAULT_SOFTNET_PATH),
    )
}

/// Injectable variant of [`collect_sync_host_readiness_checks`] allowing tests to supply an
/// explicit `temporal.toml` and `softnet` binary path without mutating process-global env vars.
pub fn collect_sync_host_readiness_checks_with_options(
    state_dir: Option<&Path>,
    ledger_ok: bool,
    temporal_config_override: Option<&Path>,
    softnet_path: &Path,
) -> (HostReadinessSummary, Vec<HostCheckResult>) {
    let mut checks = vec![HostCheckResult {
        name: "runs_ledger_integrity".into(),
        status: if ledger_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        detail: if ledger_ok {
            "runs-ledger SQLite integrity ok".into()
        } else {
            "runs-ledger SQLite integrity check failed".into()
        },
    }];

    let host_cfg: Option<HostConfig> = match state_dir {
        Some(sd) => {
            let host_toml = sd.join("host.toml");
            match fs::read_to_string(&host_toml) {
                Ok(raw) => match HostConfig::from_toml_str(&raw) {
                    Ok(cfg) => {
                        checks.push(HostCheckResult {
                            name: "host_toml".into(),
                            status: CheckStatus::Pass,
                            detail: format!("host.toml valid at {}", host_toml.display()),
                        });
                        Some(cfg)
                    }
                    Err(err) => {
                        checks.push(HostCheckResult {
                            name: "host_toml".into(),
                            status: CheckStatus::Fail,
                            detail: format!("host.toml invalid: {err}"),
                        });
                        None
                    }
                },
                Err(_) => {
                    checks.push(HostCheckResult {
                        name: "host_toml".into(),
                        status: CheckStatus::Fail,
                        detail: "host.toml not configured".into(),
                    });
                    None
                }
            }
        }
        None => {
            checks.push(HostCheckResult {
                name: "host_toml".into(),
                status: CheckStatus::Fail,
                detail: "state_dir not configured; host.toml unavailable".into(),
            });
            None
        }
    };

    let keychain_check = match state_dir {
        Some(sd) => {
            let ssh_account = host_cfg
                .as_ref()
                .map(|c| c.signing.ssh_signing_keychain_account.as_str())
                .unwrap_or(DEFAULT_SSH_SIGNING_ACCOUNT_NAME);
            let kc = FactoryKeychain::in_dir(sd);
            check_keychain_read(&kc, ssh_account)
        }
        None => HostCheckResult {
            name: "keychain_read".into(),
            status: CheckStatus::Fail,
            detail: "state_dir not configured; factory Keychain unavailable".into(),
        },
    };
    checks.push(keychain_check);

    let probe_timeout = Duration::from_millis(250);
    let temporal_profile = host_cfg
        .as_ref()
        .map(|c| c.temporal.profile.as_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("factory");
    let temporal_addr =
        resolve_temporal_profile_endpoint(None, temporal_config_override, host_cfg.as_ref());
    let temporal_ok = tcp_reachable_sync(&temporal_addr, probe_timeout);
    checks.push(HostCheckResult {
        name: "temporal_grpc_endpoint".into(),
        status: if temporal_ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        detail: if temporal_ok {
            format!("Temporal gRPC endpoint {temporal_addr} reachable (profile={temporal_profile})")
        } else {
            format!(
                "Temporal gRPC endpoint {temporal_addr} unreachable (profile={temporal_profile})"
            )
        },
    });

    let ingress_check = match host_cfg.as_ref() {
        None => HostCheckResult {
            name: "ingress_health".into(),
            status: CheckStatus::Fail,
            detail: "host.toml not configured; local ingress health unready".into(),
        },
        Some(cfg) => match parse_bind_port_sync(&cfg.ingress.ui_bind) {
            None => HostCheckResult {
                name: "ingress_health".into(),
                status: CheckStatus::Fail,
                detail: format!(
                    "ingress ui_bind '{}' has no fixed port; local ingress health unverified",
                    cfg.ingress.ui_bind
                ),
            },
            Some(port) => {
                if probe_local_ingress_health_port_sync(port, probe_timeout) {
                    HostCheckResult {
                        name: "ingress_health".into(),
                        status: CheckStatus::Pass,
                        detail: format!("https://127.0.0.1:{port}/ui/health reachable"),
                    }
                } else {
                    HostCheckResult {
                        name: "ingress_health".into(),
                        status: CheckStatus::Fail,
                        detail: format!("https://127.0.0.1:{port}/ui/health unreachable"),
                    }
                }
            }
        },
    };
    checks.push(ingress_check);

    // Round-7 P2 #7: Align sync host readiness with B5 (`free_ssd_floor`, `orbstack`, `softnet_suid`).
    let ssd_floor_gib = host_cfg
        .as_ref()
        .map(|c| u64::from(c.capacity.free_ssd_floor_gib))
        .unwrap_or(DEFAULT_SSD_FLOOR_GIB);
    let ssd_probe_path = state_dir
        .filter(|p| p.exists())
        .unwrap_or_else(|| Path::new("/"));
    checks.push(check_free_ssd_floor(ssd_probe_path, ssd_floor_gib));
    checks.push(check_orbstack_runtime());
    checks.push(check_softnet_suid(softnet_path));

    if let Some(sd) = state_dir {
        let mut agy = check_agy_credentials(sd);
        if agy.status == CheckStatus::Fail && !sd.join("auth").join("agy-runner").exists() {
            agy.status = CheckStatus::Warn;
            agy.detail = format!(
                "optional CLI provider agy not configured yet (0-CLI host): {}",
                agy.detail
            );
        }
        checks.push(agy);

        let mut codex = check_codex_credentials(sd);
        let codex_configured = crate::codex_auth::codex_runner_auth_path(sd).exists()
            || crate::codex_auth::codex_runner_auth_dir(sd).exists();
        if codex.status == CheckStatus::Fail && !codex_configured {
            codex.status = CheckStatus::Warn;
            codex.detail = format!(
                "optional CLI provider codex not configured yet (0-CLI host): {}",
                codex.detail
            );
        }
        checks.push(codex);
    }

    let summary = evaluate_host_readiness_summary(&checks);
    (summary, checks)
}

/// Strictly quote a single POSIX shell argument (`'...'`, escaping embedded `'` as `'\''`)
/// while failing closed on any control characters (NUL, newlines, CR, etc.) (#6).
pub fn shell_single_quote(arg: &str) -> Result<String, String> {
    if arg.chars().any(char::is_control) {
        return Err("shell argument contains forbidden control characters".into());
    }
    let escaped = arg.replace('\'', "'\\''");
    Ok(format!("'{escaped}'"))
}

/// Return `true` iff `path` matches an allowlisted Homebrew/system `softnet` installation path (#6).
///
/// Allowed forms:
/// - `/opt/homebrew/bin/softnet`
/// - `/opt/homebrew/opt/softnet/bin/softnet`
/// - `/usr/local/bin/softnet`
/// - `/usr/local/opt/softnet/bin/softnet`
/// - `/opt/homebrew/Cellar/softnet/<version>/bin/softnet`
/// - `/usr/local/Cellar/softnet/<version>/bin/softnet`
pub fn is_allowlisted_softnet_path(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    if matches!(
        raw,
        "/opt/homebrew/bin/softnet"
            | "/opt/homebrew/opt/softnet/bin/softnet"
            | "/usr/local/bin/softnet"
            | "/usr/local/opt/softnet/bin/softnet"
    ) {
        return true;
    }
    for prefix in [
        "/opt/homebrew/Cellar/softnet/",
        "/usr/local/Cellar/softnet/",
    ] {
        if let Some(rest) = raw.strip_prefix(prefix)
            && let Some((version, tail)) = rest.split_once('/')
            && tail == "bin/softnet"
            && !version.is_empty()
            && version != "."
            && version != ".."
            && version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+'))
        {
            return true;
        }
    }
    false
}

/// Validate that a proposed `softnet` binary path is strictly within the allowlisted Homebrew/system
/// `softnet` locations, and if present on disk, verify its canonical target ALSO resides inside the
/// allowlist with no world-writable parent directories (#6).
pub fn validate_allowlisted_softnet_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with('/')
        || trimmed.chars().any(char::is_control)
        || trimmed.split('/').any(|seg| seg == "..")
    {
        return Err(format!(
            "softnet_path '{raw}' must be a clean absolute path without '..' or control characters"
        ));
    }
    let path = PathBuf::from(trimmed);
    if !is_allowlisted_softnet_path(&path) {
        return Err(format!(
            "softnet_path '{trimmed}' is outside the allowlisted Homebrew softnet locations \
             (/opt/homebrew/bin/softnet, /opt/homebrew/opt/softnet/bin/softnet, /usr/local/bin/softnet, \
             /usr/local/opt/softnet/bin/softnet, or /opt/homebrew|usr/local/Cellar/softnet/<ver>/bin/softnet)"
        ));
    }
    if path.exists() || fs::symlink_metadata(&path).is_ok() {
        let resolved = fs::canonicalize(&path).map_err(|e| {
            format!(
                "softnet_path '{}' could not be canonicalized: {e}",
                path.display()
            )
        })?;
        if !is_allowlisted_softnet_path(&resolved) {
            return Err(format!(
                "softnet_path '{}' resolves to '{}' outside the allowlisted Homebrew softnet locations",
                path.display(),
                resolved.display()
            ));
        }
        let meta = fs::metadata(&resolved).map_err(|e| {
            format!(
                "failed to stat canonical softnet binary '{}': {e}",
                resolved.display()
            )
        })?;
        if !meta.file_type().is_file() {
            return Err(format!(
                "canonical softnet target '{}' is not a regular file",
                resolved.display()
            ));
        }
        // Reject world-writable ancestor directories from the Homebrew prefix down to parent.
        let mut cur = resolved.parent();
        while let Some(dir) = cur {
            if dir == Path::new("/") {
                break;
            }
            let dir_meta = fs::metadata(dir).map_err(|e| {
                format!(
                    "failed to stat softnet parent directory '{}': {e}",
                    dir.display()
                )
            })?;
            if (dir_meta.permissions().mode() & 0o002) != 0 {
                return Err(format!(
                    "refusing softnet target '{}': parent directory '{}' is world-writable",
                    resolved.display(),
                    dir.display()
                ));
            }
            if dir == Path::new("/opt/homebrew") || dir == Path::new("/usr/local") {
                break;
            }
            cur = dir.parent();
        }
        return Ok(resolved);
    }
    Ok(path)
}

/// Pure evaluation of `softnet` ownership & SUID bits:
/// strictly requires `root:wheel` (`st_uid == 0 && st_gid == 0`) AND exact mode `0o4755` (#15).
pub fn evaluate_softnet_permissions(
    uid: u32,
    gid: u32,
    mode: u32,
    resolved_path: &Path,
) -> HostCheckResult {
    let mode_octal = mode & 0o7777;
    if uid == 0 && gid == 0 && mode_octal == 0o4755 {
        HostCheckResult {
            name: "softnet_suid".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "{} owned by root:wheel (uid=0, gid=0) with exact mode {:04o}",
                resolved_path.display(),
                mode_octal
            ),
        }
    } else {
        let resolved_str = resolved_path.to_string_lossy();
        let remediation = match shell_single_quote(&resolved_str) {
            Ok(quoted) => format!(
                "Run: sudo chown root:wheel {quoted} && sudo chmod 4755 {quoted}"
            ),
            Err(_) => {
                "refusing to render sudo command: canonical path contains forbidden control characters"
                    .to_string()
            }
        };
        HostCheckResult {
            name: "softnet_suid".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "{} has uid={} gid={} mode={:04o}; expected root:wheel (uid=0, gid=0) and exact mode 04755. {remediation}",
                resolved_path.display(),
                uid,
                gid,
                mode_octal,
            ),
        }
    }
}

/// Check `softnet` binary canonical target for `root:wheel` (`st_uid == 0 && st_gid == 0`)
/// and exact SUID permission mode (`0o4755`) (#15).
pub fn check_softnet_suid(path: &Path) -> HostCheckResult {
    let resolved = match fs::canonicalize(path) {
        Ok(p) => p,
        Err(err) => {
            return HostCheckResult {
                name: "softnet_suid".into(),
                status: CheckStatus::Fail,
                detail: format!("softnet binary '{}' unavailable: {err}", path.display()),
            };
        }
    };

    match fs::metadata(&resolved) {
        Ok(meta) => evaluate_softnet_permissions(meta.uid(), meta.gid(), meta.mode(), &resolved),
        Err(err) => HostCheckResult {
            name: "softnet_suid".into(),
            status: CheckStatus::Fail,
            detail: format!("failed to stat '{}': {err}", resolved.display()),
        },
    }
}

/// Pure evaluation of `tart list -q` (or `tart list`) output checking for `expected_image`
/// (`tsf-macos-xcode-27.2` by default, Spec §3.1).
pub fn evaluate_tart_image_list(list_stdout: &str, expected_image: &str) -> HostCheckResult {
    let target = expected_image.trim();
    let found = !target.is_empty()
        && list_stdout.lines().any(|line| {
            let trimmed = line.trim();
            trimmed == target
                || trimmed
                    .split_whitespace()
                    .nth(1)
                    .is_some_and(|col| col == target)
        });

    if found {
        HostCheckResult {
            name: "tart_base_image".into(),
            status: CheckStatus::Pass,
            detail: format!("Tart base VM image '{target}' is present locally"),
        }
    } else {
        HostCheckResult {
            name: "tart_base_image".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "Tart base VM image '{target}' not found in `tart list` (expected local VM '{target}')"
            ),
        }
    }
}

/// Probe `tart list -q` to verify the configured macOS base VM image (`tsf-macos-xcode-27.2`) exists locally.
pub fn check_tart_base_image(tart_bin: &Path, expected_image: &str) -> HostCheckResult {
    let output = match Command::new(tart_bin).args(["list", "-q"]).output() {
        Ok(o) => o,
        Err(err) => {
            return HostCheckResult {
                name: "tart_base_image".into(),
                status: CheckStatus::Fail,
                detail: format!("failed to execute '{} list -q': {err}", tart_bin.display()),
            };
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return HostCheckResult {
            name: "tart_base_image".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "'{} list -q' exited with {}: {stderr}",
                tart_bin.display(),
                output.status
            ),
        };
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    evaluate_tart_image_list(&stdout, expected_image)
}

/// Query available unprivileged disk space in bytes at `path` via `libc::statvfs`.
pub fn free_bytes_at(path: &Path) -> Result<u64, std::io::Error> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path contains interior NUL byte",
        )
    })?;

    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }

    let avail_blocks = stat.f_bavail as u64;
    let frag_size = stat.f_frsize as u64;
    Ok(avail_blocks.saturating_mul(frag_size))
}

/// Pure evaluation of available disk space against the `free_ssd_floor_gib` floor (default `80 GiB`).
pub fn evaluate_ssd_floor(avail_bytes: u64, floor_gib: u64) -> HostCheckResult {
    let floor_bytes = floor_gib.saturating_mul(GIB_BYTES);
    let avail_gib = avail_bytes as f64 / (GIB_BYTES as f64);

    if avail_bytes >= floor_bytes {
        HostCheckResult {
            name: "free_ssd_floor".into(),
            status: CheckStatus::Pass,
            detail: format!("{avail_gib:.1} GiB free (floor: {floor_gib} GiB)"),
        }
    } else {
        HostCheckResult {
            name: "free_ssd_floor".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "{avail_gib:.1} GiB free is below required {floor_gib} GiB floor (DiskFloorRefused)"
            ),
        }
    }
}

/// Check free SSD space at `path` against `floor_gib` using `statvfs`.
pub fn check_free_ssd_floor(path: &Path, floor_gib: u64) -> HostCheckResult {
    match free_bytes_at(path) {
        Ok(avail) => evaluate_ssd_floor(avail, floor_gib),
        Err(err) => HostCheckResult {
            name: "free_ssd_floor".into(),
            status: CheckStatus::Fail,
            detail: format!("statvfs('{}') failed: {err}", path.display()),
        },
    }
}

/// Verify `tsf.keychain-db` (`0600`), `keychain.pass` (`0400`), and headless partition-list read
/// of `account` with `SecKeychainSetUserInteractionAllowed(0)`.
pub fn check_keychain_read(kc: &FactoryKeychain, account: &str) -> HostCheckResult {
    let kc_meta = match fs::metadata(kc.keychain_path()) {
        Ok(m) => m,
        Err(err) => {
            return HostCheckResult {
                name: "keychain_read".into(),
                status: CheckStatus::Fail,
                detail: format!(
                    "factory Keychain '{}' missing: {err}",
                    kc.keychain_path().display()
                ),
            };
        }
    };
    let kc_mode = kc_meta.permissions().mode() & 0o777;
    if kc_mode != 0o600 {
        return HostCheckResult {
            name: "keychain_read".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "factory Keychain '{}' mode is {:04o}; expected 0600",
                kc.keychain_path().display(),
                kc_mode
            ),
        };
    }

    let pass_meta = match fs::metadata(kc.pass_path()) {
        Ok(m) => m,
        Err(err) => {
            return HostCheckResult {
                name: "keychain_read".into(),
                status: CheckStatus::Fail,
                detail: format!(
                    "keychain unlock key '{}' missing: {err}",
                    kc.pass_path().display()
                ),
            };
        }
    };
    let pass_mode = pass_meta.permissions().mode() & 0o777;
    if pass_mode != 0o400 {
        return HostCheckResult {
            name: "keychain_read".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "keychain unlock key '{}' mode is {:04o}; expected 0400",
                kc.pass_path().display(),
                pass_mode
            ),
        };
    }

    match kc.read_generic_password(account) {
        Ok(bytes) if !bytes.is_empty() => HostCheckResult {
            name: "keychain_read".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "headlessly unlocked '{}' (0600) and read account '{account}' ({} bytes) with UI disabled",
                kc.keychain_path().display(),
                bytes.len()
            ),
        },
        Ok(_) => HostCheckResult {
            name: "keychain_read".into(),
            status: CheckStatus::Fail,
            detail: format!("keychain account '{account}' exists but is empty"),
        },
        Err(err) => HostCheckResult {
            name: "keychain_read".into(),
            status: CheckStatus::Fail,
            detail: format!("headless read of '{account}' failed: {err}"),
        },
    }
}

/// Verify that `CLAUDE_CODE_OAUTH_TOKEN` (`claude-code-oauth-token`) is stored and headlessly
/// readable in `tsf.keychain-db` for `NeonClaudeOpus56MediumV3` (`claude-opus-5-6` `medium`).
/// Emits `Warn` (non-blocking) on hosts that have not imported Claude credentials yet.
pub fn check_claude_credentials(kc: &FactoryKeychain) -> HostCheckResult {
    let account = crate::stage_home::CLAUDE_OAUTH_KEYCHAIN_ACCOUNT;
    if !kc.keychain_path().exists() {
        return HostCheckResult {
            name: "claude_credentials".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "factory Keychain '{}' missing; run `tsf auth bootstrap --import-claude-token` to enable Claude",
                kc.keychain_path().display()
            ),
        };
    }
    match kc.read_generic_password(account) {
        Ok(bytes) if !bytes.is_empty() => HostCheckResult {
            name: "claude_credentials".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "factory Claude OAuth token present in '{}' (account '{account}', {} bytes)",
                kc.keychain_path().display(),
                bytes.len()
            ),
        },
        Ok(_) => HostCheckResult {
            name: "claude_credentials".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "keychain account '{account}' is empty; run `tsf auth bootstrap --import-claude-token`"
            ),
        },
        Err(err) => HostCheckResult {
            name: "claude_credentials".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "optional CLI provider claude not configured in factory Keychain (account '{account}'): {err}"
            ),
        },
    }
}

/// Verify GitHub App RS256 JWT authentication, installation presence, and token minting for `owner`.
pub async fn check_github_app_health(
    client: &GitHubAppClient,
    owner: &str,
    now_secs: u64,
) -> HostCheckResult {
    let name = format!("github_app:{owner}");
    match client.verify_app_health(owner, now_secs).await {
        Ok(info) => HostCheckResult {
            name,
            status: CheckStatus::Pass,
            detail: format!(
                "app '{}' (id={}, installation={}) authenticated and minted token (expires_at={})",
                info.app_slug, info.app_id, info.installation_id, info.token_expires_at_secs
            ),
        },
        Err(err) => HostCheckResult {
            name,
            status: CheckStatus::Fail,
            detail: format!("GitHub App health check failed for '{owner}': {err}"),
        },
    }
}

/// Verify operator `gh` CLI authentication status (`gh auth status`).
pub fn check_gh_auth_status(gh_bin: &Path) -> HostCheckResult {
    let output = match Command::new(gh_bin).args(["auth", "status"]).output() {
        Ok(out) => out,
        Err(err) => {
            return HostCheckResult {
                name: "gh_auth_status".into(),
                status: CheckStatus::Fail,
                detail: format!("failed to execute '{}': {err}", gh_bin.display()),
            };
        }
    };

    if output.status.success() {
        let combined = format!(
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let first_line = combined
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("gh auth status succeeded");
        HostCheckResult {
            name: "gh_auth_status".into(),
            status: CheckStatus::Pass,
            detail: first_line.to_string(),
        }
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        HostCheckResult {
            name: "gh_auth_status".into(),
            status: CheckStatus::Fail,
            detail: if stderr.is_empty() {
                format!(
                    "gh auth status exited with status {}",
                    output.status.code().unwrap_or(-1)
                )
            } else {
                stderr
            },
        }
    }
}

/// Verify factory-owned `agy` runner credentials exist under `<state_dir>/auth/agy-runner/` at `0600`.
pub fn check_agy_credentials(state_dir: &Path) -> HostCheckResult {
    let agy_dir = state_dir.join("auth").join("agy-runner");
    let required = ["antigravity-oauth-token", "credential-user-scope"];
    for file in required {
        let path = agy_dir.join(file);
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            Err(_) => {
                return HostCheckResult {
                    name: "agy_credentials".into(),
                    status: CheckStatus::Fail,
                    detail: format!("missing factory agy credential file '{}'", path.display()),
                };
            }
        };
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return HostCheckResult {
                name: "agy_credentials".into(),
                status: CheckStatus::Fail,
                detail: format!(
                    "factory agy credential '{}' mode is {:04o}; expected 0600",
                    path.display(),
                    mode
                ),
            };
        }
    }

    HostCheckResult {
        name: "agy_credentials".into(),
        status: CheckStatus::Pass,
        detail: format!(
            "factory agy credentials present (0600) in '{}'",
            agy_dir.display()
        ),
    }
}

/// Verify factory-owned `codex` runner credentials exist under `<state_dir>/auth/codex-runner/auth.json`
/// at `0600` with valid non-empty access and refresh tokens (`#100`). Never logs token values.
pub fn check_codex_credentials(state_dir: &Path) -> HostCheckResult {
    let auth_path = crate::codex_auth::codex_runner_auth_path(state_dir);
    let meta = match fs::metadata(&auth_path) {
        Ok(m) => m,
        Err(_) => {
            return HostCheckResult {
                name: "codex_credentials".into(),
                status: CheckStatus::Fail,
                detail: format!(
                    "missing factory codex credential file '{}' (run `tsf auth bootstrap --login-codex`)",
                    auth_path.display()
                ),
            };
        }
    };
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o600 {
        return HostCheckResult {
            name: "codex_credentials".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "factory codex credential '{}' mode is {:04o}; expected 0600",
                auth_path.display(),
                mode
            ),
        };
    }

    match crate::codex_auth::inspect_codex_auth_summary(state_dir) {
        Ok(summary) => {
            if !summary.has_access_token || !summary.has_refresh_token {
                return HostCheckResult {
                    name: "codex_credentials".into(),
                    status: CheckStatus::Fail,
                    detail: format!(
                        "factory codex credentials in '{}' missing access_token or refresh_token (run `tsf auth bootstrap --login-codex`)",
                        auth_path.display()
                    ),
                };
            }
            let now_secs = crate::time::current_unix_secs();
            let expiry_note = match summary.access_token_exp_secs {
                Some(exp) if exp > now_secs => {
                    let hours = (exp - now_secs) / 3600;
                    format!("access_token valid (~{hours}h remaining)")
                }
                Some(_) => "access_token expired (will auto-refresh via refresh_token)".into(),
                None => "access_token present".into(),
            };
            let mode_str = summary.auth_mode.as_deref().unwrap_or("unknown");
            HostCheckResult {
                name: "codex_credentials".into(),
                status: CheckStatus::Pass,
                detail: format!(
                    "factory codex credentials present (0600, mode={mode_str}, {expiry_note}) in '{}'",
                    crate::codex_auth::codex_runner_auth_dir(state_dir).display()
                ),
            }
        }
        Err(err) => HostCheckResult {
            name: "codex_credentials".into(),
            status: CheckStatus::Fail,
            detail: format!("invalid factory codex credentials: {err}"),
        },
    }
}

/// Live probe of factory Codex ChatGPT quota endpoint (`/backend-api/wham/usage`, `#100`).
pub async fn check_codex_quota_live(state_dir: &Path) -> HostCheckResult {
    let Ok(ledger) = crate::ledger::RunsLedger::open_in_memory() else {
        return HostCheckResult {
            name: "codex_quota_live".into(),
            status: CheckStatus::Fail,
            detail: "failed to open in-memory ledger for codex quota probe".into(),
        };
    };
    let ledger = std::sync::Arc::new(std::sync::Mutex::new(ledger));
    let now_ms = crate::time::current_unix_secs().saturating_mul(1_000);
    match crate::codex_auth::preflight_codex_quota(state_dir, None, &ledger, now_ms).await {
        Ok(Some(snapshot)) => {
            let pct = snapshot
                .remaining_fraction
                .map(|f| format!("{:.0}%", f * 100.0))
                .unwrap_or_else(|| "unknown".into());
            HostCheckResult {
                name: "codex_quota_live".into(),
                status: CheckStatus::Pass,
                detail: format!(
                    "codex:chatgpt quota readable ({pct} remaining, resets_at_ms={:?})",
                    snapshot.resets_at_ms
                ),
            }
        }
        Ok(None) => HostCheckResult {
            name: "codex_quota_live".into(),
            status: CheckStatus::Fail,
            detail: "codex /backend-api/wham/usage probe returned no quota snapshot".into(),
        },
        Err(err) => HostCheckResult {
            name: "codex_quota_live".into(),
            status: CheckStatus::Fail,
            detail: format!("codex /backend-api/wham/usage probe failed: {err}"),
        },
    }
}

/// Probe live SWAG HTTPS reachability against `webhook_url` (Spec §3.1, §3.2 Stage 3/8):
/// 1. `GET <origin>/` must return HTTP `404` (non-webhook paths rejected).
/// 2. Unsigned `POST <webhook_url>` must return HTTP `401` (SWAG forwards POST to `:7335`,
///    and `:7335` rejects missing HMAC signature before JSON parsing).
pub async fn check_swag_webhook_reachability(
    webhook_url: &str,
    timeout: Duration,
) -> HostCheckResult {
    let client = match reqwest::Client::builder()
        .user_agent("tsf-doctor/0.1")
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            return HostCheckResult {
                name: "swag_webhook_reachability".into(),
                status: CheckStatus::Fail,
                detail: format!("failed to build HTTP client for SWAG probe: {err}"),
            };
        }
    };

    let Some(root_url) = derive_origin_root_url(webhook_url) else {
        return HostCheckResult {
            name: "swag_webhook_reachability".into(),
            status: CheckStatus::Fail,
            detail: format!("invalid webhook URL '{webhook_url}' (expected http(s)://host/path)"),
        };
    };

    let get_resp = match client.get(&root_url).send().await {
        Ok(r) => r,
        Err(err) => {
            return HostCheckResult {
                name: "swag_webhook_reachability".into(),
                status: CheckStatus::Fail,
                detail: format!("GET {root_url} failed: {err}"),
            };
        }
    };
    let get_status = get_resp.status().as_u16();
    if get_status != 404 {
        return HostCheckResult {
            name: "swag_webhook_reachability".into(),
            status: CheckStatus::Fail,
            detail: format!("GET {root_url} returned HTTP {get_status}; expected 404"),
        };
    }

    let post_resp = match client
        .post(webhook_url)
        .header("Content-Type", "application/json")
        .header("X-GitHub-Event", "ping")
        .header("X-GitHub-Delivery", "tsf-doctor-probe")
        .body(r#"{"zen":"tsf-doctor-probe"}"#)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            return HostCheckResult {
                name: "swag_webhook_reachability".into(),
                status: CheckStatus::Fail,
                detail: format!("unsigned POST {webhook_url} failed: {err}"),
            };
        }
    };
    let post_status = post_resp.status().as_u16();
    if post_status != 401 {
        return HostCheckResult {
            name: "swag_webhook_reachability".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "unsigned POST {webhook_url} returned HTTP {post_status}; expected 401 (HMAC rejected by :7335)"
            ),
        };
    }

    HostCheckResult {
        name: "swag_webhook_reachability".into(),
        status: CheckStatus::Pass,
        detail: format!(
            "GET {root_url} -> 404 and unsigned POST {webhook_url} -> 401 verified"
        ),
    }
}

fn derive_origin_root_url(webhook_url: &str) -> Option<String> {
    let trimmed = webhook_url.trim();
    let scheme_end = trimmed.find("://")?;
    let after_scheme = &trimmed[scheme_end + 3..];
    if after_scheme.is_empty() {
        return None;
    }
    let authority = after_scheme.split('/').next()?;
    if authority.is_empty() {
        return None;
    }
    Some(format!("{}://{authority}/", &trimmed[..scheme_end]))
}

/// Verify that `temporal.db` exists and has SQLite `PRAGMA journal_mode == wal` (Spec §3.1).
pub fn check_temporal_sqlite_wal(db_path: &Path) -> HostCheckResult {
    if !db_path.exists() {
        return HostCheckResult {
            name: "temporal_db_wal".into(),
            status: CheckStatus::Fail,
            detail: format!("temporal.db missing at '{}'", db_path.display()),
        };
    }

    let conn = match Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(c) => c,
        Err(err) => {
            return HostCheckResult {
                name: "temporal_db_wal".into(),
                status: CheckStatus::Fail,
                detail: format!("failed to open '{}' read-only: {err}", db_path.display()),
            };
        }
    };

    match conn.query_row("PRAGMA journal_mode;", [], |row| row.get::<_, String>(0)) {
        Ok(mode) if mode.eq_ignore_ascii_case("wal") => HostCheckResult {
            name: "temporal_db_wal".into(),
            status: CheckStatus::Pass,
            detail: format!("'{}' journal_mode=wal", db_path.display()),
        },
        Ok(mode) => HostCheckResult {
            name: "temporal_db_wal".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "'{}' journal_mode={mode}; expected wal",
                db_path.display()
            ),
        },
        Err(err) => HostCheckResult {
            name: "temporal_db_wal".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "failed to query PRAGMA journal_mode on '{}': {err}",
                db_path.display()
            ),
        },
    }
}

/// Probe Temporal gRPC TCP reachability (`127.0.0.1:7333` or configured address) (Spec §3.1).
pub async fn check_temporal_endpoint(addr: &str, timeout: Duration) -> HostCheckResult {
    let trimmed = addr.trim();
    let host_port = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed)
        .trim_end_matches('/');

    if host_port.is_empty() {
        return HostCheckResult {
            name: "temporal_grpc_endpoint".into(),
            status: CheckStatus::Fail,
            detail: "Temporal endpoint address is empty".into(),
        };
    }

    match tokio::time::timeout(timeout, TcpStream::connect(host_port)).await {
        Ok(Ok(_stream)) => HostCheckResult {
            name: "temporal_grpc_endpoint".into(),
            status: CheckStatus::Pass,
            detail: format!("Temporal gRPC endpoint '{host_port}' reachable"),
        },
        Ok(Err(err)) => HostCheckResult {
            name: "temporal_grpc_endpoint".into(),
            status: CheckStatus::Fail,
            detail: format!("Temporal gRPC endpoint '{host_port}' unreachable: {err}"),
        },
        Err(_) => HostCheckResult {
            name: "temporal_grpc_endpoint".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "Temporal gRPC endpoint '{host_port}' timed out after {:?}",
                timeout
            ),
        },
    }
}

/// Verify that every configured `public_pages_urls` endpoint responds with HTTP `200 OK`
/// after Step 2 of `Public Release` completes (`#45` AC 3).
pub async fn probe_http_get_200_urls(
    urls: &[String],
    timeout: Duration,
) -> Result<Vec<String>, String> {
    if urls.is_empty() {
        return Ok(Vec::new());
    }
    let client = reqwest::Client::builder()
        .user_agent("tsf-public-release-pages-verifier/0.1")
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|e| format!("failed to construct HTTP client for public_pages_urls probe: {e}"))?;

    let mut verified = Vec::with_capacity(urls.len());
    for raw_url in urls {
        let url = raw_url.trim();
        if url.is_empty() {
            continue;
        }
        let resp = client
            .get(url)
            .send()
            .await
            .map_err(|e| format!("GET {url} failed: {e}"))?;
        let status = resp.status().as_u16();
        if status != 200 {
            return Err(format!("GET {url} returned HTTP {status}; expected 200"));
        }
        verified.push(url.to_string());
    }
    Ok(verified)
}

/// Pure evaluation of `security find-identity -v -p codesigning` output checking that at least
/// one valid identity matches `expected_identity` (e.g. `Apple Distribution`) and `expected_team_id`.
pub fn evaluate_codesign_identity_output(
    stdout: &str,
    expected_identity: &str,
    expected_team_id: &str,
) -> Result<usize, String> {
    evaluate_codesign_identity_output_with_fingerprint(
        stdout,
        expected_identity,
        expected_team_id,
        None,
    )
}

/// Pure evaluation of `security find-identity -v -p codesigning` output checking that at least
/// one valid unexpired identity row matches `expected_identity`, `expected_team_id`, and
/// optionally the exact 40-hex SHA-1 `expected_fingerprint` (case-insensitive) on that SAME row.
pub fn evaluate_codesign_identity_output_with_fingerprint(
    stdout: &str,
    expected_identity: &str,
    expected_team_id: &str,
    expected_fingerprint: Option<&str>,
) -> Result<usize, String> {
    let id_needle = expected_identity.trim();
    let team_needle = expected_team_id.trim();
    if id_needle.is_empty() {
        return Err("configured signing_identity is empty".into());
    }
    let fp_needle = match expected_fingerprint {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.len() != 40 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "expected signing identity_fingerprint '{trimmed}' is not a valid 40-hex SHA-1"
                ));
            }
            Some(trimmed)
        }
        None => None,
    };

    let mut matches = 0usize;
    for line in stdout.lines() {
        let trimmed = line.trim();
        let Some(first_quote) = trimmed.find('"') else {
            continue;
        };
        let Some(last_quote) = trimmed.rfind('"') else {
            continue;
        };
        if last_quote <= first_quote {
            continue;
        }
        let upper = trimmed.to_ascii_uppercase();
        if upper.contains("CSSMERR_TP_CERT_EXPIRED")
            || upper.contains("CSSMERR_TP_CERT_REVOKED")
            || upper.contains("(REVOKED)")
            || upper.contains("(EXPIRED)")
        {
            continue;
        }
        let subject = &trimmed[first_quote + 1..last_quote];
        let id_ok = subject.contains(id_needle);
        let team_ok = team_needle.is_empty() || subject.contains(team_needle);
        let fp_ok = match fp_needle {
            Some(fp) => trimmed[..first_quote]
                .split_whitespace()
                .any(|tok| tok.eq_ignore_ascii_case(fp)),
            None => true,
        };
        if id_ok && team_ok && fp_ok {
            matches += 1;
        }
    }

    if matches > 0 {
        Ok(matches)
    } else if let Some(fp) = fp_needle {
        Err(format!(
            "no valid unexpired codesigning identity row matching '{id_needle}' (team '{team_needle}') and SHA-1 fingerprint '{fp}' found"
        ))
    } else {
        Err(format!(
            "no valid unexpired codesigning identity matching '{id_needle}' (team '{team_needle}') found"
        ))
    }
}

/// Verify the App Store Connect `.p8` ES256 key for `project_id` is readable from `store`,
/// parses cleanly as an ECDSA P-256 private key, and mints a short-lived ES256 JWT in memory.
/// Never logs key bytes or minted JWTs.
pub fn check_release_staging_asc_key(
    store: &dyn SecretStore,
    project_id: &str,
    tf: &ProjectTestFlightConfig,
    now_secs: u64,
) -> HostCheckResult {
    let name = format!("release_staging_asc_key:{project_id}");
    let account = tf
        .asc_key_keychain_account
        .clone()
        .unwrap_or_else(|| asc_keychain_account(project_id));

    let key = match load_asc_key_from_store(
        store,
        &account,
        tf.asc_key_id.as_deref(),
        tf.asc_issuer_id.as_deref(),
    ) {
        Ok(k) => k,
        Err(err) => {
            return HostCheckResult {
                name,
                status: CheckStatus::Fail,
                detail: format!(
                    "ASC key account '{account}' unavailable or invalid ({err}); run `tsf auth bootstrap --import-asc-key --project {project_id} ...`"
                ),
            };
        }
    };

    match mint_asc_jwt(
        &key.key_id,
        &key.issuer_id,
        key.private_key_pem.as_bytes(),
        now_secs,
        ASC_JWT_DEFAULT_TTL_SECS,
    ) {
        Ok(_jwt) => HostCheckResult {
            name,
            status: CheckStatus::Pass,
            detail: format!(
                "ASC ES256 key '{account}' (kid='{}') verified in factory Keychain",
                key.key_id
            ),
        },
        Err(err) => HostCheckResult {
            name,
            status: CheckStatus::Fail,
            detail: format!("ASC ES256 JWT mint probe failed for '{account}': {err}"),
        },
    }
}

/// Verify isolated host signing keychain, distribution codesigning identity, and manual
/// provisioning profile configuration for `project_id` (Spec §4.3, §4.6, ADR-0015).
///
/// Allows isolated `sudo -n -u <signing_user>` probes for CLI `tsf doctor`.
/// Unprivileged helper / bootstrap callers MUST use [`check_release_staging_signing_with_policy`]
/// with `allow_sudo_probes = false` (Spec §5.3–§5.4).
pub fn check_release_staging_signing(
    project_id: &str,
    tf: &ProjectTestFlightConfig,
    security_bin: &Path,
) -> HostCheckResult {
    check_release_staging_signing_with_policy(project_id, tf, security_bin, true)
}

/// Verify isolated host signing keychain with an explicit `allow_sudo_probes` policy.
///
/// When `allow_sudo_probes == false` (required for `tsf console helper` and all bootstrap
/// discovery/verification flows per Spec §5.3–§5.4), `/usr/bin/sudo` is NEVER executed.
/// If the Keychain file is readable by the current unprivileged user, `security_bin` is
/// invoked directly without `sudo`; otherwise an explicit `unprivileged_check_required`
/// Maximum age of an operator signing Keychain verification receipt (`24 hours`) (#8).
pub const SIGNING_RECEIPT_MAX_AGE_MS: i64 = 24 * 60 * 60 * 1_000;

/// Maximum tolerated future clock skew on a signing Keychain verification receipt (`60 seconds`) (#8).
pub const SIGNING_RECEIPT_MAX_FUTURE_SKEW_MS: i64 = 60 * 1_000;

/// Deterministic read-only verification receipt written by the operator's guided
/// `sudo -u <signing_user>` Terminal flow so the unprivileged helper can verify an isolated
/// signer-owned Keychain without EVER invoking `sudo`, while binding strictly to the approved
/// payload & `.p12` certificate identity (#8, #11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningKeychainVerificationReceipt {
    pub project_id: String,
    pub keychain_path: String,
    pub signer_user: String,
    #[serde(default)]
    pub signing_identity: Option<String>,
    #[serde(default)]
    pub team_id: Option<String>,
    pub identity_fingerprint: String,
    pub operation_id: String,
    #[serde(default)]
    pub payload_sha256: String,
    #[serde(default)]
    pub p12_sha256: Option<String>,
    pub verified_at_ms: i64,
}

/// Strict freshness and approval-binding expectations enforced when verifying a
/// [`SigningKeychainVerificationReceipt`] (#8).
#[derive(Debug, Clone, Default)]
pub struct SigningReceiptExpectation<'a> {
    pub allowed_operation_ids: Option<&'a [String]>,
    pub expected_payload_sha256: Option<&'a str>,
    pub expected_p12_sha256: Option<&'a str>,
    /// When `true`, `receipt.p12_sha256` MUST be present and match `expected_p12_sha256`
    /// (required whenever `temp_p12_path` is present on the approved request).
    pub require_p12_sha256: bool,
    /// Minimum allowed `verified_at_ms` (e.g., matching approval's `created_at_ms`).
    pub min_verified_at_ms: Option<i64>,
    /// Current wall-clock time in epoch milliseconds (`None` defaults to `current_unix_ms()`).
    pub now_ms: Option<i64>,
    /// Maximum allowed receipt age in milliseconds (`None` defaults to [`SIGNING_RECEIPT_MAX_AGE_MS`]).
    pub max_age_ms: Option<i64>,
}

/// Compute the deterministic receipt path inside `<state_dir>/signing-keychain-receipts/<sha>.json`
/// for `(project_id, keychain_path)` (#11).
pub fn signing_keychain_receipt_path(
    state_dir: &Path,
    project_id: &str,
    keychain_path: &str,
) -> PathBuf {
    let digest = sha256_hex(
        format!("{}\n{}", project_id.trim(), keychain_path.trim()).as_bytes(),
    );
    state_dir
        .join("signing-keychain-receipts")
        .join(format!("{digest}.json"))
}

/// Read and strictly validate an operator-produced [`SigningKeychainVerificationReceipt`]
/// without following symlinks (`O_NOFOLLOW` + regular-file check), enforcing freshness and
/// optional payload / `.p12` certificate identity binding (#8, #11).
pub fn load_and_verify_signing_keychain_receipt(
    state_dir: &Path,
    project_id: &str,
    tf: &ProjectTestFlightConfig,
    allowed_operation_ids: Option<&[String]>,
) -> Result<Option<SigningKeychainVerificationReceipt>, String> {
    load_and_verify_signing_keychain_receipt_with_expectation(
        state_dir,
        project_id,
        tf,
        &SigningReceiptExpectation {
            allowed_operation_ids,
            ..Default::default()
        },
    )
}

/// Strict receipt loader/verifier enforcing bounded freshness (`<= 24h`, `>= min_verified_at_ms`,
/// `<= now_ms + 60s`), `operation_id` allowlist, `payload_sha256`, and `p12_sha256` (#8).
pub fn load_and_verify_signing_keychain_receipt_with_expectation(
    state_dir: &Path,
    project_id: &str,
    tf: &ProjectTestFlightConfig,
    expectation: &SigningReceiptExpectation<'_>,
) -> Result<Option<SigningKeychainVerificationReceipt>, String> {
    let Some(kc_path) = tf
        .signing_keychain_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    let receipts_dir = state_dir.join("signing-keychain-receipts");
    match fs::symlink_metadata(&receipts_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(format!(
                    "signing-keychain-receipts path '{}' is not a real directory",
                    receipts_dir.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("inspect signing-keychain-receipts dir: {e}")),
    }

    let receipt_path = signing_keychain_receipt_path(state_dir, project_id, kc_path);
    let lstat = match fs::symlink_metadata(&receipt_path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("lstat signing receipt: {e}")),
    };
    if lstat.file_type().is_symlink() || !lstat.file_type().is_file() {
        return Err(format!(
            "signing verification receipt '{}' must be a regular non-symlink file",
            receipt_path.display()
        ));
    }
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&receipt_path)
        .map_err(|e| format!("open signing verification receipt: {e}"))?;
    let fstat = f
        .metadata()
        .map_err(|e| format!("fstat signing verification receipt: {e}"))?;
    if !fstat.file_type().is_file()
        || fstat.dev() != lstat.dev()
        || fstat.ino() != lstat.ino()
    {
        return Err("signing verification receipt changed identity or is not a regular file".into());
    }
    let mut raw = Vec::new();
    let mut limited = Read::take(&mut f, 16_385);
    limited
        .read_to_end(&mut raw)
        .map_err(|e| format!("read signing verification receipt: {e}"))?;
    if raw.len() > 16_384 {
        return Err("signing verification receipt exceeds 16 KiB limit".into());
    }
    let receipt: SigningKeychainVerificationReceipt = serde_json::from_slice(&raw)
        .map_err(|e| format!("parse signing verification receipt JSON: {e}"))?;

    if receipt.project_id.trim() != project_id.trim() {
        return Err(format!(
            "signing receipt project_id '{}' does not match expected '{}'",
            receipt.project_id, project_id
        ));
    }
    if receipt.keychain_path.trim() != kc_path {
        return Err(format!(
            "signing receipt keychain_path '{}' does not match expected '{kc_path}'",
            receipt.keychain_path
        ));
    }
    if receipt.signer_user.trim() != tf.signing_user.trim() {
        return Err(format!(
            "signing receipt signer_user '{}' does not match expected '{}'",
            receipt.signer_user, tf.signing_user
        ));
    }
    if let Some(ref ident) = receipt.signing_identity
        && !ident.trim().is_empty()
        && ident.trim() != tf.signing_identity.trim()
    {
        return Err(format!(
            "signing receipt signing_identity '{}' does not match expected '{}'",
            ident, tf.signing_identity
        ));
    }
    if let Some(ref tid) = receipt.team_id
        && !tid.trim().is_empty()
        && tid.trim() != tf.team_id.trim()
    {
        return Err(format!(
            "signing receipt team_id '{}' does not match expected '{}'",
            tid, tf.team_id
        ));
    }
    let fp = receipt.identity_fingerprint.trim();
    if fp.len() != 40 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(
            "signing receipt identity_fingerprint must be a 40-hex SHA-1 codesigning identity fingerprint"
                .into(),
        );
    }
    let op_id = receipt.operation_id.trim();
    if op_id.is_empty() {
        return Err("signing receipt operation_id must not be empty".into());
    }
    if receipt.verified_at_ms <= 0 {
        return Err("signing receipt verified_at_ms must be > 0".into());
    }

    // Strict freshness window enforcement (#8):
    // 1. Not in the future beyond 60s skew.
    // 2. Within bounded max age (default 24h).
    // 3. Not older than the matching approval's creation timestamp (`min_verified_at_ms`).
    let now_ms = expectation
        .now_ms
        .unwrap_or_else(crate::time::current_unix_ms);
    let max_age_ms = expectation
        .max_age_ms
        .unwrap_or(SIGNING_RECEIPT_MAX_AGE_MS);
    if receipt.verified_at_ms > now_ms.saturating_add(SIGNING_RECEIPT_MAX_FUTURE_SKEW_MS) {
        return Err(format!(
            "signing receipt verified_at_ms ({}) is too far in the future (now_ms={now_ms}, max_skew_ms={SIGNING_RECEIPT_MAX_FUTURE_SKEW_MS})",
            receipt.verified_at_ms
        ));
    }
    if now_ms.saturating_sub(receipt.verified_at_ms) > max_age_ms {
        return Err(format!(
            "signing receipt is stale (verified_at_ms={}, now_ms={now_ms}, max_age_ms={max_age_ms})",
            receipt.verified_at_ms
        ));
    }
    if let Some(min_ts) = expectation.min_verified_at_ms
        && receipt.verified_at_ms < min_ts
    {
        return Err(format!(
            "signing receipt verified_at_ms ({}) predates the matching approval creation timestamp ({min_ts})",
            receipt.verified_at_ms
        ));
    }

    if let Some(allowed) = expectation.allowed_operation_ids
        && !allowed.iter().any(|a| a.trim() == op_id)
    {
        return Err(format!(
            "signing receipt operation_id '{op_id}' does not match any approved waiting_human operation for this step"
        ));
    }

    // Strict payload_sha256 binding (#8).
    if let Some(expected_payload) = expectation.expected_payload_sha256 {
        let actual_payload = receipt.payload_sha256.trim();
        if actual_payload.is_empty() || !actual_payload.eq_ignore_ascii_case(expected_payload.trim())
        {
            return Err(format!(
                "signing receipt payload_sha256 ('{actual_payload}') does not match approved payload_sha256 ('{}')",
                expected_payload.trim()
            ));
        }
    }

    // Strict p12_sha256 binding (#8).
    let actual_p12 = receipt
        .p12_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(expected_p12) = expectation.expected_p12_sha256 {
        match actual_p12 {
            Some(actual) if actual.eq_ignore_ascii_case(expected_p12.trim()) => {}
            Some(actual) => {
                return Err(format!(
                    "signing receipt p12_sha256 ('{actual}') does not match approved .p12 sha256 ('{}')",
                    expected_p12.trim()
                ));
            }
            None => {
                return Err(
                    "signing receipt is missing required p12_sha256 binding for temp_p12_path"
                        .into(),
                );
            }
        }
    } else if expectation.require_p12_sha256 {
        return Err("signing receipt verification expected p12_sha256 but none was provided".into());
    } else if expectation.expected_payload_sha256.is_some() && actual_p12.is_some() {
        return Err(
            "signing receipt carries a p12_sha256 binding that does not match a non-.p12 approval"
                .into(),
        );
    }

    Ok(Some(receipt))
}

/// warning (or missing-file failure) is returned.
pub fn check_release_staging_signing_with_policy(
    project_id: &str,
    tf: &ProjectTestFlightConfig,
    security_bin: &Path,
    allow_sudo_probes: bool,
) -> HostCheckResult {
    check_release_staging_signing_with_receipt(
        project_id,
        tf,
        security_bin,
        allow_sudo_probes,
        None,
        None,
    )
}

/// Unprivileged-capable release signing Keychain verifier supporting operator-generated
/// verification receipts in `<state_dir>/signing-keychain-receipts/<sha>.json` (#11).
pub fn check_release_staging_signing_with_receipt(
    project_id: &str,
    tf: &ProjectTestFlightConfig,
    security_bin: &Path,
    allow_sudo_probes: bool,
    state_dir: Option<&Path>,
    allowed_operation_ids: Option<&[String]>,
) -> HostCheckResult {
    check_release_staging_signing_with_expectation(
        project_id,
        tf,
        security_bin,
        allow_sudo_probes,
        state_dir,
        &SigningReceiptExpectation {
            allowed_operation_ids,
            ..Default::default()
        },
    )
}

/// Unprivileged-capable release signing Keychain verifier enforcing strict freshness and
/// approval payload/certificate receipt binding (#8, #11).
///
/// When `allow_sudo_probes == false`:
/// - NEVER invokes `sudo`.
/// - Verifies reverse-DNS profile configuration (`tf.profiles` non-empty & valid).
/// - Verifies the Keychain file (when metadata is visible) is a regular non-symlink file without
///   world-writable permissions.
/// - Succeeds iff EITHER unprivileged `security_bin` verifies the Keychain directly (same-user
///   readable keychain) OR a fresh, payload- & certificate-bound matching
///   [`SigningKeychainVerificationReceipt`] exists!
pub fn check_release_staging_signing_with_expectation(
    project_id: &str,
    tf: &ProjectTestFlightConfig,
    security_bin: &Path,
    allow_sudo_probes: bool,
    state_dir: Option<&Path>,
    expectation: &SigningReceiptExpectation<'_>,
) -> HostCheckResult {
    let name = format!("release_staging_signing:{project_id}");

    if tf.profiles.is_empty() {
        return HostCheckResult {
            name,
            status: CheckStatus::Fail,
            detail: format!(
                "project '{project_id}' testflight.profiles is empty; manual signing requires explicit target profiles"
            ),
        };
    }

    let mut args: Vec<String> = vec![
        "find-identity".into(),
        "-v".into(),
        "-p".into(),
        "codesigning".into(),
    ];

    let mut use_signer_sudo = false;
    if let Some(kc_path) = tf
        .signing_keychain_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if kc_path.ends_with("login.keychain-db") || kc_path.ends_with("login.keychain") {
            return HostCheckResult {
                name,
                status: CheckStatus::Fail,
                detail: format!(
                    "refusing operator login Keychain '{kc_path}'; signing_keychain_path must be an isolated signing Keychain (ADR-0015)"
                ),
            };
        }
        let signer_prefix = format!("/Users/{}/", tf.signing_user.trim());
        let is_signer_owned_path = !tf.signing_user.trim().is_empty()
            && kc_path.starts_with(&signer_prefix)
            && security_bin == Path::new("/usr/bin/security");
        if is_signer_owned_path && allow_sudo_probes {
            use_signer_sudo = true;
        } else if !allow_sudo_probes {
            // Round-7 P1 #1: Inspect Keychain file metadata FIRST. If the OS reports
            // `ErrorKind::NotFound`, IMMEDIATELY return `CheckStatus::Fail` unconditionally —
            // NEVER trust a signing receipt or authorize `.p12` shredding when the Keychain file
            // does not exist! Only `PermissionDenied` on an inaccessible signer-owned Keychain may
            // fall back to operator receipt verification.
            match fs::symlink_metadata(kc_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                        return HostCheckResult {
                            name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "isolated signing Keychain '{kc_path}' must be a regular non-symlink file"
                            ),
                        };
                    }
                    let mode = meta.permissions().mode() & 0o777;
                    if (mode & 0o002) != 0 {
                        return HostCheckResult {
                            name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "isolated signing Keychain '{kc_path}' has unsafe world-writable permissions ({mode:04o})"
                            ),
                        };
                    }
                    if let Err(err) = fs::metadata(kc_path)
                        && err.kind() == std::io::ErrorKind::NotFound
                    {
                        return HostCheckResult {
                            name,
                            status: CheckStatus::Fail,
                            detail: format!(
                                "isolated signing Keychain '{kc_path}' does not exist (run scripts/setup-ios-release-staging.sh)"
                            ),
                        };
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return HostCheckResult {
                        name,
                        status: CheckStatus::Fail,
                        detail: format!(
                            "isolated signing Keychain '{kc_path}' does not exist (run scripts/setup-ios-release-staging.sh)"
                        ),
                    };
                }
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    // Parent directory owned by isolated signer user (e.g. /Users/tsf-signer/Library 0700).
                }
                Err(err) => {
                    return HostCheckResult {
                        name,
                        status: CheckStatus::Warn,
                        detail: format!(
                            "unprivileged_check_required: cannot inspect signing Keychain '{kc_path}' without sudo ({err})"
                        ),
                    };
                }
            }

            match fs::File::open(kc_path) {
                Ok(_) => {
                    // Readable by the current unprivileged user; invoke `security_bin` directly without sudo.
                }
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    // Check for a valid operator-written verification receipt before falling back to Warn!
                    if let Some(sd) = state_dir {
                        // Ensure reverse-DNS profile bundle IDs are valid before accepting receipt.
                        let profile_warnings = tf.profile_bundle_id_warnings(project_id);
                        if !profile_warnings.is_empty() {
                            return HostCheckResult {
                                name,
                                status: CheckStatus::Fail,
                                detail: format!(
                                    "signing profile bundle ID validation failed: {}",
                                    profile_warnings.join("; ")
                                ),
                            };
                        }
                        match load_and_verify_signing_keychain_receipt_with_expectation(
                            sd,
                            project_id,
                            tf,
                            expectation,
                        ) {
                            Ok(Some(receipt)) => {
                                return HostCheckResult {
                                    name,
                                    status: CheckStatus::Pass,
                                    detail: format!(
                                        "verified isolated signing Keychain '{kc_path}' for signer '{}' via operator verification receipt (identity_fingerprint={}, operation_id={}, profiles={})",
                                        receipt.signer_user,
                                        receipt.identity_fingerprint,
                                        receipt.operation_id,
                                        tf.profiles.len()
                                    ),
                                };
                            }
                            Ok(None) => {}
                            Err(receipt_err) => {
                                return HostCheckResult {
                                    name,
                                    status: CheckStatus::Warn,
                                    detail: format!(
                                        "unprivileged_check_required: signing verification receipt invalid ({receipt_err}); re-run the guided sudo -u '{}' Terminal command",
                                        tf.signing_user
                                    ),
                                };
                            }
                        }
                    }

                    return HostCheckResult {
                        name,
                        status: CheckStatus::Warn,
                        detail: format!(
                            "unprivileged_check_required: isolated signer Keychain '{kc_path}' (signing_user='{}', profiles={}) is not readable unprivileged without sudo ({err}); run the guided Terminal verification command to write a verification receipt or run CLI `tsf doctor`",
                            tf.signing_user,
                            tf.profiles.len()
                        ),
                    };
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return HostCheckResult {
                        name,
                        status: CheckStatus::Fail,
                        detail: format!(
                            "isolated signing Keychain '{kc_path}' does not exist (run scripts/setup-ios-release-staging.sh)"
                        ),
                    };
                }
                Err(err) => {
                    return HostCheckResult {
                        name,
                        status: CheckStatus::Warn,
                        detail: format!(
                            "unprivileged_check_required: cannot inspect signing Keychain '{kc_path}' without sudo ({err})"
                        ),
                    };
                }
            }
        } else if !Path::new(kc_path).exists() {
            return HostCheckResult {
                name,
                status: CheckStatus::Fail,
                detail: format!(
                    "isolated signing Keychain '{kc_path}' does not exist (run scripts/setup-ios-release-staging.sh)"
                ),
            };
        }
        args.push(kc_path.to_string());
    }

    let output = if allow_sudo_probes && use_signer_sudo {
        let signer_user = tf.signing_user.trim();
        let signer_home = format!("HOME=/Users/{signer_user}");
        let mut sudo_args: Vec<String> = vec![
            "-n".into(),
            "-u".into(),
            signer_user.into(),
            "/usr/bin/env".into(),
            "-i".into(),
            signer_home,
            "PATH=/usr/bin:/bin".into(),
            security_bin.display().to_string(),
        ];
        sudo_args.extend(args.iter().cloned());
        match Command::new("/usr/bin/sudo").args(&sudo_args).output() {
            Ok(o) => o,
            Err(err) => {
                return HostCheckResult {
                    name,
                    status: CheckStatus::Fail,
                    detail: format!(
                        "failed to execute isolated sudo signing check as '{signer_user}': {err}"
                    ),
                };
            }
        }
    } else {
        match Command::new(security_bin).args(&args).output() {
            Ok(o) => o,
            Err(err) => {
                return HostCheckResult {
                    name,
                    status: CheckStatus::Fail,
                    detail: format!(
                        "failed to execute '{}' find-identity: {err}",
                        security_bin.display()
                    ),
                };
            }
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return HostCheckResult {
            name,
            status: CheckStatus::Fail,
            detail: format!(
                "'{}' find-identity exited {}: {stderr}",
                security_bin.display(),
                output.status
            ),
        };
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let legacy_profile_warnings = tf.profile_bundle_id_warnings(project_id);
    let warning_suffix = if legacy_profile_warnings.is_empty() {
        String::new()
    } else {
        format!(" [WARN: {}]", legacy_profile_warnings.join("; "))
    };
    match evaluate_codesign_identity_output(&stdout, &tf.signing_identity, &tf.team_id) {
        Ok(count) => {
            // Spec #9: When a replacement `.p12` is present (`require_p12_sha256 == true`), a
            // readable Keychain containing an OLD matching identity MUST NOT satisfy verification
            // or authorize shredding the replacement `.p12` without a fresh operator verification
            // receipt matching the pinned `p12_sha256`, `payload_sha256`, and non-empty
            // `identity_fingerprint`!
            if expectation.require_p12_sha256 {
                let Some(sd) = state_dir else {
                    return HostCheckResult {
                        name,
                        status: CheckStatus::Warn,
                        detail: format!(
                            "replacement_p12_receipt_required: Keychain already contains {count} '{}' identity(ies) for team '{}', but state_dir is unavailable to verify a fresh replacement .p12 receipt; refusing to authorize shredding",
                            tf.signing_identity, tf.team_id
                        ),
                    };
                };
                match load_and_verify_signing_keychain_receipt_with_expectation(
                    sd,
                    project_id,
                    tf,
                    expectation,
                ) {
                    Ok(Some(receipt)) => match evaluate_codesign_identity_output_with_fingerprint(
                        &stdout,
                        &tf.signing_identity,
                        &tf.team_id,
                        Some(&receipt.identity_fingerprint),
                    ) {
                        Ok(fp_count) => HostCheckResult {
                            name,
                            status: CheckStatus::Pass,
                            detail: format!(
                                "verified isolated signing Keychain ({fp_count} '{}' identity(ies) for team '{}' matching live SHA-1 {}) and fresh replacement .p12 receipt (operation_id={}, profiles={}){warning_suffix}",
                                tf.signing_identity,
                                tf.team_id,
                                receipt.identity_fingerprint,
                                receipt.operation_id,
                                tf.profiles.len()
                            ),
                        },
                        Err(fp_err) => HostCheckResult {
                            name,
                            status: CheckStatus::Warn,
                            detail: format!(
                                "replacement_p12_fingerprint_mismatch: live 'security find-identity -v -p codesigning' output does not match receipt identity_fingerprint '{}' ({fp_err}); refusing to authorize shredding",
                                receipt.identity_fingerprint
                            ),
                        },
                    },
                    Ok(None) => HostCheckResult {
                        name,
                        status: CheckStatus::Warn,
                        detail: format!(
                            "replacement_p12_receipt_required: readable Keychain already contains {count} '{}' identity(ies) for team '{}', but no fresh operator verification receipt proving the replacement .p12 was imported exists yet; run the guided Terminal command before shredding",
                            tf.signing_identity, tf.team_id
                        ),
                    },
                    Err(receipt_err) => HostCheckResult {
                        name,
                        status: CheckStatus::Warn,
                        detail: format!(
                            "replacement_p12_receipt_required: replacement .p12 verification receipt invalid ({receipt_err}); re-run the guided Terminal command before shredding"
                        ),
                    },
                }
            } else {
                HostCheckResult {
                    name,
                    status: CheckStatus::Pass,
                    detail: format!(
                        "found {count} valid '{}' signing identity(ies) for team '{}' with {} configured profile(s){warning_suffix}",
                        tf.signing_identity,
                        tf.team_id,
                        tf.profiles.len()
                    ),
                }
            }
        }
        Err(reason) => HostCheckResult {
            name,
            status: CheckStatus::Fail,
            detail: format!(
                "{reason} (signing_user='{}', profiles={}){warning_suffix}",
                tf.signing_user,
                tf.profiles.len()
            ),
        },
    }
}

/// Verify that every `[projects.testflight.profiles]` key for `project_id` uses reverse-DNS
/// `CFBundleIdentifier` format rather than legacy Xcode target/scheme names (Spec §5.6).
pub fn check_release_staging_profile_bundle_ids(
    project_id: &str,
    tf: &ProjectTestFlightConfig,
) -> HostCheckResult {
    let name = format!("release_staging_profile_bundle_ids:{project_id}");
    if tf.profiles.is_empty() {
        return HostCheckResult {
            name,
            status: CheckStatus::Fail,
            detail: format!(
                "project '{project_id}' testflight.profiles is empty; manual signing requires CFBundleIdentifier profile mappings"
            ),
        };
    }
    let warnings = tf.profile_bundle_id_warnings(project_id);
    if warnings.is_empty() {
        HostCheckResult {
            name,
            status: CheckStatus::Pass,
            detail: format!(
                "all {} [projects.testflight.profiles] key(s) use valid reverse-DNS CFBundleIdentifier format",
                tf.profiles.len()
            ),
        }
    } else {
        HostCheckResult {
            name,
            status: CheckStatus::Warn,
            detail: warnings.join("; "),
        }
    }
}

/// Evaluate trusted Apple release-staging readiness across enrolled projects (`tsf doctor`).
///
/// - When no enabled project sets `[projects.testflight].enabled = true`, returns a single
///   informative `CheckStatus::Skip` result so non-iOS or unconfigured hosts pass cleanly.
/// - When one or more enabled projects enable `testflight`, verifies each project's ASC ES256
///   Keychain credential and isolated signing keychain/distribution identity (`Pass`/`Fail`).
pub fn check_release_staging_readiness(
    store: &dyn SecretStore,
    projects: Option<&ProjectsConfig>,
    security_bin: &Path,
    now_secs: u64,
) -> Vec<HostCheckResult> {
    check_release_staging_readiness_with_policy(store, projects, security_bin, now_secs, true)
}

/// Variant of [`check_release_staging_readiness`] with explicit `allow_sudo_probes` control.
/// Helper / bootstrap callers MUST pass `allow_sudo_probes = false` (Spec §5.3–§5.4).
pub fn check_release_staging_readiness_with_policy(
    store: &dyn SecretStore,
    projects: Option<&ProjectsConfig>,
    security_bin: &Path,
    now_secs: u64,
    allow_sudo_probes: bool,
) -> Vec<HostCheckResult> {
    check_release_staging_readiness_with_state_dir(
        store,
        projects,
        security_bin,
        now_secs,
        allow_sudo_probes,
        None,
    )
}

/// Variant of [`check_release_staging_readiness_with_policy`] that also checks operator-written
/// signing verification receipts inside `state_dir` when `allow_sudo_probes == false` (#11).
pub fn check_release_staging_readiness_with_state_dir(
    store: &dyn SecretStore,
    projects: Option<&ProjectsConfig>,
    security_bin: &Path,
    now_secs: u64,
    allow_sudo_probes: bool,
    state_dir: Option<&Path>,
) -> Vec<HostCheckResult> {
    let enabled_projects: Vec<_> = projects
        .map(|cfg| {
            cfg.projects
                .iter()
                .filter(|p| p.enabled && p.testflight.as_ref().is_some_and(|tf| tf.enabled))
                .collect()
        })
        .unwrap_or_default();

    if enabled_projects.is_empty() {
        return vec![HostCheckResult {
            name: "release_staging_readiness".into(),
            status: CheckStatus::Skip,
            detail: "no enabled projects have [projects.testflight].enabled = true".into(),
        }];
    }

    let mut out = Vec::with_capacity(enabled_projects.len() * 2);
    for project in enabled_projects {
        if let Some(tf) = &project.testflight {
            out.push(check_release_staging_asc_key(
                store,
                &project.project_id,
                tf,
                now_secs,
            ));
            out.push(check_release_staging_signing_with_receipt(
                &project.project_id,
                tf,
                security_bin,
                allow_sudo_probes,
                state_dir,
                None,
            ));
        }
    }
    out
}

/// Live App Store Connect verification for `tsf doctor --verify-live`: checks `GET /v1/apps/{id}`
/// and confirms every configured `internal_group_id` has `isInternalGroup == true` (ADR-0015).
pub async fn check_release_staging_asc_live(
    store: Arc<dyn SecretStore>,
    project_id: &str,
    tf: &ProjectTestFlightConfig,
    api_base_url: Option<&str>,
    now_secs: u64,
) -> HostCheckResult {
    let name = format!("release_staging_asc_live:{project_id}");
    let account = tf
        .asc_key_keychain_account
        .clone()
        .unwrap_or_else(|| asc_keychain_account(project_id));

    let client = match AppStoreConnectClient::from_secret_store(
        store,
        account,
        tf.asc_key_id.clone(),
        tf.asc_issuer_id.clone(),
    ) {
        Ok(c) => match api_base_url {
            Some(url) => c.with_api_base_url(url),
            None => c,
        },
        Err(err) => {
            return HostCheckResult {
                name,
                status: CheckStatus::Fail,
                detail: format!("failed to construct AppStoreConnectClient: {err}"),
            };
        }
    };

    let app = match client.verify_app_access(&tf.asc_app_id, now_secs).await {
        Ok(a) => a,
        Err(err) => {
            return HostCheckResult {
                name,
                status: CheckStatus::Fail,
                detail: format!("ASC /v1/apps/{} verification failed: {err}", tf.asc_app_id),
            };
        }
    };

    for group_id in &tf.internal_group_ids {
        if let Err(err) = client
            .verify_internal_beta_group(group_id, Some(&tf.asc_app_id), now_secs)
            .await
        {
            return HostCheckResult {
                name,
                status: CheckStatus::Fail,
                detail: format!("ASC internal beta group '{group_id}' check failed: {err}"),
            };
        }
    }

    HostCheckResult {
        name,
        status: CheckStatus::Pass,
        detail: format!(
            "ASC app '{}' (id={}, bundle='{}') and {} internal beta group(s) verified",
            app.name,
            app.id,
            app.bundle_id,
            tf.internal_group_ids.len()
        ),
    }
}

/// Shared OrbStack / Docker daemon health check consumed identically by CLI `tsf doctor`
/// (`doctor_host.rs`), Console `/api/v1/doctor`, and Clean-Host Bootstrap (`bootstrap_ops.rs`) (#12).
pub fn check_orbstack_runtime_with_bins(orb_bin: &Path, docker_bin: &Path) -> HostCheckResult {
    let probe_timeout = Duration::from_secs(5);
    if let Ok(out) =
        crate::session_runtime::run_command_with_timeout(orb_bin, &["status"], probe_timeout)
        && out.status.success()
        && String::from_utf8_lossy(&out.stdout)
            .to_ascii_lowercase()
            .contains("running")
    {
        return HostCheckResult {
            name: "orbstack".into(),
            status: CheckStatus::Pass,
            detail: "OrbStack / Docker daemon healthy".into(),
        };
    }
    if let Ok(out) = crate::session_runtime::run_command_with_timeout(
        docker_bin,
        &["info", "--format", "{{.ServerVersion}}"],
        probe_timeout,
    ) && out.status.success()
    {
        let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let detail = if ver.is_empty() {
            "OrbStack / Docker daemon healthy".to_string()
        } else {
            format!("OrbStack / Docker daemon healthy (server {ver})")
        };
        return HostCheckResult {
            name: "orbstack".into(),
            status: CheckStatus::Pass,
            detail,
        };
    }
    HostCheckResult {
        name: "orbstack".into(),
        status: CheckStatus::Fail,
        detail: "OrbStack / Docker daemon unavailable".into(),
    }
}

/// Well-known directories where OrbStack / Homebrew / system `docker` and `orb` CLIs live on
/// macOS even when running under a stripped `launchd` `PATH` that omits `$HOME/.orbstack/bin`.
const WELL_KNOWN_CONTAINER_BIN_DIRS: &[&str] = &[
    "/Applications/OrbStack.app/Contents/MacOS/xbin",
    "/opt/homebrew/bin",
    "/usr/local/bin",
];

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Pure, testable binary resolver honoring `env_override` -> `PATH` -> `$HOME/.orbstack/bin` ->
/// well-known OrbStack/Homebrew/system directories -> bare `bin_name`.
pub fn resolve_host_binary_with(
    env_override: Option<&std::ffi::OsStr>,
    path_env: Option<&std::ffi::OsStr>,
    home_dir: Option<&Path>,
    bin_name: &str,
) -> PathBuf {
    if let Some(raw) = env_override {
        let trimmed = raw.to_string_lossy();
        if !trimmed.trim().is_empty() {
            return PathBuf::from(trimmed.trim());
        }
    }
    if let Some(path_val) = path_env {
        for dir in std::env::split_paths(path_val) {
            if dir.as_os_str().is_empty() {
                continue;
            }
            let candidate = dir.join(bin_name);
            if is_executable_file(&candidate) {
                return candidate;
            }
        }
    }
    if let Some(home) = home_dir {
        let orbstack_bin = home.join(".orbstack/bin").join(bin_name);
        if is_executable_file(&orbstack_bin) {
            return orbstack_bin;
        }
    }
    for dir in WELL_KNOWN_CONTAINER_BIN_DIRS {
        let candidate = Path::new(dir).join(bin_name);
        if is_executable_file(&candidate) {
            return candidate;
        }
    }
    PathBuf::from(bin_name)
}

/// Resolve the host `docker` binary reliably under both interactive shells and `launchd`
/// (`TSF_DOCKER_BIN` -> `PATH` -> `$HOME/.orbstack/bin/docker` -> OrbStack/Homebrew -> `"docker"`).
pub fn resolve_docker_bin() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    resolve_host_binary_with(
        std::env::var_os("TSF_DOCKER_BIN").as_deref(),
        std::env::var_os("PATH").as_deref(),
        home.as_deref(),
        "docker",
    )
}

/// Resolve the host `orb` binary reliably under both interactive shells and `launchd`
/// (`TSF_ORB_BIN` -> `PATH` -> `$HOME/.orbstack/bin/orb` -> OrbStack/Homebrew -> `"orb"`).
pub fn resolve_orb_bin() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    resolve_host_binary_with(
        std::env::var_os("TSF_ORB_BIN").as_deref(),
        std::env::var_os("PATH").as_deref(),
        home.as_deref(),
        "orb",
    )
}

/// Default OrbStack / Docker daemon health check using resolved `orb` and `docker` binaries (#12).
pub fn check_orbstack_runtime() -> HostCheckResult {
    let orb_bin = resolve_orb_bin();
    let docker_bin = resolve_docker_bin();
    check_orbstack_runtime_with_bins(&orb_bin, &docker_bin)
}

// ---------------------------------------------------------------------------
// Shared ADR-0015 Isolated Signing Account & Keychain Validators (Round-8 P1 #3)
// ---------------------------------------------------------------------------

/// Return all known lowercase usernames identifying the current operator process (`getpwuid(geteuid())`,
/// `USER`, and `LOGNAME`) so ADR-0015 signing-account validation can reject reusing the operator account.
pub fn current_operator_usernames() -> Vec<String> {
    let mut names = Vec::new();
    // SAFETY: `geteuid()` and `getpwuid()` are standard POSIX calls; we immediately copy `pw_name`
    // into an owned `String` when non-null without retaining any pointer to static libc storage.
    unsafe {
        let pw = libc::getpwuid(libc::geteuid());
        if !pw.is_null()
            && !(*pw).pw_name.is_null()
            && let Ok(s) = CStr::from_ptr((*pw).pw_name).to_str()
        {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                names.push(trimmed.to_ascii_lowercase());
            }
        }
    }
    for var in ["USER", "LOGNAME"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                let lower = trimmed.to_ascii_lowercase();
                if !names.iter().any(|n| n == &lower) {
                    names.push(lower);
                }
            }
        }
    }
    names
}

/// Validate an ADR-0015 isolated macOS release signing account username (Round-8 P1 #3):
/// - Must be non-empty `[A-Za-z0-9_-]+` (and not start with `-`).
/// - Rejects privileged/system accounts (`root`, `wheel`, `admin`, `nobody`, `daemon`, case-insensitive).
/// - Rejects the current operator username (`getpwuid(geteuid())` / `USER` / `LOGNAME`) so signing
///   ALWAYS uses a distinct dedicated isolated macOS account (e.g., `tsf-signer`).
pub fn validate_isolated_signing_user(signing_user: &str) -> Result<(), String> {
    let user = signing_user.trim();
    if user.is_empty()
        || user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(format!("invalid signing_user '{signing_user}'"));
    }
    let lower = user.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "root" | "wheel" | "admin" | "nobody" | "daemon"
    ) {
        return Err(format!(
            "refusing privileged/system signing_user '{user}'; ADR-0015 requires a dedicated isolated macOS signing account (e.g., 'tsf-signer')"
        ));
    }
    let operator_names = current_operator_usernames();
    if operator_names.iter().any(|op| op == &lower) {
        return Err(format!(
            "refusing current operator account '{user}' as signing_user; ADR-0015 requires a distinct dedicated isolated macOS signing account (e.g., 'tsf-signer')"
        ));
    }
    Ok(())
}

/// Validate an ADR-0015 isolated signing Keychain path (Round-8 P1 #3):
/// - Rejects unsafe characters, quotes, shell metacharacters, control chars, and `..` traversal.
/// - Rejects `login.keychain`, `login.keychain-db`, `System.keychain`, `System.keychain-db`.
/// - Strictly requires `/Users/<signing_user>/Library/Keychains/<basename>.keychain-db` (no nested
///   subdirectories, no paths outside `<signing_user>`'s Keychains directory).
pub fn validate_isolated_signing_keychain_path(
    signing_user: &str,
    signing_keychain_path: &str,
) -> Result<(), String> {
    validate_isolated_signing_keychain_path_with_test_dir(signing_user, signing_keychain_path, None)
}

/// Variant of [`validate_isolated_signing_keychain_path`] that additionally accepts a test-only
/// `<allowed_test_dir>/<basename>.keychain-db` path ONLY when explicitly opted in by an isolated
/// test backend that cannot create real macOS user accounts under `/Users/`. Production callers
/// MUST pass `allowed_test_dir = None`.
pub fn validate_isolated_signing_keychain_path_with_test_dir(
    signing_user: &str,
    signing_keychain_path: &str,
    allowed_test_dir: Option<&Path>,
) -> Result<(), String> {
    validate_isolated_signing_user(signing_user)?;
    let user = signing_user.trim();
    let kc = signing_keychain_path.trim();
    if kc.is_empty()
        || !kc.starts_with('/')
        || kc.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\'' | '"' | '`' | '$' | ';' | '|' | '&' | '<' | '>' | '\\' | '(' | ')' | '{' | '}' | '*' | '?' | '[' | ']'
                )
        })
        || kc.split('/').any(|seg| seg == ".." || seg == ".")
    {
        return Err(format!(
            "signing_keychain_path '{signing_keychain_path}' must be a safe absolute path without '..', quotes, shell metacharacters, or control characters"
        ));
    }
    let kc_lower = kc.to_ascii_lowercase();
    let file_name = Path::new(kc)
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| {
            format!("signing_keychain_path '{signing_keychain_path}' must include a valid file name")
        })?;
    let file_lower = file_name.to_ascii_lowercase();
    if file_lower == "login.keychain"
        || file_lower == "login.keychain-db"
        || file_lower == "system.keychain"
        || file_lower == "system.keychain-db"
        || kc_lower.contains("/library/keychains/system.keychain")
    {
        return Err(format!(
            "refusing operator/system Keychain '{kc}'; signing_keychain_path must be an isolated signing Keychain under /Users/{user}/Library/Keychains/<name>.keychain-db (ADR-0015)"
        ));
    }
    if !file_lower.ends_with(".keychain-db") || file_name.starts_with('.') {
        return Err(format!(
            "signing_keychain_path '{kc}' must end with '<name>.keychain-db' (ADR-0015)"
        ));
    }

    let expected_prefix = format!("/Users/{user}/Library/Keychains/");
    if let Some(rest) = kc.strip_prefix(&expected_prefix)
        && !rest.is_empty()
        && !rest.contains('/')
    {
        return Ok(());
    }

    if let Some(test_dir) = allowed_test_dir
        && Path::new(kc).parent() == Some(test_dir)
    {
        return Ok(());
    }

    Err(format!(
        "signing_keychain_path '{kc}' must be strictly under '/Users/{user}/Library/Keychains/<name>.keychain-db' (ADR-0015)"
    ))
}

/// Convenience helper validating BOTH `signing_user` and `signing_keychain_path` together (ADR-0015).
pub fn validate_isolated_signing_account_and_keychain(
    signing_user: &str,
    signing_keychain_path: &str,
) -> Result<(), String> {
    validate_isolated_signing_keychain_path(signing_user, signing_keychain_path)
}

// ---------------------------------------------------------------------------
// Shared `host.configure_ingress_network` Payload, Builder & Unified TOML Diff
// (Round-8 P1 #1 & P2 #5)
// ---------------------------------------------------------------------------

const fn default_ingress_ui_bind_port() -> u16 {
    7334
}

const fn default_ingress_webhook_bind_port() -> u16 {
    7335
}

/// Typed payload for `host.configure_ingress_network`, shared identically between MCP proposal
/// validation/preview (`session_runtime.rs`) and host execution (`bootstrap_ops.rs`) (Round-8 P1 #1).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigureIngressNetworkPayload {
    pub bind_host: String,
    #[serde(default = "default_ingress_ui_bind_port")]
    pub bind_port: u16,
    #[serde(default = "default_ingress_webhook_bind_port")]
    pub webhook_port: u16,
    pub lan_ip: String,
    pub allowed_cidrs: Vec<String>,
    #[serde(default)]
    pub webhook_url: Option<String>,
    #[serde(default)]
    pub mirror_nas_host: Option<String>,
    #[serde(default)]
    pub trusted_webhook_proxies: Option<Vec<String>>,
    #[serde(default)]
    pub ops_repo: Option<String>,
    #[serde(default)]
    pub committer_name: Option<String>,
    #[serde(default)]
    pub committer_email: Option<String>,
    /// Server-computed SHA-256 of the exact rendered post-write `host.toml` bytes pinned at
    /// proposal creation time for crash recovery (always overwritten server-side; never trusted
    /// from untrusted callers).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resulting_host_toml_sha256: Option<String>,
}

fn validate_owner_repo_slug(field: &str, raw: &str) -> Result<(), String> {
    let mut parts = raw.trim().split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(o), Some(r), None) if !o.trim().is_empty() && !r.trim().is_empty() => Ok(()),
        _ => Err(format!("{field} '{raw}' must be in '<owner>/<repo>' format")),
    }
}

/// Render a deterministic, line-based canonical unified diff for a named TOML file (`host.toml`,
/// `projects.toml`, etc.) shared across proposal preview and execution-time `diff_sha256` verification.
pub fn render_toml_unified_diff(filename: &str, before_toml: &str, after_toml: &str) -> String {
    if before_toml == after_toml {
        return String::new();
    }
    let a: Vec<&str> = before_toml.lines().collect();
    let b: Vec<&str> = after_toml.lines().collect();
    let n = a.len();
    let m = b.len();

    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            if a[i] == b[j] {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }

    let mut out = format!("--- a/{filename}\n+++ b/{filename}\n");
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(' ');
            out.push_str(a[i]);
            out.push('\n');
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push('-');
            out.push_str(a[i]);
            out.push('\n');
            i += 1;
        } else {
            out.push('+');
            out.push_str(b[j]);
            out.push('\n');
            j += 1;
        }
    }
    while i < n {
        out.push('-');
        out.push_str(a[i]);
        out.push('\n');
        i += 1;
    }
    while j < m {
        out.push('+');
        out.push_str(b[j]);
        out.push('\n');
        j += 1;
    }
    out
}

/// Render a deterministic canonical unified diff for `host.toml` (Round-8 P1 #1).
pub fn render_host_toml_unified_diff(before_toml: &str, after_toml: &str) -> String {
    render_toml_unified_diff("host.toml", before_toml, after_toml)
}

/// Build a completely neutral, parameterized [`HostConfig`] with ZERO hardcoded personal IPs,
/// MAC addresses, NAS addresses, domains, or GitHub owners/repos (Spec §5.4).
pub fn parameterized_neutral_host_config(
    committer_name: Option<&str>,
    committer_email: Option<&str>,
    ops_repo: Option<&str>,
) -> Result<HostConfig, String> {
    let ops_repo_val = ops_repo
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("local-operator/tsf-ops");
    validate_owner_repo_slug("ops_repo", ops_repo_val)?;
    let cfg = HostConfig {
        version: 1,
        temporal: TemporalHostConfig {
            profile: "factory".into(),
        },
        ingress: IngressHostConfig {
            webhook_bind: "127.0.0.1:7335".into(),
            ui_bind: "127.0.0.1:7334".into(),
            trusted_webhook_proxies: vec!["127.0.0.1".into()],
            ui_allowed_cidrs: vec!["127.0.0.0/8".into()],
            lan_ip: None,
            webhook_url: None,
        },
        capacity: CapacityHostConfig {
            total_ram_gib: 128,
            host_reserve_gib: 32,
            linux_pool_gib: 48,
            macos_slot_gib: 24,
            macos_slots: 1,
            tart_base_image: DEFAULT_TART_BASE_IMAGE.into(),
            runner_cache_ceiling_gib: 40,
            run_archive_ceiling_gib: 10,
            free_ssd_floor_gib: 80,
            max_concurrent_agy: 2,
            max_concurrent_claude: 2,
            max_concurrent_codex: 2,
            reserve_pct_agy_gemini: 15,
            reserve_pct_claude_max: 0,
            reserve_pct_agy_3p: 0,
            reserve_pct_codex_chatgpt: 0,
        },
        signing: SigningHostConfig {
            committer_name: committer_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("TSF Operator")
                .into(),
            committer_email: committer_email
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("operator@localhost.invalid")
                .into(),
            ssh_signing_keychain_account: DEFAULT_SSH_SIGNING_KEYCHAIN_ACCOUNT.into(),
            codesign_cert_sha1: String::new(),
        },
        github: GitHubHostConfig {
            apps: BTreeMap::new(),
        },
        git_hosts: BTreeMap::new(),
        ticket_trackers: BTreeMap::new(),
        capacity_groups: Vec::new(),
        runner_platforms: Vec::new(),
        observability: ObservabilityHostConfig {
            ops_repo: ops_repo_val.into(),
            desktop_notifications: true,
            otlp_endpoint: None,
        },
        lsp_plugins: None,
        repo_configs_dir: None,
    };
    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
}

/// Load `<state_dir>/host.toml` when present (overlaying optional committer/ops_repo overrides),
/// or build a neutral parameterized [`HostConfig`] when absent.
pub fn load_or_parameterized_host_config(
    state_dir: &Path,
    committer_name: Option<&str>,
    committer_email: Option<&str>,
    ops_repo: Option<&str>,
) -> Result<HostConfig, String> {
    let path = state_dir.join("host.toml");
    if path.exists() {
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("read '{}': {e}", path.display()))?;
        let mut cfg = HostConfig::from_toml_str(&raw).map_err(|e| e.to_string())?;
        if let Some(name) = committer_name.map(str::trim).filter(|s| !s.is_empty()) {
            cfg.signing.committer_name = name.to_string();
        }
        if let Some(email) = committer_email.map(str::trim).filter(|s| !s.is_empty()) {
            cfg.signing.committer_email = email.to_string();
        }
        if let Some(repo) = ops_repo.map(str::trim).filter(|s| !s.is_empty()) {
            validate_owner_repo_slug("ops_repo", repo)?;
            cfg.observability.ops_repo = repo.to_string();
        }
        Ok(cfg)
    } else {
        parameterized_neutral_host_config(committer_name, committer_email, ops_repo)
    }
}

/// Validate a [`ConfigureIngressNetworkPayload`] (including strict CIDR allowlist parsing via
/// [`CidrAllowlist::from_strings`]) and build the candidate [`HostConfig`] against `state_dir`.
/// Shared identically by MCP proposal validation/preview (`session_runtime.rs`) and host execution
/// (`bootstrap_ops.rs`) (Round-8 P1 #1 & P2 #5).
pub fn build_candidate_ingress_host_config(
    req: &ConfigureIngressNetworkPayload,
    state_dir: Option<&Path>,
) -> Result<HostConfig, String> {
    let bind_ip: IpAddr = req
        .bind_host
        .trim()
        .parse()
        .map_err(|_| format!("invalid bind_host IP '{}'", req.bind_host))?;
    let lan_ip: IpAddr = req
        .lan_ip
        .trim()
        .parse()
        .map_err(|_| format!("invalid lan_ip IP '{}'", req.lan_ip))?;
    if req.bind_port == 0 || req.webhook_port == 0 {
        return Err("bind_port and webhook_port must be > 0".into());
    }
    if req.bind_port == req.webhook_port {
        return Err("bind_port and webhook_port must be distinct".into());
    }
    if req.allowed_cidrs.is_empty() {
        return Err("allowed_cidrs must contain at least one valid CIDR".into());
    }
    CidrAllowlist::from_strings(&req.allowed_cidrs)
        .map_err(|e| format!("invalid allowed_cidrs: {e}"))?;

    if let Some(ref url) = req.webhook_url {
        let trimmed = url.trim();
        if !trimmed.is_empty()
            && !(trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        {
            return Err(format!(
                "webhook_url '{url}' must start with 'https://' or 'http://'"
            ));
        }
    }

    let mut proxies: Vec<String> = if let Some(ref explicit) = req.trusted_webhook_proxies {
        if explicit.is_empty() {
            return Err("trusted_webhook_proxies must not be empty when specified".into());
        }
        for p in explicit {
            p.trim()
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid trusted_webhook_proxies IP '{p}'"))?;
        }
        explicit.iter().map(|s| s.trim().to_string()).collect()
    } else {
        vec!["127.0.0.1".to_string()]
    };

    if let Some(ref nas) = req.mirror_nas_host {
        let trimmed = nas.trim();
        if !trimmed.is_empty() {
            trimmed
                .parse::<IpAddr>()
                .map_err(|_| format!("invalid mirror_nas_host IP '{nas}'"))?;
            if !proxies.iter().any(|p| p == trimmed) {
                proxies.push(trimmed.to_string());
            }
        }
    }

    if let Some(ref email) = req.committer_email {
        let trimmed = email.trim();
        if !trimmed.is_empty() && !trimmed.contains('@') {
            return Err(format!("invalid committer_email '{email}'"));
        }
    }

    let mut cfg = match state_dir {
        Some(sd) => load_or_parameterized_host_config(
            sd,
            req.committer_name.as_deref(),
            req.committer_email.as_deref(),
            req.ops_repo.as_deref(),
        )?,
        None => parameterized_neutral_host_config(
            req.committer_name.as_deref(),
            req.committer_email.as_deref(),
            req.ops_repo.as_deref(),
        )?,
    };

    let format_addr = |ip: IpAddr, port: u16| match ip {
        IpAddr::V4(_) => format!("{ip}:{port}"),
        IpAddr::V6(_) => format!("[{ip}]:{port}"),
    };
    cfg.ingress.ui_bind = format_addr(bind_ip, req.bind_port);
    cfg.ingress.webhook_bind = format_addr(bind_ip, req.webhook_port);
    cfg.ingress.ui_allowed_cidrs = req
        .allowed_cidrs
        .iter()
        .map(|c| c.trim().to_string())
        .collect();
    cfg.ingress.trusted_webhook_proxies = proxies;
    cfg.ingress.lan_ip = Some(lan_ip.to_string());
    if let Some(ref url) = req.webhook_url {
        let trimmed = url.trim();
        cfg.ingress.webhook_url = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }

    cfg.validate().map_err(|e| e.to_string())?;
    Ok(cfg)
}

/// Render the canonical unified diff between live `<state_dir>/host.toml` and `candidate_cfg`,
/// shared byte-for-byte across MCP proposal preview (`session_runtime.rs`), wizard proposal
/// preview (`bootstrap_ops.rs`), and execution-time `diff_sha256` verification (Round-8 P1 #1).
pub fn render_ingress_host_config_diff(
    state_dir: Option<&Path>,
    candidate_cfg: &HostConfig,
) -> Result<String, String> {
    let after_toml = toml::to_string_pretty(candidate_cfg)
        .map_err(|e| format!("render host.toml: {e}"))?;
    let before_toml = match state_dir {
        Some(sd) => {
            let host_toml_path = sd.join("host.toml");
            match fs::read_to_string(&host_toml_path) {
                Ok(raw) => raw,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(err) => {
                    return Err(format!(
                        "failed to read live '{}': {err}",
                        host_toml_path.display()
                    ));
                }
            }
        }
        None => String::new(),
    };
    let diff_text = render_host_toml_unified_diff(&before_toml, &after_toml);
    Ok(if diff_text.is_empty() {
        format!(
            "# host.toml ingress already matches target\n+ ui_bind = \"{}\"\n",
            candidate_cfg.ingress.ui_bind
        )
    } else {
        diff_text
    })
}

/// Compute the exact canonical `host.toml` unified diff for a [`ConfigureIngressNetworkPayload`]
/// against live `<state_dir>/host.toml` (Round-8 P1 #1).
pub fn preview_ingress_host_config_diff(
    state_dir: Option<&Path>,
    req: &ConfigureIngressNetworkPayload,
) -> Result<String, String> {
    let cfg = build_candidate_ingress_host_config(req, state_dir)?;
    render_ingress_host_config_diff(state_dir, &cfg)
}

/// Strictly validate any `[projects.testflight]` block on a [`ProjectEntry`] during repository
/// enrollment (`onboarding.enroll` / `projects.enroll`) at BOTH proposal creation and execution
/// time (ADR-0015 & Spec §5.6):
/// 1. Full `ProjectsConfig::validate()` (enforcing `validate_project_testflight_config`, non-empty
///    profiles/fields when enabled, timeout/floor bounds, export_method, etc.).
/// 2. Reverse-DNS `CFBundleIdentifier` keys on `[projects.testflight.profiles]` and `bundle_id`
///    (rejecting legacy Xcode target names like `"SpokenShelf"`).
/// 3. ADR-0015 isolated signing account & Keychain validation (rejecting `root`, system accounts,
///    the current operator user, `login.keychain*`, `System.keychain*`, and paths outside
///    `/Users/<signing_user>/Library/Keychains/<name>.keychain-db`).
pub fn validate_project_entry_testflight(entry: &ProjectEntry) -> Result<(), String> {
    let Some(tf) = entry.testflight.as_ref() else {
        return Ok(());
    };
    let project_id = entry.project_id.trim();
    tf.validate_profile_bundle_ids(project_id)
        .map_err(|e| e.to_string())?;
    if tf.enabled
        && !ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(tf.bundle_id.trim())
    {
        return Err(format!(
            "project '{project_id}' testflight.bundle_id '{}' must be a valid reverse-DNS CFBundleIdentifier",
            tf.bundle_id
        ));
    }
    validate_isolated_signing_user(&tf.signing_user)?;
    if let Some(ref kc_path) = tf.signing_keychain_path {
        validate_isolated_signing_account_and_keychain(&tf.signing_user, kc_path)?;
    }
    let wrapper = ProjectsConfig {
        version: 1,
        projects: vec![entry.clone()],
    };
    wrapper.validate().map_err(|e| e.to_string())
}

/// Compute a deterministic, server-authoritative `policy_revision` for host bootstrap proposals
/// and execution-time drift checks, binding `ACTIVE_ROUTING_POLICY_VERSION`
/// (`RoutingPolicyVersion::NeonAstraHighV2`) plus the live SHA-256 digests of `<state_dir>/host.toml`
/// and `<state_dir>/projects.toml` when present.
pub fn compute_bootstrap_policy_revision(state_dir: Option<&Path>) -> Result<String, String> {
    let hash_optional_file = |dir: &Path, filename: &str| -> Result<Option<String>, String> {
        let path = dir.join(filename);
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(sha256_hex(&bytes))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(format!(
                "failed to read '{}' while computing bootstrap policy_revision: {err}",
                path.display()
            )),
        }
    };

    let (host_toml_sha256, projects_toml_sha256) = match state_dir {
        Some(dir) => (
            hash_optional_file(dir, "host.toml")?,
            hash_optional_file(dir, "projects.toml")?,
        ),
        None => (None, None),
    };

    let material = serde_json::json!({
        "version": "tsf-bootstrap-policy-v1",
        "routing_policy": ACTIVE_ROUTING_POLICY_VERSION.to_string(),
        "host_toml_sha256": host_toml_sha256,
        "projects_toml_sha256": projects_toml_sha256,
    });
    let bytes = serde_json::to_vec(&material)
        .map_err(|e| format!("failed to serialize bootstrap policy_revision: {e}"))?;
    Ok(format!("sha256:{}", sha256_hex(&bytes)))
}

/// Exclusive `.host.toml.lock` `flock` guard serializing all read-modify-write and
/// atomic `0600` updates to `<state_dir>/host.toml` across CLI and daemon processes.
pub struct HostConfigFlockGuard {
    file: fs::File,
}

impl HostConfigFlockGuard {
    /// Acquire an exclusive `LOCK_EX` `flock` on `<state_dir>/.host.toml.lock` (creating
    /// `state_dir` with `0700` permissions if absent).
    pub fn acquire(state_dir: &Path) -> Result<Self, String> {
        use std::os::fd::AsRawFd as _;

        fs::create_dir_all(state_dir)
            .map_err(|e| format!("failed to create state_dir {}: {e}", state_dir.display()))?;
        let _ = fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700));
        let lock_path = state_dir.join(".host.toml.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| format!("failed to open host config lock {}: {e}", lock_path.display()))?;

        // SAFETY: `file` owns a valid open file descriptor for the lifetime of `HostConfigFlockGuard`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(format!(
                "flock(LOCK_EX) failed on {}: {}",
                lock_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        Ok(Self { file })
    }
}

impl Drop for HostConfigFlockGuard {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;
        // SAFETY: `self.file` is an open file descriptor locked by `HostConfigFlockGuard::acquire`.
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Strictly allowlisted generic status code for a [`HostCheckResult`] exposed to LLM agents
/// via MCP (`get_host_facts` / `session_get_doctor`).
///
/// Guarantees ZERO raw host filesystem paths, TOML parse error strings, or raw config contents
/// ever cross into agent prompts or tool results.
pub fn sanitize_host_check_summary_code(check: &HostCheckResult) -> &'static str {
    match check.status {
        CheckStatus::Pass => "ok",
        CheckStatus::Skip => "skipped",
        CheckStatus::Warn | CheckStatus::Fail => {
            let lower = check.detail.to_ascii_lowercase();
            match check.name.as_str() {
                "host_toml" => {
                    if lower.contains("invalid") || lower.contains("parse") {
                        "invalid_config"
                    } else {
                        "missing_config"
                    }
                }
                "runs_ledger_integrity" => "integrity_failed",
                "keychain_read" => {
                    if lower.contains("not configured")
                        || lower.contains("unavailable")
                        || lower.contains("missing")
                        || lower.contains("not found")
                    {
                        "missing_keychain_or_secret"
                    } else {
                        "keychain_error"
                    }
                }
                "temporal_grpc_endpoint" => "unreachable",
                "ingress_health" => {
                    if lower.contains("not configured") || lower.contains("no fixed port") {
                        "missing_config"
                    } else {
                        "unreachable"
                    }
                }
                "free_ssd_floor" => "below_floor",
                "orbstack" => {
                    if lower.contains("not found")
                        || lower.contains("not installed")
                        || lower.contains("missing")
                    {
                        "not_installed"
                    } else {
                        "unavailable"
                    }
                }
                "softnet_suid" => {
                    if lower.contains("not found")
                        || lower.contains("missing")
                        || lower.contains("no such file")
                    {
                        "not_installed"
                    } else {
                        "invalid_permissions"
                    }
                }
                _ if is_agent_provider_check_name(&check.name) => {
                    if lower.contains("not found")
                        || lower.contains("not installed")
                        || lower.contains("missing")
                    {
                        "not_installed"
                    } else {
                        "unauthenticated"
                    }
                }
                _ => {
                    if lower.contains("not configured") || lower.contains("missing") {
                        "missing_config"
                    } else if lower.contains("unreachable")
                        || lower.contains("refused")
                        || lower.contains("timeout")
                    {
                        "unreachable"
                    } else if lower.contains("not installed") || lower.contains("not found") {
                        "not_installed"
                    } else if lower.contains("below") || lower.contains("floor") {
                        "below_floor"
                    } else if check.status == CheckStatus::Warn {
                        "warning"
                    } else {
                        "failed"
                    }
                }
            }
        }
    }
}

/// Shared onboarding validation helper used by BOTH deterministic wizard routes
/// (`console_routes.rs` / `onboarding_routes.rs`) and `tsf-mcp-session` (`mcp_session.rs`)
/// (Spec §6.2):
/// - Parses and validates `.tsf.toml` (`RepoConfig::from_toml_str`).
/// - When `project_entry` is supplied (ALWAYS required for `onboarding.enroll`), validates the
///   `ProjectEntry` via `ProjectsConfig::to_toml_string()`, runs
///   `RepoConfig::validate_against_project(entry)`, binds disposable dry-run registry merge
///   evidence (`dry_run_registry_sha256`), and binds the live `dry_run: true` GitHub Rulesets &
///   Immutable Releases preview (`rulesets_preview`).
/// - Computes a canonical SHA-256 evidence digest binding all four artifacts fail-closed.
pub fn validate_onboarding_configs_evidence(
    repo_toml: &str,
    project_entry: Option<&ProjectEntry>,
    rulesets_preview: Option<&[RepoProtectionReport]>,
    dry_run_registry_sha256: Option<&str>,
) -> Result<String, Vec<String>> {
    let mut errors = Vec::new();
    let parsed_repo = match RepoConfig::from_toml_str(repo_toml) {
        Ok(cfg) => Some(cfg),
        Err(err) => {
            errors.push(format!(".tsf.toml validation error: {err}"));
            None
        }
    };

    let canonical_project_toml = if let Some(entry) = project_entry {
        let wrapper = ProjectsConfig {
            version: 1,
            projects: vec![entry.clone()],
        };
        match wrapper.to_toml_string() {
            Ok(rendered) => {
                if let Some(ref repo_cfg) = parsed_repo
                    && let Err(err) = repo_cfg.validate_against_project(entry)
                {
                    errors.push(format!(
                        "cross-config validation error (.tsf.toml vs project '{}'): {err}",
                        entry.project_id
                    ));
                }
                Some(rendered)
            }
            Err(err) => {
                errors.push(format!("project entry validation error: {err}"));
                None
            }
        }
    } else {
        None
    };

    if project_entry.is_some() {
        match rulesets_preview {
            Some(reports) if !reports.is_empty() && reports.iter().all(|r| r.dry_run) => {}
            Some(_) => errors.push(
                "onboarding validation requires non-empty dry_run GitHub rulesets preview".into(),
            ),
            None => errors.push(
                "onboarding validation requires live dry_run GitHub rulesets preview".into(),
            ),
        }
        if dry_run_registry_sha256
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            errors.push(
                "onboarding validation requires disposable dry-run projects.toml merge evidence"
                    .into(),
            );
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let digest = match canonical_project_toml {
        Some(project_toml) => {
            let mut sorted_preview = rulesets_preview.unwrap_or(&[]).to_vec();
            sorted_preview.sort_by(|a, b| a.repo.cmp(&b.repo));
            let preview_json = serde_json::to_string(&sorted_preview).map_err(|e| {
                vec![format!("failed to serialize rulesets preview evidence: {e}")]
            })?;
            let material = format!(
                "tsf-onboarding-evidence-v2\nrepo_toml_sha256={}\nproject_entry_sha256={}\ndry_run_registry_sha256={}\nrulesets_preview_sha256={}\n",
                sha256_hex(repo_toml.as_bytes()),
                sha256_hex(project_toml.as_bytes()),
                dry_run_registry_sha256.unwrap_or_default().trim(),
                sha256_hex(preview_json.as_bytes()),
            );
            sha256_hex(material.as_bytes())
        }
        None => sha256_hex(repo_toml.as_bytes()),
    };
    Ok(digest)
}

/// Compute the SINGLE canonical `onboarding.enroll` / `projects.enroll` `validation_evidence_sha256`
/// shared identically across BOTH deterministic wizard (`console_routes.rs` / `onboarding_routes.rs`)
/// and agent MCP (`mcp_session.rs`) (Spec §6.2):
/// 1. `.tsf.toml` + `ProjectEntry` cross-config validation (`RepoConfig::validate_against_project`)
/// 2. Disposable dry-run `projects.toml` merge validation
/// 3. Live `dry_run: true` GitHub Rulesets & Immutable Releases preview (`rulesets_preview`)
/// 4. Verified isolated disposable Runner `[preflight]` + `[[checks]]` pass receipt at pinned `base_sha`
/// 5. Sorted `(slug, head_sha, tsf_toml_sha256)` entries for EVERY `CompanionWorking` repo (P1 #5;
///    single-repo primary-only digest remains byte-for-byte identical when there are no companions).
pub fn compute_enrollment_validation_evidence_with_companions(
    repo_toml: &str,
    project_entry: &ProjectEntry,
    rulesets_preview: &[RepoProtectionReport],
    dry_run_registry_sha256: &str,
    dry_run_checks_sha256: &str,
    companion_evidence: &[(String, String, String)],
) -> Result<String, Vec<String>> {
    let base_evidence = validate_onboarding_configs_evidence(
        repo_toml,
        Some(project_entry),
        Some(rulesets_preview),
        Some(dry_run_registry_sha256),
    )?;
    let checks_sha = dry_run_checks_sha256.trim();
    if checks_sha.is_empty() {
        return Err(vec![
            "onboarding enrollment requires verified disposable Runner [preflight]+[[checks]] evidence"
                .into(),
        ]);
    }

    let mut expected_companions: Vec<String> = project_entry
        .repos
        .iter()
        .filter(|r| r.role == tsf_policy::config::RepoRole::CompanionWorking)
        .map(|r| r.full_name().to_ascii_lowercase())
        .collect();
    expected_companions.sort();

    let mut normalized_companions: Vec<(String, String, String)> =
        Vec::with_capacity(companion_evidence.len());
    for (slug, head_sha, toml_sha) in companion_evidence {
        let norm_slug = slug.trim().to_ascii_lowercase();
        let norm_head = head_sha.trim().to_ascii_lowercase();
        let norm_toml = toml_sha.trim().to_ascii_lowercase();
        if norm_slug.is_empty() {
            return Err(vec![
                "companion_working validation evidence has empty repo slug".into(),
            ]);
        }
        if norm_head.len() != 40 || !norm_head.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(vec![format!(
                "companion_working repository '{norm_slug}' validation evidence has invalid 40-hex head_sha '{head_sha}'"
            )]);
        }
        if norm_toml.len() != 64 || !norm_toml.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(vec![format!(
                "companion_working repository '{norm_slug}' validation evidence has invalid 64-hex tsf_toml_sha256 '{toml_sha}'"
            )]);
        }
        normalized_companions.push((norm_slug, norm_head, norm_toml));
    }
    normalized_companions.sort();

    let provided_slugs: Vec<String> = normalized_companions
        .iter()
        .map(|(slug, _, _)| slug.clone())
        .collect();
    if provided_slugs != expected_companions {
        return Err(vec![format!(
            "companion_working validation evidence mismatch: expected {:?}, provided {:?}",
            expected_companions, provided_slugs
        )]);
    }

    let mut material = format!(
        "tsf-enrollment-evidence-v2\nconfig_and_rulesets_sha256={base_evidence}\ndry_run_checks_sha256={checks_sha}\n"
    );
    for (slug, head_sha, toml_sha) in &normalized_companions {
        material.push_str(&format!("companion={slug}@{head_sha}#{toml_sha}\n"));
    }
    Ok(sha256_hex(material.as_bytes()))
}

/// Convenience wrapper for single-repo (no `CompanionWorking` repos) enrollment validation evidence.
pub fn compute_enrollment_validation_evidence(
    repo_toml: &str,
    project_entry: &ProjectEntry,
    rulesets_preview: &[RepoProtectionReport],
    dry_run_registry_sha256: &str,
    dry_run_checks_sha256: &str,
) -> Result<String, Vec<String>> {
    compute_enrollment_validation_evidence_with_companions(
        repo_toml,
        project_entry,
        rulesets_preview,
        dry_run_registry_sha256,
        dry_run_checks_sha256,
        &[],
    )
}
