//! Per-device revocable Bearer credentials, in-memory 120s single-use pairing challenges,
//! self-signed ECDSA P-256 TLS leaf cert + SPKI SHA-256 pinning, and kernel `LOCAL_PEERCRED`
//! UID verification for `:7334` and `console-local.sock` / `ingress-control.sock`
//! (Spec §3.2, §5.3, ADR-0014 amended, ADR-0017).

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use rusqlite::{OptionalExtension, params};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use thiserror::Error;
use tokio_rustls::TlsAcceptor;
use tsf_policy::console_contracts::{
    CallerAuthority, ConsoleDeviceDto, ConsoleDevicePlatform, PAIRING_CHALLENGE_TTL_MS,
    PairChallengeResponse,
};
use zeroize::Zeroizing;

use crate::crypto::sha256_hex;
use crate::keychain::random_hex;
use crate::ledger::RunsLedger;

/// Prefix for every 256-bit per-device Bearer token provisioned in `console_devices`.
pub const CONSOLE_DEVICE_TOKEN_PREFIX: &str = "tsf_dev_";

/// Errors returned by console device authentication, pairing challenge, TLS, or UDS peer checks.
#[derive(Debug, Error)]
pub enum ConsoleAuthError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("entropy generation failed: {0}")]
    Entropy(String),

    #[error("invalid or unknown console device token")]
    InvalidToken,

    #[error("console device '{device_id}' has been revoked")]
    DeviceRevoked { device_id: String },

    #[error("console device '{0}' not found")]
    DeviceNotFound(String),

    #[error("pairing challenge is invalid, expired, or already consumed")]
    InvalidPairingChallenge,

    #[error("TLS certificate provisioning error: {0}")]
    Tls(String),

    #[error("UDS peer credential verification failed: {0}")]
    PeerCred(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("failed to release writer leases during revocation: {0}")]
    LeaseRelease(String),
}

/// Newly provisioned per-device Bearer credential (returned once to the pairing caller).
#[derive(Debug, Clone)]
pub struct ProvisionedConsoleDevice {
    pub device: ConsoleDeviceDto,
    pub raw_token: Zeroizing<String>,
}

/// Authenticated device identity derived server-side from a verified Bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedConsoleDevice {
    pub device_id: String,
    pub display_name: String,
    pub platform: ConsoleDevicePlatform,
    /// Always derived server-side (`RemotePairedDevice` over `:7334` TLS).
    pub authority_tier: CallerAuthority,
}

impl AuthenticatedConsoleDevice {
    pub fn principal(&self) -> String {
        format!("device:{}", self.device_id)
    }
}

/// Compute a salted HMAC-SHA256 verifier (`hmac-sha256:<salt_hex>:<mac_hex>`) for a per-device token.
pub fn compute_salted_token_verifier(raw_token: &str) -> Result<String, ConsoleAuthError> {
    let salt_hex = random_hex(16).map_err(|e| ConsoleAuthError::Entropy(e.to_string()))?;
    let salt_bytes = hex_decode(salt_hex.as_str())
        .ok_or_else(|| ConsoleAuthError::Entropy("invalid hex salt".into()))?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, &salt_bytes);
    let tag = hmac::sign(&key, raw_token.as_bytes());
    Ok(format!(
        "hmac-sha256:{}:{}",
        salt_hex.as_str(),
        hex_encode(tag.as_ref())
    ))
}

/// Constant-time verification of a candidate Bearer token against a stored `console_devices.token_sha256`
/// verifier (`hmac-sha256:<salt_hex>:<mac_hex>` or direct lowercase SHA-256 hex).
pub fn verify_token_against_verifier(stored_verifier: &str, candidate_token: &str) -> bool {
    if let Some(rest) = stored_verifier.strip_prefix("hmac-sha256:") {
        let Some((salt_hex, mac_hex)) = rest.split_once(':') else {
            return false;
        };
        let (Some(salt_bytes), Some(mac_bytes)) = (hex_decode(salt_hex), hex_decode(mac_hex)) else {
            return false;
        };
        let key = hmac::Key::new(hmac::HMAC_SHA256, &salt_bytes);
        hmac::verify(&key, candidate_token.as_bytes(), &mac_bytes).is_ok()
    } else {
        let cand_hex = sha256_hex(candidate_token.as_bytes());
        verify_slices_are_equal(stored_verifier.as_bytes(), cand_hex.as_bytes()).is_ok()
    }
}

/// Extract embedded `device_id` from `tsf_dev_<device_id>.<secret_hex>` when present.
pub fn extract_device_id_from_token(raw_token: &str) -> Option<&str> {
    let rest = raw_token.strip_prefix(CONSOLE_DEVICE_TOKEN_PREFIX)?;
    let (dev_id, secret) = rest.split_once('.')?;
    if dev_id.is_empty() || secret.len() < 32 {
        return None;
    }
    Some(dev_id)
}

impl RunsLedger {
    /// Provision a new 256-bit cryptographically random per-device Bearer token in `console_devices`.
    pub fn provision_console_device(
        &self,
        display_name: &str,
        platform: ConsoleDevicePlatform,
        authority_tier: CallerAuthority,
        spki_pin_sha256: Option<&str>,
        now_ms: i64,
    ) -> Result<ProvisionedConsoleDevice, ConsoleAuthError> {
        let dev_suffix = random_hex(8).map_err(|e| ConsoleAuthError::Entropy(e.to_string()))?;
        let device_id = format!("dev_{}", dev_suffix.as_str());
        let secret_hex = random_hex(32).map_err(|e| ConsoleAuthError::Entropy(e.to_string()))?;
        let raw_token = Zeroizing::new(format!(
            "{CONSOLE_DEVICE_TOKEN_PREFIX}{device_id}.{}",
            secret_hex.as_str()
        ));
        let verifier = compute_salted_token_verifier(raw_token.as_str())?;
        let clean_name = display_name.trim();
        let display_name = if clean_name.is_empty() {
            "TSFConsole Device".to_string()
        } else {
            clean_name.to_string()
        };

        self.conn.execute(
            "INSERT INTO console_devices (
                device_id, display_name, platform, authority_tier, token_sha256,
                spki_pin_sha256, created_at_ms, last_seen_at_ms, revoked_at_ms, revoked_reason
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, NULL, NULL)",
            params![
                device_id,
                display_name,
                platform.as_db_str(),
                authority_tier.as_db_str(),
                verifier,
                spki_pin_sha256,
                now_ms,
            ],
        )?;
        self.bump_ui_change();

        Ok(ProvisionedConsoleDevice {
            device: ConsoleDeviceDto {
                device_id,
                display_name,
                platform,
                authority_tier,
                spki_pin_sha256: spki_pin_sha256.map(str::to_string),
                created_at_ms: now_ms,
                last_seen_at_ms: None,
                revoked_at_ms: None,
                revoked_reason: None,
            },
            raw_token,
        })
    }

    /// Authenticate a `:7334` per-device Bearer token in constant time against `console_devices`.
    /// Rejects revoked devices with [`ConsoleAuthError::DeviceRevoked`] and unknown/invalid
    /// tokens with [`ConsoleAuthError::InvalidToken`].
    pub fn authenticate_console_device_token(
        &self,
        raw_token: &str,
        now_ms: i64,
    ) -> Result<AuthenticatedConsoleDevice, ConsoleAuthError> {
        let candidate = raw_token.trim();
        if candidate.is_empty() {
            return Err(ConsoleAuthError::InvalidToken);
        }

        if let Some(dev_id) = extract_device_id_from_token(candidate) {
            let row: Option<(String, String, String, String, Option<i64>)> = self
                .conn
                .query_row(
                    "SELECT device_id, display_name, platform, token_sha256, revoked_at_ms
                     FROM console_devices
                     WHERE device_id = ?1",
                    params![dev_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let Some((device_id, display_name, platform_s, verifier, revoked_at_ms)) = row else {
                return Err(ConsoleAuthError::InvalidToken);
            };
            if !verify_token_against_verifier(&verifier, candidate) {
                return Err(ConsoleAuthError::InvalidToken);
            }
            if revoked_at_ms.is_some() {
                return Err(ConsoleAuthError::DeviceRevoked { device_id });
            }
            let _ = self.conn.execute(
                "UPDATE console_devices SET last_seen_at_ms = ?2 WHERE device_id = ?1",
                params![device_id, now_ms],
            );
            return Ok(AuthenticatedConsoleDevice {
                device_id,
                display_name,
                platform: ConsoleDevicePlatform::parse_db_str(&platform_s)
                    .unwrap_or(ConsoleDevicePlatform::MacosLan),
                // Over :7334 TLS, authority is ALWAYS server-derived RemotePairedDevice (Spec §3.1).
                authority_tier: CallerAuthority::RemotePairedDevice,
            });
        }

        // Fallback scan for any externally inserted plain-SHA256 verifier without `tsf_dev_<id>.` prefix.
        let mut stmt = self.conn.prepare(
            "SELECT device_id, display_name, platform, token_sha256, revoked_at_ms
             FROM console_devices",
        )?;
        let rows: Vec<(String, String, String, String, Option<i64>)> = stmt
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);

        let mut matched: Option<(String, String, String, Option<i64>)> = None;
        for (device_id, display_name, platform_s, verifier, revoked_at_ms) in rows {
            if verify_token_against_verifier(&verifier, candidate) && matched.is_none() {
                matched = Some((device_id, display_name, platform_s, revoked_at_ms));
            }
        }
        let Some((device_id, display_name, platform_s, revoked_at_ms)) = matched else {
            return Err(ConsoleAuthError::InvalidToken);
        };
        if revoked_at_ms.is_some() {
            return Err(ConsoleAuthError::DeviceRevoked { device_id });
        }
        let _ = self.conn.execute(
            "UPDATE console_devices SET last_seen_at_ms = ?2 WHERE device_id = ?1",
            params![device_id, now_ms],
        );
        Ok(AuthenticatedConsoleDevice {
            device_id,
            display_name,
            platform: ConsoleDevicePlatform::parse_db_str(&platform_s)
                .unwrap_or(ConsoleDevicePlatform::MacosLan),
            authority_tier: CallerAuthority::RemotePairedDevice,
        })
    }

    /// List all paired and revoked devices (never exposes verifiers or plaintext tokens).
    pub fn list_console_devices(&self) -> Result<Vec<ConsoleDeviceDto>, ConsoleAuthError> {
        let mut stmt = self.conn.prepare(
            "SELECT device_id, display_name, platform, authority_tier, spki_pin_sha256,
                    created_at_ms, last_seen_at_ms, revoked_at_ms, revoked_reason
             FROM console_devices
             ORDER BY created_at_ms DESC, device_id ASC",
        )?;
        let rows = stmt.query_map([], row_to_device_dto)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Mark a device revoked in `console_devices`.
    pub fn revoke_console_device(
        &self,
        device_id: &str,
        reason: Option<&str>,
        now_ms: i64,
    ) -> Result<ConsoleDeviceDto, ConsoleAuthError> {
        let changed = self.conn.execute(
            "UPDATE console_devices
             SET revoked_at_ms = COALESCE(revoked_at_ms, ?2),
                 revoked_reason = COALESCE(?3, revoked_reason)
             WHERE device_id = ?1",
            params![device_id, now_ms, reason],
        )?;
        if changed == 0 {
            return Err(ConsoleAuthError::DeviceNotFound(device_id.to_string()));
        }
        self.bump_ui_change();
        self.conn
            .query_row(
                "SELECT device_id, display_name, platform, authority_tier, spki_pin_sha256,
                        created_at_ms, last_seen_at_ms, revoked_at_ms, revoked_reason
                 FROM console_devices WHERE device_id = ?1",
                params![device_id],
                row_to_device_dto,
            )
            .map_err(ConsoleAuthError::from)
    }

    /// Return `true` iff `device_id` exists in `console_devices` and `revoked_at_ms IS NULL`.
    pub fn is_console_device_active(&self, device_id: &str) -> Result<bool, ConsoleAuthError> {
        let revoked_at: Option<Option<i64>> = self
            .conn
            .query_row(
                "SELECT revoked_at_ms FROM console_devices WHERE device_id = ?1",
                params![device_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(matches!(revoked_at, Some(None)))
    }
}

fn row_to_device_dto(r: &rusqlite::Row<'_>) -> rusqlite::Result<ConsoleDeviceDto> {
    let platform_s: String = r.get(2)?;
    let auth_s: String = r.get(3)?;
    Ok(ConsoleDeviceDto {
        device_id: r.get(0)?,
        display_name: r.get(1)?,
        platform: ConsoleDevicePlatform::parse_db_str(&platform_s)
            .unwrap_or(ConsoleDevicePlatform::MacosLan),
        authority_tier: CallerAuthority::parse_db_str(&auth_s)
            .unwrap_or(CallerAuthority::RemotePairedDevice),
        spki_pin_sha256: r.get(4)?,
        created_at_ms: r.get(5)?,
        last_seen_at_ms: r.get(6)?,
        revoked_at_ms: r.get(7)?,
        revoked_reason: r.get(8)?,
    })
}

// ---------------------------------------------------------------------------
// Ingress-Owned In-Memory 120s Single-Use Pairing Challenges (Spec §3.2)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ActivePairChallenge {
    pub challenge: String,
    pub display_name: String,
    pub platform_hint: Option<ConsoleDevicePlatform>,
    pub spki_pin_sha256: String,
    pub expires_at_ms: i64,
}

/// Strictly in-memory store of active 120-second single-use pairing challenges owned by `tsf ingress`.
#[derive(Debug, Default)]
pub struct PairingChallengeStore {
    inner: Mutex<BTreeMap<String, ActivePairChallenge>>,
}

impl PairingChallengeStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint a 256-bit single-use challenge valid for strictly 120 seconds and build a `v=2`
    /// `tsf-console://pair` URI carrying ONLY the short-lived challenge + TLS SPKI pin (NEVER a reusable token).
    pub fn create_challenge(
        &self,
        display_name: &str,
        platform_hint: Option<ConsoleDevicePlatform>,
        spki_pin_sha256: &str,
        lan_host: &str,
        port: u16,
        now_ms: i64,
    ) -> Result<PairChallengeResponse, ConsoleAuthError> {
        let challenge = random_hex(32)
            .map_err(|e| ConsoleAuthError::Entropy(e.to_string()))?
            .to_string();
        let expires_at_ms = now_ms.saturating_add(PAIRING_CHALLENGE_TTL_MS);
        let pair_uri = build_pair_v2_uri(lan_host, port, &challenge, spki_pin_sha256);

        let entry = ActivePairChallenge {
            challenge: challenge.clone(),
            display_name: display_name.trim().to_string(),
            platform_hint,
            spki_pin_sha256: spki_pin_sha256.to_string(),
            expires_at_ms,
        };
        let mut guard = self.inner.lock().expect("pairing challenge mutex");
        // Prune expired entries opportunistically.
        guard.retain(|_, v| v.expires_at_ms > now_ms);
        guard.insert(challenge.clone(), entry);

        Ok(PairChallengeResponse {
            challenge,
            expires_at_ms,
            spki_pin_sha256: spki_pin_sha256.to_string(),
            pair_uri,
        })
    }

    /// Atomically consume a single-use pairing challenge if present and unexpired.
    pub fn consume_challenge(
        &self,
        challenge: &str,
        now_ms: i64,
    ) -> Result<ActivePairChallenge, ConsoleAuthError> {
        let mut guard = self.inner.lock().expect("pairing challenge mutex");
        guard.retain(|_, v| v.expires_at_ms > now_ms);
        let Some(entry) = guard.remove(challenge.trim()) else {
            return Err(ConsoleAuthError::InvalidPairingChallenge);
        };
        if now_ms >= entry.expires_at_ms {
            return Err(ConsoleAuthError::InvalidPairingChallenge);
        }
        Ok(entry)
    }

    pub fn active_count(&self, now_ms: i64) -> usize {
        let mut guard = self.inner.lock().expect("pairing challenge mutex");
        guard.retain(|_, v| v.expires_at_ms > now_ms);
        guard.len()
    }
}

/// Build the Phase 3 `tsf-console://pair?v=2&lan=...&local=...&challenge=...&pin=...` URI.
/// Strictly omits any reusable Bearer token (Spec §3.2, ADR-0014 amended).
pub fn build_pair_v2_uri(lan_host: &str, port: u16, challenge: &str, spki_pin: &str) -> String {
    let host = if lan_host.contains(':') && !lan_host.starts_with('[') {
        format!("[{lan_host}]")
    } else {
        lan_host.to_string()
    };
    format!(
        "tsf-console://pair?v=2&lan={host}:{port}&local=127.0.0.1:{port}&challenge={challenge}&pin={spki_pin}"
    )
}

// ---------------------------------------------------------------------------
// Self-Signed ECDSA P-256 TLS Leaf Cert + SPKI SHA-256 Pinning (Spec §3.2)
// ---------------------------------------------------------------------------

/// Provisioned host TLS leaf certificate identity for `:7334`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleTlsIdentity {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub spki_pin_sha256: String,
}

/// Detect local loopback (`127.0.0.1`, `::1`) plus active LAN / WireGuard interface IPs
/// for inclusion as X.509 `subjectAltName` IP entries on `:7334`'s self-signed TLS leaf cert.
pub fn detect_console_san_ips() -> Vec<String> {
    let mut ips = vec!["127.0.0.1".to_string(), "::1".to_string()];
    // SAFETY: `getifaddrs` allocates an interface linked list freed before returning.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return ips;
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
                    if !ip.is_unspecified() {
                        let s = ip.to_string();
                        if !ips.contains(&s) {
                            ips.push(s);
                        }
                    }
                } else if family == libc::AF_INET6 {
                    let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                    let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                    let is_link_local = (ip.segments()[0] & 0xffc0) == 0xfe80;
                    if !ip.is_unspecified() && !is_link_local {
                        let s = ip.to_string();
                        if !ips.contains(&s) {
                            ips.push(s);
                        }
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    ips
}

/// Build a production `tokio_rustls::TlsAcceptor` from a provisioned [`ConsoleTlsIdentity`]
/// using `aws_lc_rs` and HTTP/1.1 ALPN for `:7334` HTTPS + SSE termination (Spec §3.2).
pub fn build_console_tls_acceptor(
    identity: &ConsoleTlsIdentity,
) -> Result<TlsAcceptor, ConsoleAuthError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&identity.cert_path)
        .map_err(|e| {
            ConsoleAuthError::Tls(format!(
                "failed to open TLS certificate '{}': {e}",
                identity.cert_path.display()
            ))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            ConsoleAuthError::Tls(format!(
                "failed to parse TLS certificate PEM '{}': {e}",
                identity.cert_path.display()
            ))
        })?;
    if certs.is_empty() {
        return Err(ConsoleAuthError::Tls(format!(
            "TLS certificate file '{}' contained no certificates",
            identity.cert_path.display()
        )));
    }
    let key = PrivateKeyDer::from_pem_file(&identity.key_path).map_err(|e| {
        ConsoleAuthError::Tls(format!(
            "failed to load TLS private key '{}': {e}",
            identity.key_path.display()
        ))
    })?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ConsoleAuthError::Tls(format!("rustls protocol version config failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| ConsoleAuthError::Tls(format!("rustls ServerConfig cert/key error: {e}")))?;
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(server_cfg)))
}

/// Ensure a self-signed ECDSA P-256 TLS leaf certificate exists in `tls_dir` (`0700` dir,
/// `0600` private key) with loopback (`127.0.0.1`, `::1`), `localhost`, and detected LAN/WireGuard
/// IP SANs, and compute its canonical lowercase-hex SHA-256 SPKI pin.
pub fn ensure_console_tls_identity(
    tls_dir: &Path,
    san_ips: &[String],
    san_dns: &[String],
) -> Result<ConsoleTlsIdentity, ConsoleAuthError> {
    fs::create_dir_all(tls_dir)?;
    let _ = fs::set_permissions(tls_dir, fs::Permissions::from_mode(0o700));

    let cert_path = tls_dir.join("server.crt");
    let key_path = tls_dir.join("server.key");

    if !cert_path.exists() || !key_path.exists() {
        let mut merged_ips: Vec<String> = Vec::new();
        for ip in ["127.0.0.1", "::1"] {
            merged_ips.push(ip.to_string());
        }
        for ip in san_ips {
            let trimmed = ip.trim();
            if !trimmed.is_empty() && !merged_ips.iter().any(|existing| existing == trimmed) {
                merged_ips.push(trimmed.to_string());
            }
        }
        for ip in detect_console_san_ips() {
            if !merged_ips.iter().any(|existing| existing == &ip) {
                merged_ips.push(ip);
            }
        }
        generate_ecdsa_leaf_cert(&cert_path, &key_path, &merged_ips, san_dns)?;
    }
    let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    let spki_pin_sha256 = compute_cert_spki_sha256_hex(&cert_path)?;
    Ok(ConsoleTlsIdentity {
        cert_path,
        key_path,
        spki_pin_sha256,
    })
}

fn generate_ecdsa_leaf_cert(
    cert_path: &Path,
    key_path: &Path,
    san_ips: &[String],
    san_dns: &[String],
) -> Result<(), ConsoleAuthError> {
    let openssl_bin = std::env::var_os("TSF_OPENSSL_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/bin/openssl"));

    let key_out = Command::new(&openssl_bin)
        .args(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out"])
        .arg(key_path)
        .output()
        .map_err(|e| ConsoleAuthError::Tls(format!("failed to invoke openssl ecparam: {e}")))?;
    if !key_out.status.success() {
        return Err(ConsoleAuthError::Tls(format!(
            "openssl ecparam failed: {}",
            String::from_utf8_lossy(&key_out.stderr).trim()
        )));
    }
    let _ = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600));

    let mut alt_entries = Vec::new();
    let mut seen_ips: Vec<String> = Vec::new();
    for ip in san_ips {
        let trimmed = ip.trim();
        if !trimmed.is_empty() && !seen_ips.iter().any(|s| s == trimmed) {
            seen_ips.push(trimmed.to_string());
        }
    }
    for required_ip in ["127.0.0.1", "::1"] {
        if !seen_ips.iter().any(|s| s == required_ip) {
            seen_ips.push(required_ip.to_string());
        }
    }
    for (idx, ip) in seen_ips.iter().enumerate() {
        alt_entries.push(format!("IP.{} = {ip}", idx + 1));
    }

    let mut seen_dns: Vec<String> = Vec::new();
    for dns in san_dns {
        let trimmed = dns.trim();
        if !trimmed.is_empty() && !seen_dns.iter().any(|s| s.eq_ignore_ascii_case(trimmed)) {
            seen_dns.push(trimmed.to_string());
        }
    }
    if !seen_dns.iter().any(|s| s.eq_ignore_ascii_case("localhost")) {
        seen_dns.push("localhost".to_string());
    }
    for (idx, dns) in seen_dns.iter().enumerate() {
        alt_entries.push(format!("DNS.{} = {dns}", idx + 1));
    }

    let cnf_path = cert_path.with_extension("cnf");
    let cnf_body = format!(
        "[req]\ndistinguished_name = dn\nx509_extensions = v3_req\nprompt = no\n\n\
         [dn]\nCN = tsf-ingress.local\n\n\
         [v3_req]\nbasicConstraints = CA:FALSE\nkeyUsage = digitalSignature, keyEncipherment\n\
         extendedKeyUsage = serverAuth\nsubjectAltName = @alt_names\n\n\
         [alt_names]\n{}\n",
        alt_entries.join("\n")
    );
    fs::write(&cnf_path, cnf_body)?;

    let req_out = Command::new(&openssl_bin)
        .args(["req", "-new", "-x509", "-days", "365", "-key"])
        .arg(key_path)
        .arg("-out")
        .arg(cert_path)
        .arg("-config")
        .arg(&cnf_path)
        .args(["-extensions", "v3_req"])
        .output()
        .map_err(|e| ConsoleAuthError::Tls(format!("failed to invoke openssl req: {e}")))?;
    let _ = fs::remove_file(&cnf_path);
    if !req_out.status.success() {
        return Err(ConsoleAuthError::Tls(format!(
            "openssl req failed: {}",
            String::from_utf8_lossy(&req_out.stderr).trim()
        )));
    }
    Ok(())
}

/// Extract the SubjectPublicKeyInfo (DER) of an in-memory DER X.509 certificate and compute
/// lowercase SHA-256 hex (RFC 7469 pin).
pub fn compute_der_cert_spki_sha256_hex(cert_der: &[u8]) -> Result<String, ConsoleAuthError> {
    let openssl_bin = std::env::var_os("TSF_OPENSSL_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/bin/openssl"));

    let mut x509_child = Command::new(&openssl_bin)
        .args(["x509", "-inform", "DER", "-pubkey", "-noout"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ConsoleAuthError::Tls(format!("failed to spawn openssl x509: {e}")))?;
    if let Some(mut stdin) = x509_child.stdin.take() {
        use std::io::Write as _;
        stdin.write_all(cert_der)?;
    }
    let pubkey_out = x509_child
        .wait_with_output()
        .map_err(|e| ConsoleAuthError::Tls(format!("openssl x509 wait failed: {e}")))?;
    if !pubkey_out.status.success() {
        return Err(ConsoleAuthError::Tls(format!(
            "openssl x509 -inform DER -pubkey failed: {}",
            String::from_utf8_lossy(&pubkey_out.stderr).trim()
        )));
    }
    compute_pubkey_pem_spki_sha256_hex(&openssl_bin, &pubkey_out.stdout)
}

/// Extract the SubjectPublicKeyInfo (DER) of an X.509 certificate and compute lowercase SHA-256 hex.
pub fn compute_cert_spki_sha256_hex(cert_path: &Path) -> Result<String, ConsoleAuthError> {
    let openssl_bin = std::env::var_os("TSF_OPENSSL_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/bin/openssl"));

    let pubkey_out = Command::new(&openssl_bin)
        .args(["x509", "-in"])
        .arg(cert_path)
        .args(["-pubkey", "-noout"])
        .output()
        .map_err(|e| ConsoleAuthError::Tls(format!("failed to extract pubkey: {e}")))?;
    if !pubkey_out.status.success() {
        return Err(ConsoleAuthError::Tls(format!(
            "openssl x509 -pubkey failed: {}",
            String::from_utf8_lossy(&pubkey_out.stderr).trim()
        )));
    }

    compute_pubkey_pem_spki_sha256_hex(&openssl_bin, &pubkey_out.stdout)
}

fn compute_pubkey_pem_spki_sha256_hex(
    openssl_bin: &Path,
    pubkey_pem: &[u8],
) -> Result<String, ConsoleAuthError> {
    let mut pkey_child = Command::new(openssl_bin)
        .args(["pkey", "-pubin", "-outform", "DER"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ConsoleAuthError::Tls(format!("failed to spawn openssl pkey: {e}")))?;
    if let Some(mut stdin) = pkey_child.stdin.take() {
        use std::io::Write as _;
        stdin.write_all(pubkey_pem)?;
    }
    let der_out = pkey_child
        .wait_with_output()
        .map_err(|e| ConsoleAuthError::Tls(format!("openssl pkey wait failed: {e}")))?;
    if !der_out.status.success() || der_out.stdout.is_empty() {
        return Err(ConsoleAuthError::Tls(format!(
            "openssl pkey DER conversion failed: {}",
            String::from_utf8_lossy(&der_out.stderr).trim()
        )));
    }
    Ok(sha256_hex(&der_out.stdout))
}

// ---------------------------------------------------------------------------
// Kernel LOCAL_PEERCRED UID verification for UDS sockets (Spec §3.2, §5.3)
// ---------------------------------------------------------------------------

/// Verified kernel peer credentials on an accepted Unix Domain Socket connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedUnixPeer {
    pub uid: u32,
    pub pid: Option<i32>,
}

/// Verify via kernel `LOCAL_PEERCRED` (macOS) / `SO_PEERCRED` (Linux) that the peer connected
/// to `fd` has effective UID strictly equal to `geteuid()`.
#[cfg(target_os = "macos")]
pub fn verify_unix_peer_same_uid(fd: RawFd) -> Result<VerifiedUnixPeer, ConsoleAuthError> {
    let expected_uid = unsafe { libc::geteuid() };
    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            0, // SOL_LOCAL
            libc::LOCAL_PEERCRED,
            (&mut cred as *mut libc::xucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(ConsoleAuthError::PeerCred(format!(
            "getsockopt(LOCAL_PEERCRED) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if cred.cr_uid != expected_uid {
        return Err(ConsoleAuthError::PeerCred(format!(
            "peer UID {} does not match effective UID {}",
            cred.cr_uid, expected_uid
        )));
    }

    let mut peer_pid: libc::pid_t = 0;
    let mut pid_len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let pid_rc = unsafe {
        libc::getsockopt(
            fd,
            0, // SOL_LOCAL
            libc::LOCAL_PEERPID,
            (&mut peer_pid as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut pid_len,
        )
    };
    let pid = if pid_rc == 0 && peer_pid > 0 {
        Some(peer_pid)
    } else {
        None
    };

    Ok(VerifiedUnixPeer {
        uid: cred.cr_uid,
        pid,
    })
}

#[cfg(target_os = "linux")]
pub fn verify_unix_peer_same_uid(fd: RawFd) -> Result<VerifiedUnixPeer, ConsoleAuthError> {
    let expected_uid = unsafe { libc::geteuid() };
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(ConsoleAuthError::PeerCred(format!(
            "getsockopt(SO_PEERCRED) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if cred.uid != expected_uid {
        return Err(ConsoleAuthError::PeerCred(format!(
            "peer UID {} does not match effective UID {}",
            cred.uid, expected_uid
        )));
    }
    Ok(VerifiedUnixPeer {
        uid: cred.uid,
        pid: Some(cred.pid),
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[hi_b, lo_b] in chunks {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
