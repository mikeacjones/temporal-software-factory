//! Host readiness checks for `tsf doctor` (Keychain partition-list read test, `softnet` root SUID,
//! `statvfs` `80 GiB` free-SSD floor, GitHub App JWT/installation health, `gh auth status`,
//! and factory `agy` credentials).

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tsf_policy::config::{ProjectTestFlightConfig, ProjectsConfig};

use crate::app_store_connect::{
    ASC_JWT_DEFAULT_TTL_SECS, AppStoreConnectClient, asc_keychain_account,
    load_asc_key_from_store, mint_asc_jwt,
};
use crate::github::GitHubAppClient;
use crate::keychain::{FactoryKeychain, SecretStore};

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Warn,
    Skip,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCheckResult {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

/// Pure evaluation of `softnet` ownership & SUID bits (`st_uid == 0 && (st_mode & 0o4000) != 0`).
pub fn evaluate_softnet_permissions(uid: u32, mode: u32, resolved_path: &Path) -> HostCheckResult {
    let has_suid = (mode & 0o4000) != 0;
    let mode_octal = mode & 0o7777;
    if uid == 0 && has_suid {
        HostCheckResult {
            name: "softnet_suid".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "{} owned by root (uid=0) with mode {:04o}",
                resolved_path.display(),
                mode_octal
            ),
        }
    } else {
        HostCheckResult {
            name: "softnet_suid".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "{} has uid={} mode={:04o}; expected uid=0 and SUID bit (04755). Run: sudo chown root:wheel \"{}\" && sudo chmod 4755 \"{}\"",
                resolved_path.display(),
                uid,
                mode_octal,
                resolved_path.display(),
                resolved_path.display(),
            ),
        }
    }
}

/// Check `softnet` binary canonical target for `root` ownership (`st_uid == 0`) and SUID bit (`0o4000`).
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
        Ok(meta) => evaluate_softnet_permissions(meta.uid(), meta.mode(), &resolved),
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
    let id_needle = expected_identity.trim();
    let team_needle = expected_team_id.trim();
    if id_needle.is_empty() {
        return Err("configured signing_identity is empty".into());
    }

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
        if id_ok && team_ok {
            matches += 1;
        }
    }

    if matches > 0 {
        Ok(matches)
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
/// warning (or missing-file failure) is returned.
pub fn check_release_staging_signing_with_policy(
    project_id: &str,
    tf: &ProjectTestFlightConfig,
    security_bin: &Path,
    allow_sudo_probes: bool,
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
            match fs::File::open(kc_path) {
                Ok(_) => {
                    // Readable by the current unprivileged user; invoke `security_bin` directly without sudo.
                }
                Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                    return HostCheckResult {
                        name,
                        status: CheckStatus::Warn,
                        detail: format!(
                            "unprivileged_check_required: signing Keychain '{kc_path}' (signing_user='{}', profiles={}) is not readable by the current unprivileged user without sudo; verify via Terminal or CLI `tsf doctor`",
                            tf.signing_user,
                            tf.profiles.len()
                        ),
                    };
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    if is_signer_owned_path {
                        // A signer home directory that is missing or unreadable cannot be verified without sudo.
                        return HostCheckResult {
                            name,
                            status: CheckStatus::Warn,
                            detail: format!(
                                "unprivileged_check_required: isolated signer Keychain '{kc_path}' (signing_user='{}', profiles={}) not accessible unprivileged ({err}); run manual verification in Terminal or CLI `tsf doctor`",
                                tf.signing_user,
                                tf.profiles.len()
                            ),
                        };
                    }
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
        Ok(count) => HostCheckResult {
            name,
            status: CheckStatus::Pass,
            detail: format!(
                "found {count} valid '{}' signing identity(ies) for team '{}' with {} configured profile(s){warning_suffix}",
                tf.signing_identity,
                tf.team_id,
                tf.profiles.len()
            ),
        },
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
            out.push(check_release_staging_signing_with_policy(
                &project.project_id,
                tf,
                security_bin,
                allow_sudo_probes,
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
