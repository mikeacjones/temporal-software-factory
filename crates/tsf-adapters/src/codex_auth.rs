//! Factory-owned Codex OAuth credential store, host-serialized token refresh (`auth.openai.com`),
//! refreshless Runner `chatgptAuthTokens` staging, and direct `/backend-api/wham/usage` quota
//! preflight with optimistic degradation and circuit-breaker isolation (ADR-0006 amendment, `#91`, `#93`).

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::Command as TokioCommand;
use tokio::sync::Mutex as AsyncMutex;
use tsf_policy::harness::{QuotaPool, QuotaSnapshot, QuotaWindowSnapshot};
use tsf_policy::id::RunId;
use zeroize::Zeroizing;

use crate::ledger::{LedgerError, QuotaSnapshotRow, RunsLedger};

/// Default ChatGPT OAuth client ID used by `codex-cli 0.178.0` (`#93`).
pub const CODEX_OAUTH_CLIENT_ID: &str = "app_EMoamEEZ73f0CkXaXp7hrann";

/// Default OpenAI OAuth token refresh endpoint.
pub const CODEX_OAUTH_TOKEN_URL: &str = "https://auth.openai.com/oauth/token";

/// Direct ChatGPT usage/quota endpoint (zero inference cost, zero subprocess).
pub const CODEX_WHAM_USAGE_URL: &str = "https://chatgpt.com/backend-api/wham/usage";

/// Proactive host-side refresh lead time before JWT `exp` (`24 hours`, exceeding 40m max Run timeout).
pub const CODEX_PROACTIVE_REFRESH_LEAD_SECS: u64 = 24 * 60 * 60;

/// Fallback proactive refresh interval when `exp` is absent (`8 days`, matching Codex CLI).
pub const CODEX_FALLBACK_REFRESH_INTERVAL_SECS: u64 = 8 * 24 * 60 * 60;

/// Circuit breaker duration after a 404 or schema mismatch on `/backend-api/wham/usage` (15 minutes).
const USAGE_CIRCUIT_BREAKER_SECS: u64 = 15 * 60;

/// Process-wide host mutex serializing Codex OAuth refresh & quota preflight (`#93`).
static CODEX_PREFLIGHT_MUTEX: OnceLock<AsyncMutex<()>> = OnceLock::new();

/// Process-wide bounded circuit breaker / backoff deadline (epoch secs) for `/backend-api/wham/usage`.
static CODEX_USAGE_SUPPRESS_UNTIL_SECS: OnceLock<Mutex<u64>> = OnceLock::new();

fn codex_preflight_mutex() -> &'static AsyncMutex<()> {
    CODEX_PREFLIGHT_MUTEX.get_or_init(|| AsyncMutex::new(()))
}

fn usage_suppress_until() -> &'static Mutex<u64> {
    CODEX_USAGE_SUPPRESS_UNTIL_SECS.get_or_init(|| Mutex::new(0))
}

#[derive(Debug, Error)]
pub enum CodexAuthError {
    #[error("missing factory codex credentials in '{0}' (run `tsf auth bootstrap --login-codex`)")]
    MissingCredentials(PathBuf),

    #[error("invalid codex auth.json in '{path}': {detail}")]
    InvalidAuthFile { path: PathBuf, detail: String },

    #[error("codex OAuth authentication failed (PolicyStop): {0}")]
    AuthFailed(String),

    #[error("transient codex auth/quota HTTP error: {0}")]
    TransientHttp(String),

    #[error("ledger error recording codex quota snapshot: {0}")]
    Ledger(#[from] LedgerError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Canonical path to the factory-owned Codex auth directory (`<state_dir>/auth/codex-runner`).
pub fn codex_runner_auth_dir(state_dir: &Path) -> PathBuf {
    state_dir.join("auth").join("codex-runner")
}

/// Canonical path to the factory-owned Codex `auth.json` (`<state_dir>/auth/codex-runner/auth.json`).
pub fn codex_runner_auth_path(state_dir: &Path) -> PathBuf {
    codex_runner_auth_dir(state_dir).join("auth.json")
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct RawCodexAuthFile {
    #[serde(default)]
    auth_mode: Option<String>,
    #[serde(rename = "OPENAI_API_KEY", default)]
    openai_api_key: Option<Value>,
    #[serde(default)]
    last_refresh: Option<String>,
    #[serde(default)]
    tokens: Option<RawCodexTokens>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct RawCodexTokens {
    #[serde(default)]
    id_token: String,
    #[serde(default)]
    access_token: String,
    #[serde(default)]
    refresh_token: String,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    login_owner_id: Option<String>,
    #[serde(default)]
    oauth_provenance: Option<Value>,
}

/// Non-secret metadata summary for `tsf auth status` and `tsf doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexAuthSummary {
    pub auth_path: PathBuf,
    pub auth_mode: Option<String>,
    pub has_access_token: bool,
    pub has_refresh_token: bool,
    pub account_id: Option<String>,
    pub access_token_exp_secs: Option<u64>,
    pub last_refresh: Option<String>,
}

/// Inspect `<state_dir>/auth/codex-runner/auth.json` metadata without exposing any token bytes.
pub fn inspect_codex_auth_summary(state_dir: &Path) -> Result<CodexAuthSummary, CodexAuthError> {
    let path = codex_runner_auth_path(state_dir);
    if !path.is_file() {
        return Err(CodexAuthError::MissingCredentials(codex_runner_auth_dir(
            state_dir,
        )));
    }
    let raw = Zeroizing::new(fs::read_to_string(&path)?);
    let parsed: RawCodexAuthFile =
        serde_json::from_str(&raw).map_err(|e| CodexAuthError::InvalidAuthFile {
            path: path.clone(),
            detail: e.to_string(),
        })?;
    let tokens = parsed.tokens.as_ref();
    let access_exp = tokens.and_then(|t| decode_jwt_exp_secs(&t.access_token));
    Ok(CodexAuthSummary {
        auth_path: path,
        auth_mode: parsed.auth_mode,
        has_access_token: tokens.is_some_and(|t| !t.access_token.trim().is_empty()),
        has_refresh_token: tokens.is_some_and(|t| !t.refresh_token.trim().is_empty()),
        account_id: tokens.and_then(|t| t.account_id.clone()),
        access_token_exp_secs: access_exp,
        last_refresh: parsed.last_refresh,
    })
}

/// Synthesize a refreshless `auth.json` payload (`auth_mode: "chatgptAuthTokens"`,
/// `"refresh_token": ""`) from factory-owned `<state_dir>/auth/codex-runner/auth.json` (`#93`).
///
/// Guarantees the factory `refresh_token` NEVER enters disposable Runners and Runners never
/// contact `auth.openai.com`.
pub fn synthesize_refreshless_codex_auth_json(
    state_dir: &Path,
) -> Result<Zeroizing<String>, CodexAuthError> {
    let path = codex_runner_auth_path(state_dir);
    if !path.is_file() {
        return Err(CodexAuthError::MissingCredentials(codex_runner_auth_dir(
            state_dir,
        )));
    }
    let raw = Zeroizing::new(fs::read_to_string(&path)?);
    build_refreshless_auth_json_from_str(&raw, &path)
}

pub fn build_refreshless_auth_json_from_str(
    raw_auth_json: &str,
    source_path: &Path,
) -> Result<Zeroizing<String>, CodexAuthError> {
    let parsed: RawCodexAuthFile =
        serde_json::from_str(raw_auth_json).map_err(|e| CodexAuthError::InvalidAuthFile {
            path: source_path.to_path_buf(),
            detail: e.to_string(),
        })?;
    let Some(tokens) = parsed.tokens else {
        return Err(CodexAuthError::InvalidAuthFile {
            path: source_path.to_path_buf(),
            detail: "missing 'tokens' object in auth.json".into(),
        });
    };
    if tokens.access_token.trim().is_empty() {
        return Err(CodexAuthError::InvalidAuthFile {
            path: source_path.to_path_buf(),
            detail: "empty tokens.access_token in auth.json".into(),
        });
    }

    // `TokenData.refresh_token` is required (no `#[serde(default)]`) in `codex-cli 0.178.0`,
    // so emit `""` explicitly alongside `auth_mode: "chatgptAuthTokens"` (`#93`).
    let mut tok_obj = serde_json::Map::new();
    tok_obj.insert("id_token".into(), Value::String(tokens.id_token));
    tok_obj.insert("access_token".into(), Value::String(tokens.access_token));
    tok_obj.insert("refresh_token".into(), Value::String(String::new()));
    if let Some(acct) = tokens.account_id {
        tok_obj.insert("account_id".into(), Value::String(acct));
    }
    if let Some(owner) = tokens.login_owner_id {
        tok_obj.insert("login_owner_id".into(), Value::String(owner));
    }
    let last_refresh = parsed
        .last_refresh
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format_unix_rfc3339(current_epoch_secs()));
    let out = json!({
        "auth_mode": "chatgptAuthTokens",
        "OPENAI_API_KEY": Value::Null,
        "last_refresh": last_refresh,
        "tokens": Value::Object(tok_obj),
    });
    let serialized = serde_json::to_string_pretty(&out).map_err(|e| {
        CodexAuthError::InvalidAuthFile {
            path: source_path.to_path_buf(),
            detail: e.to_string(),
        }
    })?;
    Ok(Zeroizing::new(serialized))
}

/// Advisory `flock` guard on `<auth_dir>/auth.json.lock` to serialize cross-process OAuth refresh.
struct FileLockGuard {
    file: fs::File,
}

impl FileLockGuard {
    fn acquire(lock_path: &Path) -> Result<Self, std::io::Error> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        // SAFETY: `file.as_raw_fd()` is an open valid file descriptor owned by `file`.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { file })
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.file.as_raw_fd()` is valid until `self.file` drops right after this.
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn should_refresh_tokens(parsed: &RawCodexAuthFile, now_secs: u64) -> bool {
    let Some(tokens) = parsed.tokens.as_ref() else {
        return false;
    };
    if tokens.refresh_token.trim().is_empty() {
        return false;
    }
    if let Some(exp) = decode_jwt_exp_secs(&tokens.access_token) {
        return exp <= now_secs.saturating_add(CODEX_PROACTIVE_REFRESH_LEAD_SECS);
    }
    if let Some(last) = parsed.last_refresh.as_deref()
        && let Some(last_ms) = crate::harness::parse_rfc3339_ms(last)
    {
        let last_secs = last_ms / 1_000;
        return now_secs.saturating_sub(last_secs) >= CODEX_FALLBACK_REFRESH_INTERVAL_SECS;
    }
    false
}

fn refresh_endpoint_for(parsed: &RawCodexAuthFile) -> String {
    if let Some(issuer) = parsed
        .tokens
        .as_ref()
        .and_then(|t| t.oauth_provenance.as_ref())
        .and_then(|p| p.get("issuer"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| s.starts_with("https://"))
    {
        return format!("{}/oauth/token", issuer.trim_end_matches('/'));
    }
    CODEX_OAUTH_TOKEN_URL.to_string()
}

/// Ensure `<state_dir>/auth/codex-runner/auth.json` has a fresh `access_token` (proactively
/// refreshing host-side under process mutex + `flock` when `exp - now < 24h` or `force_refresh`),
/// atomically persisting any rotated `refresh_token`, and returning `(access_token, account_id)`.
pub async fn ensure_fresh_codex_access_token(
    state_dir: &Path,
    now_secs: u64,
    force_refresh: bool,
) -> Result<(Zeroizing<String>, Option<String>), CodexAuthError> {
    let _mutex = codex_preflight_mutex().lock().await;
    let auth_dir = codex_runner_auth_dir(state_dir);
    let auth_path = codex_runner_auth_path(state_dir);
    if !auth_path.is_file() {
        return Err(CodexAuthError::MissingCredentials(auth_dir));
    }

    let _flock = FileLockGuard::acquire(&auth_dir.join("auth.json.lock"))?;
    let raw = Zeroizing::new(fs::read_to_string(&auth_path)?);
    let mut parsed: RawCodexAuthFile =
        serde_json::from_str(&raw).map_err(|e| CodexAuthError::InvalidAuthFile {
            path: auth_path.clone(),
            detail: e.to_string(),
        })?;

    if force_refresh || should_refresh_tokens(&parsed, now_secs) {
        let refresh_tok = parsed
            .tokens
            .as_ref()
            .map(|t| t.refresh_token.clone())
            .unwrap_or_default();
        if refresh_tok.trim().is_empty() {
            return Err(CodexAuthError::AuthFailed(
                "codex access_token requires refresh but refresh_token is empty; run `tsf auth bootstrap --login-codex`"
                    .into(),
            ));
        }

        let token_url = refresh_endpoint_for(&parsed);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(45))
            .build()
            .map_err(|e| CodexAuthError::TransientHttp(e.to_string()))?;

        let resp = client
            .post(&token_url)
            .header("Content-Type", "application/json")
            .json(&json!({
                "client_id": CODEX_OAUTH_CLIENT_ID,
                "grant_type": "refresh_token",
                "refresh_token": refresh_tok,
                "refresh_reason": "tsf_host_preflight",
            }))
            .send()
            .await
            .map_err(|e| CodexAuthError::TransientHttp(format!("OAuth refresh request failed: {e}")))?;

        let status = resp.status();
        let body = Zeroizing::new(resp.text().await.unwrap_or_default());
        if !status.is_success() {
            let lower = body.to_ascii_lowercase();
            if status.as_u16() == 400
                || status.as_u16() == 401
                || status.as_u16() == 403
                || lower.contains("invalid_grant")
                || lower.contains("refresh_token_reused")
                || lower.contains("refresh_token_invalidated")
                || lower.contains("refresh_token_expired")
            {
                return Err(CodexAuthError::AuthFailed(format!(
                    "OAuth refresh rejected (HTTP {}): {}",
                    status.as_u16(),
                    truncate_safe_error(&body)
                )));
            }
            return Err(CodexAuthError::TransientHttp(format!(
                "OAuth refresh HTTP {}: {}",
                status.as_u16(),
                truncate_safe_error(&body)
            )));
        }

        let refreshed: Value = serde_json::from_str(&body).map_err(|e| {
            CodexAuthError::TransientHttp(format!("malformed OAuth refresh JSON: {e}"))
        })?;
        let new_access = refreshed
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                CodexAuthError::TransientHttp("OAuth refresh response missing access_token".into())
            })?
            .to_string();
        let new_id = refreshed
            .get("id_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let new_refresh = refreshed
            .get("refresh_token")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        if let Some(tokens) = parsed.tokens.as_mut() {
            tokens.access_token = new_access;
            if let Some(id_tok) = new_id {
                tokens.id_token = id_tok;
            }
            if let Some(ref_tok) = new_refresh {
                tokens.refresh_token = ref_tok;
            }
        }
        parsed.last_refresh = Some(format_unix_rfc3339(now_secs));

        let serialized = Zeroizing::new(serde_json::to_string_pretty(&parsed).map_err(|e| {
            CodexAuthError::InvalidAuthFile {
                path: auth_path.clone(),
                detail: e.to_string(),
            }
        })?);
        atomic_write_0600(&auth_path, serialized.as_bytes())?;
    }

    let tokens = parsed
        .tokens
        .ok_or_else(|| CodexAuthError::InvalidAuthFile {
            path: auth_path.clone(),
            detail: "missing tokens".into(),
        })?;
    if tokens.access_token.trim().is_empty() {
        return Err(CodexAuthError::AuthFailed(
            "empty codex access_token; run `tsf auth bootstrap --login-codex`".into(),
        ));
    }
    Ok((Zeroizing::new(tokens.access_token), tokens.account_id))
}

/// Parse `GET https://chatgpt.com/backend-api/wham/usage` JSON into a normalized [`QuotaSnapshot`]
/// for `QuotaPool::CodexChatgpt` (`#93`, `#95`).
///
/// Aggregates remaining capacity as the minimum remaining fraction across active windows, and when
/// multiple windows block execution computes the **latest** blocking reset within the pool.
pub fn parse_codex_wham_usage_json(raw: &str, now_ms: u64) -> Result<QuotaSnapshot, String> {
    let v: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid wham/usage JSON: {e}"))?;
    let rl = v
        .get("rate_limit")
        .and_then(Value::as_object)
        .ok_or_else(|| "wham/usage JSON missing 'rate_limit' object".to_string())?;

    let allowed = rl.get("allowed").and_then(Value::as_bool).unwrap_or(true);
    let limit_reached = rl
        .get("limit_reached")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut windows = Vec::new();
    let mut min_remaining: Option<f64> = None;
    let mut latest_blocking_reset: Option<u64> = None;
    let mut any_reset: Option<u64> = None;

    for (key, label) in [
        ("primary_window", "primary"),
        ("secondary_window", "secondary"),
    ] {
        let Some(win) = rl.get(key).and_then(Value::as_object) else {
            continue;
        };
        let Some(used_pct) = win.get("used_percent").and_then(Value::as_f64) else {
            continue;
        };
        if !used_pct.is_finite() {
            continue;
        }
        let rem = (1.0 - (used_pct / 100.0)).clamp(0.0, 1.0);
        let reset_ms = win
            .get("reset_at")
            .and_then(Value::as_u64)
            .map(normalize_epoch_to_ms)
            .or_else(|| {
                win.get("reset_after_seconds")
                    .and_then(Value::as_u64)
                    .map(|s| now_ms.saturating_add(s.saturating_mul(1_000)))
            });
        let win_secs = win.get("limit_window_seconds").and_then(Value::as_u64);
        let win_name = match win_secs {
            Some(s) if s >= 86_400 => format!("{}d", s / 86_400),
            Some(s) if s >= 3_600 => format!("{}h", s / 3_600),
            Some(s) => format!("{s}s"),
            None => label.to_string(),
        };

        min_remaining = Some(match min_remaining {
            Some(cur) => cur.min(rem),
            None => rem,
        });
        if let Some(r) = reset_ms {
            any_reset = Some(match any_reset {
                Some(cur) => cur.max(r),
                None => r,
            });
            if rem <= 0.0 || !allowed || limit_reached {
                latest_blocking_reset = Some(match latest_blocking_reset {
                    Some(cur) => cur.max(r),
                    None => r,
                });
            }
        }
        windows.push(QuotaWindowSnapshot {
            id: format!("codex-{label}"),
            window: win_name,
            remaining_fraction: rem,
            resets_at_ms: reset_ms,
        });
    }

    let rejected = !allowed || limit_reached || min_remaining.is_some_and(|r| r <= 0.0);
    let resets_at_ms = if rejected {
        latest_blocking_reset.or(any_reset)
    } else {
        any_reset
    };

    Ok(QuotaSnapshot {
        pool: QuotaPool::CodexChatgpt,
        remaining_fraction: min_remaining,
        windows,
        rejected,
        resets_at_ms,
        observed_at_ms: now_ms,
    })
}

/// Host-side Codex preflight: ensures a fresh OAuth access token, probes
/// `GET https://chatgpt.com/backend-api/wham/usage` (honoring circuit breaker & optimistic
/// unknown degradation on 404/429/5xx/schema mismatch), and persists valid snapshots into
/// `runs-ledger.db` under `"codex:chatgpt"` (`#93`, `#95`).
pub async fn preflight_codex_quota(
    state_dir: &Path,
    source_run_id: Option<RunId>,
    ledger: &Arc<Mutex<RunsLedger>>,
    now_ms: u64,
) -> Result<Option<QuotaSnapshot>, CodexAuthError> {
    let now_secs = now_ms / 1_000;
    let (access_token, account_id) = ensure_fresh_codex_access_token(state_dir, now_secs, false).await?;

    // Check bounded usage-endpoint circuit breaker / Retry-After suppression.
    if let Ok(guard) = usage_suppress_until().lock()
        && now_secs < *guard
    {
        return Ok(None);
    }

    match fetch_wham_usage_once(&access_token, account_id.as_deref(), now_ms).await {
        WhamFetchOutcome::Ok(snap) => {
            persist_codex_quota_snapshot(ledger, &snap, source_run_id, now_ms)?;
            Ok(Some(snap))
        }
        WhamFetchOutcome::Unauthorized => {
            // Re-check credentials under lock, force one refresh, and retry once (`#95`).
            let (fresh_tok, fresh_acct) =
                ensure_fresh_codex_access_token(state_dir, now_secs, true).await?;
            match fetch_wham_usage_once(&fresh_tok, fresh_acct.as_deref(), now_ms).await {
                WhamFetchOutcome::Ok(snap) => {
                    persist_codex_quota_snapshot(ledger, &snap, source_run_id, now_ms)?;
                    Ok(Some(snap))
                }
                WhamFetchOutcome::Unauthorized => Err(CodexAuthError::AuthFailed(
                    "wham/usage returned HTTP 401 after OAuth refresh; re-run `tsf auth bootstrap --login-codex`"
                        .into(),
                )),
                WhamFetchOutcome::Suppress { until_secs, reason } => {
                    trip_usage_circuit_breaker(until_secs);
                    tracing::warn!(reason = %reason, "codex wham/usage preflight suppressed; using optimistic/cached quota");
                    Ok(None)
                }
                WhamFetchOutcome::Transient(reason) => {
                    tracing::warn!(reason = %reason, "codex wham/usage transient failure; using optimistic/cached quota");
                    Ok(None)
                }
            }
        }
        WhamFetchOutcome::Suppress { until_secs, reason } => {
            trip_usage_circuit_breaker(until_secs);
            tracing::warn!(reason = %reason, "codex wham/usage preflight suppressed; using optimistic/cached quota");
            Ok(None)
        }
        WhamFetchOutcome::Transient(reason) => {
            tracing::warn!(reason = %reason, "codex wham/usage transient failure; using optimistic/cached quota");
            Ok(None)
        }
    }
}

enum WhamFetchOutcome {
    Ok(QuotaSnapshot),
    Unauthorized,
    Suppress { until_secs: u64, reason: String },
    Transient(String),
}

async fn fetch_wham_usage_once(
    access_token: &str,
    account_id: Option<&str>,
    now_ms: u64,
) -> WhamFetchOutcome {
    let now_secs = now_ms / 1_000;
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()
    else {
        return WhamFetchOutcome::Transient("failed to build HTTP client".into());
    };
    let mut req = client
        .get(CODEX_WHAM_USAGE_URL)
        .header("Authorization", format!("Bearer {access_token}"))
        .header("Accept", "application/json");
    if let Some(acct) = account_id.filter(|s| !s.trim().is_empty()) {
        req = req.header("ChatGPT-Account-Id", acct);
    }

    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => return WhamFetchOutcome::Transient(format!("HTTP error: {e}")),
    };
    let status = resp.status();
    if status.as_u16() == 401 {
        return WhamFetchOutcome::Unauthorized;
    }
    if status.as_u16() == 404 {
        return WhamFetchOutcome::Suppress {
            until_secs: now_secs.saturating_add(USAGE_CIRCUIT_BREAKER_SECS),
            reason: "wham/usage returned HTTP 404".into(),
        };
    }
    if status.as_u16() == 429 {
        let retry_after = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(60)
            .clamp(30, USAGE_CIRCUIT_BREAKER_SECS);
        return WhamFetchOutcome::Suppress {
            until_secs: now_secs.saturating_add(retry_after),
            reason: format!("wham/usage returned HTTP 429 (backing off {retry_after}s)"),
        };
    }
    if !status.is_success() {
        return WhamFetchOutcome::Transient(format!("wham/usage HTTP {}", status.as_u16()));
    }
    let body = match resp.text().await {
        Ok(b) => b,
        Err(e) => return WhamFetchOutcome::Transient(format!("failed reading body: {e}")),
    };
    match parse_codex_wham_usage_json(&body, now_ms) {
        Ok(snap) => WhamFetchOutcome::Ok(snap),
        Err(err) => WhamFetchOutcome::Suppress {
            until_secs: now_secs.saturating_add(USAGE_CIRCUIT_BREAKER_SECS),
            reason: format!("wham/usage schema mismatch: {err}"),
        },
    }
}

fn trip_usage_circuit_breaker(until_secs: u64) {
    if let Ok(mut guard) = usage_suppress_until().lock() {
        *guard = (*guard).max(until_secs);
    }
}

fn persist_codex_quota_snapshot(
    ledger: &Arc<Mutex<RunsLedger>>,
    snap: &QuotaSnapshot,
    source_run_id: Option<RunId>,
    now_ms: u64,
) -> Result<(), LedgerError> {
    let Some(frac) = snap.remaining_fraction else {
        return Ok(());
    };
    let guard = ledger.lock().expect("poisoned ledger lock");
    let row = QuotaSnapshotRow {
        snapshot_id: format!("qs-{}-codex_chatgpt", now_ms),
        captured_at_ms: now_ms as i64,
        pool: QuotaPool::CodexChatgpt.as_str().to_string(),
        remaining_fraction: frac,
        resets_at_ms: snap.resets_at_ms.map(|v| v as i64),
        source_run_ulid: source_run_id.map(|r| r.to_string()),
    };
    guard.insert_quota_snapshot(&row)
}

/// Optional host-side diagnostic helper for `tsf doctor`: runs a short-lived one-shot
/// `codex app-server --stdio` JSON-RPC handshake (`initialize` -> `initialized` ->
/// `account/rateLimits/read`), keeping stdin open until `id: 2` arrives and then closing cleanly.
pub async fn probe_codex_app_server_rate_limits(
    codex_bin: &str,
    auth_dir: &Path,
) -> Result<Value, String> {
    let mut child = TokioCommand::new(codex_bin)
        .args(["app-server", "--stdio"])
        .env("CODEX_HOME", auth_dir)
        .env_remove("OPENAI_API_KEY")
        .env_remove("CODEX_API_KEY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("failed to spawn '{codex_bin} app-server --stdio': {e}"))?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| "missing app-server stdin".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "missing app-server stdout".to_string())?;
    let mut lines = BufReader::new(stdout).lines();

    let init_msg = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"tsf-doctor","version":"0.1.0"}}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"account/rateLimits/read","params":{}}"#,
        "\n",
    );
    stdin
        .write_all(init_msg.as_bytes())
        .await
        .map_err(|e| format!("failed writing app-server requests: {e}"))?;
    stdin
        .flush()
        .await
        .map_err(|e| format!("failed flushing app-server stdin: {e}"))?;

    let result = tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(line)) = lines.next_line().await {
            let trimmed = line.trim();
            if trimmed.is_empty() || !trimmed.starts_with('{') {
                continue;
            }
            if let Ok(v) = serde_json::from_str::<Value>(trimmed)
                && v.get("id").and_then(Value::as_i64) == Some(2)
            {
                if let Some(err) = v.get("error") {
                    return Err(format!("account/rateLimits/read error: {err}"));
                }
                return Ok(v.get("result").cloned().unwrap_or(Value::Null));
            }
        }
        Err("codex app-server closed stdout before id=2 response".to_string())
    })
    .await
    .map_err(|_| "codex app-server rateLimits probe timed out after 10s".to_string())?;

    // Close stdin cleanly so `codex app-server` exits 0 without hanging (`#92`).
    drop(stdin);
    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    result
}

/// Decode `exp` (Unix seconds) from a JWT payload without verifying signature or logging tokens.
pub fn decode_jwt_exp_secs(jwt: &str) -> Option<u64> {
    let payload_b64 = jwt.split('.').nth(1)?;
    let bytes = decode_base64url(payload_b64)?;
    let parsed: Value = serde_json::from_slice(&bytes).ok()?;
    parsed.get("exp").and_then(Value::as_u64)
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for ch in input.bytes() {
        let val = match ch {
            b'A'..=b'Z' => (ch - b'A') as u32,
            b'a'..=b'z' => (ch - b'a' + 26) as u32,
            b'0'..=b'9' => (ch - b'0' + 52) as u32,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn normalize_epoch_to_ms(raw: u64) -> u64 {
    if raw < 100_000_000_000 {
        raw.saturating_mul(1_000)
    } else {
        raw
    }
}

fn truncate_safe_error(body: &str) -> String {
    let trimmed = body.trim();
    if trimmed.len() <= 240 {
        trimmed.to_string()
    } else {
        format!("{}...", &trimmed[..240])
    }
}

fn atomic_write_0600(dest: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = dest.with_extension(format!("tmp.{}", std::process::id()));
    {
        let mut f = fs::File::create(&tmp)?;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dest)?;
    Ok(())
}

fn format_unix_rfc3339(secs: u64) -> String {
    // Simple UTC timestamp formatting (`YYYY-MM-DDTHH:MM:SSZ`) for `last_refresh`.
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refreshless_auth_strips_refresh_token_and_sets_chatgpt_auth_tokens_mode() {
        let src = r#"{
            "auth_mode": "chatgpt",
            "OPENAI_API_KEY": null,
            "last_refresh": "2026-12-14T16:31:56Z",
            "tokens": {
                "id_token": "id-123",
                "access_token": "acc-456",
                "refresh_token": "SECRET-REFRESH-TOKEN",
                "account_id": "acct-789"
            }
        }"#;
        let out = build_refreshless_auth_json_from_str(src, Path::new("/tmp/auth.json")).unwrap();
        assert!(!out.contains("SECRET-REFRESH-TOKEN"));
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["auth_mode"], "chatgptAuthTokens");
        assert_eq!(parsed["last_refresh"], "2026-12-14T16:31:56Z");
        assert_eq!(parsed["tokens"]["access_token"], "acc-456");
        assert_eq!(parsed["tokens"]["refresh_token"], "");
        assert_eq!(parsed["tokens"]["account_id"], "acct-789");
    }

    #[test]
    fn wham_usage_parser_aggregates_min_remaining_and_latest_blocking_reset() {
        let raw = r#"{
            "plan_type": "pro",
            "rate_limit": {
                "allowed": false,
                "limit_reached": true,
                "primary_window": {
                    "used_percent": 100.0,
                    "limit_window_seconds": 18000,
                    "reset_at": 1797500000
                },
                "secondary_window": {
                    "used_percent": 100.0,
                    "limit_window_seconds": 604800,
                    "reset_at": 1797900000
                }
            }
        }"#;
        let snap = parse_codex_wham_usage_json(raw, 1_797_400_000_000).unwrap();
        assert_eq!(snap.pool, QuotaPool::CodexChatgpt);
        assert!(snap.rejected);
        assert_eq!(snap.remaining_fraction, Some(0.0));
        // Must take the LATEST blocking reset across windows within the pool!
        assert_eq!(snap.resets_at_ms, Some(1_797_900_000_000));
        assert_eq!(snap.windows.len(), 2);
    }

    #[test]
    fn decode_jwt_exp_extracts_timestamp() {
        // payload `{"exp":1800000000}` -> base64url `eyJleHAiOjE4MDAwMDAwMDB9`
        let jwt = "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjE4MDAwMDAwMDB9.sig";
        assert_eq!(decode_jwt_exp_secs(jwt), Some(1_800_000_000));
    }
}
