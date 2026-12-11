//! Keychain-backed `#token` -> `HttpOnly; SameSite=Strict` session cookie exchange,
//! `x-tsf-csrf` write-header verification, and `Host`/`Origin` middleware for `:7334` **`tsf ui`**
//! (`#43`, `#44`, Spec §1.2, §1.4, ADR-0012).

use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tsf_adapters::keychain::random_hex;
use tsf_policy::ui::validate_ui_origin_header;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::auth::DEFAULT_UI_SECRET_ACCOUNT;
use crate::ui::UiConsoleState;

/// Session cookie name issued by `POST /ui/api/session` (`HttpOnly; SameSite=Strict`).
pub const UI_SESSION_COOKIE_NAME: &str = "tsf_ui_session";

/// CSRF header required on all authenticated state-changing `:7334` endpoints.
pub const UI_CSRF_HEADER_NAME: &str = "x-tsf-csrf";

/// Sliding/fixed lifetime (`30 days`) for operator sessions across desktop and WireGuard iOS.
pub const UI_SESSION_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// Maximum concurrent in-memory sessions before evicting the oldest session.
pub const MAX_ACTIVE_UI_SESSIONS: usize = 64;

/// Active authenticated operator session entry.
#[derive(Debug, Clone)]
pub struct UiSessionEntry {
    pub session_id: Zeroizing<String>,
    pub csrf_token: String,
    pub created_at_ms: i64,
    pub expires_at_ms: i64,
}

/// Thread-safe in-memory operator session store for `:7334`.
#[derive(Default)]
pub struct UiSessionStore {
    entries: Mutex<Vec<UiSessionEntry>>,
}

impl UiSessionStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mint and store a fresh `(session_id, csrf_token)` pair expiring at `now_ms + UI_SESSION_TTL_SECS * 1000`.
    pub fn create_session(&self, now_ms: i64) -> Result<UiSessionEntry, StatusCode> {
        let session_id = random_hex(32).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let csrf_token = random_hex(32)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .to_string();
        let ttl_ms = (UI_SESSION_TTL_SECS as i64).saturating_mul(1_000);
        let entry = UiSessionEntry {
            session_id,
            csrf_token,
            created_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl_ms),
        };

        let mut guard = self.entries.lock().expect("ui session store mutex");
        guard.retain(|e| e.expires_at_ms > now_ms);
        if guard.len() >= MAX_ACTIVE_UI_SESSIONS {
            guard.remove(0);
        }
        guard.push(entry.clone());
        Ok(entry)
    }

    /// Look up a valid, non-expired session matching `candidate_session_id` in constant time.
    pub fn find_valid_session(&self, candidate_session_id: &str, now_ms: i64) -> Option<UiSessionEntry> {
        let candidate = candidate_session_id.trim();
        if candidate.is_empty() {
            return None;
        }
        let mut guard = self.entries.lock().expect("ui session store mutex");
        guard.retain(|e| e.expires_at_ms > now_ms);

        let mut matched: Option<UiSessionEntry> = None;
        for entry in guard.iter() {
            if verify_slices_are_equal(entry.session_id.as_bytes(), candidate.as_bytes()).is_ok()
                && matched.is_none()
            {
                matched = Some(entry.clone());
            }
        }
        matched
    }

    /// Revoke the session matching `session_id`.
    pub fn revoke_session(&self, session_id: &str) {
        let target = session_id.trim();
        if target.is_empty() {
            return;
        }
        let mut guard = self.entries.lock().expect("ui session store mutex");
        guard.retain(|e| {
            verify_slices_are_equal(e.session_id.as_bytes(), target.as_bytes()).is_err()
        });
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SessionExchangeRequest {
    pub token: String,
}

#[derive(Debug, Serialize)]
pub struct SessionExchangeResponse {
    pub authenticated: bool,
    pub csrf_token: String,
    pub expires_at_ms: i64,
}

/// Middleware enforcing DNS-rebinding `Host` and cross-site `Origin` policy across `:7334` Board routes.
pub async fn enforce_ui_host_and_origin(
    State(state): State<Arc<UiConsoleState>>,
    req: Request,
    next: Next,
) -> Response {
    let is_state_changing = !matches!(
        *req.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok());
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok());

    if let Err(err) =
        validate_ui_origin_header(origin, host, is_state_changing, &state.ui_allowed_cidrs)
    {
        tracing::warn!(error = %err, "rejected :7334 UI request failing Host/Origin policy");
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    next.run(req).await
}

/// `POST /ui/api/session` — exchanges the Keychain `#token` bootstrap secret for an
/// `HttpOnly; SameSite=Strict` session cookie and per-session `x-tsf-csrf` token.
pub async fn handle_create_session(
    State(state): State<Arc<UiConsoleState>>,
    Json(body): Json<SessionExchangeRequest>,
) -> Response {
    let candidate = body.token.trim();
    if candidate.is_empty() {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "missing bootstrap token" })),
        )
            .into_response();
    }

    let stored_raw = match state.secret_store.read_secret(DEFAULT_UI_SECRET_ACCOUNT) {
        Ok(bytes) => bytes,
        Err(err) => {
            tracing::warn!(
                account = DEFAULT_UI_SECRET_ACCOUNT,
                error = %err,
                "tsf ui operator secret unavailable in keychain"
            );
            return (
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "operator UI secret not initialized; run `tsf auth bootstrap --init-keychain`" })),
            )
                .into_response();
        }
    };

    let expected = trim_ascii_whitespace(stored_raw.as_slice());
    if expected.is_empty()
        || verify_slices_are_equal(expected, candidate.as_bytes()).is_err()
    {
        tracing::warn!("rejected :7334 session exchange with invalid bootstrap token");
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid operator token" })),
        )
            .into_response();
    }

    let now_ms = current_unix_ms();
    let entry = match state.sessions.create_session(now_ms) {
        Ok(e) => e,
        Err(code) => {
            return (code, Json(json!({ "error": "failed to mint UI session" }))).into_response();
        }
    };

    let cookie_val = format!(
        "{}={}; Path=/; HttpOnly; SameSite=Strict; Max-Age={}",
        UI_SESSION_COOKIE_NAME,
        entry.session_id.as_str(),
        UI_SESSION_TTL_SECS
    );

    let mut resp = (
        StatusCode::OK,
        Json(SessionExchangeResponse {
            authenticated: true,
            csrf_token: entry.csrf_token.clone(),
            expires_at_ms: entry.expires_at_ms,
        }),
    )
        .into_response();

    let headers = resp.headers_mut();
    if let Ok(hv) = HeaderValue::from_str(&cookie_val) {
        headers.insert(header::SET_COOKIE, hv);
    }
    if let Ok(hv) = HeaderValue::from_str(&entry.csrf_token) {
        headers.insert(UI_CSRF_HEADER_NAME, hv);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// `GET /ui/api/session` — checks whether the caller holds a valid `HttpOnly` session cookie
/// and returns its bound `x-tsf-csrf` token so browser page reloads stay authenticated after `#token` scrubbing.
pub async fn handle_get_session(
    State(state): State<Arc<UiConsoleState>>,
    headers: HeaderMap,
) -> Response {
    let now_ms = current_unix_ms();
    let entry = match state.require_valid_session(&headers, now_ms) {
        Ok(e) => e,
        Err(resp) => return resp,
    };

    let mut resp = (
        StatusCode::OK,
        Json(SessionExchangeResponse {
            authenticated: true,
            csrf_token: entry.csrf_token.clone(),
            expires_at_ms: entry.expires_at_ms,
        }),
    )
        .into_response();
    if let Ok(hv) = HeaderValue::from_str(&entry.csrf_token) {
        resp.headers_mut().insert(UI_CSRF_HEADER_NAME, hv);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// `POST /ui/api/logout` — revokes the caller's session and clears the `HttpOnly` session cookie
/// (enforcing session cookie + `Origin` + `x-tsf-csrf`).
pub async fn handle_logout(
    State(state): State<Arc<UiConsoleState>>,
    headers: HeaderMap,
) -> Response {
    let now_ms = current_unix_ms();
    let entry = match state.require_valid_session_and_csrf(&headers, now_ms) {
        Ok(e) => e,
        Err(resp) => return resp,
    };

    state.sessions.revoke_session(entry.session_id.as_str());

    let clear_cookie = format!(
        "{UI_SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
    );
    let mut resp = (StatusCode::OK, Json(json!({ "authenticated": false }))).into_response();
    if let Ok(hv) = HeaderValue::from_str(&clear_cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, hv);
    }
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

impl UiConsoleState {
    /// Validate the `tsf_ui_session` cookie on read-only `/ui/api/*` endpoints.
    pub fn require_valid_session(
        &self,
        headers: &HeaderMap,
        now_ms: i64,
    ) -> Result<UiSessionEntry, Response> {
        let Some(cookie_id) = extract_cookie(headers, UI_SESSION_COOKIE_NAME) else {
            return Err((
                StatusCode::UNAUTHORIZED,
                Json(json!({ "error": "missing session cookie" })),
            )
                .into_response());
        };
        self.sessions
            .find_valid_session(&cookie_id, now_ms)
            .ok_or_else(|| {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({ "error": "invalid or expired session" })),
                )
                    .into_response()
            })
    }

    /// Validate BOTH the `tsf_ui_session` cookie AND its bound `x-tsf-csrf` header in constant time
    /// on state-changing `:7334` endpoints (`POST /ui/api/logout` and `#44` HITL write-through routes).
    pub fn require_valid_session_and_csrf(
        &self,
        headers: &HeaderMap,
        now_ms: i64,
    ) -> Result<UiSessionEntry, Response> {
        let entry = self.require_valid_session(headers, now_ms)?;
        let Some(csrf) = headers
            .get(UI_CSRF_HEADER_NAME)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "missing x-tsf-csrf header" })),
            )
                .into_response());
        };

        if verify_slices_are_equal(entry.csrf_token.as_bytes(), csrf.as_bytes()).is_err() {
            return Err((
                StatusCode::FORBIDDEN,
                Json(json!({ "error": "invalid x-tsf-csrf token" })),
            )
                .into_response());
        }

        Ok(entry)
    }
}

pub(crate) fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn extract_cookie(headers: &HeaderMap, target_name: &str) -> Option<Zeroizing<String>> {
    for val in headers.get_all(header::COOKIE) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if let Some((name, value)) = trimmed.split_once('=')
                && name.trim() == target_name
            {
                let clean = value.trim();
                if !clean.is_empty() {
                    return Some(Zeroizing::new(clean.to_string()));
                }
            }
        }
    }
    None
}

fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &bytes[start..end]
}
