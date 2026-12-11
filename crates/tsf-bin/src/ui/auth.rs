//! Stateless Keychain-backed `Authorization: Bearer <secret>` verification, DNS-rebinding `Host`
//! allowlist validation, and anti-browser (`Origin` / `Sec-Fetch-*` -> `403`) middleware for the
//! headless `:7334` `/api/v1/*` Operator console API (`#56`, Spec §1.2, §1.4, ADR-0014).

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tsf_policy::ui::{extract_bearer_token, validate_headless_api_request_headers};

use crate::auth::DEFAULT_UI_SECRET_ACCOUNT;
use crate::ui::UiConsoleState;

/// Middleware enforcing anti-browser (`Origin` / `Sec-Fetch-*` -> `403`), DNS-rebinding `Host`
/// allowlist (`403`), and constant-time Keychain `Authorization: Bearer <secret>` (`401` with
/// `WWW-Authenticate: Bearer`) across all `:7334` `/api/v1/*` routes.
pub async fn enforce_console_api_auth(
    State(state): State<Arc<UiConsoleState>>,
    req: Request,
    next: Next,
) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok());

    if let Err(err) = validate_headless_api_request_headers(
        host,
        req.headers().keys().map(|k| k.as_str()),
        &state.ui_allowed_cidrs,
    ) {
        tracing::warn!(error = %err, "rejected :7334 /api/v1 request failing Host/anti-browser policy");
        return (
            StatusCode::FORBIDDEN,
            Json(json!({ "error": err.to_string() })),
        )
            .into_response();
    }

    if let Err(resp) = state.require_bearer_auth(req.headers()) {
        return resp;
    }

    next.run(req).await
}

impl UiConsoleState {
    /// Verify `Authorization: Bearer <secret>` in constant time against `tsf-ui-operator-secret`
    /// stored in `tsf.keychain-db`, returning `401 Unauthorized` (`WWW-Authenticate: Bearer`)
    /// whenever missing, malformed, or mismatched.
    pub fn require_bearer_auth(&self, headers: &HeaderMap) -> Result<(), Response> {
        let mut auth_values = headers.get_all(header::AUTHORIZATION).iter();
        let Some(raw_header) = auth_values.next() else {
            return Err(unauthorized_bearer_response(
                "missing Authorization: Bearer header",
            ));
        };
        if auth_values.next().is_some() {
            return Err(unauthorized_bearer_response(
                "multiple Authorization headers are not permitted",
            ));
        }

        let Ok(raw_str) = raw_header.to_str() else {
            return Err(unauthorized_bearer_response(
                "malformed Authorization header",
            ));
        };
        let Some(candidate) = extract_bearer_token(raw_str) else {
            return Err(unauthorized_bearer_response(
                "expected Authorization: Bearer <token>",
            ));
        };

        let stored_raw = match self.secret_store.read_secret(DEFAULT_UI_SECRET_ACCOUNT) {
            Ok(bytes) => bytes,
            Err(err) => {
                tracing::warn!(
                    account = DEFAULT_UI_SECRET_ACCOUNT,
                    error = %err,
                    "operator bearer secret unavailable in keychain"
                );
                return Err(unauthorized_bearer_response(
                    "operator bearer secret not initialized; run `tsf console pair` or `tsf auth bootstrap --init-keychain`",
                ));
            }
        };

        let expected = trim_ascii_whitespace(stored_raw.as_slice());
        if expected.is_empty() || verify_slices_are_equal(expected, candidate.as_bytes()).is_err() {
            tracing::warn!("rejected :7334 /api/v1 request with invalid bearer token");
            return Err(unauthorized_bearer_response("invalid operator bearer token"));
        }

        Ok(())
    }
}

pub(crate) fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn unauthorized_bearer_response(message: &str) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": message })),
    )
        .into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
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
