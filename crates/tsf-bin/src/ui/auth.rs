//! Clean-cutover per-device Bearer verification (`:7334` TLS), Local Mac UDS capability
//! verification (`console-local.sock`), active SSE stream revocation registry, DNS-rebinding
//! `Host` allowlist validation, and anti-browser (`Origin` / `Sec-Fetch-*` -> `403`) middleware
//! (Spec §3.1–§3.2, §5.3, ADR-0014 amended, ADR-0017).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use tokio::sync::oneshot;
use tsf_adapters::console_auth::ConsoleAuthError;
use tsf_policy::console_contracts::{
    CallerAuthority, ConsoleDevicePlatform, ERROR_CODE_LEGACY_SECRET_RETIRED,
};
use tsf_policy::ui::{extract_bearer_token, validate_headless_api_request_headers};
use zeroize::Zeroizing;

use crate::auth::DEFAULT_UI_SECRET_ACCOUNT;
use crate::ui::UiConsoleState;

/// Header carrying the ephemeral 256-bit per-launch capability on `console-local.sock` (Spec §5.3).
pub const LOCAL_CAPABILITY_HEADER: &str = "x-tsf-local-capability";

/// Server-derived authenticated caller attached to request extensions by auth middleware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedCaller {
    pub device_id: String,
    pub display_name: String,
    pub platform: ConsoleDevicePlatform,
    /// Derived strictly from transport & server-side verification, NEVER client `platform`.
    pub authority: CallerAuthority,
}

impl AuthenticatedCaller {
    pub fn principal(&self) -> String {
        format!("device:{}", self.device_id)
    }

    pub fn local_uds() -> Self {
        Self {
            device_id: "dev_local_uds".to_string(),
            display_name: "Local Mac UDS".to_string(),
            platform: ConsoleDevicePlatform::MacosLocal,
            authority: CallerAuthority::LocalMacUds,
        }
    }
}

#[derive(Debug)]
struct RegisteredDeviceStream {
    stream_id: u64,
    revoked: Arc<AtomicBool>,
    cancel_tx: oneshot::Sender<()>,
    done_rx: oneshot::Receiver<()>,
}

type ActiveDeviceStreams = BTreeMap<String, Vec<RegisteredDeviceStream>>;

/// Active SSE / long-poll stream registry owned by `tsf ingress` so device revocation
/// immediately tears down every open stream belonging to the revoked `device_id` and awaits
/// confirmed teardown completion before acknowledging revocation (Spec §3.2).
#[derive(Debug, Default)]
pub struct DeviceStreamRegistry {
    next_id: AtomicU64,
    active: Mutex<ActiveDeviceStreams>,
}

/// RAII registration guard that unregisters a stream on exit and signals teardown completion
/// to any awaiting revocation caller.
pub struct ActiveStreamGuard {
    registry: Arc<DeviceStreamRegistry>,
    device_id: String,
    stream_id: u64,
    pub revoked: Arc<AtomicBool>,
    pub cancel_rx: oneshot::Receiver<()>,
    done_tx: Option<oneshot::Sender<()>>,
}

impl Drop for ActiveStreamGuard {
    fn drop(&mut self) {
        self.registry.unregister(&self.device_id, self.stream_id);
        if let Some(tx) = self.done_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl DeviceStreamRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a newly opened SSE or long-poll stream for `device_id`.
    pub fn register(self: &Arc<Self>, device_id: &str) -> ActiveStreamGuard {
        let stream_id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let (done_tx, done_rx) = oneshot::channel();
        let revoked = Arc::new(AtomicBool::new(false));
        let mut guard = self.active.lock().expect("stream registry mutex");
        guard
            .entry(device_id.to_string())
            .or_default()
            .push(RegisteredDeviceStream {
                stream_id,
                revoked: Arc::clone(&revoked),
                cancel_tx,
                done_rx,
            });
        ActiveStreamGuard {
            registry: Arc::clone(self),
            device_id: device_id.to_string(),
            stream_id,
            revoked,
            cancel_rx,
            done_tx: Some(done_tx),
        }
    }

    fn unregister(&self, device_id: &str, stream_id: u64) {
        let mut guard = self.active.lock().expect("stream registry mutex");
        if let Some(entries) = guard.get_mut(device_id) {
            entries.retain(|entry| entry.stream_id != stream_id);
            if entries.is_empty() {
                guard.remove(device_id);
            }
        }
    }

    /// Immediately terminate every open SSE/long-poll stream for `device_id` and await confirmed
    /// teardown completion (up to `timeout`) before returning `(signalled_count, all_confirmed)`.
    pub async fn terminate_device_streams_and_wait(
        &self,
        device_id: &str,
        timeout: Duration,
    ) -> (u64, bool) {
        let entries = {
            let mut guard = self.active.lock().expect("stream registry mutex");
            guard.remove(device_id).unwrap_or_default()
        };
        let count = entries.len() as u64;
        let mut done_waiters = Vec::with_capacity(entries.len());
        for entry in entries {
            entry.revoked.store(true, Ordering::Release);
            let _ = entry.cancel_tx.send(());
            done_waiters.push(entry.done_rx);
        }
        if done_waiters.is_empty() {
            return (0, true);
        }
        let all_confirmed = tokio::time::timeout(timeout, async move {
            for rx in done_waiters {
                let _ = rx.await;
            }
        })
        .await
        .is_ok();
        (count, all_confirmed)
    }

    pub fn active_stream_count(&self, device_id: &str) -> usize {
        let guard = self.active.lock().expect("stream registry mutex");
        guard.get(device_id).map_or(0, Vec::len)
    }
}

/// Middleware enforcing anti-browser (`Origin` / `Sec-Fetch-*` -> `403`) and `Host` allowlist
/// validation ONLY (used for unauthenticated pairing exchange `POST /api/v1/devices/pair[/exchange]`).
pub async fn enforce_console_headers_only(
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
    next.run(req).await
}

/// Middleware enforcing anti-browser (`Origin` / `Sec-Fetch-*` -> `403`), DNS-rebinding `Host`
/// allowlist (`403`), and clean-cutover per-device `Authorization: Bearer <token>` verification
/// against `console_devices` (immediately rejecting legacy `tsf-ui-operator-secret` with
/// `401 legacy_secret_retired` and zero compatibility fallback, Spec §3.2).
pub async fn enforce_console_api_auth(
    State(state): State<Arc<UiConsoleState>>,
    mut req: Request,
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

    match state.require_bearer_auth(req.headers()) {
        Ok(caller) => {
            req.extensions_mut().insert(caller);
            next.run(req).await
        }
        Err(resp) => resp,
    }
}

/// Middleware for `tsf console helper` (`console-local.sock`) enforcing the per-launch 256-bit
/// `X-TSF-Local-Capability` token (Spec §5.3) and attaching `CallerAuthority::LocalMacUds`.
pub async fn enforce_local_uds_capability(
    State(expected_capability): State<Arc<Zeroizing<String>>>,
    mut req: Request,
    next: Next,
) -> Response {
    let provided = req
        .headers()
        .get(LOCAL_CAPABILITY_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if provided.is_empty()
        || verify_slices_are_equal(expected_capability.as_bytes(), provided.as_bytes()).is_err()
    {
        tracing::warn!("rejected /local/v1 UDS request with missing or invalid X-TSF-Local-Capability");
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "missing or invalid X-TSF-Local-Capability header",
                "code": "invalid_local_capability",
            })),
        )
            .into_response();
    }
    req.extensions_mut().insert(AuthenticatedCaller::local_uds());
    next.run(req).await
}

impl UiConsoleState {
    /// Clean-cutover per-device Bearer verification (Spec §3.2):
    /// 1. Rejects legacy `tsf-ui-operator-secret` immediately with `401 legacy_secret_retired`.
    /// 2. Verifies per-device token against `console_devices` in constant time.
    /// 3. Rejects revoked devices with `401 device_revoked`.
    /// 4. Returns [`AuthenticatedCaller`] with server-derived [`CallerAuthority::RemotePairedDevice`].
    pub fn require_bearer_auth(
        &self,
        headers: &HeaderMap,
    ) -> Result<AuthenticatedCaller, Response> {
        let mut auth_values = headers.get_all(header::AUTHORIZATION).iter();
        let Some(raw_header) = auth_values.next() else {
            return Err(unauthorized_bearer_response(
                "missing Authorization: Bearer header",
                "missing_bearer_token",
            ));
        };
        if auth_values.next().is_some() {
            return Err(unauthorized_bearer_response(
                "multiple Authorization headers are not permitted",
                "multiple_auth_headers",
            ));
        }

        let Ok(raw_str) = raw_header.to_str() else {
            return Err(unauthorized_bearer_response(
                "malformed Authorization header",
                "malformed_auth_header",
            ));
        };
        let Some(candidate) = extract_bearer_token(raw_str) else {
            return Err(unauthorized_bearer_response(
                "expected Authorization: Bearer <token>",
                "malformed_auth_header",
            ));
        };

        // Clean cutover: detect and explicitly reject retired legacy `tsf-ui-operator-secret`.
        if let Ok(legacy_raw) = self.secret_store.read_secret(DEFAULT_UI_SECRET_ACCOUNT) {
            let legacy = trim_ascii_whitespace(legacy_raw.as_slice());
            if !legacy.is_empty()
                && verify_slices_are_equal(legacy, candidate.as_bytes()).is_ok()
            {
                tracing::warn!(
                    "rejected :7334 /api/v1 request using retired legacy tsf-ui-operator-secret"
                );
                return Err(unauthorized_bearer_response(
                    "legacy shared operator secret has been retired; pair a per-device credential via `tsf console pair`",
                    ERROR_CODE_LEGACY_SECRET_RETIRED,
                ));
            }
        }

        let now_ms = current_unix_ms();
        let auth_res = {
            let guard = self.ledger.lock().expect("runs-ledger mutex");
            guard.authenticate_console_device_token(candidate, now_ms)
        };
        match auth_res {
            Ok(dev) => Ok(AuthenticatedCaller {
                device_id: dev.device_id,
                display_name: dev.display_name,
                platform: dev.platform,
                authority: CallerAuthority::RemotePairedDevice,
            }),
            Err(ConsoleAuthError::DeviceRevoked { device_id }) => {
                tracing::warn!(device_id = %device_id, "rejected :7334 /api/v1 request from revoked device");
                Err(unauthorized_bearer_response(
                    "console device token has been revoked",
                    "device_revoked",
                ))
            }
            Err(ConsoleAuthError::InvalidToken) => {
                tracing::warn!("rejected :7334 /api/v1 request with invalid per-device bearer token");
                Err(unauthorized_bearer_response(
                    "invalid console device bearer token",
                    "invalid_device_token",
                ))
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to verify per-device bearer token");
                Err(unauthorized_bearer_response(
                    "unable to verify console device bearer token",
                    "auth_store_error",
                ))
            }
        }
    }
}

pub(crate) fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn unauthorized_bearer_response(message: &str, code: &str) -> Response {
    let mut resp = (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": message, "code": code })),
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
