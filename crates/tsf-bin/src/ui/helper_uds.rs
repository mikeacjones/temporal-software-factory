//! Signed local bootstrap & privileged operations helper (`tsf console helper`, Spec §5.3, ADR-0017):
//! - Serves HTTP/1.1 JSON + SSE exclusively over `0600` `console-local.sock` inside `0700` `<state_dir>/run/`
//!   (serialized by single-instance `flock` on `console-local.lock`).
//! - Never binds TCP and refuses to run as root (`geteuid() == 0`).
//! - Enforces two-factor local authentication on every request:
//!   1. Kernel `LOCAL_PEERCRED` (`xucred.cr_uid == geteuid()`) verified on `accept()` before HTTP parsing.
//!   2. Per-launch 256-bit `X-TSF-Local-Capability` secret inherited via `--capability-fd <fd>` (never argv/disk).
//! - Supports `--stdio` deterministic JSON-over-stdio test mode dispatching directly through the `/local/v1/*` router.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use axum::http::StatusCode;
use axum::middleware;
use axum::routing::{get, patch, post};
use axum::serve::Listener;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tsf_adapters::console_auth::{VerifiedUnixPeer, verify_unix_peer_same_uid};
use tsf_adapters::keychain::random_hex;
use zeroize::Zeroizing;

use crate::ui::auth::{LOCAL_CAPABILITY_HEADER, enforce_local_uds_capability};
use crate::ui::{
    UiConsoleState, actions, bootstrap_ops, console_routes, console_v2_routes, onboarding_routes,
};

/// Default UDS socket filename inside `<state_dir>/run/`.
pub const CONSOLE_LOCAL_SOCKET_NAME: &str = "console-local.sock";
/// Default `flock` lockfile name inside `<state_dir>/run/`.
pub const CONSOLE_LOCAL_LOCK_NAME: &str = "console-local.lock";

pub fn default_console_local_socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join("run").join(CONSOLE_LOCAL_SOCKET_NAME)
}

pub fn default_console_local_lock_path(state_dir: &Path) -> PathBuf {
    state_dir.join("run").join(CONSOLE_LOCAL_LOCK_NAME)
}

#[derive(Debug, Error)]
pub enum HelperUdsError {
    #[error("tsf console helper refuses to execute as root (geteuid() == 0)")]
    RefuseRoot,

    #[error("another tsf console helper instance already holds '{path}'")]
    LockContended { path: PathBuf },

    #[error("invalid or empty per-launch capability read from --capability-fd {fd}")]
    InvalidCapabilityFd { fd: i32 },

    #[error("missing --capability-fd (required for UDS mode so capability never appears in argv or on disk)")]
    MissingCapabilityFd,

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("server error: {0}")]
    Serve(String),
}

/// Exclusive non-blocking `flock` guard for `console-local.lock`.
pub struct HelperFlockGuard {
    _file: File,
    pub path: PathBuf,
}

impl HelperFlockGuard {
    pub fn acquire(lock_path: &Path) -> Result<Self, HelperUdsError> {
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)?;
        let _ = fs::set_permissions(lock_path, fs::Permissions::from_mode(0o600));
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(HelperUdsError::LockContended {
                path: lock_path.to_path_buf(),
            });
        }
        Ok(Self {
            _file: file,
            path: lock_path.to_path_buf(),
        })
    }
}

/// Read the 256-bit per-launch capability token from an inherited file descriptor (`--capability-fd`).
pub fn read_capability_from_fd(fd: RawFd) -> Result<Zeroizing<String>, HelperUdsError> {
    if fd < 0 {
        return Err(HelperUdsError::InvalidCapabilityFd { fd });
    }
    // SAFETY: Caller passes an inherited pipe/file descriptor exclusively owned by this helper process.
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    let trimmed = Zeroizing::new(raw.trim().to_string());
    if trimmed.len() < 32 {
        return Err(HelperUdsError::InvalidCapabilityFd { fd });
    }
    Ok(trimmed)
}

/// Custom `axum::serve::Listener` over `UnixListener` that verifies kernel `LOCAL_PEERCRED`
/// (`xucred.cr_uid == geteuid()`) on EVERY accepted connection before Hyper reads any bytes.
pub struct PeerCredUnixListener {
    inner: UnixListener,
    local_path: PathBuf,
}

impl PeerCredUnixListener {
    pub fn bind(socket_path: &Path) -> Result<Self, HelperUdsError> {
        if let Some(parent) = socket_path.parent() {
            fs::create_dir_all(parent)?;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
        if socket_path.exists() {
            let _ = fs::remove_file(socket_path);
        }
        let inner = UnixListener::bind(socket_path)?;
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
        Ok(Self {
            inner,
            local_path: socket_path.to_path_buf(),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.local_path
    }
}

impl Listener for PeerCredUnixListener {
    type Io = UnixStream;
    type Addr = VerifiedUnixPeer;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, _)) => match verify_unix_peer_same_uid(stream.as_raw_fd()) {
                    Ok(peer) => {
                        tracing::debug!(
                            peer_uid = peer.uid,
                            peer_pid = ?peer.pid,
                            "accepted console-local.sock connection"
                        );
                        return (stream, peer);
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "rejected console-local.sock peer failing LOCAL_PEERCRED"
                        );
                    }
                },
                Err(err) => {
                    tracing::warn!(error = %err, "console-local.sock accept error");
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(VerifiedUnixPeer {
            uid: unsafe { libc::geteuid() },
            pid: Some(std::process::id() as i32),
        })
    }
}

async fn local_not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

/// Build the `/local/v1/*` Axum router protected by `X-TSF-Local-Capability` and mounting
/// both shared Console v3 endpoints and Local-Mac-UDS-only privileged routes (Spec §3.4, §5.3).
pub fn build_local_helper_router(
    state: Arc<UiConsoleState>,
    expected_capability: Zeroizing<String>,
) -> Router {
    let cap = Arc::new(expected_capability);
    let local_v1 = Router::new()
        .route("/meta", get(console_routes::handle_get_meta))
        .route("/doctor", get(console_routes::handle_get_doctor))
        .route("/doctor/run", post(console_routes::handle_get_doctor))
        .route("/ops/status", get(console_routes::handle_get_ops_status))
        .route("/clis", get(console_routes::handle_get_clis))
        .route(
            "/clis/{harness}/probe",
            post(console_routes::handle_probe_cli),
        )
        .route("/watches", get(console_routes::handle_get_watches))
        .route("/releases", get(console_routes::handle_get_releases))
        .route(
            "/releases/{project_id}/stage",
            post(console_routes::handle_stage_release),
        )
        .route(
            "/releases/{project_id}/{version}/restage",
            post(console_routes::handle_restage_release),
        )
        .route(
            "/features",
            get(console_routes::handle_list_features).post(console_routes::handle_create_feature),
        )
        .route("/features/{id}", get(console_routes::handle_get_feature))
        .route(
            "/features/{id}/approve-stage",
            post(console_routes::handle_approve_feature_stage),
        )
        .route(
            "/features/{id}/approve-plan",
            post(console_routes::handle_approve_feature_plan),
        )
        .route(
            "/features/{id}/checkpoint/approve",
            post(console_routes::handle_approve_feature_plan),
        )
        .route(
            "/features/{id}/checkpoint/request-changes",
            post(console_routes::handle_request_feature_plan_changes),
        )
        .route(
            "/features/{id}/request-changes",
            post(console_routes::handle_request_feature_plan_changes),
        )
        .route(
            "/features/{id}/blockers/{blocker_id}/resolve",
            post(console_routes::handle_resolve_feature_blocker),
        )
        .route("/skills", get(console_routes::handle_get_skills))
        .route("/skills/{name}", get(console_routes::handle_get_skill_detail))
        .route("/devices", get(console_routes::handle_list_devices))
        .route(
            "/devices/pair-challenge",
            post(console_routes::handle_create_pair_challenge),
        )
        .route(
            "/devices/{id}/revoke",
            post(console_routes::handle_revoke_device),
        )
        .route("/bootstrap/status", get(bootstrap_ops::handle_bootstrap_status))
        .route("/bootstrap/probe", post(bootstrap_ops::handle_bootstrap_probe))
        .route(
            "/bootstrap/steps/skip",
            post(bootstrap_ops::handle_bootstrap_step_skip),
        )
        .route(
            "/bootstrap/proposals",
            post(bootstrap_ops::handle_create_bootstrap_proposal),
        )
        .route(
            "/bootstrap/approvals/{approval_id}",
            post(bootstrap_ops::handle_resolve_bootstrap_approval),
        )
        .route("/bootstrap/pair-local", post(console_routes::handle_pair_local))
        .route(
            "/onboarding/inspect",
            post(onboarding_routes::handle_onboarding_inspect),
        )
        .route(
            "/onboarding/validate",
            post(console_routes::handle_onboarding_validate),
        )
        .route(
            "/onboarding/dry-run",
            post(onboarding_routes::handle_onboarding_dry_run),
        )
        .route(
            "/onboarding/open-config-pr",
            post(onboarding_routes::handle_onboarding_open_config_pr),
        )
        .route(
            "/onboarding/pr-status",
            post(onboarding_routes::handle_onboarding_pr_status),
        )
        .route(
            "/onboarding/enroll",
            post(onboarding_routes::handle_onboarding_enroll),
        )
        .route(
            "/onboarding/approvals/{approval_id}",
            post(onboarding_routes::handle_resolve_onboarding_approval),
        )
        .route(
            "/inception/{id}/authorize-enroll",
            post(console_routes::handle_authorize_inception_enroll),
        )
        .route(
            "/actions/inception/pick",
            post(actions::handle_pick_inception_slug),
        )
        .route(
            "/projects/{id}/settings",
            patch(console_routes::handle_patch_project_settings),
        )
        .route(
            "/projects/{id}/publish-public",
            post(console_routes::handle_publish_public),
        )
        .route(
            "/schedules/reconcile",
            post(console_routes::handle_reconcile_schedules),
        )
        .route(
            "/sessions",
            get(console_routes::handle_list_sessions).post(console_routes::handle_create_session),
        )
        .route("/sessions/{id}", get(console_routes::handle_get_session))
        .route(
            "/sessions/{id}/stream",
            get(console_routes::handle_stream_session_events),
        )
        .route(
            "/sessions/{id}/events",
            get(console_routes::handle_get_session_events),
        )
        .route(
            "/sessions/{id}/attach",
            post(console_routes::handle_attach_session),
        )
        .route(
            "/sessions/{id}/detach",
            post(console_routes::handle_detach_session),
        )
        .route(
            "/sessions/{id}/turns",
            post(console_routes::handle_submit_turn),
        )
        .route(
            "/sessions/{id}/interrupt",
            post(console_routes::handle_interrupt_session),
        )
        .route(
            "/sessions/{id}/approvals/{approval_id}",
            post(console_routes::handle_resolve_approval),
        )
        .route(
            "/sessions/{id}/close",
            post(console_routes::handle_close_session),
        )
        .method_not_allowed_fallback(local_not_found)
        .fallback(local_not_found)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&cap),
            enforce_local_uds_capability,
        ))
        .with_state(Arc::clone(&state));

    let local_v2 = console_v2_routes::build_local_v2_router(state, cap);

    Router::new()
        .nest("/local/v1", local_v1)
        .nest("/local/v2", local_v2)
        .fallback(local_not_found)
}

/// Handle returned by [`spawn_console_helper_uds_server`].
pub struct BoundHelperUdsServer {
    pub socket_path: PathBuf,
    pub lock_path: PathBuf,
    pub server_task: JoinHandle<Result<(), HelperUdsError>>,
}

/// Spawn the `0600` `console-local.sock` helper server (never TCP, never root, `flock`-guarded,
/// kernel `LOCAL_PEERCRED` + `X-TSF-Local-Capability`).
pub fn spawn_console_helper_uds_server(
    socket_path: PathBuf,
    lock_path: PathBuf,
    state: Arc<UiConsoleState>,
    expected_capability: Zeroizing<String>,
    shutdown_rx: oneshot::Receiver<()>,
) -> Result<BoundHelperUdsServer, HelperUdsError> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(HelperUdsError::RefuseRoot);
    }
    let flock_guard = HelperFlockGuard::acquire(&lock_path)?;
    let listener = PeerCredUnixListener::bind(&socket_path)?;
    let router = build_local_helper_router(state, expected_capability);
    let cleanup_sock = socket_path.clone();

    let server_task = tokio::spawn(async move {
        let _lock = flock_guard;
        let res = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
        let _ = fs::remove_file(&cleanup_sock);
        res.map_err(|e| HelperUdsError::Serve(e.to_string()))
    });

    Ok(BoundHelperUdsServer {
        socket_path,
        lock_path,
        server_task,
    })
}

/// One newline-delimited JSON request consumed by `tsf console helper --stdio`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StdioHelperRequest {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body: Option<Value>,
}

/// One newline-delimited JSON response emitted by `tsf console helper --stdio`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StdioHelperResponse {
    pub status: u16,
    pub body: Value,
}

/// Send one HTTP/1.1 JSON request over a Unix Domain Socket and return `(status_code, body_bytes)`.
pub async fn send_http1_over_uds(
    socket_path: &Path,
    method: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), HelperUdsError> {
    let stream = UnixStream::connect(socket_path).await?;
    send_http1_over_stream(stream, method, path, headers, body).await
}

async fn send_http1_over_stream(
    mut stream: UnixStream,
    method: &str,
    path: &str,
    headers: &BTreeMap<String, String>,
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), HelperUdsError> {
    let body_slice = body.unwrap_or(&[]);
    let mut req_buf = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    let mut has_content_type = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
        }
        req_buf.push_str(k);
        req_buf.push_str(": ");
        req_buf.push_str(v);
        req_buf.push_str("\r\n");
    }
    if !body_slice.is_empty() && !has_content_type {
        req_buf.push_str("Content-Type: application/json\r\n");
    }
    if !body_slice.is_empty() {
        req_buf.push_str(&format!("Content-Length: {}\r\n", body_slice.len()));
    }
    req_buf.push_str("\r\n");

    stream.write_all(req_buf.as_bytes()).await?;
    if !body_slice.is_empty() {
        stream.write_all(body_slice).await?;
    }
    stream.flush().await?;

    let mut raw_resp = Vec::new();
    stream.read_to_end(&mut raw_resp).await?;
    parse_http1_response(&raw_resp)
}

fn parse_http1_response(raw: &[u8]) -> Result<(u16, Vec<u8>), HelperUdsError> {
    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(HelperUdsError::Serve(
            "malformed HTTP/1.1 response over UDS (missing header terminator)".into(),
        ));
    };
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| HelperUdsError::Serve(format!("malformed HTTP status line: {head}")))?;
    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let raw_body = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_http1_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    Ok((status, body))
}

fn decode_http1_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let len_str = String::from_utf8_lossy(&data[..pos]);
        let size = usize::from_str_radix(len_str.trim().split(';').next().unwrap_or("0"), 16)
            .unwrap_or(0);
        data = &data[pos + 2..];
        if size == 0 || data.len() < size {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

/// Deterministic `--stdio` test-harness loop dispatching newline-delimited JSON requests
/// through the exact `/local/v1/*` Axum router over an ephemeral in-memory Unix socket pair (Spec §5.3).
pub async fn run_helper_stdio_loop<R: BufRead, W: Write>(
    state: Arc<UiConsoleState>,
    capability: Option<Zeroizing<String>>,
    reader: R,
    mut writer: W,
) -> Result<(), HelperUdsError> {
    let cap = match capability {
        Some(c) => c,
        None => random_hex(32).map_err(|e| HelperUdsError::Serve(e.to_string()))?,
    };
    let suffix = random_hex(6).map_err(|e| HelperUdsError::Serve(e.to_string()))?;
    let tmp_dir = std::env::temp_dir().join(format!(
        "tsf-helper-stdio-{}-{}",
        std::process::id(),
        suffix.as_str()
    ));
    fs::create_dir_all(&tmp_dir)?;
    let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o700));
    let sock_path = tmp_dir.join("stdio-helper.sock");
    let lock_path = tmp_dir.join("stdio-helper.lock");
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let bound = spawn_console_helper_uds_server(
        sock_path.clone(),
        lock_path,
        state,
        cap.clone(),
        shutdown_rx,
    )?;

    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req_spec: StdioHelperRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let err_resp = StdioHelperResponse {
                    status: 400,
                    body: json!({ "error": format!("invalid stdio request JSON: {err}") }),
                };
                writeln!(
                    writer,
                    "{}",
                    serde_json::to_string(&err_resp).unwrap_or_default()
                )?;
                writer.flush()?;
                continue;
            }
        };

        let mut headers = req_spec.headers.clone();
        if !headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case(LOCAL_CAPABILITY_HEADER))
        {
            headers.insert(LOCAL_CAPABILITY_HEADER.to_string(), cap.to_string());
        }
        let body_bytes = req_spec
            .body
            .as_ref()
            .map(|v| serde_json::to_vec(v).unwrap_or_default());

        let (status, bytes) = send_http1_over_uds(
            &sock_path,
            &req_spec.method,
            &req_spec.path,
            &headers,
            body_bytes.as_deref(),
        )
        .await?;
        let parsed_body: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).to_string() }));
        let out = StdioHelperResponse {
            status,
            body: parsed_body,
        };
        writeln!(writer, "{}", serde_json::to_string(&out).unwrap_or_default())?;
        writer.flush()?;
    }

    let _ = shutdown_tx.send(());
    let _ = bound.server_task.await;
    let _ = fs::remove_dir_all(&tmp_dir);
    Ok(())
}
