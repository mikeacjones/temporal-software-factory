//! Authenticated, synchronously acknowledged cross-process control IPC over
//! `~/Library/Application Support/tsf/run/ingress-control.sock` (`0600`, `LOCAL_PEERCRED`
//! `xucred.cr_uid == geteuid()`, Spec §3.2, ADR-0014 amended).
//!
//! `tsf ingress` exclusively owns in-memory 120s single-use pairing challenges and active
//! SSE `/stream` connections; `tsf console helper`, `tsf console pair`, and
//! `tsf console devices revoke` talk to `tsf ingress` synchronously over this socket.

use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tsf_adapters::console_auth::{ConsoleAuthError, verify_unix_peer_same_uid};
use tsf_policy::console_contracts::{
    CallerAuthority, ConsoleDevicePlatform, DevicesListResponse, PairChallengeResponse,
    PairLocalResponse, RevokeDeviceResponse,
};

use crate::ui::UiConsoleState;
use crate::ui::auth::current_unix_ms;

/// Default filename inside `<state_dir>/run/` for the ingress control socket.
pub const INGRESS_CONTROL_SOCKET_NAME: &str = "ingress-control.sock";

/// Resolve the default `ingress-control.sock` path under `state_dir`.
pub fn default_ingress_control_socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join("run").join(INGRESS_CONTROL_SOCKET_NAME)
}

#[derive(Debug, Error)]
pub enum IngressControlError {
    #[error("ingress-control.sock I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("ingress-control.sock JSON protocol error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("ingress-control.sock peer authentication error: {0}")]
    Auth(#[from] ConsoleAuthError),

    #[error("ingress control RPC failed: {0}")]
    Remote(String),
}

/// Newline-delimited JSON RPC request sent over `ingress-control.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IngressControlRequest {
    Ping,
    CreatePairChallenge {
        display_name: String,
        platform_hint: Option<ConsoleDevicePlatform>,
        lan_host: String,
        port: u16,
    },
    RegisterLocalDevice {
        display_name: String,
        local_url: String,
        lan_url: String,
    },
    RevokeDevice {
        device_id: String,
        reason: Option<String>,
    },
    ListDevices,
}

/// Synchronously acknowledged response returned over `ingress-control.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IngressControlResponse {
    Pong {
        tls_spki_pin: Option<String>,
    },
    PairChallenge {
        challenge: PairChallengeResponse,
    },
    LocalDevice {
        pair_local: PairLocalResponse,
    },
    Revoked {
        revocation: RevokeDeviceResponse,
    },
    Devices {
        devices: DevicesListResponse,
    },
    Error {
        message: String,
    },
}

/// Handle returned by [`spawn_ingress_control_server`].
pub struct BoundIngressControlServer {
    pub socket_path: PathBuf,
    pub task: JoinHandle<()>,
}

/// Bind `ingress-control.sock` (`0700` parent dir, `0600` socket) and serve synchronously
/// acknowledged control RPCs until `shutdown_rx` fires.
pub fn spawn_ingress_control_server(
    socket_path: PathBuf,
    state: Arc<UiConsoleState>,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Result<BoundIngressControlServer, IngressControlError> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }

    let listener = UnixListener::bind(&socket_path)?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;

    let cleanup_path = socket_path.clone();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => {
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let peer = match verify_unix_peer_same_uid(stream.as_raw_fd()) {
                                Ok(p) => p,
                                Err(err) => {
                                    tracing::warn!(error = %err, "rejected ingress-control.sock peer failing LOCAL_PEERCRED");
                                    continue;
                                }
                            };
                            tracing::debug!(peer_uid = peer.uid, peer_pid = ?peer.pid, "accepted ingress-control.sock RPC");
                            let st = Arc::clone(&state);
                            tokio::spawn(async move {
                                if let Err(err) = handle_control_connection(stream, st).await {
                                    tracing::warn!(error = %err, "ingress-control.sock connection failed");
                                }
                            });
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "ingress-control.sock accept error");
                        }
                    }
                }
            }
        }
        let _ = fs::remove_file(&cleanup_path);
    });

    Ok(BoundIngressControlServer { socket_path, task })
}

async fn handle_control_connection(
    stream: UnixStream,
    state: Arc<UiConsoleState>,
) -> Result<(), IngressControlError> {
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();
    let read_bytes = buf_reader.read_line(&mut line).await?;
    if read_bytes == 0 {
        return Ok(());
    }

    let response = match serde_json::from_str::<IngressControlRequest>(line.trim()) {
        Ok(req) => dispatch_control_request(&state, req).await,
        Err(err) => IngressControlResponse::Error {
            message: format!("invalid control request JSON: {err}"),
        },
    };

    let mut encoded = serde_json::to_string(&response)?;
    encoded.push('\n');
    writer.write_all(encoded.as_bytes()).await?;
    writer.flush().await?;
    Ok(())
}

/// Pure in-process dispatcher for `ingress-control.sock` RPCs (also used directly by tests).
pub async fn dispatch_control_request(
    state: &UiConsoleState,
    req: IngressControlRequest,
) -> IngressControlResponse {
    let now_ms = current_unix_ms();
    match req {
        IngressControlRequest::Ping => IngressControlResponse::Pong {
            tls_spki_pin: state.tls_spki_pin.clone(),
        },
        IngressControlRequest::CreatePairChallenge {
            display_name,
            platform_hint,
            lan_host,
            port,
        } => {
            let spki_pin = state
                .tls_spki_pin
                .clone()
                .unwrap_or_else(|| "unconfigured-dev-pin".to_string());
            match state.pairing_challenges.create_challenge(
                &display_name,
                platform_hint,
                &spki_pin,
                &lan_host,
                port,
                now_ms,
            ) {
                Ok(challenge) => IngressControlResponse::PairChallenge { challenge },
                Err(err) => IngressControlResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        IngressControlRequest::RegisterLocalDevice {
            display_name,
            local_url,
            lan_url,
        } => {
            let spki_pin = state
                .tls_spki_pin
                .clone()
                .unwrap_or_else(|| "unconfigured-dev-pin".to_string());
            let provisioned = {
                let guard = state.ledger.lock().expect("runs-ledger mutex");
                guard.provision_console_device(
                    &display_name,
                    ConsoleDevicePlatform::MacosLocal,
                    CallerAuthority::RemotePairedDevice,
                    Some(&spki_pin),
                    now_ms,
                )
            };
            match provisioned {
                Ok(dev) => IngressControlResponse::LocalDevice {
                    pair_local: PairLocalResponse {
                        local_url,
                        lan_url,
                        device_id: dev.device.device_id,
                        token: dev.raw_token.to_string(),
                        tls_spki_pin: spki_pin,
                    },
                },
                Err(err) => IngressControlResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        IngressControlRequest::RevokeDevice { device_id, reason } => {
            match revoke_device_and_teardown(state, &device_id, reason.as_deref(), now_ms).await {
                Ok(revocation) => IngressControlResponse::Revoked { revocation },
                Err(err) => IngressControlResponse::Error {
                    message: err.to_string(),
                },
            }
        }
        IngressControlRequest::ListDevices => {
            let res = {
                let guard = state.ledger.lock().expect("runs-ledger mutex");
                guard.list_console_devices()
            };
            match res {
                Ok(devices) => IngressControlResponse::Devices {
                    devices: DevicesListResponse { devices },
                },
                Err(err) => IngressControlResponse::Error {
                    message: err.to_string(),
                },
            }
        }
    }
}

/// Default timeout for awaiting confirmed SSE/long-poll teardown on device revocation.
pub const REVOCATION_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// Commit `revoked_at_ms` in `console_devices`, release all writer leases held by `device_id`,
/// and **immediately terminate and await confirmed teardown of every active SSE / long-poll stream**
/// belonging to `device_id` before returning the synchronous acknowledgement (Spec §3.2).
pub async fn revoke_device_and_teardown(
    state: &UiConsoleState,
    device_id: &str,
    reason: Option<&str>,
    now_ms: i64,
) -> Result<RevokeDeviceResponse, ConsoleAuthError> {
    let (revoked_dto, lease_res) = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let dto = guard.revoke_console_device(device_id, reason, now_ms)?;
        let lease_res = guard
            .release_device_writer_leases(device_id, now_ms)
            .map_err(|err| ConsoleAuthError::LeaseRelease(err.to_string()));
        (dto, lease_res)
    };
    // Always terminate active SSE / long-poll streams for the revoked device BEFORE propagating
    // any lease-release error so live connections are never left open on partial failure (Spec §3.2).
    let (closed_streams, all_confirmed) = state
        .stream_registry
        .terminate_device_streams_and_wait(device_id, REVOCATION_TEARDOWN_TIMEOUT)
        .await;
    let released_leases = lease_res?;
    if !all_confirmed {
        return Err(ConsoleAuthError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!(
                "timed out awaiting confirmed SSE stream teardown for revoked device '{device_id}'"
            ),
        )));
    }
    Ok(RevokeDeviceResponse {
        device_id: revoked_dto.device_id,
        revoked: true,
        closed_streams,
        released_leases,
        revoked_at_ms: revoked_dto.revoked_at_ms.unwrap_or(now_ms),
    })
}

/// Send one synchronously acknowledged RPC to `tsf ingress` over `ingress-control.sock`.
pub async fn send_ingress_control_request(
    socket_path: &Path,
    request: &IngressControlRequest,
) -> Result<IngressControlResponse, IngressControlError> {
    let stream = UnixStream::connect(socket_path).await?;
    let (reader, mut writer) = stream.into_split();
    let mut encoded = serde_json::to_string(request)?;
    encoded.push('\n');
    writer.write_all(encoded.as_bytes()).await?;
    writer.flush().await?;

    let mut buf_reader = BufReader::new(reader);
    let mut line = String::new();
    let n = buf_reader.read_line(&mut line).await?;
    if n == 0 {
        return Err(IngressControlError::Remote(
            "ingress-control.sock closed connection without response".into(),
        ));
    }
    let resp: IngressControlResponse = serde_json::from_str(line.trim())?;
    if let IngressControlResponse::Error { ref message } = resp {
        return Err(IngressControlError::Remote(message.clone()));
    }
    Ok(resp)
}
