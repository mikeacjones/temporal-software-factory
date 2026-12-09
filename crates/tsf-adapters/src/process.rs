//! Isolated Unix process-group child spawning (`CommandExt::process_group(0)`) and
//! two-stage graceful deadline yield (`SIGINT` + grace -> `SIGTERM` -> `SIGKILL`)
//! confined strictly inside `tsf-adapters` (ADR-0006, ADR-0008, ADR-0010).

use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt as _;
use tokio::process::Command as TokioCommand;

use crate::reaper::{is_forbidden_kill_pgid, process_start_time_secs};

/// Captured child process identity after spawning in an isolated process group (`pgid == pid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpawnedProcessInfo {
    pub pid: i32,
    pub pgid: i32,
    pub pbi_start_tvsec: u64,
}

/// Callback invoked immediately after spawning a child in its own isolated process group.
pub type OnSpawnCallback = Box<dyn FnOnce(SpawnedProcessInfo) + Send>;

/// Optional async hook executed when a deadline signal stage (`SIGINT` / `SIGTERM`) fires
/// (e.g., forwarding `kill -INT` to an in-container CLI PID over `docker exec`).
pub type DeadlineSignalHook =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Captured output & signal trace from [`run_child_with_deadline_yield_opts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadlineYieldOutcome {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub deadline_exceeded: bool,
    pub sent_sigint: bool,
    pub sent_sigterm: bool,
    /// Isolated process group ID assigned to the spawned child (`pgid == child_pid`).
    pub spawned_pgid: Option<i32>,
}

/// Configuration for [`run_child_with_deadline_yield_opts`].
pub struct DeadlineYieldOptions {
    pub deadline_budget: Duration,
    pub sigint_grace: Duration,
    pub on_spawn: Option<OnSpawnCallback>,
    pub on_sigint: Option<DeadlineSignalHook>,
    pub on_sigterm: Option<DeadlineSignalHook>,
}

/// Return the current process's Unix process group ID (`getpgrp()`).
pub fn current_process_group_id() -> i32 {
    unsafe { libc::getpgrp() }
}

/// Configure `cmd` to spawn in its own new Unix process group (`pgid = child_pid`, ADR-0008).
///
/// Guarantees that Runner subprocesses NEVER share the `tsf worker` daemon's PGID.
pub fn configure_isolated_process_group(cmd: &mut TokioCommand) {
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
}

/// Drop guard that ensures a child's isolated process group is killed if the future is dropped/cancelled.
struct IsolatedPgidGuard {
    pgid: Option<i32>,
}

impl IsolatedPgidGuard {
    fn new(pgid: Option<i32>) -> Self {
        Self { pgid }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }
}

impl Drop for IsolatedPgidGuard {
    fn drop(&mut self) {
        if let Some(pgid) = self.pgid {
            send_signal_to_process_group(pgid, libc::SIGKILL);
        }
    }
}

/// Send a Unix signal to an isolated child process group, unconditionally refusing
/// `pgid <= 1`, the worker's own PID, or the worker's own PGID.
pub fn send_signal_to_process_group(pgid: i32, sig: libc::c_int) {
    if is_forbidden_kill_pgid(pgid) {
        return;
    }
    // SAFETY: `pgid` was created via `process_group(0)` and verified not to be <= 1, own PID, or own PGID.
    unsafe {
        libc::killpg(pgid, sig);
    }
}

/// Spawn `cmd` in its own isolated Unix process group (`process_group(0)`), notify `on_spawn`
/// with the child's real `pgid` + `pbi_start_tvsec`, and collect combined output.
pub async fn run_child_in_isolated_pgid(
    mut cmd: TokioCommand,
    on_spawn: Option<OnSpawnCallback>,
) -> Result<std::process::Output, std::io::Error> {
    configure_isolated_process_group(&mut cmd);
    let child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let spawned_pgid = child.id().and_then(|p| i32::try_from(p).ok()).filter(|&p| p > 1);
    let mut pgid_guard = IsolatedPgidGuard::new(spawned_pgid);
    if let (Some(pgid), Some(cb)) = (spawned_pgid, on_spawn) {
        let start_secs = process_start_time_secs(pgid).ok().flatten().unwrap_or(0);
        cb(SpawnedProcessInfo {
            pid: pgid,
            pgid,
            pbi_start_tvsec: start_secs,
        });
    }

    let out = child.wait_with_output().await;
    pgid_guard.disarm();
    out
}

/// Execute `cmd` in an isolated process group (`process_group(0)`) with a hard `deadline_budget`,
/// sending `SIGINT` first (or invoking `opts.on_sigint`) and waiting `sigint_grace` before
/// escalating to `SIGTERM` (or `opts.on_sigterm`) and finally `SIGKILL` (Spec §1.5, ADR-0006, ADR-0008).
pub async fn run_child_with_deadline_yield_opts(
    mut cmd: TokioCommand,
    opts: DeadlineYieldOptions,
) -> Result<DeadlineYieldOutcome, std::io::Error> {
    configure_isolated_process_group(&mut cmd);
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let spawned_pgid = child
        .id()
        .and_then(|p| i32::try_from(p).ok())
        .filter(|&p| p > 1);
    let mut pgid_guard = IsolatedPgidGuard::new(spawned_pgid);

    if let (Some(pgid), Some(cb)) = (spawned_pgid, opts.on_spawn) {
        let start_secs = process_start_time_secs(pgid).ok().flatten().unwrap_or(0);
        cb(SpawnedProcessInfo {
            pid: pgid,
            pgid,
            pbi_start_tvsec: start_secs,
        });
    }

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut out) = stdout_pipe {
            let _ = out.read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut err) = stderr_pipe {
            let _ = err.read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let mut deadline_exceeded = false;
    let mut sent_sigint = false;
    let mut sent_sigterm = false;

    let status = match tokio::time::timeout(opts.deadline_budget, child.wait()).await {
        Ok(res) => res?,
        Err(_) => {
            deadline_exceeded = true;
            sent_sigint = true;
            if let Some(hook) = &opts.on_sigint {
                (hook)().await;
            } else if let Some(pgid) = spawned_pgid {
                send_signal_to_process_group(pgid, libc::SIGINT);
            }
            match tokio::time::timeout(opts.sigint_grace, child.wait()).await {
                Ok(res) => res?,
                Err(_) => {
                    sent_sigterm = true;
                    if let Some(hook) = &opts.on_sigterm {
                        (hook)().await;
                    } else if let Some(pgid) = spawned_pgid {
                        send_signal_to_process_group(pgid, libc::SIGTERM);
                    }
                    match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
                        Ok(res) => res?,
                        Err(_) => {
                            if let Some(pgid) = spawned_pgid {
                                send_signal_to_process_group(pgid, libc::SIGKILL);
                            }
                            let _ = child.kill().await;
                            child.wait().await?
                        }
                    }
                }
            }
        }
    };

    pgid_guard.disarm();
    let stdout = stdout_task.await.unwrap_or_default();
    let stderr = stderr_task.await.unwrap_or_default();

    Ok(DeadlineYieldOutcome {
        stdout,
        stderr,
        exit_code: status.code(),
        deadline_exceeded,
        sent_sigint,
        sent_sigterm,
        spawned_pgid,
    })
}

/// Convenience wrapper for [`run_child_with_deadline_yield_opts`] with default process-group signaling.
pub async fn run_child_with_deadline_yield(
    cmd: TokioCommand,
    deadline_budget: Duration,
    sigint_grace: Duration,
) -> Result<DeadlineYieldOutcome, std::io::Error> {
    run_child_with_deadline_yield_opts(
        cmd,
        DeadlineYieldOptions {
            deadline_budget,
            sigint_grace,
            on_spawn: None,
            on_sigint: None,
            on_sigterm: None,
        },
    )
    .await
}
