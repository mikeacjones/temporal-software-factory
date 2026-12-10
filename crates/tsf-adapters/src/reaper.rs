//! Fail-closed, `2m`-graced, `DescribeWorkflowExecution("run/<ulid>")`-fenced orphan
//! resource sweeper with direct `libc` `kern.bootsessionuuid` + `proc_pidinfo`
//! recycled-PID protection (Spec §1.2, §1.4, ADR-0008, ADR-0010).

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::process::Command as TokioCommand;
use tsf_policy::id::RunId;
use tsf_policy::inception::workitem_inception_workflow_id;

/// Grace window (`2 minutes = 120,000 ms`) during which freshly spawned resources are never reaped (ADR-0008).
pub const ORPHAN_GRACE_WINDOW_MS: u64 = 2 * 60 * 1000;

/// Prefix of bare-mirror staging refs cleaned up by `ReconcileOrphanResources`.
pub const TSF_STAGING_REF_PREFIX: &str = "refs/tsf-staging/";

#[derive(Debug, Error)]
pub enum ReaperError {
    #[error("Temporal gRPC fence unreachable (fail-closed, reaped nothing): {0}")]
    FailClosed(String),

    #[error("system process/boot query failed: {0}")]
    System(String),

    #[error("reaper backend error: {0}")]
    Backend(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Result of fencing a `run/<ulid>` workflow ID against Temporal `DescribeWorkflowExecution`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunWorkflowFenceStatus {
    Running,
    Terminal,
    NotFound,
}

/// Errors returned by [`WorkflowStatusFence`].
#[derive(Debug, Error)]
pub enum FenceError {
    #[error("Temporal gRPC unreachable or transient error: {0}")]
    TemporalUnavailable(String),
}

/// Object-safe seam querying `DescribeWorkflowExecution("run/<ulid>")` in Temporal.
pub trait WorkflowStatusFence: Send + Sync {
    fn describe_run_workflow<'a>(
        &'a self,
        workflow_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<RunWorkflowFenceStatus, FenceError>> + Send + 'a>>;
}

/// Ephemeral `~/Library/Caches/tsf/active-runs/<ulid>/lease.json` written while a Runner executes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRunLease {
    pub run_id: RunId,
    pub pgid: i32,
    pub boot_session_uuid: String,
    pub pbi_start_tvsec: u64,
    pub runner_kind: String,
    pub runner_id: String,
    pub created_at_ms: u64,
}

/// One labeled factory-managed Docker container discovered via `docker ps -a --filter label=tsf.managed=true`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagedContainer {
    pub name: String,
    pub run_id: RunId,
}

/// One `refs/tsf-staging/<ulid>` ref discovered inside a host bare git mirror.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagingRefEntry {
    pub mirror_path: PathBuf,
    pub ref_name: String,
    pub run_id: RunId,
}

/// One discovered `<cache_dir>/active-runs/<ulid>/` directory and its optional `lease.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveRunDirEntry {
    pub path: PathBuf,
    pub run_id: RunId,
    pub lease: Option<ActiveRunLease>,
    pub mtime_ms: u64,
}

/// One discovered `<state_dir>/inception-reservations/<owner>__<slug>.json` lock file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InceptionReservationEntry {
    pub path: PathBuf,
    pub inception_id: String,
    pub owner: String,
    pub slug: String,
    pub reserved_at_ms: u64,
}

/// Outcome of recycled-PID / boot-session verified `killpg` check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PidKillDecision {
    Killed { pgid: i32 },
    SkippedBootSessionMismatch,
    SkippedPidRecycled,
    ProcessNotFound,
    SkippedInvalidPgid,
}

/// Summary returned by one `ReconcileOrphanResources` sweep.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanReconcileReport {
    pub reaped_containers: Vec<String>,
    pub reaped_tart_vms: Vec<String>,
    pub deleted_staging_refs: Vec<String>,
    pub reaped_active_dirs: u64,
    pub killed_process_groups: Vec<i32>,
    pub released_leases: Vec<RunId>,
    #[serde(default)]
    pub reaped_inception_reservations: Vec<String>,
    pub skipped_grace_window: u64,
    pub skipped_running: u64,
}

/// Object-safe backend seam over host Docker, Tart, bare-mirror refs, active-run scratch, and coordinator leases.
pub trait OrphanResourceBackend: Send + Sync {
    fn current_boot_session_uuid(&self) -> Result<String, String>;
    fn process_start_time_secs(&self, pid: i32) -> Result<Option<u64>, String>;
    fn kill_process_group(&self, pgid: i32) -> Result<(), String>;

    fn list_managed_docker_containers<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ManagedContainer>, String>> + Send + 'a>>;
    fn remove_docker_container<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    fn list_tart_vms<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, String>> + Send + 'a>>;
    fn remove_tart_vm<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    fn list_staging_refs<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StagingRefEntry>, String>> + Send + 'a>>;
    fn delete_staging_ref<'a>(
        &'a self,
        entry: &'a StagingRefEntry,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    fn list_active_run_dirs<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ActiveRunDirEntry>, String>> + Send + 'a>>;
    fn remove_active_run_dir<'a>(
        &'a self,
        path: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    fn list_coordinator_leases<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<RunId>, String>> + Send + 'a>>;
    fn release_coordinator_lease<'a>(
        &'a self,
        run_id: RunId,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    fn list_inception_reservations<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<InceptionReservationEntry>, String>> + Send + 'a>>
    {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn remove_inception_reservation<'a>(
        &'a self,
        _entry: &'a InceptionReservationEntry,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

/// Fail-closed Temporal-fenced orphan resource sweeper (ADR-0008).
pub struct OrphanReaper {
    fence: Arc<dyn WorkflowStatusFence>,
    backend: Arc<dyn OrphanResourceBackend>,
    grace_window_ms: u64,
}

impl OrphanReaper {
    pub fn new(
        fence: Arc<dyn WorkflowStatusFence>,
        backend: Arc<dyn OrphanResourceBackend>,
    ) -> Self {
        Self {
            fence,
            backend,
            grace_window_ms: ORPHAN_GRACE_WINDOW_MS,
        }
    }

    pub fn with_grace_window_ms(mut self, grace_window_ms: u64) -> Self {
        self.grace_window_ms = grace_window_ms;
        self
    }

    /// Execute one fail-closed reconciliation sweep anchored at `now_ms`.
    ///
    /// If `DescribeWorkflowExecution("run/<ulid>")` returns [`FenceError::TemporalUnavailable`]
    /// for ANY candidate, aborts immediately BEFORE performing any destructive cleanup!
    pub async fn reconcile_at(&self, now_ms: u64) -> Result<OrphanReconcileReport, ReaperError> {
        let mut report = OrphanReconcileReport::default();

        // 1. Scan all 5 resource classes (read-only phase)
        let containers = self
            .backend
            .list_managed_docker_containers()
            .await
            .map_err(ReaperError::Backend)?;
        let tart_vms = self
            .backend
            .list_tart_vms()
            .await
            .unwrap_or_default();
        let staging_refs = self
            .backend
            .list_staging_refs()
            .await
            .map_err(ReaperError::Backend)?;
        let active_dirs = self
            .backend
            .list_active_run_dirs()
            .await
            .map_err(ReaperError::Backend)?;
        let coord_leases = self
            .backend
            .list_coordinator_leases()
            .await
            .unwrap_or_default();
        let inception_reservations = self
            .backend
            .list_inception_reservations()
            .await
            .map_err(ReaperError::Backend)?;

        // 2. Collect unique RunIds whose age >= grace_window_ms and fence EVERY one BEFORE reaping anything!
        let mut candidates: BTreeMap<RunId, ()> = BTreeMap::new();
        for c in &containers {
            if is_within_grace(c.run_id.timestamp_ms(), now_ms, self.grace_window_ms) {
                report.skipped_grace_window += 1;
            } else {
                candidates.insert(c.run_id, ());
            }
        }
        for vm in &tart_vms {
            if let Some(run_id) = parse_tsf_runner_name(vm) {
                if is_within_grace(run_id.timestamp_ms(), now_ms, self.grace_window_ms) {
                    report.skipped_grace_window += 1;
                } else {
                    candidates.insert(run_id, ());
                }
            }
        }
        for r in &staging_refs {
            if is_within_grace(r.run_id.timestamp_ms(), now_ms, self.grace_window_ms) {
                report.skipped_grace_window += 1;
            } else {
                candidates.insert(r.run_id, ());
            }
        }
        for entry in &active_dirs {
            let effective_ts = entry.run_id.timestamp_ms().max(entry.mtime_ms);
            if is_within_grace(effective_ts, now_ms, self.grace_window_ms) {
                report.skipped_grace_window += 1;
            } else {
                candidates.insert(entry.run_id, ());
            }
        }
        for run_id in &coord_leases {
            if is_within_grace(run_id.timestamp_ms(), now_ms, self.grace_window_ms) {
                report.skipped_grace_window += 1;
            } else {
                candidates.insert(*run_id, ());
            }
        }
        let mut inception_candidates: BTreeMap<String, ()> = BTreeMap::new();
        for res in &inception_reservations {
            if is_within_grace(res.reserved_at_ms, now_ms, self.grace_window_ms) {
                report.skipped_grace_window += 1;
            } else if !res.inception_id.trim().is_empty() {
                inception_candidates.insert(res.inception_id.clone(), ());
            }
        }

        // Fail-closed fencing phase: abort sweep on ANY Temporal gRPC transport failure.
        let mut reapable: BTreeMap<RunId, bool> = BTreeMap::new();
        for run_id in candidates.keys().copied() {
            let wf_id = run_id.workflow_id();
            let status = self
                .fence
                .describe_run_workflow(&wf_id)
                .await
                .map_err(|e| ReaperError::FailClosed(e.to_string()))?;
            match status {
                RunWorkflowFenceStatus::Running => {
                    report.skipped_running += 1;
                    reapable.insert(run_id, false);
                }
                RunWorkflowFenceStatus::Terminal | RunWorkflowFenceStatus::NotFound => {
                    reapable.insert(run_id, true);
                }
            }
        }
        let mut reapable_inceptions: BTreeMap<String, bool> = BTreeMap::new();
        for inception_id in inception_candidates.keys() {
            let wf_id = workitem_inception_workflow_id(inception_id);
            let status = self
                .fence
                .describe_run_workflow(&wf_id)
                .await
                .map_err(|e| ReaperError::FailClosed(e.to_string()))?;
            match status {
                RunWorkflowFenceStatus::Running => {
                    report.skipped_running += 1;
                    reapable_inceptions.insert(inception_id.clone(), false);
                }
                RunWorkflowFenceStatus::Terminal | RunWorkflowFenceStatus::NotFound => {
                    reapable_inceptions.insert(inception_id.clone(), true);
                }
            }
        }

        let is_reapable = |run_id: RunId| reapable.get(&run_id).copied().unwrap_or(false);

        // 3. Destructive cleanup phase (only for verified Terminal / NotFound runs older than 2m)
        let current_boot = self
            .backend
            .current_boot_session_uuid()
            .unwrap_or_default();

        for entry in active_dirs {
            if !is_reapable(entry.run_id) {
                continue;
            }
            if let Some(lease) = &entry.lease
                && !current_boot.is_empty()
                && let Ok(PidKillDecision::Killed { pgid }) = verify_and_kill_process_group(
                    lease,
                    &current_boot,
                    |pid| self.backend.process_start_time_secs(pid),
                    |pgid| self.backend.kill_process_group(pgid),
                )
            {
                report.killed_process_groups.push(pgid);
            }
            if self.backend.remove_active_run_dir(&entry.path).await.is_ok() {
                report.reaped_active_dirs += 1;
            }
        }

        for c in containers {
            if is_reapable(c.run_id) && self.backend.remove_docker_container(&c.name).await.is_ok()
            {
                report.reaped_containers.push(c.name);
            }
        }

        for vm in tart_vms {
            if let Some(run_id) = parse_tsf_runner_name(&vm)
                && is_reapable(run_id)
                && self.backend.remove_tart_vm(&vm).await.is_ok()
            {
                report.reaped_tart_vms.push(vm);
            }
        }

        for entry in staging_refs {
            if is_reapable(entry.run_id) && self.backend.delete_staging_ref(&entry).await.is_ok() {
                report.deleted_staging_refs.push(entry.ref_name);
            }
        }

        for run_id in coord_leases {
            if is_reapable(run_id) && self.backend.release_coordinator_lease(run_id).await.is_ok()
            {
                report.released_leases.push(run_id);
            }
        }

        for entry in inception_reservations {
            if reapable_inceptions
                .get(&entry.inception_id)
                .copied()
                .unwrap_or(false)
                && self
                    .backend
                    .remove_inception_reservation(&entry)
                    .await
                    .is_ok()
            {
                report
                    .reaped_inception_reservations
                    .push(format!("{}/{}", entry.owner, entry.slug));
            }
        }

        Ok(report)
    }
}

fn is_within_grace(resource_ts_ms: u64, now_ms: u64, grace_ms: u64) -> bool {
    now_ms.saturating_sub(resource_ts_ms) < grace_ms
}

/// Extract a [`RunId`] from a canonical `tsf-run-<ulid>` Docker container or Tart VM name.
pub fn parse_tsf_runner_name(name: &str) -> Option<RunId> {
    let trimmed = name.trim().trim_start_matches('/');
    let rest = trimmed.strip_prefix("tsf-run-")?;
    rest.parse::<RunId>().ok()
}

/// Return `true` when `pgid` is invalid (`<= 1`) or matches the current process's own PID or PGID.
///
/// Prevents `OrphanReaper` from ever `SIGKILL`ing the live `tsf worker` daemon or its sibling Runs.
pub fn is_forbidden_kill_pgid(pgid: i32) -> bool {
    if pgid <= 1 {
        return true;
    }
    let own_pid = std::process::id() as i32;
    let own_pgid = unsafe { libc::getpgrp() };
    pgid == own_pid || pgid == own_pgid
}

/// Verify both `kern.bootsessionuuid` AND `pbi_start_tvsec` before invoking `killpg(pgid, SIGKILL)`.
pub fn verify_and_kill_process_group<FStart, FKill>(
    lease: &ActiveRunLease,
    current_boot_uuid: &str,
    inspect_start_secs: FStart,
    mut send_sigkill_pgid: FKill,
) -> Result<PidKillDecision, String>
where
    FStart: FnOnce(i32) -> Result<Option<u64>, String>,
    FKill: FnMut(i32) -> Result<(), String>,
{
    if is_forbidden_kill_pgid(lease.pgid) {
        return Ok(PidKillDecision::SkippedInvalidPgid);
    }
    if lease.boot_session_uuid != current_boot_uuid {
        return Ok(PidKillDecision::SkippedBootSessionMismatch);
    }
    let Some(actual_start_secs) = inspect_start_secs(lease.pgid)? else {
        return Ok(PidKillDecision::ProcessNotFound);
    };
    if actual_start_secs != lease.pbi_start_tvsec {
        return Ok(PidKillDecision::SkippedPidRecycled);
    }
    send_sigkill_pgid(lease.pgid)?;
    Ok(PidKillDecision::Killed { pgid: lease.pgid })
}

/// Read macOS `kern.bootsessionuuid` via `libc::sysctlbyname` (zero `libproc`, ADR-0008/0010).
#[cfg(target_os = "macos")]
pub fn current_boot_session_uuid() -> Result<String, ReaperError> {
    let name = c"kern.bootsessionuuid";
    let mut len: libc::size_t = 0;
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 {
        return Err(ReaperError::System(format!(
            "sysctlbyname(kern.bootsessionuuid) size query failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let mut buf = vec![0u8; len];
    let rc2 = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc2 != 0 {
        return Err(ReaperError::System(format!(
            "sysctlbyname(kern.bootsessionuuid) read failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    while buf.last() == Some(&0) {
        buf.pop();
    }
    String::from_utf8(buf)
        .map(|s| s.trim().to_string())
        .map_err(|e| ReaperError::System(format!("invalid UTF-8 in kern.bootsessionuuid: {e}")))
}

#[cfg(not(target_os = "macos"))]
pub fn current_boot_session_uuid() -> Result<String, ReaperError> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .map_err(|e| ReaperError::System(format!("failed to read boot_id: {e}")))
}

/// Query a process's start timestamp (`pbi_start_tvsec`) on macOS via `libc::proc_pidinfo(PROC_PIDTBSDINFO)`.
///
/// Returns `Ok(None)` when the PID no longer exists (`ESRCH` or `0` bytes returned).
#[cfg(target_os = "macos")]
pub fn process_start_time_secs(pid: i32) -> Result<Option<u64>, ReaperError> {
    if pid <= 0 {
        return Ok(None);
    }
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast::<libc::c_void>(),
            size,
        )
    };
    if rc <= 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) || rc == 0 {
            return Ok(None);
        }
        return Err(ReaperError::System(format!(
            "proc_pidinfo(PROC_PIDTBSDINFO, pid={pid}) failed: {err}"
        )));
    }
    Ok(Some(info.pbi_start_tvsec))
}

#[cfg(not(target_os = "macos"))]
pub fn process_start_time_secs(_pid: i32) -> Result<Option<u64>, ReaperError> {
    Ok(None)
}

/// Send `SIGKILL` to process group `pgid` via `libc::killpg`, ignoring `ESRCH`.
pub fn send_sigkill_process_group(pgid: i32) -> Result<(), ReaperError> {
    if is_forbidden_kill_pgid(pgid) {
        return Ok(());
    }
    let rc = unsafe { libc::killpg(pgid, libc::SIGKILL) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(ReaperError::System(format!(
                "killpg({pgid}, SIGKILL) failed: {err}"
            )));
        }
    }
    Ok(())
}

/// Write `<cache_dir>/active-runs/<ulid>/lease.json` (`0700` dir, `0600` file) atomically.
pub fn write_active_run_lease(
    cache_dir: &Path,
    lease: &ActiveRunLease,
) -> Result<PathBuf, ReaperError> {
    let active_root = cache_dir.join("active-runs");
    fs::create_dir_all(&active_root)?;
    let _ = fs::set_permissions(&active_root, fs::Permissions::from_mode(0o700));

    let run_dir = active_root.join(lease.run_id.to_string());
    fs::create_dir_all(&run_dir)?;
    let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700));

    let lease_path = run_dir.join("lease.json");
    let tmp = run_dir.join("lease.json.tmp");
    let bytes = serde_json::to_vec_pretty(lease)?;
    {
        let mut f = fs::File::create(&tmp)?;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &lease_path)?;
    Ok(run_dir)
}

/// Remove `<cache_dir>/active-runs/<ulid>/` immediately on Run exit (never touches `runs/<ulid>/`).
pub fn wipe_active_run_dir(cache_dir: &Path, run_id: RunId) -> Result<(), std::io::Error> {
    let run_dir = cache_dir.join("active-runs").join(run_id.to_string());
    if run_dir.exists() {
        fs::remove_dir_all(&run_dir)?;
    }
    Ok(())
}

/// Scan `<mirrors_dir>/*.git` for bare-mirror staging refs `refs/tsf-staging/<ulid>`.
pub fn list_bare_mirror_staging_refs(mirrors_dir: &Path) -> Result<Vec<StagingRefEntry>, ReaperError> {
    if !mirrors_dir.exists() {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(mirrors_dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".git") {
            continue;
        }

        let output = Command::new("git")
            .arg("--git-dir")
            .arg(&path)
            .args([
                "for-each-ref",
                "--format=%(refname)",
                TSF_STAGING_REF_PREFIX,
            ])
            .output()?;
        if !output.status.success() {
            continue;
        }
        for line in String::from_utf8_lossy(&output.stdout).lines() {
            let ref_name = line.trim();
            if let Some(ulid_str) = ref_name.strip_prefix(TSF_STAGING_REF_PREFIX)
                && let Ok(run_id) = ulid_str.parse::<RunId>()
            {
                found.push(StagingRefEntry {
                    mirror_path: path.clone(),
                    ref_name: ref_name.to_string(),
                    run_id,
                });
            }
        }
    }
    Ok(found)
}

/// Delete a single bare-mirror staging ref (`git --git-dir <mirror> update-ref -d <ref>`).
pub fn delete_bare_mirror_staging_ref(entry: &StagingRefEntry) -> Result<(), ReaperError> {
    let output = Command::new("git")
        .arg("--git-dir")
        .arg(&entry.mirror_path)
        .args(["update-ref", "-d", &entry.ref_name])
        .output()?;
    if !output.status.success() {
        return Err(ReaperError::Backend(format!(
            "git update-ref -d {} in {} failed: {}",
            entry.ref_name,
            entry.mirror_path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Scan `<cache_dir>/active-runs/<ulid>/` directories and parse any `lease.json` + mtime.
pub fn list_active_run_directories(
    cache_dir: &Path,
) -> Result<Vec<ActiveRunDirEntry>, ReaperError> {
    let active_root = cache_dir.join("active-runs");
    if !active_root.exists() {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for entry in fs::read_dir(&active_root)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(run_id) = name.parse::<RunId>() else {
            continue;
        };
        let mtime_ms = entry
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let lease_path = path.join("lease.json");
        let lease = fs::read(&lease_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<ActiveRunLease>(&bytes).ok());
        entries.push(ActiveRunDirEntry {
            path,
            run_id,
            lease,
            mtime_ms,
        });
    }
    Ok(entries)
}

/// List all Docker containers carrying `label=tsf.managed=true`.
pub async fn list_host_managed_docker_containers(
    docker_bin: &Path,
) -> Result<Vec<ManagedContainer>, String> {
    let output = TokioCommand::new(docker_bin)
        .args([
            "ps",
            "-a",
            "--filter",
            "label=tsf.managed=true",
            "--format",
            "{{.Names}}\t{{.Label \"tsf.run_id\"}}",
        ])
        .output()
        .await
        .map_err(|e| format!("failed to run docker ps: {e}"))?;

    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }

    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let name = parts.next().unwrap_or("").trim();
        let label_run_id = parts.next().unwrap_or("").trim();
        let run_id = label_run_id
            .parse::<RunId>()
            .ok()
            .or_else(|| parse_tsf_runner_name(name));
        if let Some(run_id) = run_id {
            out.push(ManagedContainer {
                name: name.to_string(),
                run_id,
            });
        }
    }
    Ok(out)
}

/// Force-remove a Docker container (`docker rm -f <name>`).
pub async fn remove_host_docker_container(docker_bin: &Path, name: &str) -> Result<(), String> {
    let output = TokioCommand::new(docker_bin)
        .args(["rm", "-f", name])
        .output()
        .await
        .map_err(|e| format!("failed to run docker rm -f: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.contains("No such container") {
            return Err(stderr.trim().to_string());
        }
    }
    Ok(())
}

/// List `tsf-run-<ulid>` Tart VM clones (`tart list`), returning empty when `tart` is absent.
pub async fn list_host_tart_vms() -> Result<Vec<String>, String> {
    let Ok(output) = TokioCommand::new("tart").args(["list", "-q"]).output().await else {
        return Ok(Vec::new());
    };
    if !output.status.success() {
        return Ok(Vec::new());
    }
    let vms = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|name| name.starts_with("tsf-run-"))
        .map(str::to_string)
        .collect();
    Ok(vms)
}

/// Stop (`tart stop --timeout 1`) and delete (`tart delete`) a Tart VM clone (ADR-0008).
pub async fn remove_host_tart_vm(name: &str) -> Result<(), String> {
    let _ = TokioCommand::new("tart")
        .args(["stop", "--timeout", "1", name])
        .output()
        .await;
    let output = TokioCommand::new("tart")
        .args(["delete", name])
        .output()
        .await
        .map_err(|e| format!("failed to run tart delete: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(())
}
