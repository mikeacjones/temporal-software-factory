//! Fail-closed, `2m`-graced, `DescribeWorkflowExecution("run/<ulid>")`-fenced orphan
//! resource sweeper with direct `libc` `kern.bootsessionuuid` + `proc_pidinfo`
//! recycled-PID protection (Spec §1.2, §1.4, ADR-0008, ADR-0010).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use rusqlite::{OptionalExtension as _, params};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::process::Command as TokioCommand;
use tsf_policy::config::{HostConfig, RunnerAdapterKind};
use tsf_policy::id::RunId;
use tsf_policy::inception::workitem_inception_workflow_id;

use crate::ledger::RunsLedger;

/// Grace window (`2 minutes = 120,000 ms`) during which freshly spawned resources are never reaped (ADR-0008).
pub const ORPHAN_GRACE_WINDOW_MS: u64 = 2 * 60 * 1000;

/// Default staleness TTL (`20 minutes = 1,200,000 ms`) after which an abandoned local
/// `queued`/`running` `interactive_turns` row with no live Temporal workflow (`Terminal`/`NotFound`)
/// and no recent event activity no longer blocks `OrphanReaper` reclamation and is marked `failed`.
pub const DEFAULT_STALE_SESSION_TURN_TTL_MS: u64 = 20 * 60 * 1000;

/// Prefix of bare-mirror staging refs cleaned up by `ReconcileOrphanResources`.
pub const TSF_STAGING_REF_PREFIX: &str = "refs/tsf-staging/";

/// Canonical `run_kind` value for atomic factory workitem runs.
pub const RUN_KIND_WORKITEM: &str = "workitem";

/// Canonical `run_kind` value for interactive session turn runs (`session-turn/<session_id>/<turn_id>`).
pub const RUN_KIND_SESSION_TURN: &str = "session_turn";

/// Docker label carrying the owning workflow ID (e.g. `run/<ulid>` or `session-turn/<sid>/<tid>`).
pub const DOCKER_LABEL_OWNER_WORKFLOW_ID: &str = "tsf.owner_workflow_id";

/// Docker label carrying the run kind (`"workitem"` | `"session_turn"`).
pub const DOCKER_LABEL_RUN_KIND: &str = "tsf.run_kind";

/// Canonical owning workflow ID prefix for non-workflow onboarding dry-runs (`onboarding-dry-run/<run_id>`).
pub const ONBOARDING_WORKFLOW_ID_PREFIX: &str = "onboarding-dry-run/";

/// Filename suffix for per-run onboarding dry-run heartbeat marker files under
/// `<state_dir>/active-runs/<run_id>.onboarding-heartbeat`.
pub const ONBOARDING_HEARTBEAT_SUFFIX: &str = ".onboarding-heartbeat";

/// Maximum age (`120 seconds = 120,000 ms`) of an onboarding dry-run heartbeat marker before
/// `OrphanReaper` treats the onboarding dry-run as crashed and reaps its container/VM/lease.
pub const ONBOARDING_HEARTBEAT_TTL_MS: u64 = ORPHAN_GRACE_WINDOW_MS;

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

/// Optional secondary fence checking whether a `session-turn/<session_id>/<turn_id>`
/// workflow still holds a fresh (`queued` | `running`, non-stale) lease in `runs-ledger.db`
/// (e.g. pre-Temporal bootstrap or locally dispatched interactive turns).
///
/// Stale local rows (e.g. left behind after an ingress crash past `stale_turn_ttl_ms`) MUST NOT
/// override Temporal `Terminal`/`NotFound` indefinitely: `is_session_turn_active` returns
/// `Ok(false)` so `OrphanReaper` reclaims containers/leases and calls
/// [`Self::mark_stale_session_turn_failed`] to transition the abandoned turn to `failed`.
pub trait SessionTurnLeaseFence: Send + Sync {
    fn is_session_turn_active(
        &self,
        owner_workflow_id: &str,
        now_ms: u64,
        grace_window_ms: u64,
    ) -> Result<bool, FenceError>;

    /// Transition an abandoned `queued`/`running` ledger turn whose lease expired to `failed`
    /// (and return its session to `idle`). Returns `Ok(true)` if a stale turn was marked failed.
    fn mark_stale_session_turn_failed(
        &self,
        owner_workflow_id: &str,
        now_ms: u64,
    ) -> Result<bool, FenceError> {
        let _ = (owner_workflow_id, now_ms);
        Ok(false)
    }
}

/// [`RunsLedger`]-backed [`SessionTurnLeaseFence`] checking `interactive_turns` for fresh active
/// turns and reclaiming stale abandoned turns past `stale_turn_ttl_ms`.
pub struct LedgerSessionTurnFence {
    ledger: Arc<Mutex<RunsLedger>>,
    stale_turn_ttl_ms: u64,
}

impl LedgerSessionTurnFence {
    pub fn new(ledger: Arc<Mutex<RunsLedger>>) -> Self {
        Self {
            ledger,
            stale_turn_ttl_ms: DEFAULT_STALE_SESSION_TURN_TTL_MS,
        }
    }

    pub fn with_stale_turn_ttl_ms(mut self, stale_turn_ttl_ms: u64) -> Self {
        self.stale_turn_ttl_ms = stale_turn_ttl_ms;
        self
    }

    pub fn stale_turn_ttl_ms(&self) -> u64 {
        self.stale_turn_ttl_ms
    }
}

impl SessionTurnLeaseFence for LedgerSessionTurnFence {
    fn is_session_turn_active(
        &self,
        owner_workflow_id: &str,
        now_ms: u64,
        grace_window_ms: u64,
    ) -> Result<bool, FenceError> {
        let guard = self
            .ledger
            .lock()
            .map_err(|e| FenceError::TemporalUnavailable(format!("runs-ledger mutex poisoned: {e}")))?;
        let row: Option<i64> = guard
            .conn
            .query_row(
                "SELECT MAX(
                     COALESCE(t.started_at_ms, t.created_at_ms),
                     COALESCE(
                         (SELECT MAX(e.created_at_ms)
                          FROM interactive_events e
                          WHERE e.session_id = t.session_id AND e.turn_id = t.turn_id),
                         0
                     )
                 ) AS last_activity_ms
                 FROM interactive_turns t
                 WHERE t.workflow_id = ?1 AND t.state IN ('queued','running')
                 ORDER BY t.turn_index DESC
                 LIMIT 1",
                params![owner_workflow_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| {
                FenceError::TemporalUnavailable(format!(
                    "failed to query interactive_turns for '{owner_workflow_id}': {e}"
                ))
            })?;
        let Some(last_activity_ms) = row else {
            return Ok(false);
        };
        let effective_ttl = if self.stale_turn_ttl_ms == 0 {
            grace_window_ms
        } else {
            self.stale_turn_ttl_ms
        };
        let last_ms = last_activity_ms.max(0) as u64;
        Ok(now_ms.saturating_sub(last_ms) < effective_ttl)
    }

    fn mark_stale_session_turn_failed(
        &self,
        owner_workflow_id: &str,
        now_ms: u64,
    ) -> Result<bool, FenceError> {
        let guard = self
            .ledger
            .lock()
            .map_err(|e| FenceError::TemporalUnavailable(format!("runs-ledger mutex poisoned: {e}")))?;
        let mut stmt = guard
            .conn
            .prepare(
                "SELECT session_id, turn_id
                 FROM interactive_turns
                 WHERE workflow_id = ?1 AND state IN ('queued','running')",
            )
            .map_err(|e| {
                FenceError::TemporalUnavailable(format!(
                    "failed to prepare stale turn lookup for '{owner_workflow_id}': {e}"
                ))
            })?;
        let rows: Vec<(String, String)> = stmt
            .query_map(params![owner_workflow_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|e| {
                FenceError::TemporalUnavailable(format!(
                    "failed to query stale turns for '{owner_workflow_id}': {e}"
                ))
            })?
            .filter_map(|r| r.ok())
            .collect();
        drop(stmt);

        let mut marked_any = false;
        for (session_id, turn_id) in rows {
            guard
                .mark_turn_failed(
                    &session_id,
                    &turn_id,
                    "orphan_reaped",
                    Some("stale_turn_lease_expired"),
                    "reclaimed abandoned session turn after local lease TTL elapsed",
                    true,
                    now_ms as i64,
                )
                .map_err(|e| {
                    FenceError::TemporalUnavailable(format!(
                        "failed to mark stale turn '{turn_id}' failed: {e}"
                    ))
                })?;
            marked_any = true;
        }
        Ok(marked_any)
    }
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
    #[serde(default)]
    pub owner_workflow_id: Option<String>,
    #[serde(default)]
    pub run_kind: Option<String>,
}

/// One labeled factory-managed Docker container discovered via `docker ps -a --filter label=tsf.managed=true`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedContainer {
    pub name: String,
    pub run_id: RunId,
    #[serde(default)]
    pub owner_workflow_id: Option<String>,
    #[serde(default)]
    pub run_kind: Option<String>,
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

/// One active coordinator lease reported by `CapacityCoordinatorWorkflow::status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoordinatorLeaseEntry {
    pub run_id: RunId,
    #[serde(default)]
    pub owner_workflow_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_group: Option<String>,
}

impl CoordinatorLeaseEntry {
    pub fn new(run_id: RunId, owner_workflow_id: Option<String>) -> Self {
        Self {
            run_id,
            owner_workflow_id,
            pool: None,
            capacity_group: None,
        }
    }

    pub fn with_pool(mut self, pool: impl Into<String>) -> Self {
        self.pool = Some(pool.into());
        self
    }

    pub fn with_capacity_group(mut self, capacity_group: impl Into<String>) -> Self {
        self.capacity_group = Some(capacity_group.into());
        self
    }

    /// Authoritatively determine `(requires_docker_inventory, requires_tart_inventory)` for this
    /// coordinator lease using the host-owned `capacity_group -> RunnerAdapterKind` mapping
    /// (zero substring heuristics; fails closed requiring BOTH inventories whenever runtime
    /// identity is unmapped, mixed, or ambiguous — ADR-0008, ADR-0021).
    pub fn required_inventories(
        &self,
        group_adapters: &BTreeMap<String, BTreeSet<RunnerAdapterKind>>,
    ) -> (bool, bool) {
        if let Some(group) = self.capacity_group.as_deref().map(str::trim).filter(|g| !g.is_empty())
        {
            if let Some(adapters) = group_adapters.get(group)
                && !adapters.is_empty()
            {
                let needs_docker = adapters.contains(&RunnerAdapterKind::Docker);
                let needs_tart = adapters.contains(&RunnerAdapterKind::TartMacos)
                    || adapters.contains(&RunnerAdapterKind::TartLinux);
                return (needs_docker, needs_tart);
            }
            // Unmapped or empty capacity group fails closed: require BOTH inventories!
            return (true, true);
        }

        // Pure pre-Phase-4 legacy lease (no capacity_group): accept ONLY exact canonical v1 pools;
        // anything else fails closed requiring BOTH inventories.
        match self.pool.as_deref().map(str::trim) {
            Some("linux-standard" | "linux-heavy") => (true, false),
            Some("macos-xcode") => (false, true),
            _ => (true, true),
        }
    }
}

/// Build the authoritative `capacity_group -> BTreeSet<RunnerAdapterKind>` map from `HostConfig`.
pub fn capacity_group_adapters_from_host_config(
    host_cfg: &HostConfig,
) -> BTreeMap<String, BTreeSet<RunnerAdapterKind>> {
    let mut map: BTreeMap<String, BTreeSet<RunnerAdapterKind>> = BTreeMap::new();
    for platform in host_cfg.effective_runner_platforms() {
        map.entry(platform.capacity_group)
            .or_default()
            .insert(platform.adapter);
    }
    map
}

fn default_builtin_capacity_group_adapters() -> BTreeMap<String, BTreeSet<RunnerAdapterKind>> {
    let mut map = BTreeMap::new();
    map.insert(
        "studio-linux".to_string(),
        BTreeSet::from([RunnerAdapterKind::Docker]),
    );
    map.insert(
        "studio-macos".to_string(),
        BTreeSet::from([RunnerAdapterKind::TartMacos]),
    );
    map.insert(
        "studio-linux-vm".to_string(),
        BTreeSet::from([RunnerAdapterKind::TartLinux]),
    );
    map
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
    /// Diagnostic errors recorded when Docker/Tart inventory failed and affected coordinator
    /// leases were preserved fail-closed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inventory_errors: Vec<String>,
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
    ) -> Pin<Box<dyn Future<Output = Result<Vec<CoordinatorLeaseEntry>, String>> + Send + 'a>>;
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

/// Optional secondary fence checking whether a non-workflow onboarding dry-run
/// (`onboarding-dry-run/<run_id>` or `run/<run_id>`) holds a fresh heartbeat marker in
/// `<state_dir>/active-runs/<run_id>.onboarding-heartbeat` (`mtime < 120s`), so live long-running
/// onboarding dry-runs (up to 40 minutes) are NEVER reaped as `NotFound` after 2 minutes while
/// crashed onboarding dry-runs whose heartbeat goes stale or missing ARE cleanly reaped.
pub trait OnboardingLeaseFence: Send + Sync {
    fn is_onboarding_run_active(
        &self,
        run_id: RunId,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<bool, FenceError>;

    /// Best-effort cleanup of a stale onboarding heartbeat marker after reaping its run.
    fn remove_stale_onboarding_heartbeat(&self, run_id: RunId) {
        let _ = run_id;
    }
}

/// Filesystem-backed [`OnboardingLeaseFence`] reading `<state_dir>/active-runs/<run_id>.onboarding-heartbeat`.
pub struct StateDirOnboardingFence {
    state_dir: PathBuf,
    heartbeat_ttl_ms: u64,
}

impl StateDirOnboardingFence {
    pub fn new(state_dir: impl AsRef<Path>) -> Self {
        Self {
            state_dir: state_dir.as_ref().to_path_buf(),
            heartbeat_ttl_ms: ONBOARDING_HEARTBEAT_TTL_MS,
        }
    }

    pub fn with_heartbeat_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.heartbeat_ttl_ms = ttl_ms;
        self
    }

    pub fn heartbeat_ttl_ms(&self) -> u64 {
        self.heartbeat_ttl_ms
    }
}

impl OnboardingLeaseFence for StateDirOnboardingFence {
    fn is_onboarding_run_active(
        &self,
        run_id: RunId,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Result<bool, FenceError> {
        let effective_ttl = if self.heartbeat_ttl_ms == 0 {
            ttl_ms
        } else {
            self.heartbeat_ttl_ms
        };
        match is_onboarding_heartbeat_fresh(&self.state_dir, run_id, now_ms, effective_ttl) {
            Ok(fresh) => Ok(fresh),
            Err(err) => {
                tracing::warn!(
                    run_id = %run_id,
                    state_dir = %self.state_dir.display(),
                    error = %err,
                    "failed inspecting onboarding heartbeat marker; failing closed as alive (do not reap)"
                );
                Ok(true)
            }
        }
    }

    fn remove_stale_onboarding_heartbeat(&self, run_id: RunId) {
        let _ = remove_onboarding_heartbeat(&self.state_dir, run_id);
    }
}

/// Fail-closed Temporal-fenced orphan resource sweeper (ADR-0008, ADR-0017).
pub struct OrphanReaper {
    fence: Arc<dyn WorkflowStatusFence>,
    backend: Arc<dyn OrphanResourceBackend>,
    session_turn_fence: Option<Arc<dyn SessionTurnLeaseFence>>,
    onboarding_fence: Option<Arc<dyn OnboardingLeaseFence>>,
    capacity_group_adapters: BTreeMap<String, BTreeSet<RunnerAdapterKind>>,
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
            session_turn_fence: None,
            onboarding_fence: None,
            capacity_group_adapters: default_builtin_capacity_group_adapters(),
            grace_window_ms: ORPHAN_GRACE_WINDOW_MS,
        }
    }

    /// Supply an authoritative host-owned `capacity_group -> RunnerAdapterKind` mapping
    /// (replaces built-in defaults; any unmapped group fails closed requiring both inventories).
    pub fn with_capacity_group_adapters(
        mut self,
        capacity_group_adapters: BTreeMap<String, BTreeSet<RunnerAdapterKind>>,
    ) -> Self {
        self.capacity_group_adapters = capacity_group_adapters;
        self
    }

    /// Populate authoritative `capacity_group -> RunnerAdapterKind` mapping from [`HostConfig`].
    pub fn with_host_config(mut self, host_cfg: &HostConfig) -> Self {
        self.capacity_group_adapters = capacity_group_adapters_from_host_config(host_cfg);
        self
    }

    pub fn with_grace_window_ms(mut self, grace_window_ms: u64) -> Self {
        self.grace_window_ms = grace_window_ms;
        self
    }

    /// Attach a secondary [`SessionTurnLeaseFence`] (e.g. [`LedgerSessionTurnFence`]) so live
    /// locally-dispatched or pre-Temporal `session-turn/*` workloads are never reaped even when
    /// Temporal reports `NotFound`.
    pub fn with_session_turn_fence(
        mut self,
        session_turn_fence: Arc<dyn SessionTurnLeaseFence>,
    ) -> Self {
        self.session_turn_fence = Some(session_turn_fence);
        self
    }

    /// Attach a secondary [`OnboardingLeaseFence`] (e.g. [`StateDirOnboardingFence`]) so live
    /// long-running onboarding dry-runs with a fresh `<state_dir>/active-runs/<run_id>.onboarding-heartbeat`
    /// marker are never reaped while crashed dry-runs with stale/missing heartbeats are reaped.
    pub fn with_onboarding_fence(
        mut self,
        onboarding_fence: Arc<dyn OnboardingLeaseFence>,
    ) -> Self {
        self.onboarding_fence = Some(onboarding_fence);
        self
    }

    /// Convenience helper attaching a [`StateDirOnboardingFence`] rooted at `state_dir`.
    pub fn with_state_dir_onboarding_fence(self, state_dir: impl AsRef<Path>) -> Self {
        self.with_onboarding_fence(Arc::new(StateDirOnboardingFence::new(state_dir)))
    }

    /// Execute one fail-closed reconciliation sweep anchored at `now_ms`.
    ///
    /// Resolves each candidate's owning workflow ID from `owner_workflow_id` (falling back to the
    /// legacy `run/<ulid>` derivation when absent for backward compatibility) so live
    /// `session-turn/<session_id>/<turn_id>` containers/VMs/leases are never reaped while
    /// genuinely orphaned resources past the grace window are reaped cleanly.
    ///
    /// If `DescribeWorkflowExecution` returns [`FenceError::TemporalUnavailable`] for ANY
    /// candidate, aborts immediately BEFORE performing any destructive cleanup!
    pub async fn reconcile_at(&self, now_ms: u64) -> Result<OrphanReconcileReport, ReaperError> {
        let mut report = OrphanReconcileReport::default();

        // 1. Scan all resource classes (read-only phase).
        //    Track Docker and Tart inventory health independently so a failed runtime inventory
        //    is NEVER treated as an empty container/VM list when reconciling coordinator leases!
        let (containers, docker_inventory_ok) =
            match self.backend.list_managed_docker_containers().await {
                Ok(list) => (list, true),
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "Docker container inventory failed during orphan scan; preserving Linux/Docker coordinator leases"
                    );
                    report
                        .inventory_errors
                        .push(format!("docker inventory failed: {err}"));
                    (Vec::new(), false)
                }
            };
        let (tart_vms, tart_inventory_ok) = match self.backend.list_tart_vms().await {
            Ok(list) => (list, true),
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "Tart VM inventory failed during orphan scan; preserving macOS/Tart coordinator leases"
                );
                report
                    .inventory_errors
                    .push(format!("tart inventory failed: {err}"));
                (Vec::new(), false)
            }
        };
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

        // Build lookup of known owning workflow IDs by RunId from active leases & container labels
        // so sibling resources sharing the same RunId (e.g. Tart VMs, active-run scratch,
        // coordinator leases) inherit the exact owning workflow ID (such as `session-turn/<sid>/<tid>`).
        let mut known_owners: BTreeMap<RunId, String> = BTreeMap::new();
        for entry in &active_dirs {
            if let Some(owner) = entry
                .lease
                .as_ref()
                .and_then(|l| normalized_non_empty(l.owner_workflow_id.as_deref()))
            {
                known_owners.insert(entry.run_id, owner.to_string());
            }
        }
        for c in &containers {
            if let Some(owner) = normalized_non_empty(c.owner_workflow_id.as_deref()) {
                known_owners
                    .entry(c.run_id)
                    .or_insert_with(|| owner.to_string());
            }
        }
        for lease in &coord_leases {
            if let Some(owner) = normalized_non_empty(lease.owner_workflow_id.as_deref()) {
                known_owners
                    .entry(lease.run_id)
                    .or_insert_with(|| owner.to_string());
            }
        }

        // 2. Collect unique owning workflow IDs whose age >= grace_window_ms and fence EVERY one BEFORE reaping anything!
        let mut candidate_workflows: BTreeMap<String, ()> = BTreeMap::new();

        let mut container_owners: Vec<Option<String>> = Vec::with_capacity(containers.len());
        for c in &containers {
            if is_within_grace(c.run_id.timestamp_ms(), now_ms, self.grace_window_ms) {
                report.skipped_grace_window += 1;
                container_owners.push(None);
            } else {
                let wf_id = resolve_owner_workflow_id(
                    c.run_id,
                    c.owner_workflow_id.as_deref(),
                    &known_owners,
                );
                candidate_workflows.insert(wf_id.clone(), ());
                container_owners.push(Some(wf_id));
            }
        }

        let mut tart_owners: Vec<Option<String>> = Vec::with_capacity(tart_vms.len());
        for vm in &tart_vms {
            if let Some(run_id) = parse_tsf_runner_name(vm) {
                if is_within_grace(run_id.timestamp_ms(), now_ms, self.grace_window_ms) {
                    report.skipped_grace_window += 1;
                    tart_owners.push(None);
                } else {
                    let wf_id = resolve_owner_workflow_id(run_id, None, &known_owners);
                    candidate_workflows.insert(wf_id.clone(), ());
                    tart_owners.push(Some(wf_id));
                }
            } else {
                tart_owners.push(None);
            }
        }

        let mut staging_owners: Vec<Option<String>> = Vec::with_capacity(staging_refs.len());
        for r in &staging_refs {
            if is_within_grace(r.run_id.timestamp_ms(), now_ms, self.grace_window_ms) {
                report.skipped_grace_window += 1;
                staging_owners.push(None);
            } else {
                let wf_id = resolve_owner_workflow_id(r.run_id, None, &known_owners);
                candidate_workflows.insert(wf_id.clone(), ());
                staging_owners.push(Some(wf_id));
            }
        }

        let mut active_dir_owners: Vec<Option<String>> = Vec::with_capacity(active_dirs.len());
        for entry in &active_dirs {
            let effective_ts = entry.run_id.timestamp_ms().max(entry.mtime_ms);
            if is_within_grace(effective_ts, now_ms, self.grace_window_ms) {
                report.skipped_grace_window += 1;
                active_dir_owners.push(None);
            } else {
                let explicit = entry
                    .lease
                    .as_ref()
                    .and_then(|l| l.owner_workflow_id.as_deref());
                let wf_id = resolve_owner_workflow_id(entry.run_id, explicit, &known_owners);
                candidate_workflows.insert(wf_id.clone(), ());
                active_dir_owners.push(Some(wf_id));
            }
        }

        let mut lease_owners: Vec<Option<String>> = Vec::with_capacity(coord_leases.len());
        for lease in &coord_leases {
            if is_within_grace(lease.run_id.timestamp_ms(), now_ms, self.grace_window_ms) {
                report.skipped_grace_window += 1;
                lease_owners.push(None);
            } else {
                let wf_id = resolve_owner_workflow_id(
                    lease.run_id,
                    lease.owner_workflow_id.as_deref(),
                    &known_owners,
                );
                candidate_workflows.insert(wf_id.clone(), ());
                lease_owners.push(Some(wf_id));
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
        let mut reapable_workflows: BTreeMap<String, bool> = BTreeMap::new();
        let mut stale_session_turns: Vec<String> = Vec::new();
        let mut stale_onboarding_runs: Vec<RunId> = Vec::new();
        for wf_id in candidate_workflows.keys() {
            let status = self
                .fence
                .describe_run_workflow(wf_id)
                .await
                .map_err(|e| ReaperError::FailClosed(e.to_string()))?;
            match status {
                RunWorkflowFenceStatus::Running => {
                    report.skipped_running += 1;
                    reapable_workflows.insert(wf_id.clone(), false);
                }
                RunWorkflowFenceStatus::Terminal | RunWorkflowFenceStatus::NotFound => {
                    // For `session-turn/*` workloads, consult optional active-turn ledger fence
                    // with staleness TTL: fresh active local turns are preserved, whereas stale
                    // abandoned `queued`/`running` rows past TTL are treated as orphaned so
                    // containers/leases are reclaimed AND the stale ledger row is marked `failed`.
                    if wf_id.starts_with("session-turn/")
                        && let Some(turn_fence) = &self.session_turn_fence
                    {
                        let active = turn_fence
                            .is_session_turn_active(wf_id, now_ms, self.grace_window_ms)
                            .map_err(|e| ReaperError::FailClosed(e.to_string()))?;
                        if active {
                            report.skipped_running += 1;
                            reapable_workflows.insert(wf_id.clone(), false);
                            continue;
                        }
                        stale_session_turns.push(wf_id.clone());
                    }
                    // For non-workflow onboarding dry-runs (`onboarding-dry-run/<run_id>` or
                    // `run/<run_id>`), consult optional onboarding heartbeat liveness fence so
                    // live 40m dry-runs with fresh heartbeat (`mtime < 120s`) are preserved while
                    // crashed dry-runs with stale/missing heartbeats are cleanly reaped.
                    if let Some(onboarding_run_id) = extract_onboarding_run_id(wf_id)
                        && let Some(onboarding_fence) = &self.onboarding_fence
                    {
                        let active = onboarding_fence
                            .is_onboarding_run_active(
                                onboarding_run_id,
                                now_ms,
                                ONBOARDING_HEARTBEAT_TTL_MS,
                            )
                            .map_err(|e| ReaperError::FailClosed(e.to_string()))?;
                        if active {
                            report.skipped_running += 1;
                            reapable_workflows.insert(wf_id.clone(), false);
                            continue;
                        }
                        stale_onboarding_runs.push(onboarding_run_id);
                    }
                    reapable_workflows.insert(wf_id.clone(), true);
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

        let is_owner_reapable = |owner_opt: &Option<String>| {
            owner_opt
                .as_deref()
                .and_then(|wf| reapable_workflows.get(wf).copied())
                .unwrap_or(false)
        };

        // 3. Destructive cleanup phase (only for verified Terminal / NotFound workflows older than grace window)
        let current_boot = self
            .backend
            .current_boot_session_uuid()
            .unwrap_or_default();

        for (entry, owner_opt) in active_dirs.into_iter().zip(active_dir_owners.iter()) {
            if !is_owner_reapable(owner_opt) {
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

        let mut failed_removal_run_ids: std::collections::BTreeSet<RunId> =
            std::collections::BTreeSet::new();

        for (c, owner_opt) in containers.into_iter().zip(container_owners.iter()) {
            if is_owner_reapable(owner_opt) {
                match self.backend.remove_docker_container(&c.name).await {
                    Ok(()) => report.reaped_containers.push(c.name),
                    Err(err) => {
                        tracing::warn!(
                            container = %c.name,
                            run_id = %c.run_id,
                            error = %err,
                            "failed to remove orphaned Docker container; retaining coordinator lease"
                        );
                        failed_removal_run_ids.insert(c.run_id);
                    }
                }
            }
        }

        for (vm, owner_opt) in tart_vms.into_iter().zip(tart_owners.iter()) {
            if is_owner_reapable(owner_opt) {
                match self.backend.remove_tart_vm(&vm).await {
                    Ok(()) => report.reaped_tart_vms.push(vm),
                    Err(err) => {
                        tracing::warn!(
                            vm = %vm,
                            error = %err,
                            "failed to remove orphaned Tart VM; retaining coordinator lease"
                        );
                        if let Some(run_id) = parse_tsf_runner_name(&vm) {
                            failed_removal_run_ids.insert(run_id);
                        }
                    }
                }
            }
        }

        for (entry, owner_opt) in staging_refs.into_iter().zip(staging_owners.iter()) {
            if is_owner_reapable(owner_opt)
                && self.backend.delete_staging_ref(&entry).await.is_ok()
            {
                report.deleted_staging_refs.push(entry.ref_name);
            }
        }

        for (lease, owner_opt) in coord_leases.into_iter().zip(lease_owners.iter()) {
            if is_owner_reapable(owner_opt) {
                let (needs_docker, needs_tart) =
                    lease.required_inventories(&self.capacity_group_adapters);
                if !docker_inventory_ok && needs_docker {
                    let msg = format!(
                        "skipping coordinator lease release for {} because Docker container inventory failed",
                        lease.run_id
                    );
                    tracing::warn!(run_id = %lease.run_id, "{msg}");
                    report.inventory_errors.push(msg);
                    continue;
                }
                if !tart_inventory_ok && needs_tart {
                    let msg = format!(
                        "skipping coordinator lease release for {} because Tart VM inventory failed",
                        lease.run_id
                    );
                    tracing::warn!(run_id = %lease.run_id, "{msg}");
                    report.inventory_errors.push(msg);
                    continue;
                }
                if failed_removal_run_ids.contains(&lease.run_id) {
                    tracing::warn!(
                        run_id = %lease.run_id,
                        "skipping coordinator lease release because container/VM removal failed"
                    );
                    continue;
                }
                if self
                    .backend
                    .release_coordinator_lease(lease.run_id)
                    .await
                    .is_ok()
                {
                    report.released_leases.push(lease.run_id);
                }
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

        if let Some(turn_fence) = &self.session_turn_fence {
            for wf_id in &stale_session_turns {
                let _ = turn_fence.mark_stale_session_turn_failed(wf_id, now_ms);
            }
        }
        if let Some(onboarding_fence) = &self.onboarding_fence {
            for run_id in &stale_onboarding_runs {
                onboarding_fence.remove_stale_onboarding_heartbeat(*run_id);
            }
        }

        Ok(report)
    }
}

fn extract_onboarding_run_id(wf_id: &str) -> Option<RunId> {
    let rest = wf_id
        .strip_prefix(ONBOARDING_WORKFLOW_ID_PREFIX)
        .or_else(|| wf_id.strip_prefix("run/"))?;
    rest.parse::<RunId>().ok()
}

fn normalized_non_empty(val: Option<&str>) -> Option<&str> {
    val.map(str::trim).filter(|s| !s.is_empty())
}

/// Resolve the owning workflow ID to fence against:
/// 1. Explicit `owner_workflow_id` on the resource (e.g. `session-turn/<sid>/<tid>` or `workitem/...`),
/// 2. Known `owner_workflow_id` associated with the same `run_id` from active-run lease / container labels,
/// 3. Legacy `run/<ulid>` derivation for backward compatibility.
pub fn resolve_owner_workflow_id(
    run_id: RunId,
    explicit_owner_workflow_id: Option<&str>,
    known_owners: &BTreeMap<RunId, String>,
) -> String {
    if let Some(explicit) = normalized_non_empty(explicit_owner_workflow_id) {
        return explicit.to_string();
    }
    if let Some(known) = known_owners
        .get(&run_id)
        .and_then(|s| normalized_non_empty(Some(s.as_str())))
    {
        return known.to_string();
    }
    run_id.workflow_id()
}

fn is_within_grace(resource_ts_ms: u64, now_ms: u64, grace_ms: u64) -> bool {
    now_ms.saturating_sub(resource_ts_ms) < grace_ms
}

/// Extract a [`RunId`] from a canonical `tsf-run-<ulid>` or `tsf-session-<ulid>` Docker container or Tart VM name.
pub fn parse_tsf_runner_name(name: &str) -> Option<RunId> {
    let trimmed = name.trim().trim_start_matches('/');
    let rest = trimmed
        .strip_prefix("tsf-run-")
        .or_else(|| trimmed.strip_prefix("tsf-session-"))?;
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

/// Canonical path to an onboarding dry-run heartbeat liveness marker:
/// `<state_dir>/active-runs/<run_id>.onboarding-heartbeat`.
pub fn onboarding_heartbeat_path(state_dir: &Path, run_id: RunId) -> PathBuf {
    state_dir
        .join("active-runs")
        .join(format!("{run_id}{ONBOARDING_HEARTBEAT_SUFFIX}"))
}

/// Atomically create or refresh `<state_dir>/active-runs/<run_id>.onboarding-heartbeat` (`0600`)
/// so [`OrphanReaper`] preserves an actively running onboarding dry-run beyond the 2m grace window.
pub fn touch_onboarding_heartbeat(state_dir: &Path, run_id: RunId) -> Result<PathBuf, ReaperError> {
    let active_root = state_dir.join("active-runs");
    fs::create_dir_all(&active_root)?;
    let _ = fs::set_permissions(&active_root, fs::Permissions::from_mode(0o700));

    let path = onboarding_heartbeat_path(state_dir, run_id);
    let tmp = active_root.join(format!("{run_id}{ONBOARDING_HEARTBEAT_SUFFIX}.tmp"));
    let now_ms = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let payload = format!("{now_ms}\n");
    {
        let mut f = fs::File::create(&tmp)?;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        f.write_all(payload.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &path)?;
    Ok(path)
}

/// Remove `<state_dir>/active-runs/<run_id>.onboarding-heartbeat` when an onboarding dry-run completes.
pub fn remove_onboarding_heartbeat(state_dir: &Path, run_id: RunId) -> Result<(), std::io::Error> {
    let path = onboarding_heartbeat_path(state_dir, run_id);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Return `Ok(true)` iff `<state_dir>/active-runs/<run_id>.onboarding-heartbeat` exists and its
/// filesystem modification time is strictly fresher than `ttl_ms` relative to `now_ms`.
///
/// Returns `Ok(false)` ONLY when the marker is genuinely absent (`ErrorKind::NotFound`) or stale.
/// Any other filesystem, metadata, non-regular-file, or mtime error returns `Err(err)` so
/// [`OrphanReaper`] can fail closed and preserve a potentially live dry-run.
pub fn is_onboarding_heartbeat_fresh(
    state_dir: &Path,
    run_id: RunId,
    now_ms: u64,
    ttl_ms: u64,
) -> Result<bool, std::io::Error> {
    let path = onboarding_heartbeat_path(state_dir, run_id);
    let meta = match fs::metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    if !meta.is_file() {
        return Err(std::io::Error::other(format!(
            "onboarding heartbeat path '{}' is not a regular file",
            path.display()
        )));
    }
    let modified = meta.modified()?;
    let mtime_ms = modified
        .duration_since(UNIX_EPOCH)
        .map_err(|err| {
            std::io::Error::other(format!(
                "onboarding heartbeat '{}' has pre-epoch mtime: {err}",
                path.display()
            ))
        })?
        .as_millis() as u64;
    Ok(now_ms.saturating_sub(mtime_ms) < ttl_ms)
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

/// Parse tab-delimited `docker ps --format` output carrying `tsf.run_id`,
/// `tsf.owner_workflow_id`, `tsf.run_kind`, and legacy/alias `tsf.workflow_id` labels.
pub fn parse_managed_docker_ps_output(stdout: &str) -> Vec<ManagedContainer> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.trim().is_empty() {
            continue;
        }
        let mut parts = trimmed.split('\t');
        let name = parts.next().unwrap_or("").trim();
        let label_run_id = parts.next().unwrap_or("").trim();
        let label_owner_wf = parts.next().unwrap_or("").trim();
        let label_run_kind = parts.next().unwrap_or("").trim();
        let label_legacy_wf = parts.next().unwrap_or("").trim();
        let run_id = label_run_id
            .parse::<RunId>()
            .ok()
            .or_else(|| parse_tsf_runner_name(name));
        if let Some(run_id) = run_id {
            let owner_workflow_id = if !label_owner_wf.is_empty() {
                Some(label_owner_wf.to_string())
            } else if !label_legacy_wf.is_empty() {
                Some(label_legacy_wf.to_string())
            } else {
                None
            };
            let run_kind = if !label_run_kind.is_empty() {
                Some(label_run_kind.to_string())
            } else {
                None
            };
            out.push(ManagedContainer {
                name: name.to_string(),
                run_id,
                owner_workflow_id,
                run_kind,
            });
        }
    }
    out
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
            "{{.Names}}\t{{.Label \"tsf.run_id\"}}\t{{.Label \"tsf.owner_workflow_id\"}}\t{{.Label \"tsf.run_kind\"}}\t{{.Label \"tsf.workflow_id\"}}",
        ])
        .output()
        .await
        .map_err(|e| format!("failed to run docker ps: {e}"))?;

    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }

    Ok(parse_managed_docker_ps_output(&String::from_utf8_lossy(
        &output.stdout,
    )))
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

/// List `tsf-run-<ulid>` / `tsf-session-<ulid>` Tart VM clones (`tart list -q`), returning `Err`
/// whenever `tart` cannot be executed or exits non-zero so `OrphanReaper` never mistakes a broken
/// Tart inventory for an empty VM list.
pub async fn list_host_tart_vms() -> Result<Vec<String>, String> {
    let output = TokioCommand::new("tart")
        .args(["list", "-q"])
        .output()
        .await
        .map_err(|e| format!("failed to run tart list -q: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(if stderr.is_empty() {
            format!("tart list -q exited with status {}", output.status)
        } else {
            stderr
        });
    }
    let vms = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|name| name.starts_with("tsf-run-") || name.starts_with("tsf-session-"))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_managed_docker_ps_output_extracts_owner_workflow_id_and_run_kind() {
        let run_a = RunId::from_parts(1_765_300_000_000, 1);
        let run_b = RunId::from_parts(1_765_300_000_000, 2);
        let run_c = RunId::from_parts(1_765_300_000_000, 3);
        let stdout = format!(
            "tsf-session-{run_a}\t{run_a}\tsession-turn/ses_1/trn_1\tsession_turn\t\n\
             tsf-run-{run_b}\t{run_b}\t\tworkitem\tworkitem/proj/42\n\
             tsf-run-{run_c}\t{run_c}\n"
        );
        let parsed = parse_managed_docker_ps_output(&stdout);
        assert_eq!(parsed.len(), 3);
        assert_eq!(
            parsed[0].owner_workflow_id.as_deref(),
            Some("session-turn/ses_1/trn_1")
        );
        assert_eq!(parsed[0].run_kind.as_deref(), Some(RUN_KIND_SESSION_TURN));
        assert_eq!(
            parsed[1].owner_workflow_id.as_deref(),
            Some("workitem/proj/42")
        );
        assert_eq!(parsed[1].run_kind.as_deref(), Some(RUN_KIND_WORKITEM));
        assert_eq!(parsed[2].owner_workflow_id, None);
        assert_eq!(parsed[2].run_kind, None);
    }

    #[test]
    fn active_run_lease_serde_is_backward_compatible() {
        let run_id = RunId::from_parts(1_765_300_000_000, 7);
        let legacy_json = serde_json::json!({
            "run_id": run_id,
            "pgid": 1234,
            "boot_session_uuid": "BOOT-1",
            "pbi_start_tvsec": 1765300000,
            "runner_kind": "docker",
            "runner_id": run_id.runner_name(),
            "created_at_ms": 1765300000000u64,
        });
        let lease: ActiveRunLease = serde_json::from_value(legacy_json).expect("legacy parse");
        assert_eq!(lease.owner_workflow_id, None);
        assert_eq!(lease.run_kind, None);
    }

    #[test]
    fn resolve_owner_workflow_id_prefers_explicit_then_known_then_legacy_run_id() {
        let run_id = RunId::from_parts(1_765_300_000_000, 9);
        let mut known = BTreeMap::new();
        known.insert(run_id, "session-turn/ses_a/trn_b".to_string());

        assert_eq!(
            resolve_owner_workflow_id(run_id, Some("session-turn/ses_x/trn_y"), &known),
            "session-turn/ses_x/trn_y"
        );
        assert_eq!(
            resolve_owner_workflow_id(run_id, None, &known),
            "session-turn/ses_a/trn_b"
        );
        assert_eq!(
            resolve_owner_workflow_id(run_id, None, &BTreeMap::new()),
            run_id.workflow_id()
        );
    }
}
