//! Pure, deterministic 128 GiB Unified Memory capacity admission engine and P1–P4
//! priority scheduler (Spec §1.2, ADR-0005, ADR-0008).
//!
//! Zero I/O, zero `HashMap`/`HashSet`, zero wall-clock dependencies — shared by
//! `tsf-policy` unit tests and Temporal's `CapacityCoordinatorWorkflow`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::{CapacityHostConfig, RunnerPool};
use crate::id::RunId;

/// Default total machine RAM budget on the M4 Max Mac Studio (`128 GiB`).
pub const DEFAULT_TOTAL_RAM_GIB: u32 = 128;
/// Default host/operator/control-plane safety reserve (`32 GiB`).
pub const DEFAULT_HOST_RESERVE_GIB: u32 = 32;
/// Default OrbStack Linux Runner pool RAM budget (`48 GiB`).
pub const DEFAULT_LINUX_POOL_GIB: u32 = 48;
/// Default Tart macOS Runner VM RAM allocation (`24 GiB`).
pub const DEFAULT_MACOS_SLOT_GIB: u32 = 24;
/// Default Phase-1 concurrent macOS Runner VM slots (`1`, hard ceiling `2`).
pub const DEFAULT_MACOS_SLOTS: u32 = 1;
/// Default concurrent `agy` CLI slots (`2`).
pub const DEFAULT_MAX_CONCURRENT_AGY: u32 = 2;
/// Default concurrent `claude` CLI slots (`2`).
pub const DEFAULT_MAX_CONCURRENT_CLAUDE: u32 = 2;
/// Default per-Project concurrent active Work items (`2`).
pub const DEFAULT_MAX_PROJECT_WORKITEMS: u32 = 2;

/// Return the hard memory allocation (GiB) for a disposable Runner pool tier (ADR-0005).
pub const fn pool_ram_gib(pool: RunnerPool) -> u32 {
    match pool {
        RunnerPool::LinuxStandard => 8,
        RunnerPool::LinuxHeavy => 16,
        RunnerPool::MacosXcode => 24,
    }
}

/// Parse a pool name string (`"linux-standard"`, `"linux-heavy"`, `"macos-xcode"`,
/// or legacy task-queue names `"runner-linux"`, `"runner-macos"`) into a [`RunnerPool`].
pub fn parse_runner_pool_name(name: &str) -> RunnerPool {
    match name {
        "linux-heavy" => RunnerPool::LinuxHeavy,
        "macos-xcode" | "runner-macos" => RunnerPool::MacosXcode,
        _ => RunnerPool::LinuxStandard,
    }
}

/// Canonical string name for a [`RunnerPool`].
pub const fn runner_pool_as_str(pool: RunnerPool) -> &'static str {
    match pool {
        RunnerPool::LinuxStandard => "linux-standard",
        RunnerPool::LinuxHeavy => "linux-heavy",
        RunnerPool::MacosXcode => "macos-xcode",
    }
}

/// Lease admission priority tier (`P1 > P2 > P3 > P4`, Spec §1.2, ADR-0005).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeasePriority {
    /// Deterministic `Check` and Stage-1 `Adversarial` Brakes.
    P1 = 1,
    /// `Rework`, cold `Automated review`, and Stage-2 `Adversarial`.
    P2 = 2,
    /// `Implement`, `Explore`, `Decompose`, `Wayfinder`, and `Public Release`.
    #[default]
    P3 = 3,
    /// Scheduled `Scout`/`Ratchet`/`Retro` and daily cache maintenance barrier.
    P4 = 4,
}

/// Subscription-backed agent CLI slot consumed by a Run (`None` for deterministic `Check`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CliSlotKind {
    Agy,
    Claude,
}

/// Machine-level capacity budget enforced by `CapacityCoordinatorWorkflow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityBudget {
    #[serde(default = "default_total_ram_gib")]
    pub total_ram_gib: u32,
    #[serde(default = "default_host_reserve_gib")]
    pub host_reserve_gib: u32,
    #[serde(default = "default_linux_pool_gib")]
    pub linux_pool_gib: u32,
    #[serde(default = "default_macos_slot_gib")]
    pub macos_slot_gib: u32,
    #[serde(default = "default_macos_slots")]
    pub macos_slots: u32,
    #[serde(default = "default_max_concurrent_agy")]
    pub max_concurrent_agy: u32,
    #[serde(default = "default_max_concurrent_claude")]
    pub max_concurrent_claude: u32,
}

const fn default_total_ram_gib() -> u32 {
    DEFAULT_TOTAL_RAM_GIB
}
const fn default_host_reserve_gib() -> u32 {
    DEFAULT_HOST_RESERVE_GIB
}
const fn default_linux_pool_gib() -> u32 {
    DEFAULT_LINUX_POOL_GIB
}
const fn default_macos_slot_gib() -> u32 {
    DEFAULT_MACOS_SLOT_GIB
}
const fn default_macos_slots() -> u32 {
    DEFAULT_MACOS_SLOTS
}
const fn default_max_concurrent_agy() -> u32 {
    DEFAULT_MAX_CONCURRENT_AGY
}
const fn default_max_concurrent_claude() -> u32 {
    DEFAULT_MAX_CONCURRENT_CLAUDE
}

impl Default for CapacityBudget {
    fn default() -> Self {
        Self {
            total_ram_gib: DEFAULT_TOTAL_RAM_GIB,
            host_reserve_gib: DEFAULT_HOST_RESERVE_GIB,
            linux_pool_gib: DEFAULT_LINUX_POOL_GIB,
            macos_slot_gib: DEFAULT_MACOS_SLOT_GIB,
            macos_slots: DEFAULT_MACOS_SLOTS,
            max_concurrent_agy: DEFAULT_MAX_CONCURRENT_AGY,
            max_concurrent_claude: DEFAULT_MAX_CONCURRENT_CLAUDE,
        }
    }
}

impl From<&CapacityHostConfig> for CapacityBudget {
    fn from(cfg: &CapacityHostConfig) -> Self {
        Self {
            total_ram_gib: cfg.total_ram_gib,
            host_reserve_gib: cfg.host_reserve_gib,
            linux_pool_gib: cfg.linux_pool_gib,
            macos_slot_gib: cfg.macos_slot_gib,
            macos_slots: cfg.macos_slots,
            max_concurrent_agy: cfg.max_concurrent_agy,
            max_concurrent_claude: cfg.max_concurrent_claude,
        }
    }
}

/// Request submitted to `CapacityCoordinatorWorkflow` for a disposable Runner lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRequest {
    pub run_id: RunId,
    pub pool: RunnerPool,
    #[serde(default)]
    pub cli_slot: Option<CliSlotKind>,
    #[serde(default)]
    pub workitem_id: Option<String>,
    pub project_id: String,
    #[serde(default = "default_max_project_workitems")]
    pub max_project_workitems: u32,
    #[serde(default)]
    pub priority: LeasePriority,
    /// When `true` (P4 daily cache maintenance barrier), admits strictly when `active_linux_leases == 0`.
    #[serde(default)]
    pub maintenance_barrier: bool,
}

const fn default_max_project_workitems() -> u32 {
    DEFAULT_MAX_PROJECT_WORKITEMS
}

/// Active lease tracked by [`CapacityAdmissionState`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantedLease {
    pub run_id: RunId,
    pub pool: RunnerPool,
    pub ram_gib: u32,
    #[serde(default)]
    pub cli_slot: Option<CliSlotKind>,
    #[serde(default)]
    pub workitem_id: Option<String>,
    pub project_id: String,
    #[serde(default)]
    pub priority: LeasePriority,
    #[serde(default)]
    pub maintenance_barrier: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct QueuedEntry {
    enqueued_seq: u64,
    request: LeaseRequest,
}

/// Pure, deterministic priority-queue admission controller for the Mac Studio capacity coordinator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityAdmissionState {
    budget: CapacityBudget,
    next_seq: u64,
    active: BTreeMap<RunId, GrantedLease>,
    wait_queue: Vec<QueuedEntry>,
}

impl CapacityAdmissionState {
    pub fn new(budget: CapacityBudget) -> Self {
        Self {
            budget,
            next_seq: 1,
            active: BTreeMap::new(),
            wait_queue: Vec::new(),
        }
    }

    pub fn budget(&self) -> CapacityBudget {
        self.budget
    }

    pub fn set_budget(&mut self, budget: CapacityBudget) {
        self.budget = budget;
    }

    pub fn active_leases(&self) -> &BTreeMap<RunId, GrantedLease> {
        &self.active
    }

    pub fn queued_len(&self) -> usize {
        self.wait_queue.len()
    }

    pub fn queued_run_ids(&self) -> Vec<RunId> {
        self.wait_queue.iter().map(|e| e.request.run_id).collect()
    }

    /// Record an already-active lease directly (backwards-compatible `acquire_lease` signal path).
    pub fn insert_active_direct(&mut self, lease: GrantedLease) {
        self.wait_queue.retain(|e| e.request.run_id != lease.run_id);
        self.active.insert(lease.run_id, lease);
    }

    /// Enqueue a lease request idempotently (ignored if already active or queued).
    pub fn enqueue(&mut self, request: LeaseRequest) {
        if self.active.contains_key(&request.run_id)
            || self.wait_queue.iter().any(|e| e.request.run_id == request.run_id)
        {
            return;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.wait_queue.push(QueuedEntry {
            enqueued_seq: seq,
            request,
        });
        self.wait_queue
            .sort_by_key(|e| (e.request.priority, e.enqueued_seq));
    }

    /// Cancel a queued request (or release an already-granted active lease) for `run_id`.
    pub fn cancel_waiter(&mut self, run_id: RunId) -> bool {
        let before = self.wait_queue.len();
        self.wait_queue.retain(|e| e.request.run_id != run_id);
        let removed_queued = self.wait_queue.len() != before;
        let removed_active = self.active.remove(&run_id).is_some();
        removed_queued || removed_active
    }

    /// Release an active lease for `run_id` (also cleans any stale queued entry).
    pub fn release(&mut self, run_id: RunId) -> bool {
        self.wait_queue.retain(|e| e.request.run_id != run_id);
        self.active.remove(&run_id).is_some()
    }

    /// Total Linux pool RAM currently held (GiB).
    pub fn used_linux_gib(&self) -> u32 {
        self.active
            .values()
            .filter(|l| matches!(l.pool, RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy))
            .map(|l| l.ram_gib)
            .sum()
    }

    /// Number of active Linux Runner leases (excluding maintenance barrier itself if active).
    pub fn active_linux_count(&self) -> usize {
        self.active
            .values()
            .filter(|l| {
                !l.maintenance_barrier
                    && matches!(l.pool, RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy)
            })
            .count()
    }

    /// Total macOS pool RAM currently held (GiB).
    pub fn used_macos_gib(&self) -> u32 {
        self.active
            .values()
            .filter(|l| l.pool == RunnerPool::MacosXcode)
            .map(|l| l.ram_gib)
            .sum()
    }

    /// Number of active macOS Runner VM leases.
    pub fn active_macos_count(&self) -> u32 {
        self.active
            .values()
            .filter(|l| l.pool == RunnerPool::MacosXcode)
            .count() as u32
    }

    /// Active `agy` CLI slots currently held.
    pub fn used_agy_slots(&self) -> u32 {
        self.active
            .values()
            .filter(|l| l.cli_slot == Some(CliSlotKind::Agy))
            .count() as u32
    }

    /// Active `claude` CLI slots currently held.
    pub fn used_claude_slots(&self) -> u32 {
        self.active
            .values()
            .filter(|l| l.cli_slot == Some(CliSlotKind::Claude))
            .count() as u32
    }

    /// Distinct active Work item IDs currently running for `project_id`.
    pub fn active_project_workitems(&self, project_id: &str) -> BTreeSet<&str> {
        self.active
            .values()
            .filter(|l| l.project_id == project_id)
            .filter_map(|l| l.workitem_id.as_deref())
            .collect()
    }

    /// Admit as many queued requests as fit within all capacity constraints, respecting strict
    /// `P1 > P2 > P3 > P4` priority anti-starvation and `draining` lease pause.
    pub fn admit_ready(&mut self, draining: bool) -> Vec<GrantedLease> {
        if draining || self.wait_queue.is_empty() {
            return Vec::new();
        }

        // Ensure deterministic `(priority, enqueued_seq)` ordering.
        self.wait_queue
            .sort_by_key(|e| (e.request.priority, e.enqueued_seq));

        let mut granted = Vec::new();
        let mut remaining = Vec::with_capacity(self.wait_queue.len());

        // Track resource domains blocked by a higher-priority waiter so lower-priority
        // requests cannot starve a blocked higher-priority request (e.g., 8 GiB jumping ahead of P1 16 GiB).
        let mut linux_blocked_at: Option<LeasePriority> = None;
        let mut macos_blocked_at: Option<LeasePriority> = None;
        let mut agy_blocked_at: Option<LeasePriority> = None;
        let mut claude_blocked_at: Option<LeasePriority> = None;
        let mut project_blocked_at: BTreeMap<String, LeasePriority> = BTreeMap::new();

        let entries = std::mem::take(&mut self.wait_queue);
        for entry in entries {
            let req = &entry.request;
            let is_linux = matches!(req.pool, RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy);
            let is_macos = req.pool == RunnerPool::MacosXcode;

            // Check if a strictly higher-priority request already blocked this resource domain.
            let starved_by_higher_priority =
                (is_linux && linux_blocked_at.is_some_and(|p| p < req.priority))
                    || (is_macos && macos_blocked_at.is_some_and(|p| p < req.priority))
                    || (req.cli_slot == Some(CliSlotKind::Agy)
                        && agy_blocked_at.is_some_and(|p| p < req.priority))
                    || (req.cli_slot == Some(CliSlotKind::Claude)
                        && claude_blocked_at.is_some_and(|p| p < req.priority))
                    || project_blocked_at
                        .get(&req.project_id)
                        .is_some_and(|&p| p < req.priority);

            if starved_by_higher_priority {
                remaining.push(entry);
                continue;
            }

            match self.check_admission(req) {
                AdmissionCheck::Admit { ram_gib } => {
                    let lease = GrantedLease {
                        run_id: req.run_id,
                        pool: req.pool,
                        ram_gib,
                        cli_slot: req.cli_slot,
                        workitem_id: req.workitem_id.clone(),
                        project_id: req.project_id.clone(),
                        priority: req.priority,
                        maintenance_barrier: req.maintenance_barrier,
                    };
                    self.active.insert(lease.run_id, lease.clone());
                    granted.push(lease);
                }
                AdmissionCheck::Blocked(reason) => {
                    match reason {
                        BlockReason::LinuxPool | BlockReason::TotalRam => {
                            linux_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::MacosPool => {
                            macos_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::AgyCap => {
                            agy_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::ClaudeCap => {
                            claude_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::ProjectCap => {
                            project_blocked_at
                                .entry(req.project_id.clone())
                                .or_insert(req.priority);
                        }
                        BlockReason::MaintenanceBarrier => {
                            // Barrier waits for active Linux leases to drain; does not block higher priorities.
                        }
                    }
                    remaining.push(entry);
                }
            }
        }

        self.wait_queue = remaining;
        granted
    }

    fn check_admission(&self, req: &LeaseRequest) -> AdmissionCheck {
        // Active maintenance barrier holds exclusive access over Linux pool until released.
        let is_linux = matches!(req.pool, RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy);
        if is_linux && self.active.values().any(|l| l.maintenance_barrier) {
            return AdmissionCheck::Blocked(BlockReason::LinuxPool);
        }

        if req.maintenance_barrier {
            if self.active_linux_count() > 0 {
                return AdmissionCheck::Blocked(BlockReason::MaintenanceBarrier);
            }
            return AdmissionCheck::Admit { ram_gib: 0 };
        }

        let ram_gib = match req.pool {
            RunnerPool::MacosXcode => self.budget.macos_slot_gib,
            other => pool_ram_gib(other),
        };

        // 1. Pool-specific RAM/slot ceiling
        if is_linux {
            if self.used_linux_gib().saturating_add(ram_gib) > self.budget.linux_pool_gib {
                return AdmissionCheck::Blocked(BlockReason::LinuxPool);
            }
        } else if self.active_macos_count() >= self.budget.macos_slots
            || self.used_macos_gib().saturating_add(ram_gib)
                > self.budget.macos_slot_gib.saturating_mul(self.budget.macos_slots)
        {
            return AdmissionCheck::Blocked(BlockReason::MacosPool);
        }

        // 2. Machine-wide total RAM ceiling (`host_reserve + linux + macos <= total_ram_gib`)
        let total_after = self
            .budget
            .host_reserve_gib
            .saturating_add(self.used_linux_gib())
            .saturating_add(self.used_macos_gib())
            .saturating_add(ram_gib);
        if total_after > self.budget.total_ram_gib {
            return AdmissionCheck::Blocked(BlockReason::TotalRam);
        }

        // 3. Per-CLI concurrency cap (`0` slots for deterministic `Check`)
        match req.cli_slot {
            Some(CliSlotKind::Agy) if self.used_agy_slots() >= self.budget.max_concurrent_agy => {
                return AdmissionCheck::Blocked(BlockReason::AgyCap);
            }
            Some(CliSlotKind::Claude)
                if self.used_claude_slots() >= self.budget.max_concurrent_claude =>
            {
                return AdmissionCheck::Blocked(BlockReason::ClaudeCap);
            }
            _ => {}
        }

        // 4. Per-Project `max_concurrent_workitems` cap
        if let Some(wi) = req.workitem_id.as_deref() {
            let cap = req.max_project_workitems.max(1) as usize;
            let active_wis = self.active_project_workitems(&req.project_id);
            if !active_wis.contains(wi) && active_wis.len() >= cap {
                return AdmissionCheck::Blocked(BlockReason::ProjectCap);
            }
        }

        AdmissionCheck::Admit { ram_gib }
    }
}

enum AdmissionCheck {
    Admit { ram_gib: u32 },
    Blocked(BlockReason),
}

enum BlockReason {
    LinuxPool,
    MacosPool,
    TotalRam,
    AgyCap,
    ClaudeCap,
    ProjectCap,
    MaintenanceBarrier,
}
