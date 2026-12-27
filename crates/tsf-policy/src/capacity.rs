//! Pure, deterministic 128 GiB Unified Memory capacity admission engine and P1–P4
//! priority scheduler (Spec §1.2, ADR-0005, ADR-0008).
//!
//! Zero I/O, zero `HashMap`/`HashSet`, zero wall-clock dependencies — shared by
//! `tsf-policy` unit tests and Temporal's `CapacityCoordinatorWorkflow`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::config::{
    CapacityHostConfig, HostConfig, MAX_MACOS_SLOTS, RunnerAdapterKind, RunnerPool,
};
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
/// Default concurrent `codex` CLI slots (`2`).
pub const DEFAULT_MAX_CONCURRENT_CODEX: u32 = 2;
/// Default concurrent trusted host-side macOS release signing slots (`1`, ADR-0015).
pub const DEFAULT_TRUSTED_MACOS_RELEASE_SLOTS: u32 = 1;
/// Default host RAM charged for a trusted macOS release archive/export lease (`16 GiB`, ADR-0015).
pub const DEFAULT_TRUSTED_MACOS_RELEASE_RAM_GIB: u32 = 16;
/// Default per-Project concurrent active Work items (`2`).
pub const DEFAULT_MAX_PROJECT_WORKITEMS: u32 = 2;
/// Default TTL (5 minutes) for an inferred CLI provider fallback override (`agy -> claude`, `#74`).
pub const DEFAULT_CLI_FALLBACK_TTL_MS: u64 = 5 * 60 * 1_000;

/// Return `true` when `workitem_id` represents a scheduled `post-merge-base-check`
/// maintenance Check (`sched/<project>/post-merge-base-check/<sha>` or `...-post-merge-base-check...`).
///
/// Maintenance `post-merge-base-check` runs are exempt from the per-Project
/// `max_concurrent_workitems` delivery cap and instead serialized to at most 1 concurrent
/// base-check per `project_id` (`#65`).
pub fn is_post_merge_base_check_workitem(workitem_id: Option<&str>) -> bool {
    let Some(wi) = workitem_id else {
        return false;
    };
    wi.starts_with("sched/")
        && (wi.contains("/post-merge-base-check/")
            || wi.contains("/post-merge-base-check-")
            || wi.ends_with("/post-merge-base-check"))
}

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
    Codex,
}

/// Per-capacity-group budget enforced under the unified 128 GiB host RAM ceiling
/// (Spec §3.1, ADR-0021).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapacityGroupBudget {
    pub memory_mib: u32,
    pub max_concurrent_runs: u32,
    #[serde(default)]
    pub is_macos_guest: bool,
}

/// Machine-level capacity budget enforced by `CapacityCoordinatorWorkflow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default = "default_max_concurrent_codex")]
    pub max_concurrent_codex: u32,
    #[serde(default = "default_trusted_macos_release_slots")]
    pub trusted_macos_release_slots: u32,
    #[serde(default = "default_trusted_macos_release_ram_gib")]
    pub trusted_macos_release_ram_gib: u32,
    /// Host-owned named capacity groups sharing the unified `(total_ram_gib - host_reserve_gib) * 1024`
    /// memory ceiling (`studio-linux`, `studio-linux-vm`, `studio-macos`, etc., Spec §3.1, ADR-0021).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub capacity_groups: BTreeMap<String, CapacityGroupBudget>,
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
const fn default_max_concurrent_codex() -> u32 {
    DEFAULT_MAX_CONCURRENT_CODEX
}
const fn default_trusted_macos_release_slots() -> u32 {
    DEFAULT_TRUSTED_MACOS_RELEASE_SLOTS
}
const fn default_trusted_macos_release_ram_gib() -> u32 {
    DEFAULT_TRUSTED_MACOS_RELEASE_RAM_GIB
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
            max_concurrent_codex: DEFAULT_MAX_CONCURRENT_CODEX,
            trusted_macos_release_slots: DEFAULT_TRUSTED_MACOS_RELEASE_SLOTS,
            trusted_macos_release_ram_gib: DEFAULT_TRUSTED_MACOS_RELEASE_RAM_GIB,
            capacity_groups: BTreeMap::new(),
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
            max_concurrent_codex: cfg.max_concurrent_codex,
            trusted_macos_release_slots: DEFAULT_TRUSTED_MACOS_RELEASE_SLOTS,
            trusted_macos_release_ram_gib: DEFAULT_TRUSTED_MACOS_RELEASE_RAM_GIB,
            capacity_groups: BTreeMap::new(),
        }
    }
}

impl From<&HostConfig> for CapacityBudget {
    fn from(host: &HostConfig) -> Self {
        let mut budget = Self::from(&host.capacity);
        let macos_group_ids: BTreeSet<String> = host
            .effective_runner_platforms()
            .into_iter()
            .filter(|p| p.adapter == RunnerAdapterKind::TartMacos)
            .map(|p| p.capacity_group)
            .collect();

        for group in host.effective_capacity_groups() {
            let is_macos_guest =
                macos_group_ids.contains(&group.id) || group.id == "studio-macos";
            let max_concurrent_runs = if is_macos_guest {
                group.max_concurrent_runs.min(MAX_MACOS_SLOTS)
            } else {
                group.max_concurrent_runs
            };
            budget.capacity_groups.insert(
                group.id,
                CapacityGroupBudget {
                    memory_mib: group.memory_mib,
                    max_concurrent_runs,
                    is_macos_guest,
                },
            );
        }
        budget
    }
}

/// Request submitted to `CapacityCoordinatorWorkflow` for a disposable Runner lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseRequest {
    pub run_id: RunId,
    pub pool: RunnerPool,
    #[serde(default)]
    pub cli_slot: Option<CliSlotKind>,
    /// Alternate CLI slot this Run will fall back to when `cli_slot` is currently in
    /// quota fallback (`#74`). `None` for single-provider tiers (e.g. `CrossFamilyBrake`
    /// coded by Claude) and legacy replayed histories.
    #[serde(default)]
    pub fallback_cli_slot: Option<CliSlotKind>,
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
    /// When `true`, requests the dedicated `trusted_macos_release` host signing pool
    /// (`max_concurrent = 1`, charged against total host RAM, `0` CLI slots consumed, ADR-0015).
    #[serde(default)]
    pub trusted_macos_release: bool,
    /// Optional Phase 4 capacity group ID (e.g. `"studio-linux"`, `"studio-linux-vm"`,
    /// `"studio-macos"`). `None` preserves legacy pool admission semantics (Spec §3.1, ADR-0021).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_group: Option<String>,
    /// Optional explicit memory request in MiB (used with `ResolvedExecutionPlan`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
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
    /// Originally requested `cli_slot` prior to any coordinator-side fallback redirection (`#74`).
    #[serde(default)]
    pub requested_cli_slot: Option<CliSlotKind>,
    #[serde(default)]
    pub workitem_id: Option<String>,
    pub project_id: String,
    #[serde(default)]
    pub priority: LeasePriority,
    #[serde(default)]
    pub maintenance_barrier: bool,
    #[serde(default)]
    pub trusted_macos_release: bool,
    /// Admitted Phase 4 capacity group ID (`None` for legacy pool leases).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_group: Option<String>,
    /// Admitted memory allocation in MiB (`None` for legacy pool leases).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
}

/// Deterministic provider-fallback routing override recorded on [`CapacityAdmissionState`] (`#74`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliFallbackOverride {
    pub target_slot: CliSlotKind,
    /// Optional workflow-time expiry (epoch ms). `None` stays active until explicitly cleared
    /// or until a Run executes on the preferred CLI slot.
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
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
    #[serde(default)]
    cli_fallback_overrides: BTreeMap<CliSlotKind, CliFallbackOverride>,
    #[serde(default)]
    paused_projects: BTreeSet<String>,
}

impl CapacityAdmissionState {
    pub fn new(budget: CapacityBudget) -> Self {
        Self {
            budget,
            next_seq: 1,
            active: BTreeMap::new(),
            wait_queue: Vec::new(),
            cli_fallback_overrides: BTreeMap::new(),
            paused_projects: BTreeSet::new(),
        }
    }

    /// Pause or resume lease admission for `project_id`. Waiters for paused projects stay
    /// queued in their original priority order without starving other unpaused projects.
    pub fn set_project_paused(&mut self, project_id: impl Into<String>, paused: bool) {
        let project_id = project_id.into();
        if paused {
            self.paused_projects.insert(project_id);
        } else {
            self.paused_projects.remove(&project_id);
        }
    }

    /// Currently paused project IDs whose queued leases are held back from admission.
    pub fn paused_projects(&self) -> &BTreeSet<String> {
        &self.paused_projects
    }

    pub fn budget(&self) -> CapacityBudget {
        self.budget.clone()
    }

    pub fn set_budget(&mut self, budget: CapacityBudget) {
        self.update_budget(budget);
    }

    /// Replace the active capacity budget (e.g. when `host.toml` `[[capacity_groups]]` or
    /// `macos_slots` changes on a live coordinator).
    pub fn update_budget(&mut self, budget: CapacityBudget) {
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

    /// Record a CLI provider fallback override (`preferred -> target`, e.g., `Agy -> Claude`, `#74`).
    /// Passing `preferred == target` clears any existing override for `preferred`.
    pub fn set_cli_fallback(
        &mut self,
        preferred: CliSlotKind,
        target: CliSlotKind,
        expires_at_ms: Option<u64>,
    ) {
        if preferred == target {
            self.cli_fallback_overrides.remove(&preferred);
            return;
        }
        self.cli_fallback_overrides.insert(
            preferred,
            CliFallbackOverride {
                target_slot: target,
                expires_at_ms,
            },
        );
    }

    /// Clear any active CLI provider fallback override for `preferred`.
    pub fn clear_cli_fallback(&mut self, preferred: CliSlotKind) -> bool {
        self.cli_fallback_overrides.remove(&preferred).is_some()
    }

    /// Remove any CLI fallback overrides whose `expires_at_ms` has elapsed at `now_ms`.
    pub fn prune_expired_fallbacks(&mut self, now_ms: u64) {
        self.cli_fallback_overrides
            .retain(|_, ov| ov.expires_at_ms.is_none_or(|exp| now_ms < exp));
    }

    /// Return the currently active (non-expired at `now_ms`) `preferred -> target` CLI fallback map.
    pub fn active_cli_fallbacks(&self, now_ms: u64) -> BTreeMap<CliSlotKind, CliSlotKind> {
        self.cli_fallback_overrides
            .iter()
            .filter(|(_, ov)| ov.expires_at_ms.is_none_or(|exp| now_ms < exp))
            .map(|(k, ov)| (*k, ov.target_slot))
            .collect()
    }

    /// Resolve the effective CLI slot for `req` at workflow time `now_ms`, applying any active
    /// fallback override when `req.fallback_cli_slot` permits that target slot (`#74`).
    pub fn effective_cli_slot_for(&self, req: &LeaseRequest, now_ms: u64) -> Option<CliSlotKind> {
        let preferred = req.cli_slot?;
        if let Some(fallback) = req.fallback_cli_slot
            && let Some(ov) = self.cli_fallback_overrides.get(&preferred)
            && ov.target_slot == fallback
            && ov.expires_at_ms.is_none_or(|exp| now_ms < exp)
        {
            return Some(fallback);
        }
        Some(preferred)
    }

    /// Return the originally requested CLI slot for an active lease (`None` if not active).
    pub fn requested_cli_slot(&self, run_id: RunId) -> Option<CliSlotKind> {
        self.active.get(&run_id).and_then(|l| l.requested_cli_slot)
    }

    /// Swap the accounted CLI slot of an active lease (or queued request) for `run_id` (`#74`).
    ///
    /// Returns `Some(previous_cli_slot)` if `run_id` was found in active leases or the wait queue,
    /// or `None` if `run_id` is unknown.
    pub fn swap_cli_slot(
        &mut self,
        run_id: RunId,
        new_slot: CliSlotKind,
    ) -> Option<Option<CliSlotKind>> {
        if let Some(lease) = self.active.get_mut(&run_id) {
            let prev = lease.cli_slot;
            lease.cli_slot = Some(new_slot);
            return Some(prev);
        }
        if let Some(entry) = self
            .wait_queue
            .iter_mut()
            .find(|e| e.request.run_id == run_id)
        {
            let prev = entry.request.cli_slot;
            entry.request.cli_slot = Some(new_slot);
            return Some(prev);
        }
        None
    }

    /// Usable host RAM ceiling in MiB (`(total_ram_gib - host_reserve_gib) * 1024`).
    pub fn usable_ram_mib(&self) -> u32 {
        self.budget
            .total_ram_gib
            .saturating_sub(self.budget.host_reserve_gib)
            .saturating_mul(1024)
    }

    /// Total memory currently held across ALL active leases (all capacity groups + legacy pools +
    /// `trusted_macos_release`), in MiB.
    pub fn used_total_ram_mib(&self) -> u32 {
        self.active.values().map(lease_memory_mib).sum()
    }

    /// Total memory currently held within a specific capacity group (in MiB).
    /// Legacy leases without an explicit `capacity_group` map onto `"studio-linux"` / `"studio-macos"`.
    pub fn used_group_memory_mib(&self, group_id: &str) -> u32 {
        self.active
            .values()
            .filter(|l| effective_lease_group(l) == Some(group_id))
            .map(lease_memory_mib)
            .sum()
    }

    /// Active concurrent run count within a specific capacity group.
    pub fn active_group_count(&self, group_id: &str) -> u32 {
        self.active
            .values()
            .filter(|l| effective_lease_group(l) == Some(group_id))
            .count() as u32
    }

    /// Total active macOS guest VM leases across both legacy `MacosXcode` and `is_macos_guest`
    /// capacity groups (bounded by Apple's `MAX_MACOS_SLOTS = 2` EULA cap; excludes `studio-linux-vm`).
    pub fn active_macos_guest_count(&self) -> u32 {
        self.active
            .values()
            .filter(|l| self.is_macos_guest_lease(l))
            .count() as u32
    }

    fn is_macos_guest_lease(&self, lease: &GrantedLease) -> bool {
        if lease.trusted_macos_release || lease.maintenance_barrier {
            return false;
        }
        if let Some(group_id) = lease.capacity_group.as_deref() {
            if let Some(group_budget) = self.budget.capacity_groups.get(group_id) {
                return group_budget.is_macos_guest;
            }
            return group_id == "studio-macos";
        }
        lease.pool == RunnerPool::MacosXcode
    }

    fn resolve_group_budget(&self, group_id: &str) -> Option<CapacityGroupBudget> {
        if let Some(budget) = self.budget.capacity_groups.get(group_id) {
            return Some(*budget);
        }
        match group_id {
            "studio-linux" => Some(CapacityGroupBudget {
                memory_mib: self.budget.linux_pool_gib.saturating_mul(1024),
                max_concurrent_runs: u32::MAX,
                is_macos_guest: false,
            }),
            "studio-macos" => Some(CapacityGroupBudget {
                memory_mib: self
                    .budget
                    .macos_slot_gib
                    .saturating_mul(self.budget.macos_slots)
                    .saturating_mul(1024),
                max_concurrent_runs: self.budget.macos_slots.min(MAX_MACOS_SLOTS),
                is_macos_guest: true,
            }),
            _ => None,
        }
    }

    /// Total Linux pool RAM currently held (GiB).
    pub fn used_linux_gib(&self) -> u32 {
        self.active
            .values()
            .filter(|l| {
                !l.trusted_macos_release
                    && l.capacity_group
                        .as_deref()
                        .is_none_or(|g| g == "studio-linux")
                    && matches!(l.pool, RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy)
            })
            .map(|l| l.ram_gib)
            .sum()
    }

    /// Number of active Linux Runner leases across ALL non-macOS-guest, non-trusted-release
    /// Linux capacity groups (including `studio-linux`, `studio-linux-vm`, and custom Linux
    /// groups; excluding maintenance barrier itself if active).
    pub fn active_linux_count(&self) -> usize {
        self.active
            .values()
            .filter(|l| {
                !l.maintenance_barrier
                    && !l.trusted_macos_release
                    && !self.is_macos_guest_lease(l)
            })
            .count()
    }

    /// Pre-Phase-4 legacy Linux pool RAM held (GiB) used strictly for historical replay.
    fn used_linux_gib_legacy(&self) -> u32 {
        self.active
            .values()
            .filter(|l| {
                !l.trusted_macos_release
                    && matches!(l.pool, RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy)
            })
            .map(|l| l.ram_gib)
            .sum()
    }

    /// Pre-Phase-4 legacy active Linux lease count used strictly for historical replay.
    fn active_linux_count_legacy(&self) -> usize {
        self.active
            .values()
            .filter(|l| {
                !l.maintenance_barrier
                    && !l.trusted_macos_release
                    && matches!(l.pool, RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy)
            })
            .count()
    }

    /// Pre-Phase-4 legacy macOS pool RAM held (GiB) used strictly for historical replay.
    fn used_macos_gib_legacy(&self) -> u32 {
        self.active
            .values()
            .filter(|l| !l.trusted_macos_release && l.pool == RunnerPool::MacosXcode)
            .map(|l| l.ram_gib)
            .sum()
    }

    /// Pre-Phase-4 legacy active macOS lease count used strictly for historical replay.
    fn active_macos_count_legacy(&self) -> u32 {
        self.active
            .values()
            .filter(|l| !l.trusted_macos_release && l.pool == RunnerPool::MacosXcode)
            .count() as u32
    }

    /// Total macOS pool RAM currently held (GiB).
    pub fn used_macos_gib(&self) -> u32 {
        self.active
            .values()
            .filter(|l| self.is_macos_guest_lease(l))
            .map(|l| l.ram_gib)
            .sum()
    }

    /// Number of active macOS Runner VM leases.
    pub fn active_macos_count(&self) -> u32 {
        self.active_macos_guest_count()
    }

    /// Total trusted host-side macOS release RAM currently held (GiB, ADR-0015).
    pub fn used_trusted_macos_release_gib(&self) -> u32 {
        self.active
            .values()
            .filter(|l| l.trusted_macos_release)
            .map(|l| l.ram_gib)
            .sum()
    }

    /// Number of active trusted host-side macOS release leases (ADR-0015).
    pub fn active_trusted_macos_release_count(&self) -> u32 {
        self.active
            .values()
            .filter(|l| l.trusted_macos_release)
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

    /// Active `codex` CLI slots currently held.
    pub fn used_codex_slots(&self) -> u32 {
        self.active
            .values()
            .filter(|l| l.cli_slot == Some(CliSlotKind::Codex))
            .count() as u32
    }

    /// Return `true` when `slot` has available concurrency headroom under `self.budget`.
    pub fn has_cli_slot_capacity(&self, slot: CliSlotKind) -> bool {
        match slot {
            CliSlotKind::Agy => self.used_agy_slots() < self.budget.max_concurrent_agy,
            CliSlotKind::Claude => self.used_claude_slots() < self.budget.max_concurrent_claude,
            CliSlotKind::Codex => self.used_codex_slots() < self.budget.max_concurrent_codex,
        }
    }

    /// Atomically rebind an active lease for `run_id` onto `target_slot` if `target_slot` has
    /// concurrency headroom (returning `Ok(lease)`), or release the active lease and re-enqueue
    /// `run_id` onto `target_slot` preserving its original priority when `target_slot` is full
    /// (returning `Err(true)` if re-queued, `Err(false)` if `run_id` is unknown).
    pub fn rebind_or_requeue_cli_slot(
        &mut self,
        run_id: RunId,
        target_slot: CliSlotKind,
        max_project_workitems: u32,
    ) -> Result<GrantedLease, bool> {
        let Some(existing) = self.active.get(&run_id).cloned() else {
            return Err(false);
        };
        if existing.cli_slot == Some(target_slot) {
            return Ok(existing);
        }
        if self.has_cli_slot_capacity(target_slot) {
            let lease = self.active.get_mut(&run_id).expect("verified active");
            lease.cli_slot = Some(target_slot);
            return Ok(lease.clone());
        }
        // Target CLI slot is saturated: release current active lease and re-enqueue strictly on
        // `target_slot` so the run cannot bypass `max_concurrent_{agy,claude,codex}` (`#91`).
        self.active.remove(&run_id);
        self.enqueue(LeaseRequest {
            run_id,
            pool: existing.pool,
            cli_slot: Some(target_slot),
            fallback_cli_slot: None,
            workitem_id: existing.workitem_id,
            project_id: existing.project_id,
            max_project_workitems: max_project_workitems.max(1),
            priority: existing.priority,
            maintenance_barrier: existing.maintenance_barrier,
            trusted_macos_release: existing.trusted_macos_release,
            capacity_group: existing.capacity_group,
            memory_mib: existing.memory_mib,
        });
        Err(true)
    }

    /// Distinct active delivery Work item IDs currently running for `project_id`.
    ///
    /// Scheduled `post-merge-base-check` maintenance checks are excluded so they never
    /// consume per-Project `max_concurrent_workitems` delivery slots (`#65`).
    pub fn active_project_workitems(&self, project_id: &str) -> BTreeSet<&str> {
        self.active
            .values()
            .filter(|l| l.project_id == project_id)
            .filter(|l| !is_post_merge_base_check_workitem(l.workitem_id.as_deref()))
            .filter_map(|l| l.workitem_id.as_deref())
            .collect()
    }

    /// Number of active scheduled `post-merge-base-check` leases currently running for `project_id` (`#65`).
    pub fn active_project_base_check_count(&self, project_id: &str) -> usize {
        self.active
            .values()
            .filter(|l| {
                l.project_id == project_id
                    && is_post_merge_base_check_workitem(l.workitem_id.as_deref())
            })
            .count()
    }

    /// Admit as many queued requests as fit within all capacity constraints, respecting strict
    /// `P1 > P2 > P3 > P4` priority anti-starvation and `draining` lease pause.
    pub fn admit_ready(&mut self, draining: bool) -> Vec<GrantedLease> {
        self.admit_ready_at(draining, 0)
    }

    /// Pre-Phase-4 legacy time-aware admission pass preserved verbatim for deterministic replay
    /// of historical `CapacityCoordinatorWorkflow` executions that predate
    /// `p4c_resource_group_admission_v1`.
    pub fn admit_ready_at_legacy(&mut self, draining: bool, now_ms: u64) -> Vec<GrantedLease> {
        self.prune_expired_fallbacks(now_ms);
        if draining || self.wait_queue.is_empty() {
            return Vec::new();
        }

        // Ensure deterministic `(priority, enqueued_seq)` ordering.
        self.wait_queue
            .sort_by_key(|e| (e.request.priority, e.enqueued_seq));

        let mut granted = Vec::new();
        let mut remaining = Vec::with_capacity(self.wait_queue.len());

        let mut linux_blocked_at: Option<LeasePriority> = None;
        let mut macos_blocked_at: Option<LeasePriority> = None;
        let mut trusted_release_blocked_at: Option<LeasePriority> = None;
        let mut agy_blocked_at: Option<LeasePriority> = None;
        let mut claude_blocked_at: Option<LeasePriority> = None;
        let mut codex_blocked_at: Option<LeasePriority> = None;
        let mut project_blocked_at: BTreeMap<String, LeasePriority> = BTreeMap::new();
        let mut project_base_check_blocked_at: BTreeMap<String, LeasePriority> = BTreeMap::new();

        let entries = std::mem::take(&mut self.wait_queue);
        for entry in entries {
            let req = &entry.request;
            if self.paused_projects.contains(&req.project_id) {
                remaining.push(entry);
                continue;
            }
            let is_trusted_release = req.trusted_macos_release;
            let is_linux = !is_trusted_release
                && matches!(req.pool, RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy);
            let is_macos = !is_trusted_release && req.pool == RunnerPool::MacosXcode;
            let is_base_check = is_post_merge_base_check_workitem(req.workitem_id.as_deref());
            let effective_slot = if is_trusted_release {
                None
            } else {
                self.effective_cli_slot_for(req, now_ms)
            };

            let project_starved = if is_trusted_release {
                false
            } else if is_base_check {
                project_base_check_blocked_at
                    .get(&req.project_id)
                    .is_some_and(|&p| p < req.priority)
            } else {
                project_blocked_at
                    .get(&req.project_id)
                    .is_some_and(|&p| p < req.priority)
            };

            let starved_by_higher_priority =
                (is_linux && linux_blocked_at.is_some_and(|p| p < req.priority))
                    || (is_macos && macos_blocked_at.is_some_and(|p| p < req.priority))
                    || (is_trusted_release
                        && trusted_release_blocked_at.is_some_and(|p| p < req.priority))
                    || (effective_slot == Some(CliSlotKind::Agy)
                        && agy_blocked_at.is_some_and(|p| p < req.priority))
                    || (effective_slot == Some(CliSlotKind::Claude)
                        && claude_blocked_at.is_some_and(|p| p < req.priority))
                    || (effective_slot == Some(CliSlotKind::Codex)
                        && codex_blocked_at.is_some_and(|p| p < req.priority))
                    || project_starved;

            if starved_by_higher_priority {
                remaining.push(entry);
                continue;
            }

            match self.check_admission_legacy(req, effective_slot) {
                AdmissionCheck::Admit { ram_gib, .. } => {
                    let lease = GrantedLease {
                        run_id: req.run_id,
                        pool: req.pool,
                        ram_gib,
                        cli_slot: effective_slot,
                        requested_cli_slot: if is_trusted_release {
                            None
                        } else {
                            req.cli_slot
                        },
                        workitem_id: req.workitem_id.clone(),
                        project_id: req.project_id.clone(),
                        priority: req.priority,
                        maintenance_barrier: req.maintenance_barrier,
                        trusted_macos_release: is_trusted_release,
                        capacity_group: None,
                        memory_mib: None,
                    };
                    self.active.insert(lease.run_id, lease.clone());
                    granted.push(lease);
                }
                AdmissionCheck::Blocked(reason) => {
                    match reason {
                        BlockReason::LinuxPool | BlockReason::TotalRam => {
                            if is_trusted_release {
                                trusted_release_blocked_at.get_or_insert(req.priority);
                            } else {
                                linux_blocked_at.get_or_insert(req.priority);
                            }
                        }
                        BlockReason::MacosPool => {
                            macos_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::TrustedMacosReleasePool => {
                            trusted_release_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::AgyCap => {
                            agy_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::ClaudeCap => {
                            claude_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::CodexCap => {
                            codex_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::ProjectCap => {
                            project_blocked_at
                                .entry(req.project_id.clone())
                                .or_insert(req.priority);
                        }
                        BlockReason::ProjectBaseCheckCap => {
                            project_base_check_blocked_at
                                .entry(req.project_id.clone())
                                .or_insert(req.priority);
                        }
                        BlockReason::MaintenanceBarrier | BlockReason::CapacityGroup(_) => {}
                    }
                    remaining.push(entry);
                }
            }
        }

        self.wait_queue = remaining;
        granted
    }

    fn check_admission_legacy(
        &self,
        req: &LeaseRequest,
        effective_cli_slot: Option<CliSlotKind>,
    ) -> AdmissionCheck {
        let is_linux = !req.trusted_macos_release
            && matches!(req.pool, RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy);
        if is_linux && self.active.values().any(|l| l.maintenance_barrier) {
            return AdmissionCheck::Blocked(BlockReason::LinuxPool);
        }

        if req.maintenance_barrier {
            if self.active_linux_count_legacy() > 0 {
                return AdmissionCheck::Blocked(BlockReason::MaintenanceBarrier);
            }
            return AdmissionCheck::Admit {
                ram_gib: 0,
                memory_mib: 0,
            };
        }

        if req.trusted_macos_release {
            if self.active_trusted_macos_release_count() >= self.budget.trusted_macos_release_slots
            {
                return AdmissionCheck::Blocked(BlockReason::TrustedMacosReleasePool);
            }
            let ram_gib = self.budget.trusted_macos_release_ram_gib;
            let total_after = self
                .budget
                .host_reserve_gib
                .saturating_add(self.used_linux_gib_legacy())
                .saturating_add(self.used_macos_gib_legacy())
                .saturating_add(self.used_trusted_macos_release_gib())
                .saturating_add(ram_gib);
            if total_after > self.budget.total_ram_gib {
                return AdmissionCheck::Blocked(BlockReason::TotalRam);
            }
            return AdmissionCheck::Admit {
                ram_gib,
                memory_mib: ram_gib.saturating_mul(1024),
            };
        }

        let is_base_check = is_post_merge_base_check_workitem(req.workitem_id.as_deref());
        if is_base_check && self.active_project_base_check_count(&req.project_id) >= 1 {
            return AdmissionCheck::Blocked(BlockReason::ProjectBaseCheckCap);
        }

        let ram_gib = match req.pool {
            RunnerPool::MacosXcode => self.budget.macos_slot_gib,
            other => pool_ram_gib(other),
        };

        if is_linux {
            if self.used_linux_gib_legacy().saturating_add(ram_gib) > self.budget.linux_pool_gib {
                return AdmissionCheck::Blocked(BlockReason::LinuxPool);
            }
        } else if self.active_macos_count_legacy() >= self.budget.macos_slots
            || self.used_macos_gib_legacy().saturating_add(ram_gib)
                > self
                    .budget
                    .macos_slot_gib
                    .saturating_mul(self.budget.macos_slots)
        {
            return AdmissionCheck::Blocked(BlockReason::MacosPool);
        }

        let total_after = self
            .budget
            .host_reserve_gib
            .saturating_add(self.used_linux_gib_legacy())
            .saturating_add(self.used_macos_gib_legacy())
            .saturating_add(self.used_trusted_macos_release_gib())
            .saturating_add(ram_gib);
        if total_after > self.budget.total_ram_gib {
            return AdmissionCheck::Blocked(BlockReason::TotalRam);
        }

        match effective_cli_slot {
            Some(CliSlotKind::Agy) if self.used_agy_slots() >= self.budget.max_concurrent_agy => {
                return AdmissionCheck::Blocked(BlockReason::AgyCap);
            }
            Some(CliSlotKind::Claude)
                if self.used_claude_slots() >= self.budget.max_concurrent_claude =>
            {
                return AdmissionCheck::Blocked(BlockReason::ClaudeCap);
            }
            Some(CliSlotKind::Codex)
                if self.used_codex_slots() >= self.budget.max_concurrent_codex =>
            {
                return AdmissionCheck::Blocked(BlockReason::CodexCap);
            }
            _ => {}
        }

        if !is_base_check
            && let Some(wi) = req.workitem_id.as_deref()
        {
            let cap = req.max_project_workitems.max(1) as usize;
            let active_wis = self.active_project_workitems(&req.project_id);
            if !active_wis.contains(wi) && active_wis.len() >= cap {
                return AdmissionCheck::Blocked(BlockReason::ProjectCap);
            }
        }

        AdmissionCheck::Admit {
            ram_gib,
            memory_mib: ram_gib.saturating_mul(1024),
        }
    }

    /// Time-aware admission pass evaluating active CLI fallback overrides against `now_ms`.
    pub fn admit_ready_at(&mut self, draining: bool, now_ms: u64) -> Vec<GrantedLease> {
        self.prune_expired_fallbacks(now_ms);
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
        let mut total_ram_blocked_at: Option<LeasePriority> = None;
        let mut group_blocked_at: BTreeMap<String, LeasePriority> = BTreeMap::new();
        let mut trusted_release_blocked_at: Option<LeasePriority> = None;
        let mut agy_blocked_at: Option<LeasePriority> = None;
        let mut claude_blocked_at: Option<LeasePriority> = None;
        let mut codex_blocked_at: Option<LeasePriority> = None;
        let mut project_blocked_at: BTreeMap<String, LeasePriority> = BTreeMap::new();
        let mut project_base_check_blocked_at: BTreeMap<String, LeasePriority> = BTreeMap::new();

        let entries = std::mem::take(&mut self.wait_queue);
        for entry in entries {
            let req = &entry.request;
            if self.paused_projects.contains(&req.project_id) {
                remaining.push(entry);
                continue;
            }
            let is_trusted_release = req.trusted_macos_release;
            let req_group = effective_request_group(req);
            let is_linux = !is_trusted_release && req_group == Some("studio-linux");
            let is_macos = !is_trusted_release && self.is_macos_guest_request(req);
            let is_base_check = is_post_merge_base_check_workitem(req.workitem_id.as_deref());
            let effective_slot = if is_trusted_release {
                None
            } else {
                self.effective_cli_slot_for(req, now_ms)
            };

            let project_starved = if is_trusted_release {
                false
            } else if is_base_check {
                project_base_check_blocked_at
                    .get(&req.project_id)
                    .is_some_and(|&p| p < req.priority)
            } else {
                project_blocked_at
                    .get(&req.project_id)
                    .is_some_and(|&p| p < req.priority)
            };

            let group_starved = req_group
                .and_then(|g| group_blocked_at.get(g))
                .is_some_and(|&p| p < req.priority);

            // Check if a strictly higher-priority request already blocked this resource domain.
            let starved_by_higher_priority =
                (!req.maintenance_barrier
                    && total_ram_blocked_at.is_some_and(|p| p < req.priority))
                    || group_starved
                    || (is_linux && linux_blocked_at.is_some_and(|p| p < req.priority))
                    || (is_macos && macos_blocked_at.is_some_and(|p| p < req.priority))
                    || (is_trusted_release
                        && trusted_release_blocked_at.is_some_and(|p| p < req.priority))
                    || (effective_slot == Some(CliSlotKind::Agy)
                        && agy_blocked_at.is_some_and(|p| p < req.priority))
                    || (effective_slot == Some(CliSlotKind::Claude)
                        && claude_blocked_at.is_some_and(|p| p < req.priority))
                    || (effective_slot == Some(CliSlotKind::Codex)
                        && codex_blocked_at.is_some_and(|p| p < req.priority))
                    || project_starved;

            if starved_by_higher_priority {
                remaining.push(entry);
                continue;
            }

            match self.check_admission(req, effective_slot) {
                AdmissionCheck::Admit {
                    ram_gib,
                    memory_mib,
                } => {
                    let lease = GrantedLease {
                        run_id: req.run_id,
                        pool: req.pool,
                        ram_gib,
                        cli_slot: effective_slot,
                        requested_cli_slot: if is_trusted_release {
                            None
                        } else {
                            req.cli_slot
                        },
                        workitem_id: req.workitem_id.clone(),
                        project_id: req.project_id.clone(),
                        priority: req.priority,
                        maintenance_barrier: req.maintenance_barrier,
                        trusted_macos_release: is_trusted_release,
                        capacity_group: req.capacity_group.clone(),
                        memory_mib: if req.capacity_group.is_some() || req.memory_mib.is_some() {
                            Some(memory_mib)
                        } else {
                            None
                        },
                    };
                    self.active.insert(lease.run_id, lease.clone());
                    granted.push(lease);
                }
                AdmissionCheck::Blocked(reason) => {
                    match reason {
                        BlockReason::LinuxPool => {
                            linux_blocked_at.get_or_insert(req.priority);
                            group_blocked_at
                                .entry("studio-linux".to_string())
                                .or_insert(req.priority);
                        }
                        BlockReason::TotalRam => {
                            total_ram_blocked_at.get_or_insert(req.priority);
                            if is_trusted_release {
                                trusted_release_blocked_at.get_or_insert(req.priority);
                            } else if is_linux {
                                linux_blocked_at.get_or_insert(req.priority);
                            } else if is_macos {
                                macos_blocked_at.get_or_insert(req.priority);
                            }
                            if let Some(g) = req_group {
                                group_blocked_at
                                    .entry(g.to_string())
                                    .or_insert(req.priority);
                            }
                        }
                        BlockReason::CapacityGroup(group_id) => {
                            if group_id == "studio-linux" {
                                linux_blocked_at.get_or_insert(req.priority);
                            } else if is_macos {
                                macos_blocked_at.get_or_insert(req.priority);
                            }
                            group_blocked_at.entry(group_id).or_insert(req.priority);
                        }
                        BlockReason::MacosPool => {
                            macos_blocked_at.get_or_insert(req.priority);
                            if let Some(g) = req_group {
                                group_blocked_at
                                    .entry(g.to_string())
                                    .or_insert(req.priority);
                            }
                        }
                        BlockReason::TrustedMacosReleasePool => {
                            trusted_release_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::AgyCap => {
                            agy_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::ClaudeCap => {
                            claude_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::CodexCap => {
                            codex_blocked_at.get_or_insert(req.priority);
                        }
                        BlockReason::ProjectCap => {
                            project_blocked_at
                                .entry(req.project_id.clone())
                                .or_insert(req.priority);
                        }
                        BlockReason::ProjectBaseCheckCap => {
                            project_base_check_blocked_at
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

    fn is_macos_guest_request(&self, req: &LeaseRequest) -> bool {
        if req.trusted_macos_release || req.maintenance_barrier {
            return false;
        }
        if let Some(group_id) = req.capacity_group.as_deref() {
            if let Some(group_budget) = self.budget.capacity_groups.get(group_id) {
                return group_budget.is_macos_guest;
            }
            return group_id == "studio-macos";
        }
        req.pool == RunnerPool::MacosXcode
    }

    fn check_admission(
        &self,
        req: &LeaseRequest,
        effective_cli_slot: Option<CliSlotKind>,
    ) -> AdmissionCheck {
        // Active maintenance barrier holds exclusive access unconditionally until released:
        // neither a second maintenance barrier nor any workload (regardless of capacity_group)
        // may be admitted while a maintenance barrier is active.
        if self.active.values().any(|l| l.maintenance_barrier) {
            if req.maintenance_barrier {
                return AdmissionCheck::Blocked(BlockReason::MaintenanceBarrier);
            }
            if req.trusted_macos_release {
                return AdmissionCheck::Blocked(BlockReason::TrustedMacosReleasePool);
            }
            if self.is_macos_guest_request(req) {
                return AdmissionCheck::Blocked(BlockReason::MacosPool);
            }
            if let Some(group_id) = req.capacity_group.as_deref() {
                return AdmissionCheck::Blocked(BlockReason::CapacityGroup(group_id.to_string()));
            }
            return AdmissionCheck::Blocked(BlockReason::LinuxPool);
        }

        let req_group = effective_request_group(req);
        let is_linux_shared_pool = !req.trusted_macos_release && req_group == Some("studio-linux");

        if req.maintenance_barrier {
            if self.active_linux_count() > 0 {
                return AdmissionCheck::Blocked(BlockReason::MaintenanceBarrier);
            }
            return AdmissionCheck::Admit {
                ram_gib: 0,
                memory_mib: 0,
            };
        }

        // Dedicated `trusted_macos_release` host signing pool (`max_concurrent = 1`,
        // charged against unified 128 GiB host RAM alongside all runner groups, `0` CLI slots, ADR-0015).
        if req.trusted_macos_release {
            if self.active_trusted_macos_release_count() >= self.budget.trusted_macos_release_slots
            {
                return AdmissionCheck::Blocked(BlockReason::TrustedMacosReleasePool);
            }
            let ram_gib = self.budget.trusted_macos_release_ram_gib;
            let memory_mib = req
                .memory_mib
                .unwrap_or_else(|| ram_gib.saturating_mul(1024));
            if self.used_total_ram_mib().saturating_add(memory_mib) > self.usable_ram_mib() {
                return AdmissionCheck::Blocked(BlockReason::TotalRam);
            }
            return AdmissionCheck::Admit {
                ram_gib: memory_mib.div_ceil(1024),
                memory_mib,
            };
        }

        // Scheduled `post-merge-base-check` maintenance checks are serialized to at most 1
        // concurrent run per project (`#65`). Check this BEFORE RAM so a 2nd queued base-check
        // for the same project never trips `linux_blocked_at` and starves delivery Work items.
        let is_base_check = is_post_merge_base_check_workitem(req.workitem_id.as_deref());
        if is_base_check && self.active_project_base_check_count(&req.project_id) >= 1 {
            return AdmissionCheck::Blocked(BlockReason::ProjectBaseCheckCap);
        }

        let default_ram_gib = match req.pool {
            RunnerPool::MacosXcode => self.budget.macos_slot_gib,
            other => pool_ram_gib(other),
        };
        let memory_mib = req
            .memory_mib
            .unwrap_or_else(|| default_ram_gib.saturating_mul(1024));
        let ram_gib = memory_mib.div_ceil(1024);

        // 1. Capacity-group or legacy pool-specific RAM & concurrency ceiling.
        if let Some(group_id) = req.capacity_group.as_deref() {
            let Some(group_budget) = self.resolve_group_budget(group_id) else {
                // Unknown/unconfigured capacity group fails closed.
                return AdmissionCheck::Blocked(BlockReason::CapacityGroup(group_id.to_string()));
            };
            let max_runs = if group_budget.is_macos_guest {
                group_budget.max_concurrent_runs.min(MAX_MACOS_SLOTS)
            } else {
                group_budget.max_concurrent_runs
            };
            if self.active_group_count(group_id) >= max_runs
                || self
                    .used_group_memory_mib(group_id)
                    .saturating_add(memory_mib)
                    > group_budget.memory_mib
            {
                return AdmissionCheck::Blocked(BlockReason::CapacityGroup(group_id.to_string()));
            }
            if group_budget.is_macos_guest && self.active_macos_guest_count() >= MAX_MACOS_SLOTS {
                return AdmissionCheck::Blocked(BlockReason::MacosPool);
            }
        } else if is_linux_shared_pool {
            if let Some(group_budget) = self.budget.capacity_groups.get("studio-linux") {
                if self.active_group_count("studio-linux") >= group_budget.max_concurrent_runs
                    || self
                        .used_group_memory_mib("studio-linux")
                        .saturating_add(memory_mib)
                        > group_budget.memory_mib
                {
                    return AdmissionCheck::Blocked(BlockReason::LinuxPool);
                }
            } else if self
                .used_group_memory_mib("studio-linux")
                .saturating_add(memory_mib)
                > self.budget.linux_pool_gib.saturating_mul(1024)
            {
                return AdmissionCheck::Blocked(BlockReason::LinuxPool);
            }
        } else {
            let macos_max_slots = self
                .budget
                .capacity_groups
                .get("studio-macos")
                .map(|g| g.max_concurrent_runs)
                .unwrap_or(self.budget.macos_slots)
                .min(MAX_MACOS_SLOTS);
            let macos_max_mib = self
                .budget
                .capacity_groups
                .get("studio-macos")
                .map(|g| g.memory_mib)
                .unwrap_or_else(|| {
                    self.budget
                        .macos_slot_gib
                        .saturating_mul(self.budget.macos_slots)
                        .saturating_mul(1024)
                });
            if self.active_macos_guest_count() >= macos_max_slots
                || self
                    .used_group_memory_mib("studio-macos")
                    .saturating_add(memory_mib)
                    > macos_max_mib
            {
                return AdmissionCheck::Blocked(BlockReason::MacosPool);
            }
        }

        // 2. Unified machine-wide 128 GiB RAM ceiling:
        //    all active allocations combined (studio-linux + studio-linux-vm + studio-macos +
        //    trusted_macos_release) MUST fit within `(total_ram_gib - host_reserve_gib) * 1024`.
        if self.used_total_ram_mib().saturating_add(memory_mib) > self.usable_ram_mib() {
            return AdmissionCheck::Blocked(BlockReason::TotalRam);
        }

        // 3. Per-CLI concurrency cap (`0` slots for deterministic `Check`)
        match effective_cli_slot {
            Some(CliSlotKind::Agy) if self.used_agy_slots() >= self.budget.max_concurrent_agy => {
                return AdmissionCheck::Blocked(BlockReason::AgyCap);
            }
            Some(CliSlotKind::Claude)
                if self.used_claude_slots() >= self.budget.max_concurrent_claude =>
            {
                return AdmissionCheck::Blocked(BlockReason::ClaudeCap);
            }
            Some(CliSlotKind::Codex)
                if self.used_codex_slots() >= self.budget.max_concurrent_codex =>
            {
                return AdmissionCheck::Blocked(BlockReason::CodexCap);
            }
            _ => {}
        }

        // 4. Per-Project `max_concurrent_workitems` delivery cap (maintenance `post-merge-base-check`
        //    is exempt and already gated to <= 1 per project above, `#65`).
        if !is_base_check
            && let Some(wi) = req.workitem_id.as_deref()
        {
            let cap = req.max_project_workitems.max(1) as usize;
            let active_wis = self.active_project_workitems(&req.project_id);
            if !active_wis.contains(wi) && active_wis.len() >= cap {
                return AdmissionCheck::Blocked(BlockReason::ProjectCap);
            }
        }

        AdmissionCheck::Admit {
            ram_gib,
            memory_mib,
        }
    }
}

fn lease_memory_mib(lease: &GrantedLease) -> u32 {
    lease
        .memory_mib
        .unwrap_or_else(|| lease.ram_gib.saturating_mul(1024))
}

fn effective_lease_group(lease: &GrantedLease) -> Option<&str> {
    if lease.trusted_macos_release || lease.maintenance_barrier {
        return None;
    }
    if let Some(group) = lease.capacity_group.as_deref() {
        return Some(group);
    }
    match lease.pool {
        RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy => Some("studio-linux"),
        RunnerPool::MacosXcode => Some("studio-macos"),
    }
}

fn effective_request_group(req: &LeaseRequest) -> Option<&str> {
    if req.trusted_macos_release || req.maintenance_barrier {
        return None;
    }
    if let Some(group) = req.capacity_group.as_deref() {
        return Some(group);
    }
    match req.pool {
        RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy => Some("studio-linux"),
        RunnerPool::MacosXcode => Some("studio-macos"),
    }
}

enum AdmissionCheck {
    Admit { ram_gib: u32, memory_mib: u32 },
    Blocked(BlockReason),
}

enum BlockReason {
    LinuxPool,
    MacosPool,
    CapacityGroup(String),
    TrustedMacosReleasePool,
    TotalRam,
    AgyCap,
    ClaudeCap,
    CodexCap,
    ProjectCap,
    ProjectBaseCheckCap,
    MaintenanceBarrier,
}
