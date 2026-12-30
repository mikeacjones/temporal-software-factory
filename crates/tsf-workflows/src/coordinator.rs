//! `CapacityCoordinatorWorkflow` (`coordinator/mac-studio`) managing the `128 GiB`
//! Unified Memory budget, per-CLI and per-Project concurrency caps, `P1 > P2 > P3 > P4`
//! priority admission queue, and `SetDraining(bool)` `45m`-TTL lease pause during phased
//! drain (ADR-0003, ADR-0005, ADR-0008, Spec §1.2).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::{
    SignalWorkflowOptions, SyncWorkflowContext, WorkflowContext, WorkflowContextView,
    WorkflowResult,
};
use tsf_policy::capacity::{
    CapacityAdmissionState, CapacityBudget, CapacityGroupBudget, CliSlotKind,
    DEFAULT_CLI_FALLBACK_TTL_MS, GrantedLease, LeasePriority, LeaseRequest,
    is_post_merge_base_check_workitem, parse_runner_pool_name, pool_ram_gib, runner_pool_as_str,
};
use tsf_policy::config::{MAX_MACOS_SLOTS, RunnerPool};
use tsf_policy::id::RunId;

use crate::WorkflowTimingConfig;
use crate::run::{LeaseGrantNotice, RunWorkflow};
use crate::select::{RaceOutcome, race_biased};

/// Temporal patch ID activating Phase 4C unified 128 GiB / 96 GiB resource-group admission
/// inside `CapacityCoordinatorWorkflow` while keeping pre-Phase-4 coordinator histories
/// 100% replay-safe on legacy pool admission (Spec §3.1, ADR-0021).
pub const P4C_RESOURCE_GROUP_ADMISSION_PATCH: &str = "p4c_resource_group_admission_v1";

/// Temporal patch ID activating stage-prioritized capacity admission inside
/// `CapacityCoordinatorWorkflow` (and stage attachment in `RunWorkflow::request_lease`)
/// so late-stage PR verification/merge-prep runs preempt early `explore`/`implement` runs
/// while preserving strict FIFO within each priority tier and 100% replay determinism.
pub const COORDINATOR_STAGE_PRIORITY_PATCH: &str = "coordinator-stage-priority-v1";

/// Map a pipeline stage / `AgentTaskRole` name into its numeric admission priority
/// (highest value admitted first, FIFO tie-break within the same priority):
/// - `5`: `judgement_call_arbiter` / post-squash verification / merge-prep / release-prep / polish
/// - `4`: `review` (`automated_review`) / `adversarial_verify` / `adversarial_stage1` / `adversarial_stage2`
/// - `3`: `rework` / `design_step_back`
/// - `2`: `check`
/// - `1`: `implement`
/// - `0`: `decompose` / `explore` / other
pub fn stage_priority(stage: Option<&str>) -> u8 {
    let Some(raw) = stage.map(str::trim).filter(|s| !s.is_empty()) else {
        return 0;
    };
    match raw.to_ascii_lowercase().as_str() {
        "judgement_call_arbiter"
        | "post_squash_verify"
        | "post_squash"
        | "post-squash"
        | "merge_prep"
        | "merge-prep"
        | "automerge"
        | "release_prep"
        | "simplify"
        | "optimize" => 5,
        "review"
        | "automated_review"
        | "adversarial_verify"
        | "adversarial_stage1"
        | "adversarial_stage2" => 4,
        "rework" | "design_step_back" => 3,
        "check" => 2,
        "implement" => 1,
        "decompose" | "explore" => 0,
        _ => 0,
    }
}

/// Effective numeric stage priority for a queued lease request: uses [`stage_priority`] when
/// `stage` is present, and falls back to `LeasePriority` (`P1=4 > P2=3 > P3=1 > P4=0`) for
/// legacy/external requests without an explicit stage string.
pub(crate) fn effective_stage_rank(stage: Option<&str>, priority: LeasePriority) -> u8 {
    if stage.map(str::trim).is_some_and(|s| !s.is_empty()) {
        stage_priority(stage)
    } else {
        match priority {
            LeasePriority::P1 => 4,
            LeasePriority::P2 => 3,
            LeasePriority::P3 => 1,
            LeasePriority::P4 => 0,
        }
    }
}

/// Signal payload for `CapacityCoordinatorWorkflow::request_lease` extending [`LeaseRequest`]
/// with an optional pipeline `stage` name.
///
/// Uses `#[serde(flatten)]` + `skip_serializing_if = "Option::is_none"` so unpatched
/// `RunWorkflow` histories and legacy `LeaseRequest` JSON payloads round-trip with identical
/// wire format (`stage == None`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedLeaseRequest {
    #[serde(flatten)]
    pub lease: LeaseRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
}

impl From<LeaseRequest> for StagedLeaseRequest {
    fn from(lease: LeaseRequest) -> Self {
        Self { lease, stage: None }
    }
}

/// Input for starting `CapacityCoordinatorWorkflow` (`coordinator/mac-studio`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoordinatorInput {
    #[serde(default)]
    pub timing: WorkflowTimingConfig,
    #[serde(default)]
    pub budget: CapacityBudget,
}

/// A single active Runner capacity lease held by an in-flight `run/<ulid>` or workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveLease {
    pub run_id: RunId,
    pub pool: String,
    #[serde(default)]
    pub workitem_id: Option<String>,
    pub project_id: String,
    #[serde(default)]
    pub ram_gib: u32,
    #[serde(default)]
    pub cli_slot: Option<CliSlotKind>,
    #[serde(default)]
    pub priority: LeasePriority,
    #[serde(default)]
    pub maintenance_barrier: bool,
    #[serde(default)]
    pub trusted_macos_release: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_workflow_id: Option<String>,
    /// Admitted Phase 4C capacity group ID (`None` for legacy pool leases, Spec §3.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity_group: Option<String>,
    /// Admitted Phase 4C memory allocation in MiB (`None` for legacy pool leases, Spec §3.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u32>,
}

impl ActiveLease {
    fn from_granted(granted: &GrantedLease, owner_workflow_id: Option<String>) -> Self {
        let owner_workflow_id = owner_workflow_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Self {
            run_id: granted.run_id,
            pool: runner_pool_as_str(granted.pool).to_string(),
            workitem_id: granted.workitem_id.clone(),
            project_id: granted.project_id.clone(),
            ram_gib: granted.ram_gib,
            cli_slot: granted.cli_slot,
            priority: granted.priority,
            maintenance_barrier: granted.maintenance_barrier,
            trusted_macos_release: granted.trusted_macos_release,
            owner_workflow_id,
            capacity_group: granted.capacity_group.clone(),
            memory_mib: granted.memory_mib,
        }
    }

    fn to_granted(&self) -> GrantedLease {
        let pool = parse_runner_pool_name(&self.pool);
        let ram_gib = if self.maintenance_barrier {
            0
        } else if self.ram_gib > 0 {
            self.ram_gib
        } else {
            pool_ram_gib(pool)
        };
        GrantedLease {
            run_id: self.run_id,
            pool,
            ram_gib,
            cli_slot: self.cli_slot,
            requested_cli_slot: self.cli_slot,
            workitem_id: self.workitem_id.clone(),
            project_id: self.project_id.clone(),
            priority: self.priority,
            maintenance_barrier: self.maintenance_barrier,
            trusted_macos_release: self.trusted_macos_release,
            capacity_group: self.capacity_group.clone(),
            memory_mib: self.memory_mib,
        }
    }
}

/// Signal payload to swap an active (or queued) Run's accounted CLI slot on
/// `CapacityCoordinatorWorkflow` when provider fallback switches execution (e.g. `agy -> claude`, `#74`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapCliSlotRequest {
    pub run_id: RunId,
    pub new_cli_slot: CliSlotKind,
    /// Optional TTL (ms) for routing subsequent compatible Runs onto `new_cli_slot`.
    /// `None` uses [`DEFAULT_CLI_FALLBACK_TTL_MS`]; `Some(0)` swaps this Run only without
    /// modifying coordinator fallback routing hints.
    #[serde(default)]
    pub fallback_ttl_ms: Option<u64>,
}

/// Signal payload to explicitly set or clear a provider CLI fallback override (`#74`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetCliFallbackRequest {
    pub preferred_slot: CliSlotKind,
    /// Target fallback CLI slot (`None` clears any active override for `preferred_slot`).
    #[serde(default)]
    pub fallback_slot: Option<CliSlotKind>,
    /// Optional workflow-time expiry (epoch ms). `None` stays active until cleared or recovered.
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
}

/// Signal payload sent by `RunWorkflow` (`RunTaskKind::Agent`) when releasing its lease so
/// `CapacityCoordinatorWorkflow` observes provider fallback (`agy -> claude`) or recovery (`#74`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAgentLeaseRequest {
    pub run_id: RunId,
    pub preferred_cli_slot: CliSlotKind,
    /// Alternate CLI slot eligible for fallback on this Run's tier (`None` for single-provider tiers).
    #[serde(default)]
    pub fallback_cli_slot: Option<CliSlotKind>,
    /// Actual CLI slot executed by `ExecuteAgentRun` (`None` if cancelled/errored before harness selection).
    #[serde(default)]
    pub observed_cli_slot: Option<CliSlotKind>,
}

/// Signal payload toggling per-project admission pause on `CapacityCoordinatorWorkflow`
/// so queued `RunWorkflow` leases for a paused project are never granted while paused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetProjectPausedRequest {
    pub project_id: String,
    pub paused: bool,
}

/// Point-in-time query snapshot of `CapacityCoordinatorWorkflow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoordinatorStatus {
    pub draining: bool,
    pub drain_generation: u64,
    pub active_leases: BTreeMap<RunId, ActiveLease>,
    pub total_acquired: u64,
    pub total_released: u64,
    #[serde(default)]
    pub queued_run_ids: Vec<RunId>,
    #[serde(default)]
    pub used_linux_gib: u32,
    #[serde(default)]
    pub used_macos_gib: u32,
    #[serde(default)]
    pub used_agy_slots: u32,
    #[serde(default)]
    pub used_claude_slots: u32,
    #[serde(default)]
    pub used_codex_slots: u32,
    #[serde(default)]
    pub active_cli_fallbacks: BTreeMap<CliSlotKind, CliSlotKind>,
    #[serde(default)]
    pub paused_projects: BTreeSet<String>,
}

#[allow(clippy::disallowed_types)]
fn system_time_to_ms(time: Option<std::time::SystemTime>) -> u64 {
    time.and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Signal payload for non-`RunWorkflow` workflows (e.g. `ReleaseStagingWorkflow`) requesting a
/// budgeted priority lease and specifying the workflow ID that should receive `lease_granted`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowLeaseRequest {
    pub lease: LeaseRequest,
    pub target_workflow_id: String,
}

type StagePriorityKey = (Reverse<u8>, LeasePriority);

#[derive(Debug, Clone, PartialEq, Eq)]
struct StagedWaitEntry {
    enqueued_seq: u64,
    stage: Option<String>,
    stage_rank: u8,
    request: LeaseRequest,
}

impl StagedWaitEntry {
    fn priority_key(&self) -> StagePriorityKey {
        (Reverse(self.stage_rank), self.request.priority)
    }

    fn sort_key(&self) -> (Reverse<u8>, LeasePriority, u64) {
        (Reverse(self.stage_rank), self.request.priority, self.enqueued_seq)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StageBlockReason {
    LinuxPool,
    MacosPool,
    CapacityGroup(String),
    TotalRam,
    TrustedMacosReleasePool,
    AgyCap,
    ClaudeCap,
    CodexCap,
    ProjectCap,
    ProjectBaseCheckCap,
    MaintenanceBarrier,
}

fn effective_request_group(req: &LeaseRequest) -> Option<&str> {
    if req.trusted_macos_release || req.maintenance_barrier {
        return None;
    }
    if let Some(group) = req.capacity_group.as_deref() {
        return Some(group);
    }
    match req.pool {
        RunnerPool::MacosXcode => Some("studio-macos"),
        RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy => Some("studio-linux"),
    }
}

fn is_macos_guest_request(budget: &CapacityBudget, req: &LeaseRequest) -> bool {
    if req.trusted_macos_release || req.maintenance_barrier {
        return false;
    }
    if let Some(group_id) = req.capacity_group.as_deref() {
        if let Some(group_budget) = budget.capacity_groups.get(group_id) {
            return group_budget.is_macos_guest;
        }
        return group_id == "studio-macos";
    }
    req.pool == RunnerPool::MacosXcode
}

fn resolve_group_budget(budget: &CapacityBudget, group_id: &str) -> Option<CapacityGroupBudget> {
    if let Some(group) = budget.capacity_groups.get(group_id) {
        return Some(*group);
    }
    match group_id {
        "studio-linux" => Some(CapacityGroupBudget {
            memory_mib: budget.linux_pool_gib.saturating_mul(1024),
            max_concurrent_runs: u32::MAX,
            is_macos_guest: false,
        }),
        "studio-macos" => Some(CapacityGroupBudget {
            memory_mib: budget
                .macos_slot_gib
                .saturating_mul(budget.macos_slots)
                .saturating_mul(1024),
            max_concurrent_runs: budget.macos_slots.min(MAX_MACOS_SLOTS),
            is_macos_guest: true,
        }),
        _ => None,
    }
}

/// Singleton Mac Studio capacity coordinator (`coordinator/mac-studio`).
#[workflow]
#[derive(Default)]
pub struct CapacityCoordinatorWorkflow {
    draining: bool,
    drain_generation: u64,
    active_leases: BTreeMap<RunId, ActiveLease>,
    total_acquired: u64,
    total_released: u64,
    shutdown_requested: bool,
    admission: CapacityAdmissionState,
    pending_grants: Vec<RunId>,
    grant_targets: BTreeMap<RunId, String>,
    /// Leases submitted via [`Self::enqueue_lease`] by external non-workflow callers (e.g.
    /// onboarding dry-runs) that poll `status().active_leases` instead of awaiting an external
    /// `lease_granted` workflow signal.
    external_poll_leases: BTreeSet<RunId>,
    last_workflow_time_ms: u64,
    /// When `true` (via `ctx.patched("p4c_resource_group_admission_v1")` or a live
    /// `update_budget` carrying explicit `capacity_groups`), runs Phase 4 unified resource-group
    /// admission; when `false`, runs exact pre-Phase-4 legacy admission for historical replay.
    use_resource_group_admission: bool,
    /// When `true` (via `ctx.patched("coordinator-stage-priority-v1")` or a live
    /// `request_lease` carrying `stage: Some(...)`), prioritizes queued grants by pipeline stage
    /// (highest stage priority first, FIFO tie-break within the same priority tier).
    use_stage_priority: bool,
    /// Monotonic sequence counter for FIFO tie-breaking inside `stage_wait_queue`.
    stage_next_seq: u64,
    /// Stage-prioritized wait queue active when `use_stage_priority == true`.
    stage_wait_queue: Vec<StagedWaitEntry>,
    /// In-memory mirror of legacy `self.admission` waiters so a pre-patch live singleton can
    /// seamlessly migrate queued waiters into `stage_wait_queue` on the first `stage: Some(...)`
    /// signal without losing any queued waiter or altering pre-patch replay determinism.
    legacy_queue_mirror: Vec<(u64, LeaseRequest)>,
    /// Set `true` once `run()` has evaluated `ctx.patched(...)` and applied the initial budget.
    initialized: bool,
    /// Set `true` if an `update_budget` signal arrived before `run()` applied `input.budget`.
    /// Preserved strictly on patched Phase-4 runs (`use_rg == true`) so pre-Phase-4 replay is unchanged.
    budget_updated_by_signal: bool,
    /// Buffer isolating pre-initialization `enqueue_lease` calls from `self.admission` until
    /// `run()` installs the authoritative budget and resource-group admission mode, preventing
    /// any concurrent first-task signal (`set_draining(false)`, etc.) from granting them early.
    pending_init_enqueue_leases: Vec<LeaseRequest>,
}

impl CapacityCoordinatorWorkflow {
    fn alloc_stage_seq(&mut self) -> u64 {
        self.stage_next_seq = self.stage_next_seq.saturating_add(1);
        self.stage_next_seq
    }

    fn activate_stage_priority_from_legacy(&mut self) {
        if self.use_stage_priority {
            return;
        }
        self.use_stage_priority = true;
        let active_ids: BTreeSet<RunId> = self.admission.active_leases().keys().copied().collect();
        for (seq, req) in std::mem::take(&mut self.legacy_queue_mirror) {
            if active_ids.contains(&req.run_id) {
                continue;
            }
            self.admission.cancel_waiter(req.run_id);
            if !self
                .stage_wait_queue
                .iter()
                .any(|e| e.request.run_id == req.run_id)
            {
                let stage_rank = effective_stage_rank(None, req.priority);
                self.stage_wait_queue.push(StagedWaitEntry {
                    enqueued_seq: seq,
                    stage: None,
                    stage_rank,
                    request: req,
                });
            }
        }
        self.stage_wait_queue.sort_by_key(StagedWaitEntry::sort_key);
    }

    fn enqueue_request(&mut self, request: LeaseRequest, stage: Option<String>) {
        let normalized_stage = stage
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if !self.use_stage_priority && normalized_stage.is_some() {
            self.activate_stage_priority_from_legacy();
        }
        if self.use_stage_priority {
            if self.admission.active_leases().contains_key(&request.run_id)
                || self
                    .stage_wait_queue
                    .iter()
                    .any(|e| e.request.run_id == request.run_id)
            {
                return;
            }
            let enqueued_seq = self.alloc_stage_seq();
            let stage_rank = effective_stage_rank(normalized_stage.as_deref(), request.priority);
            self.stage_wait_queue.push(StagedWaitEntry {
                enqueued_seq,
                stage: normalized_stage,
                stage_rank,
                request,
            });
            self.stage_wait_queue.sort_by_key(StagedWaitEntry::sort_key);
        } else {
            if !self.admission.active_leases().contains_key(&request.run_id)
                && !self
                    .legacy_queue_mirror
                    .iter()
                    .any(|(_, r)| r.run_id == request.run_id)
            {
                let seq = self.alloc_stage_seq();
                self.legacy_queue_mirror.push((seq, request.clone()));
            }
            self.admission.enqueue(request);
        }
    }

    fn classify_stage_block_reason(
        &self,
        req: &LeaseRequest,
        effective_slot: Option<CliSlotKind>,
    ) -> StageBlockReason {
        let budget = self.admission.budget();
        let is_macos = is_macos_guest_request(&budget, req);

        if self
            .admission
            .active_leases()
            .values()
            .any(|l| l.maintenance_barrier)
        {
            if req.maintenance_barrier {
                return StageBlockReason::MaintenanceBarrier;
            }
            if req.trusted_macos_release {
                return StageBlockReason::TrustedMacosReleasePool;
            }
            if is_macos {
                return StageBlockReason::MacosPool;
            }
            if let Some(group_id) = req.capacity_group.as_deref() {
                return StageBlockReason::CapacityGroup(group_id.to_string());
            }
            return StageBlockReason::LinuxPool;
        }

        if req.maintenance_barrier {
            return StageBlockReason::MaintenanceBarrier;
        }

        if req.trusted_macos_release {
            if self.admission.active_trusted_macos_release_count()
                >= budget.trusted_macos_release_slots
            {
                return StageBlockReason::TrustedMacosReleasePool;
            }
            return StageBlockReason::TotalRam;
        }

        let is_base_check = is_post_merge_base_check_workitem(req.workitem_id.as_deref());
        if is_base_check && self.admission.active_project_base_check_count(&req.project_id) >= 1 {
            return StageBlockReason::ProjectBaseCheckCap;
        }

        let default_ram_gib = match req.pool {
            RunnerPool::MacosXcode => budget.macos_slot_gib,
            other => pool_ram_gib(other),
        };
        let memory_mib = req
            .memory_mib
            .unwrap_or_else(|| default_ram_gib.saturating_mul(1024));
        let req_group = effective_request_group(req);
        let is_linux_shared_pool = !req.trusted_macos_release && req_group == Some("studio-linux");

        if self.use_resource_group_admission {
            if let Some(group_id) = req.capacity_group.as_deref() {
                let Some(group_budget) = resolve_group_budget(&budget, group_id) else {
                    return StageBlockReason::CapacityGroup(group_id.to_string());
                };
                let max_runs = if group_budget.is_macos_guest {
                    group_budget.max_concurrent_runs.min(MAX_MACOS_SLOTS)
                } else {
                    group_budget.max_concurrent_runs
                };
                if self.admission.active_group_count(group_id) >= max_runs
                    || self
                        .admission
                        .used_group_memory_mib(group_id)
                        .saturating_add(memory_mib)
                        > group_budget.memory_mib
                {
                    return StageBlockReason::CapacityGroup(group_id.to_string());
                }
                if group_budget.is_macos_guest
                    && self.admission.active_macos_guest_count() >= MAX_MACOS_SLOTS
                {
                    return StageBlockReason::MacosPool;
                }
            } else if is_linux_shared_pool {
                if let Some(group_budget) = budget.capacity_groups.get("studio-linux") {
                    if self.admission.active_group_count("studio-linux")
                        >= group_budget.max_concurrent_runs
                        || self
                            .admission
                            .used_group_memory_mib("studio-linux")
                            .saturating_add(memory_mib)
                            > group_budget.memory_mib
                    {
                        return StageBlockReason::LinuxPool;
                    }
                } else if self
                    .admission
                    .used_group_memory_mib("studio-linux")
                    .saturating_add(memory_mib)
                    > budget.linux_pool_gib.saturating_mul(1024)
                {
                    return StageBlockReason::LinuxPool;
                }
            } else {
                let macos_max_slots = budget
                    .capacity_groups
                    .get("studio-macos")
                    .map(|g| g.max_concurrent_runs)
                    .unwrap_or(budget.macos_slots)
                    .min(MAX_MACOS_SLOTS);
                let macos_max_mib = budget
                    .capacity_groups
                    .get("studio-macos")
                    .map(|g| g.memory_mib)
                    .unwrap_or_else(|| {
                        budget
                            .macos_slot_gib
                            .saturating_mul(budget.macos_slots)
                            .saturating_mul(1024)
                    });
                if self.admission.active_macos_guest_count() >= macos_max_slots
                    || self
                        .admission
                        .used_group_memory_mib("studio-macos")
                        .saturating_add(memory_mib)
                        > macos_max_mib
                {
                    return StageBlockReason::MacosPool;
                }
            }
        } else if is_linux_shared_pool {
            if self.admission.used_linux_gib().saturating_add(default_ram_gib)
                > budget.linux_pool_gib
            {
                return StageBlockReason::LinuxPool;
            }
        } else if self.admission.active_macos_count() >= budget.macos_slots
            || self.admission.used_macos_gib().saturating_add(default_ram_gib)
                > budget.macos_slot_gib.saturating_mul(budget.macos_slots)
        {
            return StageBlockReason::MacosPool;
        }

        if self
            .admission
            .used_total_ram_mib()
            .saturating_add(memory_mib)
            > self.admission.usable_ram_mib()
        {
            return StageBlockReason::TotalRam;
        }

        if let Some(slot) = effective_slot
            && !self.admission.has_cli_slot_capacity(slot)
        {
            return match slot {
                CliSlotKind::Agy => StageBlockReason::AgyCap,
                CliSlotKind::Claude => StageBlockReason::ClaudeCap,
                CliSlotKind::Codex => StageBlockReason::CodexCap,
            };
        }

        if !is_base_check
            && let Some(wi) = req.workitem_id.as_deref()
        {
            let cap = req.max_project_workitems.max(1) as usize;
            let active_wis = self.admission.active_project_workitems(&req.project_id);
            if !active_wis.contains(wi) && active_wis.len() >= cap {
                return StageBlockReason::ProjectCap;
            }
        }

        StageBlockReason::TotalRam
    }

    fn admit_stage_prioritized(&mut self, now_ms: u64) -> Vec<GrantedLease> {
        self.admission.prune_expired_fallbacks(now_ms);
        if self.draining || self.stage_wait_queue.is_empty() {
            return Vec::new();
        }

        self.stage_wait_queue.sort_by_key(StagedWaitEntry::sort_key);

        let mut granted = Vec::new();
        let mut remaining = Vec::with_capacity(self.stage_wait_queue.len());

        let mut linux_blocked_at: Option<StagePriorityKey> = None;
        let mut macos_blocked_at: Option<StagePriorityKey> = None;
        let mut total_ram_blocked_at: Option<StagePriorityKey> = None;
        let mut group_blocked_at: BTreeMap<String, StagePriorityKey> = BTreeMap::new();
        let mut trusted_release_blocked_at: Option<StagePriorityKey> = None;
        let mut agy_blocked_at: Option<StagePriorityKey> = None;
        let mut claude_blocked_at: Option<StagePriorityKey> = None;
        let mut codex_blocked_at: Option<StagePriorityKey> = None;
        let mut project_blocked_at: BTreeMap<String, StagePriorityKey> = BTreeMap::new();
        let mut project_base_check_blocked_at: BTreeMap<String, StagePriorityKey> = BTreeMap::new();

        let entries = std::mem::take(&mut self.stage_wait_queue);
        let budget = self.admission.budget();

        for entry in entries {
            let req = &entry.request;
            if self.admission.paused_projects().contains(&req.project_id) {
                remaining.push(entry);
                continue;
            }

            let entry_key = entry.priority_key();
            let is_trusted_release = req.trusted_macos_release;
            let req_group = effective_request_group(req);
            let is_linux = !is_trusted_release && req_group == Some("studio-linux");
            let is_macos = !is_trusted_release && is_macos_guest_request(&budget, req);
            let is_base_check = is_post_merge_base_check_workitem(req.workitem_id.as_deref());
            let effective_slot = if is_trusted_release {
                None
            } else {
                self.admission.effective_cli_slot_for(req, now_ms)
            };

            let project_starved = if is_trusted_release {
                false
            } else if is_base_check {
                project_base_check_blocked_at
                    .get(&req.project_id)
                    .is_some_and(|&p| p < entry_key)
            } else {
                project_blocked_at
                    .get(&req.project_id)
                    .is_some_and(|&p| p < entry_key)
            };

            let group_starved = req_group
                .and_then(|g| group_blocked_at.get(g))
                .is_some_and(|&p| p < entry_key);

            let starved_by_higher_priority =
                (!req.maintenance_barrier && total_ram_blocked_at.is_some_and(|p| p < entry_key))
                    || group_starved
                    || (is_linux && linux_blocked_at.is_some_and(|p| p < entry_key))
                    || (is_macos && macos_blocked_at.is_some_and(|p| p < entry_key))
                    || (is_trusted_release
                        && trusted_release_blocked_at.is_some_and(|p| p < entry_key))
                    || (effective_slot == Some(CliSlotKind::Agy)
                        && agy_blocked_at.is_some_and(|p| p < entry_key))
                    || (effective_slot == Some(CliSlotKind::Claude)
                        && claude_blocked_at.is_some_and(|p| p < entry_key))
                    || (effective_slot == Some(CliSlotKind::Codex)
                        && codex_blocked_at.is_some_and(|p| p < entry_key))
                    || project_starved;

            if starved_by_higher_priority {
                remaining.push(entry);
                continue;
            }

            // Probe admission of this single entry through `self.admission` so every RAM,
            // capacity-group, CLI-slot, fallback, and project invariant stays single-sourced.
            self.admission.enqueue(entry.request.clone());
            let mut single_granted = if self.use_resource_group_admission {
                self.admission.admit_ready_at(self.draining, now_ms)
            } else {
                self.admission.admit_ready_at_legacy(self.draining, now_ms)
            };

            if let Some(lease) = single_granted.pop() {
                granted.push(lease);
            } else {
                self.admission.cancel_waiter(entry.request.run_id);
                match self.classify_stage_block_reason(req, effective_slot) {
                    StageBlockReason::LinuxPool => {
                        linux_blocked_at.get_or_insert(entry_key);
                        group_blocked_at
                            .entry("studio-linux".to_string())
                            .or_insert(entry_key);
                    }
                    StageBlockReason::TotalRam => {
                        total_ram_blocked_at.get_or_insert(entry_key);
                        if is_trusted_release {
                            trusted_release_blocked_at.get_or_insert(entry_key);
                        } else if is_linux {
                            linux_blocked_at.get_or_insert(entry_key);
                        } else if is_macos {
                            macos_blocked_at.get_or_insert(entry_key);
                        }
                        if let Some(g) = req_group {
                            group_blocked_at.entry(g.to_string()).or_insert(entry_key);
                        }
                    }
                    StageBlockReason::CapacityGroup(group_id) => {
                        if group_id == "studio-linux" {
                            linux_blocked_at.get_or_insert(entry_key);
                        } else if is_macos {
                            macos_blocked_at.get_or_insert(entry_key);
                        }
                        group_blocked_at.entry(group_id).or_insert(entry_key);
                    }
                    StageBlockReason::MacosPool => {
                        macos_blocked_at.get_or_insert(entry_key);
                        if let Some(g) = req_group {
                            group_blocked_at.entry(g.to_string()).or_insert(entry_key);
                        }
                    }
                    StageBlockReason::TrustedMacosReleasePool => {
                        trusted_release_blocked_at.get_or_insert(entry_key);
                    }
                    StageBlockReason::AgyCap => {
                        agy_blocked_at.get_or_insert(entry_key);
                    }
                    StageBlockReason::ClaudeCap => {
                        claude_blocked_at.get_or_insert(entry_key);
                    }
                    StageBlockReason::CodexCap => {
                        codex_blocked_at.get_or_insert(entry_key);
                    }
                    StageBlockReason::ProjectCap => {
                        project_blocked_at
                            .entry(req.project_id.clone())
                            .or_insert(entry_key);
                    }
                    StageBlockReason::ProjectBaseCheckCap => {
                        project_base_check_blocked_at
                            .entry(req.project_id.clone())
                            .or_insert(entry_key);
                    }
                    StageBlockReason::MaintenanceBarrier => {}
                }
                remaining.push(entry);
            }
        }

        self.stage_wait_queue = remaining;
        granted
    }

    fn admit_pending(&mut self, now_ms: u64) {
        self.last_workflow_time_ms = self.last_workflow_time_ms.max(now_ms);
        let granted = if self.use_stage_priority {
            self.admit_stage_prioritized(self.last_workflow_time_ms)
        } else if self.use_resource_group_admission {
            self.admission
                .admit_ready_at(self.draining, self.last_workflow_time_ms)
        } else {
            self.admission
                .admit_ready_at_legacy(self.draining, self.last_workflow_time_ms)
        };
        for lease in granted {
            self.legacy_queue_mirror
                .retain(|(_, r)| r.run_id != lease.run_id);
            let owner_workflow_id = self.grant_targets.get(&lease.run_id).cloned();
            let active = ActiveLease::from_granted(&lease, owner_workflow_id);
            self.active_leases.insert(lease.run_id, active);
            self.total_acquired = self.total_acquired.saturating_add(1);
            if !self.external_poll_leases.contains(&lease.run_id) {
                self.pending_grants.push(lease.run_id);
            }
        }
    }

    fn build_status(&self, now_ms: u64) -> CoordinatorStatus {
        let queued_run_ids = if self.use_stage_priority {
            self.stage_wait_queue
                .iter()
                .map(|e| e.request.run_id)
                .collect()
        } else {
            self.admission.queued_run_ids()
        };
        CoordinatorStatus {
            draining: self.draining,
            drain_generation: self.drain_generation,
            active_leases: self.active_leases.clone(),
            total_acquired: self.total_acquired,
            total_released: self.total_released,
            queued_run_ids,
            used_linux_gib: self.admission.used_linux_gib(),
            used_macos_gib: self.admission.used_macos_gib(),
            used_agy_slots: self.admission.used_agy_slots(),
            used_claude_slots: self.admission.used_claude_slots(),
            used_codex_slots: self.admission.used_codex_slots(),
            active_cli_fallbacks: self.admission.active_cli_fallbacks(now_ms),
            paused_projects: self.admission.paused_projects().clone(),
        }
    }
}

#[workflow_methods]
impl CapacityCoordinatorWorkflow {
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        input: CoordinatorInput,
    ) -> WorkflowResult<CoordinatorStatus> {
        let init_now_ms = system_time_to_ms(ctx.workflow_time());
        let use_rg = ctx.patched(P4C_RESOURCE_GROUP_ADMISSION_PATCH);
        let use_stage_priority = ctx.patched(COORDINATOR_STAGE_PRIORITY_PATCH);
        ctx.state_mut(|s| {
            s.use_resource_group_admission = s.use_resource_group_admission || use_rg;
            if use_stage_priority {
                s.activate_stage_priority_from_legacy();
            }
            if !(use_rg && s.budget_updated_by_signal) {
                s.admission.update_budget(input.budget);
            }
            s.initialized = true;
            for req in std::mem::take(&mut s.pending_init_enqueue_leases) {
                s.enqueue_request(req, None);
            }
            s.admit_pending(init_now_ms);
        });
        let ttl = Duration::from_secs(input.timing.drain_lease_ttl_secs.max(1));

        loop {
            // Deliver any newly granted leases to waiting `run/<ulid>` workflows.
            // On replay of M2 histories (which never used `request_lease`), `pending_grants`
            // is always empty so zero extra Temporal commands are issued.
            let pending = ctx.state_mut(|s| std::mem::take(&mut s.pending_grants));
            for run_id in pending {
                // Skip if the lease was already released/cancelled before dispatch.
                let active_grant = ctx.state(|s| {
                    s.active_leases
                        .get(&run_id)
                        .map(|lease| (lease.cli_slot, s.admission.requested_cli_slot(run_id)))
                });
                let Some((granted_slot, requested_slot)) = active_grant else {
                    continue;
                };
                let target_workflow_id = ctx
                    .state(|s| s.grant_targets.get(&run_id).cloned())
                    .unwrap_or_else(|| run_id.workflow_id());
                let signal_res = if granted_slot != requested_slot {
                    ctx.external_workflow(target_workflow_id, None)
                        .signal(
                            RunWorkflow::lease_granted_with_slot,
                            LeaseGrantNotice {
                                run_id,
                                cli_slot: granted_slot,
                            },
                            SignalWorkflowOptions::default(),
                        )
                        .await
                } else {
                    ctx.external_workflow(target_workflow_id, None)
                        .signal(
                            RunWorkflow::lease_granted,
                            run_id,
                            SignalWorkflowOptions::default(),
                        )
                        .await
                };
                if signal_res.is_err() {
                    // Target workflow already completed/cancelled before receiving the grant:
                    // immediately reclaim its lease and admit the next queued waiter.
                    let now_ms = system_time_to_ms(ctx.workflow_time());
                    ctx.state_mut(|s| {
                        s.admission.release(run_id);
                        s.grant_targets.remove(&run_id);
                        if s.active_leases.remove(&run_id).is_some() {
                            s.total_released = s.total_released.saturating_add(1);
                        }
                        s.admit_pending(now_ms);
                    });
                }
            }

            let (is_draining, gen_id, stop, has_pending) = ctx.state(|s| {
                (
                    s.draining,
                    s.drain_generation,
                    s.shutdown_requested,
                    !s.pending_grants.is_empty(),
                )
            });
            if has_pending {
                continue;
            }
            if stop {
                break;
            }

            if is_draining {
                let outcome = race_biased(
                    ctx.wait_condition(|s| {
                        !s.draining || s.drain_generation != gen_id || s.shutdown_requested
                    }),
                    ctx.timer(ttl),
                )
                .await;

                if matches!(outcome, RaceOutcome::Second(_)) {
                    let now_ms = system_time_to_ms(ctx.workflow_time());
                    ctx.state_mut(|s| {
                        if s.draining && s.drain_generation == gen_id {
                            s.draining = false;
                            s.admit_pending(now_ms);
                        }
                    });
                }
            } else {
                ctx.wait_condition(|s| {
                    s.draining || s.shutdown_requested || !s.pending_grants.is_empty()
                })
                .await?;
            }
        }

        let end_now_ms = system_time_to_ms(ctx.workflow_time());
        Ok(ctx.state(|s| s.build_status(end_now_ms)))
    }

    /// Enter or exit phased drain mode. Entering drain increments `drain_generation`
    /// and starts/resets the `45m` (configurable) auto-expiry TTL timer.
    #[signal(name = "set_draining")]
    pub fn set_draining(&mut self, ctx: &mut SyncWorkflowContext<Self>, draining: bool) {
        self.draining = draining;
        if draining {
            self.drain_generation = self.drain_generation.saturating_add(1);
        } else {
            self.admit_pending(system_time_to_ms(ctx.workflow_time()));
        }
    }

    /// Pause or resume lease admission for a single `project_id`. Queued waiters for a paused
    /// project remain safely parked in priority order without starving other projects, and are
    /// admitted immediately when `paused == false`.
    #[signal(name = "set_project_paused")]
    pub fn set_project_paused(
        &mut self,
        ctx: &mut SyncWorkflowContext<Self>,
        req: SetProjectPausedRequest,
    ) {
        self.admission.set_project_paused(req.project_id, req.paused);
        if !req.paused {
            self.admit_pending(system_time_to_ms(ctx.workflow_time()));
        }
    }

    /// Enqueue a budgeted priority lease request (`P1 > P2 > P3 > P4`, or stage-prioritized
    /// under `coordinator-stage-priority-v1`). Once admitted, the coordinator signals
    /// `RunWorkflow::lease_granted` (or `lease_granted_with_slot` when redirected onto a
    /// fallback CLI slot) to `run/<ulid>`.
    #[signal(name = "request_lease")]
    pub fn request_lease(&mut self, ctx: &mut SyncWorkflowContext<Self>, req: StagedLeaseRequest) {
        self.external_poll_leases.remove(&req.lease.run_id);
        self.enqueue_request(req.lease, req.stage);
        self.admit_pending(system_time_to_ms(ctx.workflow_time()));
    }

    /// Enqueue a budgeted priority lease request (`P1 > P2 > P3 > P4`) for an external
    /// non-workflow caller (such as an onboarding dry-run) that polls
    /// `CoordinatorStatus.active_leases.contains_key(&run_id)` instead of awaiting a
    /// `lease_granted` workflow signal.
    ///
    /// Strictly traverses the same priority admission queue as every `RunWorkflow` (never
    /// bypassing higher-priority queued P1 requests like raw `acquire_lease`). Release or cancel
    /// queued entries via `release_lease(run_id)`.
    #[signal(name = "enqueue_lease")]
    pub fn enqueue_lease(&mut self, ctx: &mut SyncWorkflowContext<Self>, req: LeaseRequest) {
        self.external_poll_leases.insert(req.run_id);
        if let Some(ref owner) = req.workitem_id
            && !owner.trim().is_empty()
        {
            self.grant_targets.insert(req.run_id, owner.clone());
        }
        if self.initialized {
            self.enqueue_request(req, None);
            self.admit_pending(system_time_to_ms(ctx.workflow_time()));
        } else {
            self.pending_init_enqueue_leases
                .retain(|existing| existing.run_id != req.run_id);
            self.pending_init_enqueue_leases.push(req);
        }
    }

    /// Enqueue a budgeted priority lease request on behalf of a non-`RunWorkflow` workflow
    /// (such as `ReleaseStagingWorkflow`), delivering `lease_granted` to `req.target_workflow_id`.
    #[signal(name = "request_workflow_lease")]
    pub fn request_workflow_lease(
        &mut self,
        ctx: &mut SyncWorkflowContext<Self>,
        req: WorkflowLeaseRequest,
    ) {
        self.external_poll_leases.remove(&req.lease.run_id);
        if !req.target_workflow_id.trim().is_empty() {
            self.grant_targets
                .insert(req.lease.run_id, req.target_workflow_id);
        }
        self.enqueue_request(req.lease, None);
        self.admit_pending(system_time_to_ms(ctx.workflow_time()));
    }

    /// Cancel a queued lease request or release an already-granted lease for `run_id`.
    #[signal(name = "cancel_lease_request")]
    pub fn cancel_lease_request(&mut self, ctx: &mut SyncWorkflowContext<Self>, run_id: RunId) {
        self.pending_init_enqueue_leases
            .retain(|existing| existing.run_id != run_id);
        self.stage_wait_queue
            .retain(|entry| entry.request.run_id != run_id);
        self.legacy_queue_mirror
            .retain(|(_, existing)| existing.run_id != run_id);
        self.admission.cancel_waiter(run_id);
        self.grant_targets.remove(&run_id);
        self.external_poll_leases.remove(&run_id);
        if self.active_leases.remove(&run_id).is_some() {
            self.total_released = self.total_released.saturating_add(1);
        }
        self.pending_grants.retain(|id| *id != run_id);
        self.admit_pending(system_time_to_ms(ctx.workflow_time()));
    }

    /// Update the live capacity budget (e.g., after `host.toml` `[[capacity_groups]]` or
    /// `macos_slots` changes) and immediately admit any newly unblocked queued Runs.
    #[signal(name = "update_budget")]
    pub fn update_budget(&mut self, ctx: &mut SyncWorkflowContext<Self>, budget: CapacityBudget) {
        if !budget.capacity_groups.is_empty() {
            self.use_resource_group_admission = true;
        }
        self.budget_updated_by_signal = true;
        self.admission.update_budget(budget);
        self.admit_pending(system_time_to_ms(ctx.workflow_time()));
    }

    /// Swap the accounted CLI slot for an active (or queued) Run when provider fallback
    /// switches execution from `agy` to `claude` (or vice versa), immediately updating
    /// `used_agy_slots` / `used_claude_slots` and admitting newly-unblocked waiters (`#74`).
    #[signal(name = "swap_cli_slot")]
    pub fn swap_cli_slot(
        &mut self,
        ctx: &mut SyncWorkflowContext<Self>,
        req: SwapCliSlotRequest,
    ) {
        let now_ms = system_time_to_ms(ctx.workflow_time());
        let mut prev = self.admission.swap_cli_slot(req.run_id, req.new_cli_slot);
        if prev.is_none()
            && let Some(entry) = self
                .stage_wait_queue
                .iter_mut()
                .find(|e| e.request.run_id == req.run_id)
        {
            let old = entry.request.cli_slot;
            entry.request.cli_slot = Some(req.new_cli_slot);
            prev = Some(old);
        }
        if let Some((_, mirrored)) = self
            .legacy_queue_mirror
            .iter_mut()
            .find(|(_, r)| r.run_id == req.run_id)
        {
            mirrored.cli_slot = Some(req.new_cli_slot);
        }
        if let Some(active) = self.active_leases.get_mut(&req.run_id) {
            active.cli_slot = Some(req.new_cli_slot);
        }
        if let Some(Some(old_slot)) = prev
            && old_slot != req.new_cli_slot
        {
            match req.fallback_ttl_ms {
                Some(0) => {}
                Some(ttl_ms) => {
                    self.admission.set_cli_fallback(
                        old_slot,
                        req.new_cli_slot,
                        Some(now_ms.saturating_add(ttl_ms)),
                    );
                }
                None => {
                    self.admission.set_cli_fallback(
                        old_slot,
                        req.new_cli_slot,
                        Some(now_ms.saturating_add(DEFAULT_CLI_FALLBACK_TTL_MS)),
                    );
                }
            }
        }
        self.admit_pending(now_ms);
    }

    /// Explicitly set or clear a provider CLI fallback routing override (`#74`).
    #[signal(name = "set_cli_fallback")]
    pub fn set_cli_fallback(
        &mut self,
        ctx: &mut SyncWorkflowContext<Self>,
        req: SetCliFallbackRequest,
    ) {
        let now_ms = system_time_to_ms(ctx.workflow_time());
        match req.fallback_slot {
            Some(target) => {
                self.admission
                    .set_cli_fallback(req.preferred_slot, target, req.expires_at_ms);
            }
            None => {
                self.admission.clear_cli_fallback(req.preferred_slot);
            }
        }
        self.admit_pending(now_ms);
    }

    /// Record an active Runner capacity lease directly for `lease.run_id`
    /// (retained for M2 replay compatibility and `RunTaskKind::RunnerStep`).
    #[signal(name = "acquire_lease")]
    pub fn acquire_lease(&mut self, _ctx: &mut SyncWorkflowContext<Self>, lease: ActiveLease) {
        let owner_workflow_id = lease.owner_workflow_id.clone();
        let granted = lease.to_granted();
        let active = ActiveLease::from_granted(&granted, owner_workflow_id);
        self.stage_wait_queue
            .retain(|entry| entry.request.run_id != lease.run_id);
        self.legacy_queue_mirror
            .retain(|(_, existing)| existing.run_id != lease.run_id);
        self.admission.insert_active_direct(granted);
        self.active_leases.insert(lease.run_id, active);
        self.total_acquired = self.total_acquired.saturating_add(1);
    }

    /// Release an active Runner capacity lease (or remove a queued request) for `run_id` and admit queued waiters.
    #[signal(name = "release_lease")]
    pub fn release_lease(&mut self, ctx: &mut SyncWorkflowContext<Self>, run_id: RunId) {
        self.pending_init_enqueue_leases
            .retain(|existing| existing.run_id != run_id);
        self.stage_wait_queue
            .retain(|entry| entry.request.run_id != run_id);
        self.legacy_queue_mirror
            .retain(|(_, existing)| existing.run_id != run_id);
        self.admission.release(run_id);
        self.grant_targets.remove(&run_id);
        self.external_poll_leases.remove(&run_id);
        self.pending_grants.retain(|id| *id != run_id);
        if self.active_leases.remove(&run_id).is_some() {
            self.total_released = self.total_released.saturating_add(1);
        }
        self.admit_pending(system_time_to_ms(ctx.workflow_time()));
    }

    /// Release an active Agent Run lease and update provider fallback routing based on the
    /// CLI harness that actually executed (`#74`).
    #[signal(name = "release_agent_lease")]
    pub fn release_agent_lease(
        &mut self,
        ctx: &mut SyncWorkflowContext<Self>,
        req: ReleaseAgentLeaseRequest,
    ) {
        let now_ms = system_time_to_ms(ctx.workflow_time());
        self.stage_wait_queue
            .retain(|entry| entry.request.run_id != req.run_id);
        self.legacy_queue_mirror
            .retain(|(_, existing)| existing.run_id != req.run_id);
        self.admission.release(req.run_id);
        self.grant_targets.remove(&req.run_id);
        self.external_poll_leases.remove(&req.run_id);
        self.pending_grants.retain(|id| *id != req.run_id);
        if self.active_leases.remove(&req.run_id).is_some() {
            self.total_released = self.total_released.saturating_add(1);
        }
        if let Some(actual_slot) = req.observed_cli_slot {
            if actual_slot != req.preferred_cli_slot {
                self.admission.set_cli_fallback(
                    req.preferred_cli_slot,
                    actual_slot,
                    Some(now_ms.saturating_add(DEFAULT_CLI_FALLBACK_TTL_MS)),
                );
            } else if req.fallback_cli_slot.is_some() {
                self.admission.clear_cli_fallback(req.preferred_cli_slot);
            }
        }
        self.admit_pending(now_ms);
    }

    /// Cleanly terminate the coordinator workflow (used in deterministic tests).
    #[signal(name = "shutdown")]
    pub fn shutdown(&mut self, _ctx: &mut SyncWorkflowContext<Self>) {
        self.shutdown_requested = true;
    }

    /// Inspect current draining flag, drain generation, active Runner leases, and queue state.
    #[query(name = "status")]
    pub fn status(&self, _ctx: &WorkflowContextView) -> CoordinatorStatus {
        self.build_status(self.last_workflow_time_ms)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_agent_req(
        seq: u128,
        cli_slot: Option<CliSlotKind>,
        priority: LeasePriority,
        pool: RunnerPool,
        project_id: &str,
        workitem_id: &str,
    ) -> LeaseRequest {
        LeaseRequest {
            run_id: RunId::from_parts(1_767_000_000_000 + seq as u64, seq),
            pool,
            cli_slot,
            fallback_cli_slot: None,
            workitem_id: Some(workitem_id.into()),
            project_id: project_id.into(),
            max_project_workitems: 10,
            priority,
            maintenance_barrier: false,
            trusted_macos_release: false,
            capacity_group: None,
            memory_mib: None,
        }
    }

    #[test]
    fn stage_priority_table_matches_pipeline_order() {
        assert_eq!(stage_priority(Some("judgement_call_arbiter")), 5);
        assert_eq!(stage_priority(Some("post_squash_verify")), 5);
        assert_eq!(stage_priority(Some("merge_prep")), 5);
        assert_eq!(stage_priority(Some("simplify")), 5);
        assert_eq!(stage_priority(Some("optimize")), 5);

        assert_eq!(stage_priority(Some("review")), 4);
        assert_eq!(stage_priority(Some("automated_review")), 4);
        assert_eq!(stage_priority(Some("adversarial_verify")), 4);
        assert_eq!(stage_priority(Some("adversarial_stage1")), 4);

        assert_eq!(stage_priority(Some("rework")), 3);
        assert_eq!(stage_priority(Some("design_step_back")), 3);

        assert_eq!(stage_priority(Some("check")), 2);
        assert_eq!(stage_priority(Some("implement")), 1);

        assert_eq!(stage_priority(Some("decompose")), 0);
        assert_eq!(stage_priority(Some("explore")), 0);
        assert_eq!(stage_priority(Some("wayfinder")), 0);
        assert_eq!(stage_priority(None), 0);
    }

    #[test]
    fn staged_lease_request_json_is_wire_compatible_with_legacy_lease_request() {
        let req = mk_agent_req(
            1,
            Some(CliSlotKind::Agy),
            LeasePriority::P2,
            RunnerPool::LinuxStandard,
            "proj-blood",
            "workitem/o/r/issue/14",
        );
        let conv = temporalio_common::data_converters::PayloadConverter::serde_json();
        let legacy_raw = temporalio_common::data_converters::RawValue::from_value(&req, &conv);
        let unstaged = StagedLeaseRequest::from(req.clone());
        let unstaged_raw =
            temporalio_common::data_converters::RawValue::from_value(&unstaged, &conv);
        assert_eq!(
            unstaged_raw.payloads[0].data, legacy_raw.payloads[0].data,
            "unpatched StagedLeaseRequest(stage=None) must serialize byte-identically to LeaseRequest"
        );

        let decoded_from_legacy: StagedLeaseRequest = legacy_raw.to_value(&conv);
        assert_eq!(decoded_from_legacy.lease, req);
        assert_eq!(decoded_from_legacy.stage, None);

        let staged = StagedLeaseRequest {
            lease: req.clone(),
            stage: Some("automated_review".into()),
        };
        let staged_raw = temporalio_common::data_converters::RawValue::from_value(&staged, &conv);
        let staged_raw_clone =
            temporalio_common::data_converters::RawValue::new(staged_raw.payloads.clone());
        let decoded_staged: StagedLeaseRequest = staged_raw.to_value(&conv);
        assert_eq!(decoded_staged, staged);
        let decoded_legacy: LeaseRequest = staged_raw_clone.to_value(&conv);
        assert_eq!(decoded_legacy, req);
    }

    #[test]
    fn stage_priority_scheduling_preempts_explore_and_implement_with_fifo_within_tier() {
        let mut coord = CapacityCoordinatorWorkflow {
            use_resource_group_admission: true,
            use_stage_priority: true,
            initialized: true,
            ..Default::default()
        };
        coord.admission.update_budget(CapacityBudget {
            max_concurrent_agy: 1,
            ..CapacityBudget::default()
        });

        // Hold the sole `agy` slot with an active run.
        let holder = mk_agent_req(
            1,
            Some(CliSlotKind::Agy),
            LeasePriority::P3,
            RunnerPool::LinuxStandard,
            "proj",
            "wi-0",
        );
        coord.enqueue_request(holder.clone(), Some("implement".into()));
        coord.admit_pending(1_000);
        assert!(coord.active_leases.contains_key(&holder.run_id));

        // Enqueue in reverse-priority order with two requests per tier to verify FIFO tie-break!
        let queued_specs = [
            (2u128, "explore", LeasePriority::P3, "wi-1"),
            (3u128, "decompose", LeasePriority::P3, "wi-2"),
            (4u128, "implement", LeasePriority::P3, "wi-3"),
            (5u128, "implement", LeasePriority::P3, "wi-4"),
            (6u128, "rework", LeasePriority::P2, "wi-5"),
            (7u128, "design_step_back", LeasePriority::P2, "wi-6"),
            (8u128, "automated_review", LeasePriority::P2, "wi-7"),
            (9u128, "adversarial_verify", LeasePriority::P2, "wi-8"),
            (10u128, "judgement_call_arbiter", LeasePriority::P2, "wi-9"),
            (11u128, "merge_prep", LeasePriority::P2, "wi-10"),
        ];
        let mut run_ids = BTreeMap::new();
        for (seq, stage, prio, wi) in queued_specs {
            let req = mk_agent_req(
                seq,
                Some(CliSlotKind::Agy),
                prio,
                RunnerPool::LinuxStandard,
                "proj",
                wi,
            );
            run_ids.insert(seq, req.run_id);
            coord.enqueue_request(req, Some(stage.into()));
            coord.admit_pending(1_000 + seq as u64);
        }

        // Release each granted run one by one and record the exact grant order.
        let mut current = holder.run_id;
        let mut grant_order = Vec::new();
        for step in 0..queued_specs.len() {
            coord.admission.release(current);
            coord.active_leases.remove(&current);
            coord.pending_grants.clear();
            coord.admit_pending(2_000 + step as u64);
            assert_eq!(coord.pending_grants.len(), 1);
            current = coord.pending_grants[0];
            grant_order.push(current);
        }

        let expected: Vec<RunId> = [10, 11, 8, 9, 6, 7, 4, 5, 2, 3]
            .into_iter()
            .map(|s| run_ids[&s])
            .collect();
        assert_eq!(
            grant_order, expected,
            "late stages must preempt early stages while preserving strict FIFO inside every tier"
        );
    }

    #[test]
    fn stage_priority_check_does_not_block_on_agy_cap_and_orders_correctly_under_ram_pressure() {
        // 1. When `agy` is full with a queued `automated_review` (rank 4), a 0-CLI-slot `check`
        //    (rank 2) still admits immediately without being starved by `AgyCap`.
        let mut coord = CapacityCoordinatorWorkflow {
            use_resource_group_admission: true,
            use_stage_priority: true,
            initialized: true,
            ..Default::default()
        };
        coord.admission.update_budget(CapacityBudget {
            max_concurrent_agy: 1,
            linux_pool_gib: 16,
            ..CapacityBudget::default()
        });
        let holder = mk_agent_req(
            1,
            Some(CliSlotKind::Agy),
            LeasePriority::P3,
            RunnerPool::LinuxStandard,
            "proj",
            "wi-1",
        );
        let queued_review = mk_agent_req(
            2,
            Some(CliSlotKind::Agy),
            LeasePriority::P2,
            RunnerPool::LinuxStandard,
            "proj",
            "wi-2",
        );
        let check_req = mk_agent_req(
            3,
            None,
            LeasePriority::P1,
            RunnerPool::LinuxStandard,
            "proj",
            "wi-3",
        );
        coord.enqueue_request(holder.clone(), Some("implement".into()));
        coord.admit_pending(100);
        coord.enqueue_request(queued_review.clone(), Some("automated_review".into()));
        coord.admit_pending(101);
        assert!(!coord.active_leases.contains_key(&queued_review.run_id));

        coord.enqueue_request(check_req.clone(), Some("check".into()));
        coord.admit_pending(102);
        assert!(
            coord.active_leases.contains_key(&check_req.run_id),
            "0-slot check must admit even while automated_review waits on agy cap"
        );

        // 2. Under RAM saturation (8/8 GiB), releasing RAM grants strictly in stage order:
        //    judgement_call_arbiter (5) > review (4) > rework (3) > check (2) > implement (1) > explore (0).
        let mut ram_coord = CapacityCoordinatorWorkflow {
            use_resource_group_admission: true,
            use_stage_priority: true,
            initialized: true,
            ..Default::default()
        };
        ram_coord.admission.update_budget(CapacityBudget {
            linux_pool_gib: 8,
            ..CapacityBudget::default()
        });
        let ram_holder = mk_agent_req(
            10,
            None,
            LeasePriority::P3,
            RunnerPool::LinuxStandard,
            "proj",
            "wi-h",
        );
        ram_coord.enqueue_request(ram_holder.clone(), Some("implement".into()));
        ram_coord.admit_pending(100);

        let stages = [
            (11u128, "explore", LeasePriority::P3, Some(CliSlotKind::Agy)),
            (12u128, "implement", LeasePriority::P3, Some(CliSlotKind::Agy)),
            (13u128, "check", LeasePriority::P1, None),
            (14u128, "rework", LeasePriority::P2, Some(CliSlotKind::Claude)),
            (15u128, "automated_review", LeasePriority::P2, Some(CliSlotKind::Agy)),
            (16u128, "judgement_call_arbiter", LeasePriority::P2, Some(CliSlotKind::Codex)),
        ];
        let mut ids = BTreeMap::new();
        for (seq, stg, prio, slot) in stages {
            let r = mk_agent_req(
                seq,
                slot,
                prio,
                RunnerPool::LinuxStandard,
                "proj",
                &format!("wi-{seq}"),
            );
            ids.insert(seq, r.run_id);
            ram_coord.enqueue_request(r, Some(stg.into()));
            ram_coord.admit_pending(100 + seq as u64);
        }

        let mut cur = ram_holder.run_id;
        let mut order = Vec::new();
        for i in 0..stages.len() {
            ram_coord.admission.release(cur);
            ram_coord.active_leases.remove(&cur);
            ram_coord.pending_grants.clear();
            ram_coord.admit_pending(500 + i as u64);
            assert_eq!(ram_coord.pending_grants.len(), 1);
            cur = ram_coord.pending_grants[0];
            order.push(cur);
        }
        let expected: Vec<RunId> = [16, 15, 14, 13, 12, 11].into_iter().map(|s| ids[&s]).collect();
        assert_eq!(order, expected);
    }

    #[test]
    fn legacy_pre_patch_coordinator_migrates_queued_waiters_on_first_staged_request() {
        let mut coord = CapacityCoordinatorWorkflow {
            use_resource_group_admission: true,
            use_stage_priority: false,
            initialized: true,
            ..Default::default()
        };
        coord.admission.update_budget(CapacityBudget {
            max_concurrent_agy: 1,
            ..CapacityBudget::default()
        });

        let holder = mk_agent_req(
            1,
            Some(CliSlotKind::Agy),
            LeasePriority::P3,
            RunnerPool::LinuxStandard,
            "proj",
            "wi-1",
        );
        let legacy_impl = mk_agent_req(
            2,
            Some(CliSlotKind::Agy),
            LeasePriority::P3,
            RunnerPool::LinuxStandard,
            "proj",
            "wi-2",
        );
        coord.enqueue_request(holder.clone(), None);
        coord.admit_pending(100);
        coord.enqueue_request(legacy_impl.clone(), None);
        coord.admit_pending(101);
        assert!(!coord.use_stage_priority);
        assert_eq!(coord.admission.queued_run_ids(), vec![legacy_impl.run_id]);

        // First staged request arrives on live singleton -> activates stage priority & migrates legacy waiter.
        let staged_review = mk_agent_req(
            3,
            Some(CliSlotKind::Agy),
            LeasePriority::P2,
            RunnerPool::LinuxStandard,
            "proj",
            "wi-3",
        );
        coord.enqueue_request(staged_review.clone(), Some("automated_review".into()));
        coord.admit_pending(102);
        assert!(coord.use_stage_priority);
        assert_eq!(
            coord.build_status(102).queued_run_ids,
            vec![staged_review.run_id, legacy_impl.run_id]
        );

        // Releasing holder grants staged_review first, then legacy_impl second (none lost).
        coord.admission.release(holder.run_id);
        coord.active_leases.remove(&holder.run_id);
        coord.pending_grants.clear();
        coord.admit_pending(103);
        assert_eq!(coord.pending_grants, vec![staged_review.run_id]);

        coord.admission.release(staged_review.run_id);
        coord.active_leases.remove(&staged_review.run_id);
        coord.pending_grants.clear();
        coord.admit_pending(104);
        assert_eq!(coord.pending_grants, vec![legacy_impl.run_id]);
    }
}
