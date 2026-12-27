//! `CapacityCoordinatorWorkflow` (`coordinator/mac-studio`) managing the `128 GiB`
//! Unified Memory budget, per-CLI and per-Project concurrency caps, `P1 > P2 > P3 > P4`
//! priority admission queue, and `SetDraining(bool)` `45m`-TTL lease pause during phased
//! drain (ADR-0003, ADR-0005, ADR-0008, Spec §1.2).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::{
    SignalWorkflowOptions, SyncWorkflowContext, WorkflowContext, WorkflowContextView,
    WorkflowResult,
};
use tsf_policy::capacity::{
    CapacityAdmissionState, CapacityBudget, CliSlotKind, DEFAULT_CLI_FALLBACK_TTL_MS, GrantedLease,
    LeasePriority, LeaseRequest, parse_runner_pool_name, pool_ram_gib, runner_pool_as_str,
};
use tsf_policy::id::RunId;

use crate::WorkflowTimingConfig;
use crate::run::{LeaseGrantNotice, RunWorkflow};
use crate::select::{RaceOutcome, race_biased};

/// Temporal patch ID activating Phase 4C unified 128 GiB / 96 GiB resource-group admission
/// inside `CapacityCoordinatorWorkflow` while keeping pre-Phase-4 coordinator histories
/// 100% replay-safe on legacy pool admission (Spec §3.1, ADR-0021).
pub const P4C_RESOURCE_GROUP_ADMISSION_PATCH: &str = "p4c_resource_group_admission_v1";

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
    fn admit_pending(&mut self, now_ms: u64) {
        self.last_workflow_time_ms = self.last_workflow_time_ms.max(now_ms);
        let granted = if self.use_resource_group_admission {
            self.admission
                .admit_ready_at(self.draining, self.last_workflow_time_ms)
        } else {
            self.admission
                .admit_ready_at_legacy(self.draining, self.last_workflow_time_ms)
        };
        for lease in granted {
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
        CoordinatorStatus {
            draining: self.draining,
            drain_generation: self.drain_generation,
            active_leases: self.active_leases.clone(),
            total_acquired: self.total_acquired,
            total_released: self.total_released,
            queued_run_ids: self.admission.queued_run_ids(),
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
        ctx.state_mut(|s| {
            s.use_resource_group_admission = s.use_resource_group_admission || use_rg;
            if !(use_rg && s.budget_updated_by_signal) {
                s.admission.update_budget(input.budget);
            }
            s.initialized = true;
            for req in std::mem::take(&mut s.pending_init_enqueue_leases) {
                s.admission.enqueue(req);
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

    /// Enqueue a budgeted priority lease request (`P1 > P2 > P3 > P4`). Once admitted,
    /// the coordinator signals `RunWorkflow::lease_granted` (or `lease_granted_with_slot`
    /// when redirected onto a fallback CLI slot) to `run/<ulid>`.
    #[signal(name = "request_lease")]
    pub fn request_lease(&mut self, ctx: &mut SyncWorkflowContext<Self>, req: LeaseRequest) {
        self.external_poll_leases.remove(&req.run_id);
        self.admission.enqueue(req);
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
            self.admission.enqueue(req);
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
        self.admission.enqueue(req.lease);
        self.admit_pending(system_time_to_ms(ctx.workflow_time()));
    }

    /// Cancel a queued lease request or release an already-granted lease for `run_id`.
    #[signal(name = "cancel_lease_request")]
    pub fn cancel_lease_request(&mut self, ctx: &mut SyncWorkflowContext<Self>, run_id: RunId) {
        self.pending_init_enqueue_leases
            .retain(|existing| existing.run_id != run_id);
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
        let prev = self.admission.swap_cli_slot(req.run_id, req.new_cli_slot);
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
        self.admission.insert_active_direct(granted);
        self.active_leases.insert(lease.run_id, active);
        self.total_acquired = self.total_acquired.saturating_add(1);
    }

    /// Release an active Runner capacity lease (or remove a queued request) for `run_id` and admit queued waiters.
    #[signal(name = "release_lease")]
    pub fn release_lease(&mut self, ctx: &mut SyncWorkflowContext<Self>, run_id: RunId) {
        self.pending_init_enqueue_leases
            .retain(|existing| existing.run_id != run_id);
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
