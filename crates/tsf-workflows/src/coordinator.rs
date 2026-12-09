//! `CapacityCoordinatorWorkflow` (`coordinator/mac-studio`) managing the `128 GiB`
//! Unified Memory budget, per-CLI and per-Project concurrency caps, `P1 > P2 > P3 > P4`
//! priority admission queue, and `SetDraining(bool)` `45m`-TTL lease pause during phased
//! drain (ADR-0003, ADR-0005, ADR-0008, Spec §1.2).

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::{
    SignalWorkflowOptions, SyncWorkflowContext, WorkflowContext, WorkflowContextView,
    WorkflowResult,
};
use tsf_policy::capacity::{
    CapacityAdmissionState, CapacityBudget, CliSlotKind, GrantedLease, LeasePriority, LeaseRequest,
    parse_runner_pool_name, pool_ram_gib, runner_pool_as_str,
};
use tsf_policy::id::RunId;

use crate::WorkflowTimingConfig;
use crate::run::RunWorkflow;

/// Input for starting `CapacityCoordinatorWorkflow` (`coordinator/mac-studio`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoordinatorInput {
    #[serde(default)]
    pub timing: WorkflowTimingConfig,
    #[serde(default)]
    pub budget: CapacityBudget,
}

/// A single active Runner capacity lease held by an in-flight `run/<ulid>`.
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
}

impl ActiveLease {
    fn from_granted(granted: &GrantedLease) -> Self {
        Self {
            run_id: granted.run_id,
            pool: runner_pool_as_str(granted.pool).to_string(),
            workitem_id: granted.workitem_id.clone(),
            project_id: granted.project_id.clone(),
            ram_gib: granted.ram_gib,
            cli_slot: granted.cli_slot,
            priority: granted.priority,
        }
    }

    fn to_granted(&self) -> GrantedLease {
        let pool = parse_runner_pool_name(&self.pool);
        let ram_gib = if self.ram_gib > 0 {
            self.ram_gib
        } else {
            pool_ram_gib(pool)
        };
        GrantedLease {
            run_id: self.run_id,
            pool,
            ram_gib,
            cli_slot: self.cli_slot,
            workitem_id: self.workitem_id.clone(),
            project_id: self.project_id.clone(),
            priority: self.priority,
            maintenance_barrier: false,
        }
    }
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
}

enum RaceOutcome<A, B> {
    First(A),
    Second(B),
}

/// Deterministic, biased future race (always polls `first` before `second`) so
/// `detect_nondeterministic_futures(true)` is strictly satisfied without pulling `futures`.
async fn race_biased<F1: Future, F2: Future>(
    first: F1,
    second: F2,
) -> RaceOutcome<F1::Output, F2::Output> {
    let mut first = pin!(first);
    let mut second = pin!(second);
    poll_fn(|cx| {
        if let Poll::Ready(a) = first.as_mut().poll(cx) {
            return Poll::Ready(RaceOutcome::First(a));
        }
        if let Poll::Ready(b) = second.as_mut().poll(cx) {
            return Poll::Ready(RaceOutcome::Second(b));
        }
        Poll::Pending
    })
    .await
}

impl CapacityCoordinatorWorkflow {
    fn admit_pending(&mut self) {
        let granted = self.admission.admit_ready(self.draining);
        for lease in granted {
            let active = ActiveLease::from_granted(&lease);
            self.active_leases.insert(lease.run_id, active);
            self.total_acquired = self.total_acquired.saturating_add(1);
            self.pending_grants.push(lease.run_id);
        }
    }

    fn build_status(&self) -> CoordinatorStatus {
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
        ctx.state_mut(|s| {
            s.admission.set_budget(input.budget);
            s.admit_pending();
        });
        let ttl = Duration::from_secs(input.timing.drain_lease_ttl_secs.max(1));

        loop {
            // Deliver any newly granted leases to waiting `run/<ulid>` workflows.
            // On replay of M2 histories (which never used `request_lease`), `pending_grants`
            // is always empty so zero extra Temporal commands are issued.
            let pending = ctx.state_mut(|s| std::mem::take(&mut s.pending_grants));
            for run_id in pending {
                // Skip if the lease was already released/cancelled before dispatch.
                let still_active = ctx.state(|s| s.active_leases.contains_key(&run_id));
                if !still_active {
                    continue;
                }
                let signal_res = ctx
                    .external_workflow(run_id.workflow_id(), None)
                    .signal(
                        RunWorkflow::lease_granted,
                        run_id,
                        SignalWorkflowOptions::default(),
                    )
                    .await;
                if signal_res.is_err() {
                    // Target `run/<ulid>` already completed/cancelled before receiving the grant:
                    // immediately reclaim its lease and admit the next queued waiter.
                    ctx.state_mut(|s| {
                        s.admission.release(run_id);
                        if s.active_leases.remove(&run_id).is_some() {
                            s.total_released = s.total_released.saturating_add(1);
                        }
                        s.admit_pending();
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
                    ctx.state_mut(|s| {
                        if s.draining && s.drain_generation == gen_id {
                            s.draining = false;
                            s.admit_pending();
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

        Ok(ctx.state(Self::build_status))
    }

    /// Enter or exit phased drain mode. Entering drain increments `drain_generation`
    /// and starts/resets the `45m` (configurable) auto-expiry TTL timer.
    #[signal(name = "set_draining")]
    pub fn set_draining(&mut self, _ctx: &mut SyncWorkflowContext<Self>, draining: bool) {
        self.draining = draining;
        if draining {
            self.drain_generation = self.drain_generation.saturating_add(1);
        } else {
            self.admit_pending();
        }
    }

    /// Enqueue a budgeted priority lease request (`P1 > P2 > P3 > P4`). Once admitted,
    /// the coordinator signals `RunWorkflow::lease_granted` to `run/<ulid>`.
    #[signal(name = "request_lease")]
    pub fn request_lease(&mut self, _ctx: &mut SyncWorkflowContext<Self>, req: LeaseRequest) {
        self.admission.enqueue(req);
        self.admit_pending();
    }

    /// Cancel a queued lease request or release an already-granted lease for `run_id`.
    #[signal(name = "cancel_lease_request")]
    pub fn cancel_lease_request(&mut self, _ctx: &mut SyncWorkflowContext<Self>, run_id: RunId) {
        self.admission.cancel_waiter(run_id);
        if self.active_leases.remove(&run_id).is_some() {
            self.total_released = self.total_released.saturating_add(1);
        }
        self.pending_grants.retain(|id| *id != run_id);
        self.admit_pending();
    }

    /// Update the live capacity budget (e.g., after `host.toml` `macos_slots` change).
    #[signal(name = "update_budget")]
    pub fn update_budget(&mut self, _ctx: &mut SyncWorkflowContext<Self>, budget: CapacityBudget) {
        self.admission.set_budget(budget);
        self.admit_pending();
    }

    /// Record an active Runner capacity lease directly for `lease.run_id`
    /// (retained for M2 replay compatibility and `RunTaskKind::RunnerStep`).
    #[signal(name = "acquire_lease")]
    pub fn acquire_lease(&mut self, _ctx: &mut SyncWorkflowContext<Self>, lease: ActiveLease) {
        let granted = lease.to_granted();
        let active = ActiveLease::from_granted(&granted);
        self.admission.insert_active_direct(granted);
        self.active_leases.insert(lease.run_id, active);
        self.total_acquired = self.total_acquired.saturating_add(1);
    }

    /// Release an active Runner capacity lease for `run_id` and admit queued waiters.
    #[signal(name = "release_lease")]
    pub fn release_lease(&mut self, _ctx: &mut SyncWorkflowContext<Self>, run_id: RunId) {
        self.admission.release(run_id);
        self.pending_grants.retain(|id| *id != run_id);
        if self.active_leases.remove(&run_id).is_some() {
            self.total_released = self.total_released.saturating_add(1);
        }
        self.admit_pending();
    }

    /// Cleanly terminate the coordinator workflow (used in deterministic tests).
    #[signal(name = "shutdown")]
    pub fn shutdown(&mut self, _ctx: &mut SyncWorkflowContext<Self>) {
        self.shutdown_requested = true;
    }

    /// Inspect current draining flag, drain generation, active Runner leases, and queue state.
    #[query(name = "status")]
    pub fn status(&self, _ctx: &WorkflowContextView) -> CoordinatorStatus {
        self.build_status()
    }
}
