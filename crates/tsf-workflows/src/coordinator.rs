//! `CapacityCoordinatorWorkflow` (`coordinator/mac-studio`) managing cross-item
//! Runner leases and `SetDraining(bool)` `45m`-TTL lease pause during phased drain
//! (ADR-0003, ADR-0008, Spec §1.2).

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::{
    SyncWorkflowContext, WorkflowContext, WorkflowContextView, WorkflowResult,
};
use tsf_policy::id::RunId;

use crate::WorkflowTimingConfig;

/// Input for starting `CapacityCoordinatorWorkflow` (`coordinator/mac-studio`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoordinatorInput {
    #[serde(default)]
    pub timing: WorkflowTimingConfig,
}

/// A single active Runner capacity lease held by an in-flight `run/<ulid>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveLease {
    pub run_id: RunId,
    pub pool: String,
    #[serde(default)]
    pub workitem_id: Option<String>,
    pub project_id: String,
}

/// Point-in-time query snapshot of `CapacityCoordinatorWorkflow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoordinatorStatus {
    pub draining: bool,
    pub drain_generation: u64,
    pub active_leases: BTreeMap<RunId, ActiveLease>,
    pub total_acquired: u64,
    pub total_released: u64,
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
}

enum RaceOutcome<A, B> {
    First(A),
    Second(B),
}

/// Deterministic, biased future race (always polls `first` before `second`) so
/// `detect_nondeterministic_futures(true)` is strictly satisfied without pulling `futures`.
async fn race_biased<F1: Future, F2: Future>(first: F1, second: F2) -> RaceOutcome<F1::Output, F2::Output> {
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

#[workflow_methods]
impl CapacityCoordinatorWorkflow {
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        input: CoordinatorInput,
    ) -> WorkflowResult<CoordinatorStatus> {
        let ttl = Duration::from_secs(input.timing.drain_lease_ttl_secs.max(1));

        loop {
            let (is_draining, gen_id, stop) = ctx.state(|s| {
                (s.draining, s.drain_generation, s.shutdown_requested)
            });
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
                        }
                    });
                }
            } else {
                ctx.wait_condition(|s| s.draining || s.shutdown_requested)
                    .await?;
            }
        }

        Ok(ctx.state(|s| CoordinatorStatus {
            draining: s.draining,
            drain_generation: s.drain_generation,
            active_leases: s.active_leases.clone(),
            total_acquired: s.total_acquired,
            total_released: s.total_released,
        }))
    }

    /// Enter or exit phased drain mode. Entering drain increments `drain_generation`
    /// and starts/resets the `45m` (configurable) auto-expiry TTL timer.
    #[signal(name = "set_draining")]
    pub fn set_draining(&mut self, _ctx: &mut SyncWorkflowContext<Self>, draining: bool) {
        self.draining = draining;
        if draining {
            self.drain_generation = self.drain_generation.saturating_add(1);
        }
    }

    /// Record an active Runner capacity lease for `lease.run_id`.
    #[signal(name = "acquire_lease")]
    pub fn acquire_lease(&mut self, _ctx: &mut SyncWorkflowContext<Self>, lease: ActiveLease) {
        self.active_leases.insert(lease.run_id, lease);
        self.total_acquired = self.total_acquired.saturating_add(1);
    }

    /// Release an active Runner capacity lease for `run_id`.
    #[signal(name = "release_lease")]
    pub fn release_lease(&mut self, _ctx: &mut SyncWorkflowContext<Self>, run_id: RunId) {
        if self.active_leases.remove(&run_id).is_some() {
            self.total_released = self.total_released.saturating_add(1);
        }
    }

    /// Cleanly terminate the coordinator workflow (used in deterministic tests).
    #[signal(name = "shutdown")]
    pub fn shutdown(&mut self, _ctx: &mut SyncWorkflowContext<Self>) {
        self.shutdown_requested = true;
    }

    /// Inspect current draining flag, drain generation, and active Runner leases.
    #[query(name = "status")]
    pub fn status(&self, _ctx: &WorkflowContextView) -> CoordinatorStatus {
        CoordinatorStatus {
            draining: self.draining,
            drain_generation: self.drain_generation,
            active_leases: self.active_leases.clone(),
            total_acquired: self.total_acquired,
            total_released: self.total_released,
        }
    }
}
