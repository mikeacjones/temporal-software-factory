//! Typed Temporal activity contract definitions (`#[activity_definitions]`).
//!
//! `tsf-activities` binds implementations via `#[activity(definition = ...)]`
//! using the marker structs re-exported from this module (ADR-0010).

use temporalio_macros::activity_definitions;

/// Activity contract executed on disposable Runner workers (`runner-linux`, `runner-macos`).
pub struct RunnerActivities;

#[activity_definitions]
impl RunnerActivities {
    /// Execute a single named step on a Runner (exercised by `UpgradeWorkflow`
    /// golden replay and local `WorkflowEnvironment` verification).
    #[activity(name = "run_step")]
    pub fn run_step(input: String) -> String {
        unimplemented!()
    }
}

// Re-export generated private marker structs (`mod runner_activities { pub struct RunStep; }`)
// so `tsf-activities` can enforce compile-time signature equality via `#[activity(definition = ...)]`.
pub use runner_activities::*;
