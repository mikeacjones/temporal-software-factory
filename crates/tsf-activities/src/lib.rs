//! Temporal activity implementations bound to `tsf-workflows` activity contracts
//! via `#[activity(definition = ...)]` (ADR-0010).

use std::sync::Arc;

use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};

/// Concrete activity handler implementing `tsf_workflows::activities::RunnerActivities`.
#[derive(Debug, Default, Clone)]
pub struct RunnerActivitiesImpl;

#[activities]
impl RunnerActivitiesImpl {
    #[activity(definition = tsf_workflows::activities::RunStep)]
    pub async fn run_step(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: String,
    ) -> Result<String, ActivityError> {
        let _ = ctx.is_cancelled();
        Ok(format!("ok({input})"))
    }
}
