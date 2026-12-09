//! Golden-verified `AutoUpgrade` workflow demonstrating `ctx.patched(...)` evolution.

use std::time::Duration;

use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::{
    ActivityOptions, SyncWorkflowContext, WorkflowContext, WorkflowContextView, WorkflowResult,
};

use crate::activities::RunnerActivities;

/// Workflow whose v1 -> v2 patched cutover history is checked in at
/// `testdata/histories/upgrade-workflow-v1-to-v2-patched.json`.
#[workflow]
#[derive(Default)]
pub struct UpgradeWorkflow {
    proceeded: bool,
}

#[workflow_methods]
impl UpgradeWorkflow {
    #[run]
    pub async fn run(ctx: &mut WorkflowContext<Self>, input: String) -> WorkflowResult<String> {
        let step1 = ctx
            .execute_activity(
                RunnerActivities::run_step,
                format!("{input}:step-1"),
                ActivityOptions::with_start_to_close_timeout(Duration::from_secs(15))
                    .task_queue("runner-linux")
                    .build(),
            )
            .await?;

        ctx.wait_condition(|s| s.proceeded).await?;

        if ctx.patched("v2-extra-step") {
            let step2 = ctx
                .execute_activity(
                    RunnerActivities::run_step,
                    format!("{input}:step-2-patched"),
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(15))
                        .task_queue("runner-linux")
                        .build(),
                )
                .await?;
            Ok(format!("v2-patched:{step1}+{step2}"))
        } else {
            Ok(format!("v1:{step1}"))
        }
    }

    #[signal]
    pub fn proceed(&mut self, _ctx: &mut SyncWorkflowContext<Self>) {
        self.proceeded = true;
    }

    #[query]
    pub fn is_proceeded(&self, _ctx: &WorkflowContextView) -> bool {
        self.proceeded
    }
}
