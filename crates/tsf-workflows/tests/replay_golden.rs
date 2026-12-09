use std::path::PathBuf;
use std::time::Duration;

use temporalio_client::WorkflowHistory;
use temporalio_macros::{workflow, workflow_methods};
use temporalio_sdk::workflow_replayer::{WorkflowReplayer, WorkflowReplayerOptions};
use temporalio_workflow::{ActivityOptions, SyncWorkflowContext, WorkflowContext, WorkflowResult};
use tsf_workflows::activities::RunnerActivities;
use tsf_workflows::upgrade::UpgradeWorkflow;

fn golden_upgrade_history_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/histories/upgrade-workflow-v1-to-v2-patched.json")
}

/// Negative-test workflow registered under the same `"UpgradeWorkflow"` wire name
/// that introduces an unpatched command change (replacing `run_step` with a timer
/// and omitting `ctx.patched("v2-extra-step")`).
#[workflow]
#[derive(Default)]
struct UnpatchedUpgradeWorkflow {
    proceeded: bool,
}

#[workflow_methods]
impl UnpatchedUpgradeWorkflow {
    #[run(name = "UpgradeWorkflow")]
    async fn run(ctx: &mut WorkflowContext<Self>, input: String) -> WorkflowResult<String> {
        let r1 = ctx
            .execute_activity(
                RunnerActivities::run_step,
                format!("{input}:step-1"),
                ActivityOptions::with_start_to_close_timeout(Duration::from_secs(15))
                    .task_queue("runner-linux")
                    .build(),
            )
            .await?;

        ctx.wait_condition(|s| s.proceeded).await?;

        // Deliberate unpatched command sequence change: schedules a timer where the
        // golden history recorded a `core_patch` marker + `run_step` activity.
        ctx.timer(Duration::from_secs(5)).await;
        Ok(format!("unpatched:{r1}"))
    }

    #[signal]
    fn proceed(&mut self, _ctx: &mut SyncWorkflowContext<Self>) {
        self.proceeded = true;
    }
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn golden_patched_upgrade_history_replays_cleanly() {
    let bytes = std::fs::read(golden_upgrade_history_path())
        .expect("golden upgrade-workflow-v1-to-v2-patched.json must exist");
    let history = WorkflowHistory::from_json(&bytes).expect("valid snake_case WorkflowHistory");

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<UpgradeWorkflow>()
        .expect("register UpgradeWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");

    replayer
        .replay_workflow(history)
        .await
        .expect("golden patched history must replay without nondeterminism");
}

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
#[tokio::test]
async fn unpatched_branch_change_fails_replay_with_tmprl1100() {
    let bytes = std::fs::read(golden_upgrade_history_path())
        .expect("golden upgrade-workflow-v1-to-v2-patched.json must exist");
    let history = WorkflowHistory::from_json(&bytes).expect("valid snake_case WorkflowHistory");

    let replayer_opts = WorkflowReplayerOptions::new()
        .detect_nondeterministic_futures(true)
        .register_workflow::<UnpatchedUpgradeWorkflow>()
        .expect("register UnpatchedUpgradeWorkflow")
        .build();
    let replayer = WorkflowReplayer::new(replayer_opts).expect("build WorkflowReplayer");

    let err = replayer
        .replay_workflow(history)
        .await
        .expect_err("unpatched command edit must fail replay");
    let msg = err.to_string();
    assert!(
        msg.contains("[TMPRL1100]"),
        "expected [TMPRL1100] nondeterminism error, got: {msg}"
    );
}
