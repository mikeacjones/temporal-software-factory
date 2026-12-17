//! Scheduled `UpstreamWatch` workflow pipeline stub (`task = "upstream_watch"`,
//! Spec §2.5, ADR-0016). Ticket 2 (`#107`) implements the full zero-token poll ->
//! budget reservation -> read-only `UpstreamAssess` -> durable persist -> idempotent publish loop.

use temporalio_workflow::{WorkflowContext, WorkflowResult};
use tsf_policy::id::RunId;

use crate::scheduled::{
    ScheduledTriggerInput, ScheduledTriggerOutput, ScheduledTriggerWorkflow,
    ScheduledUpstreamWatchInput,
};

/// Execute one scheduled or manually-triggered `UpstreamWatch` tick.
pub async fn execute_scheduled_upstream_watch(
    _ctx: &mut WorkflowContext<ScheduledTriggerWorkflow>,
    run_id: RunId,
    _now_ms: u64,
    _trigger_input: &ScheduledTriggerInput,
    _watch: ScheduledUpstreamWatchInput,
) -> WorkflowResult<ScheduledTriggerOutput> {
    let child_workflow_id = run_id.workflow_id();
    Ok(ScheduledTriggerOutput {
        run_id,
        child_workflow_id,
        succeeded: true,
        detail: Some(
            "upstream_watch workflow stub: live polling and assessment pipeline pending Ticket #107"
                .into(),
        ),
        skipped: true,
        opened_pr_number: None,
        created_issue_numbers: Vec::new(),
        force_human_merge: false,
        fault_code: None,
    })
}
