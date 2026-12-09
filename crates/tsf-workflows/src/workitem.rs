//! Kind-polymorphic parent `WorkItemWorkflow` (`workitem/<owner>/<repo>/issue/<n>`
//! and `workitem/<owner>/<repo>/pr/<m>`) providing a stable `signal_with_start`
//! target and trigger mailbox seam for `tsf ingress` (ADR-0003, Spec §1.2).

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::{
    SyncWorkflowContext, WorkflowContext, WorkflowContextView, WorkflowResult,
};
use tsf_policy::workitem::WorkItemKind;

use crate::WorkflowTimingConfig;

/// Canonical Workflow ID for an issue-backed Work item (`workitem/<owner>/<repo>/issue/<n>`).
pub fn workitem_issue_workflow_id(owner: &str, repo: &str, issue_number: u64) -> String {
    format!("workitem/{owner}/{repo}/issue/{issue_number}")
}

/// Canonical Workflow ID for a standalone human PR Work item (`workitem/<owner>/<repo>/pr/<m>`).
pub fn workitem_pr_workflow_id(owner: &str, repo: &str, pr_number: u64) -> String {
    format!("workitem/{owner}/{repo}/pr/{pr_number}")
}

/// Initialization input for `WorkItemWorkflow` (used with `signal_with_start_workflow`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkItemWorkflowInput {
    pub workitem_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub kind: WorkItemKind,
    #[serde(default)]
    pub timing: WorkflowTimingConfig,
}

/// Trigger envelope delivered into `WorkItemWorkflow::on_trigger` by `tsf ingress` or CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkItemSignal {
    pub delivery_id: String,
    pub event_type: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub sender: Option<String>,
    #[serde(default)]
    pub payload_summary: String,
}

/// Queryable snapshot of a `WorkItemWorkflow`'s mailbox and lifecycle status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkItemWorkflowSnapshot {
    pub workitem_id: String,
    pub kind: WorkItemKind,
    pub received_signals: u64,
    pub last_delivery_id: Option<String>,
    pub closed: bool,
}

/// Single-writer parent Work item workflow (`orchestrator` queue, `AutoUpgrade`).
#[workflow]
#[derive(Default)]
pub struct WorkItemWorkflow {
    workitem_id: String,
    kind: Option<WorkItemKind>,
    mailbox: Vec<WorkItemSignal>,
    received_signals: u64,
    last_delivery_id: Option<String>,
    closed: bool,
}

#[workflow_methods]
impl WorkItemWorkflow {
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        input: WorkItemWorkflowInput,
    ) -> WorkflowResult<WorkItemWorkflowSnapshot> {
        let initial_kind = input.kind;
        ctx.state_mut(|s| {
            s.workitem_id = input.workitem_id.clone();
            s.kind = Some(initial_kind);
        });

        loop {
            ctx.wait_condition(|s| !s.mailbox.is_empty() || s.closed)
                .await?;

            let drained = ctx.state_mut(|s| std::mem::take(&mut s.mailbox));
            for sig in drained {
                if sig.action.as_deref() == Some("closed") && sig.event_type == "issues" {
                    ctx.state_mut(|s| s.closed = true);
                }
            }

            if ctx.state(|s| s.closed) {
                break;
            }
        }

        Ok(ctx.state(|s| WorkItemWorkflowSnapshot {
            workitem_id: s.workitem_id.clone(),
            kind: s.kind.unwrap_or(initial_kind),
            received_signals: s.received_signals,
            last_delivery_id: s.last_delivery_id.clone(),
            closed: s.closed,
        }))
    }

    /// Deliver an incoming GitHub webhook or operator Trigger into the Work item mailbox.
    #[signal(name = "on_trigger")]
    pub fn on_trigger(&mut self, _ctx: &mut SyncWorkflowContext<Self>, signal: WorkItemSignal) {
        self.received_signals = self.received_signals.saturating_add(1);
        self.last_delivery_id = Some(signal.delivery_id.clone());
        self.mailbox.push(signal);
    }

    /// Close and complete the Work item workflow cleanly.
    #[signal(name = "close")]
    pub fn close(&mut self, _ctx: &mut SyncWorkflowContext<Self>) {
        self.closed = true;
    }

    /// Query the current Work item workflow snapshot.
    #[query(name = "snapshot")]
    pub fn snapshot(&self, _ctx: &WorkflowContextView) -> WorkItemWorkflowSnapshot {
        WorkItemWorkflowSnapshot {
            workitem_id: self.workitem_id.clone(),
            kind: self.kind.unwrap_or(WorkItemKind::Delivery),
            received_signals: self.received_signals,
            last_delivery_id: self.last_delivery_id.clone(),
            closed: self.closed,
        }
    }
}
