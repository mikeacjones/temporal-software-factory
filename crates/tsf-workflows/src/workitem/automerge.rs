//! Synchronous Rung-3 `autonomous_squash` pull request merge & pre-merge conflict `Rework`
//! wakeup (`capped at 1 conflict-resolution Run per epoch`) for [`WorkItemWorkflow`]
//! (`#52` AC 3, Spec §2.1 #3, §2.1 #4, §2.3).

use std::time::Duration;

use temporalio_workflow::{ActivityOptions, WorkflowContext, WorkflowResult};

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    AutonomousMergeDisposition, ExecuteAutonomousMergeInput, ExecuteAutonomousMergeOutput,
    OrchestratorActivities,
};

use super::review::compute_review_stall_deadline_ms;
use super::{
    PendingAutonomousMerge, PendingCheck, WorkItemWorkflow, WorkItemWorkflowInput,
    allocate_deterministic_run_id, deterministic_workflow_time_ms,
};

async fn execute_autonomous_merge_activity(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: ExecuteAutonomousMergeInput,
) -> WorkflowResult<ExecuteAutonomousMergeOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::execute_autonomous_merge,
        req,
        opts
    )?;
    Ok(res)
}

/// Execute synchronous Rung-3 `autonomous_squash` Draft-to-Ready handoff (`GraphQL
/// markPullRequestReadyForReview` with zero reviewer noise) + `PUT .../pulls/{n}/merge`
/// (`merge_method: "squash"`, `sha: head_sha`) (`#52` AC 3).
pub(crate) async fn run_autonomous_merge_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingAutonomousMerge,
) -> WorkflowResult<()> {
    let should_skip = ctx.state(|s| {
        s.paused
            || s.halted
            || s.closed
            || s.active_head_sha.as_deref() != Some(pending.head_sha.as_str())
    });
    if should_skip {
        return Ok(());
    }

    let run_id = allocate_deterministic_run_id(ctx);
    let (epoch_id, operator_login, force_human_merge, branch_name, base_sha) = ctx.state(|s| {
        (
            s.epoch_id,
            s.operator_login.clone(),
            s.force_human_merge,
            s.branch_name.clone(),
            pending
                .base_sha
                .clone()
                .or_else(|| s.last_base_sha.clone())
                .unwrap_or_default(),
        )
    });

    ctx.state_mut(|s| {
        s.phase_label = "executing_autonomous_merge".into();
        s.stall_deadline_ms = None;
    });

    let out = execute_autonomous_merge_activity(
        ctx,
        ExecuteAutonomousMergeInput {
            run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            pr_number: pending.pr_number,
            issue_number: pending.issue_number,
            head_sha: pending.head_sha.clone(),
            base_sha,
            head_branch_hint: branch_name,
            epoch_id,
            force_human_merge,
            operator_login,
        },
    )
    .await?;

    let now_ms = deterministic_workflow_time_ms(ctx);
    let checks_enabled = input.enable_check_execution || input.coordinator_workflow_id.is_some();

    let dedupe_superseded_check = matches!(
        &out.disposition,
        AutonomousMergeDisposition::SupersededHeadSha { observed_head_sha, .. }
            if !observed_head_sha.is_empty()
                && ctx.state(|s| {
                    s.active_head_sha.as_deref() != Some(observed_head_sha.as_str())
                        && checks_enabled
                        && !s.paused
                        && !s.halted
                })
    ) && ctx.patched("fix-superseded-head-sha-record-last-auto-checked-v1");

    let conflict_rework_budget_v2 = matches!(
        out.disposition,
        AutonomousMergeDisposition::MergeConflict { .. }
    ) && input.enable_rework_execution
        && ctx.patched(super::REWORK_BUDGET_V2_PATCH);

    ctx.state_mut(|s| match out.disposition {
        AutonomousMergeDisposition::Merged {
            merge_commit_sha, ..
        } => {
            s.pr_is_draft = false;
            s.phase_label = "merged".into();
            s.merged_commit_sha = Some(merge_commit_sha);
            s.stall_deadline_ms = None;
        }
        AutonomousMergeDisposition::AlreadyMerged => {
            s.pr_is_draft = false;
            s.phase_label = "merged".into();
            s.stall_deadline_ms = None;
        }
        AutonomousMergeDisposition::MergeConflict { base_sha, .. } => {
            if !base_sha.is_empty() {
                s.last_base_sha = Some(base_sha);
            }
            s.stall_deadline_ms = None;
            if s.paused {
                s.phase_label = "paused_by_operator".into();
                return;
            }
            if input.enable_rework_execution {
                let target_issue = pending
                    .issue_number
                    .or_else(|| s.resolve_issue_number(None));
                s.try_wake_conflict_rework_with_budget(
                    pending.pr_number,
                    target_issue,
                    conflict_rework_budget_v2,
                );
            } else {
                s.phase_label = "merge_conflict".into();
            }
        }
        AutonomousMergeDisposition::SupersededHeadSha {
            observed_head_sha,
            new_base_sha,
            clean_rebase_carry_forward,
        } => {
            if let Some(ref b) = new_base_sha
                && !b.is_empty()
            {
                s.last_base_sha = Some(b.clone());
            }
            if !observed_head_sha.is_empty()
                && s.active_head_sha.as_deref() != Some(observed_head_sha.as_str())
            {
                let prior_brakes_green =
                    s.last_adversarial_conclusion == Some(tsf_policy::fault::CheckRunConclusion::Success)
                        && matches!(
                            s.last_review_conclusion,
                            Some(
                                tsf_policy::fault::CheckRunConclusion::Success
                                    | tsf_policy::fault::CheckRunConclusion::Neutral
                            )
                        );
                s.clean_rebase_carry_forward = if prior_brakes_green {
                    clean_rebase_carry_forward.map(|cf| super::CleanRebaseCarryForwardState {
                        target_head_sha: observed_head_sha.clone(),
                        prior_head_sha: cf.prior_head_sha,
                        new_base_sha: cf.new_base_sha,
                        identical_diff_sha256: cf.identical_diff_sha256,
                        epoch_id: s.epoch_id,
                    })
                } else {
                    None
                };
                s.active_head_sha = Some(observed_head_sha.clone());
                if checks_enabled && !s.paused && !s.halted {
                    // Record `last_auto_checked_sha` so GitHub's imminent `pull_request: synchronize`
                    // webhook for our own host clean rebase push does not enqueue a duplicate Check
                    // on the exact same SHA (Fix #54, replay-gated).
                    if dedupe_superseded_check {
                        s.last_auto_checked_sha = Some(observed_head_sha.clone());
                    }
                    s.pending_check = Some(PendingCheck {
                        head_sha: observed_head_sha,
                        base_sha: s.last_base_sha.clone(),
                        pr_number: Some(pending.pr_number),
                        issue_number: pending
                            .issue_number
                            .or_else(|| s.resolve_issue_number(None)),
                        target_owner: None,
                        target_repo: None,
                        target_git_host: None,
                        refresh_verification_contract: false,
                    });
                }
            }
        }
        AutonomousMergeDisposition::DemotedToHumanMerge { .. }
        | AutonomousMergeDisposition::ForceHumanMerge { .. } => {
            s.phase_label = "awaiting_human_review".into();
            s.stall_deadline_ms =
                compute_review_stall_deadline_ms(now_ms, input.timing.stall_deadline_secs);
            s.stall_reminded = false;
        }
    });

    Ok(())
}
