//! Kind-polymorphic parent `WorkItemWorkflow` (`workitem/<owner>/<repo>/issue/<n>`
//! and `workitem/<owner>/<repo>/pr/<m>`) coordinating serialized child `RunWorkflow`
//! executions (`run/<ulid>`), superseded-SHA cancellation (`< 1s`), and six-gate
//! deterministic pre-fix failure triage for the `Check` Brake (ADR-0003, Spec §1.2, §2.1, §2.3).

use std::collections::BTreeSet;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::{
    ActivityOptions, ChildWorkflowCancellationType, ChildWorkflowOptions, SyncWorkflowContext,
    WorkflowCancellationToken, WorkflowContext, WorkflowContextView, WorkflowResult,
};
use tsf_policy::capacity::{DEFAULT_MAX_PROJECT_WORKITEMS, LeasePriority};
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::fault::{CheckRunConclusion, FaultCode, FaultContext, SurfacingMode, classify_fault};
use tsf_policy::id::RunId;
use tsf_policy::triage::{
    BaseCheckResult, CheckFailureTriageInput, ExitClass, FailureSignatureInput, FlakyRerunOutcome,
    TriageDecision, compute_failure_signature, evaluate_six_gate_triage,
};
use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};

use crate::activities::{
    CiHealthKind, ExecuteCheckRunOutput, LookupBaseCheckCacheInput, OrchestratorActivities,
    PublishCheckEffectsInput,
};
use crate::run::{RunCheckTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::{ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

/// Canonical Workflow ID helpers (`workitem/<owner>/<repo>/issue/<n>` and `/pr/<m>`),
/// defined once in `tsf_policy::webhook` and re-exported here.
pub use tsf_policy::webhook::{workitem_issue_workflow_id, workitem_pr_workflow_id};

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
    /// When `Some("coordinator/mac-studio")` (or `enable_check_execution == true`),
    /// PR push & Check `rerequested` triggers actively run `Check` Brake child `RunWorkflow`s.
    #[serde(default)]
    pub coordinator_workflow_id: Option<String>,
    #[serde(default)]
    pub enable_check_execution: bool,
    #[serde(default = "default_autonomy_mode")]
    pub autonomy_mode: AutonomyMode,
    #[serde(default = "default_runner_pool")]
    pub default_pool: RunnerPool,
    #[serde(default = "default_max_project_workitems")]
    pub max_project_workitems: u32,
}

const fn default_autonomy_mode() -> AutonomyMode {
    AutonomyMode::HumanMerge
}

const fn default_runner_pool() -> RunnerPool {
    RunnerPool::LinuxStandard
}

const fn default_max_project_workitems() -> u32 {
    DEFAULT_MAX_PROJECT_WORKITEMS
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
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub issue_number: Option<u64>,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub head_branch: Option<String>,
    #[serde(default)]
    pub is_draft: Option<bool>,
    #[serde(default)]
    pub check_name: Option<String>,
    #[serde(default)]
    pub by_human: Option<bool>,
}

/// Queryable snapshot of a `WorkItemWorkflow`'s mailbox, active Check Brake state, and lifecycle status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkItemWorkflowSnapshot {
    pub workitem_id: String,
    pub kind: WorkItemKind,
    pub received_signals: u64,
    pub last_delivery_id: Option<String>,
    pub closed: bool,
    #[serde(default)]
    pub active_head_sha: Option<String>,
    #[serde(default)]
    pub last_check_conclusion: Option<CheckRunConclusion>,
    #[serde(default)]
    pub last_fault_code: Option<FaultCode>,
    #[serde(default)]
    pub completed_check_runs: u64,
    #[serde(default)]
    pub cancelled_check_runs: u64,
    #[serde(default)]
    pub halted: bool,
    #[serde(default)]
    pub epoch_id: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingCheck {
    head_sha: String,
    base_sha: Option<String>,
    pr_number: Option<u64>,
    issue_number: Option<u64>,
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
    active_head_sha: Option<String>,
    last_base_sha: Option<String>,
    last_pr_number: Option<u64>,
    last_issue_number: Option<u64>,
    last_check_conclusion: Option<CheckRunConclusion>,
    last_fault_code: Option<FaultCode>,
    completed_check_runs: u64,
    cancelled_check_runs: u64,
    halted: bool,
    epoch_id: u32,
    consecutive_runner_faults: u8,
    seen_signatures_in_epoch: BTreeSet<String>,
    pending_check: Option<PendingCheck>,
}

enum RaceOutcome<A, B> {
    First(A),
    Second(B),
}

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

#[allow(clippy::disallowed_types)]
fn deterministic_workflow_time_ms(ctx: &WorkflowContext<WorkItemWorkflow>) -> u64 {
    ctx.workflow_time()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn allocate_deterministic_run_id(ctx: &mut WorkflowContext<WorkItemWorkflow>) -> RunId {
    let now_ms = deterministic_workflow_time_ms(ctx);
    let entropy_hi = u128::from(ctx.random::<u64>());
    let entropy_lo = u128::from(ctx.random::<u64>());
    let random_80 = ((entropy_hi << 16) | (entropy_lo & 0xFFFF)) & ((1u128 << 80) - 1);
    RunId::from_parts(now_ms, random_80)
}

impl WorkItemWorkflow {
    fn snapshot_state(&self, fallback_kind: WorkItemKind) -> WorkItemWorkflowSnapshot {
        WorkItemWorkflowSnapshot {
            workitem_id: self.workitem_id.clone(),
            kind: self.kind.unwrap_or(fallback_kind),
            received_signals: self.received_signals,
            last_delivery_id: self.last_delivery_id.clone(),
            closed: self.closed,
            active_head_sha: self.active_head_sha.clone(),
            last_check_conclusion: self.last_check_conclusion,
            last_fault_code: self.last_fault_code,
            completed_check_runs: self.completed_check_runs,
            cancelled_check_runs: self.cancelled_check_runs,
            halted: self.halted,
            epoch_id: self.epoch_id,
        }
    }

    /// Drain all buffered signals, returning `true` if the currently running Check for
    /// `running_head_sha` must be cancelled immediately (superseded SHA or closed).
    fn process_mailbox(&mut self, checks_enabled: bool, running_head_sha: Option<&str>) -> bool {
        let drained = std::mem::take(&mut self.mailbox);
        let mut cancel_active = false;

        for sig in drained {
            if let Some(pr) = sig.pr_number {
                self.last_pr_number = Some(pr);
            }
            if let Some(issue) = sig.issue_number {
                self.last_issue_number = Some(issue);
            }
            if let Some(base) = &sig.base_sha {
                self.last_base_sha = Some(base.clone());
            }

            let action = sig.action.as_deref().unwrap_or("");
            if sig.event_type == "issues" && action == "closed" {
                self.closed = true;
                cancel_active = true;
                continue;
            }
            if sig.event_type == "pull_request"
                && action == "closed"
                && self.kind == Some(WorkItemKind::PrReview)
            {
                self.closed = true;
                cancel_active = true;
                continue;
            }

            if !checks_enabled {
                continue;
            }

            match sig.event_type.as_str() {
                "pull_request" if matches!(action, "opened" | "synchronize" | "reopened") => {
                    if let Some(new_sha) = sig.head_sha.clone() {
                        let sha_changed = self.active_head_sha.as_deref() != Some(new_sha.as_str());
                        if sha_changed && sig.by_human.unwrap_or(true) {
                            self.epoch_id = self.epoch_id.saturating_add(1);
                            self.consecutive_runner_faults = 0;
                            self.seen_signatures_in_epoch.clear();
                            self.halted = false;
                        }
                        self.active_head_sha = Some(new_sha.clone());
                        if let Some(running_sha) = running_head_sha
                            && running_sha != new_sha
                        {
                            cancel_active = true;
                        }
                        self.pending_check = Some(PendingCheck {
                            head_sha: new_sha,
                            base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                            pr_number: sig.pr_number.or(self.last_pr_number),
                            issue_number: sig.issue_number.or(self.last_issue_number),
                        });
                    }
                }
                "check_run" | "check_suite" if action == "rerequested" => {
                    let target_sha = sig.head_sha.clone().or_else(|| self.active_head_sha.clone());
                    if let Some(sha) = target_sha {
                        self.active_head_sha = Some(sha.clone());
                        self.consecutive_runner_faults = 0;
                        self.halted = false;
                        if let Some(running_sha) = running_head_sha
                            && running_sha != sha
                        {
                            cancel_active = true;
                        }
                        self.pending_check = Some(PendingCheck {
                            head_sha: sha,
                            base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                            pr_number: sig.pr_number.or(self.last_pr_number),
                            issue_number: sig.issue_number.or(self.last_issue_number),
                        });
                    }
                }
                _ => {}
            }
        }

        if self.closed {
            cancel_active = true;
        }
        cancel_active
    }
}

enum ChildCheckResult {
    Completed(Box<ExecuteCheckRunOutput>),
    Cancelled,
}

#[allow(clippy::too_many_arguments)]
async fn execute_child_check_run(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    target_sha: &str,
    base_sha: Option<String>,
    pr_number: Option<u64>,
    is_base_check: bool,
    watch_head_sha: &str,
) -> WorkflowResult<ChildCheckResult> {
    let run_id = allocate_deterministic_run_id(ctx);
    let child_wf_id = run_id.workflow_id();
    let child_token = WorkflowCancellationToken::new();

    let mut extra_refspecs = Vec::new();
    if let Some(pr) = pr_number
        && !is_base_check
    {
        extra_refspecs.push(format!("+refs/pull/{pr}/head:refs/pull/{pr}/head"));
    }

    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(input.workitem_id.clone()),
        project_id: input.project_id.clone(),
        task_kind: RunTaskKind::Check(RunCheckTaskInput {
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            head_sha: target_sha.to_string(),
            base_sha,
            pr_number,
            is_base_check,
            pool: input.default_pool,
            timeout_minutes: None,
            extra_refspecs,
            priority: LeasePriority::P1,
            max_project_workitems: input.max_project_workitems,
        }),
        coordinator_workflow_id: input.coordinator_workflow_id.clone(),
        timing: input.timing,
    };

    let started = ctx
        .start_child_workflow(
            RunWorkflow::run,
            child_input,
            ChildWorkflowOptions::builder()
                .workflow_id(child_wf_id)
                .task_queue(ORCHESTRATOR_TASK_QUEUE.to_string())
                .cancel_type(ChildWorkflowCancellationType::WaitCancellationCompleted)
                .cancellation_token(child_token.clone())
                .build(),
        )
        .await?;

    let mut result_fut = pin!(started.result());
    let mut cancelled_by_parent = false;

    loop {
        if cancelled_by_parent {
            let _ = (&mut result_fut).await;
            ctx.state_mut(|s| {
                s.cancelled_check_runs = s.cancelled_check_runs.saturating_add(1);
            });
            return Ok(ChildCheckResult::Cancelled);
        }

        match race_biased(
            &mut result_fut,
            ctx.wait_condition(|s| !s.mailbox.is_empty() || s.closed),
        )
        .await
        {
            RaceOutcome::First(child_res) => {
                return match child_res {
                    Ok(run_out) => {
                        if run_out.cancelled {
                            ctx.state_mut(|s| {
                                s.cancelled_check_runs = s.cancelled_check_runs.saturating_add(1);
                            });
                            Ok(ChildCheckResult::Cancelled)
                        } else if let Some(check_out) = run_out.check_outcome {
                            Ok(ChildCheckResult::Completed(Box::new(check_out)))
                        } else {
                            Ok(ChildCheckResult::Cancelled)
                        }
                    }
                    Err(_) => Ok(ChildCheckResult::Cancelled),
                };
            }
            RaceOutcome::Second(_) => {
                let should_cancel = ctx.state_mut(|s| s.process_mailbox(true, Some(watch_head_sha)));
                if should_cancel {
                    child_token.cancel_with_reason("superseded by newer head_sha or workitem closed");
                    cancelled_by_parent = true;
                }
            }
        }
    }
}

async fn publish_check_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishCheckEffectsInput,
) -> WorkflowResult<()> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let _ = ctx
        .execute_activity(OrchestratorActivities::publish_check_effects, req, opts)
        .await?;
    Ok(())
}

async fn lookup_base_cache(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    repo: String,
    base_sha: String,
    check_config_sha: String,
) -> WorkflowResult<Option<BaseCheckResult>> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(30))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(
            OrchestratorActivities::lookup_base_check_cache,
            LookupBaseCheckCacheInput {
                repo,
                base_sha,
                check_config_sha,
            },
            opts,
        )
        .await?;
    Ok(res)
}

#[workflow_methods]
impl WorkItemWorkflow {
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        input: WorkItemWorkflowInput,
    ) -> WorkflowResult<WorkItemWorkflowSnapshot> {
        let initial_kind = input.kind;
        let checks_enabled =
            input.enable_check_execution || input.coordinator_workflow_id.is_some();

        ctx.state_mut(|s| {
            s.workitem_id = input.workitem_id.clone();
            s.kind = Some(initial_kind);
            if s.epoch_id == 0 {
                s.epoch_id = 1;
            }
        });

        loop {
            ctx.wait_condition(|s| !s.mailbox.is_empty() || s.pending_check.is_some() || s.closed)
                .await?;

            ctx.state_mut(|s| {
                s.process_mailbox(checks_enabled, None);
            });

            if ctx.state(|s| s.closed) {
                break;
            }

            let Some(pending) = ctx.state_mut(|s| s.pending_check.take()) else {
                continue;
            };

            // Execute clean-room `Check` Brake and apply full 6-gate failure triage (Spec §2.3).
            run_check_with_six_gate_triage(ctx, &input, pending).await?;

            if ctx.state(|s| s.closed) {
                break;
            }
        }

        Ok(ctx.state(|s| s.snapshot_state(initial_kind)))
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
        self.snapshot_state(WorkItemKind::Delivery)
    }
}

async fn run_check_with_six_gate_triage(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingCheck,
) -> WorkflowResult<()> {
    let repo_slug = format!("{}/{}", input.owner, input.repo);
    let mut flaky_rerun_outcome: Option<FlakyRerunOutcome> = None;
    let mut base_check_cache: Option<BaseCheckResult> = None;
    let mut current_output: Option<ExecuteCheckRunOutput> = None;

    loop {
        let check_out = match current_output.take() {
            Some(out) => out,
            None => match execute_child_check_run(
                ctx,
                input,
                &pending.head_sha,
                pending.base_sha.clone(),
                pending.pr_number,
                false,
                &pending.head_sha,
            )
            .await?
            {
                ChildCheckResult::Completed(out) => *out,
                ChildCheckResult::Cancelled => return Ok(()),
            },
        };

        let epoch_id = ctx.state(|s| s.epoch_id);

        // Happy path: all deterministic checks passed!
        if check_out.passed {
            publish_check_effects(
                ctx,
                PublishCheckEffectsInput {
                    run_id: check_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha.clone(),
                    base_sha: pending.base_sha.clone(),
                    epoch_id,
                    pool: input.default_pool,
                    check_config_sha: check_out.check_config_sha.clone(),
                    is_base_check: false,
                    publish_github_check: true,
                    conclusion: CheckRunConclusion::Success,
                    ci_health_kind: CiHealthKind::Pass,
                    fault_code: None,
                    failing_step: None,
                    failure_sig_hash: None,
                    title: "tsf/check passed".into(),
                    summary: format!(
                        "All {} check step(s) passed on `{}`.",
                        check_out.step_results.len(),
                        short_sha(&pending.head_sha)
                    ),
                    excerpt: check_out.raw_excerpt.clone(),
                    duration_ms: check_out.duration_ms,
                    started_at_ms: check_out.started_at_ms,
                    finished_at_ms: check_out.finished_at_ms,
                    pinned_status_message: Some(format!(
                        "`tsf/check` passed on `{}` ({} step(s)).",
                        short_sha(&pending.head_sha),
                        check_out.step_results.len()
                    )),
                    loud_escalation_message: None,
                    add_labels: Vec::new(),
                    trigger_global_ops: false,
                },
            )
            .await?;

            ctx.state_mut(|s| {
                s.consecutive_runner_faults = 0;
                s.halted = false;
                s.last_check_conclusion = Some(CheckRunConclusion::Success);
                s.last_fault_code = None;
                s.completed_check_runs = s.completed_check_runs.saturating_add(1);
            });
            return Ok(());
        }

        // Host free-SSD floor (< 80 GiB) refusal -> RunnerFault:DiskFloorRefused (0 strikes, tsf:ops + terminal-notifier)
        if let Some(disk) = &check_out.disk_floor_refused {
            let reason = format!(
                "Host free SSD ({} GiB) is below required {} GiB floor (RunnerFault:DiskFloorRefused)",
                disk.available_gib, disk.floor_gib
            );
            publish_check_effects(
                ctx,
                PublishCheckEffectsInput {
                    run_id: check_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha.clone(),
                    base_sha: pending.base_sha.clone(),
                    epoch_id,
                    pool: input.default_pool,
                    check_config_sha: check_out.check_config_sha.clone(),
                    is_base_check: false,
                    publish_github_check: true,
                    conclusion: CheckRunConclusion::ActionRequired,
                    ci_health_kind: CiHealthKind::Refused,
                    fault_code: Some(FaultCode::DiskFloorRefused),
                    failing_step: None,
                    failure_sig_hash: None,
                    title: "tsf/check refused: DiskFloorRefused".into(),
                    summary: reason.clone(),
                    excerpt: reason.clone(),
                    duration_ms: check_out.duration_ms,
                    started_at_ms: check_out.started_at_ms,
                    finished_at_ms: check_out.finished_at_ms,
                    pinned_status_message: Some(format!("Paused (`tsf:paused-ops`): {reason}")),
                    loud_escalation_message: None,
                    add_labels: vec!["tsf:paused-ops".into()],
                    trigger_global_ops: true,
                },
            )
            .await?;

            ctx.state_mut(|s| {
                s.halted = true;
                s.last_check_conclusion = Some(CheckRunConclusion::ActionRequired);
                s.last_fault_code = Some(FaultCode::DiskFloorRefused);
                s.completed_check_runs = s.completed_check_runs.saturating_add(1);
            });
            return Ok(());
        }

        // Evaluate six-gate pre-fix failure triage (Spec §2.3).
        let (seen_sigs, consec_faults) = ctx.state(|s| {
            (
                s.seen_signatures_in_epoch.clone(),
                s.consecutive_runner_faults,
            )
        });

        let effective_base_cache = if pending.base_sha.is_none() && base_check_cache.is_none() {
            // If no base_sha was supplied by the trigger, treat Gate 5 as passed so we don't spin.
            Some(BaseCheckResult::Passed)
        } else {
            base_check_cache.clone()
        };

        let triage_input = CheckFailureTriageInput {
            check_step: check_out
                .failing_step
                .clone()
                .unwrap_or_else(|| "check".into()),
            base_sha: pending.base_sha.clone().unwrap_or_default(),
            exit_code: check_out.exit_code,
            raw_output: check_out.raw_excerpt.clone(),
            failing_identifiers: Vec::new(),
            preflight_failure: check_out.preflight_failure.clone(),
            runner_failure: check_out.runner_failure,
            consecutive_runner_faults: consec_faults,
            seen_signatures_in_epoch: seen_sigs,
            flaky_reruns_allowed: check_out.flaky_reruns_allowed,
            flaky_rerun_outcome,
            base_check_cache: effective_base_cache,
            autonomy_mode: input.autonomy_mode,
        };

        let decision = evaluate_six_gate_triage(&triage_input);
        match decision {
            TriageDecision::RetryFreshRunner { .. } => {
                // Gate 1: quiet 1x retry on a fresh disposable Runner (0 strikes).
                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = s.consecutive_runner_faults.saturating_add(1);
                });
                continue;
            }

            TriageDecision::RequestFlakyRerun { .. } => {
                // Gate 4: 1x fresh-Runner flaky rerun at head_sha (0 strikes).
                match execute_child_check_run(
                    ctx,
                    input,
                    &pending.head_sha,
                    pending.base_sha.clone(),
                    pending.pr_number,
                    false,
                    &pending.head_sha,
                )
                .await?
                {
                    ChildCheckResult::Cancelled => return Ok(()),
                    ChildCheckResult::Completed(rerun_out) => {
                        if rerun_out.passed {
                            flaky_rerun_outcome = Some(FlakyRerunOutcome::Passed);
                            current_output = Some(check_out);
                        } else {
                            flaky_rerun_outcome = Some(FlakyRerunOutcome::Failed);
                            current_output = Some(*rerun_out);
                        }
                    }
                }
            }

            TriageDecision::ResolvedAsFlake {
                failure_sig_hash, ..
            } => {
                // Gate 4 passed on rerun -> mark tsf/check success, record flake-sighting@1 & ci_health=flake!
                publish_check_effects(
                    ctx,
                    PublishCheckEffectsInput {
                        run_id: check_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        pr_number: pending.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: pending.head_sha.clone(),
                        base_sha: pending.base_sha.clone(),
                        epoch_id,
                        pool: input.default_pool,
                        check_config_sha: check_out.check_config_sha.clone(),
                        is_base_check: false,
                        publish_github_check: true,
                        conclusion: CheckRunConclusion::Success,
                        ci_health_kind: CiHealthKind::Flake,
                        fault_code: None,
                        failing_step: check_out.failing_step.clone(),
                        failure_sig_hash: Some(failure_sig_hash.clone()),
                        title: "tsf/check passed (flaky rerun green)".into(),
                        summary: format!(
                            "Initial failure on step `{}` passed on Gate-4 fresh-Runner rerun (sig `{}`).",
                            check_out.failing_step.as_deref().unwrap_or("check"),
                            &failure_sig_hash[..failure_sig_hash.len().min(12)]
                        ),
                        excerpt: check_out.raw_excerpt.clone(),
                        duration_ms: check_out.duration_ms,
                        started_at_ms: check_out.started_at_ms,
                        finished_at_ms: check_out.finished_at_ms,
                        pinned_status_message: Some(format!(
                            "`tsf/check` passed on `{}` after 1× Gate-4 flaky rerun (`flake-sighting@1` recorded).",
                            short_sha(&pending.head_sha)
                        )),
                        loud_escalation_message: None,
                        add_labels: Vec::new(),
                        trigger_global_ops: false,
                    },
                )
                .await?;

                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.halted = false;
                    s.last_check_conclusion = Some(CheckRunConclusion::Success);
                    s.last_fault_code = None;
                    s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                });
                return Ok(());
            }

            TriageDecision::RequestBaseCheck { base_sha, .. } => {
                // Gate 5: Look up `(repo, base_sha, check_config_sha)` in `base_check_cache` first.
                let cached = lookup_base_cache(
                    ctx,
                    repo_slug.clone(),
                    base_sha.clone(),
                    check_out.check_config_sha.clone(),
                )
                .await?;

                if let Some(hit) = cached {
                    base_check_cache = Some(hit);
                    current_output = Some(check_out);
                    continue;
                }

                // Cache miss: execute clean-room `Check` on `base_sha` once across all Work items.
                match execute_child_check_run(
                    ctx,
                    input,
                    &base_sha,
                    None,
                    pending.pr_number,
                    true,
                    &pending.head_sha,
                )
                .await?
                {
                    ChildCheckResult::Cancelled => return Ok(()),
                    ChildCheckResult::Completed(base_out) => {
                        let (base_result, base_sig, base_conclusion, base_health) =
                            if base_out.passed {
                                (
                                    BaseCheckResult::Passed,
                                    None,
                                    CheckRunConclusion::Success,
                                    CiHealthKind::Pass,
                                )
                            } else {
                                let sig = compute_failure_signature(&FailureSignatureInput {
                                    check_step: base_out
                                        .failing_step
                                        .clone()
                                        .unwrap_or_else(|| "check".into()),
                                    exit_class: ExitClass::from_exit_code(base_out.exit_code),
                                    raw_output: base_out.raw_excerpt.clone(),
                                    failing_identifiers: Vec::new(),
                                });
                                (
                                    BaseCheckResult::Failed {
                                        failing_step: base_out.failing_step.clone(),
                                        failure_sig_hash: Some(sig.hash.clone()),
                                    },
                                    Some(sig.hash),
                                    CheckRunConclusion::Failure,
                                    CiHealthKind::Fail,
                                )
                            };

                        // Persist `base_check_cache` row in `runs-ledger.db` (without posting a PR Check Run for base_sha).
                        publish_check_effects(
                            ctx,
                            PublishCheckEffectsInput {
                                run_id: base_out.run_id,
                                workitem_id: input.workitem_id.clone(),
                                project_id: input.project_id.clone(),
                                owner: input.owner.clone(),
                                repo: input.repo.clone(),
                                pr_number: pending.pr_number,
                                issue_number: pending.issue_number,
                                head_sha: base_sha.clone(),
                                base_sha: Some(base_sha.clone()),
                                epoch_id,
                                pool: input.default_pool,
                                check_config_sha: if base_out.check_config_sha.is_empty() {
                                    check_out.check_config_sha.clone()
                                } else {
                                    base_out.check_config_sha.clone()
                                },
                                is_base_check: true,
                                publish_github_check: false,
                                conclusion: base_conclusion,
                                ci_health_kind: base_health,
                                fault_code: None,
                                failing_step: base_out.failing_step.clone(),
                                failure_sig_hash: base_sig,
                                title: "Gate-5 base_sha verification".into(),
                                summary: format!(
                                    "Base branch `{}` verification {}",
                                    short_sha(&base_sha),
                                    if base_out.passed { "passed" } else { "failed" }
                                ),
                                excerpt: base_out.raw_excerpt.clone(),
                                duration_ms: base_out.duration_ms,
                                started_at_ms: base_out.started_at_ms,
                                finished_at_ms: base_out.finished_at_ms,
                                pinned_status_message: None,
                                loud_escalation_message: None,
                                add_labels: Vec::new(),
                                trigger_global_ops: false,
                            },
                        )
                        .await?;

                        base_check_cache = Some(base_result);
                        current_output = Some(check_out);
                    }
                }
            }

            TriageDecision::Halt {
                gate,
                fault,
                conclusion,
                failure_sig_hash,
                reason,
                triggers_autonomy_demotion,
            } => {
                let policy = classify_fault(
                    fault,
                    &FaultContext {
                        consecutive_runner_faults: consec_faults,
                        persistent_transient_duration_ms: 0,
                        quota_wait_duration_ms: None,
                        autonomy_mode: input.autonomy_mode,
                    },
                );
                let labels: Vec<String> = policy
                    .surfacing
                    .add_labels
                    .iter()
                    .map(|l| l.as_str().to_string())
                    .collect();
                let loud_msg = if policy.surfacing.mode == SurfacingMode::LoudEscalation {
                    Some(format!(
                        "@{DEFAULT_OPERATOR_LOGIN} `tsf/check` halted at Gate {gate} (`{}`): {reason}\n\n`0` rework strikes consumed.",
                        fault.as_str()
                    ))
                } else {
                    None
                };
                let health_kind = match fault {
                    FaultCode::CiRefused
                    | FaultCode::DiskFloorRefused
                    | FaultCode::RunnerOom
                    | FaultCode::StartFailed
                    | FaultCode::RunnerReaped => CiHealthKind::Refused,
                    _ => CiHealthKind::Fail,
                };

                publish_check_effects(
                    ctx,
                    PublishCheckEffectsInput {
                        run_id: check_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        pr_number: pending.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: pending.head_sha.clone(),
                        base_sha: pending.base_sha.clone(),
                        epoch_id,
                        pool: input.default_pool,
                        check_config_sha: check_out.check_config_sha.clone(),
                        is_base_check: false,
                        publish_github_check: true,
                        conclusion,
                        ci_health_kind: health_kind,
                        fault_code: Some(fault),
                        failing_step: check_out.failing_step.clone(),
                        failure_sig_hash,
                        title: format!("tsf/check halted ({})", fault.as_str()),
                        summary: reason.clone(),
                        excerpt: check_out.raw_excerpt.clone(),
                        duration_ms: check_out.duration_ms,
                        started_at_ms: check_out.started_at_ms,
                        finished_at_ms: check_out.finished_at_ms,
                        pinned_status_message: Some(format!(
                            "`tsf/check` halted on `{}` at Gate {gate} (`{}`): {reason}",
                            short_sha(&pending.head_sha),
                            fault.as_str()
                        )),
                        loud_escalation_message: loud_msg,
                        add_labels: labels,
                        trigger_global_ops: policy.global_ops.file_tsf_ops_ticket
                            || triggers_autonomy_demotion,
                    },
                )
                .await?;

                ctx.state_mut(|s| {
                    s.halted = true;
                    s.last_check_conclusion = Some(conclusion);
                    s.last_fault_code = Some(fault);
                    s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                });
                return Ok(());
            }

            TriageDecision::WakeRework {
                fault,
                failure_sig_hash,
            } => {
                // Survived all 6 gates: real, reproducible, newly introduced, non-duplicate code failure.
                publish_check_effects(
                    ctx,
                    PublishCheckEffectsInput {
                        run_id: check_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        pr_number: pending.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: pending.head_sha.clone(),
                        base_sha: pending.base_sha.clone(),
                        epoch_id,
                        pool: input.default_pool,
                        check_config_sha: check_out.check_config_sha.clone(),
                        is_base_check: false,
                        publish_github_check: true,
                        conclusion: CheckRunConclusion::Failure,
                        ci_health_kind: CiHealthKind::Fail,
                        fault_code: Some(fault),
                        failing_step: check_out.failing_step.clone(),
                        failure_sig_hash: Some(failure_sig_hash.clone()),
                        title: format!(
                            "tsf/check failed: {}",
                            check_out.failing_step.as_deref().unwrap_or("check")
                        ),
                        summary: format!(
                            "Reproducible failure on `{}` survived all 6 triage gates (sig `{}`).",
                            short_sha(&pending.head_sha),
                            &failure_sig_hash[..failure_sig_hash.len().min(12)]
                        ),
                        excerpt: check_out.raw_excerpt.clone(),
                        duration_ms: check_out.duration_ms,
                        started_at_ms: check_out.started_at_ms,
                        finished_at_ms: check_out.finished_at_ms,
                        pinned_status_message: Some(format!(
                            "`tsf/check` failed on `{}` (step `{}`, epoch {epoch_id}).",
                            short_sha(&pending.head_sha),
                            check_out.failing_step.as_deref().unwrap_or("check")
                        )),
                        loud_escalation_message: None,
                        add_labels: Vec::new(),
                        trigger_global_ops: false,
                    },
                )
                .await?;

                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.seen_signatures_in_epoch.insert(failure_sig_hash);
                    s.last_check_conclusion = Some(CheckRunConclusion::Failure);
                    s.last_fault_code = Some(fault);
                    s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                });
                return Ok(());
            }
        }
    }
}

fn short_sha(sha: &str) -> &str {
    &sha[..sha.len().min(12)]
}
