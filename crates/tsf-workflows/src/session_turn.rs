//! Ephemeral per-turn `InteractiveTurnWorkflow` (`session-turn/<session_id>/<turn_id>`,
//! Phase 3 Spec §2.5).
//!
//! Acquires a budgeted `LeasePriority::P3` capacity lease (Runner RAM + `CliSlotKind`) from
//! `CapacityCoordinatorWorkflow` via `request_workflow_lease`, executes `ExecuteInteractiveTurn`
//! (`maximum_attempts = 1`, 20m default / 35m max, 30s heartbeat timeout,
//! `ActivityCancellationType::WaitCancellationCompleted`), handles `interrupt_turn` cleanly both
//! while queued and while in-flight, and **unconditionally** releases the coordinator lease
//! before returning (**0 idle CLI slots and 0 idle Runner RAM**).

use std::pin::pin;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::{
    ActivityCancellationType, ActivityOptions, RetryPolicy, SignalWorkflowOptions,
    SyncWorkflowContext, WorkflowCancellationToken, WorkflowContext, WorkflowContextView,
    WorkflowResult,
};
use tsf_policy::capacity::{
    CliSlotKind, DEFAULT_MAX_PROJECT_WORKITEMS, LeasePriority, LeaseRequest,
};
use tsf_policy::config::RunnerPool;
use tsf_policy::console_contracts::{SessionExecutionMode, SessionProfile, SessionTurnState};
use tsf_policy::execution_plan::ResolvedExecutionPlan;
use tsf_policy::id::RunId;

use crate::activities::{
    ExecuteInteractiveTurnInput, ExecutionPlanTaskKind, MarkSessionTurnFailedInput,
    MarkSessionTurnInterruptedInput, OrchestratorActivities, ResolveExecutionPlanInput,
};
use crate::coordinator::{CapacityCoordinatorWorkflow, WorkflowLeaseRequest};
use crate::run::{
    LeaseGrantNotice, MAX_STALE_EXECUTION_PLAN_READMISSIONS, P4C_RESOLVED_EXECUTION_PLAN_PATCH,
    is_stale_execution_plan_error,
};
use crate::select::{RaceOutcome, race_biased};
use crate::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

/// Default interactive turn execution timeout (`20m`, Spec §2.5).
pub const DEFAULT_INTERACTIVE_TURN_TIMEOUT_SECS: u64 = 1_200;
/// Minimum clamped interactive turn execution timeout (`60s`).
pub const MIN_INTERACTIVE_TURN_TIMEOUT_SECS: u64 = 60;
/// Maximum clamped interactive turn execution timeout (`35m`, Spec §2.5).
pub const MAX_INTERACTIVE_TURN_TIMEOUT_SECS: u64 = 2_100;
/// Production heartbeat timeout for `ExecuteInteractiveTurn` (`30s`, Spec §2.5).
pub const INTERACTIVE_TURN_HEARTBEAT_TIMEOUT_SECS: u64 = 30;

/// Canonical Temporal workflow ID for an interactive console turn (Spec §2.5).
pub fn session_turn_workflow_id(session_id: &str, turn_id: &str) -> String {
    format!("session-turn/{session_id}/{turn_id}")
}

/// Clamp requested turn duration to the Spec §2.5 envelope (`20m` default, `60s..=35m` bounds).
pub fn clamp_interactive_turn_timeout_secs(max_duration_secs: Option<u64>) -> u64 {
    max_duration_secs
        .unwrap_or(DEFAULT_INTERACTIVE_TURN_TIMEOUT_SECS)
        .clamp(
            MIN_INTERACTIVE_TURN_TIMEOUT_SECS,
            MAX_INTERACTIVE_TURN_TIMEOUT_SECS,
        )
}

const fn default_linux_standard() -> RunnerPool {
    RunnerPool::LinuxStandard
}

/// Input for starting `InteractiveTurnWorkflow` (`session-turn/<session_id>/<turn_id>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveTurnWorkflowInput {
    pub session_id: String,
    pub turn_id: String,
    pub run_id: RunId,
    #[serde(default)]
    pub project_id: Option<String>,
    pub profile: SessionProfile,
    pub execution_mode: SessionExecutionMode,
    pub harness: String,
    #[serde(default)]
    pub adapter_mode: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    pub prompt: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    pub cli_slot: CliSlotKind,
    #[serde(default)]
    pub max_duration_secs: Option<u64>,
    #[serde(default)]
    pub coordinator_workflow_id: Option<String>,
    #[serde(default)]
    pub timing: WorkflowTimingConfig,
}

/// Terminal outcome returned by `InteractiveTurnWorkflow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveTurnWorkflowOutput {
    pub session_id: String,
    pub turn_id: String,
    pub run_id: RunId,
    pub state: SessionTurnState,
    pub lease_acquired: bool,
    pub lease_released: bool,
    pub interrupted: bool,
    #[serde(default)]
    pub interrupt_reason: Option<String>,
    #[serde(default)]
    pub error_summary: Option<String>,
    #[serde(default)]
    pub committed_events: usize,
    #[serde(default)]
    pub yielded_awaiting_operator: bool,
    #[serde(default)]
    pub yield_reason: Option<String>,
}

/// Live query snapshot exposed by `InteractiveTurnWorkflow::status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractiveTurnStatus {
    pub session_id: String,
    pub turn_id: String,
    pub run_id: Option<RunId>,
    pub phase: String,
    pub lease_held: bool,
    pub granted_cli_slot: Option<CliSlotKind>,
    pub interrupt_reason: Option<String>,
}

/// Ephemeral per-turn interactive console workflow (`session-turn/<session_id>/<turn_id>`).
#[workflow]
pub struct InteractiveTurnWorkflow {
    session_id: String,
    turn_id: String,
    run_id: Option<RunId>,
    phase: String,
    granted_lease_run_id: Option<RunId>,
    granted_cli_slot: Option<CliSlotKind>,
    lease_held: bool,
    interrupt_reason: Option<String>,
}

impl Default for InteractiveTurnWorkflow {
    fn default() -> Self {
        Self {
            session_id: String::new(),
            turn_id: String::new(),
            run_id: None,
            phase: "initializing".into(),
            granted_lease_run_id: None,
            granted_cli_slot: None,
            lease_held: false,
            interrupt_reason: None,
        }
    }
}

fn release_retry_backoff(timing: WorkflowTimingConfig) -> Duration {
    if timing.stall_deadline_secs <= 5 {
        Duration::from_millis(50)
    } else {
        Duration::from_secs(2)
    }
}

fn interactive_heartbeat_timeout(timing: WorkflowTimingConfig) -> Duration {
    Duration::from_secs(
        timing
            .heartbeat_timeout_secs
            .clamp(1, INTERACTIVE_TURN_HEARTBEAT_TIMEOUT_SECS),
    )
}

async fn release_coordinator_lease_unconditionally(
    ctx: &mut WorkflowContext<InteractiveTurnWorkflow>,
    coord_id: &str,
    run_id: RunId,
    cancel_waiter: bool,
    timing: WorkflowTimingConfig,
) -> bool {
    const MAX_ATTEMPTS: usize = 3;
    let backoff = release_retry_backoff(timing);

    for attempt in 0..MAX_ATTEMPTS {
        let detached = WorkflowCancellationToken::new();
        let res = if cancel_waiter {
            ctx.external_workflow(coord_id.to_string(), None)
                .signal(
                    CapacityCoordinatorWorkflow::cancel_lease_request,
                    run_id,
                    SignalWorkflowOptions::builder()
                        .cancellation_token(detached)
                        .build(),
                )
                .await
        } else {
            ctx.external_workflow(coord_id.to_string(), None)
                .signal(
                    CapacityCoordinatorWorkflow::release_lease,
                    run_id,
                    SignalWorkflowOptions::builder()
                        .cancellation_token(detached)
                        .build(),
                )
                .await
        };

        if res.is_ok() {
            ctx.state_mut(|s| {
                s.lease_held = false;
                s.granted_lease_run_id = None;
            });
            return true;
        }
        if attempt + 1 < MAX_ATTEMPTS {
            ctx.timer(backoff).await;
        }
    }
    false
}

async fn mark_turn_interrupted_best_effort(
    ctx: &mut WorkflowContext<InteractiveTurnWorkflow>,
    session_id: &str,
    turn_id: &str,
    reason: &str,
) {
    let detached = WorkflowCancellationToken::new();
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(30))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .cancellation_token(detached)
        .build();
    let _ = ctx
        .execute_activity(
            OrchestratorActivities::mark_session_turn_interrupted,
            MarkSessionTurnInterruptedInput {
                session_id: session_id.to_string(),
                turn_id: turn_id.to_string(),
                reason: reason.to_string(),
            },
            opts,
        )
        .await;
}

async fn mark_turn_failed_best_effort(
    ctx: &mut WorkflowContext<InteractiveTurnWorkflow>,
    session_id: &str,
    turn_id: &str,
    failure_bucket: &str,
    fault_code: Option<&str>,
    error_message: &str,
) {
    let detached = WorkflowCancellationToken::new();
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(30))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .cancellation_token(detached)
        .build();
    let _ = ctx
        .execute_activity(
            OrchestratorActivities::mark_session_turn_failed,
            MarkSessionTurnFailedInput {
                session_id: session_id.to_string(),
                turn_id: turn_id.to_string(),
                failure_bucket: failure_bucket.to_string(),
                fault_code: fault_code.map(str::to_string),
                error_message: error_message.to_string(),
                resumable: true,
            },
            opts,
        )
        .await;
}

fn parse_interactive_repo_hint(
    project_id: Option<&str>,
) -> (Option<String>, Option<String>, Option<String>) {
    let Some(raw) = project_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, None, None);
    };
    if raw.starts_with("_session/") {
        return (None, None, None);
    }
    let (slug, sha_opt) = match raw.split_once('@') {
        Some((s, sha)) => {
            let trimmed_sha = sha.trim();
            (
                s.trim(),
                (!trimmed_sha.is_empty()).then(|| trimmed_sha.to_string()),
            )
        }
        None => (raw, None),
    };
    let Some((owner, repo)) = slug.split_once('/') else {
        return (None, None, sha_opt);
    };
    let owner = owner.trim();
    let repo = repo.trim();
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return (None, None, sha_opt);
    }
    (Some(owner.to_string()), Some(repo.to_string()), sha_opt)
}

#[workflow_methods]
impl InteractiveTurnWorkflow {
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        input: InteractiveTurnWorkflowInput,
    ) -> WorkflowResult<InteractiveTurnWorkflowOutput> {
        let coord_id = input
            .coordinator_workflow_id
            .clone()
            .unwrap_or_else(|| COORDINATOR_WORKFLOW_ID.to_string());
        let owner_workflow_id = ctx.workflow_id().to_string();

        ctx.state_mut(|s| {
            s.session_id = input.session_id.clone();
            s.turn_id = input.turn_id.clone();
            s.run_id = Some(input.run_id);
            s.phase = "awaiting_capacity_lease".into();
        });

        // Fast-path: already interrupted or cancelled before requesting capacity.
        if let Some(reason) = ctx.state(|s| s.interrupt_reason.clone()).or_else(|| {
            ctx.cancellation_token()
                .is_cancelled()
                .then(|| "workflow_cancelled".to_string())
        }) {
            ctx.state_mut(|s| s.phase = "interrupted_before_lease".into());
            mark_turn_interrupted_best_effort(ctx, &input.session_id, &input.turn_id, &reason)
                .await;
            return Ok(InteractiveTurnWorkflowOutput {
                session_id: input.session_id,
                turn_id: input.turn_id,
                run_id: input.run_id,
                state: SessionTurnState::Interrupted,
                lease_acquired: false,
                lease_released: true,
                interrupted: true,
                interrupt_reason: Some(reason),
                error_summary: None,
                committed_events: 0,
                yielded_awaiting_operator: false,
                yield_reason: None,
            });
        }

        let use_resolved_plan = ctx.patched(P4C_RESOLVED_EXECUTION_PLAN_PATCH);
        let max_attempts = if use_resolved_plan {
            MAX_STALE_EXECUTION_PLAN_READMISSIONS + 1
        } else {
            1
        };

        for attempt in 0..max_attempts {
            let resolved_plan: Option<ResolvedExecutionPlan> = if use_resolved_plan {
                let turn_timeout_mins =
                    clamp_interactive_turn_timeout_secs(input.max_duration_secs).div_ceil(60) as u32;
                let plan_opts =
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .retry_policy(RetryPolicy::builder().maximum_attempts(3).build())
                        .build();
                let (hint_owner, hint_repo, hint_sha) =
                    parse_interactive_repo_hint(input.project_id.as_deref());
                let plan_req = ResolveExecutionPlanInput {
                    run_id: input.run_id,
                    workitem_id: Some(owner_workflow_id.clone()),
                    project_id: input
                        .project_id
                        .clone()
                        .unwrap_or_else(|| format!("_session/{}", input.profile.as_db_str())),
                    owner: hint_owner,
                    repo: hint_repo,
                    git_host: None,
                    commit_sha: hint_sha,
                    base_sha: None,
                    task_kind: ExecutionPlanTaskKind::InteractiveTurn,
                    task_name: Some(input.profile.as_db_str().to_string()),
                    check_group_name: None,
                    fallback_pool: input.pool,
                    requested_timeout_minutes: Some(turn_timeout_mins),
                    explicit_requirements: None,
                };
                match ctx
                    .execute_activity(
                        OrchestratorActivities::resolve_execution_plan,
                        plan_req,
                        plan_opts,
                    )
                    .await
                {
                    Ok(out) => Some(out.plan),
                    Err(err) => {
                        if let Some(reason) = ctx.state(|s| s.interrupt_reason.clone()).or_else(
                            || {
                                ctx.cancellation_token()
                                    .is_cancelled()
                                    .then(|| "workflow_cancelled".to_string())
                            },
                        ) {
                            ctx.state_mut(|s| s.phase = "interrupted_before_lease".into());
                            mark_turn_interrupted_best_effort(
                                ctx,
                                &input.session_id,
                                &input.turn_id,
                                &reason,
                            )
                            .await;
                            return Ok(InteractiveTurnWorkflowOutput {
                                session_id: input.session_id,
                                turn_id: input.turn_id,
                                run_id: input.run_id,
                                state: SessionTurnState::Interrupted,
                                lease_acquired: false,
                                lease_released: true,
                                interrupted: true,
                                interrupt_reason: Some(reason),
                                error_summary: None,
                                committed_events: 0,
                                yielded_awaiting_operator: false,
                                yield_reason: None,
                            });
                        }
                        ctx.state_mut(|s| s.phase = "failed_plan_resolution".into());
                        let err_msg = format!("failed to resolve execution plan: {err}");
                        mark_turn_failed_best_effort(
                            ctx,
                            &input.session_id,
                            &input.turn_id,
                            "capacity_admission_failed",
                            Some("execution_plan_failed"),
                            &err_msg,
                        )
                        .await;
                        return Ok(InteractiveTurnWorkflowOutput {
                            session_id: input.session_id,
                            turn_id: input.turn_id,
                            run_id: input.run_id,
                            state: SessionTurnState::Failed,
                            lease_acquired: false,
                            lease_released: true,
                            interrupted: false,
                            interrupt_reason: None,
                            error_summary: Some(err_msg),
                            committed_events: 0,
                            yielded_awaiting_operator: false,
                            yield_reason: None,
                        });
                    }
                }
            } else {
                None
            };

            if attempt > 0 {
                ctx.state_mut(|s| {
                    s.granted_lease_run_id = None;
                    s.granted_cli_slot = None;
                    s.lease_held = false;
                    s.phase = "awaiting_capacity_lease".into();
                });
            }

            if use_resolved_plan
                && let Some(reason) = ctx.state(|s| s.interrupt_reason.clone()).or_else(|| {
                    ctx.cancellation_token()
                        .is_cancelled()
                        .then(|| "workflow_cancelled".to_string())
                })
            {
                ctx.state_mut(|s| s.phase = "interrupted_before_lease".into());
                mark_turn_interrupted_best_effort(ctx, &input.session_id, &input.turn_id, &reason)
                    .await;
                return Ok(InteractiveTurnWorkflowOutput {
                    session_id: input.session_id,
                    turn_id: input.turn_id,
                    run_id: input.run_id,
                    state: SessionTurnState::Interrupted,
                    lease_acquired: false,
                    lease_released: true,
                    interrupted: true,
                    interrupt_reason: Some(reason),
                    error_summary: None,
                    committed_events: 0,
                    yielded_awaiting_operator: false,
                    yield_reason: None,
                });
            }

            // 1. Signal `CapacityCoordinatorWorkflow::request_workflow_lease` at `LeasePriority::P3`
            //    requesting both Runner RAM and `CliSlotKind`, carrying our canonical owning workflow ID.
            let lease_req = WorkflowLeaseRequest {
                lease: LeaseRequest {
                    run_id: input.run_id,
                    pool: input.pool,
                    cli_slot: Some(input.cli_slot),
                    fallback_cli_slot: None,
                    workitem_id: None,
                    project_id: input
                        .project_id
                        .clone()
                        .unwrap_or_else(|| format!("_session/{}", input.profile.as_db_str())),
                    max_project_workitems: DEFAULT_MAX_PROJECT_WORKITEMS,
                    priority: LeasePriority::P3,
                    maintenance_barrier: false,
                    trusted_macos_release: false,
                    capacity_group: resolved_plan.as_ref().map(|p| p.capacity_group.0.clone()),
                    memory_mib: resolved_plan
                        .as_ref()
                        .and_then(|p| u32::try_from(p.allocation.memory_mib).ok()),
                },
                target_workflow_id: owner_workflow_id.clone(),
            };

            if let Err(err) = ctx
                .external_workflow(coord_id.clone(), None)
                .signal(
                    CapacityCoordinatorWorkflow::request_workflow_lease,
                    lease_req,
                    SignalWorkflowOptions::default(),
                )
                .await
            {
                if let Some(reason) = ctx.state(|s| s.interrupt_reason.clone()).or_else(|| {
                    ctx.cancellation_token()
                        .is_cancelled()
                        .then(|| "workflow_cancelled".to_string())
                }) {
                    let released = release_coordinator_lease_unconditionally(
                        ctx,
                        &coord_id,
                        input.run_id,
                        true,
                        input.timing,
                    )
                    .await;
                    mark_turn_interrupted_best_effort(
                        ctx,
                        &input.session_id,
                        &input.turn_id,
                        &reason,
                    )
                    .await;
                    return Ok(InteractiveTurnWorkflowOutput {
                        session_id: input.session_id,
                        turn_id: input.turn_id,
                        run_id: input.run_id,
                        state: SessionTurnState::Interrupted,
                        lease_acquired: false,
                        lease_released: released,
                        interrupted: true,
                        interrupt_reason: Some(reason),
                        error_summary: None,
                        committed_events: 0,
                        yielded_awaiting_operator: false,
                        yield_reason: None,
                    });
                }
                ctx.state_mut(|s| s.phase = "failed_lease_request".into());
                let err_msg =
                    format!("failed to request P3 capacity lease from '{coord_id}': {err}");
                mark_turn_failed_best_effort(
                    ctx,
                    &input.session_id,
                    &input.turn_id,
                    "capacity_admission_failed",
                    Some("lease_request_failed"),
                    &err_msg,
                )
                .await;
                return Ok(InteractiveTurnWorkflowOutput {
                    session_id: input.session_id,
                    turn_id: input.turn_id,
                    run_id: input.run_id,
                    state: SessionTurnState::Failed,
                    lease_acquired: false,
                    lease_released: true,
                    interrupted: false,
                    interrupt_reason: None,
                    error_summary: Some(err_msg),
                    committed_events: 0,
                    yielded_awaiting_operator: false,
                    yield_reason: None,
                });
            }

            // 2. Wait for `lease_granted` OR `interrupt_turn` (or workflow cancellation).
            let expected_run_id = input.run_id;
            let wait_res = ctx
                .wait_condition(|s| {
                    s.granted_lease_run_id == Some(expected_run_id)
                        || s.interrupt_reason.is_some()
                })
                .await;

            let was_granted = ctx.state(|s| s.granted_lease_run_id == Some(expected_run_id));
            let pre_exec_interrupt = ctx.state(|s| s.interrupt_reason.clone()).or_else(|| {
                (wait_res.is_err() || ctx.cancellation_token().is_cancelled())
                    .then(|| "workflow_cancelled".to_string())
            });

            if let Some(reason) = pre_exec_interrupt {
                ctx.state_mut(|s| s.phase = "interrupted_while_queued".into());
                let released = release_coordinator_lease_unconditionally(
                    ctx,
                    &coord_id,
                    input.run_id,
                    true,
                    input.timing,
                )
                .await;
                mark_turn_interrupted_best_effort(ctx, &input.session_id, &input.turn_id, &reason)
                    .await;
                return Ok(InteractiveTurnWorkflowOutput {
                    session_id: input.session_id,
                    turn_id: input.turn_id,
                    run_id: input.run_id,
                    state: SessionTurnState::Interrupted,
                    lease_acquired: was_granted,
                    lease_released: released,
                    interrupted: true,
                    interrupt_reason: Some(reason),
                    error_summary: None,
                    committed_events: 0,
                    yielded_awaiting_operator: false,
                    yield_reason: None,
                });
            }

            // 3. Lease granted — execute `ExecuteInteractiveTurn` (`maximum_attempts = 1`,
            //    20m default / 35m max, heartbeat-driven cancellation).
            ctx.state_mut(|s| {
                s.lease_held = true;
                s.phase = "executing_turn".into();
            });

            let turn_timeout_secs = clamp_interactive_turn_timeout_secs(input.max_duration_secs);
            let turn_timeout = Duration::from_secs(turn_timeout_secs);
            let heartbeat_timeout = interactive_heartbeat_timeout(input.timing);
            let act_token = WorkflowCancellationToken::new();

            let act_opts = ActivityOptions::with_start_to_close_timeout(turn_timeout)
                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                .heartbeat_timeout(heartbeat_timeout)
                .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                .cancellation_type(ActivityCancellationType::WaitCancellationCompleted)
                .cancellation_token(act_token.clone())
                .build();

            let act_input = ExecuteInteractiveTurnInput {
                session_id: input.session_id.clone(),
                turn_id: input.turn_id.clone(),
                run_id: input.run_id,
                project_id: input.project_id.clone(),
                profile: input.profile,
                execution_mode: input.execution_mode,
                harness: input.harness.clone(),
                adapter_mode: input.adapter_mode.clone(),
                model: input.model.clone(),
                prompt: input.prompt.clone(),
                timeout_secs: Some(turn_timeout_secs),
                resolved_plan,
            };

            let (act_res, interrupted_reason) = {
                let mut act_fut = pin!(ctx.execute_activity(
                    OrchestratorActivities::execute_interactive_turn,
                    act_input,
                    act_opts,
                ));

                match race_biased(
                    &mut act_fut,
                    ctx.wait_condition(|s| s.interrupt_reason.is_some()),
                )
                .await
                {
                    RaceOutcome::First(res) => (res, None),
                    RaceOutcome::Second(wait_outcome) => {
                        let reason = ctx
                            .state(|s| s.interrupt_reason.clone())
                            .unwrap_or_else(|| {
                                if wait_outcome.is_err() || ctx.cancellation_token().is_cancelled()
                                {
                                    "workflow_cancelled".to_string()
                                } else {
                                    "operator".to_string()
                                }
                            });
                        ctx.state_mut(|s| s.phase = "cancelling_turn".into());
                        act_token.cancel_with_reason(reason.clone());
                        // Wait for `WaitCancellationCompleted` so the container is killed before
                        // releasing the capacity lease.
                        let res = (&mut act_fut).await;
                        (res, Some(reason))
                    }
                }
            };

            // 4. UNCONDITIONALLY release both CLI slot and Runner RAM lease before returning
            //    (0 idle CLI slots and 0 idle Runner RAM).
            ctx.state_mut(|s| s.phase = "releasing_capacity_lease".into());
            let lease_released = release_coordinator_lease_unconditionally(
                ctx,
                &coord_id,
                input.run_id,
                false,
                input.timing,
            )
            .await;

            if use_resolved_plan
                && interrupted_reason.is_none()
                && !ctx.cancellation_token().is_cancelled()
                && let Err(ref err) = act_res
                && is_stale_execution_plan_error(err)
                && attempt + 1 < max_attempts
            {
                continue;
            }

            return match act_res {
                Ok(out) => {
                    let was_interrupted =
                        out.state == SessionTurnState::Interrupted || interrupted_reason.is_some();
                    let final_state = if was_interrupted {
                        SessionTurnState::Interrupted
                    } else {
                        out.state
                    };
                    ctx.state_mut(|s| {
                        s.phase = if out.yielded_awaiting_operator && !was_interrupted {
                            "yielded_awaiting_operator".into()
                        } else {
                            final_state.as_db_str().into()
                        };
                    });
                    Ok(InteractiveTurnWorkflowOutput {
                        session_id: input.session_id,
                        turn_id: input.turn_id,
                        run_id: input.run_id,
                        state: final_state,
                        lease_acquired: true,
                        lease_released,
                        interrupted: was_interrupted,
                        interrupt_reason: interrupted_reason,
                        error_summary: None,
                        committed_events: out.committed_events,
                        yielded_awaiting_operator: out.yielded_awaiting_operator
                            && !was_interrupted,
                        yield_reason: if out.yielded_awaiting_operator && !was_interrupted {
                            out.yield_reason
                        } else {
                            None
                        },
                    })
                }
                Err(err) => {
                    if let Some(reason) = interrupted_reason.or_else(|| {
                        ctx.state(|s| s.interrupt_reason.clone()).or_else(|| {
                            ctx.cancellation_token()
                                .is_cancelled()
                                .then(|| "workflow_cancelled".to_string())
                        })
                    }) {
                        mark_turn_interrupted_best_effort(
                            ctx,
                            &input.session_id,
                            &input.turn_id,
                            &reason,
                        )
                        .await;
                        ctx.state_mut(|s| s.phase = "interrupted".into());
                        Ok(InteractiveTurnWorkflowOutput {
                            session_id: input.session_id,
                            turn_id: input.turn_id,
                            run_id: input.run_id,
                            state: SessionTurnState::Interrupted,
                            lease_acquired: true,
                            lease_released,
                            interrupted: true,
                            interrupt_reason: Some(reason),
                            error_summary: None,
                            committed_events: 0,
                            yielded_awaiting_operator: false,
                            yield_reason: None,
                        })
                    } else {
                        let err_msg = err.to_string();
                        let err_lower = err_msg.to_ascii_lowercase();
                        let (failure_bucket, fault_code) =
                            if err_lower.contains("timeout") || err_lower.contains("timedout") {
                                ("timeout_exceeded", Some("activity_timeout"))
                            } else {
                                ("runner_fault", Some("activity_failed"))
                            };
                        mark_turn_failed_best_effort(
                            ctx,
                            &input.session_id,
                            &input.turn_id,
                            failure_bucket,
                            fault_code,
                            &err_msg,
                        )
                        .await;
                        ctx.state_mut(|s| s.phase = "failed".into());
                        Ok(InteractiveTurnWorkflowOutput {
                            session_id: input.session_id,
                            turn_id: input.turn_id,
                            run_id: input.run_id,
                            state: SessionTurnState::Failed,
                            lease_acquired: true,
                            lease_released,
                            interrupted: false,
                            interrupt_reason: None,
                            error_summary: Some(err_msg),
                            committed_events: 0,
                            yielded_awaiting_operator: false,
                            yield_reason: None,
                        })
                    }
                }
            };
        }

        unreachable!("interactive turn loop always returns")
    }

    /// Capacity lease grant notification delivered by `CapacityCoordinatorWorkflow` when the
    /// requested `CliSlotKind` is admitted without redirection.
    #[signal(name = "lease_granted")]
    pub fn lease_granted(&mut self, _ctx: &mut SyncWorkflowContext<Self>, run_id: RunId) {
        self.granted_lease_run_id = Some(run_id);
    }

    /// Capacity lease grant notification delivered by `CapacityCoordinatorWorkflow` when the
    /// lease is admitted with an explicit CLI slot notice.
    #[signal(name = "lease_granted_with_slot")]
    pub fn lease_granted_with_slot(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        notice: LeaseGrantNotice,
    ) {
        self.granted_lease_run_id = Some(notice.run_id);
        self.granted_cli_slot = notice.cli_slot;
    }

    /// Operator interrupt signal cancelling either a queued lease wait or an in-flight turn.
    #[signal(name = "interrupt_turn")]
    pub fn interrupt_turn(&mut self, _ctx: &mut SyncWorkflowContext<Self>, reason: String) {
        let trimmed = reason.trim();
        let normalized = if trimmed.is_empty() {
            "operator".to_string()
        } else {
            trimmed.to_string()
        };
        if self.interrupt_reason.is_none() {
            self.interrupt_reason = Some(normalized);
        }
    }

    /// Inspect current phase, lease state, and interrupt reason.
    #[query(name = "status")]
    pub fn status(&self, _ctx: &WorkflowContextView) -> InteractiveTurnStatus {
        InteractiveTurnStatus {
            session_id: self.session_id.clone(),
            turn_id: self.turn_id.clone(),
            run_id: self.run_id,
            phase: self.phase.clone(),
            lease_held: self.lease_held,
            granted_cli_slot: self.granted_cli_slot,
            interrupt_reason: self.interrupt_reason.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_workflow_id_matches_spec_2_5() {
        assert_eq!(
            session_turn_workflow_id("ses_01abc", "trn_01xyz"),
            "session-turn/ses_01abc/trn_01xyz"
        );
    }

    #[test]
    fn timeout_clamping_enforces_20m_default_and_60s_to_35m_bounds() {
        assert_eq!(clamp_interactive_turn_timeout_secs(None), 1_200);
        assert_eq!(clamp_interactive_turn_timeout_secs(Some(0)), 60);
        assert_eq!(clamp_interactive_turn_timeout_secs(Some(30)), 60);
        assert_eq!(clamp_interactive_turn_timeout_secs(Some(900)), 900);
        assert_eq!(clamp_interactive_turn_timeout_secs(Some(2_100)), 2_100);
        assert_eq!(clamp_interactive_turn_timeout_secs(Some(9_999)), 2_100);
    }
}
