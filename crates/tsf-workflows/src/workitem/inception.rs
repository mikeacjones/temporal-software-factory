//! Two-stage zero-repository greenfield Project inception (`workitem/inception/<ulid>`,
//! Spec §2.1 #5, ADR-0011, `#35`).
//!
//! - **Stage 1**: Dispatches a P3 read-only `AgentTaskRole::Inception` child `RunWorkflow`
//!   whose `submit_proposal(InceptionSlugs)` is live-validated against `GET /repos/{owner}/{slug}`
//!   and host `projects.toml`. Once Stage 1 finishes, `RunWorkflow` releases its Runner and CLI
//!   leases, and `WorkItemWorkflow` parks via `ctx.wait_condition` at **zero Runner and zero CLI
//!   slot cost** until `pick_inception_slug` arrives (or auto-selects candidate `#1` under `--yes`).
//! - **Stage 2**: Executes retryable `OrchestratorActivities::provision_repository` on
//!   `orchestrator` without re-running Stage 1 on transient GitHub retries.

use std::pin::pin;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_workflow::{
    ActivityOptions, ChildWorkflowCancellationType, ChildWorkflowOptions,
    WorkflowCancellationToken, WorkflowContext, WorkflowResult,
};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::RunnerPool;
use tsf_policy::fault::{FailureBucket, FaultCode, FaultContext, RetryAction, classify_fault};
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::implement::{QuotaPauseDecision, evaluate_quota_pause};
use tsf_policy::inception::{
    InceptionOwner, InceptionVisibility, build_inception_prompt_packet,
    build_inception_system_prompt, resolve_inception_slug_choice,
};
use tsf_policy::mcp::{AgentTaskRole, InceptionSlugsProposal, RunProposal, SlugOption};
use tsf_policy::workitem::WorkItemKind;

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    BrokerContextSnapshot, ExecuteAgentRunOutput, OrchestratorActivities, ProvisionRepositoryInput,
    ProvisionRepositoryOutput, ReportOpsFaultInput,
};
use crate::run::{RunAgentTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::select::{RaceOutcome, race_biased};

use super::{
    WorkItemWorkflow, WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    allocate_deterministic_run_id, deterministic_workflow_time_ms,
};

/// Input specification for `WorkItemKind::Inception` (`workitem/inception/<ulid>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InceptionWorkflowSpec {
    pub inception_id: String,
    pub idea: String,
    #[serde(default)]
    pub owner: InceptionOwner,
    #[serde(default)]
    pub visibility: InceptionVisibility,
    /// When `true` (`tsf ctl project new --yes`), automatically picks candidate `#1` without pausing.
    #[serde(default)]
    pub auto_accept_first: bool,
    /// Target Runner pool seeded into `.tsf.toml` in Stage 2 (Stage 1 slug proposal stays on `linux-standard`).
    #[serde(default)]
    pub pool: RunnerPool,
}

/// Operator signal payload selecting one of the 3 Stage-1 slug options (`"1"`, `"2"`, `"3"`, or exact slug).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PickInceptionSlugSignal {
    pub choice: String,
}

/// Queryable inception state exposed inside [`WorkItemWorkflowSnapshot::inception`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InceptionSnapshot {
    pub inception_id: String,
    pub owner: InceptionOwner,
    pub visibility: InceptionVisibility,
    #[serde(default)]
    pub pool: RunnerPool,
    #[serde(default)]
    pub candidates: Vec<SlugOption>,
    #[serde(default)]
    pub summary_md: String,
    #[serde(default)]
    pub pending_choice: Option<String>,
    #[serde(default)]
    pub choice_error: Option<String>,
    #[serde(default)]
    pub selected_slug: Option<String>,
    #[serde(default)]
    pub selected_rationale: Option<String>,
    #[serde(default)]
    pub provisioned: Option<ProvisionRepositoryOutput>,
    #[serde(default)]
    pub error_detail: Option<String>,
}

enum Stage1ChildResult {
    Completed(Box<ExecuteAgentRunOutput>),
    Cancelled,
}

async fn run_stage1_child(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    spec: &InceptionWorkflowSpec,
) -> WorkflowResult<Stage1ChildResult> {
    let run_id = allocate_deterministic_run_id(ctx);
    let child_wf_id = run_id.workflow_id();
    let child_token = WorkflowCancellationToken::new();

    let system_prompt = build_inception_system_prompt(spec.owner, spec.visibility);
    let prompt_packet = build_inception_prompt_packet(
        &spec.inception_id,
        spec.owner,
        spec.visibility,
        &spec.idea,
    );

    let tier = RoutingTier::Standard;
    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(input.workitem_id.clone()),
        project_id: input.project_id.clone(),
        task_kind: RunTaskKind::Agent(RunAgentTaskInput {
            owner: spec.owner.as_str().to_string(),
            repo: "_inception".into(),
            git_host: None,
            role: AgentTaskRole::Inception,
            tier,
            base_sha: String::new(),
            head_sha: None,
            system_prompt,
            prompt: prompt_packet.clone(),
            context_markdown: Some(prompt_packet),
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: Some(15),
            extra_refspecs: Vec::new(),
            checkout_target: None,
            immutable_globs: Vec::new(),
            max_screenshots: Some(0),
            agy_in_flight: 0,
            claude_in_flight: 0,
            cli_slot: Some(preferred_cli_slot(tier)),
            broker_context: Box::new(BrokerContextSnapshot::default()),
            priority: LeasePriority::P3,
            max_project_workitems: input.max_project_workitems,
            verification_contract: None,
            contract_sha256: None,
            autonomy_mode: input.autonomy_mode,
            resolved_plan: None,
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
    match race_biased(&mut result_fut, ctx.wait_condition(|s| s.closed)).await {
        RaceOutcome::First(child_res) => match child_res {
            Ok(run_out) if !run_out.cancelled => match run_out.agent_outcome {
                Some(agent_out) => Ok(Stage1ChildResult::Completed(Box::new(agent_out))),
                None => Ok(Stage1ChildResult::Cancelled),
            },
            _ => Ok(Stage1ChildResult::Cancelled),
        },
        RaceOutcome::Second(_) => {
            child_token.cancel_with_reason("inception cancelled while Stage 1 running");
            let _ = (&mut result_fut).await;
            Ok(Stage1ChildResult::Cancelled)
        }
    }
}

async fn execute_stage1_with_retry(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    spec: &InceptionWorkflowSpec,
) -> WorkflowResult<Option<InceptionSlugsProposal>> {
    loop {
        ctx.state_mut(|s| {
            s.phase_label = "running_inception_stage1".into();
        });

        let agent_out = match run_stage1_child(ctx, input, spec).await? {
            Stage1ChildResult::Completed(out) => *out,
            Stage1ChildResult::Cancelled => {
                ctx.state_mut(|s| {
                    s.phase_label = "cancelled".into();
                });
                return Ok(None);
            }
        };

        if agent_out.succeeded
            && let Some(RunProposal::InceptionSlugs(slugs)) = agent_out.proposal
        {
            ctx.state_mut(|s| {
                s.consecutive_runner_faults = 0;
                s.completed_implement_runs = s.completed_implement_runs.saturating_add(1);
            });
            return Ok(Some(slugs));
        }

        let fault = agent_out.fault_code.unwrap_or(FaultCode::SchemaProposalInvalid);
        let detail = agent_out
            .error_detail
            .unwrap_or_else(|| format!("Inception Stage 1 failed ({})", fault.as_str()));

        // Handle <= 24h QuotaExhausted pause quietly before escalating.
        if fault == FaultCode::QuotaExhausted {
            let now_ms = deterministic_workflow_time_ms(ctx);
            let max_wait_ms = input.timing.max_quota_pause_secs.saturating_mul(1_000);
            if let QuotaPauseDecision::SleepUntil {
                wait_ms,
                resume_at_ms,
            } = evaluate_quota_pause(now_ms, agent_out.quota_exhausted_reset_ms, max_wait_ms)
            {
                ctx.state_mut(|s| {
                    s.quota_resume_at_ms = Some(resume_at_ms);
                    s.phase_label = "paused_quota".into();
                });
                match race_biased(
                    ctx.timer(Duration::from_millis(wait_ms)),
                    ctx.wait_condition(|s| s.closed),
                )
                .await
                {
                    RaceOutcome::First(_) => {
                        ctx.state_mut(|s| s.quota_resume_at_ms = None);
                        continue;
                    }
                    RaceOutcome::Second(_) => {
                        ctx.state_mut(|s| {
                            s.quota_resume_at_ms = None;
                            s.phase_label = "cancelled".into();
                        });
                        return Ok(None);
                    }
                }
            }
        }

        // 1x quiet retry on transient RunnerFault (`StartFailed` / `RunnerReaped`).
        let prev_faults = ctx.state(|s| s.consecutive_runner_faults);
        let policy = classify_fault(
            fault,
            &FaultContext {
                consecutive_runner_faults: prev_faults,
                persistent_transient_duration_ms: 0,
                quota_wait_duration_ms: None,
                autonomy_mode: input.autonomy_mode,
            },
        );
        if policy.bucket == FailureBucket::RunnerFault
            && matches!(policy.retry_action, RetryAction::FreshRunnerRetryOnce)
        {
            ctx.state_mut(|s| {
                s.consecutive_runner_faults = s.consecutive_runner_faults.saturating_add(1);
            });
            continue;
        }

        if policy.global_ops.file_tsf_ops_ticket {
            let ops_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                .build();
            let _ = ctx
                .execute_activity(
                    OrchestratorActivities::report_ops_fault,
                    ReportOpsFaultInput {
                        fault_code: fault,
                        summary: format!(
                            "Inception `{}` Stage 1 halted with {}",
                            spec.inception_id,
                            fault.as_str()
                        ),
                        detail: detail.clone(),
                        workitem_id: Some(input.workitem_id.clone()),
                        run_id: Some(agent_out.run_id),
                    },
                    ops_opts,
                )
                .await?;
        }

        ctx.state_mut(|s| {
            s.halted = true;
            s.last_fault_code = Some(fault);
            s.phase_label = "halted".into();
            if let Some(st) = &mut s.inception_state {
                st.error_detail = Some(detail);
            }
        });
        return Ok(None);
    }
}

/// Execute the complete two-stage `WorkItemKind::Inception` lifecycle (`workitem/inception/<ulid>`).
pub(crate) async fn run_inception(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: WorkItemWorkflowInput,
) -> WorkflowResult<WorkItemWorkflowSnapshot> {
    let Some(spec) = input.inception.clone() else {
        ctx.state_mut(|s| {
            s.workitem_id = input.workitem_id.clone();
            s.kind = Some(WorkItemKind::Inception);
            s.halted = true;
            s.phase_label = "halted".into();
            s.inception_state = Some(InceptionSnapshot {
                error_detail: Some("missing InceptionWorkflowSpec on WorkItemWorkflowInput".into()),
                ..InceptionSnapshot::default()
            });
        });
        return Ok(ctx.state(|s| s.snapshot_state(WorkItemKind::Inception)));
    };

    ctx.state_mut(|s| {
        s.workitem_id = input.workitem_id.clone();
        s.kind = Some(WorkItemKind::Inception);
        s.epoch_id = 1;
        s.phase_label = "running_inception_stage1".into();
        s.inception_state = Some(InceptionSnapshot {
            inception_id: spec.inception_id.clone(),
            owner: spec.owner,
            visibility: spec.visibility,
            pool: spec.pool,
            ..InceptionSnapshot::default()
        });
    });

    // Stage 1: Fast read-only `Inception` agent Run proposing 3 live-collision-checked slugs.
    let Some(slugs_proposal) = execute_stage1_with_retry(ctx, &input, &spec).await? else {
        return Ok(ctx.state(|s| s.snapshot_state(WorkItemKind::Inception)));
    };

    let candidates = slugs_proposal.candidates.clone();
    ctx.state_mut(|s| {
        if let Some(st) = &mut s.inception_state {
            st.candidates = slugs_proposal.candidates;
            st.summary_md = slugs_proposal.summary_md;
        }
    });

    // Operator confirmation gate (zero Runner and zero CLI slot cost while parked!).
    let chosen: SlugOption = if spec.auto_accept_first {
        candidates[0].clone()
    } else {
        ctx.state_mut(|s| {
            s.phase_label = "awaiting_slug_choice".into();
        });
        loop {
            ctx.wait_condition(|s| {
                s.closed
                    || s.inception_state
                        .as_ref()
                        .and_then(|st| st.pending_choice.as_ref())
                        .is_some()
            })
            .await?;

            if ctx.state(|s| s.closed) {
                ctx.state_mut(|s| {
                    s.phase_label = "cancelled".into();
                });
                return Ok(ctx.state(|s| s.snapshot_state(WorkItemKind::Inception)));
            }

            let raw_choice = ctx
                .state_mut(|s| {
                    s.inception_state
                        .as_mut()
                        .and_then(|st| st.pending_choice.take())
                })
                .unwrap_or_default();

            match resolve_inception_slug_choice(&raw_choice, &candidates) {
                Ok(picked) => {
                    ctx.state_mut(|s| {
                        if let Some(st) = &mut s.inception_state {
                            st.choice_error = None;
                        }
                    });
                    break picked;
                }
                Err(err_msg) => {
                    ctx.state_mut(|s| {
                        if let Some(st) = &mut s.inception_state {
                            st.choice_error = Some(err_msg);
                        }
                    });
                }
            }
        }
    };

    // Stage 2: Retryable `ProvisionRepository` activity on `orchestrator`.
    ctx.state_mut(|s| {
        s.phase_label = "provisioning_repository".into();
        if let Some(st) = &mut s.inception_state {
            st.selected_slug = Some(chosen.slug.clone());
            st.selected_rationale = Some(chosen.rationale.clone());
        }
    });

    let prov_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(180))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let prov_req = ProvisionRepositoryInput {
        inception_id: spec.inception_id,
        workitem_id: input.workitem_id,
        owner: spec.owner,
        slug: chosen.slug,
        rationale: chosen.rationale,
        visibility: spec.visibility,
        idea: spec.idea,
        pool: spec.pool,
    };

    match ctx
        .execute_activity(OrchestratorActivities::provision_repository, prov_req, prov_opts)
        .await
    {
        Ok(prov_out) => {
            ctx.state_mut(|s| {
                s.active_head_sha = Some(prov_out.seed_commit_sha.clone());
                s.closed = true;
                s.phase_label = "completed".into();
                if let Some(st) = &mut s.inception_state {
                    st.provisioned = Some(prov_out);
                    st.error_detail = None;
                }
            });
        }
        Err(err) => {
            ctx.state_mut(|s| {
                s.halted = true;
                s.phase_label = "halted".into();
                if let Some(st) = &mut s.inception_state {
                    st.error_detail = Some(err.to_string());
                }
            });
        }
    }

    Ok(ctx.state(|s| s.snapshot_state(WorkItemKind::Inception)))
}
