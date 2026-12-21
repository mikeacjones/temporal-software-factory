//! Paired `primary` ↔ `public_release` orchestration (`WorkItemKind::PublicRelease`,
//! Spec §1.4, §2.1 #12, §2.2 #2, `#45`):
//! - Inbound fenced `<untrusted_public_issue>` mirroring (`workitem/<owner>/<primary>/public-intake/...`)
//! - Two-step zero-bot `Public Release` pipeline (`workitem/<owner>/<primary>/release/<vX.Y.Z>`)

use std::pin::pin;
use std::time::Duration;

use temporalio_workflow::{
    ActivityOptions, ChildWorkflowCancellationType, ChildWorkflowOptions, RetryPolicy,
    WorkflowCancellationToken, WorkflowContext, WorkflowResult,
};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::RunnerPool;
use tsf_policy::execution_plan::{PlatformId, ResolvedExecutionPlan};
use tsf_policy::fault::{
    CheckRunConclusion, FailureBucket, FaultCode, FaultContext, RetryAction, classify_fault,
};
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::id::RunId;
use tsf_policy::implement::{QuotaPauseDecision, evaluate_quota_pause};
use tsf_policy::mcp::{AgentTaskRole, CodeChangeProposal, RunProposal};
use tsf_policy::public_release::SemverReleaseTag;
use tsf_policy::webhook::{RoutedWebhookDetail, parse_routed_webhook_detail};
use tsf_policy::workitem::WorkItemKind;

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    BrokerContextSnapshot, ExecuteAgentRunOutput, ExecuteCheckRunOutput, ExecutionPlanTaskKind,
    FinalizePublicReleaseInput, IngestPublicIssueInput, OrchestratorActivities,
    PreparePublicReleaseTreeInput, PreparePublicReleaseTreeOutput, PublishPublicReleasePrInput,
    ReportOpsFaultInput, ResolveExecutionPlanInput, ResolvedCheckGroupPlan,
    StageAndScanPublicReleaseInput,
};
use crate::run::{
    RunAgentTaskInput, RunCheckTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput,
};
use crate::select::{RaceOutcome, race_biased};

use super::check::aggregate_check_group_outcomes;
use super::{
    WorkItemWorkflow, WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    allocate_deterministic_run_id, deterministic_workflow_time_ms,
};

/// Distinct Temporal patch marker enabling Phase 4C grouped execution on the public-release
/// clean-room Check path so multi-group `.tsf.toml` v2 repos execute every Check group on its own
/// admitted child `RunWorkflow` while preserving replay of pre-patch histories.
pub const P4C_PUBLIC_RELEASE_CHECK_GROUPS_PATCH: &str = "p4c_public_release_check_groups_v1";

fn is_public_intake_workflow_id(workitem_id: &str) -> bool {
    workitem_id.contains("/public-intake/")
}

fn extract_tag_from_workitem_id(workitem_id: &str) -> Option<SemverReleaseTag> {
    let (_, tag_part) = workitem_id.rsplit_once("/release/")?;
    SemverReleaseTag::parse(tag_part)
}

pub(crate) async fn run_public_release_workitem(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: WorkItemWorkflowInput,
) -> WorkflowResult<WorkItemWorkflowSnapshot> {
    ctx.state_mut(|s| {
        s.workitem_id = input.workitem_id.clone();
        s.primary_owner = input.owner.clone();
        s.primary_repo = input.repo.clone();
        s.kind = Some(WorkItemKind::PublicRelease);
        if s.epoch_id == 0 {
            s.epoch_id = 1;
        }
    });

    if is_public_intake_workflow_id(&input.workitem_id) {
        return run_public_issue_intake(ctx, input).await;
    }

    run_public_release_pipeline(ctx, input).await
}

async fn run_public_issue_intake(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: WorkItemWorkflowInput,
) -> WorkflowResult<WorkItemWorkflowSnapshot> {
    ctx.state_mut(|s| {
        s.phase_label = "ingesting_public_issue".into();
    });

    ctx.wait_condition(|s| s.closed || !s.mailbox.is_empty())
        .await?;

    while let Some(sig) = ctx.state_mut(|s| {
        if s.mailbox.is_empty() {
            None
        } else {
            Some(s.mailbox.remove(0))
        }
    }) {
        let Some(RoutedWebhookDetail::PublicIssueIntake {
            public_issue_number,
            title,
            body,
            author_login,
            latest_comment,
        }) = parse_routed_webhook_detail(&sig.payload_summary)
        else {
            continue;
        };

        let public_owner = sig.source_owner.unwrap_or_else(|| input.owner.clone());
        let public_repo = sig.source_repo.unwrap_or_else(|| input.repo.clone());
        let now_ms = sig
            .received_at_ms
            .unwrap_or_else(|| deterministic_workflow_time_ms(ctx) as i64);

        let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
            .task_queue(ORCHESTRATOR_TASK_QUEUE)
            .build();
        let out = ctx
            .execute_activity(
                OrchestratorActivities::ingest_public_issue,
                IngestPublicIssueInput {
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    primary_owner: input.owner.clone(),
                    primary_repo: input.repo.clone(),
                    public_owner,
                    public_repo,
                    public_issue_number,
                    author_login,
                    title,
                    body,
                    latest_comment,
                    now_ms,
                },
                opts,
            )
            .await?;

        ctx.state_mut(|s| {
            s.last_issue_number = out.primary_issue_number;
        });
    }

    ctx.state_mut(|s| {
        s.closed = true;
        s.phase_label = "completed".into();
    });
    Ok(ctx.state(|s| s.snapshot_state(WorkItemKind::PublicRelease)))
}

enum ReleaseChildOutcome<T> {
    Completed(Box<T>),
    Cancelled,
}

async fn run_public_docs_agent_child(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    prep: &PreparePublicReleaseTreeOutput,
) -> WorkflowResult<ReleaseChildOutcome<ExecuteAgentRunOutput>> {
    let run_id = allocate_deterministic_run_id(ctx);
    let child_wf_id = run_id.workflow_id();
    let child_token = WorkflowCancellationToken::new();
    let tier = RoutingTier::Standard;

    let mut extra_refspecs = Vec::new();
    if let Some(base_sha) = &prep.public_base_sha {
        extra_refspecs.push(base_sha.clone());
    }

    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(input.workitem_id.clone()),
        project_id: input.project_id.clone(),
        task_kind: RunTaskKind::Agent(RunAgentTaskInput {
            owner: prep.public_owner.clone(),
            repo: prep.public_repo.clone(),
            git_host: None,
            role: AgentTaskRole::PublicRelease,
            tier,
            base_sha: prep.pre_agent_sha.clone(),
            head_sha: None,
            system_prompt: prep.system_prompt.clone(),
            prompt: prep.prompt_packet_md.clone(),
            context_markdown: Some(prep.prompt_packet_md.clone()),
            pool: RunnerPool::LinuxStandard,
            timeout_minutes: Some(prep.timeout_minutes.min(20)),
            extra_refspecs,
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
            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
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
        RaceOutcome::First(Ok(run_out)) if !run_out.cancelled => match run_out.agent_outcome {
            Some(agent_out) => Ok(ReleaseChildOutcome::Completed(Box::new(agent_out))),
            None => Ok(ReleaseChildOutcome::Cancelled),
        },
        RaceOutcome::First(_) => Ok(ReleaseChildOutcome::Cancelled),
        RaceOutcome::Second(_) => {
            child_token.cancel_with_reason("public release cancelled while doc-update Run active");
            let _ = (&mut result_fut).await;
            Ok(ReleaseChildOutcome::Cancelled)
        }
    }
}

async fn run_single_public_clean_room_check_child(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    prep: &PreparePublicReleaseTreeOutput,
    candidate_check_sha: &str,
    resolved_plan: Option<ResolvedExecutionPlan>,
    check_group_name: Option<String>,
) -> WorkflowResult<ReleaseChildOutcome<(ExecuteCheckRunOutput, Option<String>)>> {
    let run_id = allocate_deterministic_run_id(ctx);
    let child_wf_id = run_id.workflow_id();
    let child_token = WorkflowCancellationToken::new();

    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(input.workitem_id.clone()),
        project_id: input.project_id.clone(),
        task_kind: RunTaskKind::Check(RunCheckTaskInput {
            owner: prep.public_owner.clone(),
            repo: prep.public_repo.clone(),
            git_host: None,
            head_sha: candidate_check_sha.to_string(),
            base_sha: prep.public_base_sha.clone(),
            pr_number: None,
            is_base_check: false,
            pool: prep.primary_pool,
            timeout_minutes: Some(prep.timeout_minutes),
            extra_refspecs: vec![format!("tsf-primary-config:{}", prep.primary_tag_sha)],
            checkout_target: None,
            priority: LeasePriority::P1,
            max_project_workitems: input.max_project_workitems,
            verification_contract: None,
            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
            climb_name: None,
            resolved_plan,
            check_group_name,
            config_source_ref: Some(format!("tsf-primary-config:{}", prep.primary_tag_sha)),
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
        RaceOutcome::First(Ok(run_out)) if !run_out.cancelled => match run_out.check_outcome {
            Some(check_out) => Ok(ReleaseChildOutcome::Completed(Box::new((
                check_out,
                run_out.executed_platform_id,
            )))),
            None => Ok(ReleaseChildOutcome::Cancelled),
        },
        RaceOutcome::First(_) => Ok(ReleaseChildOutcome::Cancelled),
        RaceOutcome::Second(_) => {
            child_token.cancel_with_reason("public release cancelled while clean-room Check active");
            let _ = (&mut result_fut).await;
            Ok(ReleaseChildOutcome::Cancelled)
        }
    }
}

async fn run_public_clean_room_check_child(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    prep: &PreparePublicReleaseTreeOutput,
    candidate_check_sha: &str,
) -> WorkflowResult<ReleaseChildOutcome<ExecuteCheckRunOutput>> {
    if ctx.patched(P4C_PUBLIC_RELEASE_CHECK_GROUPS_PATCH) {
        let plan_run_id = allocate_deterministic_run_id(ctx);
        let plan_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
            .task_queue(ORCHESTRATOR_TASK_QUEUE)
            .retry_policy(RetryPolicy::builder().maximum_attempts(3).build())
            .build();
        let plan_req = ResolveExecutionPlanInput {
            run_id: plan_run_id,
            workitem_id: Some(input.workitem_id.clone()),
            project_id: input.project_id.clone(),
            owner: Some(prep.public_owner.clone()),
            repo: Some(prep.public_repo.clone()),
            git_host: None,
            commit_sha: Some(candidate_check_sha.to_string()),
            base_sha: None,
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: Some(format!("tsf-primary-config:{}", prep.primary_tag_sha)),
            check_group_name: None,
            fallback_pool: prep.primary_pool,
            requested_timeout_minutes: Some(prep.timeout_minutes),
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
            Ok(plan_out) if plan_out.check_groups.len() > 1 => {
                let mut group_outcomes: Vec<(ResolvedCheckGroupPlan, ExecuteCheckRunOutput)> =
                    Vec::with_capacity(plan_out.check_groups.len());
                for group in &plan_out.check_groups {
                    match run_single_public_clean_room_check_child(
                        ctx,
                        input,
                        prep,
                        candidate_check_sha,
                        Some(group.plan.clone()),
                        Some(group.name.clone()),
                    )
                    .await?
                    {
                        ReleaseChildOutcome::Cancelled => return Ok(ReleaseChildOutcome::Cancelled),
                        ReleaseChildOutcome::Completed(boxed) => {
                            let (out, executed_platform_id) = *boxed;
                            let hard_stop = out.forbidden_path_failure.is_some()
                                || out.disk_floor_refused.is_some();
                            let mut actual_group = group.clone();
                            if let Some(actual_plat) = executed_platform_id {
                                actual_group.plan.platform_id = PlatformId(actual_plat);
                            }
                            group_outcomes.push((actual_group, out));
                            if hard_stop {
                                break;
                            }
                        }
                    }
                }
                let (agg, _md) = aggregate_check_group_outcomes(&group_outcomes);
                return Ok(ReleaseChildOutcome::Completed(Box::new(agg)));
            }
            Ok(plan_out) => {
                let (resolved_plan, check_group_name) =
                    if let Some(only) = plan_out.check_groups.first() {
                        (Some(only.plan.clone()), Some(only.name.clone()))
                    } else {
                        (Some(plan_out.plan), None)
                    };
                return match run_single_public_clean_room_check_child(
                    ctx,
                    input,
                    prep,
                    candidate_check_sha,
                    resolved_plan,
                    check_group_name,
                )
                .await?
                {
                    ReleaseChildOutcome::Cancelled => Ok(ReleaseChildOutcome::Cancelled),
                    ReleaseChildOutcome::Completed(boxed) => {
                        Ok(ReleaseChildOutcome::Completed(Box::new(boxed.0)))
                    }
                };
            }
            Err(err) => {
                let err_msg =
                    format!("ResolveExecutionPlan failed for public release check: {err}");
                return Ok(ReleaseChildOutcome::Completed(Box::new(
                    ExecuteCheckRunOutput {
                        run_id: plan_run_id,
                        passed: false,
                        check_config_sha: String::new(),
                        flaky_reruns_allowed: 0,
                        failing_step: Some("resolve-execution-plan".into()),
                        exit_code: None,
                        raw_excerpt: err_msg.clone(),
                        preflight_failure: Some(
                            tsf_policy::triage::PreflightFailure::InvalidTsfToml(err_msg),
                        ),
                        runner_failure: None,
                        disk_floor_refused: None,
                        duration_ms: 0,
                        step_results: Vec::new(),
                        archive_path: None,
                        started_at_ms: 0,
                        finished_at_ms: 0,
                        adversarial_enabled: false,
                        force_human_merge: false,
                        policy_floor_relaxations: Vec::new(),
                        forbidden_path_failure: None,
                        climb_measurement: None,
                        executed_tests: None,
                        perf_guard_results: Vec::new(),
                        perf_evidence: None,
                        verified_companions: Vec::new(),
                        check_group_name: None,
                        failure_artifact_paths: Vec::new(),
                    },
                )));
            }
        }
    }

    match run_single_public_clean_room_check_child(
        ctx,
        input,
        prep,
        candidate_check_sha,
        None,
        None,
    )
    .await?
    {
        ReleaseChildOutcome::Cancelled => Ok(ReleaseChildOutcome::Cancelled),
        ReleaseChildOutcome::Completed(boxed) => {
            Ok(ReleaseChildOutcome::Completed(Box::new(boxed.0)))
        }
    }
}

async fn halt_public_release(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    fault: FaultCode,
    summary: String,
    detail: String,
    run_id: Option<RunId>,
) -> WorkflowResult<WorkItemWorkflowSnapshot> {
    let policy = classify_fault(
        fault,
        &FaultContext {
            consecutive_runner_faults: ctx.state(|s| s.consecutive_runner_faults),
            persistent_transient_duration_ms: 0,
            quota_wait_duration_ms: None,
            autonomy_mode: input.autonomy_mode,
        },
    );
    if policy.global_ops.file_tsf_ops_ticket {
        let ops_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
            .task_queue(ORCHESTRATOR_TASK_QUEUE)
            .build();
        let _ = ctx
            .execute_activity(
                OrchestratorActivities::report_ops_fault,
                ReportOpsFaultInput {
                    fault_code: fault,
                    summary,
                    detail,
                    workitem_id: Some(input.workitem_id.clone()),
                    run_id,
                },
                ops_opts,
            )
            .await?;
    }
    ctx.state_mut(|s| {
        s.halted = true;
        s.last_fault_code = Some(fault);
        s.phase_label = "halted".into();
    });
    Ok(ctx.state(|s| s.snapshot_state(WorkItemKind::PublicRelease)))
}

async fn execute_public_docs_stage(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    prep: &PreparePublicReleaseTreeOutput,
) -> WorkflowResult<Result<(Option<RunId>, Option<String>, Option<CodeChangeProposal>), (FaultCode, String, Option<RunId>)>>
{
    let agent_enabled = input.enable_implement_execution || input.coordinator_workflow_id.is_some();
    if !agent_enabled || prep.public_owned_paths.is_empty() {
        return Ok(Ok((None, None, None)));
    }

    loop {
        ctx.state_mut(|s| {
            s.phase_label = "running_public_release_docs".into();
        });

        let agent_out = match run_public_docs_agent_child(ctx, input, prep).await? {
            ReleaseChildOutcome::Completed(out) => *out,
            ReleaseChildOutcome::Cancelled => {
                return Ok(Err((
                    FaultCode::RunnerReaped,
                    "public release doc-update Run cancelled".into(),
                    None,
                )));
            }
        };

        if agent_out.succeeded
            && let Some(RunProposal::CodeChange(proposal)) = agent_out.proposal
        {
            ctx.state_mut(|s| {
                s.consecutive_runner_faults = 0;
                s.completed_implement_runs = s.completed_implement_runs.saturating_add(1);
            });
            return Ok(Ok((
                Some(agent_out.run_id),
                agent_out.bundle_path,
                Some(proposal),
            )));
        }

        let fault = agent_out.fault_code.unwrap_or(FaultCode::SchemaProposalInvalid);
        let detail = agent_out
            .error_detail
            .unwrap_or_else(|| format!("PublicRelease doc-update failed ({})", fault.as_str()));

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
                        return Ok(Err((fault, "cancelled while paused on quota".into(), Some(agent_out.run_id))));
                    }
                }
            }
        }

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

        return Ok(Err((fault, detail, Some(agent_out.run_id))));
    }
}

/// Result of Step 1 (sanitized extraction -> docs update -> leak scan -> clean-room Check ->
/// CAS-pushed PR), cleanly separated from tag-driven Step 2 (`finalize_public_release_step2`).
struct StagedPublicReleasePr {
    prep: PreparePublicReleaseTreeOutput,
    pr_number: u64,
    pr_body: String,
    final_tree_sha: String,
    signed_head_sha: String,
}

enum StageStep1Outcome {
    Staged(Box<StagedPublicReleasePr>),
    Terminated(Box<WorkItemWorkflowSnapshot>),
}

/// Step 1 staging helper: Layer-1 extraction + `asset_copies` -> scoped `PublicRelease` docs
/// update -> Layer-2 leak scan -> clean-room public `Check` -> CAS `--force-with-lease` push
/// and PR publication. Never merges the PR and never pushes any git tag.
async fn stage_public_release_step1(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    tag: &SemverReleaseTag,
    orch_opts: &ActivityOptions,
) -> WorkflowResult<StageStep1Outcome> {
    // Step 1A: Extract `include_paths` + Layer-1 `asset_copies` from `git archive <vX.Y.Z>`
    //          of `primary` while preserving `public_owned_paths` from `public_release`.
    let prep = match ctx
        .execute_activity(
            OrchestratorActivities::prepare_public_release_tree,
            PreparePublicReleaseTreeInput {
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                primary_owner: input.owner.clone(),
                primary_repo: input.repo.clone(),
                tag: tag.tag().to_string(),
            },
            orch_opts.clone(),
        )
        .await
    {
        Ok(prep) => prep,
        Err(err) => {
            let detail = err.to_string();
            let fault = if detail.contains(FaultCode::ForbiddenPath.as_str()) {
                FaultCode::ForbiddenPath
            } else {
                FaultCode::LeakScanRefused
            };
            let snap = halt_public_release(
                ctx,
                input,
                fault,
                format!("Public Release `{}` tree preparation halted", tag.tag()),
                detail,
                None,
            )
            .await?;
            return Ok(StageStep1Outcome::Terminated(Box::new(snap)));
        }
    };

    // Step 1B: Scoped doc-update agent Run strictly restricted to `public_owned_paths`.
    let (agent_run_id, agent_bundle_path, proposal) =
        match execute_public_docs_stage(ctx, input, &prep).await? {
            Ok(ok) => ok,
            Err((fault, detail, run_id)) => {
                if ctx.state(|s| s.closed) {
                    ctx.state_mut(|s| s.phase_label = "cancelled".into());
                    return Ok(StageStep1Outcome::Terminated(Box::new(
                        ctx.state(|s| s.snapshot_state(WorkItemKind::PublicRelease)),
                    )));
                }
                let snap = halt_public_release(
                    ctx,
                    input,
                    fault,
                    format!("Public Release `{}` doc-update halted", tag.tag()),
                    detail,
                    run_id,
                )
                .await?;
                return Ok(StageStep1Outcome::Terminated(Box::new(snap)));
            }
        };

    // Step 1C: Host `public_owned_paths` guard + fail-closed post-`asset_copies` Layer-2
    //          `forbidden_patterns` leak scan.
    ctx.state_mut(|s| {
        s.phase_label = "scanning_public_release_leaks".into();
    });
    let scan_out = ctx
        .execute_activity(
            OrchestratorActivities::stage_and_scan_public_release,
            StageAndScanPublicReleaseInput {
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                public_owner: prep.public_owner.clone(),
                public_repo: prep.public_repo.clone(),
                public_base_sha: prep.public_base_sha.clone(),
                tag: tag.tag().to_string(),
                pre_agent_sha: prep.pre_agent_sha.clone(),
                agent_run_id,
                agent_bundle_path,
                proposal,
            },
            orch_opts.clone(),
        )
        .await?;

    if !scan_out.passed {
        let fault = scan_out.fault_code.unwrap_or(FaultCode::LeakScanRefused);
        let detail = scan_out
            .fault_detail
            .unwrap_or_else(|| format!("Public release leak scan refused ({})", fault.as_str()));
        let snap = halt_public_release(
            ctx,
            input,
            fault,
            format!("Public Release `{}` refused by {}", tag.tag(), fault.as_str()),
            detail,
            agent_run_id,
        )
        .await?;
        return Ok(StageStep1Outcome::Terminated(Box::new(snap)));
    }

    // Step 1D: Clean-room build/test verification (`Check`) on the sanitized public tree
    //          (zero `tsf/check` GitHub Check Run ever posted on `public_release`).
    let checks_enabled = input.enable_check_execution || input.coordinator_workflow_id.is_some();
    if checks_enabled {
        loop {
            ctx.state_mut(|s| {
                s.phase_label = "running_public_clean_room_check".into();
            });
            let check_out = match run_public_clean_room_check_child(
                ctx,
                input,
                &prep,
                &scan_out.candidate_check_sha,
            )
            .await?
            {
                ReleaseChildOutcome::Completed(out) => *out,
                ReleaseChildOutcome::Cancelled => {
                    ctx.state_mut(|s| s.phase_label = "cancelled".into());
                    return Ok(StageStep1Outcome::Terminated(Box::new(
                        ctx.state(|s| s.snapshot_state(WorkItemKind::PublicRelease)),
                    )));
                }
            };

            if check_out.passed {
                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                    s.last_check_conclusion = Some(CheckRunConclusion::Success);
                });
                break;
            }

            if let Some(rf) = check_out.runner_failure {
                let fault = rf.fault_code();
                let prev = ctx.state(|s| s.consecutive_runner_faults);
                let policy = classify_fault(
                    fault,
                    &FaultContext {
                        consecutive_runner_faults: prev,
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
                let snap = halt_public_release(
                    ctx,
                    input,
                    fault,
                    format!("Public Release `{}` clean-room Check runner fault", tag.tag()),
                    check_out.raw_excerpt,
                    Some(check_out.run_id),
                )
                .await?;
                return Ok(StageStep1Outcome::Terminated(Box::new(snap)));
            }

            let fault = if check_out.preflight_failure.is_some() {
                FaultCode::CiRefused
            } else if check_out.disk_floor_refused.is_some() {
                FaultCode::DiskFloorRefused
            } else {
                FaultCode::CheckFailed
            };
            ctx.state_mut(|s| {
                s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                s.last_check_conclusion = Some(CheckRunConclusion::Failure);
            });
            let snap = halt_public_release(
                ctx,
                input,
                fault,
                format!("Public Release `{}` clean-room Check failed", tag.tag()),
                check_out.raw_excerpt,
                Some(check_out.run_id),
            )
            .await?;
            return Ok(StageStep1Outcome::Terminated(Box::new(snap)));
        }
    }

    // Step 1E: Author ONE disconnected `mikeacjones`-SSH-signed commit, push `release/<vX.Y.Z>`
    //          via CAS `--force-with-lease`, open `Release X.Y.Z` PR via host `gh`, and emit
    //          actionable `release-gate@1`.
    ctx.state_mut(|s| {
        s.phase_label = "publishing_public_release_pr".into();
    });
    let final_tree_sha = scan_out.final_tree_sha;
    let pub_out = ctx
        .execute_activity(
            OrchestratorActivities::publish_public_release_pr,
            PublishPublicReleasePrInput {
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                primary_owner: input.owner.clone(),
                primary_repo: input.repo.clone(),
                primary_tag_sha: prep.primary_tag_sha.clone(),
                public_owner: prep.public_owner.clone(),
                public_repo: prep.public_repo.clone(),
                public_base_branch: prep.public_base_branch.clone(),
                public_base_sha: prep.public_base_sha.clone(),
                tag: tag.tag().to_string(),
                final_tree_sha: final_tree_sha.clone(),
                pr_title: scan_out.pr_title,
                pr_body: scan_out.pr_body.clone(),
                run_id: agent_run_id,
            },
            orch_opts.clone(),
        )
        .await?;

    ctx.state_mut(|s| {
        s.active_head_sha = Some(pub_out.signed_head_sha.clone());
        s.last_pr_number = Some(pub_out.pr_number);
        s.branch_name = Some(pub_out.branch_name.clone());
        s.phase_label = "awaiting_release_merge".into();
    });

    Ok(StageStep1Outcome::Staged(Box::new(StagedPublicReleasePr {
        prep,
        pr_number: pub_out.pr_number,
        pr_body: scan_out.pr_body,
        final_tree_sha,
        signed_head_sha: pub_out.signed_head_sha,
    })))
}

/// Tag-driven Step 2 finalization: requires an explicit `merge_commit_sha` from the human-merged
/// public PR (fail-closed, never falling back to public `main` HEAD), pushes immutable tag
/// `vX.Y.Z`, invokes `gh release create --verify-tag`, and verifies HTTP `200` on `public_pages_urls`.
async fn finalize_public_release_step2(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    tag: &SemverReleaseTag,
    staged: StagedPublicReleasePr,
    merge_commit_sha: Option<String>,
    orch_opts: ActivityOptions,
) -> WorkflowResult<WorkItemWorkflowSnapshot> {
    let Some(verified_merge_sha) = merge_commit_sha
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
    else {
        return halt_public_release(
            ctx,
            input,
            FaultCode::SchemaProposalInvalid,
            format!(
                "Public Release `{}` finalization refused: missing merge_commit_sha",
                tag.tag()
            ),
            format!(
                "Fail-closed: merged PR #{} (staged head {}, tree {}) did not include an explicit merge_commit_sha; refusing fallback to {} HEAD",
                staged.pr_number,
                staged.signed_head_sha,
                staged.final_tree_sha,
                staged.prep.public_base_branch
            ),
            None,
        )
        .await;
    };

    let expected_tree_sha = staged.final_tree_sha.trim().to_string();
    if expected_tree_sha.is_empty() {
        return halt_public_release(
            ctx,
            input,
            FaultCode::SchemaProposalInvalid,
            format!(
                "Public Release `{}` finalization refused: missing expected_tree_sha",
                tag.tag()
            ),
            format!(
                "Fail-closed: staged PR #{} (head {}) is missing recorded final_tree_sha; refusing to finalize without tree verification",
                staged.pr_number, staged.signed_head_sha
            ),
            None,
        )
        .await;
    }

    ctx.state_mut(|s| {
        s.phase_label = "finalizing_public_release".into();
    });
    let finalize_out = ctx
        .execute_activity(
            OrchestratorActivities::finalize_public_release,
            FinalizePublicReleaseInput {
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                public_owner: staged.prep.public_owner,
                public_repo: staged.prep.public_repo,
                public_base_branch: staged.prep.public_base_branch,
                tag: tag.tag().to_string(),
                pr_number: staged.pr_number,
                merge_commit_sha: Some(verified_merge_sha),
                expected_tree_sha: Some(expected_tree_sha),
                release_notes_md: staged.pr_body,
            },
            orch_opts,
        )
        .await?;

    ctx.state_mut(|s| {
        s.active_head_sha = Some(finalize_out.tagged_sha);
        s.closed = true;
        s.phase_label = "completed".into();
    });
    Ok(ctx.state(|s| s.snapshot_state(WorkItemKind::PublicRelease)))
}

async fn run_public_release_pipeline(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: WorkItemWorkflowInput,
) -> WorkflowResult<WorkItemWorkflowSnapshot> {
    // Resolve SemVer tag from `workitem/<owner>/<primary>/release/<vX.Y.Z>` or initial signal.
    let mut release_tag = extract_tag_from_workitem_id(&input.workitem_id);
    if release_tag.is_none() {
        ctx.wait_condition(|s| s.closed || !s.mailbox.is_empty())
            .await?;
        release_tag = ctx.state(|s| {
            s.mailbox.iter().find_map(|sig| {
                match parse_routed_webhook_detail(&sig.payload_summary) {
                    Some(RoutedWebhookDetail::PublicReleaseTag { tag, .. })
                    | Some(RoutedWebhookDetail::PublicReleasePrClosed { tag, .. }) => {
                        SemverReleaseTag::parse(&tag)
                    }
                    _ => None,
                }
            })
        });
    }

    let Some(tag) = release_tag else {
        return halt_public_release(
            ctx,
            &input,
            FaultCode::SchemaProposalInvalid,
            format!("Invalid SemVer tag on PublicRelease workflow '{}'", input.workitem_id),
            "Expected strict SemVer vMAJOR.MINOR.PATCH tag".into(),
            None,
        )
        .await;
    };

    // Preserve any already-arrived `PublicReleasePrClosed` signal while draining initial `PublicReleaseTag` triggers.
    ctx.state_mut(|s| {
        s.mailbox.retain(|sig| {
            matches!(
                parse_routed_webhook_detail(&sig.payload_summary),
                Some(RoutedWebhookDetail::PublicReleasePrClosed { .. })
            )
        });
        s.phase_label = "preparing_public_release_tree".into();
        s.branch_name = Some(tag.release_branch_name());
    });

    let orch_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(180))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();

    let staged = match stage_public_release_step1(ctx, &input, &tag, &orch_opts).await? {
        StageStep1Outcome::Staged(s) => *s,
        StageStep1Outcome::Terminated(snap) => return Ok(*snap),
    };

    // Human Merge Gate (`0` Runner RAM, `0` CLI slots held while waiting for `mikeacjones` to merge).
    let merge_commit_sha = loop {
        ctx.wait_condition(|s| s.closed || !s.mailbox.is_empty())
            .await?;

        if ctx.state(|s| s.closed) {
            ctx.state_mut(|s| s.phase_label = "cancelled".into());
            return Ok(ctx.state(|s| s.snapshot_state(WorkItemKind::PublicRelease)));
        }

        let Some(sig) = ctx.state_mut(|s| {
            if s.mailbox.is_empty() {
                None
            } else {
                Some(s.mailbox.remove(0))
            }
        }) else {
            continue;
        };

        if let Some(RoutedWebhookDetail::PublicReleasePrClosed {
            tag: closed_tag,
            pr_number,
            merged,
            merge_commit_sha,
        }) = parse_routed_webhook_detail(&sig.payload_summary)
            && closed_tag == tag.tag()
            && pr_number == staged.pr_number
        {
            if !merged {
                ctx.state_mut(|s| {
                    s.closed = true;
                    s.phase_label = "cancelled".into();
                });
                return Ok(ctx.state(|s| s.snapshot_state(WorkItemKind::PublicRelease)));
            }
            break merge_commit_sha;
        }
    };

    finalize_public_release_step2(ctx, &input, &tag, staged, merge_commit_sha, orch_opts).await
}
