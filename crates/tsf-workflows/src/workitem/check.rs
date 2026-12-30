//! Deterministic `Check` Brake execution and six-gate pre-fix failure triage for [`WorkItemWorkflow`].

use std::pin::pin;
use std::time::Duration;

use temporalio_workflow::{
    ActivityOptions, ChildWorkflowCancellationType, ChildWorkflowOptions, RetryPolicy,
    WorkflowCancellationToken, WorkflowContext, WorkflowResult,
};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::execution_plan::{PlatformId, ResolvedExecutionPlan};
use tsf_policy::fault::{
    CheckRunConclusion, FaultCode, FaultContext, SurfacingMode, classify_fault,
};
use tsf_policy::perf_guard::compute_perf_fingerprint;
use tsf_policy::triage::{
    BaseCheckResult, CheckFailureTriageInput, ExitClass, FailureSignatureInput, FlakyRerunOutcome,
    TriageDecision, compute_failure_signature, evaluate_six_gate_triage_with_options,
};
use tsf_policy::trigger::BrakePublicationPolicy;
use tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN;

use crate::activities::{
    CheckStepResult, CiHealthKind, ClimbBaseScoreSnapshot, ExecuteCheckRunOutput,
    ExecutionPlanTaskKind, FetchWorkItemContextInput, FinalizeClimbCheckOutcomeInput,
    LookupBaseCheckCacheInput, LookupClimbBaseScoreInput, OrchestratorActivities,
    PerfEvidenceSnapshot, PersistBrakeOutcomeInput, PublishBrakeInput, PublishCheckEffectsInput,
    RecordBrakePublicationExhaustedInput, RecordClimbBaseScoreInput, ResolveExecutionPlanInput,
    ResolvedCheckGroupPlan,
};
use crate::run::{RunCheckTaskInput, RunTaskKind, RunWorkflow, RunWorkflowInput};
use crate::select::{RaceOutcome, race_biased};
use crate::{ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

use super::agent_lifecycle::ActiveChildRun;
use super::implement::fetch_workitem_context;
use super::{
    FailedCheckContext, PendingCheck, WorkItemWorkflow, WorkItemWorkflowInput,
    allocate_deterministic_run_id, deterministic_workflow_time_ms, short_sha,
};

/// Temporal patch marker enabling Phase 4B durable, independently retryable Brake
/// publication (`persist_brake_outcome` -> `publish_brake` -> optional exhaustion alert, Spec §2.6).
pub const P4B_DURABLE_BRAKE_PUBLICATION_PATCH: &str = "p4b_durable_brake_publication_v1";

/// Temporal patch marker enabling Phase 4C ordered `.tsf.toml` v2 Check group execution with
/// deterministic single-`tsf/check` Brake aggregation (Spec §3.2, §2.6, ADR-0021).
pub const P4C_CHECK_GROUPS_PATCH: &str = "p4c_check_groups_v1";

/// Distinct Temporal patch marker enabling Phase 4C grouped execution on the Gate-5 base-check
/// cache-miss path so any workflow history that already recorded `p4c_check_groups_v1` prior to
/// Gate-5 grouped execution replays deterministically.
pub const P4C_GATE5_BASE_CHECK_GROUPS_PATCH: &str = "p4c_gate5_base_check_groups_v1";

/// Distinct Temporal patch marker enabling Phase 4C grouped execution on the climb baseline
/// clean-room check cache-miss path so multi-group `.tsf.toml` v2 repos execute each group on its
/// own admitted child `RunWorkflow` while preserving replay of pre-patch histories.
pub const P4C_CLIMB_BASE_CHECK_GROUPS_PATCH: &str = "p4c_climb_base_check_groups_v1";

pub(crate) fn publish_brake_retry_policy(timing: WorkflowTimingConfig) -> RetryPolicy {
    if timing.stall_deadline_secs < 60 {
        RetryPolicy::builder()
            .initial_interval(Duration::from_millis(50))
            .maximum_interval(Duration::from_millis(200))
            .backoff_coefficient(2.0)
            .maximum_attempts(4)
            .build()
    } else {
        RetryPolicy::builder()
            .initial_interval(Duration::from_secs(2))
            .maximum_interval(Duration::from_secs(60))
            .backoff_coefficient(2.0)
            .maximum_attempts(6)
            .build()
    }
}

pub(crate) fn exhaust_brake_alert_retry_policy(timing: WorkflowTimingConfig) -> RetryPolicy {
    if timing.stall_deadline_secs < 60 {
        RetryPolicy::builder()
            .initial_interval(Duration::from_millis(50))
            .maximum_interval(Duration::from_millis(200))
            .backoff_coefficient(2.0)
            .maximum_attempts(4)
            .build()
    } else {
        RetryPolicy::builder()
            .initial_interval(Duration::from_secs(1))
            .maximum_interval(Duration::from_secs(15))
            .backoff_coefficient(2.0)
            .maximum_attempts(5)
            .build()
    }
}

pub(crate) enum ChildCheckResult {
    Completed {
        output: Box<ExecuteCheckRunOutput>,
        executed_platform_id: Option<String>,
    },
    Cancelled,
}

fn normalize_opt_str(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|s| !s.is_empty())
}

fn compute_effective_perf_sha(
    base_sha: Option<&str>,
    evidence: Option<&PerfEvidenceSnapshot>,
) -> Option<String> {
    let ev = evidence?;
    if let Some(fp) = normalize_opt_str(ev.perf_fingerprint.as_deref()) {
        return Some(fp.to_string());
    }
    let cfg_sha = ev.perf_config_sha.trim();
    let harness_sha = ev.harness_tree_sha.trim();
    if cfg_sha.is_empty() && harness_sha.is_empty() {
        return None;
    }
    let effective_base = normalize_opt_str(base_sha).unwrap_or_else(|| ev.base_sha.trim());
    Some(compute_perf_fingerprint(
        effective_base,
        cfg_sha,
        harness_sha,
    ))
}

fn record_green_check_cache(
    s: &mut WorkItemWorkflow,
    head_sha: &str,
    base_sha: Option<&str>,
    perf_evidence: Option<PerfEvidenceSnapshot>,
) {
    let effective_base = normalize_opt_str(base_sha)
        .or_else(|| {
            perf_evidence
                .as_ref()
                .and_then(|ev| normalize_opt_str(Some(ev.base_sha.as_str())))
        })
        .map(ToOwned::to_owned);
    let perf_sha = compute_effective_perf_sha(effective_base.as_deref(), perf_evidence.as_ref());

    s.last_green_check_sha = Some(head_sha.to_string());
    s.last_green_check_contract_sha256 = s.contract_sha256.clone();
    s.last_green_check_base_sha = effective_base;
    s.last_green_check_perf_sha = perf_sha;
    s.last_green_check_toolchain_fp = None;
    s.last_perf_evidence = perf_evidence;
}

fn clear_green_check_cache(s: &mut WorkItemWorkflow) {
    s.last_green_check_sha = None;
    s.last_green_check_contract_sha256 = None;
    s.last_green_check_base_sha = None;
    s.last_green_check_perf_sha = None;
    s.last_green_check_toolchain_fp = None;
    s.last_perf_evidence = None;
}

fn can_skip_green_check_v2(
    s: &WorkItemWorkflow,
    head_sha: &str,
    pending_base_sha: Option<&str>,
    refreshed_base_sha: Option<&str>,
) -> bool {
    if s.last_green_check_sha.as_deref() != Some(head_sha)
        || s.last_green_check_contract_sha256 != s.contract_sha256
    {
        return false;
    }

    let last_base = normalize_opt_str(s.last_green_check_base_sha.as_deref());
    let pending_base = normalize_opt_str(pending_base_sha);
    if last_base != pending_base {
        return false;
    }
    if let Some(refreshed_base) = normalize_opt_str(refreshed_base_sha)
        && last_base != Some(refreshed_base)
    {
        return false;
    }

    if s.last_green_check_toolchain_fp.is_some() {
        return false;
    }

    match &s.last_perf_evidence {
        None => s.last_green_check_perf_sha.is_none(),
        Some(ev) => {
            if !ev.head_sha.trim().is_empty() && ev.head_sha.trim() != head_sha {
                return false;
            }
            if !ev.base_sha.trim().is_empty() && last_base != Some(ev.base_sha.trim()) {
                return false;
            }
            if ev.results.iter().any(|r| r.verdict.is_blocking_failure()) {
                return false;
            }
            let expected_perf_sha = compute_effective_perf_sha(last_base, Some(ev));
            s.last_green_check_perf_sha == expected_perf_sha
        }
    }
}

/// Bundled parameters for launching a single child `Check` `RunWorkflow` (`run/<ulid>`).
pub(crate) struct ChildCheckRequest<'a> {
    pub owner: &'a str,
    pub repo: &'a str,
    pub git_host: Option<String>,
    pub target_sha: &'a str,
    pub base_sha: Option<String>,
    pub pr_number: Option<u64>,
    pub is_base_check: bool,
    pub watch_head_sha: &'a str,
    pub climb_name: Option<String>,
    pub resolved_plan: Option<ResolvedExecutionPlan>,
    pub check_group_name: Option<String>,
}

async fn execute_child_check_run(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    req: ChildCheckRequest<'_>,
) -> WorkflowResult<ChildCheckResult> {
    if !crate::workitem::wait_while_project_paused(ctx).await? {
        return Ok(ChildCheckResult::Cancelled);
    }
    let run_id = allocate_deterministic_run_id(ctx);
    let child_wf_id = run_id.workflow_id();
    let child_token = WorkflowCancellationToken::new();

    let checkout_target = if let Some(pr) = req.pr_number
        && !req.is_base_check
    {
        Some(crate::run::pr_head_checkout_target_for_host(
            req.git_host.as_deref(),
            req.owner,
            req.repo,
            pr,
            Some(req.target_sha.to_string()),
        ))
    } else {
        None
    };

    let verification_contract = if req.is_base_check {
        None
    } else {
        ctx.state(|s| s.verification_contract.clone())
    };

    let child_input = RunWorkflowInput {
        run_id,
        workitem_id: Some(input.workitem_id.clone()),
        project_id: input.project_id.clone(),
        task_kind: RunTaskKind::Check(RunCheckTaskInput {
            owner: req.owner.to_string(),
            repo: req.repo.to_string(),
            git_host: req.git_host.clone(),
            head_sha: req.target_sha.to_string(),
            base_sha: req.base_sha,
            pr_number: req.pr_number,
            is_base_check: req.is_base_check,
            pool: input.default_pool,
            timeout_minutes: None,
            extra_refspecs: Vec::new(),
            checkout_target,
            priority: LeasePriority::P1,
            max_project_workitems: input.max_project_workitems,
            verification_contract,
            autonomy_mode: input.autonomy_mode,
            climb_name: req.climb_name,
            resolved_plan: req.resolved_plan,
            check_group_name: req.check_group_name,
            config_source_ref: None,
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
                            Ok(ChildCheckResult::Completed {
                                output: Box::new(check_out),
                                executed_platform_id: run_out.executed_platform_id,
                            })
                        } else {
                            Ok(ChildCheckResult::Cancelled)
                        }
                    }
                    Err(_) => Ok(ChildCheckResult::Cancelled),
                };
            }
            RaceOutcome::Second(_) => {
                let companion_queues = ctx.state(|s| s.mailbox_needs_companion_downstream_queues())
                    && ctx.patched(super::P4H_COMPANION_DOWNSTREAM_QUEUES_PATCH);
                let rework_budget_v2 = ctx
                    .state(|s| s.mailbox_has_conflict_rework_signal(input.enable_rework_execution))
                    && ctx.patched(super::REWORK_BUDGET_V2_PATCH);
                let should_cancel = ctx.state_mut(|s| {
                    s.process_mailbox_with_rework_opts_v3(
                        true,
                        input.enable_implement_execution,
                        input.enable_rework_execution,
                        ActiveChildRun::Check {
                            owner: req.owner,
                            repo: req.repo,
                            git_host: req.git_host.as_deref(),
                            head_sha: req.watch_head_sha,
                        },
                        true,
                        companion_queues,
                        false,
                        rework_budget_v2,
                    )
                });
                if should_cancel {
                    child_token.cancel_with_reason(
                        "superseded by newer head_sha, /tsf pause, or workitem closed",
                    );
                    cancelled_by_parent = true;
                }
            }
        }
    }
}

async fn publish_check_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    timing: WorkflowTimingConfig,
    is_base_comparison: bool,
    req: PublishCheckEffectsInput,
) -> WorkflowResult<()> {
    if !ctx.patched(P4B_DURABLE_BRAKE_PUBLICATION_PATCH) {
        let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
            .task_queue(ORCHESTRATOR_TASK_QUEUE)
            .build();
        let _ = crate::workitem::execute_project_guarded_activity!(
            ctx,
            OrchestratorActivities::publish_check_effects,
            req,
            opts
        )?;
        return Ok(());
    }

    let persist_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let persisted = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::persist_brake_outcome,
        PersistBrakeOutcomeInput {
            effects: req.clone(),
            is_base_comparison,
            repo_role: None,
            publish_base_checks_override: None,
        },
        persist_opts
    )?;

    if persisted.policy == BrakePublicationPolicy::LedgerOnly || persisted.already_published {
        return Ok(());
    }

    let pub_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .retry_policy(publish_brake_retry_policy(timing))
        .build();
    let publish_req = PublishBrakeInput {
        run_id: req.run_id,
        workitem_id: req.workitem_id.clone(),
        project_id: req.project_id.clone(),
        owner: req.owner.clone(),
        repo: req.repo.clone(),
        git_host: req.git_host.clone(),
        head_sha: req.head_sha.clone(),
        external_id: persisted.external_id.clone(),
        policy: persisted.policy,
        conclusion: req.conclusion,
        title: req.title.clone(),
        summary: req.summary.clone(),
        excerpt: req.excerpt.clone(),
        is_base_check: req.is_base_check,
        pr_number: req.pr_number,
        issue_number: req.issue_number,
        pinned_status_message: req.pinned_status_message.clone(),
        loud_escalation_message: req.loud_escalation_message.clone(),
        add_labels: req.add_labels.clone(),
        verified_companions: req.verified_companions.clone(),
    };
    if let Err(err) = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::publish_brake,
        publish_req,
        pub_opts
    ) {
        let exhaust_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
            .task_queue(ORCHESTRATOR_TASK_QUEUE)
            .retry_policy(exhaust_brake_alert_retry_policy(timing))
            .build();
        ctx.execute_activity(
            OrchestratorActivities::record_brake_publication_exhausted,
            RecordBrakePublicationExhaustedInput {
                run_id: req.run_id,
                workitem_id: req.workitem_id,
                project_id: req.project_id,
                owner: req.owner,
                repo: req.repo,
                head_sha: req.head_sha,
                external_id: persisted.external_id,
                policy: persisted.policy,
                conclusion: req.conclusion,
                error_message: err.to_string(),
            },
            exhaust_opts,
        )
        .await?;
    }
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

fn append_group_summary(base_summary: String, group_summary_md: Option<&str>) -> String {
    match group_summary_md {
        Some(md) if !md.trim().is_empty() => format!("{base_summary}\n\n{md}"),
        _ => base_summary,
    }
}

/// Deterministically aggregate ordered `.tsf.toml` v2 Check group Run outcomes into ONE single
/// `ExecuteCheckRunOutput` plus a per-group summary markdown breakdown (including captured
/// `artifacts_on_failure` paths) for durable `tsf/check` Brake publication (Spec §3.2, §2.6).
pub(crate) fn aggregate_check_group_outcomes(
    outcomes: &[(ResolvedCheckGroupPlan, ExecuteCheckRunOutput)],
) -> (ExecuteCheckRunOutput, String) {
    debug_assert!(!outcomes.is_empty());
    let first = &outcomes[0].1;
    let passed = outcomes.iter().all(|(_, o)| o.passed);
    let passed_count = outcomes.iter().filter(|(_, o)| o.passed).count();
    let total_count = outcomes.len();

    let check_config_sha = outcomes
        .iter()
        .find_map(|(_, o)| (!o.check_config_sha.is_empty()).then(|| o.check_config_sha.clone()))
        .unwrap_or_default();
    let flaky_reruns_allowed = outcomes
        .iter()
        .map(|(_, o)| o.flaky_reruns_allowed)
        .min()
        .unwrap_or(0);

    let first_failed = outcomes.iter().find(|(_, o)| !o.passed);
    let failing_step = first_failed.map(|(g, o)| {
        let step = o.failing_step.as_deref().unwrap_or("check");
        format!("{}:{step}", g.name)
    });
    let exit_code = if passed {
        Some(0)
    } else {
        first_failed.and_then(|(_, o)| o.exit_code)
    };

    let mut step_results = Vec::new();
    let mut duration_ms = 0u64;
    let mut started_at_ms = 0i64;
    let mut finished_at_ms = 0i64;
    let mut preflight_failure = None;
    let mut runner_failure = None;
    let mut disk_floor_refused = None;
    let mut forbidden_path_failure = None;
    let mut adversarial_enabled = false;
    let mut force_human_merge = false;
    let mut policy_floor_relaxations = Vec::new();
    let mut verified_companions = Vec::new();
    let mut failure_artifact_paths = Vec::new();
    let mut excerpt_sections = Vec::new();

    let mut summary_lines = vec![format!(
        "### Check groups ({passed_count}/{total_count} passed)"
    )];

    for (group, out) in outcomes {
        duration_ms = duration_ms.saturating_add(out.duration_ms);
        if out.started_at_ms > 0 && (started_at_ms == 0 || out.started_at_ms < started_at_ms) {
            started_at_ms = out.started_at_ms;
        }
        if out.finished_at_ms > finished_at_ms {
            finished_at_ms = out.finished_at_ms;
        }
        if preflight_failure.is_none() {
            preflight_failure = out.preflight_failure.clone();
        }
        if runner_failure.is_none() {
            runner_failure = out.runner_failure;
        }
        if disk_floor_refused.is_none() {
            disk_floor_refused = out.disk_floor_refused.clone();
        }
        if forbidden_path_failure.is_none() {
            forbidden_path_failure = out.forbidden_path_failure.clone();
        }
        adversarial_enabled |= out.adversarial_enabled;
        force_human_merge |= out.force_human_merge;
        policy_floor_relaxations.extend(out.policy_floor_relaxations.iter().cloned());
        for comp in &out.verified_companions {
            if !verified_companions.contains(comp) {
                verified_companions.push(comp.clone());
            }
        }
        for step in &out.step_results {
            step_results.push(CheckStepResult {
                name: format!("{}/{}", group.name, step.name),
                passed: step.passed,
                exit_code: step.exit_code,
                duration_ms: step.duration_ms,
            });
        }
        for path in &out.failure_artifact_paths {
            failure_artifact_paths.push(path.clone());
        }

        let verdict_label = if out.passed { "PASS" } else { "FAIL" };
        let mut line = format!(
            "- `{}`: **{}** (platform `{}`, {} step(s), {}ms",
            group.name,
            verdict_label,
            group.plan.platform_id,
            out.step_results.len(),
            out.duration_ms
        );
        if let Some(ref fstep) = out.failing_step {
            line.push_str(&format!(", failing step `{fstep}`"));
        }
        line.push(')');
        summary_lines.push(line);

        if !out.passed {
            if !out.failure_artifact_paths.is_empty() {
                let formatted_paths: Vec<String> = out
                    .failure_artifact_paths
                    .iter()
                    .map(|p| format!("`{p}`"))
                    .collect();
                summary_lines.push(format!(
                    "  - Captured failure artifacts: {}",
                    formatted_paths.join(", ")
                ));
            } else if !group.artifacts_on_failure.is_empty() {
                let formatted_globs: Vec<String> = group
                    .artifacts_on_failure
                    .iter()
                    .map(|g| format!("`{g}`"))
                    .collect();
                summary_lines.push(format!(
                    "  - Configured `artifacts_on_failure` patterns: {}",
                    formatted_globs.join(", ")
                ));
            }
        }

        if (!out.passed || passed) && !out.raw_excerpt.trim().is_empty() {
            excerpt_sections.push(format!("=== group: {} ===\n{}", group.name, out.raw_excerpt));
        }
    }

    let mut raw_excerpt = excerpt_sections.join("\n\n");
    const MAX_AGG_EXCERPT_BYTES: usize = 16 * 1024;
    if raw_excerpt.len() > MAX_AGG_EXCERPT_BYTES {
        let mut boundary = MAX_AGG_EXCERPT_BYTES;
        while boundary > 0 && !raw_excerpt.is_char_boundary(boundary) {
            boundary -= 1;
        }
        raw_excerpt.truncate(boundary);
    }

    let aggregate = ExecuteCheckRunOutput {
        run_id: first.run_id,
        passed,
        check_config_sha,
        flaky_reruns_allowed,
        failing_step,
        exit_code,
        raw_excerpt,
        preflight_failure,
        runner_failure,
        disk_floor_refused,
        duration_ms,
        step_results,
        archive_path: first.archive_path.clone(),
        started_at_ms,
        finished_at_ms,
        adversarial_enabled,
        force_human_merge,
        policy_floor_relaxations,
        forbidden_path_failure,
        climb_measurement: outcomes
            .iter()
            .find_map(|(_, o)| o.climb_measurement.clone()),
        executed_tests: outcomes
            .iter()
            .filter_map(|(_, o)| o.executed_tests)
            .reduce(u64::saturating_add),
        perf_guard_results: outcomes
            .iter()
            .flat_map(|(_, o)| o.perf_guard_results.iter().cloned())
            .collect(),
        perf_evidence: outcomes
            .iter()
            .find_map(|(_, o)| o.perf_evidence.clone()),
        verified_companions,
        check_group_name: None,
        failure_artifact_paths,
    };

    (aggregate, summary_lines.join("\n"))
}

#[allow(clippy::too_many_arguments)]
async fn execute_planned_check_groups(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    eff_owner: &str,
    eff_repo: &str,
    pending: &PendingCheck,
    effective_base_sha: Option<String>,
    active_climb_name: Option<String>,
    resolved_groups: &[ResolvedCheckGroupPlan],
    single_fallback_plan: Option<&ResolvedExecutionPlan>,
) -> WorkflowResult<Option<(ExecuteCheckRunOutput, Option<String>)>> {
    if resolved_groups.len() > 1 {
        let mut group_outcomes: Vec<(ResolvedCheckGroupPlan, ExecuteCheckRunOutput)> =
            Vec::with_capacity(resolved_groups.len());
        for (idx, group) in resolved_groups.iter().enumerate() {
            match execute_child_check_run(
                ctx,
                input,
                ChildCheckRequest {
                    owner: eff_owner,
                    repo: eff_repo,
                    git_host: pending.target_git_host.clone(),
                    target_sha: &pending.head_sha,
                    base_sha: effective_base_sha.clone(),
                    pr_number: pending.pr_number,
                    is_base_check: false,
                    watch_head_sha: &pending.head_sha,
                    climb_name: if idx == 0 {
                        active_climb_name.clone()
                    } else {
                        None
                    },
                    resolved_plan: Some(group.plan.clone()),
                    check_group_name: Some(group.name.clone()),
                },
            )
            .await?
            {
                ChildCheckResult::Cancelled => return Ok(None),
                ChildCheckResult::Completed {
                    output: out,
                    executed_platform_id,
                } => {
                    let hard_stop =
                        out.forbidden_path_failure.is_some() || out.disk_floor_refused.is_some();
                    let mut actual_group = group.clone();
                    if let Some(actual_plat) = executed_platform_id {
                        actual_group.plan.platform_id = PlatformId(actual_plat);
                    }
                    group_outcomes.push((actual_group, *out));
                    if hard_stop {
                        break;
                    }
                }
            }
        }
        let (agg, summary_md) = aggregate_check_group_outcomes(&group_outcomes);
        return Ok(Some((agg, Some(summary_md))));
    }

    let (resolved_plan, check_group_name) = if let Some(only) = resolved_groups.first() {
        (Some(only.plan.clone()), Some(only.name.clone()))
    } else {
        (single_fallback_plan.cloned(), None)
    };

    match execute_child_check_run(
        ctx,
        input,
        ChildCheckRequest {
            owner: eff_owner,
            repo: eff_repo,
            git_host: pending.target_git_host.clone(),
            target_sha: &pending.head_sha,
            base_sha: effective_base_sha,
            pr_number: pending.pr_number,
            is_base_check: false,
            watch_head_sha: &pending.head_sha,
            climb_name: active_climb_name,
            resolved_plan,
            check_group_name,
        },
    )
    .await?
    {
        ChildCheckResult::Cancelled => Ok(None),
        ChildCheckResult::Completed { output: out, .. } => Ok(Some((*out, None))),
    }
}

pub(crate) async fn run_check_with_six_gate_triage(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingCheck,
) -> WorkflowResult<bool> {
    let eff_owner = pending
        .target_owner
        .clone()
        .unwrap_or_else(|| input.owner.clone());
    let eff_repo = pending
        .target_repo
        .clone()
        .unwrap_or_else(|| input.repo.clone());
    let repo_slug = format!("{eff_owner}/{eff_repo}");
    let active_climb_name = ctx.state(|s| s.active_climb_name.clone());

    // Re-hydrate the latest operator `<!-- tsf-verification-contract ... -->` override from GitHub
    // issue comments when retrying `Check` in a new epoch (e.g. `/tsf retry`, `#78`), guarded
    // behind `p2-check-refresh-contract-on-retry` for ADR-0008 replay determinism.
    let mut refreshed_base_sha: Option<String> = None;
    let needs_contract_refresh = pending.refresh_verification_contract
        || ctx.state(|s| s.verification_contract.is_none() && s.contract_sha256.is_some());
    if needs_contract_refresh
        && !pending.is_companion(&input.owner, &input.repo)
        && input.enable_implement_execution
        && input.kind.is_ticket_workitem()
        && let Some(issue_number) = pending
            .issue_number
            .or_else(|| ctx.state(|s| s.resolve_issue_number(None)))
        && ctx.patched("p2-check-refresh-contract-on-retry")
    {
        let refreshed = fetch_workitem_context(
            ctx,
            FetchWorkItemContextInput {
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                issue_number,
                base_branch: input.base_branch.clone(),
                branch_prefix: input.branch_prefix.clone(),
            },
        )
        .await?;
        if let Some(base) = normalize_opt_str(Some(refreshed.base_sha.as_str())) {
            refreshed_base_sha = Some(base.to_string());
        }
        ctx.state_mut(|s| {
            if refreshed.verification_contract.is_some() {
                s.verification_contract = refreshed.verification_contract;
                s.contract_sha256 = refreshed.contract_sha256;
            }
            if !refreshed.issue_body_sha256.is_empty() {
                s.issue_body_sha256 = Some(refreshed.issue_body_sha256);
            }
        });
    }

    // Issue #98 / #109 (Spec §3.3): on Brake-only `/tsf retry`, skip re-running `tsf/check`
    // when the exact `(head_sha, contract_sha256)` pair already passed `tsf/check` cleanly on
    // the primary repo (`v1`), additionally enforcing `(base_sha, perf_sha, toolchain_fp)`
    // invariance under `p2-skip-green-check-on-retry-v2` while preserving `v1` replay verbatim.
    let is_companion = pending.is_companion(&input.owner, &input.repo);
    let v1_skip_candidate = pending.refresh_verification_contract
        && !is_companion
        && active_climb_name.is_none()
        && ctx.state(|s| {
            s.last_green_check_sha.as_deref() == Some(pending.head_sha.as_str())
                && s.last_green_check_contract_sha256 == s.contract_sha256
        })
        && ctx.patched("p2-skip-green-check-on-retry-v1");
    let mut p2_skip_v2_active = false;
    let skip_redundant_check = if v1_skip_candidate {
        if ctx.patched("p2-skip-green-check-on-retry-v2") {
            p2_skip_v2_active = true;
            ctx.state(|s| {
                can_skip_green_check_v2(
                    s,
                    &pending.head_sha,
                    pending.base_sha.as_deref(),
                    refreshed_base_sha.as_deref(),
                )
            })
        } else {
            true
        }
    } else {
        false
    };
    if skip_redundant_check {
        ctx.state_mut(|s| {
            s.consecutive_runner_faults = 0;
            s.halted = false;
            s.phase_label = "idle".into();
            s.last_check_conclusion = Some(CheckRunConclusion::Success);
            s.last_fault_code = None;
            s.last_failed_check = None;
        });
        return Ok(true);
    }

    let effective_base_sha = if p2_skip_v2_active
        && let Some(ref r_base) = refreshed_base_sha
        && normalize_opt_str(pending.base_sha.as_deref()) != Some(r_base.as_str())
    {
        Some(r_base.clone())
    } else {
        pending.base_sha.clone()
    };

    let mut flaky_rerun_outcome: Option<FlakyRerunOutcome> = None;
    let mut base_check_cache: Option<BaseCheckResult> = None;
    let mut current_output: Option<ExecuteCheckRunOutput> = None;
    let mut last_flaky_passed_output: Option<ExecuteCheckRunOutput> = None;
    let mut resolved_check_groups: Vec<ResolvedCheckGroupPlan> = Vec::new();
    let mut single_fallback_plan: Option<ResolvedExecutionPlan> = None;
    let mut group_summary_md: Option<String> = None;

    if ctx.patched(P4C_CHECK_GROUPS_PATCH) {
        let plan_run_id = allocate_deterministic_run_id(ctx);
        let plan_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
            .task_queue(ORCHESTRATOR_TASK_QUEUE)
            .retry_policy(RetryPolicy::builder().maximum_attempts(3).build())
            .build();
        let plan_req = ResolveExecutionPlanInput {
            run_id: plan_run_id,
            workitem_id: Some(input.workitem_id.clone()),
            project_id: input.project_id.clone(),
            owner: Some(eff_owner.clone()),
            repo: Some(eff_repo.clone()),
            git_host: pending.target_git_host.clone(),
            commit_sha: Some(pending.head_sha.clone()),
            base_sha: effective_base_sha.clone(),
            task_kind: ExecutionPlanTaskKind::Check,
            task_name: None,
            check_group_name: None,
            fallback_pool: input.default_pool,
            requested_timeout_minutes: None,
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
            Ok(out) => {
                if out.check_groups.is_empty() {
                    single_fallback_plan = Some(out.plan);
                } else {
                    resolved_check_groups = out.check_groups;
                }
            }
            Err(err) => {
                let err_msg = format!("ResolveExecutionPlan failed: {err}");
                current_output = Some(ExecuteCheckRunOutput {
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
                });
            }
        }
    }

    loop {
        let check_out = match current_output.take() {
            Some(out) => out,
            None => match execute_planned_check_groups(
                ctx,
                input,
                &eff_owner,
                &eff_repo,
                &pending,
                effective_base_sha.clone(),
                active_climb_name.clone(),
                &resolved_check_groups,
                single_fallback_plan.as_ref(),
            )
            .await?
            {
                Some((out, md)) => {
                    group_summary_md = md;
                    out
                }
                None => return Ok(false),
            },
        };

        let epoch_id = ctx.state(|s| s.epoch_id);
        ctx.state_mut(|s| {
            s.force_human_merge |= check_out.force_human_merge;
            s.adversarial_enabled = check_out.adversarial_enabled;
        });

        // Base-anchored `.tsf.toml` policy floor relaxation under `autonomous_squash` ->
        // `PolicyStop:ForbiddenPath` (`0` strikes, loud escalation, `ActionRequired`, `#46` AC 2).
        if let Some(ref forbidden_msg) = check_out.forbidden_path_failure {
            let reason = forbidden_msg.clone();
            publish_check_effects(
                ctx,
                input.timing,
                false,
                PublishCheckEffectsInput {
                    run_id: check_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner.clone(),
                    repo: eff_repo.clone(),
                    git_host: pending.target_git_host.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha.clone(),
                    base_sha: effective_base_sha.clone(),
                    epoch_id,
                    pool: input.default_pool,
                    check_config_sha: check_out.check_config_sha.clone(),
                    is_base_check: false,
                    publish_github_check: true,
                    conclusion: CheckRunConclusion::ActionRequired,
                    ci_health_kind: CiHealthKind::Refused,
                    fault_code: Some(FaultCode::ForbiddenPath),
                    failing_step: check_out.failing_step.clone(),
                    failure_sig_hash: None,
                    title: "tsf/check halted (ForbiddenPath)".into(),
                    summary: append_group_summary(reason.clone(), group_summary_md.as_deref()),
                    excerpt: check_out.raw_excerpt.clone(),
                    duration_ms: check_out.duration_ms,
                    started_at_ms: check_out.started_at_ms,
                    finished_at_ms: check_out.finished_at_ms,
                    pinned_status_message: Some(format!(
                        "`tsf/check` halted on `{}` (`ForbiddenPath`): {reason}",
                        short_sha(&pending.head_sha)
                    )),
                    loud_escalation_message: Some(format!(
                        "@{DEFAULT_OPERATOR_LOGIN} `tsf/check` halted (`ForbiddenPath`): {reason}\n\n`0` rework strikes consumed."
                    )),
                    add_labels: vec!["needs-human".into(), "tsf:fault".into()],
                    trigger_global_ops: false,
                    step_results: check_out.step_results.clone(),
                    verified_companions: check_out.verified_companions.clone(),
                },
            )
            .await?;

            ctx.state_mut(|s| {
                s.halted = true;
                s.phase_label = "halted".into();
                s.last_check_conclusion = Some(CheckRunConclusion::ActionRequired);
                s.last_fault_code = Some(FaultCode::ForbiddenPath);
                s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                if !is_companion {
                    clear_green_check_cache(s);
                }
            });
            return Ok(false);
        }

        // Happy path: all deterministic checks passed!
        if check_out.passed {
            if let Some(ref climb_name) = active_climb_name
                && ctx.patched("p2c-climb-check-pareto-gate")
            {
                return finalize_climb_check_flow(
                    ctx,
                    input,
                    &pending,
                    &eff_owner,
                    &eff_repo,
                    &repo_slug,
                    climb_name,
                    check_out,
                    None,
                )
                .await;
            }
            publish_check_effects(
                ctx,
                input.timing,
                false,
                PublishCheckEffectsInput {
                    run_id: check_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner.clone(),
                    repo: eff_repo.clone(),
                    git_host: pending.target_git_host.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha.clone(),
                    base_sha: effective_base_sha.clone(),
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
                    summary: append_group_summary(
                        format!(
                            "All {} check step(s) passed on `{}`.",
                            check_out.step_results.len(),
                            short_sha(&pending.head_sha)
                        ),
                        group_summary_md.as_deref(),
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
                    step_results: check_out.step_results.clone(),
                    verified_companions: check_out.verified_companions.clone(),
                },
            )
            .await?;

            ctx.state_mut(|s| {
                s.consecutive_runner_faults = 0;
                s.halted = false;
                s.phase_label = "idle".into();
                s.last_check_conclusion = Some(CheckRunConclusion::Success);
                s.last_fault_code = None;
                s.last_failed_check = None;
                s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                if !is_companion {
                    record_green_check_cache(
                        s,
                        &pending.head_sha,
                        effective_base_sha.as_deref(),
                        check_out.perf_evidence.clone(),
                    );
                    if p2_skip_v2_active && effective_base_sha.is_some() {
                        s.last_base_sha = effective_base_sha.clone();
                    }
                }
            });
            return Ok(false);
        }

        // Host free-SSD floor (< 80 GiB) refusal -> RunnerFault:DiskFloorRefused (0 strikes, tsf:ops + terminal-notifier)
        if let Some(disk) = &check_out.disk_floor_refused {
            let reason = format!(
                "Host free SSD ({} GiB) is below required {} GiB floor (RunnerFault:DiskFloorRefused)",
                disk.available_gib, disk.floor_gib
            );
            publish_check_effects(
                ctx,
                input.timing,
                false,
                PublishCheckEffectsInput {
                    run_id: check_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner.clone(),
                    repo: eff_repo.clone(),
                    git_host: pending.target_git_host.clone(),
                    pr_number: pending.pr_number,
                    issue_number: pending.issue_number,
                    head_sha: pending.head_sha.clone(),
                    base_sha: effective_base_sha.clone(),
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
                    step_results: check_out.step_results.clone(),
                    verified_companions: check_out.verified_companions.clone(),
                },
            )
            .await?;

            ctx.state_mut(|s| {
                s.halted = true;
                s.phase_label = "halted".into();
                s.last_check_conclusion = Some(CheckRunConclusion::ActionRequired);
                s.last_fault_code = Some(FaultCode::DiskFloorRefused);
                s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                if !is_companion {
                    clear_green_check_cache(s);
                }
            });
            return Ok(false);
        }

        // Evaluate six-gate pre-fix failure triage (Spec §2.3).
        // Defense-in-depth (Fix #54, replay-gated): `DuplicateFailureSignature` only applies once
        // `Rework` has actually attempted at least one fix in the current epoch
        // (`rework_attempts_in_epoch > 0`), so a redundant Check on the same unchanged SHA before
        // Rework can never halt at 0 attempts.
        let (seen_sigs_raw, consec_faults, rework_attempts_in_epoch) = ctx.state(|s| {
            (
                s.seen_signatures_in_epoch.clone(),
                s.consecutive_runner_faults,
                s.rework_attempts_in_epoch,
            )
        });
        let seen_sigs = if rework_attempts_in_epoch == 0
            && !seen_sigs_raw.is_empty()
            && ctx.patched("fix-dup-sig-requires-rework-attempt-v1")
        {
            std::collections::BTreeSet::new()
        } else {
            seen_sigs_raw
        };

        let effective_base_cache =
            if effective_base_sha.is_none() && base_check_cache.is_none() {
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
            base_sha: effective_base_sha.clone().unwrap_or_default(),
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

        let decision_legacy = evaluate_six_gate_triage_with_options(&triage_input, false);
        let decision_sig = evaluate_six_gate_triage_with_options(&triage_input, true);
        let decision = if decision_legacy != decision_sig
            && ctx.patched("p4h-gate5-signature-match-v1")
        {
            decision_sig
        } else {
            decision_legacy
        };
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
                match execute_planned_check_groups(
                    ctx,
                    input,
                    &eff_owner,
                    &eff_repo,
                    &pending,
                    effective_base_sha.clone(),
                    active_climb_name.clone(),
                    &resolved_check_groups,
                    single_fallback_plan.as_ref(),
                )
                .await?
                {
                    None => return Ok(false),
                    Some((rerun_out, rerun_md)) => {
                        if rerun_md.is_some() {
                            group_summary_md = rerun_md;
                        }
                        if rerun_out.passed {
                            flaky_rerun_outcome = Some(FlakyRerunOutcome::Passed);
                            last_flaky_passed_output = Some(rerun_out);
                            current_output = Some(check_out);
                        } else {
                            flaky_rerun_outcome = Some(FlakyRerunOutcome::Failed);
                            current_output = Some(rerun_out);
                        }
                    }
                }
            }

            TriageDecision::ResolvedAsFlake {
                failure_sig_hash, ..
            } => {
                if let Some(ref climb_name) = active_climb_name
                    && let Some(passed_out) = last_flaky_passed_output.take()
                    && ctx.patched("p2c-climb-check-pareto-gate")
                {
                    return finalize_climb_check_flow(
                        ctx,
                        input,
                        &pending,
                        &eff_owner,
                        &eff_repo,
                        &repo_slug,
                        climb_name,
                        passed_out,
                        Some(failure_sig_hash),
                    )
                    .await;
                }
                // Gate 4 passed on rerun -> mark tsf/check success, record flake-sighting@1 & ci_health=flake!
                publish_check_effects(
                    ctx,
                    input.timing,
                    false,
                    PublishCheckEffectsInput {
                        run_id: check_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: eff_owner.clone(),
                        repo: eff_repo.clone(),
                        git_host: pending.target_git_host.clone(),
                        pr_number: pending.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: pending.head_sha.clone(),
                        base_sha: effective_base_sha.clone(),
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
                        summary: append_group_summary(
                            format!(
                                "Initial failure on step `{}` passed on Gate-4 fresh-Runner rerun (sig `{}`).",
                                check_out.failing_step.as_deref().unwrap_or("check"),
                                &failure_sig_hash[..failure_sig_hash.len().min(12)]
                            ),
                            group_summary_md.as_deref(),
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
                        step_results: check_out.step_results.clone(),
                        verified_companions: last_flaky_passed_output
                            .as_ref()
                            .map(|o| o.verified_companions.clone())
                            .unwrap_or_else(|| check_out.verified_companions.clone()),
                    },
                )
                .await?;

                let passed_perf_evidence = last_flaky_passed_output
                    .as_ref()
                    .and_then(|o| o.perf_evidence.clone())
                    .or_else(|| check_out.perf_evidence.clone());
                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.halted = false;
                    s.last_check_conclusion = Some(CheckRunConclusion::Success);
                    s.last_fault_code = None;
                    s.last_failed_check = None;
                    s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                    if !is_companion {
                        record_green_check_cache(
                            s,
                            &pending.head_sha,
                            effective_base_sha.as_deref(),
                            passed_perf_evidence,
                        );
                        if p2_skip_v2_active && effective_base_sha.is_some() {
                            s.last_base_sha = effective_base_sha.clone();
                        }
                    }
                });
                return Ok(false);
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
                // Under `p4c_gate5_base_check_groups_v1`, resolve and execute ALL base Check groups
                // sequentially and aggregate deterministically so a failing group 1 ALWAYS fails the
                // base check without breaking replay of histories that already recorded
                // `p4c_check_groups_v1` prior to Gate-5 grouped execution!
                let base_exec: Option<(ExecuteCheckRunOutput, Option<String>)> =
                    if ctx.patched(P4C_GATE5_BASE_CHECK_GROUPS_PATCH) {
                        let base_plan_run_id = allocate_deterministic_run_id(ctx);
                        let plan_opts =
                            ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                                .task_queue(ORCHESTRATOR_TASK_QUEUE)
                                .retry_policy(RetryPolicy::builder().maximum_attempts(3).build())
                                .build();
                        let base_plan_req = ResolveExecutionPlanInput {
                            run_id: base_plan_run_id,
                            workitem_id: Some(input.workitem_id.clone()),
                            project_id: input.project_id.clone(),
                            owner: Some(eff_owner.clone()),
                            repo: Some(eff_repo.clone()),
                            git_host: pending.target_git_host.clone(),
                            commit_sha: Some(base_sha.clone()),
                            base_sha: None,
                            task_kind: ExecutionPlanTaskKind::Check,
                            task_name: None,
                            check_group_name: None,
                            fallback_pool: input.default_pool,
                            requested_timeout_minutes: None,
                            explicit_requirements: None,
                        };
                        match ctx
                            .execute_activity(
                                OrchestratorActivities::resolve_execution_plan,
                                base_plan_req,
                                plan_opts,
                            )
                            .await
                        {
                            Ok(plan_out) if plan_out.check_groups.len() > 1 => {
                                let mut base_group_outcomes: Vec<(
                                    ResolvedCheckGroupPlan,
                                    ExecuteCheckRunOutput,
                                )> = Vec::with_capacity(plan_out.check_groups.len());
                                for group in &plan_out.check_groups {
                                    match execute_child_check_run(
                                        ctx,
                                        input,
                                        ChildCheckRequest {
                                            owner: &eff_owner,
                                            repo: &eff_repo,
                                            git_host: pending.target_git_host.clone(),
                                            target_sha: &base_sha,
                                            base_sha: None,
                                            pr_number: pending.pr_number,
                                            is_base_check: true,
                                            watch_head_sha: &pending.head_sha,
                                            climb_name: None,
                                            resolved_plan: Some(group.plan.clone()),
                                            check_group_name: Some(group.name.clone()),
                                        },
                                    )
                                    .await?
                                    {
                                        ChildCheckResult::Cancelled => return Ok(false),
                                        ChildCheckResult::Completed {
                                            output: out,
                                            executed_platform_id,
                                        } => {
                                            let hard_stop = out.forbidden_path_failure.is_some()
                                                || out.disk_floor_refused.is_some();
                                            let mut actual_group = group.clone();
                                            if let Some(actual_plat) = executed_platform_id {
                                                actual_group.plan.platform_id =
                                                    PlatformId(actual_plat);
                                            }
                                            base_group_outcomes.push((actual_group, *out));
                                            if hard_stop {
                                                break;
                                            }
                                        }
                                    }
                                }
                                let (agg, md) =
                                    aggregate_check_group_outcomes(&base_group_outcomes);
                                Some((agg, Some(md)))
                            }
                            Ok(plan_out) => {
                                let (resolved_plan, check_group_name) =
                                    if let Some(only) = plan_out.check_groups.first() {
                                        (Some(only.plan.clone()), Some(only.name.clone()))
                                    } else {
                                        (Some(plan_out.plan), None)
                                    };
                                match execute_child_check_run(
                                    ctx,
                                    input,
                                    ChildCheckRequest {
                                        owner: &eff_owner,
                                        repo: &eff_repo,
                                        git_host: pending.target_git_host.clone(),
                                        target_sha: &base_sha,
                                        base_sha: None,
                                        pr_number: pending.pr_number,
                                        is_base_check: true,
                                        watch_head_sha: &pending.head_sha,
                                        climb_name: None,
                                        resolved_plan,
                                        check_group_name,
                                    },
                                )
                                .await?
                                {
                                    ChildCheckResult::Cancelled => None,
                                    ChildCheckResult::Completed { output: out, .. } => {
                                        Some((*out, None))
                                    }
                                }
                            }
                            Err(err) => {
                                let err_msg =
                                    format!("ResolveExecutionPlan failed for base_sha: {err}");
                                Some((
                                    ExecuteCheckRunOutput {
                                        run_id: base_plan_run_id,
                                        passed: false,
                                        check_config_sha: check_out.check_config_sha.clone(),
                                        flaky_reruns_allowed: 0,
                                        failing_step: Some("resolve-execution-plan".into()),
                                        exit_code: None,
                                        raw_excerpt: err_msg.clone(),
                                        preflight_failure: Some(
                                            tsf_policy::triage::PreflightFailure::InvalidTsfToml(
                                                err_msg,
                                            ),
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
                                    None,
                                ))
                            }
                        }
                    } else {
                        match execute_child_check_run(
                            ctx,
                            input,
                            ChildCheckRequest {
                                owner: &eff_owner,
                                repo: &eff_repo,
                                git_host: pending.target_git_host.clone(),
                                target_sha: &base_sha,
                                base_sha: None,
                                pr_number: pending.pr_number,
                                is_base_check: true,
                                watch_head_sha: &pending.head_sha,
                                climb_name: None,
                                resolved_plan: None,
                                check_group_name: None,
                            },
                        )
                        .await?
                        {
                            ChildCheckResult::Cancelled => None,
                            ChildCheckResult::Completed { output: out, .. } => Some((*out, None)),
                        }
                    };

                match base_exec {
                    None => return Ok(false),
                    Some((base_out, base_group_summary_md)) => {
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
                            input.timing,
                            true,
                            PublishCheckEffectsInput {
                                run_id: base_out.run_id,
                                workitem_id: input.workitem_id.clone(),
                                project_id: input.project_id.clone(),
                                owner: eff_owner.clone(),
                                repo: eff_repo.clone(),
                                git_host: pending.target_git_host.clone(),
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
                                summary: append_group_summary(
                                    format!(
                                        "Base branch `{}` verification {}",
                                        short_sha(&base_sha),
                                        if base_out.passed { "passed" } else { "failed" }
                                    ),
                                    base_group_summary_md.as_deref(),
                                ),
                                excerpt: base_out.raw_excerpt.clone(),
                                duration_ms: base_out.duration_ms,
                                started_at_ms: base_out.started_at_ms,
                                finished_at_ms: base_out.finished_at_ms,
                                pinned_status_message: None,
                                loud_escalation_message: None,
                                add_labels: Vec::new(),
                                trigger_global_ops: false,
                                step_results: base_out.step_results.clone(),
                                verified_companions: Vec::new(),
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
                    input.timing,
                    false,
                    PublishCheckEffectsInput {
                        run_id: check_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: eff_owner.clone(),
                        repo: eff_repo.clone(),
                        git_host: pending.target_git_host.clone(),
                        pr_number: pending.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: pending.head_sha.clone(),
                        base_sha: effective_base_sha.clone(),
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
                        summary: append_group_summary(reason.clone(), group_summary_md.as_deref()),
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
                        step_results: check_out.step_results.clone(),
                        verified_companions: check_out.verified_companions.clone(),
                    },
                )
                .await?;

                ctx.state_mut(|s| {
                    s.halted = true;
                    s.phase_label = "halted".into();
                    s.last_check_conclusion = Some(conclusion);
                    s.last_fault_code = Some(fault);
                    s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                    if !is_companion {
                        clear_green_check_cache(s);
                    }
                });
                return Ok(false);
            }

            TriageDecision::WakeRework {
                fault,
                failure_sig_hash,
            } => {
                if let Some(ref climb_name) = active_climb_name
                    && ctx.patched("p2c-climb-check-pareto-gate")
                {
                    return finalize_climb_check_flow(
                        ctx,
                        input,
                        &pending,
                        &eff_owner,
                        &eff_repo,
                        &repo_slug,
                        climb_name,
                        check_out,
                        Some(failure_sig_hash),
                    )
                    .await;
                }
                // Survived all 6 gates: real, reproducible, newly introduced, non-duplicate code failure.
                publish_check_effects(
                    ctx,
                    input.timing,
                    false,
                    PublishCheckEffectsInput {
                        run_id: check_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: eff_owner.clone(),
                        repo: eff_repo.clone(),
                        git_host: pending.target_git_host.clone(),
                        pr_number: pending.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: pending.head_sha.clone(),
                        base_sha: effective_base_sha.clone(),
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
                        summary: append_group_summary(
                            format!(
                                "Reproducible failure on `{}` survived all 6 triage gates (sig `{}`).",
                                short_sha(&pending.head_sha),
                                &failure_sig_hash[..failure_sig_hash.len().min(12)]
                            ),
                            group_summary_md.as_deref(),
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
                        step_results: check_out.step_results.clone(),
                        verified_companions: check_out.verified_companions.clone(),
                    },
                )
                .await?;

                let failed_ctx = FailedCheckContext {
                    check_run_id: format!("check-{}", check_out.run_id),
                    failing_step: check_out
                        .failing_step
                        .clone()
                        .unwrap_or_else(|| "check".into()),
                    exit_code: check_out.exit_code,
                    excerpt: check_out.raw_excerpt.clone(),
                };
                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.seen_signatures_in_epoch.insert(failure_sig_hash);
                    s.last_check_conclusion = Some(CheckRunConclusion::Failure);
                    s.last_fault_code = Some(fault);
                    s.last_failed_check = Some(failed_ctx);
                    s.completed_check_runs = s.completed_check_runs.saturating_add(1);
                    if !is_companion {
                        clear_green_check_cache(s);
                    }
                });
                return Ok(false);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn finalize_climb_check_flow(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: &PendingCheck,
    eff_owner: &str,
    eff_repo: &str,
    repo_slug: &str,
    climb_name: &str,
    check_out: ExecuteCheckRunOutput,
    _failure_sig_hash: Option<String>,
) -> WorkflowResult<bool> {
    let orch_short = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let epoch_id = ctx.state(|s| s.epoch_id);

    let mut base_score_snapshot = if let Some(ref base_sha) = pending.base_sha {
        ctx.execute_activity(
            OrchestratorActivities::lookup_climb_base_score,
            LookupClimbBaseScoreInput {
                repo: repo_slug.to_string(),
                base_sha: base_sha.clone(),
                climb_name: climb_name.to_string(),
                check_config_sha: check_out.check_config_sha.clone(),
            },
            orch_short.clone(),
        )
        .await?
    } else {
        None
    };

    // Only execute base clean-room multi-sample `metric_cmd` when the candidate's deterministic
    // `[[checks]]` passed and `climb_score_cache` missed for `(repo, base_sha, climb_name, check_config_sha)`.
    if check_out.passed
        && base_score_snapshot.is_none()
        && let Some(ref base_sha) = pending.base_sha
    {
        let base_climb_out: Option<ExecuteCheckRunOutput> =
            if ctx.patched(P4C_CLIMB_BASE_CHECK_GROUPS_PATCH) {
                let base_plan_run_id = allocate_deterministic_run_id(ctx);
                let plan_opts =
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .retry_policy(RetryPolicy::builder().maximum_attempts(3).build())
                        .build();
                let base_plan_req = ResolveExecutionPlanInput {
                    run_id: base_plan_run_id,
                    workitem_id: Some(input.workitem_id.clone()),
                    project_id: input.project_id.clone(),
                    owner: Some(eff_owner.to_string()),
                    repo: Some(eff_repo.to_string()),
                    git_host: pending.target_git_host.clone(),
                    commit_sha: Some(base_sha.clone()),
                    base_sha: None,
                    task_kind: ExecutionPlanTaskKind::Check,
                    task_name: None,
                    check_group_name: None,
                    fallback_pool: input.default_pool,
                    requested_timeout_minutes: None,
                    explicit_requirements: None,
                };
                match ctx
                    .execute_activity(
                        OrchestratorActivities::resolve_execution_plan,
                        base_plan_req,
                        plan_opts,
                    )
                    .await
                {
                    Ok(plan_out) if plan_out.check_groups.len() > 1 => {
                        let mut base_group_outcomes: Vec<(
                            ResolvedCheckGroupPlan,
                            ExecuteCheckRunOutput,
                        )> = Vec::with_capacity(plan_out.check_groups.len());
                        for (idx, group) in plan_out.check_groups.iter().enumerate() {
                            match execute_child_check_run(
                                ctx,
                                input,
                                ChildCheckRequest {
                                    owner: eff_owner,
                                    repo: eff_repo,
                                    git_host: pending.target_git_host.clone(),
                                    target_sha: base_sha,
                                    base_sha: None,
                                    pr_number: pending.pr_number,
                                    is_base_check: true,
                                    watch_head_sha: &pending.head_sha,
                                    climb_name: (idx == 0).then(|| climb_name.to_string()),
                                    resolved_plan: Some(group.plan.clone()),
                                    check_group_name: Some(group.name.clone()),
                                },
                            )
                            .await?
                            {
                                ChildCheckResult::Cancelled => return Ok(false),
                                ChildCheckResult::Completed {
                                    output: out,
                                    executed_platform_id,
                                } => {
                                    let hard_stop = out.forbidden_path_failure.is_some()
                                        || out.disk_floor_refused.is_some();
                                    let mut actual_group = group.clone();
                                    if let Some(actual_plat) = executed_platform_id {
                                        actual_group.plan.platform_id = PlatformId(actual_plat);
                                    }
                                    base_group_outcomes.push((actual_group, *out));
                                    if hard_stop {
                                        break;
                                    }
                                }
                            }
                        }
                        let (agg, _md) = aggregate_check_group_outcomes(&base_group_outcomes);
                        Some(agg)
                    }
                    Ok(plan_out) => {
                        let (resolved_plan, check_group_name) =
                            if let Some(only) = plan_out.check_groups.first() {
                                (Some(only.plan.clone()), Some(only.name.clone()))
                            } else {
                                (Some(plan_out.plan), None)
                            };
                        match execute_child_check_run(
                            ctx,
                            input,
                            ChildCheckRequest {
                                owner: eff_owner,
                                repo: eff_repo,
                                git_host: pending.target_git_host.clone(),
                                target_sha: base_sha,
                                base_sha: None,
                                pr_number: pending.pr_number,
                                is_base_check: true,
                                watch_head_sha: &pending.head_sha,
                                climb_name: Some(climb_name.to_string()),
                                resolved_plan,
                                check_group_name,
                            },
                        )
                        .await?
                        {
                            ChildCheckResult::Cancelled => None,
                            ChildCheckResult::Completed { output: out, .. } => Some(*out),
                        }
                    }
                    Err(err) => {
                        let err_msg =
                            format!("ResolveExecutionPlan failed for climb base_sha: {err}");
                        Some(ExecuteCheckRunOutput {
                            run_id: base_plan_run_id,
                            passed: false,
                            check_config_sha: check_out.check_config_sha.clone(),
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
                        })
                    }
                }
            } else {
                match execute_child_check_run(
                    ctx,
                    input,
                    ChildCheckRequest {
                        owner: eff_owner,
                        repo: eff_repo,
                        git_host: pending.target_git_host.clone(),
                        target_sha: base_sha,
                        base_sha: None,
                        pr_number: pending.pr_number,
                        is_base_check: true,
                        watch_head_sha: &pending.head_sha,
                        climb_name: Some(climb_name.to_string()),
                        resolved_plan: None,
                        check_group_name: None,
                    },
                )
                .await?
                {
                    ChildCheckResult::Cancelled => None,
                    ChildCheckResult::Completed { output: out, .. } => Some(*out),
                }
            };

        let Some(base_out) = base_climb_out else {
            return Ok(false);
        };
        if !base_out.passed || base_out.climb_measurement.is_none() {
            let reason = if let Some(ref f) = base_out.forbidden_path_failure {
                f.clone()
            } else if !base_out.passed {
                format!(
                    "Base branch `{}` failed deterministic checks during climb baseline (`{}`).",
                    short_sha(base_sha),
                    base_out.failing_step.as_deref().unwrap_or("check"),
                )
            } else {
                format!(
                    "Base branch `{}` did not produce metric_cmd samples for climb `{climb_name}`.",
                    short_sha(base_sha),
                )
            };
            publish_check_effects(
                ctx,
                input.timing,
                true,
                PublishCheckEffectsInput {
                    run_id: base_out.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: eff_owner.to_string(),
                    repo: eff_repo.to_string(),
                    git_host: pending.target_git_host.clone(),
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
                    publish_github_check: true,
                    conclusion: CheckRunConclusion::ActionRequired,
                    ci_health_kind: CiHealthKind::Fail,
                    fault_code: Some(FaultCode::BaseBranchBroken),
                    failing_step: base_out.failing_step.clone(),
                    failure_sig_hash: None,
                    title: format!("tsf/check halted (BaseBranchBroken) for climb `{climb_name}`"),
                    summary: reason.clone(),
                    excerpt: base_out.raw_excerpt.clone(),
                    duration_ms: base_out.duration_ms,
                    started_at_ms: base_out.started_at_ms,
                    finished_at_ms: base_out.finished_at_ms,
                    pinned_status_message: Some(format!(
                        "`tsf/check` halted on `{}` (`BaseBranchBroken`): {reason}",
                        short_sha(&pending.head_sha)
                    )),
                    loud_escalation_message: Some(format!(
                        "@{DEFAULT_OPERATOR_LOGIN} `tsf/check` halted (`BaseBranchBroken`): {reason}\n\n`0` rework strikes consumed."
                    )),
                    add_labels: vec!["needs-human".into(), "tsf:fault".into()],
                    trigger_global_ops: false,
                    step_results: base_out.step_results.clone(),
                    verified_companions: Vec::new(),
                },
            )
            .await?;

            ctx.state_mut(|s| {
                s.halted = true;
                s.phase_label = "halted".into();
                s.last_check_conclusion = Some(CheckRunConclusion::ActionRequired);
                s.last_fault_code = Some(FaultCode::BaseBranchBroken);
                s.completed_check_runs = s.completed_check_runs.saturating_add(1);
            });
            return Ok(false);
        }

        if let Some(ref measurement) = base_out.climb_measurement {
            let config_sha = if base_out.check_config_sha.is_empty() {
                check_out.check_config_sha.clone()
            } else {
                base_out.check_config_sha.clone()
            };
            let now_ms = deterministic_workflow_time_ms(ctx) as i64;
            ctx.execute_activity(
                OrchestratorActivities::record_climb_base_score,
                RecordClimbBaseScoreInput {
                    run_id: base_out.run_id,
                    project_id: input.project_id.clone(),
                    repo: repo_slug.to_string(),
                    base_sha: base_sha.clone(),
                    climb_name: climb_name.to_string(),
                    check_config_sha: config_sha,
                    measurement: measurement.clone(),
                    now_ms,
                },
                orch_short.clone(),
            )
            .await?;
            base_score_snapshot = Some(ClimbBaseScoreSnapshot {
                median_score: measurement.median_score,
                unit: measurement.unit.clone(),
                samples: measurement.samples.clone(),
            });
        }
    }

    let (branch_name, hypothesis, changed_paths) = ctx.state(|s| {
        (
            s.branch_name.clone(),
            s.active_climb_hypothesis.clone(),
            s.active_climb_changed_paths.clone(),
        )
    });
    let now_ms = deterministic_workflow_time_ms(ctx) as i64;

    let fin = ctx
        .execute_activity(
            OrchestratorActivities::finalize_climb_check_outcome,
            FinalizeClimbCheckOutcomeInput {
                run_id: check_out.run_id,
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                owner: eff_owner.to_string(),
                repo: eff_repo.to_string(),
                pr_number: pending.pr_number,
                issue_number: pending.issue_number,
                branch_name,
                head_sha: pending.head_sha.clone(),
                base_sha: pending.base_sha.clone(),
                epoch_id,
                pool: input.default_pool,
                climb_name: climb_name.to_string(),
                hypothesis,
                changed_paths,
                check_outcome: Box::new(check_out),
                base_score_snapshot,
                now_ms,
            },
            orch_short,
        )
        .await?;

    let pr_scoped_workitem = input.workitem_id.contains("/pr/");
    if fin.accepted {
        ctx.state_mut(|s| {
            s.consecutive_runner_faults = 0;
            s.halted = false;
            s.phase_label = "idle".into();
            s.last_check_conclusion = Some(CheckRunConclusion::Success);
            s.last_fault_code = None;
            s.last_failed_check = None;
            s.completed_check_runs = s.completed_check_runs.saturating_add(1);
        });
    } else {
        ctx.state_mut(|s| {
            s.consecutive_runner_faults = 0;
            s.halted = false;
            s.last_check_conclusion = Some(CheckRunConclusion::Failure);
            s.last_fault_code = None;
            s.last_failed_check = None;
            s.pending_check = None;
            s.pending_adversarial = None;
            s.pending_review = None;
            s.pending_rework = None;
            s.pending_pr_rework = None;
            s.active_climb_name = None;
            s.active_climb_hypothesis = None;
            s.active_climb_changed_paths.clear();
            s.completed_check_runs = s.completed_check_runs.saturating_add(1);
            if pr_scoped_workitem {
                s.closed = true;
                s.phase_label = "closed".into();
            } else {
                s.last_pr_number = None;
                s.branch_name = None;
                s.active_head_sha = None;
                s.pr_is_draft = false;
                s.phase_label = "climb_discarded".into();
            }
        });
    }

    Ok(false)
}
