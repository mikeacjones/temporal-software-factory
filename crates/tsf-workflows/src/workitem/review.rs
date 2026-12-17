//! Cross-family cold `Automated review` Brake (`tsf/automated-review`), Draft-to-Ready
//! human review handoff, and `/tsf skip-review` neutral override for [`WorkItemWorkflow`]
//! (`#32`, Spec §2.1 #3, §2.3).

use std::time::Duration;

use temporalio_workflow::{
    ActivityExecutionError, ActivityOptions, RetryPolicy, WorkflowContext, WorkflowResult,
};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::AutonomyMode;
use tsf_policy::fault::{
    CheckRunConclusion, FailureBucket, FaultCode, FaultContext, RetryAction, SurfacingMode,
    classify_fault,
};
use tsf_policy::harness::{
    ModelFamily, RoutingPolicyVersion, RoutingTier, UsageStats, preferred_cli_slot,
    preferred_cli_slot_for_policy,
};
use tsf_policy::implement::{QuotaPauseDecision, evaluate_quota_pause};
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, CodeChangeProposal, JudgementCallAction, ReviewFinding, RunProposal,
};
use tsf_policy::readiness::{
    AutonomousMergeEligibilityInput, is_eligible_for_autonomous_squash_merge, is_retro_branch_or_pr,
};
use tsf_policy::review::{
    JudgementCallOverallDisposition, build_judgement_call_arbiter_prompt, build_simplify_prompt,
    evaluate_judgement_call_dispositions, infer_coding_model_family,
};
use tsf_policy::workitem::{QuietHoursConfig, WorkItemKind, compute_waking_deadline_for_budget_ms};

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    ApplyJudgementCallDispositionsInput, ApplyJudgementCallDispositionsOutput,
    FetchOpenReviewThreadsInput, FetchOpenReviewThreadsOutput, FetchReviewContextInput,
    FetchReviewContextOutput, ImplementEffectKind, OrchestratorActivities,
    PublishImplementEffectsInput, PublishReviewEffectsInput, PublishReviewEffectsOutput,
    ReviewEffectKind, ReworkTriggerSpec,
};
use crate::run::RunAgentTaskInput;

use super::agent_lifecycle::{ActiveChildRun, ChildAgentResult, execute_child_agent_run};
use super::implement::try_publish_implement_effects;
use super::{
    CompanionWorkItemState, MAX_ARBITER_REWORKS_PER_EPOCH, MAX_REWORK_ATTEMPTS_PER_EPOCH,
    MAX_SIMPLIFY_PASSES_PER_EPOCH, PendingAutonomousMerge, PendingCheck, PendingLifecycleEffect,
    PendingReview, PendingSkipReview, WorkItemWorkflow, WorkItemWorkflowInput,
    allocate_deterministic_run_id, deterministic_workflow_time_ms, scoped_review_idempotency_key,
};

/// Compute the quiet-hours-aware review stall deadline (`8` waking hours skipping
/// `22:00..08:00 America/New_York` in production; sub-hour wall-clock scaling in `fast_test`).
pub(crate) fn compute_review_stall_deadline_ms(
    now_ms: u64,
    stall_deadline_secs: u64,
) -> Option<u64> {
    if stall_deadline_secs == 0 {
        return None;
    }
    let stall_ms = stall_deadline_secs.saturating_mul(1_000);
    if stall_deadline_secs >= 3_600 {
        let quiet = QuietHoursConfig::america_new_york_default();
        Some(compute_waking_deadline_for_budget_ms(
            now_ms, stall_ms, &quiet,
        ))
    } else {
        Some(now_ms.saturating_add(stall_ms))
    }
}

async fn fetch_review_context(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: FetchReviewContextInput,
) -> WorkflowResult<FetchReviewContextOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::fetch_review_context, req, opts)
        .await?;
    Ok(res)
}

pub(crate) async fn publish_review_effects(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: PublishReviewEffectsInput,
) -> WorkflowResult<PublishReviewEffectsOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = ctx
        .execute_activity(OrchestratorActivities::publish_review_effects, req, opts)
        .await?;
    Ok(res)
}

async fn try_fetch_open_review_threads(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: FetchOpenReviewThreadsInput,
) -> Result<FetchOpenReviewThreadsOutput, Box<ActivityExecutionError>> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .retry_policy(RetryPolicy::builder().maximum_attempts(2).build())
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    ctx.execute_activity(OrchestratorActivities::fetch_open_review_threads, req, opts)
        .await
        .map_err(Box::new)
}

async fn try_apply_judgement_call_dispositions(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: ApplyJudgementCallDispositionsInput,
) -> Result<ApplyJudgementCallDispositionsOutput, Box<ActivityExecutionError>> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
        .retry_policy(RetryPolicy::builder().maximum_attempts(2).build())
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    ctx.execute_activity(
        OrchestratorActivities::apply_judgement_call_dispositions,
        req,
        opts,
    )
    .await
    .map_err(Box::new)
}

pub(crate) async fn run_automated_review_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingReview,
) -> WorkflowResult<()> {
    let eff_owner = pending
        .target_owner
        .clone()
        .unwrap_or_else(|| input.owner.clone());
    let eff_repo = pending
        .target_repo
        .clone()
        .unwrap_or_else(|| input.repo.clone());
    let is_companion = pending.is_companion(&input.owner, &input.repo);

    let idem_key = scoped_review_idempotency_key(
        pending.target_owner.as_deref(),
        pending.target_repo.as_deref(),
        &input.owner,
        &input.repo,
        pending.pr_number,
        &pending.head_sha,
    );
    if !pending.force && ctx.state(|s| s.reviewed_keys.contains(&idem_key)) {
        return Ok(());
    }

    let operator_login = ctx.state(|s| s.operator_login.clone());
    let epoch_id = ctx.state(|s| s.epoch_id);

    let context = fetch_review_context(
        ctx,
        FetchReviewContextInput {
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: eff_owner.clone(),
            repo: eff_repo.clone(),
            kind: input.kind,
            pr_number: pending.pr_number,
            issue_number: pending.issue_number,
            head_sha_hint: Some(pending.head_sha.clone()),
            base_sha_hint: pending.base_sha.clone(),
        },
    )
    .await?;

    let live_idem_key = scoped_review_idempotency_key(
        pending.target_owner.as_deref(),
        pending.target_repo.as_deref(),
        &input.owner,
        &input.repo,
        context.pr_number,
        &context.head_sha,
    );
    let skip_draft_standalone = {
        let mut skip = false;
        ctx.state_mut(|s| {
            if is_companion {
                let comp_key = format!("{eff_owner}/{eff_repo}");
                let entry =
                    s.companion_repos
                        .entry(comp_key)
                        .or_insert_with(|| CompanionWorkItemState {
                            owner: eff_owner.clone(),
                            repo: eff_repo.clone(),
                            ..Default::default()
                        });
                entry.pr_number = Some(context.pr_number);
                entry.active_head_sha = Some(context.head_sha.clone());
                entry.base_sha = Some(context.base_sha.clone());
                entry.pr_is_draft = context.pr_is_draft;
            } else {
                s.last_pr_number = Some(context.pr_number);
                s.active_head_sha = Some(context.head_sha.clone());
                s.last_base_sha = Some(context.base_sha.clone());
                s.pr_is_draft = context.pr_is_draft;
                if !context.head_branch.is_empty() {
                    s.branch_name = Some(context.head_branch.clone());
                }
            }
            if context.has_tsf_review_label {
                s.has_tsf_review_label = true;
            }
            if !pending.force && s.reviewed_keys.contains(&live_idem_key) {
                skip = true;
            } else if input.kind == WorkItemKind::PrReview
                && !pending.force
                && s.pr_is_draft
                && !s.has_tsf_review_label
            {
                s.phase_label = "report_only_idle".into();
                s.stall_deadline_ms = None;
                skip = true;
            }
        });
        skip
    };
    if skip_draft_standalone {
        return Ok(());
    }

    ctx.state_mut(|s| {
        s.phase_label = "running_automated_review".into();
        s.stall_deadline_ms = None;
    });

    let coded_by = ctx
        .state(|s| s.last_coding_family)
        .unwrap_or(ModelFamily::Gemini);
    let tier = RoutingTier::CrossFamilyBrake {
        coded_by,
        heavy_origin: false,
    };
    let system_prompt = format!(
        "You are executing the stateless cold Automated review Brake (`tsf/automated-review`) \
for {eff_owner}/{eff_repo} PR #{} (`{}`...`{}`). Evaluate the clean-room checkout and `git diff --merge-base {} {}` \
against the specification, human clarifications, and repository standards (`AGENTS.md`, `GLOSSARY.md`, `docs/adr/`, `.tsf.toml`). \
Before finalizing your findings, read and apply the staged engineering skills (`code-review`, `codebase-design`, `domain-modeling`). \
Scrutinize any `.tsf.toml` changes for weakened gates. Do not commit or rely on dirty working-tree edits. \
Finish by calling `submit_proposal(ReviewVerdict)` separating `blocking` defects from non-blocking `judgement_calls`, \
anchoring every finding `(repo, path, start_line, end_line)` to changed lines in `git diff --merge-base`.",
        context.pr_number, context.base_sha, context.head_sha, context.base_sha, context.head_sha
    );
    let user_prompt = format!(
        "Cold Automated Review for PR #{}: {}\n\nContext packet staged at /run/context/workitem.md and inline below:\n\n{}",
        context.pr_number, context.pr_title, context.prompt_packet_md
    );
    let extra_refspecs = vec![format!(
        "+refs/pull/{}/head:refs/pull/{}/head",
        context.pr_number, context.pr_number
    )];
    let routing_policy = if ctx.patched("codex-astra-routing-v1") {
        RoutingPolicyVersion::CodexAstraMediumV1
    } else {
        RoutingPolicyVersion::LegacyDualCli
    };
    let agent_task = RunAgentTaskInput {
        owner: eff_owner.clone(),
        repo: eff_repo.clone(),
        role: AgentTaskRole::AutomatedReview,
        tier,
        base_sha: context.base_sha.clone(),
        head_sha: Some(context.head_sha.clone()),
        system_prompt,
        prompt: user_prompt,
        context_markdown: Some(context.prompt_packet_md.clone()),
        pool: input.default_pool,
        timeout_minutes: None,
        extra_refspecs,
        immutable_globs: Vec::new(),
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        cli_slot: Some(preferred_cli_slot_for_policy(tier, routing_policy)),
        broker_context: Box::new(context.broker_context.clone()),
        priority: LeasePriority::P2,
        max_project_workitems: input.max_project_workitems,
        verification_contract: context.verification_contract.clone(),
        contract_sha256: context.contract_sha256.clone(),
        autonomy_mode: input.autonomy_mode,
    };

    let mut agent_out = match execute_child_agent_run(
        ctx,
        input,
        agent_task,
        ActiveChildRun::Review {
            owner: &eff_owner,
            repo: &eff_repo,
            head_sha: &context.head_sha,
        },
        "AutomatedReview superseded by newer head_sha, /tsf skip-review, /tsf pause, or workitem closed",
    )
    .await?
    {
        ChildAgentResult::Completed(out) => *out,
        ChildAgentResult::Cancelled => return Ok(()),
    };

    if agent_out.succeeded
        && let Some(proposal) = agent_out.proposal.clone()
    {
        match proposal {
            RunProposal::ReviewVerdict(verdict) => {
                let is_clean = verdict.blocking.is_empty();
                let (
                    is_paused,
                    mut force_human_merge,
                    already_simplified,
                    simplify_passes,
                    arbiter_reworks_in_epoch,
                    is_climb,
                ) = ctx.state(|s| {
                    (
                        s.paused,
                        s.force_human_merge,
                        s.simplified_keys.contains(&live_idem_key),
                        s.simplify_passes_this_epoch,
                        s.arbiter_reworks_in_epoch,
                        s.active_climb_name.is_some(),
                    )
                });
                let is_retro = is_retro_branch_or_pr(Some(&context.head_branch), None);
                let p2_arbiter = ctx.patched("p2-judgement-call-arbiter");
                let p2_simplify = ctx.patched("p2-post-review-simplify-loop");
                let can_simplify_now = p2_simplify
                    && is_clean
                    && input.kind.is_ticket_workitem()
                    && !is_paused
                    && !is_companion
                    && !is_retro
                    && !is_climb
                    && input.enable_implement_execution
                    && input.enable_rework_execution
                    && !context.head_branch.is_empty()
                    && !already_simplified
                    && simplify_passes < MAX_SIMPLIFY_PASSES_PER_EPOCH;
                let defer_handoff_for_arbiter = p2_arbiter
                    && is_clean
                    && input.kind.is_ticket_workitem()
                    && !is_paused
                    && !verdict.judgement_calls.is_empty();
                let initial_handoff_to_human_review = input.kind.is_ticket_workitem()
                    && (input.autonomy_mode == AutonomyMode::HumanMerge
                        || force_human_merge
                        || is_retro)
                    && is_clean
                    && !is_paused
                    && !defer_handoff_for_arbiter
                    && !can_simplify_now;

                let pub_out = publish_review_effects(
                    ctx,
                    PublishReviewEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: eff_owner.clone(),
                        repo: eff_repo.clone(),
                        kind: input.kind,
                        pr_number: context.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: context.head_sha.clone(),
                        base_sha: context.base_sha.clone(),
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model.clone(),
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage.clone(),
                        effect: ReviewEffectKind::Verdict {
                            verdict: verdict.clone(),
                            handoff_to_human_review: initial_handoff_to_human_review,
                            operator_login: operator_login.clone(),
                        },
                    },
                )
                .await?;

                let conclusion = pub_out.conclusion.unwrap_or(if is_clean {
                    CheckRunConclusion::Success
                } else {
                    CheckRunConclusion::Failure
                });

                let mut already_handed_off = initial_handoff_to_human_review;
                let mut arbiter_rework_findings: Option<Vec<ReviewFinding>> = None;
                let mut arbiter_escalated_human = false;
                let mut arbiter_note: Option<String> = None;

                if p2_arbiter && is_clean && input.kind.is_ticket_workitem() && !is_paused {
                    match try_fetch_open_review_threads(
                        ctx,
                        FetchOpenReviewThreadsInput {
                            owner: eff_owner.clone(),
                            repo: eff_repo.clone(),
                            pr_number: context.pr_number,
                        },
                    )
                    .await
                    {
                        Err(_) => {
                            // Graceful degradation: never fail or halt a clean PR when GraphQL lookup fails.
                            force_human_merge = true;
                            arbiter_escalated_human = true;
                            arbiter_note = Some(
                                "open review thread lookup degraded; awaiting human review".into(),
                            );
                        }
                        Ok(threads_out) => {
                            let superseded_blocking_ids: Vec<String> = threads_out
                                .superseded_blocking_threads
                                .iter()
                                .map(|t| t.thread_id.clone())
                                .collect();

                            if !threads_out.judgement_call_threads.is_empty() {
                                ctx.state_mut(|s| {
                                    s.phase_label = "arbitrating_judgement_calls".into();
                                    s.stall_deadline_ms = None;
                                });

                                let reviewed_by = if routing_policy
                                    == RoutingPolicyVersion::CodexAstraMediumV1
                                {
                                    agent_out.observed_model_family.unwrap_or_else(|| {
                                        if agent_out.harness.is_some() || agent_out.model.is_some()
                                        {
                                            tsf_policy::review::infer_coding_model_family(
                                                agent_out.harness,
                                                agent_out.model.as_deref(),
                                            )
                                        } else {
                                            match coded_by {
                                                ModelFamily::Gemini => ModelFamily::OpenAi,
                                                ModelFamily::OpenAi | ModelFamily::Claude => {
                                                    ModelFamily::Gemini
                                                }
                                            }
                                        }
                                    })
                                } else {
                                    match coded_by {
                                        ModelFamily::Gemini => ModelFamily::Claude,
                                        ModelFamily::Claude | ModelFamily::OpenAi => {
                                            ModelFamily::Gemini
                                        }
                                    }
                                };
                                let arbiter_tier = RoutingTier::CrossFamilyBrake {
                                    coded_by: reviewed_by,
                                    heavy_origin: false,
                                };
                                let (arbiter_system_prompt, arbiter_user_prompt) =
                                    build_judgement_call_arbiter_prompt(
                                        &eff_owner,
                                        &eff_repo,
                                        context.pr_number,
                                        &context.base_sha,
                                        &context.head_sha,
                                        &context.pr_title,
                                        &context.prompt_packet_md,
                                        &threads_out.judgement_call_threads,
                                    );
                                let mut arbiter_broker_context = context.broker_context.clone();
                                arbiter_broker_context.expected_judgement_thread_ids = threads_out
                                    .judgement_call_threads
                                    .iter()
                                    .map(|t| t.thread_id.clone())
                                    .collect();
                                let arbiter_extra_refspecs = vec![format!(
                                    "+refs/pull/{}/head:refs/pull/{}/head",
                                    context.pr_number, context.pr_number
                                )];
                                let arbiter_task = RunAgentTaskInput {
                                    owner: eff_owner.clone(),
                                    repo: eff_repo.clone(),
                                    role: AgentTaskRole::JudgementCallArbiter,
                                    tier: arbiter_tier,
                                    base_sha: context.base_sha.clone(),
                                    head_sha: Some(context.head_sha.clone()),
                                    system_prompt: arbiter_system_prompt,
                                    prompt: arbiter_user_prompt.clone(),
                                    context_markdown: Some(arbiter_user_prompt),
                                    pool: input.default_pool,
                                    timeout_minutes: None,
                                    extra_refspecs: arbiter_extra_refspecs,
                                    immutable_globs: Vec::new(),
                                    max_screenshots: None,
                                    agy_in_flight: 0,
                                    claude_in_flight: 0,
                                    cli_slot: Some(preferred_cli_slot_for_policy(
                                        arbiter_tier,
                                        routing_policy,
                                    )),
                                    broker_context: Box::new(arbiter_broker_context),
                                    priority: LeasePriority::P2,
                                    max_project_workitems: input.max_project_workitems,
                                    verification_contract: context.verification_contract.clone(),
                                    contract_sha256: context.contract_sha256.clone(),
                                    autonomy_mode: input.autonomy_mode,
                                };

                                match execute_child_agent_run(
                                    ctx,
                                    input,
                                    arbiter_task,
                                    ActiveChildRun::Review {
                                        owner: &eff_owner,
                                        repo: &eff_repo,
                                        head_sha: &context.head_sha,
                                    },
                                    "JudgementCallArbiter superseded by newer head_sha, /tsf skip-review, /tsf pause, or workitem closed",
                                )
                                .await
                                {
                                    Ok(ChildAgentResult::Cancelled) => return Ok(()),
                                    Ok(ChildAgentResult::Completed(arbiter_out))
                                        if arbiter_out.succeeded =>
                                    {
                                        let validated = match arbiter_out.proposal.clone() {
                                            Some(RunProposal::JudgementCallDispositions(prop)) => {
                                                evaluate_judgement_call_dispositions(
                                                    &threads_out.judgement_call_threads,
                                                    &prop,
                                                )
                                                .map(|summary| (prop, summary))
                                            }
                                            _ => Err(
                                                "arbiter exited without JudgementCallDispositions proposal"
                                                    .into(),
                                            ),
                                        };
                                        match validated {
                                            Ok((mut prop, mut summary)) => {
                                                // Issue #99: cap JudgementCallArbiter polish reworks
                                                // at 1 per epoch so low-severity sequential polish
                                                // threads don't loop full 35m check cycles.
                                                if matches!(
                                                    summary.overall,
                                                    JudgementCallOverallDisposition::NeedsRework(_)
                                                ) && arbiter_reworks_in_epoch
                                                    >= MAX_ARBITER_REWORKS_PER_EPOCH
                                                    && ctx.patched("p2-cap-arbiter-reworks-v1")
                                                {
                                                    for disp in &mut prop.dispositions {
                                                        if disp.action == JudgementCallAction::Rework {
                                                            disp.action = JudgementCallAction::Accept;
                                                            disp.rework_instruction = None;
                                                            let trimmed = disp.reply.trim();
                                                            disp.reply = if trimmed.is_empty() {
                                                                "Epoch arbiter polish-rework cap (1/1) already reached — accepting as-is and resolving.".into()
                                                            } else {
                                                                format!(
                                                                    "{trimmed} (Epoch arbiter polish-rework cap 1/1 already reached — accepting as-is and resolving.)"
                                                                )
                                                            };
                                                        }
                                                    }
                                                    if let Ok(recomputed) =
                                                        evaluate_judgement_call_dispositions(
                                                            &threads_out.judgement_call_threads,
                                                            &prop,
                                                        )
                                                    {
                                                        summary = recomputed;
                                                    }
                                                }
                                                match try_apply_judgement_call_dispositions(
                                                    ctx,
                                                    ApplyJudgementCallDispositionsInput {
                                                        owner: eff_owner.clone(),
                                                        repo: eff_repo.clone(),
                                                        pr_number: context.pr_number,
                                                        head_sha: context.head_sha.clone(),
                                                        operator_login: operator_login.clone(),
                                                        dispositions: prop.dispositions,
                                                        superseded_blocking_thread_ids:
                                                            superseded_blocking_ids,
                                                    },
                                                )
                                                .await
                                                {
                                                    Ok(_) => match summary.overall {
                                                        JudgementCallOverallDisposition::AllAccepted => {
                                                            arbiter_note = Some(format!(
                                                                "accepted and resolved {} judgement-call thread(s)",
                                                                summary.accepted.len()
                                                            ));
                                                        }
                                                        JudgementCallOverallDisposition::NeedsRework(
                                                            mut findings,
                                                        ) => {
                                                            for f in &mut findings {
                                                                if f.repo.trim().is_empty() {
                                                                    f.repo = eff_repo.clone();
                                                                }
                                                            }
                                                            if input.enable_rework_execution {
                                                                arbiter_rework_findings =
                                                                    Some(findings);
                                                            } else {
                                                                force_human_merge = true;
                                                                arbiter_escalated_human = true;
                                                                arbiter_note = Some(
                                                                    "arbiter requested rework while automated rework is disabled; awaiting human review"
                                                                        .into(),
                                                                );
                                                            }
                                                        }
                                                        JudgementCallOverallDisposition::NeedsHumanEscalation => {
                                                            force_human_merge = true;
                                                            arbiter_escalated_human = true;
                                                            arbiter_note = Some(format!(
                                                                "escalated {} judgement-call thread(s) for human review",
                                                                summary.escalated_human.len()
                                                            ));
                                                        }
                                                    },
                                                    Err(_) => {
                                                        force_human_merge = true;
                                                        arbiter_escalated_human = true;
                                                        arbiter_note = Some(
                                                            "failed to apply judgement-call thread dispositions; awaiting human review"
                                                                .into(),
                                                        );
                                                    }
                                                }
                                            }
                                            Err(_) => {
                                                if !superseded_blocking_ids.is_empty() {
                                                    let _ = try_apply_judgement_call_dispositions(
                                                        ctx,
                                                        ApplyJudgementCallDispositionsInput {
                                                            owner: eff_owner.clone(),
                                                            repo: eff_repo.clone(),
                                                            pr_number: context.pr_number,
                                                            head_sha: context.head_sha.clone(),
                                                            operator_login: operator_login.clone(),
                                                            dispositions: Vec::new(),
                                                            superseded_blocking_thread_ids:
                                                                superseded_blocking_ids,
                                                        },
                                                    )
                                                    .await;
                                                }
                                                force_human_merge = true;
                                                arbiter_escalated_human = true;
                                                arbiter_note = Some(
                                                    "judgement-call arbiter returned invalid dispositions; degraded gracefully to human review"
                                                        .into(),
                                                );
                                            }
                                        }
                                    }
                                    Ok(ChildAgentResult::Completed(_)) | Err(_) => {
                                        if !superseded_blocking_ids.is_empty() {
                                            let _ = try_apply_judgement_call_dispositions(
                                                ctx,
                                                ApplyJudgementCallDispositionsInput {
                                                    owner: eff_owner.clone(),
                                                    repo: eff_repo.clone(),
                                                    pr_number: context.pr_number,
                                                    head_sha: context.head_sha.clone(),
                                                    operator_login: operator_login.clone(),
                                                    dispositions: Vec::new(),
                                                    superseded_blocking_thread_ids:
                                                        superseded_blocking_ids,
                                                },
                                            )
                                            .await;
                                        }
                                        force_human_merge = true;
                                        arbiter_escalated_human = true;
                                        arbiter_note = Some(
                                            "judgement-call arbiter run failed; degraded gracefully to human review"
                                                .into(),
                                        );
                                    }
                                }
                            } else if !superseded_blocking_ids.is_empty()
                                && try_apply_judgement_call_dispositions(
                                    ctx,
                                    ApplyJudgementCallDispositionsInput {
                                        owner: eff_owner.clone(),
                                        repo: eff_repo.clone(),
                                        pr_number: context.pr_number,
                                        head_sha: context.head_sha.clone(),
                                        operator_login: operator_login.clone(),
                                        dispositions: Vec::new(),
                                        superseded_blocking_thread_ids: superseded_blocking_ids,
                                    },
                                )
                                .await
                                .is_err()
                            {
                                force_human_merge = true;
                                arbiter_escalated_human = true;
                                arbiter_note = Some(
                                    "failed to resolve superseded blocking threads; awaiting human review"
                                        .into(),
                                );
                            }
                        }
                    }
                }

                // Post-review Simplify pass (#86): fresh stateless `RoutingTier::Standard`
                // (Neon High) pass looking for strictly net-less-code simplifications before
                // undrafting/handing off or auto-merging.
                let is_paused_before_simplify = ctx.state(|s| s.paused);
                if can_simplify_now
                    && arbiter_rework_findings.is_none()
                    && !arbiter_escalated_human
                    && !is_paused_before_simplify
                {
                    ctx.state_mut(|s| {
                        s.phase_label = "simplifying_diff".into();
                        s.stall_deadline_ms = None;
                    });

                    let (simplify_system_prompt, simplify_user_prompt) = build_simplify_prompt(
                        &eff_owner,
                        &eff_repo,
                        context.pr_number,
                        &context.base_sha,
                        &context.head_sha,
                        &context.pr_title,
                        &context.prompt_packet_md,
                    );
                    let simplify_tier = RoutingTier::Standard;
                    let simplify_extra_refspecs = vec![
                        format!(
                            "+refs/pull/{}/head:refs/pull/{}/head",
                            context.pr_number, context.pr_number
                        ),
                        format!(
                            "+refs/heads/{}:refs/heads/{}",
                            context.head_branch, context.head_branch
                        ),
                    ];
                    let simplify_task = RunAgentTaskInput {
                        owner: eff_owner.clone(),
                        repo: eff_repo.clone(),
                        role: AgentTaskRole::Simplify,
                        tier: simplify_tier,
                        base_sha: context.base_sha.clone(),
                        head_sha: Some(context.head_sha.clone()),
                        system_prompt: simplify_system_prompt,
                        prompt: simplify_user_prompt.clone(),
                        context_markdown: Some(simplify_user_prompt),
                        pool: input.default_pool,
                        timeout_minutes: None,
                        extra_refspecs: simplify_extra_refspecs,
                        immutable_globs: Vec::new(),
                        max_screenshots: None,
                        agy_in_flight: 0,
                        claude_in_flight: 0,
                        cli_slot: Some(preferred_cli_slot(simplify_tier)),
                        broker_context: Box::new(context.broker_context.clone()),
                        priority: LeasePriority::P2,
                        max_project_workitems: input.max_project_workitems,
                        verification_contract: None,
                        contract_sha256: None,
                        autonomy_mode: input.autonomy_mode,
                    };

                    match execute_child_agent_run(
                        ctx,
                        input,
                        simplify_task,
                        ActiveChildRun::Review {
                            owner: &eff_owner,
                            repo: &eff_repo,
                            head_sha: &context.head_sha,
                        },
                        "Simplify superseded by newer head_sha, /tsf skip-review, /tsf pause, or workitem closed",
                    )
                    .await
                    {
                        Ok(ChildAgentResult::Cancelled) => return Ok(()),
                        Ok(ChildAgentResult::Completed(simplify_out))
                            if simplify_out.succeeded =>
                        {
                            match simplify_out.proposal.clone() {
                                Some(RunProposal::SimplifyOutcome(prop)) if !prop.changed => {
                                    ctx.state_mut(|s| {
                                        s.simplified_keys.insert(live_idem_key.clone());
                                        s.completed_simplify_runs =
                                            s.completed_simplify_runs.saturating_add(1);
                                    });
                                    let note = "simplify pass found no net-less-code changes";
                                    arbiter_note = Some(match arbiter_note.take() {
                                        Some(existing) => format!("{existing}; {note}"),
                                        None => note.into(),
                                    });
                                }
                                Some(RunProposal::SimplifyOutcome(prop)) if prop.changed => {
                                    let mut summary_md = prop.summary.trim().to_string();
                                    if !prop.changes_made.is_empty() {
                                        summary_md.push_str("\n\nChanges:\n");
                                        for item in &prop.changes_made {
                                            summary_md.push_str("- ");
                                            summary_md.push_str(item.trim());
                                            summary_md.push('\n');
                                        }
                                    }
                                    let synth_proposal = CodeChangeProposal {
                                        pr_title: format!("Simplify PR #{}", context.pr_number),
                                        summary_md,
                                        evidence_md: "Post-review Simplify pass (strictly net less code).".into(),
                                        merge_danger_md: "Low risk: behavior-preserving simplification re-entering full Check/Adversarial/Review verification.".into(),
                                        change_kind: ChangeKind::Refactor,
                                        review_replies: Vec::new(),
                                    };
                                    let issue_opt = pending
                                        .issue_number
                                        .or_else(|| ctx.state(|s| s.resolve_issue_number(None)));
                                    let effective_issue_number =
                                        issue_opt.unwrap_or(context.pr_number);

                                    match try_publish_implement_effects(
                                        ctx,
                                        PublishImplementEffectsInput {
                                            run_id: simplify_out.run_id,
                                            workitem_id: input.workitem_id.clone(),
                                            project_id: input.project_id.clone(),
                                            owner: eff_owner.clone(),
                                            repo: eff_repo.clone(),
                                            issue_number: effective_issue_number,
                                            epoch_id,
                                            pool: input.default_pool,
                                            task_role: Some(AgentTaskRole::Simplify),
                                            harness: simplify_out.harness,
                                            model: simplify_out.model.clone(),
                                            duration_ms: simplify_out.duration_ms,
                                            started_at_ms: simplify_out.started_at_ms,
                                            finished_at_ms: simplify_out.finished_at_ms,
                                            usage: simplify_out.usage.clone(),
                                            effect: ImplementEffectKind::CodeChange {
                                                proposal: Box::new(synth_proposal),
                                                base_branch: context.base_branch.clone(),
                                                base_sha: context.base_sha.clone(),
                                                branch_name: context.head_branch.clone(),
                                                expected_remote_tip: Some(context.head_sha.clone()),
                                                bundle_path: simplify_out.bundle_path.clone(),
                                                proposal_path: simplify_out.proposal_path.clone(),
                                                staged_artifact_ids: Vec::new(),
                                                immutable_globs: Vec::new(),
                                                task_role: Some(AgentTaskRole::Simplify),
                                                pr_number_hint: Some(context.pr_number),
                                                allow_force_with_lease_rebase: false,
                                                verification_contract: None,
                                                contract_sha256: None,
                                                autonomy_mode: input.autonomy_mode,
                                            },
                                        },
                                    )
                                    .await
                                    {
                                        Ok(pub_out)
                                            if pub_out.published_pr
                                                && pub_out.head_sha.is_some() =>
                                        {
                                            let new_head_sha =
                                                pub_out.head_sha.clone().unwrap_or_default();
                                            let new_base_sha = pub_out
                                                .base_sha
                                                .clone()
                                                .unwrap_or_else(|| context.base_sha.clone());
                                            let pr_num =
                                                pub_out.pr_number.unwrap_or(context.pr_number);
                                            let coding_family = infer_coding_model_family(
                                                simplify_out.harness,
                                                simplify_out.model.as_deref(),
                                            );
                                            ctx.state_mut(|s| {
                                                s.consecutive_runner_faults = 0;
                                                s.reviewed_keys.insert(live_idem_key.clone());
                                                s.simplified_keys.insert(live_idem_key);
                                                s.completed_review_runs =
                                                    s.completed_review_runs.saturating_add(1);
                                                s.completed_simplify_runs =
                                                    s.completed_simplify_runs.saturating_add(1);
                                                s.simplify_passes_this_epoch =
                                                    s.simplify_passes_this_epoch.saturating_add(1);
                                                s.last_review_conclusion = Some(conclusion);
                                                s.last_review_blocking_count = 0;
                                                s.last_review_findings.clear();
                                                if force_human_merge {
                                                    s.force_human_merge = true;
                                                }
                                                s.force_human_merge |= pub_out.force_human_merge;
                                                s.active_head_sha = Some(new_head_sha.clone());
                                                s.last_auto_checked_sha =
                                                    Some(new_head_sha.clone());
                                                s.last_base_sha = Some(new_base_sha.clone());
                                                s.last_pr_number = Some(pr_num);
                                                s.last_coding_family = Some(coding_family);
                                                s.halted = false;
                                                s.last_fault_code = None;
                                                if s.paused {
                                                    s.phase_label = "paused_by_operator".into();
                                                    s.stall_deadline_ms = None;
                                                } else {
                                                    s.phase_label = "queued_check".into();
                                                    s.stall_deadline_ms = None;
                                                    s.pending_check = Some(PendingCheck {
                                                        head_sha: new_head_sha,
                                                        base_sha: Some(new_base_sha),
                                                        pr_number: Some(pr_num),
                                                        issue_number: issue_opt,
                                                        target_owner: None,
                                                        target_repo: None,
                                                        refresh_verification_contract: false,
                                                    });
                                                }
                                            });
                                            return Ok(());
                                        }
                                        Ok(pub_out)
                                            if pub_out
                                                .observed_remote_head_sha
                                                .as_deref()
                                                .is_some_and(|r| r != context.head_sha) =>
                                        {
                                            let remote_sha = pub_out
                                                .observed_remote_head_sha
                                                .clone()
                                                .unwrap_or_default();
                                            let new_base_sha = pub_out
                                                .base_sha
                                                .clone()
                                                .unwrap_or_else(|| context.base_sha.clone());
                                            let pr_num =
                                                pub_out.pr_number.unwrap_or(context.pr_number);
                                            ctx.state_mut(|s| {
                                                s.reviewed_keys.insert(live_idem_key);
                                                s.completed_review_runs =
                                                    s.completed_review_runs.saturating_add(1);
                                                s.reset_epoch_with_effects(true);
                                                s.active_head_sha = Some(remote_sha.clone());
                                                s.last_auto_checked_sha = Some(remote_sha.clone());
                                                s.last_base_sha = Some(new_base_sha.clone());
                                                s.last_pr_number = Some(pr_num);
                                                s.pending_review = None;
                                                s.pending_rework = None;
                                                s.pending_check = Some(PendingCheck {
                                                    head_sha: remote_sha,
                                                    base_sha: Some(new_base_sha),
                                                    pr_number: Some(pr_num),
                                                    issue_number: issue_opt,
                                                    target_owner: None,
                                                    target_repo: None,
                                                    refresh_verification_contract: false,
                                                });
                                            });
                                            return Ok(());
                                        }
                                        Ok(_) | Err(_) => {
                                            // Graceful degradation: never halt an already-clean PR!
                                            force_human_merge = true;
                                            let note = "simplify publish degraded; awaiting human review";
                                            arbiter_note = Some(match arbiter_note.take() {
                                                Some(existing) => format!("{existing}; {note}"),
                                                None => note.into(),
                                            });
                                        }
                                    }
                                }
                                _ => {
                                    force_human_merge = true;
                                    let note = "simplify pass returned invalid proposal; degraded gracefully to human review";
                                    arbiter_note = Some(match arbiter_note.take() {
                                        Some(existing) => format!("{existing}; {note}"),
                                        None => note.into(),
                                    });
                                }
                            }
                        }
                        Ok(ChildAgentResult::Completed(_)) | Err(_) => {
                            force_human_merge = true;
                            let note = "simplify pass failed; degraded gracefully to human review";
                            arbiter_note = Some(match arbiter_note.take() {
                                Some(existing) => format!("{existing}; {note}"),
                                None => note.into(),
                            });
                        }
                    }
                }

                let is_paused_now = ctx.state(|s| s.paused);
                let handoff_to_human_review = input.kind.is_ticket_workitem()
                    && (input.autonomy_mode == AutonomyMode::HumanMerge
                        || force_human_merge
                        || is_retro)
                    && is_clean
                    && !is_paused_now
                    && arbiter_rework_findings.is_none();

                if (p2_arbiter || p2_simplify) && handoff_to_human_review && !already_handed_off {
                    let handoff_run_id = allocate_deterministic_run_id(ctx);
                    let _ = publish_review_effects(
                        ctx,
                        PublishReviewEffectsInput {
                            run_id: handoff_run_id,
                            workitem_id: input.workitem_id.clone(),
                            project_id: input.project_id.clone(),
                            owner: eff_owner.clone(),
                            repo: eff_repo.clone(),
                            kind: input.kind,
                            pr_number: context.pr_number,
                            issue_number: pending.issue_number,
                            head_sha: context.head_sha.clone(),
                            base_sha: context.base_sha.clone(),
                            epoch_id,
                            pool: input.default_pool,
                            harness: None,
                            model: None,
                            duration_ms: 0,
                            started_at_ms: 0,
                            finished_at_ms: 0,
                            usage: UsageStats::default(),
                            effect: ReviewEffectKind::HandoffToHumanReview {
                                operator_login: operator_login.clone(),
                                summary_note: arbiter_note,
                            },
                        },
                    )
                    .await?;
                    already_handed_off = true;
                }
                let _ = already_handed_off;

                let p2d_automerge = ctx.patched("p2d-post-review-automerge-and-retro");
                let now_ms = deterministic_workflow_time_ms(ctx);

                ctx.state_mut(|s| {
                    s.consecutive_runner_faults = 0;
                    s.reviewed_keys.insert(live_idem_key);
                    s.completed_review_runs = s.completed_review_runs.saturating_add(1);
                    s.last_review_conclusion = Some(conclusion);
                    s.last_review_blocking_count = verdict.blocking.len() as u32;
                    if force_human_merge {
                        s.force_human_merge = true;
                    }
                    let blocking_findings = verdict.blocking.clone();
                    s.last_review_findings = verdict.blocking;

                    if s.paused {
                        s.phase_label = "paused_by_operator".into();
                        s.stall_deadline_ms = None;
                        return;
                    }

                    if let Some(rework_findings) = arbiter_rework_findings {
                        s.arbiter_reworks_in_epoch = s.arbiter_reworks_in_epoch.saturating_add(1);
                        s.last_review_findings = rework_findings.clone();
                        s.phase_label = "review_changes_requested".into();
                        s.last_fault_code = Some(FaultCode::ReviewChangesRequested);
                        s.stall_deadline_ms = None;
                        s.try_wake_automated_rework(
                            FaultCode::ReviewChangesRequested,
                            ReworkTriggerSpec::AutomatedReviewBlocking {
                                findings: rework_findings,
                            },
                            false,
                        );
                        return;
                    }

                    match input.kind {
                        WorkItemKind::PrReview => {
                            // Standalone ticketless human PRs are strictly report-only after cold review!
                            s.phase_label = "report_only_idle".into();
                            s.stall_deadline_ms = None;
                        }
                        WorkItemKind::Delivery | WorkItemKind::Planning => {
                            if is_clean {
                                s.halted = false;
                                s.last_fault_code = None;
                                s.last_halted_rework = None;
                                if handoff_to_human_review {
                                    if is_companion {
                                        if let Some(c) = s
                                            .companion_repos
                                            .get_mut(&format!("{eff_owner}/{eff_repo}"))
                                        {
                                            c.pr_is_draft = false;
                                        }
                                    } else {
                                        s.pr_is_draft = false;
                                    }
                                    s.phase_label = "awaiting_human_review".into();
                                    s.stall_deadline_ms = compute_review_stall_deadline_ms(
                                        now_ms,
                                        input.timing.stall_deadline_secs,
                                    );
                                    s.stall_reminded = false;
                                } else {
                                    if !is_companion {
                                        let eligible = p2d_automerge
                                            && is_eligible_for_autonomous_squash_merge(
                                                &AutonomousMergeEligibilityInput {
                                                    autonomy_mode: input.autonomy_mode,
                                                    kind: input.kind,
                                                    force_human_merge: s.force_human_merge,
                                                    head_branch: Some(&context.head_branch),
                                                    pr_body: None,
                                                    paused: s.paused,
                                                    halted: s.halted,
                                                    check_conclusion: s.last_check_conclusion,
                                                    adversarial_conclusion: s
                                                        .last_adversarial_conclusion,
                                                    review_conclusion: Some(conclusion),
                                                },
                                            );
                                        if eligible {
                                            s.pending_automerge = Some(PendingAutonomousMerge {
                                                pr_number: context.pr_number,
                                                head_sha: context.head_sha.clone(),
                                                base_sha: Some(context.base_sha.clone()),
                                                issue_number: pending
                                                    .issue_number
                                                    .or_else(|| s.resolve_issue_number(None)),
                                            });
                                        } else {
                                            s.pr_is_draft = false;
                                        }
                                    }
                                    s.phase_label = "ready_to_autonomous_merge".into();
                                    s.stall_deadline_ms = None;
                                }
                            } else {
                                s.phase_label = "review_changes_requested".into();
                                s.last_fault_code = Some(FaultCode::ReviewChangesRequested);
                                s.stall_deadline_ms = None;
                                if input.enable_rework_execution && !s.paused {
                                    s.try_wake_automated_rework(
                                        FaultCode::ReviewChangesRequested,
                                        ReworkTriggerSpec::AutomatedReviewBlocking {
                                            findings: blocking_findings,
                                        },
                                        false,
                                    );
                                }
                            }
                        }
                        WorkItemKind::Inception | WorkItemKind::PublicRelease => {}
                    }
                });
                return Ok(());
            }

            other => {
                // Route disallowed proposal variant through unified SchemaProposalInvalid classification!
                agent_out.succeeded = false;
                agent_out.fault_code = Some(FaultCode::SchemaProposalInvalid);
                agent_out.error_detail = Some(format!(
                    "AutomatedReview received disallowed proposal variant '{}'",
                    other.variant_name()
                ));
            }
        }
    }

    // Handle QuotaExhausted on cold AutomatedReview (`<= 24h` zero-slot timer).
    let fault_code = agent_out
        .fault_code
        .unwrap_or(FaultCode::SchemaProposalInvalid);
    if fault_code == FaultCode::QuotaExhausted {
        let now_ms = deterministic_workflow_time_ms(ctx);
        let max_wait_ms = input.timing.max_quota_pause_secs.saturating_mul(1_000);
        match evaluate_quota_pause(now_ms, agent_out.quota_exhausted_reset_ms, max_wait_ms) {
            QuotaPauseDecision::SleepUntil { resume_at_ms, .. } => {
                publish_review_effects(
                    ctx,
                    PublishReviewEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: eff_owner,
                        repo: eff_repo,
                        kind: input.kind,
                        pr_number: context.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: context.head_sha,
                        base_sha: context.base_sha,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ReviewEffectKind::QuotaPaused {
                            resets_at_ms: Some(resume_at_ms),
                            escalate_needs_human: false,
                            operator_login,
                            reason:
                                "cold review harness quota exhausted; sleeping until quota reset"
                                    .into(),
                        },
                    },
                )
                .await?;
                ctx.state_mut(|s| {
                    s.phase_label = "paused_quota".into();
                    s.quota_resume_at_ms = Some(resume_at_ms);
                    s.quota_resume_review = Some(pending);
                    s.last_fault_code = Some(FaultCode::QuotaExhausted);
                });
            }
            QuotaPauseDecision::EscalateNeedsHuman { reason } => {
                publish_review_effects(
                    ctx,
                    PublishReviewEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: eff_owner,
                        repo: eff_repo,
                        kind: input.kind,
                        pr_number: context.pr_number,
                        issue_number: pending.issue_number,
                        head_sha: context.head_sha,
                        base_sha: context.base_sha,
                        epoch_id,
                        pool: input.default_pool,
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ReviewEffectKind::QuotaPaused {
                            resets_at_ms: agent_out.quota_exhausted_reset_ms,
                            escalate_needs_human: true,
                            operator_login,
                            reason,
                        },
                    },
                )
                .await?;
                ctx.state_mut(|s| {
                    s.halted = true;
                    s.phase_label = "halted".into();
                    s.quota_resume_at_ms = None;
                    s.last_fault_code = Some(FaultCode::QuotaExhausted);
                });
            }
        }
        return Ok(());
    }

    // Classify remaining faults:
    // - `RunnerFault`: quiet 1x fresh-Runner retry (`0` strikes)
    // - `TaskFailure` (`WakeRework`: `TimeoutExceeded` / `SchemaProposalInvalid`, Spec §2.3 L566):
    //   post `CheckRunConclusion::Failure`, retry within epoch (`+1` strike up to `3`), and halt
    //   loudly with `PolicyStop:ReworkCapReached` when `rework_attempts_in_epoch >= 3`!
    let consec = ctx.state(|s| s.consecutive_runner_faults);
    let policy = classify_fault(
        fault_code,
        &FaultContext {
            consecutive_runner_faults: consec,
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
            if !s.paused {
                s.pending_review = Some(pending);
            }
        });
        return Ok(());
    }

    let message = agent_out
        .error_detail
        .unwrap_or_else(|| format!("AutomatedReview failed with {}", fault_code.as_str()));

    if matches!(policy.retry_action, RetryAction::WakeRework) {
        let is_standalone_pr = input.kind == WorkItemKind::PrReview;
        publish_review_effects(
            ctx,
            PublishReviewEffectsInput {
                run_id: agent_out.run_id,
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                owner: eff_owner,
                repo: eff_repo,
                kind: input.kind,
                pr_number: context.pr_number,
                issue_number: pending.issue_number,
                head_sha: context.head_sha,
                base_sha: context.base_sha,
                epoch_id,
                pool: input.default_pool,
                harness: agent_out.harness,
                model: agent_out.model,
                duration_ms: agent_out.duration_ms,
                started_at_ms: agent_out.started_at_ms,
                finished_at_ms: agent_out.finished_at_ms,
                usage: agent_out.usage,
                effect: ReviewEffectKind::Fault {
                    fault_code,
                    message,
                    loud_escalation: is_standalone_pr,
                    operator_login,
                    add_labels: if is_standalone_pr {
                        vec!["needs-human".into()]
                    } else {
                        Vec::new()
                    },
                    trigger_global_ops: false,
                },
            },
        )
        .await?;

        ctx.state_mut(|s| {
            s.last_review_conclusion = Some(CheckRunConclusion::Failure);
            s.last_fault_code = Some(fault_code);
            if s.paused {
                s.phase_label = "paused_by_operator".into();
                s.stall_deadline_ms = None;
                return;
            }
            match input.kind {
                WorkItemKind::PrReview => {
                    s.phase_label = "report_only_idle".into();
                    s.stall_deadline_ms = None;
                }
                WorkItemKind::Delivery | WorkItemKind::Planning => {
                    if s.rework_attempts_in_epoch >= MAX_REWORK_ATTEMPTS_PER_EPOCH {
                        s.halted = true;
                        s.phase_label = "halted".into();
                        s.last_fault_code = Some(FaultCode::ReworkCapReached);
                        let target_issue = pending
                            .issue_number
                            .or_else(|| s.resolve_issue_number(None))
                            .unwrap_or(context.pr_number);
                        s.pending_lifecycle_effects.push(
                            PendingLifecycleEffect::ReworkCapReached {
                                issue_number: target_issue,
                                pr_number: Some(context.pr_number),
                                triggering_fault: fault_code,
                                attempts: s.rework_attempts_in_epoch,
                                max_attempts: MAX_REWORK_ATTEMPTS_PER_EPOCH,
                            },
                        );
                    } else {
                        s.rework_attempts_in_epoch = s.rework_attempts_in_epoch.saturating_add(1);
                        s.phase_label = "retrying_automated_review".into();
                        s.pending_review = Some(PendingReview {
                            force: true,
                            ..pending
                        });
                    }
                }
                WorkItemKind::Inception | WorkItemKind::PublicRelease => {}
            }
        });
        return Ok(());
    }

    let add_labels: Vec<String> = policy
        .surfacing
        .add_labels
        .iter()
        .map(|l| l.as_str().to_string())
        .collect();
    let loud = policy.surfacing.mode == SurfacingMode::LoudEscalation;

    publish_review_effects(
        ctx,
        PublishReviewEffectsInput {
            run_id: agent_out.run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: eff_owner,
            repo: eff_repo,
            kind: input.kind,
            pr_number: context.pr_number,
            issue_number: pending.issue_number,
            head_sha: context.head_sha,
            base_sha: context.base_sha,
            epoch_id,
            pool: input.default_pool,
            harness: agent_out.harness,
            model: agent_out.model,
            duration_ms: agent_out.duration_ms,
            started_at_ms: agent_out.started_at_ms,
            finished_at_ms: agent_out.finished_at_ms,
            usage: agent_out.usage,
            effect: ReviewEffectKind::Fault {
                fault_code,
                message,
                loud_escalation: loud,
                operator_login,
                add_labels,
                trigger_global_ops: policy.global_ops.file_tsf_ops_ticket,
            },
        },
    )
    .await?;

    ctx.state_mut(|s| {
        s.halted = true;
        s.phase_label = "halted".into();
        s.last_fault_code = Some(fault_code);
    });
    Ok(())
}

pub(crate) async fn run_skip_review_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    skip: PendingSkipReview,
) -> WorkflowResult<()> {
    if input.autonomy_mode != AutonomyMode::HumanMerge && !ctx.state(|s| s.force_human_merge) {
        return Ok(());
    }
    let eff_owner = skip
        .target_owner
        .clone()
        .unwrap_or_else(|| input.owner.clone());
    let eff_repo = skip
        .target_repo
        .clone()
        .unwrap_or_else(|| input.repo.clone());
    let run_id = allocate_deterministic_run_id(ctx);
    let (operator_login, epoch_id, check_passed, is_paused) = ctx.state(|s| {
        (
            s.operator_login.clone(),
            s.epoch_id,
            s.last_check_conclusion == Some(CheckRunConclusion::Success),
            s.paused,
        )
    });
    let handoff = input.kind.is_ticket_workitem() && check_passed && !is_paused;

    publish_review_effects(
        ctx,
        PublishReviewEffectsInput {
            run_id,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: eff_owner,
            repo: eff_repo,
            kind: input.kind,
            pr_number: skip.pr_number,
            issue_number: skip.issue_number,
            head_sha: skip.head_sha.clone(),
            base_sha: skip.base_sha.unwrap_or_default(),
            epoch_id,
            pool: input.default_pool,
            harness: None,
            model: None,
            duration_ms: 0,
            started_at_ms: 0,
            finished_at_ms: 0,
            usage: UsageStats::default(),
            effect: ReviewEffectKind::SkipReviewNeutral {
                reason: skip.reason,
                handoff_to_human_review: handoff,
                operator_login,
            },
        },
    )
    .await?;

    let now_ms = deterministic_workflow_time_ms(ctx);
    let idem_key = scoped_review_idempotency_key(
        skip.target_owner.as_deref(),
        skip.target_repo.as_deref(),
        &input.owner,
        &input.repo,
        skip.pr_number,
        &skip.head_sha,
    );
    ctx.state_mut(|s| {
        s.reviewed_keys.insert(idem_key);
        s.last_review_conclusion = Some(CheckRunConclusion::Neutral);
        s.last_review_blocking_count = 0;
        s.last_review_findings.clear();
        if handoff {
            s.pr_is_draft = false;
            s.phase_label = "awaiting_human_review".into();
            s.stall_deadline_ms =
                compute_review_stall_deadline_ms(now_ms, input.timing.stall_deadline_secs);
            s.stall_reminded = false;
        } else if input.kind == WorkItemKind::PrReview && !s.paused {
            s.phase_label = "report_only_idle".into();
        }
    });
    Ok(())
}
