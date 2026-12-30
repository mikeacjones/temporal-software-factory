//! Epoch-bounded `Rework` Task execution (`#33`, Spec §2.1 #4, §2.3, ADR-0009):
//! - Fetches strictly the active failure packet (`FetchReworkContext`) + `<= 3` prior-attempt
//!   rollups + `<= 8 KiB` `<project>/discoveries`,
//! - Runs serialized child `RunWorkflow` (`AgentTaskRole::Rework`, `LeasePriority::P2`),
//! - Publishes append-only signed commits guarded by expected parent tip SHA (`--force-with-lease`
//!   permitted solely on pre-review Draft PR base rebase),
//! - Recovers non-destructively on `ParentTipMismatch` when a direct human commit lands mid-Run
//!   (incrementing `epoch_id`, resetting `rework_attempts_in_epoch = 0`, and re-entering at `Check`),
//! - Enforces the `3`-attempt automated cap per epoch (`PolicyStop:ReworkCapReached`).

use std::time::Duration;

use temporalio_workflow::{ActivityOptions, WorkflowContext, WorkflowResult};
use tsf_policy::adversarial::{ADVERSARIAL_VERIFY_CHECK_NAME, Stage2UiRuntimeToolGrant};
use tsf_policy::capacity::LeasePriority;
use tsf_policy::config::AutonomyMode;
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::harness::{RoutingTier, preferred_cli_slot};
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::mcp::{AgentTaskRole, RunProposal};
use tsf_policy::readiness::{
    AutonomousMergeEligibilityInput, is_eligible_for_autonomous_squash_merge,
};
use tsf_policy::review::infer_coding_model_family;
use tsf_policy::rework::{
    DesignStepBackAction, IN_CONTEXT_SIMPLIFY_DIRECTIVE, ReworkMode,
    build_design_step_back_prompts, enforce_design_step_back_guardrails,
    render_design_step_back_guidance,
};

use crate::ORCHESTRATOR_TASK_QUEUE;
use crate::activities::{
    AdversarialEffectKind, FetchReworkContextInput, FetchReworkContextOutput, ImplementEffectKind,
    OrchestratorActivities, PublishAdversarialEffectsInput, PublishImplementEffectsInput,
    ReworkTriggerSpec,
};
use crate::run::{RunAgentTaskInput, pr_head_checkout_target};

use super::adversarial::publish_adversarial_effects;
use super::agent_lifecycle::{
    ActiveChildRun, ChildAgentResult, CodingRetryTarget, apply_published_companion_repos,
    execute_child_agent_run, handle_coding_agent_failure, handle_disallowed_coding_proposal,
};
use super::implement::{
    handle_publish_implement_failure, publish_implement_effects, try_publish_implement_effects,
};
use super::{
    PendingAutonomousMerge, PendingCheck, PendingRework, WorkItemWorkflow, WorkItemWorkflowInput,
};

async fn fetch_rework_context(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    req: FetchReworkContextInput,
) -> WorkflowResult<FetchReworkContextOutput> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .build();
    let res = crate::workitem::execute_project_guarded_activity!(
        ctx,
        OrchestratorActivities::fetch_rework_context,
        req,
        opts
    )?;
    Ok(res)
}

pub(crate) async fn run_rework_task(
    ctx: &mut WorkflowContext<WorkItemWorkflow>,
    input: &WorkItemWorkflowInput,
    pending: PendingRework,
) -> WorkflowResult<()> {
    let (operator_login, epoch_id, branch_hint, head_hint, base_hint) = ctx.state(|s| {
        (
            s.operator_login.clone(),
            s.epoch_id,
            s.branch_name.clone(),
            s.active_head_sha.clone(),
            s.last_base_sha.clone(),
        )
    });

    let context = fetch_rework_context(
        ctx,
        FetchReworkContextInput {
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            kind: input.kind,
            pr_number: pending.pr_number,
            issue_number: pending.issue_number,
            branch_name_hint: branch_hint,
            head_sha_hint: head_hint,
            base_sha_hint: base_hint,
            epoch_id,
            attempt_in_epoch: pending.attempt_in_epoch,
            max_attempts_in_epoch: pending.max_attempts_in_epoch,
            trigger: pending.trigger.clone(),
            rework_mode: pending.rework_mode,
        },
    )
    .await?;

    let effective_issue_number = context
        .issue_number
        .or(pending.issue_number)
        .unwrap_or(context.pr_number);

    ctx.state_mut(|s| {
        s.last_pr_number = Some(context.pr_number);
        if let Some(iss) = context.issue_number.or(pending.issue_number) {
            s.last_issue_number = Some(iss);
        }
        if let Some(sha) = &context.issue_body_sha256 {
            s.issue_body_sha256 = Some(sha.clone());
        }
        if context.verification_contract.is_some() {
            s.verification_contract = context.verification_contract.clone();
            s.contract_sha256 = context.contract_sha256.clone();
        }
        s.pr_is_draft = context.pr_is_draft;
        s.active_head_sha = Some(context.head_sha.clone());
        s.last_base_sha = Some(context.base_sha.clone());
        if !context.head_branch.is_empty() {
            s.branch_name = Some(context.head_branch.clone());
        }
        s.phase_label = "running_rework".into();
        s.stall_deadline_ms = None;
    });

    // Determine whether `--force-with-lease` rebase onto `origin/<base_branch>` is permitted (Fix #48).
    let allow_rebase =
        allow_rework_force_with_lease_rebase(&pending, context.pr_is_draft, input.autonomy_mode);
    let commit_rule = if allow_rebase {
        "Rebase allowed: you may cleanly rebase onto the latest base branch (the host verifies CAS `--force-with-lease` and SSH-signs all rebased commits) or author append-only commit(s), leaving a clean working tree."
    } else {
        "Author strictly append-only commit(s) on top of the current PR HEAD (never run `git rebase`, `git commit --amend`, or `git reset` on existing commits), leaving a clean working tree."
    };
    let base_ref_note = if !context.base_branch.is_empty() {
        if allow_rebase {
            format!(
                " `origin/{}` is staged locally in the container so you can rebase cleanly onto the latest base branch.",
                context.base_branch
            )
        } else {
            format!(
                " `origin/{}` is staged locally in the container if merging the latest base branch (`git merge`, not `git rebase`) is needed.",
                context.base_branch
            )
        }
    } else {
        String::new()
    };

    let escalation_patch = ctx.patched(super::FIX_REWORK_ESCALATION_CONVERGENCE_PATCH);
    let mut effective_mode = if !escalation_patch {
        ReworkMode::Incremental
    } else {
        match pending.rework_mode {
            ReworkMode::FinalArbiter => ReworkMode::FinalArbiter,
            ReworkMode::ArchitecturalEscalation => ReworkMode::ArchitecturalEscalation,
            ReworkMode::Incremental => {
                if pending.max_attempts_in_epoch > 0
                    && pending.attempt_in_epoch >= pending.max_attempts_in_epoch
                {
                    ReworkMode::FinalArbiter
                } else if context.thrash_detected {
                    ReworkMode::ArchitecturalEscalation
                } else {
                    ReworkMode::Incremental
                }
            }
        }
    };

    let checkout_target = Some(pr_head_checkout_target(
        &input.owner,
        &input.repo,
        context.pr_number,
        Some(context.head_sha.clone()),
    ));
    let mut extra_refspecs = Vec::new();
    if !context.head_branch.is_empty() {
        extra_refspecs.push(format!(
            "+refs/heads/{}:refs/heads/{}",
            context.head_branch, context.head_branch
        ));
    }
    if !context.base_branch.is_empty() {
        extra_refspecs.push(format!(
            "+refs/heads/{}:refs/remotes/origin/{}",
            context.base_branch, context.base_branch
        ));
    }

    // ADR-0029: Fast read-only Post-Adversarial Design Step-Back before launching a heavy
    // coding Rework container. Evaluates git-derived StructuralDriftTelemetry + active Stage-2
    // failures + Accumulated Invariant Ledger so structural/epicycle problems diverge early
    // (`StructuralPivot` / `ReSliceTicket`) or defer synthetic internal probes (`DeferAsFollowUp`,
    // strictly guarded by clean `AutomatedReview`) instead of blindly patching forward.
    let mut effective_prompt_packet_md = context.prompt_packet_md.clone();
    let is_adversarial_trigger =
        matches!(pending.trigger, ReworkTriggerSpec::AdversarialFailed { .. });
    let has_concurrent_review_findings = matches!(
        &pending.trigger,
        ReworkTriggerSpec::AdversarialFailed {
            concurrent_review_findings,
            ..
        } if !concurrent_review_findings.is_empty()
    );
    let is_review_trigger =
        matches!(pending.trigger, ReworkTriggerSpec::AutomatedReviewBlocking { .. });
    let should_run_design_step_back = is_adversarial_trigger
        || (is_review_trigger
            && (context.thrash_detected
                || context
                    .structural_drift
                    .as_ref()
                    .is_some_and(|d| d.drift_warning)));
    let step_back_patch_id = format!("{}-e{epoch_id}", super::ADR_0029_DESIGN_STEP_BACK_PATCH);
    if should_run_design_step_back && ctx.patched(&step_back_patch_id) {
        let (automated_review_clean, live_adv_key, contract_sha256, issue_body_sha256) =
            ctx.state(|s| {
                let rev_key = super::scoped_review_idempotency_key_with_host(
                    None,
                    None,
                    None,
                    &input.owner,
                    &input.repo,
                    context.pr_number,
                    &context.head_sha,
                );
                let adv_key = super::scoped_adversarial_idempotency_key_with_host(
                    None,
                    None,
                    None,
                    &input.owner,
                    &input.repo,
                    context.pr_number,
                    &context.head_sha,
                );
                let clean = !has_concurrent_review_findings
                    && s.reviewed_keys.contains(&rev_key)
                    && matches!(
                        s.last_review_conclusion,
                        Some(CheckRunConclusion::Success | CheckRunConclusion::Neutral)
                    );
                (
                    clean,
                    adv_key,
                    s.contract_sha256.clone(),
                    s.issue_body_sha256.clone(),
                )
            });

        ctx.state_mut(|s| {
            s.phase_label = "design_step_back".into();
        });
        let prior_structural_pivots = context
            .structural_drift
            .as_ref()
            .map(|d| d.prior_structural_pivots)
            .unwrap_or(0);
        let drift_warning = context
            .structural_drift
            .as_ref()
            .is_some_and(|d| d.drift_warning);
        let (step_sys, step_user) = build_design_step_back_prompts(
            &input.owner,
            &input.repo,
            context.pr_number,
            &context.pr_title,
            &context.head_branch,
            &context.head_sha,
            &context.base_branch,
            &context.base_sha,
            is_adversarial_trigger,
            automated_review_clean,
            prior_structural_pivots,
            drift_warning,
            &context.prompt_packet_md,
        );
        let step_task = RunAgentTaskInput {
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            git_host: None,
            role: AgentTaskRole::DesignStepBack,
            tier: RoutingTier::Heavy,
            base_sha: context.base_sha.clone(),
            head_sha: Some(context.head_sha.clone()),
            system_prompt: step_sys,
            prompt: step_user,
            context_markdown: Some(context.prompt_packet_md.clone()),
            pool: input.default_pool,
            timeout_minutes: Some(12),
            extra_refspecs: extra_refspecs.clone(),
            checkout_target: checkout_target.clone(),
            immutable_globs: Vec::new(),
            max_screenshots: None,
            agy_in_flight: 0,
            claude_in_flight: 0,
            cli_slot: Some(preferred_cli_slot(RoutingTier::Heavy)),
            broker_context: Box::new(context.broker_context.clone()),
            priority: LeasePriority::P2,
            max_project_workitems: input.max_project_workitems,
            verification_contract: context.verification_contract.clone(),
            contract_sha256: context.contract_sha256.clone(),
            autonomy_mode: input.autonomy_mode,
            resolved_plan: None,
        };
        match execute_child_agent_run(
            ctx,
            input,
            step_task,
            ActiveChildRun::Coding,
            "workitem closed while DesignStepBack running",
        )
        .await?
        {
            ChildAgentResult::Cancelled => return Ok(()),
            ChildAgentResult::Completed(step_out) => {
                if ctx.state(|s| s.closed) {
                    return Ok(());
                }
                if step_out.succeeded
                    && let Some(RunProposal::DesignStepBackVerdict(verdict)) =
                        step_out.proposal.clone()
                {
                    let (effective_action, guardrail_note) = enforce_design_step_back_guardrails(
                        &verdict,
                        is_adversarial_trigger,
                        automated_review_clean,
                        prior_structural_pivots,
                        drift_warning,
                    );
                    match effective_action {
                        DesignStepBackAction::TargetedPatch => {
                            let guidance = render_design_step_back_guidance(
                                effective_action,
                                &verdict,
                                guardrail_note.as_deref(),
                            );
                            effective_prompt_packet_md =
                                format!("{guidance}\n{effective_prompt_packet_md}");
                        }
                        DesignStepBackAction::StructuralPivot => {
                            if effective_mode == ReworkMode::Incremental {
                                effective_mode = ReworkMode::ArchitecturalEscalation;
                            }
                            let guidance = render_design_step_back_guidance(
                                effective_action,
                                &verdict,
                                guardrail_note.as_deref(),
                            );
                            effective_prompt_packet_md =
                                format!("{guidance}\n{effective_prompt_packet_md}");
                        }
                        DesignStepBackAction::DeferAsFollowUp => {
                            let short_head =
                                &context.head_sha[..context.head_sha.len().min(12)];
                            let follow_up_note = verdict
                                .follow_up_title
                                .as_deref()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(|t| format!(" Recommended follow-up: `{t}`."))
                                .unwrap_or_default();
                            let summary = format!(
                                "DesignStepBack (`ADR-0029`) verified `{ADVERSARIAL_VERIFY_CHECK_NAME}` counterexample on `{short_head}` is a non-blocking synthetic/internal permutation while `AutomatedReview` is clean: {}{follow_up_note}",
                                verdict.rationale.trim()
                            );
                            publish_adversarial_effects(
                                ctx,
                                PublishAdversarialEffectsInput {
                                    run_id: step_out.run_id,
                                    workitem_id: input.workitem_id.clone(),
                                    project_id: input.project_id.clone(),
                                    owner: input.owner.clone(),
                                    repo: input.repo.clone(),
                                    git_host: None,
                                    pr_number: context.pr_number,
                                    issue_number: Some(effective_issue_number),
                                    head_sha: context.head_sha.clone(),
                                    base_sha: context.base_sha.clone(),
                                    epoch_id,
                                    pool: input.default_pool,
                                    contract_sha256,
                                    issue_body_sha256,
                                    effect: AdversarialEffectKind::Stage2Outcome {
                                        proposal: None,
                                        ui_grant: Stage2UiRuntimeToolGrant::None,
                                        harness: step_out.harness,
                                        model: step_out.model.clone(),
                                        duration_ms: step_out.duration_ms,
                                        started_at_ms: step_out.started_at_ms,
                                        finished_at_ms: step_out.finished_at_ms,
                                        usage: step_out.usage,
                                        conclusion: CheckRunConclusion::Success,
                                        fault_code: None,
                                        title: format!(
                                            "{ADVERSARIAL_VERIFY_CHECK_NAME} accepted (DesignStepBack deferred)"
                                        ),
                                        summary: summary.clone(),
                                        pinned_status_message: Some(summary),
                                        loud_escalation_message: None,
                                        add_labels: Vec::new(),
                                        trigger_global_ops: false,
                                    },
                                },
                            )
                            .await?;

                            ctx.state_mut(|s| {
                                s.consecutive_runner_faults = 0;
                                s.halted = false;
                                s.last_fault_code = None;
                                s.adversarial_verified_keys.insert(live_adv_key);
                                s.last_adversarial_conclusion =
                                    Some(CheckRunConclusion::Success);
                                let eligible_automerge =
                                    is_eligible_for_autonomous_squash_merge(
                                        &AutonomousMergeEligibilityInput {
                                            autonomy_mode: input.autonomy_mode,
                                            kind: input.kind,
                                            force_human_merge: s.force_human_merge,
                                            head_branch: s.branch_name.as_deref(),
                                            pr_body: None,
                                            paused: s.paused,
                                            halted: s.halted,
                                            check_conclusion: s.last_check_conclusion,
                                            adversarial_conclusion: s.last_adversarial_conclusion,
                                            review_conclusion: s.last_review_conclusion,
                                        },
                                    );
                                if eligible_automerge {
                                    s.phase_label = "ready_to_autonomous_merge".into();
                                    s.pending_automerge = Some(PendingAutonomousMerge {
                                        pr_number: context.pr_number,
                                        head_sha: context.head_sha.clone(),
                                        base_sha: Some(context.base_sha.clone()),
                                        issue_number: Some(effective_issue_number),
                                    });
                                } else {
                                    s.phase_label = "awaiting_human_review".into();
                                }
                            });
                            return Ok(());
                        }
                        DesignStepBackAction::ReSliceTicket => {
                            let body_sha = context
                                .issue_body_sha256
                                .clone()
                                .unwrap_or_else(|| compute_issue_body_sha256(&context.pr_title));
                            let prompt_rev = ctx.state_mut(|s| {
                                s.prompt_rev = s.prompt_rev.saturating_add(1);
                                s.awaiting_clarification = true;
                                s.halted = true;
                                s.phase_label = "design_step_back_reslice".into();
                                s.prompt_rev
                            });
                            let guidance = verdict
                                .reslice_guidance
                                .as_deref()
                                .or(verdict.replacement_architecture.as_deref())
                                .unwrap_or("")
                                .trim();
                            let guardrail_prefix = guardrail_note
                                .as_deref()
                                .map(|n| format!("> **Guardrail**: {n}\n\n"))
                                .unwrap_or_default();
                            let question_md = format!(
                                "{guardrail_prefix}**DesignStepBack (`ADR-0029`) recommends re-slicing this ticket instead of continuing rework.**\n\n\
                                 **Architectural Rationale**: {}\n\n\
                                 **Proposed Vertical Slicing / Redesign**:\n{guidance}",
                                verdict.rationale.trim()
                            );
                            publish_implement_effects(
                                ctx,
                                PublishImplementEffectsInput {
                                    run_id: step_out.run_id,
                                    workitem_id: input.workitem_id.clone(),
                                    project_id: input.project_id.clone(),
                                    owner: input.owner.clone(),
                                    repo: input.repo.clone(),
                                    issue_number: effective_issue_number,
                                    epoch_id,
                                    pool: input.default_pool,
                                    task_role: Some(AgentTaskRole::DesignStepBack),
                                    harness: step_out.harness,
                                    model: step_out.model,
                                    duration_ms: step_out.duration_ms,
                                    started_at_ms: step_out.started_at_ms,
                                    finished_at_ms: step_out.finished_at_ms,
                                    usage: step_out.usage,
                                    effect: ImplementEffectKind::NeedsClarification {
                                        prompt_rev,
                                        issue_body_sha256: body_sha,
                                        question_md,
                                        options: vec![
                                            "(Recommended) Re-decompose this ticket into the proposed smaller vertical slices and replace PR #".to_string() + &context.pr_number.to_string(),
                                            "Reply with `/tsf rework <guidance>` to force a structural pivot on the existing PR".to_string(),
                                        ],
                                        operator_login,
                                        pr_number: Some(context.pr_number),
                                    },
                                },
                            )
                            .await?;
                            return Ok(());
                        }
                    }
                } else if prior_structural_pivots >= 2
                    && drift_warning
                    && ctx.patched("fix-81b-pivot-cap-on-step-back-fail-v1")
                {
                    // Fix #81b: If DesignStepBack failed/timed out without returning a valid
                    // verdict while `>= 2` prior structural pivots already failed under active
                    // structural drift, enforce the consecutive-pivot cap deterministically
                    // instead of silently launching another 55m rework loop.
                    let body_sha = context
                        .issue_body_sha256
                        .clone()
                        .unwrap_or_else(|| compute_issue_body_sha256(&context.pr_title));
                    let prompt_rev = ctx.state_mut(|s| {
                        s.prompt_rev = s.prompt_rev.saturating_add(1);
                        s.awaiting_clarification = true;
                        s.halted = true;
                        s.phase_label = "design_step_back_reslice".into();
                        s.prompt_rev
                    });
                    let question_md = format!(
                        "> **Guardrail (Fix #79 / #81b)**: `DesignStepBack` exited without a verdict (`{}`) after `{prior_structural_pivots}` prior `structural_pivot` attempts already failed to halt structural drift on PR #{}.\n\n\
                         Halting incremental rework to prevent further bloat/epicycles. Please re-slice this ticket into smaller vertical slices or reply with `/tsf rework <explicit architectural direction>`.",
                        step_out
                            .error_detail
                            .as_deref()
                            .unwrap_or("no proposal submitted"),
                        context.pr_number,
                    );
                    publish_implement_effects(
                        ctx,
                        PublishImplementEffectsInput {
                            run_id: step_out.run_id,
                            workitem_id: input.workitem_id.clone(),
                            project_id: input.project_id.clone(),
                            owner: input.owner.clone(),
                            repo: input.repo.clone(),
                            issue_number: effective_issue_number,
                            epoch_id,
                            pool: input.default_pool,
                            task_role: Some(AgentTaskRole::DesignStepBack),
                            harness: step_out.harness,
                            model: step_out.model,
                            duration_ms: step_out.duration_ms,
                            started_at_ms: step_out.started_at_ms,
                            finished_at_ms: step_out.finished_at_ms,
                            usage: step_out.usage,
                            effect: ImplementEffectKind::NeedsClarification {
                                prompt_rev,
                                issue_body_sha256: body_sha,
                                question_md,
                                options: vec![
                                    "(Recommended) Re-decompose this ticket into smaller vertical slices and replace PR #"
                                        .to_string()
                                        + &context.pr_number.to_string(),
                                    "Reply with `/tsf rework <guidance>` to force a structural pivot on the existing PR"
                                        .to_string(),
                                ],
                                operator_login,
                                pr_number: Some(context.pr_number),
                            },
                        },
                    )
                    .await?;
                    return Ok(());
                }
            }
        }
        ctx.state_mut(|s| {
            s.phase_label = "running_rework".into();
        });
    }

    let system_prompt = match effective_mode {
        ReworkMode::Incremental => format!(
            "You are executing the Rework Task for {}/{} PR #{} (`{}` at `{}`, base `{}` at `{}`). \
Read /run/context/workitem.md (strictly the active failure packet, structural drift telemetry, accumulated Stage-2 invariants, <= 3 prior-attempt rollups, and project discoveries), \
read and apply the staged host engineering skills (`tdd`, `codebase-design`, `domain-modeling`, `diagnosing-bugs`, `pr`) as relevant to the rework, \
and inspect failing check output via `get_check_log` when needed. {}{} {} \
Verify your fix with fast targeted checks/tests inside the container and commit promptly — clean-room `tsf/check` automatically runs the full multi-profile verification matrix after push. \
Never modify `.github/workflows/**` or empty `.tsf.toml` `[[checks]]`. \
Finish by calling `submit_proposal(CodeChange)` (including `review_replies` for addressed review threads) \
or `submit_proposal(NeedsClarification)` if requirements or merge conflicts are genuinely ambiguous.",
            input.owner,
            input.repo,
            context.pr_number,
            context.head_branch,
            context.head_sha,
            context.base_branch,
            context.base_sha,
            commit_rule,
            base_ref_note,
            IN_CONTEXT_SIMPLIFY_DIRECTIVE
        ),
        ReworkMode::ArchitecturalEscalation => format!(
            "You are executing an ESCALATED Architectural Redesign Rework Task (`rework_escalation`) for {}/{} PR #{} (`{}` at `{}`, base `{}` at `{}`). \
Prior incremental patches failed to converge and caused whack-a-mole regressions under cold Stage-2 verification. \
Read /run/context/workitem.md carefully — especially any Design Step-Back Architectural Directive, Structural Drift Telemetry, the Active Failure Packet, AND every item in `Accumulated Stage-2 Invariants (Do Not Regress)` — as ONE unified specification. \
Do NOT bolt on another special-case flag or narrow heuristic; step back, rip out speculative workaround machinery, and refactor that subsystem cleanly into a deep module so ALL accumulated invariants hold simultaneously by construction. \
Apply the staged host engineering skills (`diagnosing-bugs`, `codebase-design`, `tdd`, `domain-modeling`). {}{} {} \
Verify every accumulated counterexample and targeted check inside the container before committing. \
Finish by calling `submit_proposal(CodeChange)` (or `submit_proposal(NeedsClarification)` ONLY if the ticket specification itself contains an unresolvable human product contradiction).",
            input.owner,
            input.repo,
            context.pr_number,
            context.head_branch,
            context.head_sha,
            context.base_branch,
            context.base_sha,
            commit_rule,
            base_ref_note,
            IN_CONTEXT_SIMPLIFY_DIRECTIVE
        ),
        ReworkMode::FinalArbiter => format!(
            "You are executing the FINAL AUTONOMOUS ARBITER Rework Task (`rework_escalation`) for {}/{} PR #{} (`{}` at `{}`, base `{}` at `{}`). \
This is the final frontier escalation pass before `PolicyStop:ReworkCapReached`. \
Read /run/context/workitem.md carefully — treat any Design Step-Back Architectural Directive, Structural Drift Telemetry, the Active Failure Packet, AND every item in `Accumulated Stage-2 Invariants (Do Not Regress)` as one joint formal specification. \
Replace brittle ad-hoc patches or competing flags with a provably minimal, clean state model/invariant so ALL edge cases (replay, cancellation, timeouts, multi-future ordering) hold simultaneously without regression. \
Apply the staged host engineering skills (`diagnosing-bugs`, `codebase-design`, `tdd`, `domain-modeling`). {}{} {} \
Run targeted verification covering every accumulated counterexample inside the container before committing. \
Finish by calling `submit_proposal(CodeChange)` (or `submit_proposal(NeedsClarification)` ONLY if the originating spec itself requires an unresolvable human product decision).",
            input.owner,
            input.repo,
            context.pr_number,
            context.head_branch,
            context.head_sha,
            context.base_branch,
            context.base_sha,
            commit_rule,
            base_ref_note,
            IN_CONTEXT_SIMPLIFY_DIRECTIVE
        ),
    };
    let user_prompt = format!(
        "Rework PR #{}: {}\n\nActive failure packet staged at /run/context/workitem.md and inline below:\n\n{}",
        context.pr_number, context.pr_title, effective_prompt_packet_md
    );

    let tier = if effective_mode.is_escalated() {
        RoutingTier::Heavy
    } else {
        RoutingTier::Standard
    };
    let agent_task = RunAgentTaskInput {
        owner: input.owner.clone(),
        repo: input.repo.clone(),
        git_host: None,
        role: AgentTaskRole::Rework,
        tier,
        base_sha: context.base_sha.clone(),
        head_sha: Some(context.head_sha.clone()),
        system_prompt,
        prompt: user_prompt,
        context_markdown: Some(effective_prompt_packet_md),
        pool: input.default_pool,
        timeout_minutes: None,
        extra_refspecs,
        checkout_target,
        immutable_globs: Vec::new(),
        max_screenshots: None,
        agy_in_flight: 0,
        claude_in_flight: 0,
        cli_slot: Some(preferred_cli_slot(tier)),
        broker_context: Box::new(context.broker_context.clone()),
        priority: LeasePriority::P2,
        max_project_workitems: input.max_project_workitems,
        verification_contract: context.verification_contract.clone(),
        contract_sha256: context.contract_sha256.clone(),
        autonomy_mode: input.autonomy_mode,
        resolved_plan: None,
    };

    let agent_out = match execute_child_agent_run(
        ctx,
        input,
        agent_task,
        ActiveChildRun::Coding,
        "workitem closed while Rework running",
    )
    .await?
    {
        ChildAgentResult::Completed(out) => *out,
        ChildAgentResult::Cancelled => return Ok(()),
    };

    if ctx.state(|s| s.closed) {
        return Ok(());
    }

    if agent_out.succeeded
        && let Some(proposal) = agent_out.proposal.clone()
    {
        match proposal {
            RunProposal::CodeChange(cc) => {
                let proposed_change_kind = cc.change_kind;
                let pub_out = match try_publish_implement_effects(
                    ctx,
                    PublishImplementEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number: effective_issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        task_role: Some(AgentTaskRole::Rework),
                        harness: agent_out.harness,
                        model: agent_out.model.clone(),
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage.clone(),
                        effect: ImplementEffectKind::CodeChange {
                            proposal: Box::new(cc),
                            base_branch: context.base_branch.clone(),
                            base_sha: context.base_sha.clone(),
                            branch_name: context.head_branch.clone(),
                            expected_remote_tip: Some(context.head_sha.clone()),
                            bundle_path: agent_out.bundle_path.clone(),
                            proposal_path: agent_out.proposal_path.clone(),
                            staged_artifact_ids: agent_out.staged_artifact_ids.clone(),
                            immutable_globs: Vec::new(),
                            task_role: Some(AgentTaskRole::Rework),
                            pr_number_hint: Some(context.pr_number),
                            allow_force_with_lease_rebase: allow_rebase,
                            verification_contract: context.verification_contract.clone().map(Box::new),
                            contract_sha256: context.contract_sha256.clone(),
                            autonomy_mode: input.autonomy_mode,
                        },
                    },
                )
                .await
                {
                    Ok(out) => out,
                    Err(err) => {
                        handle_publish_implement_failure(
                            ctx,
                            input,
                            &agent_out,
                            effective_issue_number,
                            AgentTaskRole::Rework,
                            &err,
                        )
                        .await;
                        ctx.state_mut(|s| {
                            s.last_halted_rework = Some(pending);
                        });
                        return Ok(());
                    }
                };

                // Direct human commit landed on the factory branch while `Rework` was running:
                // NEVER clobber or halt — reset epoch (`epoch_id += 1`, `0` strikes), clear
                // `needs-human`, and re-enter cleanly at `Check` on the human's tip SHA!
                if let Some(remote_sha) = pub_out.observed_remote_head_sha.clone()
                    && remote_sha != context.head_sha
                {
                    let base_sha = pub_out
                        .base_sha
                        .clone()
                        .unwrap_or_else(|| context.base_sha.clone());
                    let pr_num = pub_out.pr_number.unwrap_or(context.pr_number);
                    ctx.state_mut(|s| {
                        s.reset_epoch_with_effects(true);
                        s.active_head_sha = Some(remote_sha.clone());
                        s.last_auto_checked_sha = Some(remote_sha.clone());
                        s.last_base_sha = Some(base_sha.clone());
                        s.last_pr_number = Some(pr_num);
                        s.pending_review = None;
                        s.pending_rework = None;
                        s.pending_check = Some(PendingCheck {
                            head_sha: remote_sha,
                            base_sha: Some(base_sha),
                            pr_number: Some(pr_num),
                            issue_number: context.issue_number.or(pending.issue_number),
                            target_owner: None,
                            target_repo: None,
                            target_git_host: None,
                            refresh_verification_contract: false,
                        });
                    });
                    return Ok(());
                }

                if let Some(fault_code) = pub_out.fault_code {
                    ctx.state_mut(|s| {
                        s.halted = true;
                        s.phase_label = "halted".into();
                        s.last_fault_code = Some(fault_code);
                    });
                    return Ok(());
                }

                if pub_out.published_pr {
                    ctx.deprecate_patch("p4h-provider-qualified-companion-queue-v1");
                    let coding_family = agent_out.observed_model_family.unwrap_or_else(|| {
                        infer_coding_model_family(agent_out.harness, agent_out.model.as_deref())
                    });
                    let issue_opt = context.issue_number.or(pending.issue_number);
                    ctx.state_mut(|s| {
                        apply_published_companion_repos(s, &pub_out, issue_opt);
                        s.consecutive_runner_faults = 0;
                        s.halted = false;
                        s.awaiting_clarification = false;
                        s.last_fault_code = None;
                        s.last_halted_rework = None;
                        s.last_coding_family = Some(coding_family);
                        s.last_proposed_change_kind = Some(proposed_change_kind);
                        s.force_human_merge |= pub_out.force_human_merge;
                        if let Some(br) = pub_out.branch_name.clone() {
                            s.branch_name = Some(br);
                        }
                        s.completed_rework_runs = s.completed_rework_runs.saturating_add(1);
                        if let Some(head_sha) = pub_out.head_sha.clone() {
                            let base_sha = pub_out
                                .base_sha
                                .clone()
                                .unwrap_or_else(|| context.base_sha.clone());
                            let pr_number = pub_out.pr_number.unwrap_or(context.pr_number);
                            s.active_head_sha = Some(head_sha.clone());
                            s.last_auto_checked_sha = Some(head_sha.clone());
                            s.last_base_sha = Some(base_sha.clone());
                            s.last_pr_number = Some(pr_number);
                            if !s.paused {
                                s.pending_check = Some(PendingCheck {
                                    head_sha,
                                    base_sha: Some(base_sha),
                                    pr_number: Some(pr_number),
                                    issue_number: issue_opt,
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                    refresh_verification_contract: false,
                                });
                            }
                        }
                    });
                }
                return Ok(());
            }

            RunProposal::NeedsClarification(nc) => {
                let body_sha = context
                    .issue_body_sha256
                    .clone()
                    .unwrap_or_else(|| compute_issue_body_sha256(&context.pr_title));
                let prompt_rev = ctx.state_mut(|s| {
                    s.prompt_rev = s.prompt_rev.saturating_add(1);
                    s.awaiting_clarification = true;
                    s.phase_label = "awaiting_clarification".into();
                    s.last_fault_code = Some(FaultCode::NeedsClarification);
                    s.prompt_rev
                });

                publish_implement_effects(
                    ctx,
                    PublishImplementEffectsInput {
                        run_id: agent_out.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: input.owner.clone(),
                        repo: input.repo.clone(),
                        issue_number: effective_issue_number,
                        epoch_id,
                        pool: input.default_pool,
                        task_role: Some(AgentTaskRole::Rework),
                        harness: agent_out.harness,
                        model: agent_out.model,
                        duration_ms: agent_out.duration_ms,
                        started_at_ms: agent_out.started_at_ms,
                        finished_at_ms: agent_out.finished_at_ms,
                        usage: agent_out.usage,
                        effect: ImplementEffectKind::NeedsClarification {
                            prompt_rev,
                            issue_body_sha256: body_sha,
                            question_md: nc.question_md,
                            options: nc.options,
                            operator_login,
                            pr_number: Some(context.pr_number),
                        },
                    },
                )
                .await?;
                return Ok(());
            }

            other => {
                return handle_disallowed_coding_proposal(
                    ctx,
                    input,
                    &agent_out,
                    &other,
                    effective_issue_number,
                    AgentTaskRole::Rework,
                )
                .await;
            }
        }
    }

    handle_coding_agent_failure(
        ctx,
        input,
        agent_out,
        effective_issue_number,
        AgentTaskRole::Rework,
        CodingRetryTarget::Rework(Box::new(pending)),
    )
    .await
}

/// Decide whether `--force-with-lease` history rewrite (clean rebase onto `origin/<base_branch>`)
/// is permitted for a `Rework` Run (Fix #48).
///
/// Permits CAS-guarded `--force-with-lease` rebase for:
/// 1. `BaseMergeConflict` on Draft PRs OR under `AutonomyMode::AutonomousSquash` (where
///    `execute_autonomous_merge` may have already undrafted the PR right before hitting HTTP 422
///    non-fast-forward on `merge_method = "rebase"`),
/// 2. `OperatorSlashRework` when the operator explicitly asks to rebase,
/// 3. `ExternalCiFailed` on Draft PRs or under `AutonomyMode::AutonomousSquash` (e.g. rebasing
///    onto a base-branch CI workflow fix).
///
/// All other rework triggers (human review changes requested, automated review fixes, check
/// failures) remain strictly append-only so human commit-by-commit diffs stay stable.
pub(crate) fn allow_rework_force_with_lease_rebase(
    pending: &PendingRework,
    pr_is_draft: bool,
    autonomy_mode: AutonomyMode,
) -> bool {
    match &pending.trigger {
        ReworkTriggerSpec::BaseMergeConflict { rebase_allowed } => {
            (*rebase_allowed || pending.allow_force_with_lease_rebase)
                && (pr_is_draft || autonomy_mode == AutonomyMode::AutonomousSquash)
        }
        ReworkTriggerSpec::OperatorSlashRework {
            instructions: Some(instr),
            ..
        } if instr.to_ascii_lowercase().contains("rebase") => true,
        ReworkTriggerSpec::ExternalCiFailed { .. }
            if pr_is_draft || autonomy_mode == AutonomyMode::AutonomousSquash =>
        {
            true
        }
        _ => pending.allow_force_with_lease_rebase && pr_is_draft,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_pending(trigger: ReworkTriggerSpec, allow_flag: bool) -> PendingRework {
        PendingRework {
            pr_number: 30,
            issue_number: Some(25),
            trigger,
            attempt_in_epoch: 1,
            max_attempts_in_epoch: 3,
            allow_force_with_lease_rebase: allow_flag,
            rework_mode: ReworkMode::Incremental,
        }
    }

    #[test]
    fn rework_rebase_policy_permits_autonomous_conflicts_operator_rebase_and_draft_ci() {
        // 1. BaseMergeConflict after automerge undrafted the PR under autonomous_squash -> allowed!
        let conflict = mk_pending(
            ReworkTriggerSpec::BaseMergeConflict {
                rebase_allowed: true,
            },
            true,
        );
        assert!(allow_rework_force_with_lease_rebase(
            &conflict,
            false,
            AutonomyMode::AutonomousSquash
        ));
        assert!(allow_rework_force_with_lease_rebase(
            &conflict,
            true,
            AutonomyMode::HumanMerge
        ));
        // Non-draft PR under human_merge remains strictly append-only.
        assert!(!allow_rework_force_with_lease_rebase(
            &conflict,
            false,
            AutonomyMode::HumanMerge
        ));

        // 2. Explicit `/tsf rework ... rebase ...` -> allowed even if pending flag was false.
        let op_rebase = mk_pending(
            ReworkTriggerSpec::OperatorSlashRework {
                instructions: Some("Please rebase onto latest main (7e3313b).".into()),
                active_blocking_findings: Vec::new(),
            },
            false,
        );
        assert!(allow_rework_force_with_lease_rebase(
            &op_rebase,
            true,
            AutonomyMode::AutonomousSquash
        ));
        assert!(allow_rework_force_with_lease_rebase(
            &op_rebase,
            false,
            AutonomyMode::HumanMerge
        ));

        // 3. Regular `/tsf rework` without rebase -> strictly append-only.
        let op_normal = mk_pending(
            ReworkTriggerSpec::OperatorSlashRework {
                instructions: Some("Fix the typo in README".into()),
                active_blocking_findings: Vec::new(),
            },
            false,
        );
        assert!(!allow_rework_force_with_lease_rebase(
            &op_normal,
            true,
            AutonomyMode::AutonomousSquash
        ));

        // 4. ExternalCiFailed on Draft PR or autonomous_squash -> rebase allowed.
        let ext_ci = mk_pending(
            ReworkTriggerSpec::ExternalCiFailed {
                head_sha: "abc".into(),
                failed_checks: Vec::new(),
            },
            false,
        );
        assert!(allow_rework_force_with_lease_rebase(
            &ext_ci,
            true,
            AutonomyMode::HumanMerge
        ));
        assert!(allow_rework_force_with_lease_rebase(
            &ext_ci,
            false,
            AutonomyMode::AutonomousSquash
        ));
        assert!(!allow_rework_force_with_lease_rebase(
            &ext_ci,
            false,
            AutonomyMode::HumanMerge
        ));

        // 5. HumanChangesRequested remains strictly append-only.
        let human_cr = mk_pending(
            ReworkTriggerSpec::HumanChangesRequested {
                review_id: 1,
                reviewer: "mikeacjones".into(),
                summary_body_hint: None,
            },
            false,
        );
        assert!(!allow_rework_force_with_lease_rebase(
            &human_cr,
            true,
            AutonomyMode::AutonomousSquash
        ));
    }

    #[test]
    fn autonomous_squash_escalation_ladder_grants_fourth_final_arbiter_slot_before_cap() {
        let mut wf = WorkItemWorkflow {
            last_pr_number: Some(37),
            last_issue_number: Some(19),
            autonomy_mode: Some(AutonomyMode::AutonomousSquash),
            ..Default::default()
        };
        let mk_trigger = || ReworkTriggerSpec::AdversarialFailed {
            stage: "stage2_cross_family_probe".into(),
            summary: "counterexample".into(),
            failure_reasons: vec!["deadlock".into()],
            excerpt: "failed".into(),
            concurrent_review_findings: vec![],
        };

        // Attempt 1/4: Incremental
        wf.try_wake_automated_rework_with_escalation(
            FaultCode::AdversarialFailed,
            mk_trigger(),
            false,
            true,
        );
        let p1 = wf.pending_rework.take().expect("attempt 1");
        assert_eq!(p1.attempt_in_epoch, 1);
        assert_eq!(p1.max_attempts_in_epoch, 4);
        assert_eq!(p1.rework_mode, ReworkMode::Incremental);

        // Attempt 2/4: Incremental (upgraded dynamically to ArchitecturalEscalation on thrash_detected)
        wf.try_wake_automated_rework_with_escalation(
            FaultCode::AdversarialFailed,
            mk_trigger(),
            false,
            true,
        );
        let p2 = wf.pending_rework.take().expect("attempt 2");
        assert_eq!(p2.attempt_in_epoch, 2);
        assert_eq!(p2.rework_mode, ReworkMode::Incremental);

        // Attempt 3/4: ArchitecturalEscalation (RoutingTier::Heavy -> rework_escalation)
        wf.try_wake_automated_rework_with_escalation(
            FaultCode::AdversarialFailed,
            mk_trigger(),
            false,
            true,
        );
        let p3 = wf.pending_rework.take().expect("attempt 3");
        assert_eq!(p3.attempt_in_epoch, 3);
        assert_eq!(p3.rework_mode, ReworkMode::ArchitecturalEscalation);

        // Attempt 4/4: FinalArbiter (RoutingTier::Heavy -> rework_escalation)
        wf.try_wake_automated_rework_with_escalation(
            FaultCode::AdversarialFailed,
            mk_trigger(),
            false,
            true,
        );
        let p4 = wf.pending_rework.take().expect("attempt 4");
        assert_eq!(p4.attempt_in_epoch, 4);
        assert_eq!(p4.rework_mode, ReworkMode::FinalArbiter);
        assert!(!wf.halted);

        // Attempt 5: halts with PolicyStop:ReworkCapReached (4/4)
        wf.try_wake_automated_rework_with_escalation(
            FaultCode::AdversarialFailed,
            mk_trigger(),
            false,
            true,
        );
        assert!(wf.halted);
        assert!(wf.pending_rework.is_none());
        assert_eq!(wf.last_fault_code, Some(FaultCode::ReworkCapReached));

        // HumanMerge preserves 3-attempt cap and promotes attempt 3/3 to FinalArbiter.
        let mut hm = WorkItemWorkflow {
            last_pr_number: Some(40),
            last_issue_number: Some(20),
            autonomy_mode: Some(AutonomyMode::HumanMerge),
            ..Default::default()
        };
        for expected_mode in [
            ReworkMode::Incremental,
            ReworkMode::Incremental,
            ReworkMode::FinalArbiter,
        ] {
            hm.try_wake_automated_rework_with_escalation(
                FaultCode::AdversarialFailed,
                mk_trigger(),
                false,
                true,
            );
            let p = hm.pending_rework.take().expect("hm attempt");
            assert_eq!(p.max_attempts_in_epoch, 3);
            assert_eq!(p.rework_mode, expected_mode);
        }
        hm.try_wake_automated_rework_with_escalation(
            FaultCode::AdversarialFailed,
            mk_trigger(),
            false,
            true,
        );
        assert!(hm.halted);
        assert_eq!(hm.last_fault_code, Some(FaultCode::ReworkCapReached));
    }
}
