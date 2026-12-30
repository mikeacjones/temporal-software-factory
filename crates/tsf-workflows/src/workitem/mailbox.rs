//! Mailbox signal routing, slash-command handling, reverse-dependency wakeups,
//! base-conflict caps, multi-repo companion scoping, and rework-epoch resets
//! for [`WorkItemWorkflow`] (`#33`, `#34`, Spec §2.1, §2.3).

use tsf_policy::adversarial::ADVERSARIAL_VERIFY_CHECK_NAME;
use tsf_policy::climb::{extract_climb_name_from_pr, parse_climb_label};
use tsf_policy::config::AutonomyMode;
use tsf_policy::explore::ExploreTriggerMode;
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::implement::{is_bot_status_comment, parse_clarification_marker};
use tsf_policy::mcp::ReviewFinding;
use tsf_policy::review::AUTOMATED_REVIEW_CHECK_NAME;
use tsf_policy::wayfinder::{
    WayfinderTicketMode, classify_wayfinder_label, parse_wayfinder_turn_marker,
};
use tsf_policy::feature::FeaturePlanningStage;
use tsf_policy::workitem::{
    BlockerCloseReason, SlashCommand, WorkItemKind, parse_approve_plan_sha256, parse_slash_command,
};

use crate::activities::ReworkTriggerSpec;

use super::agent_lifecycle::ActiveChildRun;
use super::feature_planning::ApproveFeaturePlanSignal;
use super::wayfinder::PendingWayfinder;
use super::{
    CompanionWorkItemState, MAX_AUTONOMOUS_REWORK_ATTEMPTS_PER_EPOCH,
    MAX_AUTONOMOUS_REWORK_ATTEMPTS_PER_EPOCH_V2, MAX_CONFLICT_REWORK_PER_EPOCH,
    MAX_POLISH_REWORK_ATTEMPTS_PER_EPOCH, MAX_REWORK_ATTEMPTS_PER_EPOCH, PendingAdversarial,
    PendingCheck, PendingClimb, PendingExplore, PendingLifecycleEffect, PendingReview,
    PendingRework, PendingSkipReview, PendingSkipVerify, RejectedClarificationNotice,
    WorkItemSignal, WorkItemWorkflow, scoped_review_idempotency_key,
};

fn cancel_non_coding(active_run: ActiveChildRun<'_>) -> bool {
    matches!(
        active_run,
        ActiveChildRun::Check { .. }
            | ActiveChildRun::Adversarial { .. }
            | ActiveChildRun::Explore
            | ActiveChildRun::Review { .. }
    )
}

fn cancel_if_superseded(
    wf: &WorkItemWorkflow,
    active_run: ActiveChildRun<'_>,
    repo_git_host: Option<&str>,
    repo_owner: &str,
    repo_name: &str,
    new_sha: &str,
    provider_qualified_cancel: bool,
) -> bool {
    match active_run {
        ActiveChildRun::Check {
            owner,
            repo,
            git_host,
            head_sha,
        } => {
            let host_matches = match (
                git_host.map(str::trim).filter(|s| !s.is_empty()),
                repo_git_host.map(str::trim).filter(|s| !s.is_empty()),
            ) {
                (Some(a), Some(b)) => a == b,
                (None, None) => true,
                _ => false,
            };
            host_matches
                && owner.eq_ignore_ascii_case(repo_owner)
                && repo.eq_ignore_ascii_case(repo_name)
                && head_sha != new_sha
        }
        ActiveChildRun::Adversarial {
            owner,
            repo,
            git_host,
            head_sha,
        }
        | ActiveChildRun::Review {
            owner,
            repo,
            git_host,
            head_sha,
        } => {
            let host_matches = if provider_qualified_cancel {
                wf.effective_target_host(git_host) == wf.effective_target_host(repo_git_host)
            } else {
                true
            };
            host_matches
                && owner.eq_ignore_ascii_case(repo_owner)
                && repo.eq_ignore_ascii_case(repo_name)
                && head_sha != new_sha
        }
        ActiveChildRun::None | ActiveChildRun::Coding | ActiveChildRun::Explore => false,
    }
}

impl WorkItemWorkflow {
    fn skip_review_allowed(&self) -> bool {
        self.autonomy_mode.unwrap_or(AutonomyMode::HumanMerge) == AutonomyMode::HumanMerge
            || self.force_human_merge
    }

    pub(crate) fn resolve_issue_number(&self, sig_issue: Option<u64>) -> Option<u64> {
        sig_issue
            .or(self.last_issue_number)
            .or_else(|| parse_issue_number_from_workitem_id(&self.workitem_id))
    }

    pub(crate) fn resolve_pr_number(&self, sig_pr: Option<u64>) -> Option<u64> {
        sig_pr
            .or(self.last_pr_number)
            .or_else(|| parse_pr_number_from_workitem_id(&self.workitem_id))
    }

    fn companion_source(&self, sig: &WorkItemSignal) -> Option<(Option<String>, String, String)> {
        if self.primary_repo.is_empty() {
            return None;
        }
        let owner = sig.source_owner.as_deref().unwrap_or(&self.primary_owner);
        let repo = sig.source_repo.as_deref().unwrap_or(&self.primary_repo);
        let source_host = sig
            .source_git_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let host_differs = source_host
            .as_deref()
            .is_some_and(|h| h != self.primary_git_host());
        if host_differs
            || !owner.eq_ignore_ascii_case(&self.primary_owner)
            || !repo.eq_ignore_ascii_case(&self.primary_repo)
        {
            Some((source_host, owner.to_string(), repo.to_string()))
        } else {
            None
        }
    }

    /// Build a unified [`PendingRework`] for operator `/tsf rework [instructions]` on either
    /// `Delivery` or standalone `PrReview` Work items, preserving any active failing `Check`
    /// packet and blocking `AutomatedReview` findings (`Spec P3`).
    pub(crate) fn build_operator_slash_rework(
        &self,
        pr_number: u64,
        issue_number: Option<u64>,
        instructions: Option<String>,
    ) -> PendingRework {
        let trimmed = instructions
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let findings = self.last_review_findings.clone();
        let active_failed_check = if self.last_check_conclusion == Some(CheckRunConclusion::Failure)
        {
            self.last_failed_check.clone()
        } else {
            None
        };

        let trigger = match (trimmed, findings.is_empty(), active_failed_check) {
            (None, true, Some(failed)) => ReworkTriggerSpec::CheckFailed {
                check_run_id: failed.check_run_id,
                failing_step: failed.failing_step,
                exit_code: failed.exit_code,
                excerpt: failed.excerpt,
            },
            (opt_instr, _, Some(failed)) => ReworkTriggerSpec::OperatorSlashRework {
                instructions: Some(match opt_instr {
                    Some(instr) => format!(
                        "{instr}\n\nActive failing `tsf/check` (`{}` step `{}`, exit {:?}):\n{}",
                        failed.check_run_id, failed.failing_step, failed.exit_code, failed.excerpt
                    ),
                    None => format!(
                        "Active failing `tsf/check` (`{}` step `{}`, exit {:?}):\n{}",
                        failed.check_run_id, failed.failing_step, failed.exit_code, failed.excerpt
                    ),
                }),
                active_blocking_findings: findings,
            },
            (opt_instr, _, None) => ReworkTriggerSpec::OperatorSlashRework {
                instructions: opt_instr,
                active_blocking_findings: findings,
            },
        };

        let allow_rebase = matches!(
            &trigger,
            ReworkTriggerSpec::OperatorSlashRework {
                instructions: Some(instr),
                ..
            } if instr.to_ascii_lowercase().contains("rebase")
        );

        PendingRework {
            pr_number,
            issue_number,
            trigger,
            attempt_in_epoch: 0,
            max_attempts_in_epoch: MAX_REWORK_ATTEMPTS_PER_EPOCH,
            allow_force_with_lease_rebase: allow_rebase,
            rework_mode: tsf_policy::rework::ReworkMode::Incremental,
        }
    }

    /// Start a fresh rework epoch per Spec §2.3: increment `epoch_id`, reset
    /// `rework_attempts_in_epoch`, `conflict_rework_attempts_in_epoch`, and
    /// `consecutive_runner_faults` to `0`, clear `seen_signatures_in_epoch`,
    /// unpause, and unhalt the Work item.
    pub(crate) fn reset_epoch(&mut self) {
        self.epoch_id = self.epoch_id.saturating_add(1);
        self.rework_attempts_in_epoch = 0;
        self.conflict_rework_attempts_in_epoch = 0;
        self.simplify_passes_this_epoch = 0;
        self.polish_attempted_this_epoch = false;
        self.arbiter_reworks_in_epoch = 0;
        self.polish_rework_attempts_in_epoch = 0;
        self.consecutive_runner_faults = 0;
        self.seen_signatures_in_epoch.clear();
        self.halted = false;
        self.paused = false;
        self.awaiting_clarification = false;
        self.last_halted_rework = None;
        self.stall_deadline_ms = None;
        self.clean_rebase_carry_forward = None;
        self.arbiter_only_resume_sha = None;
    }

    /// Reset the rework epoch and optionally queue removal of `needs-human`, `tsf:fault`,
    /// `tsf:paused`, `tsf:paused-ops`, and `tsf:paused-quota` labels on BOTH the ticket
    /// and any linked PR (check/adversarial faults apply labels to `pr_number`, while
    /// implement/rework faults apply labels to `issue_number`).
    pub(crate) fn reset_epoch_with_effects(&mut self, emit_clear_labels: bool) {
        self.reset_epoch();
        let issue_num = self.resolve_issue_number(None);
        let pr_num = self.resolve_pr_number(None);
        if emit_clear_labels
            && let Some(target_num) = issue_num.or(pr_num)
        {
            self.pending_lifecycle_effects
                .push(PendingLifecycleEffect::ClearLabels {
                    issue_number: target_num,
                    pr_number: pr_num.filter(|&p| p != target_num),
                    labels: vec![
                        "needs-human".into(),
                        "tsf:fault".into(),
                        "tsf:paused".into(),
                        "tsf:paused-ops".into(),
                        "tsf:paused-quota".into(),
                    ],
                    status_message: None,
                });
        }
    }

    /// Attempt to schedule an automated `Rework` Run (`+1` strike up to `3` per epoch, or `4`
    /// with a dedicated Final Autonomous Arbiter slot under `autonomous_squash` when
    /// `escalation_enabled` is true, ADR-0027), halting at `PolicyStop:ReworkCapReached` when
    /// exhausted.
    #[allow(dead_code)]
    pub(crate) fn try_wake_automated_rework(
        &mut self,
        triggering_fault: FaultCode,
        trigger: ReworkTriggerSpec,
        allow_force_with_lease_rebase: bool,
    ) {
        self.try_wake_automated_rework_with_escalation(
            triggering_fault,
            trigger,
            allow_force_with_lease_rebase,
            false,
        );
    }

    /// Effective per-epoch defect rework attempt cap (`3` for `human_merge`, `4` for unpatched
    /// `autonomous_squash` with escalation, and `6` for `autonomous_squash` under
    /// `rework-budget-v2`).
    pub(crate) fn effective_defect_rework_cap(
        &self,
        escalation_enabled: bool,
        rework_budget_v2: bool,
    ) -> u8 {
        if rework_budget_v2 && self.autonomy_mode == Some(AutonomyMode::AutonomousSquash) {
            MAX_AUTONOMOUS_REWORK_ATTEMPTS_PER_EPOCH_V2
        } else if escalation_enabled
            && self.autonomy_mode == Some(AutonomyMode::AutonomousSquash)
        {
            MAX_AUTONOMOUS_REWORK_ATTEMPTS_PER_EPOCH
        } else {
            MAX_REWORK_ATTEMPTS_PER_EPOCH
        }
    }

    pub(crate) fn try_wake_automated_rework_with_escalation(
        &mut self,
        triggering_fault: FaultCode,
        trigger: ReworkTriggerSpec,
        allow_force_with_lease_rebase: bool,
        escalation_enabled: bool,
    ) {
        self.try_wake_automated_rework_v2(
            triggering_fault,
            trigger,
            allow_force_with_lease_rebase,
            escalation_enabled,
            false,
        );
    }

    pub(crate) fn try_wake_automated_rework_v2(
        &mut self,
        triggering_fault: FaultCode,
        trigger: ReworkTriggerSpec,
        allow_force_with_lease_rebase: bool,
        escalation_enabled: bool,
        rework_budget_v2: bool,
    ) {
        let Some(pr_num) = self.resolve_pr_number(None) else {
            return;
        };
        let issue_num = self.resolve_issue_number(None);

        let max_attempts = self.effective_defect_rework_cap(escalation_enabled, rework_budget_v2);

        if self.rework_attempts_in_epoch >= max_attempts {
            self.halted = true;
            self.phase_label = "halted".into();
            self.last_fault_code = Some(FaultCode::ReworkCapReached);
            self.pending_rework = None;
            self.last_halted_rework = Some(PendingRework {
                pr_number: pr_num,
                issue_number: issue_num,
                trigger,
                attempt_in_epoch: 1,
                max_attempts_in_epoch: max_attempts,
                allow_force_with_lease_rebase,
                rework_mode: if escalation_enabled {
                    tsf_policy::rework::ReworkMode::FinalArbiter
                } else {
                    tsf_policy::rework::ReworkMode::Incremental
                },
            });
            let target_num = issue_num.unwrap_or(pr_num);
            self.pending_lifecycle_effects
                .push(PendingLifecycleEffect::ReworkCapReached {
                    issue_number: target_num,
                    pr_number: Some(pr_num),
                    triggering_fault,
                    attempts: self.rework_attempts_in_epoch,
                    max_attempts,
                });
            return;
        }

        self.rework_attempts_in_epoch = self.rework_attempts_in_epoch.saturating_add(1);
        let rework_mode = if !escalation_enabled {
            tsf_policy::rework::ReworkMode::Incremental
        } else if self.rework_attempts_in_epoch >= max_attempts {
            tsf_policy::rework::ReworkMode::FinalArbiter
        } else if self.rework_attempts_in_epoch >= MAX_REWORK_ATTEMPTS_PER_EPOCH {
            tsf_policy::rework::ReworkMode::ArchitecturalEscalation
        } else {
            tsf_policy::rework::ReworkMode::Incremental
        };
        self.phase_label = "rework_queued".into();
        self.pending_rework = Some(PendingRework {
            pr_number: pr_num,
            issue_number: issue_num,
            trigger,
            attempt_in_epoch: self.rework_attempts_in_epoch,
            max_attempts_in_epoch: max_attempts,
            allow_force_with_lease_rebase,
            rework_mode,
        });
    }

    /// Schedule an optional `JudgementCallArbiter` polish `Rework` Run (`blocking_count == 0`)
    /// under `rework-budget-v2`, charged exclusively to `polish_rework_attempts_in_epoch`
    /// (capped at [`MAX_POLISH_REWORK_ATTEMPTS_PER_EPOCH`]) so optional polish never consumes
    /// the defect rework budget (`rework_attempts_in_epoch`).
    ///
    /// Returns `true` if a polish rework was queued, or `false` if the polish budget is already
    /// exhausted or no PR number is known.
    pub(crate) fn try_wake_polish_rework(&mut self, findings: Vec<ReviewFinding>) -> bool {
        let Some(pr_num) = self.resolve_pr_number(None) else {
            return false;
        };
        if self.polish_rework_attempts_in_epoch >= MAX_POLISH_REWORK_ATTEMPTS_PER_EPOCH {
            return false;
        }
        self.polish_rework_attempts_in_epoch =
            self.polish_rework_attempts_in_epoch.saturating_add(1);
        let issue_num = self.resolve_issue_number(None);
        self.phase_label = "rework_queued".into();
        self.pending_rework = Some(PendingRework {
            pr_number: pr_num,
            issue_number: issue_num,
            trigger: ReworkTriggerSpec::AutomatedReviewBlocking { findings },
            attempt_in_epoch: self.polish_rework_attempts_in_epoch,
            max_attempts_in_epoch: MAX_POLISH_REWORK_ATTEMPTS_PER_EPOCH,
            allow_force_with_lease_rebase: false,
            rework_mode: tsf_policy::rework::ReworkMode::Incremental,
        });
        true
    }

    /// Schedule a pre-merge base-conflict resolution `Rework` Run (`capped at 1 conflict-resolution
    /// Run per epoch`, `#33`, `#52` AC 3), halting at `PolicyStop:ReworkCapReached` when exhausted.
    #[allow(dead_code)]
    pub(crate) fn try_wake_conflict_rework(&mut self, pr_num: u64, issue_num: Option<u64>) {
        self.try_wake_conflict_rework_with_budget(pr_num, issue_num, false);
    }

    /// Schedule a pre-merge base-conflict resolution `Rework` Run. Under `rework_budget_v2 == true`,
    /// conflict reworks are bounded strictly by `conflict_rework_attempts_in_epoch` and are NOT
    /// blocked when `rework_attempts_in_epoch >= MAX_REWORK_ATTEMPTS_PER_EPOCH`.
    pub(crate) fn try_wake_conflict_rework_with_budget(
        &mut self,
        pr_num: u64,
        issue_num: Option<u64>,
        rework_budget_v2: bool,
    ) {
        let blocked_by_defect_cap =
            !rework_budget_v2 && self.rework_attempts_in_epoch >= MAX_REWORK_ATTEMPTS_PER_EPOCH;
        if self.conflict_rework_attempts_in_epoch >= MAX_CONFLICT_REWORK_PER_EPOCH
            || blocked_by_defect_cap
        {
            self.halted = true;
            self.phase_label = "halted".into();
            self.last_fault_code = Some(FaultCode::ReworkCapReached);
            self.pending_rework = None;
            let attempts = if rework_budget_v2 {
                self.conflict_rework_attempts_in_epoch
            } else {
                self.conflict_rework_attempts_in_epoch
                    .max(self.rework_attempts_in_epoch)
            };
            self.pending_lifecycle_effects
                .push(PendingLifecycleEffect::ReworkCapReached {
                    issue_number: issue_num.unwrap_or(pr_num),
                    pr_number: Some(pr_num),
                    triggering_fault: FaultCode::NeedsClarification,
                    attempts,
                    max_attempts: MAX_CONFLICT_REWORK_PER_EPOCH,
                });
        } else {
            self.conflict_rework_attempts_in_epoch =
                self.conflict_rework_attempts_in_epoch.saturating_add(1);
            // Allow `--force-with-lease` rebase on Draft PRs AND under `autonomous_squash`
            // (where `execute_autonomous_merge` may have already undrafted the PR right before
            // hitting a non-fast-forward 422 on `merge_method = "rebase"`, Fix #48).
            let rebase_allowed =
                self.pr_is_draft || self.autonomy_mode == Some(AutonomyMode::AutonomousSquash);
            self.phase_label = "rework_queued".into();
            self.pending_rework = Some(PendingRework {
                pr_number: pr_num,
                issue_number: issue_num,
                trigger: ReworkTriggerSpec::BaseMergeConflict { rebase_allowed },
                attempt_in_epoch: self.rework_attempts_in_epoch,
                max_attempts_in_epoch: self
                    .effective_defect_rework_cap(rework_budget_v2, rework_budget_v2),
                allow_force_with_lease_rebase: rebase_allowed,
                rework_mode: tsf_policy::rework::ReworkMode::Incremental,
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn process_mailbox_with_rework_cancel(
        &mut self,
        checks_enabled: bool,
        implement_enabled: bool,
        rework_enabled: bool,
        active_run: ActiveChildRun<'_>,
        provider_qualified_cancel: bool,
    ) -> bool {
        self.process_mailbox_with_rework_opts(
            checks_enabled,
            implement_enabled,
            rework_enabled,
            active_run,
            provider_qualified_cancel,
            true,
        )
    }

    /// Returns `true` when draining `self.mailbox` during an active `Explore` run will encounter
    /// a redundant `issues.labeled (tsf:ready)` creation-burst signal while `has_tsf_ready_label`
    /// is already `true` (so we can lazily gate `P4H_DEDUPE_READY_BURST_AND_EXPLORE_HALT_PATCH`).
    pub(crate) fn mailbox_has_ready_label_burst_while_exploring(
        &self,
        active_run: ActiveChildRun<'_>,
    ) -> bool {
        matches!(active_run, ActiveChildRun::Explore)
            && self.has_tsf_ready_label
            && !self.halted
            && !self.paused
            && self.mailbox.iter().any(|sig| {
                self.companion_source(sig).is_none()
                    && sig.event_type == "issues"
                    && sig.action.as_deref() == Some("labeled")
                    && sig.label.as_deref() == Some("tsf:ready")
            })
    }

    /// Returns `true` when draining `self.mailbox` will trigger a primary-repo base-conflict
    /// rework (`pull_request` with `mergeable == Some(false)`), allowing callers to lazily gate
    /// `ctx.patched("rework-budget-v2")` without emitting markers on unrelated mailbox drains.
    pub(crate) fn mailbox_has_conflict_rework_signal(&self, rework_enabled: bool) -> bool {
        rework_enabled
            && self.kind.is_some_and(WorkItemKind::is_ticket_workitem)
            && self.mailbox.iter().any(|sig| {
                self.companion_source(sig).is_none()
                    && sig.event_type == "pull_request"
                    && matches!(
                        sig.action.as_deref(),
                        Some("opened" | "synchronize" | "reopened")
                    )
                    && sig.head_sha.is_some()
                    && sig.mergeable == Some(false)
            })
    }

    #[allow(dead_code)]
    pub(crate) fn process_mailbox_with_rework_opts(
        &mut self,
        checks_enabled: bool,
        implement_enabled: bool,
        rework_enabled: bool,
        active_run: ActiveChildRun<'_>,
        provider_qualified_cancel: bool,
        companion_downstream_queues: bool,
    ) -> bool {
        self.process_mailbox_with_rework_opts_v3(
            checks_enabled,
            implement_enabled,
            rework_enabled,
            active_run,
            provider_qualified_cancel,
            companion_downstream_queues,
            false,
            false,
        )
    }

    #[allow(clippy::too_many_arguments, dead_code)]
    pub(crate) fn process_mailbox_with_rework_opts_v2(
        &mut self,
        checks_enabled: bool,
        implement_enabled: bool,
        rework_enabled: bool,
        active_run: ActiveChildRun<'_>,
        provider_qualified_cancel: bool,
        companion_downstream_queues: bool,
        dedupe_ready_burst_while_exploring: bool,
    ) -> bool {
        self.process_mailbox_with_rework_opts_v3(
            checks_enabled,
            implement_enabled,
            rework_enabled,
            active_run,
            provider_qualified_cancel,
            companion_downstream_queues,
            dedupe_ready_burst_while_exploring,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn process_mailbox_with_rework_opts_v3(
        &mut self,
        checks_enabled: bool,
        implement_enabled: bool,
        rework_enabled: bool,
        active_run: ActiveChildRun<'_>,
        provider_qualified_cancel: bool,
        companion_downstream_queues: bool,
        dedupe_ready_burst_while_exploring: bool,
        rework_budget_v2: bool,
    ) -> bool {
        let drained = std::mem::take(&mut self.mailbox);
        let mut cancel_active = false;
        let running_coding = matches!(active_run, ActiveChildRun::Coding);
        let running_explore = matches!(active_run, ActiveChildRun::Explore);
        let explore_enabled = self.explore_enabled;

        for sig in drained {
            let companion = self.companion_source(&sig);
            if let Some(issue) = sig.issue_number {
                self.last_issue_number = Some(issue);
            }

            if let Some((comp_host, comp_owner, comp_repo)) = &companion {
                let comp_key =
                    self.resolve_companion_state_key(comp_host.as_deref(), comp_owner, comp_repo);
                let entry = self.companion_repos.entry(comp_key).or_insert_with(|| {
                    CompanionWorkItemState {
                        owner: comp_owner.clone(),
                        repo: comp_repo.clone(),
                        git_host: comp_host.clone(),
                        pr_is_draft: true,
                        ..Default::default()
                    }
                });
                if entry.git_host.is_none() && comp_host.is_some() {
                    entry.git_host = comp_host.clone();
                }
                if let Some(pr) = sig.pr_number {
                    entry.pr_number = Some(pr);
                }
                if let Some(base) = &sig.base_sha {
                    entry.base_sha = Some(base.clone());
                }
                if let Some(draft) = sig.is_draft {
                    entry.pr_is_draft = draft;
                }
                if self.branch_name.is_none()
                    && let Some(branch) = &sig.head_branch
                    && !branch.is_empty()
                {
                    self.branch_name = Some(branch.clone());
                }
            } else {
                if let Some(pr) = sig.pr_number {
                    self.last_pr_number = Some(pr);
                }
                if let Some(base) = &sig.base_sha {
                    self.last_base_sha = Some(base.clone());
                }
                if let Some(branch) = &sig.head_branch
                    && !branch.is_empty()
                {
                    if tsf_policy::readiness::is_retro_branch_or_pr(Some(branch), None) {
                        self.force_human_merge = true;
                    }
                    if self.active_climb_name.is_none()
                        && let Some(cname) = extract_climb_name_from_pr(Some(branch), None)
                    {
                        self.active_climb_name = Some(cname);
                    }
                    self.branch_name = Some(branch.clone());
                }
                if let Some(cname) = &sig.climb_name {
                    self.active_climb_name = Some(cname.clone());
                }
                if let Some(hyp) = &sig.climb_hypothesis {
                    self.active_climb_hypothesis = Some(hyp.clone());
                }
                if !sig.climb_changed_paths.is_empty() {
                    self.active_climb_changed_paths = sig.climb_changed_paths.clone();
                }
                if let Some(draft) = sig.is_draft {
                    self.pr_is_draft = draft;
                }
            }

            let action = sig.action.as_deref().unwrap_or("");
            if sig.label.as_deref() == Some("tsf:review") {
                self.has_tsf_review_label = action != "unlabeled";
            }

            if companion.is_none() && sig.event_type == "issues" && action == "closed" {
                self.closed = true;
                self.phase_label = "completed".into();
                self.stall_deadline_ms = None;
                cancel_active = true;
                continue;
            }
            // Defensive guard (#70): if `pull_request.closed` reaches an idle WorkItemWorkflow
            // with zero activity (e.g. respawn race after `issues.closed`), exit cleanly instead
            // of staying alive forever as an `idle` zombie.
            let is_idle_without_activity = (self.phase_label.is_empty()
                || self.phase_label == "idle")
                && active_run == ActiveChildRun::None
                && self.completed_implement_runs == 0
                && self.completed_rework_runs == 0
                && self.completed_check_runs == 0
                && self.completed_review_runs == 0
                && self.completed_explore_runs == 0
                && self.completed_decompose_runs == 0
                && self.completed_wayfinder_runs == 0
                && self.completed_adversarial_runs == 0
                && !self.awaiting_clarification
                && !self.awaiting_wayfinder_reply
                && !self.paused
                && !self.halted
                && self.pending_implement.is_none()
                && self.pending_check.is_none()
                && self.pending_companion_checks.is_empty()
                && self.pending_review.is_none()
                && self.pending_companion_reviews.is_empty()
                && self.pending_skip_review.is_none()
                && self.pending_companion_skip_reviews.is_empty()
                && self.pending_rework.is_none()
                && self.pending_pr_rework.is_none()
                && self.pending_explore.is_none()
                && self.pending_decompose.is_none()
                && self.pending_wayfinder.is_none()
                && self.pending_climb.is_none()
                && self.pending_adversarial.is_none()
                && self.pending_companion_adversarials.is_empty()
                && self.pending_adversarial_stage2.is_none()
                && self.pending_companion_adversarial_stage2.is_empty()
                && self.pending_skip_verify.is_none()
                && self.pending_companion_skip_verifies.is_empty()
                && self.pending_automerge.is_none()
                && self.pending_external_ci_gate.is_none()
                && self.quota_resume_at_ms.is_none()
                && self.feature_planning.is_none();

            if companion.is_none()
                && sig.event_type == "pull_request"
                && action == "closed"
                && (self.kind == Some(WorkItemKind::PrReview)
                    || self.last_issue_number.is_none()
                    || is_idle_without_activity)
            {
                self.closed = true;
                self.phase_label = "completed".into();
                self.stall_deadline_ms = None;
                cancel_active = true;
                continue;
            }

            // Reverse-dependency wakeup dispatched when a blocking issue `#B` closes (`#33` AC 3).
            if sig.event_type == "blocker_closed" {
                if !self.paused
                    && (implement_enabled || rework_enabled)
                    && self.kind.is_some_and(WorkItemKind::is_ticket_workitem)
                {
                    let reason = sig.close_reason.unwrap_or(BlockerCloseReason::Completed);
                    let blocker_num = sig.blocker_issue_number.unwrap_or(0);
                    let remaining = sig.remaining_open_blockers.unwrap_or(0);
                    self.open_blockers = remaining;

                    match reason {
                        BlockerCloseReason::Completed => {
                            if remaining == 0
                                && !running_coding
                                && self.last_pr_number.is_none()
                                && self.companion_repos.is_empty()
                                && let Some(issue_num) = self.resolve_issue_number(sig.issue_number)
                            {
                                self.halted = false;
                                self.consecutive_runner_faults = 0;
                                self.pending_implement = Some(issue_num);
                            } else if remaining > 0 {
                                self.phase_label = "blocked_on_dependencies".into();
                            }
                        }
                        BlockerCloseReason::NotPlanned | BlockerCloseReason::Duplicate => {
                            self.halted = true;
                            self.phase_label = "halted".into();
                            self.last_fault_code = Some(FaultCode::NeedsClarification);
                            self.pending_implement = None;
                            if let Some(issue_num) = self.resolve_issue_number(sig.issue_number) {
                                self.pending_lifecycle_effects.push(
                                    PendingLifecycleEffect::BlockerClosedEscalation {
                                        issue_number: issue_num,
                                        blocker_issue_number: blocker_num,
                                        reason,
                                    },
                                );
                            }
                        }
                    }
                }
                continue;
            }

            // Human PR review submitted: clears active 8h stall timer, and on `changes_requested`
            // resets epoch (`epoch_id += 1`, `rework_attempts_in_epoch = 0`, clears `needs-human`)
            // and wakes `Rework` with coalesced inline review threads (`#33` AC 1 & 2).
            if sig.event_type == "pull_request_review" && action == "submitted" {
                self.stall_deadline_ms = None;
                if !self.paused
                    && (implement_enabled || rework_enabled)
                    && self.kind.is_some_and(WorkItemKind::is_ticket_workitem)
                {
                    let sender = sig.sender.as_deref().unwrap_or("");
                    let is_bot = sig.by_human == Some(false) || sender.ends_with("[bot]");
                    let review_state = sig.review_state.as_deref().unwrap_or("");
                    let target_pr = if companion.is_some() {
                        self.last_pr_number.or(sig.pr_number)
                    } else {
                        self.resolve_pr_number(sig.pr_number)
                    };
                    if !is_bot && review_state.eq_ignore_ascii_case("changes_requested") {
                        self.reset_epoch_with_effects(rework_enabled);
                        if rework_enabled && let Some(pr_num) = target_pr {
                            if cancel_non_coding(active_run) {
                                cancel_active = true;
                            }
                            self.clear_pending_verification_for_rework(companion_downstream_queues);
                            self.pending_rework = Some(PendingRework {
                                pr_number: pr_num,
                                issue_number: self.resolve_issue_number(sig.issue_number),
                                trigger: ReworkTriggerSpec::HumanChangesRequested {
                                    review_id: sig.review_id.unwrap_or(0),
                                    reviewer: if sender.is_empty() {
                                        self.operator_login.clone()
                                    } else {
                                        sender.to_string()
                                    },
                                    summary_body_hint: sig.review_body.clone(),
                                },
                                attempt_in_epoch: 0,
                                max_attempts_in_epoch: MAX_REWORK_ATTEMPTS_PER_EPOCH,
                                allow_force_with_lease_rebase: false,
                                rework_mode: tsf_policy::rework::ReworkMode::Incremental,
                            });
                        } else if let Some(sha) = self.active_head_sha.clone() {
                            self.pending_check = Some(PendingCheck {
                                head_sha: sha,
                                base_sha: self.last_base_sha.clone(),
                                pr_number: self.last_pr_number,
                                issue_number: self.resolve_issue_number(sig.issue_number),
                                target_owner: None,
                                target_repo: None,
                                target_git_host: None,
                                refresh_verification_contract: false,
                            });
                        }
                        continue;
                    }
                }
            }

            // Feature parent workitems: intercept `/tsf approve-plan` unconditionally so legacy
            // digest-less approvals fail closed regardless of `implement_enabled` flags (Spec §8.3).
            if self.feature_planning.is_some()
                && companion.is_none()
                && sig.event_type == "issue_comment"
                && action == "created"
            {
                let sender = sig.sender.as_deref().unwrap_or("");
                let is_operator =
                    !sender.is_empty() && sender.eq_ignore_ascii_case(&self.operator_login);
                let is_bot = sig.by_human == Some(false) || sender.ends_with("[bot]");
                let comment_body = sig.comment_body.as_deref().unwrap_or("");
                if !is_bot
                    && is_operator
                    && !self.paused
                    && !is_bot_status_comment(comment_body)
                    && matches!(parse_slash_command(comment_body), Ok(SlashCommand::ApprovePlan))
                {
                    if let Some(fp) = &mut self.feature_planning {
                        let expected_sha = fp.current_plan_sha256.as_deref().unwrap_or("");
                        let supplied_sha = parse_approve_plan_sha256(comment_body);
                        if fp.stage == FeaturePlanningStage::AwaitingPlanApproval
                            && !expected_sha.is_empty()
                            && !fp.ticket_dag.is_empty()
                            && supplied_sha
                                .as_deref()
                                .is_some_and(|s| s.eq_ignore_ascii_case(expected_sha))
                        {
                            let approved_children =
                                fp.ticket_dag.iter().map(|n| n.issue_number).collect();
                            fp.pending_plan_approvals.push(ApproveFeaturePlanSignal {
                                planning_revision: fp.planning_revision,
                                plan_sha256: expected_sha.to_string(),
                                approved_child_issue_numbers: approved_children,
                                operator_login: Some(sender.to_string()),
                            });
                            fp.last_plan_rejection_reason = None;
                        } else {
                            let reason = format!(
                                "Rejected legacy `/tsf approve-plan` on feature parent workitem: exact matching `plan_sha256` required (current rev {}, stage '{}'). Use `approve_feature_plan` / Checkpoint approval with exact `plan_sha256`.",
                                fp.planning_revision,
                                fp.stage.as_str()
                            );
                            fp.last_plan_rejection_reason = Some(reason.clone());
                            if implement_enabled || rework_enabled {
                                let parent_num = fp.feature_request.parent_issue_number;
                                self.pending_lifecycle_effects.push(
                                    PendingLifecycleEffect::ClearLabels {
                                        issue_number: parent_num,
                                        pr_number: None,
                                        labels: Vec::new(),
                                        status_message: Some(reason),
                                    },
                                );
                            }
                        }
                    }
                    continue;
                }
            }

            // Implement, Rework, Explore, & AutomatedReview lifecycle triggers on Delivery Work items (Spec §2.1, §2.3).
            if (implement_enabled || rework_enabled || explore_enabled)
                && self.kind.is_some_and(WorkItemKind::is_ticket_workitem)
            {
                match sig.event_type.as_str() {
                    "issues" if companion.is_none() => {
                        let was_already_ready = self.has_tsf_ready_label;
                        if action == "unlabeled" && sig.label.as_deref() == Some("tsf:ready") {
                            self.has_tsf_ready_label = false;
                        } else if let Some(ready) = sig.has_tsf_ready_label {
                            self.has_tsf_ready_label = ready;
                        } else if action == "labeled" && sig.label.as_deref() == Some("tsf:ready") {
                            self.has_tsf_ready_label = true;
                        }

                        let is_bot_origin = sig.by_human == Some(false)
                            || sig
                                .sender
                                .as_deref()
                                .is_some_and(|s| s.ends_with("[bot]"));
                        let has_intake_label = sig.has_tsf_intake_label == Some(true)
                            || sig.label.as_deref() == Some("tsf:intake");
                        let is_parked_intake = sig
                            .label
                            .as_deref()
                            .is_some_and(|l| l == "needs-human" || l == "tsf:needs-human")
                            || sig.payload_summary.contains("needs-human")
                            || sig.payload_summary.contains("tsf-upstream-watch");
                        let intake_blocks_auto_route = has_intake_label && is_bot_origin;

                        let is_ready_trigger = (action == "labeled"
                            && sig.label.as_deref() == Some("tsf:ready"))
                            || (matches!(action, "opened" | "reopened")
                                && sig.has_tsf_ready_label == Some(true));
                        let is_decompose_trigger = !self.paused
                            && !intake_blocks_auto_route
                            && ((action == "labeled"
                                && sig.label.as_deref() == Some("tsf:decompose"))
                                || (matches!(action, "opened" | "reopened")
                                    && sig.has_tsf_decompose_label == Some(true)));
                        let climb_trigger_name = if !self.paused {
                            if action == "labeled" {
                                sig.label.as_deref().and_then(parse_climb_label)
                            } else if matches!(action, "opened" | "reopened") {
                                sig.climb_name.clone()
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        let is_explore_trigger = explore_enabled
                            && ((action == "labeled"
                                && sig.label.as_deref() == Some("tsf:explore"))
                                || (matches!(action, "opened" | "reopened")
                                    && sig.has_tsf_explore_label == Some(true)));
                        let is_intake_trigger = explore_enabled
                            && !is_parked_intake
                            && ((action == "labeled"
                                && sig.label.as_deref() == Some("tsf:intake"))
                                || (matches!(action, "opened" | "reopened")
                                    && sig.has_tsf_intake_label == Some(true)));
                        let wayfinder_trigger_mode = if self.paused
                            || intake_blocks_auto_route
                            || is_decompose_trigger
                            || is_ready_trigger
                            || climb_trigger_name.is_some()
                            || is_explore_trigger
                        {
                            None
                        } else if action == "labeled" {
                            sig.label.as_deref().and_then(classify_wayfinder_label)
                        } else if matches!(action, "opened" | "reopened") {
                            sig.wayfinder_mode
                        } else {
                            None
                        };

                        if is_decompose_trigger {
                            self.kind = Some(WorkItemKind::Planning);
                            if let Some(sha) = &sig.issue_body_sha256 {
                                self.issue_body_sha256 = Some(sha.clone());
                            }
                            if !running_coding
                                && let Some(issue_num) = self.resolve_issue_number(sig.issue_number)
                            {
                                self.halted = false;
                                self.last_halted_decompose = false;
                                self.awaiting_wayfinder_reply = false;
                                self.consecutive_runner_faults = 0;
                                self.pending_decompose = Some(issue_num);
                            }
                        } else if let Some(cname) = climb_trigger_name {
                            if !running_coding
                                && self.last_pr_number.is_none()
                                && let Some(issue_num) =
                                    self.resolve_issue_number(sig.issue_number)
                            {
                                self.halted = false;
                                self.consecutive_runner_faults = 0;
                                self.active_climb_name = Some(cname.clone());
                                self.pending_climb = Some(PendingClimb {
                                    issue_number: issue_num,
                                    climb_name: cname,
                                });
                            }
                        } else if let Some(wf_mode) = wayfinder_trigger_mode {
                            let is_duplicate_bot_open = action == "opened"
                                && sig.by_human == Some(false)
                                && (self.pending_wayfinder.is_some()
                                    || self.awaiting_wayfinder_reply
                                    || self.completed_wayfinder_runs > 0)
                                && sig.issue_body_sha256.is_some()
                                && sig.issue_body_sha256 == self.last_wayfinder_initial_sha;
                            if !is_duplicate_bot_open {
                                self.wayfinder_mode = Some(wf_mode);
                                if let Some(sha) = &sig.issue_body_sha256 {
                                    self.issue_body_sha256 = Some(sha.clone());
                                    if self.last_wayfinder_initial_sha.is_none() {
                                        self.last_wayfinder_initial_sha = Some(sha.clone());
                                    }
                                }
                                if !running_coding
                                    && let Some(issue_num) =
                                        self.resolve_issue_number(sig.issue_number)
                                {
                                    self.halted = false;
                                    self.last_halted_wayfinder = None;
                                    self.awaiting_wayfinder_reply = false;
                                    self.consecutive_runner_faults = 0;
                                    self.pending_wayfinder = Some(PendingWayfinder {
                                        issue_number: issue_num,
                                        mode: wf_mode,
                                    });
                                }
                            }
                        } else if is_ready_trigger {
                            let is_human_ready = sig.by_human.unwrap_or(true);
                            if let Some(sha) = &sig.issue_body_sha256 {
                                if self.issue_body_sha256.as_deref() != Some(sha.as_str()) {
                                    self.verification_contract = None;
                                    self.contract_sha256 = sig.contract_sha256.clone();
                                } else if self.contract_sha256.is_none()
                                    && sig.contract_sha256.is_some()
                                {
                                    self.contract_sha256 = sig.contract_sha256.clone();
                                }
                                self.issue_body_sha256 = Some(sha.clone());
                            }
                            let is_reapplied_ready = action == "labeled"
                                && is_human_ready
                                && (self.halted
                                    || self.paused
                                    || (sig.by_human != Some(false)
                                        && (self.completed_implement_runs > 0
                                            || self.completed_rework_runs > 0
                                            || self.completed_check_runs > 0
                                            || !self.seen_signatures_in_epoch.is_empty()
                                            || self.rework_attempts_in_epoch > 0)));
                            let halted_rework = self.last_halted_rework.take();
                            if is_reapplied_ready {
                                self.reset_epoch_with_effects(rework_enabled);
                            }
                            if is_reapplied_ready
                                && rework_enabled
                                && let Some(mut rw) = halted_rework
                            {
                                rw.attempt_in_epoch = 0;
                                self.pending_rework = Some(rw);
                            } else if is_reapplied_ready
                                && self.last_pr_number.is_some()
                                && let Some(sha) = self.active_head_sha.clone()
                                && !implement_enabled
                            {
                                self.pending_check = Some(PendingCheck {
                                    head_sha: sha,
                                    base_sha: self.last_base_sha.clone(),
                                    pr_number: self.last_pr_number,
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                    refresh_verification_contract: true,
                                });
                            } else {
                                if is_human_ready {
                                    self.awaiting_clarification = false;
                                }
                                let already_landed = self.last_pr_number.is_some()
                                    && self.active_head_sha.is_some()
                                    && !self.halted
                                    && !self.awaiting_clarification
                                    && !is_reapplied_ready;
                                let redundant_explore_ready_burst =
                                    dedupe_ready_burst_while_exploring
                                        && running_explore
                                        && was_already_ready
                                        && action == "labeled"
                                        && sig.label.as_deref() == Some("tsf:ready")
                                        && !self.halted
                                        && !self.paused
                                        && !is_reapplied_ready;
                                if !running_coding
                                    && !redundant_explore_ready_burst
                                    && !already_landed
                                    && !(self.awaiting_clarification && !is_human_ready)
                                    && let Some(issue_num) =
                                        self.resolve_issue_number(sig.issue_number)
                                {
                                    self.halted = false;
                                    self.consecutive_runner_faults = 0;
                                    self.pending_implement = Some(issue_num);
                                }
                            }
                        } else if is_explore_trigger && !self.paused {
                            if let Some(sha) = &sig.issue_body_sha256 {
                                self.issue_body_sha256 = Some(sha.clone());
                            }
                            if let Some(issue_num) = self.resolve_issue_number(sig.issue_number) {
                                self.pending_explore = Some(PendingExplore {
                                    issue_number: issue_num,
                                    mode: ExploreTriggerMode::ExplicitExplore,
                                    proceed_to_implement_if_ready: false,
                                });
                            }
                        } else if is_intake_trigger && !self.paused {
                            let same_explored_sha = sig.issue_body_sha256.is_some()
                                && self.last_explored_body_sha256.as_deref()
                                    == sig.issue_body_sha256.as_deref();
                            if !same_explored_sha
                                && !running_coding
                                && !running_explore
                                && self.last_pr_number.is_none()
                                && let Some(issue_num) = self.resolve_issue_number(sig.issue_number)
                            {
                                if let Some(sha) = &sig.issue_body_sha256 {
                                    self.issue_body_sha256 = Some(sha.clone());
                                }
                                self.pending_explore = Some(PendingExplore {
                                    issue_number: issue_num,
                                    mode: ExploreTriggerMode::IntakeTriage,
                                    proceed_to_implement_if_ready: false,
                                });
                            }
                        } else if action == "edited"
                            && !self.paused
                            && sig.by_human != Some(false)
                            && self.awaiting_wayfinder_reply
                            && let Some(new_sha) = &sig.issue_body_sha256
                            && self.issue_body_sha256.as_deref() != Some(new_sha.as_str())
                        {
                            self.prompt_rev = self.prompt_rev.saturating_add(1);
                            self.issue_body_sha256 = Some(new_sha.clone());
                            self.awaiting_wayfinder_reply = false;
                            if !running_coding
                                && let Some(issue_num) = self.resolve_issue_number(sig.issue_number)
                            {
                                let wf_mode = self
                                    .wayfinder_mode
                                    .or(sig.wayfinder_mode)
                                    .unwrap_or(WayfinderTicketMode::Map);
                                self.pending_wayfinder = Some(PendingWayfinder {
                                    issue_number: issue_num,
                                    mode: wf_mode,
                                });
                            }
                        } else if action == "edited"
                            && !self.paused
                            && sig.by_human.unwrap_or(true)
                            && let Some(new_sha) = &sig.issue_body_sha256
                        {
                            let body_changed =
                                self.issue_body_sha256.as_deref() != Some(new_sha.as_str());
                            let first_unobserved_body = self.issue_body_sha256.is_none()
                                && !self.awaiting_clarification
                                && self.completed_explore_runs == 0
                                && self.completed_implement_runs == 0;

                            if first_unobserved_body {
                                self.issue_body_sha256 = Some(new_sha.clone());
                                if sig.contract_sha256.is_some() {
                                    self.contract_sha256 = sig.contract_sha256.clone();
                                }
                            } else if body_changed {
                                let was_awaiting_clarification = self.awaiting_clarification;
                                if explore_enabled || was_awaiting_clarification {
                                    self.reset_epoch_with_effects(rework_enabled || explore_enabled);
                                }
                                self.prompt_rev = self.prompt_rev.saturating_add(1);
                                self.issue_body_sha256 = Some(new_sha.clone());
                                self.awaiting_clarification = false;
                                self.verification_contract = None;
                                self.contract_sha256 = sig.contract_sha256.clone();
                                if running_explore {
                                    cancel_active = true;
                                }
                                if let Some(issue_num) = self.resolve_issue_number(sig.issue_number)
                                {
                                    if was_awaiting_clarification {
                                        self.pending_clarification_resumed = Some(issue_num);
                                    }
                                    if rework_enabled && let Some(pr_num) = self.last_pr_number {
                                        if cancel_non_coding(active_run) {
                                            cancel_active = true;
                                        }
                                        self.clear_pending_verification_for_edit_rework(
                                            companion_downstream_queues,
                                        );
                                        self.pending_rework = Some(PendingRework {
                                            pr_number: pr_num,
                                            issue_number: Some(issue_num),
                                            trigger: ReworkTriggerSpec::OperatorSlashRework {
                                                instructions: Some(
                                                    "Originating ticket body updated by human."
                                                        .into(),
                                                ),
                                                active_blocking_findings: self
                                                    .last_review_findings
                                                    .clone(),
                                            },
                                            attempt_in_epoch: self.rework_attempts_in_epoch,
                                            max_attempts_in_epoch: MAX_REWORK_ATTEMPTS_PER_EPOCH,
                                            allow_force_with_lease_rebase: false,
                                            rework_mode: tsf_policy::rework::ReworkMode::Incremental,
                                        });
                                    } else if (self.has_tsf_ready_label
                                        || sig.has_tsf_ready_label == Some(true)
                                        || was_awaiting_clarification)
                                        && implement_enabled
                                        && !running_coding
                                    {
                                        self.pending_implement = Some(issue_num);
                                    } else if explore_enabled
                                        && (sig.has_tsf_explore_label == Some(true)
                                            || sig.has_tsf_intake_label == Some(true))
                                    {
                                        let mode = if sig.has_tsf_explore_label == Some(true) {
                                            ExploreTriggerMode::ExplicitExplore
                                        } else {
                                            ExploreTriggerMode::IntakeTriage
                                        };
                                        self.pending_explore = Some(PendingExplore {
                                            issue_number: issue_num,
                                            mode,
                                            proceed_to_implement_if_ready: false,
                                        });
                                    }
                                }
                            }
                        }
                    }

                    "issue_comment" if action == "created" => {
                        let sender = sig.sender.as_deref().unwrap_or("");
                        let is_operator =
                            !sender.is_empty() && sender.eq_ignore_ascii_case(&self.operator_login);
                        let is_bot = sig.by_human == Some(false) || sender.ends_with("[bot]");
                        let comment_body = sig.comment_body.as_deref().unwrap_or("");
                        if let Some(ready) = sig.has_tsf_ready_label {
                            self.has_tsf_ready_label = ready;
                        }

                        if !is_bot && !is_bot_status_comment(comment_body) {
                            match parse_slash_command(comment_body) {
                                Ok(SlashCommand::Pause) if is_operator => {
                                    self.paused = true;
                                    self.phase_label = "paused_by_operator".into();
                                    self.stall_deadline_ms = None;
                                    self.clear_pending_verification_for_pause();
                                    self.pending_rework = None;
                                    self.pending_pr_rework = None;
                                    self.pending_explore = None;
                                    self.pending_implement = None;
                                    self.pending_decompose = None;
                                    self.pending_approve_plan = None;
                                    self.pending_wayfinder = None;
                                    if cancel_non_coding(active_run) {
                                        cancel_active = true;
                                    }
                                    if let Some(target_num) = self
                                        .resolve_issue_number(sig.issue_number)
                                        .or_else(|| self.resolve_pr_number(None))
                                    {
                                        self.pending_lifecycle_effects.push(
                                            PendingLifecycleEffect::OperatorPaused {
                                                issue_number: target_num,
                                                pr_number: self.resolve_pr_number(None),
                                            },
                                        );
                                    }
                                }
                                Ok(SlashCommand::Retry) if is_operator => {
                                    let halted_rework = self.last_halted_rework.take();
                                    let halted_decompose = self.last_halted_decompose;
                                    let halted_wayfinder = self.last_halted_wayfinder.take();
                                    self.last_halted_decompose = false;
                                    self.reset_epoch_with_effects(rework_enabled);
                                    if rework_enabled && let Some(mut rw) = halted_rework {
                                        rw.attempt_in_epoch = 0;
                                        self.pending_rework = Some(rw);
                                    } else if let Some(wf) = halted_wayfinder {
                                        self.pending_wayfinder = Some(wf);
                                    } else if halted_decompose {
                                        if let Some(issue_num) =
                                            self.resolve_issue_number(sig.issue_number)
                                        {
                                            self.pending_decompose = Some(issue_num);
                                        }
                                    } else if self.last_pr_number.is_none() {
                                        if let Some(issue_num) =
                                            self.resolve_issue_number(sig.issue_number)
                                        {
                                            self.pending_implement = Some(issue_num);
                                        }
                                    } else if let Some(sha) = self.active_head_sha.clone() {
                                        self.pending_check = Some(PendingCheck {
                                            head_sha: sha,
                                            base_sha: self.last_base_sha.clone(),
                                            pr_number: self.last_pr_number,
                                            issue_number: self
                                                .resolve_issue_number(sig.issue_number),
                                            target_owner: None,
                                            target_repo: None,
                                            target_git_host: None,
                                            refresh_verification_contract: true,
                                        });
                                    }
                                }
                                Ok(SlashCommand::Rework { instructions }) if is_operator => {
                                    let target_pr = if companion.is_some() {
                                        self.last_pr_number.or(sig.pr_number)
                                    } else {
                                        self.resolve_pr_number(sig.pr_number)
                                    };
                                    let rework_req = target_pr.map(|pr_num| {
                                        self.build_operator_slash_rework(
                                            pr_num,
                                            self.resolve_issue_number(sig.issue_number),
                                            instructions,
                                        )
                                    });
                                    self.reset_epoch_with_effects(rework_enabled);
                                    if rework_enabled && let Some(rw) = rework_req {
                                        if cancel_non_coding(active_run) {
                                            cancel_active = true;
                                        }
                                        self.clear_pending_verification_for_rework(
                                            companion_downstream_queues,
                                        );
                                        self.pending_rework = Some(rw);
                                    } else if let Some(issue_num) =
                                        self.resolve_issue_number(sig.issue_number)
                                    {
                                        self.pending_implement = Some(issue_num);
                                    }
                                }
                                Ok(SlashCommand::Review) if is_operator => {
                                    // Spec P4: `/tsf review` runs a cold review without unpausing
                                    // or stripping `tsf:paused` / `needs-human` / `tsf:fault`.
                                    if let Some((comp_host, comp_owner, comp_repo)) = &companion {
                                        if let Some(comp) = self.get_companion_repo(
                                            comp_host.as_deref(),
                                            comp_owner,
                                            comp_repo,
                                        ) && let (Some(pr_num), Some(sha)) = (
                                            sig.pr_number.or(comp.pr_number),
                                            comp.active_head_sha.clone(),
                                        ) {
                                            self.enqueue_pending_review(
                                                PendingReview {
                                                    pr_number: pr_num,
                                                    head_sha: sha,
                                                    base_sha: comp.base_sha.clone(),
                                                    issue_number: self
                                                        .resolve_issue_number(sig.issue_number),
                                                    force: true,
                                                    target_owner: Some(comp_owner.clone()),
                                                    target_repo: Some(comp_repo.clone()),
                                                    target_git_host: comp_host
                                                        .clone()
                                                        .or_else(|| comp.git_host.clone()),
                                                },
                                                companion_downstream_queues,
                                            );
                                        }
                                    } else if let (Some(pr_num), Some(sha)) = (
                                        self.resolve_pr_number(sig.pr_number),
                                        self.active_head_sha.clone(),
                                    ) {
                                        self.pending_review = Some(PendingReview {
                                            pr_number: pr_num,
                                            head_sha: sha,
                                            base_sha: self.last_base_sha.clone(),
                                            issue_number: self
                                                .resolve_issue_number(sig.issue_number),
                                            force: true,
                                            target_owner: None,
                                            target_repo: None,
                                            target_git_host: None,
                                        });
                                    }
                                }
                                Ok(SlashCommand::SkipReview { reason }) if is_operator => {
                                    // Spec P4: `/tsf skip-review` posts `conclusion: neutral` without
                                    // unpausing or stripping `tsf:paused` / `needs-human` / `tsf:fault`.
                                    // When a queued/running `Automated review` child Run is active on
                                    // a `human_merge` Work item, cancel it immediately (`#72`).
                                    let skip_allowed = self.skip_review_allowed();
                                    if let Some((comp_host, comp_owner, comp_repo)) = &companion {
                                        if let Some(comp) = self.get_companion_repo(
                                            comp_host.as_deref(),
                                            comp_owner,
                                            comp_repo,
                                        ) && let (Some(pr_num), Some(sha)) = (
                                            sig.pr_number.or(comp.pr_number),
                                            comp.active_head_sha.clone(),
                                        ) {
                                            let base_sha = comp.base_sha.clone();
                                            let resolved_host = comp_host
                                                .clone()
                                                .or_else(|| comp.git_host.clone());
                                            if skip_allowed {
                                                if self.pending_review.as_ref().is_some_and(|r| {
                                                    self.target_identity_matches(
                                                        r.target_git_host.as_deref(),
                                                        r.target_owner.as_deref(),
                                                        r.target_repo.as_deref(),
                                                        resolved_host.as_deref(),
                                                        Some(comp_owner.as_str()),
                                                        Some(comp_repo.as_str()),
                                                    )
                                                }) {
                                                    self.pending_review = None;
                                                }
                                                let target_host_ref = resolved_host.as_deref();
                                                let primary_owner = self.primary_owner.clone();
                                                let primary_repo = self.primary_repo.clone();
                                                let primary_host = self.primary_git_host();
                                                let target_eff_host = target_host_ref
                                                    .map(str::trim)
                                                    .filter(|s| !s.is_empty())
                                                    .unwrap_or(&primary_host)
                                                    .to_string();
                                                self.pending_companion_reviews.retain(|r| {
                                                    let ro = r
                                                        .target_owner
                                                        .as_deref()
                                                        .unwrap_or(&primary_owner);
                                                    let rr = r
                                                        .target_repo
                                                        .as_deref()
                                                        .unwrap_or(&primary_repo);
                                                    let rh = r
                                                        .target_git_host
                                                        .as_deref()
                                                        .map(str::trim)
                                                        .filter(|s| !s.is_empty())
                                                        .unwrap_or(&primary_host);
                                                    !(ro.eq_ignore_ascii_case(comp_owner)
                                                        && rr.eq_ignore_ascii_case(comp_repo)
                                                        && rh == target_eff_host)
                                                });
                                                if self
                                                    .quota_resume_review
                                                    .as_ref()
                                                    .is_some_and(|r| {
                                                        self.target_identity_matches(
                                                            r.target_git_host.as_deref(),
                                                            r.target_owner.as_deref(),
                                                            r.target_repo.as_deref(),
                                                            resolved_host.as_deref(),
                                                            Some(comp_owner.as_str()),
                                                            Some(comp_repo.as_str()),
                                                        )
                                                    })
                                                {
                                                    self.quota_resume_review = None;
                                                    self.quota_resume_at_ms = None;
                                                }
                                                if matches!(
                                                    active_run,
                                                    ActiveChildRun::Review { owner, repo, git_host, .. }
                                                        if self.target_identity_matches(
                                                            git_host,
                                                            Some(owner),
                                                            Some(repo),
                                                            resolved_host.as_deref(),
                                                            Some(comp_owner.as_str()),
                                                            Some(comp_repo.as_str()),
                                                        )
                                                ) {
                                                    cancel_active = true;
                                                }
                                            }
                                            self.enqueue_pending_skip_review(
                                                PendingSkipReview {
                                                    pr_number: pr_num,
                                                    head_sha: sha,
                                                    base_sha,
                                                    issue_number: self
                                                        .resolve_issue_number(sig.issue_number),
                                                    reason,
                                                    target_owner: Some(comp_owner.clone()),
                                                    target_repo: Some(comp_repo.clone()),
                                                    target_git_host: resolved_host,
                                                },
                                                companion_downstream_queues,
                                            );
                                        }
                                    } else if let (Some(pr_num), Some(sha)) = (
                                        self.resolve_pr_number(sig.pr_number),
                                        self.active_head_sha.clone(),
                                    ) {
                                        if skip_allowed {
                                            if self.pending_review.as_ref().is_some_and(|r| {
                                                self.target_identity_matches(
                                                    r.target_git_host.as_deref(),
                                                    r.target_owner.as_deref(),
                                                    r.target_repo.as_deref(),
                                                    None,
                                                    None,
                                                    None,
                                                )
                                            }) {
                                                self.pending_review = None;
                                            }
                                            if self.quota_resume_review.as_ref().is_some_and(|r| {
                                                self.target_identity_matches(
                                                    r.target_git_host.as_deref(),
                                                    r.target_owner.as_deref(),
                                                    r.target_repo.as_deref(),
                                                    None,
                                                    None,
                                                    None,
                                                )
                                            }) {
                                                self.quota_resume_review = None;
                                                self.quota_resume_at_ms = None;
                                            }
                                            if matches!(
                                                active_run,
                                                ActiveChildRun::Review { owner, repo, git_host, .. }
                                                    if self.primary_repo.is_empty()
                                                        || self.target_identity_matches(
                                                            git_host,
                                                            Some(owner),
                                                            Some(repo),
                                                            None,
                                                            None,
                                                            None,
                                                        )
                                            ) {
                                                cancel_active = true;
                                            }
                                        }
                                        self.pending_skip_review = Some(PendingSkipReview {
                                            pr_number: pr_num,
                                            head_sha: sha,
                                            base_sha: self.last_base_sha.clone(),
                                            issue_number: self
                                                .resolve_issue_number(sig.issue_number),
                                            reason,
                                            target_owner: None,
                                            target_repo: None,
                                            target_git_host: None,
                                        });
                                    }
                                }
                                Ok(SlashCommand::Verify) if is_operator => {
                                    if let Some((comp_host, comp_owner, comp_repo)) = &companion {
                                        if let Some(comp) = self.get_companion_repo(
                                            comp_host.as_deref(),
                                            comp_owner,
                                            comp_repo,
                                        ) && let (Some(pr_num), Some(sha)) = (
                                            sig.pr_number.or(comp.pr_number),
                                            comp.active_head_sha.clone(),
                                        ) {
                                            let resolved_host = comp_host
                                                .clone()
                                                .or_else(|| comp.git_host.clone());
                                            self.enqueue_pending_adversarial(
                                                PendingAdversarial {
                                                    pr_number: pr_num,
                                                    head_sha: sha,
                                                    base_sha: comp.base_sha.clone(),
                                                    issue_number: self
                                                        .resolve_issue_number(sig.issue_number),
                                                    force: true,
                                                    target_owner: Some(comp_owner.clone()),
                                                    target_repo: Some(comp_repo.clone()),
                                                    target_git_host: resolved_host,
                                                },
                                                companion_downstream_queues,
                                            );
                                        }
                                    } else if let (Some(pr_num), Some(sha)) = (
                                        self.resolve_pr_number(sig.pr_number),
                                        self.active_head_sha.clone(),
                                    ) {
                                        self.pending_adversarial = Some(PendingAdversarial {
                                            pr_number: pr_num,
                                            head_sha: sha,
                                            base_sha: self.last_base_sha.clone(),
                                            issue_number: self
                                                .resolve_issue_number(sig.issue_number),
                                            force: true,
                                            target_owner: None,
                                            target_repo: None,
                                            target_git_host: None,
                                        });
                                    }
                                }
                                Ok(SlashCommand::SkipVerify { reason }) if is_operator => {
                                    if let Some((comp_host, comp_owner, comp_repo)) = &companion {
                                        if let Some(comp) = self.get_companion_repo(
                                            comp_host.as_deref(),
                                            comp_owner,
                                            comp_repo,
                                        ) && let (Some(pr_num), Some(sha)) = (
                                            sig.pr_number.or(comp.pr_number),
                                            comp.active_head_sha.clone(),
                                        ) {
                                            let resolved_host = comp_host
                                                .clone()
                                                .or_else(|| comp.git_host.clone());
                                            self.enqueue_pending_skip_verify(
                                                PendingSkipVerify {
                                                    pr_number: pr_num,
                                                    head_sha: sha,
                                                    base_sha: comp.base_sha.clone(),
                                                    issue_number: self
                                                        .resolve_issue_number(sig.issue_number),
                                                    reason,
                                                    actor: sender.to_string(),
                                                    target_owner: Some(comp_owner.clone()),
                                                    target_repo: Some(comp_repo.clone()),
                                                    target_git_host: resolved_host,
                                                },
                                                companion_downstream_queues,
                                            );
                                        }
                                    } else if let (Some(pr_num), Some(sha)) = (
                                        self.resolve_pr_number(sig.pr_number),
                                        self.active_head_sha.clone(),
                                    ) {
                                        self.pending_skip_verify = Some(PendingSkipVerify {
                                            pr_number: pr_num,
                                            head_sha: sha,
                                            base_sha: self.last_base_sha.clone(),
                                            issue_number: self
                                                .resolve_issue_number(sig.issue_number),
                                            reason,
                                            actor: sender.to_string(),
                                            target_owner: None,
                                            target_repo: None,
                                            target_git_host: None,
                                        });
                                    }
                                }
                                Ok(SlashCommand::Explore) if is_operator && explore_enabled => {
                                    if let Some(issue_num) =
                                        self.resolve_issue_number(sig.issue_number)
                                    {
                                        self.pending_explore = Some(PendingExplore {
                                            issue_number: issue_num,
                                            mode: ExploreTriggerMode::ExplicitExplore,
                                            proceed_to_implement_if_ready: false,
                                        });
                                    }
                                }
                                Ok(SlashCommand::Decompose) if is_operator && !self.paused => {
                                    if !running_coding
                                        && let Some(issue_num) =
                                            self.resolve_issue_number(sig.issue_number)
                                    {
                                        self.halted = false;
                                        self.last_halted_decompose = false;
                                        self.awaiting_wayfinder_reply = false;
                                        self.consecutive_runner_faults = 0;
                                        self.pending_decompose = Some(issue_num);
                                    }
                                }
                                Ok(SlashCommand::ApprovePlan) if is_operator && !self.paused => {
                                    if self.feature_planning.is_none()
                                        && let Some(issue_num) =
                                            self.resolve_issue_number(sig.issue_number)
                                    {
                                        self.pending_approve_plan = Some(issue_num);
                                    }
                                }
                                _ if !self.paused
                                    && is_operator
                                    && (self.awaiting_wayfinder_reply
                                        || sig
                                            .wayfinder_mode
                                            .is_some_and(|m| m.is_interactive_hitl())) =>
                                {
                                    let wf_mode = sig
                                        .wayfinder_mode
                                        .or(self.wayfinder_mode)
                                        .unwrap_or(WayfinderTicketMode::Map);
                                    self.wayfinder_mode = Some(wf_mode);

                                    let expected_rev = self.prompt_rev;
                                    let expected_sha =
                                        self.issue_body_sha256.as_deref().unwrap_or("");
                                    let issue_num =
                                        self.resolve_issue_number(sig.issue_number).unwrap_or(0);

                                    let marker_check = parse_wayfinder_turn_marker(comment_body)
                                        .or_else(|| parse_clarification_marker(comment_body));
                                    let mismatch_reason: Option<(Option<u32>, String)> =
                                        if let Some((obs_rev, obs_sha)) = marker_check {
                                            if obs_rev != expected_rev {
                                                Some((
                                                    Some(obs_rev),
                                                    format!(
                                                        "stale prompt_rev (expected {expected_rev}, got {obs_rev})"
                                                    ),
                                                ))
                                            } else if !expected_sha.is_empty()
                                                && obs_sha != expected_sha
                                            {
                                                Some((
                                                    Some(obs_rev),
                                                    "issue_body_sha256 mismatch in Wayfinder prompt token"
                                                        .into(),
                                                ))
                                            } else {
                                                None
                                            }
                                        } else if self.awaiting_wayfinder_reply
                                            && let Some(sig_sha) = &sig.issue_body_sha256
                                            && !expected_sha.is_empty()
                                            && sig_sha != expected_sha
                                        {
                                            Some((
                                                None,
                                                "issue_body_sha256 changed before Wayfinder reply was processed"
                                                    .into(),
                                            ))
                                        } else {
                                            None
                                        };

                                    if let Some((obs_rev, reason)) = mismatch_reason {
                                        self.pending_rejected_clarification =
                                            Some(RejectedClarificationNotice {
                                                issue_number: issue_num,
                                                expected_prompt_rev: expected_rev,
                                                observed_prompt_rev: obs_rev,
                                                reason,
                                            });
                                    } else if !running_coding && issue_num > 0 {
                                        self.awaiting_wayfinder_reply = false;
                                        self.halted = false;
                                        self.last_halted_wayfinder = None;
                                        if self.issue_body_sha256.is_none()
                                            && let Some(sha) = &sig.issue_body_sha256
                                        {
                                            self.issue_body_sha256 = Some(sha.clone());
                                        }
                                        self.pending_wayfinder = Some(PendingWayfinder {
                                            issue_number: issue_num,
                                            mode: wf_mode,
                                        });
                                    }
                                }
                                _ if !self.paused && self.awaiting_clarification && is_operator => {
                                    let expected_rev = self.prompt_rev;
                                    let expected_sha =
                                        self.issue_body_sha256.as_deref().unwrap_or("");
                                    let issue_num =
                                        self.resolve_issue_number(sig.issue_number).unwrap_or(0);

                                    let marker_check = parse_clarification_marker(comment_body);
                                    let mismatch_reason: Option<(Option<u32>, String)> =
                                        if let Some((obs_rev, obs_sha)) = marker_check {
                                            if obs_rev != expected_rev {
                                                Some((
                                                    Some(obs_rev),
                                                    format!(
                                                        "stale prompt_rev (expected {expected_rev}, got {obs_rev})"
                                                    ),
                                                ))
                                            } else if !expected_sha.is_empty()
                                                && obs_sha != expected_sha
                                            {
                                                Some((
                                                    Some(obs_rev),
                                                    "issue_body_sha256 mismatch in clarification marker"
                                                        .into(),
                                                ))
                                            } else {
                                                None
                                            }
                                        } else if let Some(sig_sha) = &sig.issue_body_sha256
                                            && !expected_sha.is_empty()
                                            && sig_sha != expected_sha
                                        {
                                            Some((
                                                None,
                                                "issue_body_sha256 changed before reply was processed"
                                                    .into(),
                                            ))
                                        } else {
                                            None
                                        };

                                    if let Some((obs_rev, reason)) = mismatch_reason {
                                        self.pending_rejected_clarification =
                                            Some(RejectedClarificationNotice {
                                                issue_number: issue_num,
                                                expected_prompt_rev: expected_rev,
                                                observed_prompt_rev: obs_rev,
                                                reason,
                                            });
                                    } else if issue_num > 0 {
                                        self.awaiting_clarification = false;
                                        self.halted = false;
                                        self.pending_clarification_resumed = Some(issue_num);
                                        if rework_enabled && let Some(pr_num) = self.last_pr_number
                                        {
                                            self.pending_rework = Some(PendingRework {
                                                pr_number: pr_num,
                                                issue_number: Some(issue_num),
                                                trigger: ReworkTriggerSpec::OperatorSlashRework {
                                                    instructions: Some(comment_body.to_string()),
                                                    active_blocking_findings: self
                                                        .last_review_findings
                                                        .clone(),
                                                },
                                                attempt_in_epoch: self.rework_attempts_in_epoch,
                                                max_attempts_in_epoch:
                                                    MAX_REWORK_ATTEMPTS_PER_EPOCH,
                                                allow_force_with_lease_rebase: false,
                                                rework_mode:
                                                    tsf_policy::rework::ReworkMode::Incremental,
                                            });
                                        } else {
                                            self.pending_implement = Some(issue_num);
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    "issue_comment" if action == "edited" && companion.is_none() => {
                        let sender = sig.sender.as_deref().unwrap_or("");
                        let is_operator = !sender.is_empty()
                            && sender.eq_ignore_ascii_case(&self.operator_login);
                        let is_bot = sig.by_human == Some(false) || sender.ends_with("[bot]");
                        let comment_body = sig.comment_body.as_deref().unwrap_or("");
                        if let Some(ready) = sig.has_tsf_ready_label {
                            self.has_tsf_ready_label = ready;
                        }
                        if !self.paused
                            && is_operator
                            && !is_bot
                            && !is_bot_status_comment(comment_body)
                            && let Some(new_c_sha) = &sig.contract_sha256
                            && self.contract_sha256.as_deref() != Some(new_c_sha.as_str())
                        {
                            let was_awaiting = self.awaiting_clarification;
                            self.reset_epoch_with_effects(rework_enabled || explore_enabled);
                            self.contract_sha256 = Some(new_c_sha.clone());
                            self.verification_contract = None;
                            if let Some(b_sha) = &sig.issue_body_sha256 {
                                self.issue_body_sha256 = Some(b_sha.clone());
                            }
                            self.awaiting_clarification = false;
                            if running_explore {
                                cancel_active = true;
                            }
                            if let Some(issue_num) = self.resolve_issue_number(sig.issue_number) {
                                if was_awaiting {
                                    self.pending_clarification_resumed = Some(issue_num);
                                }
                                if rework_enabled && let Some(pr_num) = self.last_pr_number {
                                    if cancel_non_coding(active_run) {
                                        cancel_active = true;
                                    }
                                    self.clear_pending_verification_for_edit_rework(
                                        companion_downstream_queues,
                                    );
                                    self.pending_rework = Some(PendingRework {
                                        pr_number: pr_num,
                                        issue_number: Some(issue_num),
                                        trigger: ReworkTriggerSpec::OperatorSlashRework {
                                            instructions: Some(
                                                "Verification contract updated by operator.".into(),
                                            ),
                                            active_blocking_findings: self
                                                .last_review_findings
                                                .clone(),
                                        },
                                        attempt_in_epoch: self.rework_attempts_in_epoch,
                                        max_attempts_in_epoch: MAX_REWORK_ATTEMPTS_PER_EPOCH,
                                        allow_force_with_lease_rebase: false,
                                        rework_mode: tsf_policy::rework::ReworkMode::Incremental,
                                    });
                                } else if (self.has_tsf_ready_label
                                    || sig.has_tsf_ready_label == Some(true)
                                    || was_awaiting)
                                    && implement_enabled
                                    && !running_coding
                                {
                                    self.pending_implement = Some(issue_num);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            } else if checks_enabled && sig.event_type == "issue_comment" && action == "created" {
                // Standalone `PrReview` (and check-only) `/tsf` slash commands.
                let sender = sig.sender.as_deref().unwrap_or("");
                let is_operator =
                    !sender.is_empty() && sender.eq_ignore_ascii_case(&self.operator_login);
                let is_bot = sig.by_human == Some(false) || sender.ends_with("[bot]");
                let comment_body = sig.comment_body.as_deref().unwrap_or("");
                if !is_bot && is_operator && !is_bot_status_comment(comment_body) {
                    match parse_slash_command(comment_body) {
                        Ok(SlashCommand::Pause) => {
                            self.paused = true;
                            self.phase_label = "paused_by_operator".into();
                            self.stall_deadline_ms = None;
                            self.clear_pending_verification_for_pause();
                            self.pending_rework = None;
                            self.pending_pr_rework = None;
                            if cancel_non_coding(active_run) {
                                cancel_active = true;
                            }
                            if (implement_enabled || rework_enabled)
                                && let Some(pr_num) = self.resolve_pr_number(sig.pr_number)
                            {
                                self.pending_lifecycle_effects.push(
                                    PendingLifecycleEffect::OperatorPaused {
                                        issue_number: pr_num,
                                        pr_number: Some(pr_num),
                                    },
                                );
                            }
                        }
                        Ok(SlashCommand::Retry) => {
                            self.reset_epoch_with_effects(rework_enabled);
                            if let Some(sha) = self.active_head_sha.clone() {
                                self.pending_check = Some(PendingCheck {
                                    head_sha: sha,
                                    base_sha: self.last_base_sha.clone(),
                                    pr_number: self.resolve_pr_number(sig.pr_number),
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                    refresh_verification_contract: true,
                                });
                            }
                        }
                        Ok(SlashCommand::Rework { instructions }) => {
                            let rework_req = self.resolve_pr_number(sig.pr_number).map(|pr_num| {
                                self.build_operator_slash_rework(pr_num, None, instructions)
                            });
                            self.reset_epoch_with_effects(rework_enabled);
                            if (implement_enabled || rework_enabled)
                                && self.kind == Some(WorkItemKind::PrReview)
                                && let Some(rw) = rework_req
                            {
                                if cancel_non_coding(active_run) {
                                    cancel_active = true;
                                }
                                self.clear_pending_verification_for_rework(
                                    companion_downstream_queues,
                                );
                                self.pending_rework = Some(rw);
                            } else if let Some(sha) = self.active_head_sha.clone() {
                                self.pending_check = Some(PendingCheck {
                                    head_sha: sha,
                                    base_sha: self.last_base_sha.clone(),
                                    pr_number: self.resolve_pr_number(sig.pr_number),
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                    refresh_verification_contract: false,
                                });
                            }
                        }
                        Ok(SlashCommand::Review) if implement_enabled || rework_enabled => {
                            if let (Some(pr_num), Some(sha)) = (
                                self.resolve_pr_number(sig.pr_number),
                                self.active_head_sha.clone(),
                            ) {
                                self.pending_review = Some(PendingReview {
                                    pr_number: pr_num,
                                    head_sha: sha,
                                    base_sha: self.last_base_sha.clone(),
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                    force: true,
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                });
                            }
                        }
                        Ok(SlashCommand::SkipReview { reason })
                            if implement_enabled || rework_enabled =>
                        {
                            if let (Some(pr_num), Some(sha)) = (
                                self.resolve_pr_number(sig.pr_number),
                                self.active_head_sha.clone(),
                            ) {
                                if self.skip_review_allowed() {
                                    self.pending_review = None;
                                    if self.quota_resume_review.take().is_some() {
                                        self.quota_resume_at_ms = None;
                                    }
                                    if matches!(active_run, ActiveChildRun::Review { .. }) {
                                        cancel_active = true;
                                    }
                                }
                                self.pending_skip_review = Some(PendingSkipReview {
                                    pr_number: pr_num,
                                    head_sha: sha,
                                    base_sha: self.last_base_sha.clone(),
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                    reason,
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                });
                            }
                        }
                        Ok(SlashCommand::Verify) if implement_enabled || rework_enabled => {
                            if let (Some(pr_num), Some(sha)) = (
                                self.resolve_pr_number(sig.pr_number),
                                self.active_head_sha.clone(),
                            ) {
                                self.pending_adversarial = Some(PendingAdversarial {
                                    pr_number: pr_num,
                                    head_sha: sha,
                                    base_sha: self.last_base_sha.clone(),
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                    force: true,
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                });
                            }
                        }
                        Ok(SlashCommand::SkipVerify { reason })
                            if implement_enabled || rework_enabled =>
                        {
                            if let (Some(pr_num), Some(sha)) = (
                                self.resolve_pr_number(sig.pr_number),
                                self.active_head_sha.clone(),
                            ) {
                                self.pending_skip_verify = Some(PendingSkipVerify {
                                    pr_number: pr_num,
                                    head_sha: sha,
                                    base_sha: self.last_base_sha.clone(),
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                    reason,
                                    actor: sender.to_string(),
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }

            if !checks_enabled || self.paused {
                continue;
            }

            if let Some((comp_host, comp_owner, comp_repo)) = companion {
                let comp_key =
                    self.resolve_companion_state_key(comp_host.as_deref(), &comp_owner, &comp_repo);
                match sig.event_type.as_str() {
                    "pull_request" if matches!(action, "opened" | "synchronize" | "reopened") => {
                        if let Some(new_sha) = sig.head_sha {
                            let is_auto_echo = self
                                .companion_repos
                                .get(&comp_key)
                                .and_then(|c| c.last_auto_checked_sha.as_deref())
                                == Some(new_sha.as_str());
                            if is_auto_echo {
                                continue;
                            }
                            let (had_prior_sha, sha_changed, base_sha, pr_num, resolved_host) = {
                                let entry =
                                    self.companion_repos.entry(comp_key).or_insert_with(|| {
                                        CompanionWorkItemState {
                                            owner: comp_owner.clone(),
                                            repo: comp_repo.clone(),
                                            git_host: comp_host.clone(),
                                            pr_is_draft: true,
                                            ..Default::default()
                                        }
                                    });
                                if entry.git_host.is_none() && comp_host.is_some() {
                                    entry.git_host = comp_host.clone();
                                }
                                let had_prior = entry.active_head_sha.is_some();
                                let changed =
                                    entry.active_head_sha.as_deref() != Some(new_sha.as_str());
                                entry.active_head_sha = Some(new_sha.clone());
                                if let Some(b) = &sig.base_sha {
                                    entry.base_sha = Some(b.clone());
                                }
                                if let Some(pr) = sig.pr_number {
                                    entry.pr_number = Some(pr);
                                }
                                (
                                    had_prior,
                                    changed,
                                    entry.base_sha.clone(),
                                    entry.pr_number,
                                    comp_host.clone().or_else(|| entry.git_host.clone()),
                                )
                            };
                            if had_prior_sha && sha_changed && sig.by_human.unwrap_or(true) {
                                self.reset_epoch_with_effects(rework_enabled);
                            }
                            if cancel_if_superseded(
                                self,
                                active_run,
                                resolved_host.as_deref(),
                                &comp_owner,
                                &comp_repo,
                                &new_sha,
                                provider_qualified_cancel,
                            ) {
                                cancel_active = true;
                            }
                            self.enqueue_companion_check(PendingCheck {
                                head_sha: new_sha,
                                base_sha,
                                pr_number: pr_num,
                                issue_number: self.resolve_issue_number(sig.issue_number),
                                target_owner: Some(comp_owner),
                                target_repo: Some(comp_repo),
                                target_git_host: resolved_host,
                                refresh_verification_contract: false,
                            });
                        }
                    }
                    "check_run" | "check_suite" if action == "completed" => {
                    if let Some(gate) = self.pending_external_ci_gate.as_mut() {
                        let sha_matches = sig
                            .head_sha
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .is_none_or(|sha| sha == gate.head_sha);
                        if sha_matches {
                            gate.next_poll_at_ms = 0;
                        }
                    }
                }

                "check_run" | "check_suite" if action == "rerequested" => {
                        let (target_sha, base_sha, pr_num, resolved_host) = {
                            let existing = self.companion_repos.get(&comp_key);
                            (
                                sig.head_sha
                                    .or_else(|| existing.and_then(|c| c.active_head_sha.clone())),
                                sig.base_sha
                                    .or_else(|| existing.and_then(|c| c.base_sha.clone())),
                                sig.pr_number.or_else(|| existing.and_then(|c| c.pr_number)),
                                comp_host.clone().or_else(|| {
                                    existing.and_then(|c| c.git_host.clone())
                                }),
                            )
                        };
                        if let Some(sha) = target_sha {
                            if let Some(entry) = self.companion_repos.get_mut(&comp_key) {
                                entry.active_head_sha = Some(sha.clone());
                                if entry.git_host.is_none() && resolved_host.is_some() {
                                    entry.git_host = resolved_host.clone();
                                }
                            }
                            self.consecutive_runner_faults = 0;
                            self.halted = false;
                            if cancel_if_superseded(
                                self,
                                active_run,
                                resolved_host.as_deref(),
                                &comp_owner,
                                &comp_repo,
                                &sha,
                                provider_qualified_cancel,
                            ) {
                                cancel_active = true;
                            }
                            if implement_enabled
                                && sig.check_name.as_deref() == Some(AUTOMATED_REVIEW_CHECK_NAME)
                                && let Some(pr) = pr_num
                            {
                                self.enqueue_pending_review(
                                    PendingReview {
                                        pr_number: pr,
                                        head_sha: sha,
                                        base_sha,
                                        issue_number: self.resolve_issue_number(sig.issue_number),
                                        force: true,
                                        target_owner: Some(comp_owner),
                                        target_repo: Some(comp_repo),
                                        target_git_host: resolved_host,
                                    },
                                    companion_downstream_queues,
                                );
                            } else if implement_enabled
                                && sig.check_name.as_deref() == Some(ADVERSARIAL_VERIFY_CHECK_NAME)
                                && let Some(pr) = pr_num
                            {
                                self.enqueue_pending_adversarial(
                                    PendingAdversarial {
                                        pr_number: pr,
                                        head_sha: sha,
                                        base_sha,
                                        issue_number: self.resolve_issue_number(sig.issue_number),
                                        force: true,
                                        target_owner: Some(comp_owner),
                                        target_repo: Some(comp_repo),
                                        target_git_host: resolved_host,
                                    },
                                    companion_downstream_queues,
                                );
                            } else {
                                self.enqueue_companion_check(PendingCheck {
                                    head_sha: sha,
                                    base_sha,
                                    pr_number: pr_num,
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                    target_owner: Some(comp_owner),
                                    target_repo: Some(comp_repo),
                                    target_git_host: resolved_host,
                                    refresh_verification_contract: false,
                                });
                            }
                        }
                    }
                    _ => {}
                }
                continue;
            }

            let primary_owner = self.primary_owner.clone();
            let primary_repo = self.primary_repo.clone();
            match sig.event_type.as_str() {
                "pull_request" if matches!(action, "opened" | "synchronize" | "reopened") => {
                    if let Some(new_sha) = sig.head_sha.clone() {
                        let is_auto_echo = matches!(action, "opened" | "synchronize")
                            && self.last_auto_checked_sha.as_deref() == Some(new_sha.as_str());

                        // Pre-merge base-branch conflict (`mergeable == Some(false)`): capped at
                        // `1` automated conflict-resolution `Rework` Run per epoch (`#33` AC 1).
                        if sig.mergeable == Some(false)
                            && rework_enabled
                            && self.kind.is_some_and(WorkItemKind::is_ticket_workitem)
                        {
                            let had_prior_sha = self.active_head_sha.is_some();
                            let sha_changed =
                                self.active_head_sha.as_deref() != Some(new_sha.as_str());
                            if had_prior_sha
                                && sha_changed
                                && !is_auto_echo
                                && sig.by_human.unwrap_or(true)
                            {
                                self.reset_epoch_with_effects(true);
                            }
                            self.active_head_sha = Some(new_sha);
                            if cancel_non_coding(active_run) {
                                cancel_active = true;
                            }
                            self.clear_pending_verification_for_rework(companion_downstream_queues);

                            if let Some(pr_num) = self.resolve_pr_number(sig.pr_number) {
                                let issue_num = self.resolve_issue_number(sig.issue_number);
                                self.try_wake_conflict_rework_with_budget(
                                    pr_num,
                                    issue_num,
                                    rework_budget_v2,
                                );
                            }
                            continue;
                        }

                        if is_auto_echo {
                            continue;
                        }
                        let had_prior_sha = self.active_head_sha.is_some();
                        let sha_changed = self.active_head_sha.as_deref() != Some(new_sha.as_str());
                        if had_prior_sha && sha_changed && sig.by_human.unwrap_or(true) {
                            self.reset_epoch_with_effects(rework_enabled);
                        }
                        self.active_head_sha = Some(new_sha.clone());
                        if sha_changed {
                            self.pending_adversarial = None;
                            self.pending_adversarial_stage2 = None;
                            self.pending_automerge = None;
                            self.pending_external_ci_gate = None;
                            self.pending_review = None;
                            self.pending_rework = None;
                        }
                        if cancel_if_superseded(
                            self,
                            active_run,
                            None,
                            &primary_owner,
                            &primary_repo,
                            &new_sha,
                            provider_qualified_cancel,
                        )
                        {
                            cancel_active = true;
                        }
                        self.pending_check = Some(PendingCheck {
                            head_sha: new_sha,
                            base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                            pr_number: sig.pr_number.or(self.last_pr_number),
                            issue_number: sig.issue_number.or(self.last_issue_number),
                            target_owner: None,
                            target_repo: None,
                            target_git_host: None,
                            refresh_verification_contract: false,
                        });
                    }
                }

                "pull_request" if action == "ready_for_review" => {
                    self.pr_is_draft = false;
                    if implement_enabled && self.kind == Some(WorkItemKind::PrReview) {
                        let target_sha = sig
                            .head_sha
                            .clone()
                            .or_else(|| self.active_head_sha.clone());
                        if let (Some(pr_num), Some(sha)) =
                            (self.resolve_pr_number(sig.pr_number), target_sha)
                        {
                            let sha_changed = self.active_head_sha.as_deref() != Some(sha.as_str());
                            self.active_head_sha = Some(sha.clone());
                            if sha_changed
                                || self.last_check_conclusion != Some(CheckRunConclusion::Success)
                            {
                                self.pending_check = Some(PendingCheck {
                                    head_sha: sha,
                                    base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                                    pr_number: Some(pr_num),
                                    issue_number: None,
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                    refresh_verification_contract: false,
                                });
                            } else if !self.reviewed_keys.contains(&scoped_review_idempotency_key(
                                None,
                                None,
                                &primary_owner,
                                &primary_repo,
                                pr_num,
                                &sha,
                            )) {
                                self.pending_review = Some(PendingReview {
                                    pr_number: pr_num,
                                    head_sha: sha,
                                    base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                                    issue_number: None,
                                    force: false,
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                });
                            }
                        }
                    }
                }

                "pull_request" if action == "converted_to_draft" => {
                    self.pr_is_draft = true;
                }

                "pull_request"
                    if action == "labeled" && sig.label.as_deref() == Some("tsf:review") =>
                {
                    self.has_tsf_review_label = true;
                    if implement_enabled {
                        let target_sha = sig
                            .head_sha
                            .clone()
                            .or_else(|| self.active_head_sha.clone());
                        if let (Some(pr_num), Some(sha)) =
                            (self.resolve_pr_number(sig.pr_number), target_sha)
                        {
                            let sha_changed = self.active_head_sha.as_deref() != Some(sha.as_str());
                            self.active_head_sha = Some(sha.clone());
                            if sha_changed
                                || self.last_check_conclusion != Some(CheckRunConclusion::Success)
                            {
                                self.pending_check = Some(PendingCheck {
                                    head_sha: sha,
                                    base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                                    pr_number: Some(pr_num),
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                    refresh_verification_contract: false,
                                });
                            } else if !self.reviewed_keys.contains(&scoped_review_idempotency_key(
                                None,
                                None,
                                &primary_owner,
                                &primary_repo,
                                pr_num,
                                &sha,
                            )) {
                                self.pending_review = Some(PendingReview {
                                    pr_number: pr_num,
                                    head_sha: sha,
                                    base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                    force: false,
                                    target_owner: None,
                                    target_repo: None,
                                    target_git_host: None,
                                });
                            }
                        }
                    }
                }

                "check_run" | "check_suite" if action == "completed" => {
                    if let Some(gate) = self.pending_external_ci_gate.as_mut() {
                        let sha_matches = sig
                            .head_sha
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .is_none_or(|sha| sha == gate.head_sha);
                        if sha_matches {
                            gate.next_poll_at_ms = 0;
                        }
                    }
                }

                "check_run" | "check_suite" if action == "rerequested" => {
                    let target_sha = sig
                        .head_sha
                        .clone()
                        .or_else(|| self.active_head_sha.clone());
                    if let Some(sha) = target_sha {
                        self.active_head_sha = Some(sha.clone());
                        self.consecutive_runner_faults = 0;
                        self.halted = false;
                        if cancel_if_superseded(
                            self,
                            active_run,
                            None,
                            &primary_owner,
                            &primary_repo,
                            &sha,
                            provider_qualified_cancel,
                        ) {
                            cancel_active = true;
                        }
                        if implement_enabled
                            && sig.check_name.as_deref() == Some(AUTOMATED_REVIEW_CHECK_NAME)
                            && let Some(pr_num) = self.resolve_pr_number(sig.pr_number)
                        {
                            self.pending_review = Some(PendingReview {
                                pr_number: pr_num,
                                head_sha: sha,
                                base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                                issue_number: self.resolve_issue_number(sig.issue_number),
                                force: true,
                                target_owner: None,
                                target_repo: None,
                                target_git_host: None,
                            });
                        } else if implement_enabled
                            && sig.check_name.as_deref() == Some(ADVERSARIAL_VERIFY_CHECK_NAME)
                            && let Some(pr_num) = self.resolve_pr_number(sig.pr_number)
                        {
                            self.pending_adversarial = Some(PendingAdversarial {
                                pr_number: pr_num,
                                head_sha: sha,
                                base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                                issue_number: self.resolve_issue_number(sig.issue_number),
                                force: true,
                                target_owner: None,
                                target_repo: None,
                                target_git_host: None,
                            });
                        } else {
                            self.pending_check = Some(PendingCheck {
                                head_sha: sha,
                                base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                                pr_number: sig.pr_number.or(self.last_pr_number),
                                issue_number: sig.issue_number.or(self.last_issue_number),
                                target_owner: None,
                                target_repo: None,
                                target_git_host: None,
                                refresh_verification_contract: false,
                            });
                        }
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

pub(crate) fn parse_issue_number_from_workitem_id(workitem_id: &str) -> Option<u64> {
    workitem_id
        .rsplit_once("/issue/")
        .and_then(|(_, num)| num.parse::<u64>().ok())
        .filter(|n| *n > 0)
}

pub(crate) fn parse_pr_number_from_workitem_id(workitem_id: &str) -> Option<u64> {
    workitem_id
        .rsplit_once("/pr/")
        .and_then(|(_, num)| num.parse::<u64>().ok())
        .filter(|n| *n > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_epoch_with_effects_clears_labels_on_both_issue_and_linked_pr() {
        let mut st = WorkItemWorkflow {
            workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue/802".into(),
            last_issue_number: Some(802),
            last_pr_number: Some(846),
            halted: true,
            paused: true,
            ..WorkItemWorkflow::default()
        };

        st.reset_epoch_with_effects(true);

        assert!(!st.halted);
        assert!(!st.paused);
        assert_eq!(st.pending_lifecycle_effects.len(), 1);
        match &st.pending_lifecycle_effects[0] {
            PendingLifecycleEffect::ClearLabels {
                issue_number,
                pr_number,
                labels,
                status_message,
            } => {
                assert_eq!(*issue_number, 802);
                assert_eq!(*pr_number, Some(846));
                assert!(labels.iter().any(|l| l == "needs-human"));
                assert!(labels.iter().any(|l| l == "tsf:fault"));
                assert!(labels.iter().any(|l| l == "tsf:paused"));
                assert!(labels.iter().any(|l| l == "tsf:paused-ops"));
                assert!(labels.iter().any(|l| l == "tsf:paused-quota"));
                assert_eq!(*status_message, None);
            }
            other => panic!("expected ClearLabels, got {other:?}"),
        }
    }

    #[test]
    fn reset_epoch_with_effects_omits_duplicate_pr_number_for_standalone_pr() {
        let mut st = WorkItemWorkflow {
            workitem_id: "workitem/mikeacjones/temporal-sdk-zig/pr/900".into(),
            last_pr_number: Some(900),
            halted: true,
            ..WorkItemWorkflow::default()
        };

        st.reset_epoch_with_effects(true);

        assert_eq!(st.pending_lifecycle_effects.len(), 1);
        assert!(matches!(
            &st.pending_lifecycle_effects[0],
            PendingLifecycleEffect::ClearLabels {
                issue_number: 900,
                pr_number: None,
                ..
            }
        ));
    }

    #[test]
    fn rework_budget_v2_polish_rework_does_not_consume_defect_rework_cap() {
        let mut wf = WorkItemWorkflow {
            workitem_id: "workitem/mikeacjones/temporal-sdk-blood/issue/14".into(),
            kind: Some(WorkItemKind::Delivery),
            last_issue_number: Some(14),
            last_pr_number: Some(26),
            autonomy_mode: Some(AutonomyMode::AutonomousSquash),
            ..WorkItemWorkflow::default()
        };

        let sample_polish = vec![ReviewFinding {
            path: "src/lib.blood".into(),
            start_line: 42,
            end_line: 42,
            repo: "temporal-sdk-blood".into(),
            message: "Optional style polish from judgement-call arbiter".into(),
            suggestion: None,
        }];

        // Up to MAX_POLISH_REWORK_ATTEMPTS_PER_EPOCH (2) optional polish reworks succeed
        // without ever incrementing `rework_attempts_in_epoch`.
        for expected_polish in 1..=MAX_POLISH_REWORK_ATTEMPTS_PER_EPOCH {
            assert!(wf.try_wake_polish_rework(sample_polish.clone()));
            assert_eq!(wf.polish_rework_attempts_in_epoch, expected_polish);
            assert_eq!(
                wf.rework_attempts_in_epoch, 0,
                "optional arbiter polish must never consume defect rework budget"
            );
            assert!(!wf.halted);
            let prw = wf.pending_rework.take().expect("polish rework queued");
            assert_eq!(prw.attempt_in_epoch, expected_polish);
            assert_eq!(prw.max_attempts_in_epoch, MAX_POLISH_REWORK_ATTEMPTS_PER_EPOCH);
        }

        // Third polish request is cleanly capped without halting or charging defect budget.
        assert!(!wf.try_wake_polish_rework(sample_polish));
        assert!(!wf.halted);
        assert_eq!(wf.rework_attempts_in_epoch, 0);
        assert_eq!(
            wf.polish_rework_attempts_in_epoch,
            MAX_POLISH_REWORK_ATTEMPTS_PER_EPOCH
        );

        // Full 6-slot autonomous defect rework budget remains completely intact under v2!
        let mk_defect = || ReworkTriggerSpec::AdversarialFailed {
            stage: "stage2_cross_family_probe".into(),
            summary: "real defect".into(),
            failure_reasons: vec!["wire bug".into()],
            excerpt: "failed".into(),
            concurrent_review_findings: vec![],
        };
        for expected_attempt in 1..=MAX_AUTONOMOUS_REWORK_ATTEMPTS_PER_EPOCH_V2 {
            wf.try_wake_automated_rework_v2(
                FaultCode::AdversarialFailed,
                mk_defect(),
                false,
                true,
                true,
            );
            assert!(!wf.halted, "attempt {expected_attempt}/6 must not halt");
            let prw = wf.pending_rework.take().expect("defect rework queued");
            assert_eq!(prw.attempt_in_epoch, expected_attempt);
            assert_eq!(
                prw.max_attempts_in_epoch,
                MAX_AUTONOMOUS_REWORK_ATTEMPTS_PER_EPOCH_V2
            );
        }
        assert_eq!(
            wf.rework_attempts_in_epoch,
            MAX_AUTONOMOUS_REWORK_ATTEMPTS_PER_EPOCH_V2
        );

        // 7th defect rework halts cleanly on PolicyStop:ReworkCapReached (6/6).
        wf.try_wake_automated_rework_v2(
            FaultCode::AdversarialFailed,
            mk_defect(),
            false,
            true,
            true,
        );
        assert!(wf.halted);
        assert_eq!(wf.last_fault_code, Some(FaultCode::ReworkCapReached));

        // Epoch reset clears both defect and polish rework counters.
        wf.reset_epoch();
        assert_eq!(wf.rework_attempts_in_epoch, 0);
        assert_eq!(wf.polish_rework_attempts_in_epoch, 0);
        assert_eq!(wf.conflict_rework_attempts_in_epoch, 0);
        assert!(!wf.halted);
    }

    #[test]
    fn rework_budget_v2_conflict_rework_not_blocked_by_high_defect_rework_count() {
        let mut wf = WorkItemWorkflow {
            workitem_id: "workitem/mikeacjones/temporal-sdk-blood/issue/14".into(),
            kind: Some(WorkItemKind::Delivery),
            last_issue_number: Some(14),
            last_pr_number: Some(26),
            autonomy_mode: Some(AutonomyMode::AutonomousSquash),
            rework_attempts_in_epoch: 4,
            conflict_rework_attempts_in_epoch: 0,
            ..WorkItemWorkflow::default()
        };

        // Unpatched replay path keeps exact legacy behavior (blocked when defect count >= 3).
        wf.try_wake_conflict_rework_with_budget(26, Some(14), false);
        assert!(
            wf.halted,
            "unpatched conflict rework must preserve legacy defect-cap check for replay"
        );
        assert_eq!(wf.last_fault_code, Some(FaultCode::ReworkCapReached));
        assert_eq!(wf.conflict_rework_attempts_in_epoch, 0);

        // Patched `rework-budget-v2` path allows conflict/rebase rework even when defect count is high.
        wf.halted = false;
        wf.last_fault_code = None;
        wf.pending_lifecycle_effects.clear();
        wf.try_wake_conflict_rework_with_budget(26, Some(14), true);
        assert!(
            !wf.halted,
            "rework-budget-v2 conflict rework must NOT be blocked by rework_attempts_in_epoch"
        );
        assert_eq!(wf.conflict_rework_attempts_in_epoch, 1);
        assert_eq!(wf.rework_attempts_in_epoch, 4);
        assert!(matches!(
            wf.pending_rework.as_ref().map(|p| &p.trigger),
            Some(ReworkTriggerSpec::BaseMergeConflict {
                rebase_allowed: true
            })
        ));

        // Second conflict rework in the same epoch still obeys `MAX_CONFLICT_REWORK_PER_EPOCH`.
        wf.pending_rework = None;
        wf.try_wake_conflict_rework_with_budget(26, Some(14), true);
        assert!(wf.halted);
        assert_eq!(wf.last_fault_code, Some(FaultCode::ReworkCapReached));
    }

    #[test]
    fn rework_budget_v2_mailbox_conflict_signal_succeeds_at_high_defect_count() {
        let mut wf = WorkItemWorkflow {
            workitem_id: "workitem/mikeacjones/temporal-sdk-blood/issue/14".into(),
            primary_owner: "mikeacjones".into(),
            primary_repo: "temporal-sdk-blood".into(),
            kind: Some(WorkItemKind::Delivery),
            last_issue_number: Some(14),
            last_pr_number: Some(26),
            active_head_sha: Some("sha-same".into()),
            autonomy_mode: Some(AutonomyMode::AutonomousSquash),
            rework_attempts_in_epoch: 5,
            conflict_rework_attempts_in_epoch: 0,
            ..WorkItemWorkflow::default()
        };

        assert!(!wf.mailbox_has_conflict_rework_signal(true));
        wf.mailbox.push(WorkItemSignal {
            delivery_id: "d-conflict".into(),
            event_type: "pull_request".into(),
            action: Some("synchronize".into()),
            pr_number: Some(26),
            issue_number: Some(14),
            head_sha: Some("sha-same".into()),
            mergeable: Some(false),
            by_human: Some(false),
            ..Default::default()
        });
        assert!(wf.mailbox_has_conflict_rework_signal(true));

        let _ = wf.process_mailbox_with_rework_opts_v3(
            true,
            true,
            true,
            ActiveChildRun::None,
            true,
            true,
            false,
            true,
        );
        assert!(!wf.halted);
        assert_eq!(wf.conflict_rework_attempts_in_epoch, 1);
        assert_eq!(wf.rework_attempts_in_epoch, 5);
        assert!(matches!(
            wf.pending_rework.as_ref().map(|p| &p.trigger),
            Some(ReworkTriggerSpec::BaseMergeConflict {
                rebase_allowed: true
            })
        ));
    }

    #[test]
    fn rework_budget_v2_unpatched_cap_and_carry_over_serialization_preserve_replay() {
        let wf = WorkItemWorkflow {
            autonomy_mode: Some(AutonomyMode::AutonomousSquash),
            ..WorkItemWorkflow::default()
        };
        assert_eq!(wf.effective_defect_rework_cap(false, false), 3);
        assert_eq!(wf.effective_defect_rework_cap(true, false), 4);
        assert_eq!(wf.effective_defect_rework_cap(true, true), 6);

        let conv = temporalio_common::data_converters::PayloadConverter::serde_json();
        let carried = super::super::WorkItemCarryOverState::default();
        let raw = temporalio_common::data_converters::RawValue::from_value(&carried, &conv);
        let json = String::from_utf8(raw.payloads[0].data.clone()).expect("utf8 json");
        assert!(
            !json.contains("polish_rework_attempts_in_epoch"),
            "zero polish_rework_attempts_in_epoch must be omitted for replay wire stability"
        );
        let mut legacy_payload = raw.payloads[0].clone();
        legacy_payload.data = b"{}".to_vec();
        let decoded: super::super::WorkItemCarryOverState =
            temporalio_common::data_converters::RawValue::new(vec![legacy_payload]).to_value(&conv);
        assert_eq!(decoded.polish_rework_attempts_in_epoch, 0);
    }
}
