//! Mailbox signal routing, slash-command handling, reverse-dependency wakeups,
//! base-conflict caps, and rework-epoch resets for [`WorkItemWorkflow`] (`#33`, Spec §2.1, §2.3).

use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::implement::{is_bot_status_comment, parse_clarification_marker};
use tsf_policy::review::{AUTOMATED_REVIEW_CHECK_NAME, review_idempotency_key};
use tsf_policy::workitem::{
    BlockerCloseReason, SlashCommand, WorkItemKind, parse_slash_command,
};

use crate::activities::ReworkTriggerSpec;

use super::{
    MAX_CONFLICT_REWORK_PER_EPOCH, MAX_REWORK_ATTEMPTS_PER_EPOCH, PendingCheck,
    PendingLifecycleEffect, PendingPrRework, PendingReview, PendingRework, PendingSkipReview,
    RejectedClarificationNotice, WorkItemWorkflow,
};

impl WorkItemWorkflow {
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

    /// Start a fresh rework epoch per Spec §2.3: increment `epoch_id`, reset
    /// `rework_attempts_in_epoch`, `conflict_rework_attempts_in_epoch`, and
    /// `consecutive_runner_faults` to `0`, clear `seen_signatures_in_epoch`,
    /// unpause, and unhalt the Work item.
    pub(crate) fn reset_epoch(&mut self) {
        self.epoch_id = self.epoch_id.saturating_add(1);
        self.rework_attempts_in_epoch = 0;
        self.conflict_rework_attempts_in_epoch = 0;
        self.consecutive_runner_faults = 0;
        self.seen_signatures_in_epoch.clear();
        self.halted = false;
        self.paused = false;
        self.last_halted_rework = None;
        self.stall_deadline_ms = None;
    }

    /// Reset the rework epoch and optionally queue removal of `needs-human`, `tsf:fault`,
    /// and `tsf:paused` labels on GitHub.
    pub(crate) fn reset_epoch_with_effects(&mut self, emit_clear_labels: bool) {
        self.reset_epoch();
        if emit_clear_labels
            && let Some(target_num) = self
                .resolve_issue_number(None)
                .or_else(|| self.resolve_pr_number(None))
        {
            self.pending_lifecycle_effects
                .push(PendingLifecycleEffect::ClearLabels {
                    issue_number: target_num,
                    labels: vec![
                        "needs-human".into(),
                        "tsf:fault".into(),
                        "tsf:paused".into(),
                    ],
                    status_message: None,
                });
        }
    }

    /// Attempt to schedule an automated `Rework` Run (`+1` strike up to `3` per epoch),
    /// halting at `PolicyStop:ReworkCapReached` when `rework_attempts_in_epoch >= 3`.
    pub(crate) fn try_wake_automated_rework(
        &mut self,
        triggering_fault: FaultCode,
        trigger: ReworkTriggerSpec,
        allow_force_with_lease_rebase: bool,
    ) {
        let Some(pr_num) = self.resolve_pr_number(None) else {
            return;
        };
        let issue_num = self.resolve_issue_number(None);

        if self.rework_attempts_in_epoch >= MAX_REWORK_ATTEMPTS_PER_EPOCH {
            self.halted = true;
            self.phase_label = "halted".into();
            self.last_fault_code = Some(FaultCode::ReworkCapReached);
            self.pending_rework = None;
            self.last_halted_rework = Some(PendingRework {
                pr_number: pr_num,
                issue_number: issue_num,
                trigger,
                attempt_in_epoch: 1,
                max_attempts_in_epoch: MAX_REWORK_ATTEMPTS_PER_EPOCH,
                allow_force_with_lease_rebase,
            });
            let target_num = issue_num.unwrap_or(pr_num);
            self.pending_lifecycle_effects
                .push(PendingLifecycleEffect::ReworkCapReached {
                    issue_number: target_num,
                    pr_number: Some(pr_num),
                    triggering_fault,
                    attempts: self.rework_attempts_in_epoch,
                    max_attempts: MAX_REWORK_ATTEMPTS_PER_EPOCH,
                });
            return;
        }

        self.rework_attempts_in_epoch = self.rework_attempts_in_epoch.saturating_add(1);
        self.phase_label = "rework_queued".into();
        self.pending_rework = Some(PendingRework {
            pr_number: pr_num,
            issue_number: issue_num,
            trigger,
            attempt_in_epoch: self.rework_attempts_in_epoch,
            max_attempts_in_epoch: MAX_REWORK_ATTEMPTS_PER_EPOCH,
            allow_force_with_lease_rebase,
        });
    }

    /// Drain all buffered signals, returning `true` if the currently running child Run
    /// must be cancelled immediately (superseded SHA, `/tsf pause`, or closed).
    pub(crate) fn process_mailbox_with_rework(
        &mut self,
        checks_enabled: bool,
        implement_enabled: bool,
        rework_enabled: bool,
        running_head_sha: Option<&str>,
        running_implement: bool,
    ) -> bool {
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
            if let Some(branch) = &sig.head_branch
                && !branch.is_empty()
            {
                self.branch_name = Some(branch.clone());
            }
            if let Some(draft) = sig.is_draft {
                self.pr_is_draft = draft;
            }

            let action = sig.action.as_deref().unwrap_or("");
            if sig.label.as_deref() == Some("tsf:review") {
                self.has_tsf_review_label = action != "unlabeled";
            }

            if sig.event_type == "issues" && action == "closed" {
                self.closed = true;
                self.phase_label = "completed".into();
                self.stall_deadline_ms = None;
                cancel_active = true;
                continue;
            }
            if sig.event_type == "pull_request"
                && action == "closed"
                && self.kind == Some(WorkItemKind::PrReview)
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
                    && self.kind == Some(WorkItemKind::Delivery)
                {
                    let reason = sig.close_reason.unwrap_or(BlockerCloseReason::Completed);
                    let blocker_num = sig.blocker_issue_number.unwrap_or(0);
                    let remaining = sig.remaining_open_blockers.unwrap_or(0);
                    self.open_blockers = remaining;

                    match reason {
                        BlockerCloseReason::Completed => {
                            if remaining == 0
                                && !running_implement
                                && self.last_pr_number.is_none()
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
                    && self.kind == Some(WorkItemKind::Delivery)
                {
                    let sender = sig.sender.as_deref().unwrap_or("");
                    let is_bot = sig.by_human == Some(false) || sender.ends_with("[bot]");
                    let review_state = sig.review_state.as_deref().unwrap_or("");
                    if !is_bot && review_state.eq_ignore_ascii_case("changes_requested") {
                        self.reset_epoch_with_effects(rework_enabled);
                        if rework_enabled
                            && let Some(pr_num) = self.resolve_pr_number(sig.pr_number)
                        {
                            cancel_active = true;
                            self.pending_check = None;
                            self.pending_review = None;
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
                            });
                        } else if let Some(sha) = self.active_head_sha.clone() {
                            self.pending_check = Some(PendingCheck {
                                head_sha: sha,
                                base_sha: self.last_base_sha.clone(),
                                pr_number: self.last_pr_number,
                                issue_number: self.resolve_issue_number(sig.issue_number),
                            });
                        }
                        continue;
                    }
                }
            }

            // Implement, Rework, & AutomatedReview lifecycle triggers on Delivery Work items (Spec §2.1, §2.3).
            if (implement_enabled || rework_enabled) && self.kind == Some(WorkItemKind::Delivery) {
                match sig.event_type.as_str() {
                    "issues" => {
                        let is_ready_trigger = (action == "labeled"
                            && sig.label.as_deref() == Some("tsf:ready"))
                            || (matches!(action, "opened" | "reopened")
                                && sig.has_tsf_ready_label == Some(true));

                        if is_ready_trigger {
                            if let Some(sha) = &sig.issue_body_sha256 {
                                self.issue_body_sha256 = Some(sha.clone());
                            }
                            let is_reapplied_ready = action == "labeled"
                                && (self.halted
                                    || self.paused
                                    || self.completed_implement_runs > 0
                                    || self.completed_rework_runs > 0
                                    || self.completed_check_runs > 0
                                    || !self.seen_signatures_in_epoch.is_empty()
                                    || self.rework_attempts_in_epoch > 0);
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
                                });
                            } else {
                                let already_landed = self.last_pr_number.is_some()
                                    && self.active_head_sha.is_some()
                                    && !self.halted
                                    && !self.awaiting_clarification
                                    && !is_reapplied_ready;
                                if !running_implement
                                    && !already_landed
                                    && let Some(issue_num) =
                                        self.resolve_issue_number(sig.issue_number)
                                {
                                    self.halted = false;
                                    self.consecutive_runner_faults = 0;
                                    self.pending_implement = Some(issue_num);
                                }
                            }
                        } else if action == "edited"
                            && !self.paused
                            && self.awaiting_clarification
                            && let Some(new_sha) = &sig.issue_body_sha256
                            && self.issue_body_sha256.as_deref() != Some(new_sha.as_str())
                        {
                            self.prompt_rev = self.prompt_rev.saturating_add(1);
                            self.issue_body_sha256 = Some(new_sha.clone());
                            self.awaiting_clarification = false;
                            if let Some(issue_num) = self.resolve_issue_number(sig.issue_number) {
                                self.pending_clarification_resumed = Some(issue_num);
                                if rework_enabled
                                    && let Some(pr_num) = self.last_pr_number
                                {
                                    self.pending_rework = Some(PendingRework {
                                        pr_number: pr_num,
                                        issue_number: Some(issue_num),
                                        trigger: ReworkTriggerSpec::OperatorSlashRework {
                                            instructions: Some(
                                                "Originating ticket body updated to answer clarification."
                                                    .into(),
                                            ),
                                            active_blocking_findings: self
                                                .last_review_findings
                                                .clone(),
                                        },
                                        attempt_in_epoch: self.rework_attempts_in_epoch,
                                        max_attempts_in_epoch: MAX_REWORK_ATTEMPTS_PER_EPOCH,
                                        allow_force_with_lease_rebase: false,
                                    });
                                } else {
                                    self.pending_implement = Some(issue_num);
                                }
                            }
                        }
                    }

                    "issue_comment" if action == "created" => {
                        let sender = sig.sender.as_deref().unwrap_or("");
                        let is_operator = !sender.is_empty()
                            && sender.eq_ignore_ascii_case(&self.operator_login);
                        let is_bot = sig.by_human == Some(false) || sender.ends_with("[bot]");
                        let comment_body = sig.comment_body.as_deref().unwrap_or("");

                        if !is_bot && !is_bot_status_comment(comment_body) {
                            match parse_slash_command(comment_body) {
                                Ok(SlashCommand::Pause) if is_operator => {
                                    self.paused = true;
                                    self.phase_label = "paused_by_operator".into();
                                    self.stall_deadline_ms = None;
                                    self.pending_check = None;
                                    self.pending_review = None;
                                    self.pending_rework = None;
                                    self.pending_pr_rework = None;
                                    self.pending_implement = None;
                                    cancel_active = true;
                                    if let Some(target_num) = self
                                        .resolve_issue_number(sig.issue_number)
                                        .or_else(|| self.resolve_pr_number(sig.pr_number))
                                    {
                                        self.pending_lifecycle_effects.push(
                                            PendingLifecycleEffect::OperatorPaused {
                                                issue_number: target_num,
                                                pr_number: self.resolve_pr_number(sig.pr_number),
                                            },
                                        );
                                    }
                                }
                                Ok(SlashCommand::Retry) if is_operator => {
                                    let halted_rework = self.last_halted_rework.take();
                                    self.reset_epoch_with_effects(rework_enabled);
                                    if rework_enabled && let Some(mut rw) = halted_rework {
                                        rw.attempt_in_epoch = 0;
                                        self.pending_rework = Some(rw);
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
                                        });
                                    }
                                }
                                Ok(SlashCommand::Rework { instructions }) if is_operator => {
                                    let findings = self.last_review_findings.clone();
                                    self.reset_epoch_with_effects(rework_enabled);
                                    if rework_enabled
                                        && let Some(pr_num) = self.resolve_pr_number(sig.pr_number)
                                    {
                                        cancel_active = true;
                                        self.pending_check = None;
                                        self.pending_review = None;
                                        self.pending_rework = Some(PendingRework {
                                            pr_number: pr_num,
                                            issue_number: self
                                                .resolve_issue_number(sig.issue_number),
                                            trigger: ReworkTriggerSpec::OperatorSlashRework {
                                                instructions,
                                                active_blocking_findings: findings,
                                            },
                                            attempt_in_epoch: 0,
                                            max_attempts_in_epoch: MAX_REWORK_ATTEMPTS_PER_EPOCH,
                                            allow_force_with_lease_rebase: false,
                                        });
                                    } else if let Some(issue_num) =
                                        self.resolve_issue_number(sig.issue_number)
                                    {
                                        self.pending_implement = Some(issue_num);
                                    }
                                }
                                Ok(SlashCommand::Review) if is_operator => {
                                    let was_paused_or_halted = self.paused || self.halted;
                                    self.paused = false;
                                    self.halted = false;
                                    if rework_enabled
                                        && was_paused_or_halted
                                        && let Some(target_num) = self
                                            .resolve_issue_number(sig.issue_number)
                                            .or_else(|| self.resolve_pr_number(sig.pr_number))
                                    {
                                        self.pending_lifecycle_effects.push(
                                            PendingLifecycleEffect::ClearLabels {
                                                issue_number: target_num,
                                                labels: vec![
                                                    "needs-human".into(),
                                                    "tsf:fault".into(),
                                                    "tsf:paused".into(),
                                                ],
                                                status_message: None,
                                            },
                                        );
                                    }
                                    if let (Some(pr_num), Some(sha)) = (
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
                                        });
                                    }
                                }
                                Ok(SlashCommand::SkipReview { reason }) if is_operator => {
                                    let was_paused_or_halted = self.paused || self.halted;
                                    self.paused = false;
                                    self.halted = false;
                                    if rework_enabled
                                        && was_paused_or_halted
                                        && let Some(target_num) = self
                                            .resolve_issue_number(sig.issue_number)
                                            .or_else(|| self.resolve_pr_number(sig.pr_number))
                                    {
                                        self.pending_lifecycle_effects.push(
                                            PendingLifecycleEffect::ClearLabels {
                                                issue_number: target_num,
                                                labels: vec![
                                                    "needs-human".into(),
                                                    "tsf:fault".into(),
                                                    "tsf:paused".into(),
                                                ],
                                                status_message: None,
                                            },
                                        );
                                    }
                                    if let (Some(pr_num), Some(sha)) = (
                                        self.resolve_pr_number(sig.pr_number),
                                        self.active_head_sha.clone(),
                                    ) {
                                        self.pending_skip_review = Some(PendingSkipReview {
                                            pr_number: pr_num,
                                            head_sha: sha,
                                            base_sha: self.last_base_sha.clone(),
                                            issue_number: self
                                                .resolve_issue_number(sig.issue_number),
                                            reason,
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
                                        if rework_enabled
                                            && let Some(pr_num) = self.last_pr_number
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
                                                max_attempts_in_epoch: MAX_REWORK_ATTEMPTS_PER_EPOCH,
                                                allow_force_with_lease_rebase: false,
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
                            self.pending_check = None;
                            self.pending_review = None;
                            self.pending_rework = None;
                            self.pending_pr_rework = None;
                            cancel_active = true;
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
                                });
                            }
                        }
                        Ok(SlashCommand::Rework { instructions }) => {
                            self.reset_epoch_with_effects(rework_enabled);
                            if (implement_enabled || rework_enabled)
                                && self.kind == Some(WorkItemKind::PrReview)
                                && let Some(pr_num) = self.resolve_pr_number(sig.pr_number)
                            {
                                self.pending_pr_rework = Some(PendingPrRework {
                                    pr_number: pr_num,
                                    instructions,
                                });
                            } else if let Some(sha) = self.active_head_sha.clone() {
                                self.pending_check = Some(PendingCheck {
                                    head_sha: sha,
                                    base_sha: self.last_base_sha.clone(),
                                    pr_number: self.resolve_pr_number(sig.pr_number),
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                });
                            }
                        }
                        Ok(SlashCommand::Review) if implement_enabled || rework_enabled => {
                            self.paused = false;
                            self.halted = false;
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
                                });
                            }
                        }
                        Ok(SlashCommand::SkipReview { reason })
                            if implement_enabled || rework_enabled =>
                        {
                            self.paused = false;
                            self.halted = false;
                            if let (Some(pr_num), Some(sha)) = (
                                self.resolve_pr_number(sig.pr_number),
                                self.active_head_sha.clone(),
                            ) {
                                self.pending_skip_review = Some(PendingSkipReview {
                                    pr_number: pr_num,
                                    head_sha: sha,
                                    base_sha: self.last_base_sha.clone(),
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                    reason,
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

            match sig.event_type.as_str() {
                "pull_request" if matches!(action, "opened" | "synchronize" | "reopened") => {
                    if let Some(new_sha) = sig.head_sha.clone() {
                        let is_auto_echo = matches!(action, "opened" | "synchronize")
                            && self.last_auto_checked_sha.as_deref() == Some(new_sha.as_str());

                        // Pre-merge base-branch conflict (`mergeable == Some(false)`): capped at
                        // `1` automated conflict-resolution `Rework` Run per epoch (`#33` AC 1).
                        if sig.mergeable == Some(false)
                            && rework_enabled
                            && self.kind == Some(WorkItemKind::Delivery)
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
                            cancel_active = true;
                            self.pending_check = None;
                            self.pending_review = None;

                            if let Some(pr_num) = self.resolve_pr_number(sig.pr_number) {
                                let issue_num = self.resolve_issue_number(sig.issue_number);
                                if self.conflict_rework_attempts_in_epoch
                                    >= MAX_CONFLICT_REWORK_PER_EPOCH
                                    || self.rework_attempts_in_epoch
                                        >= MAX_REWORK_ATTEMPTS_PER_EPOCH
                                {
                                    self.halted = true;
                                    self.phase_label = "halted".into();
                                    self.last_fault_code = Some(FaultCode::ReworkCapReached);
                                    self.pending_rework = None;
                                    self.pending_lifecycle_effects.push(
                                        PendingLifecycleEffect::ReworkCapReached {
                                            issue_number: issue_num.unwrap_or(pr_num),
                                            pr_number: Some(pr_num),
                                            triggering_fault: FaultCode::NeedsClarification,
                                            attempts: self
                                                .conflict_rework_attempts_in_epoch
                                                .max(self.rework_attempts_in_epoch),
                                            max_attempts: MAX_CONFLICT_REWORK_PER_EPOCH,
                                        },
                                    );
                                } else {
                                    self.conflict_rework_attempts_in_epoch = self
                                        .conflict_rework_attempts_in_epoch
                                        .saturating_add(1);
                                    let rebase_allowed = self.pr_is_draft;
                                    self.phase_label = "rework_queued".into();
                                    self.pending_rework = Some(PendingRework {
                                        pr_number: pr_num,
                                        issue_number: issue_num,
                                        trigger: ReworkTriggerSpec::BaseMergeConflict {
                                            rebase_allowed,
                                        },
                                        attempt_in_epoch: self.rework_attempts_in_epoch,
                                        max_attempts_in_epoch: MAX_REWORK_ATTEMPTS_PER_EPOCH,
                                        allow_force_with_lease_rebase: rebase_allowed,
                                    });
                                }
                            }
                            continue;
                        }

                        // Avoid duplicating Check or resetting epoch when GitHub echoes back
                        // `pull_request.opened` / `pull_request.synchronize` for the exact
                        // `head_sha` we just auto-queued after `Implement`/`Rework`.
                        if is_auto_echo {
                            continue;
                        }
                        let had_prior_sha = self.active_head_sha.is_some();
                        let sha_changed =
                            self.active_head_sha.as_deref() != Some(new_sha.as_str());
                        if had_prior_sha && sha_changed && sig.by_human.unwrap_or(true) {
                            self.reset_epoch_with_effects(rework_enabled);
                        }
                        self.active_head_sha = Some(new_sha.clone());
                        if sha_changed {
                            self.pending_review = None;
                            self.pending_rework = None;
                        }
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
                            let sha_changed =
                                self.active_head_sha.as_deref() != Some(sha.as_str());
                            self.active_head_sha = Some(sha.clone());
                            if sha_changed
                                || self.last_check_conclusion != Some(CheckRunConclusion::Success)
                            {
                                self.pending_check = Some(PendingCheck {
                                    head_sha: sha,
                                    base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                                    pr_number: Some(pr_num),
                                    issue_number: None,
                                });
                            } else if !self
                                .reviewed_keys
                                .contains(&review_idempotency_key(pr_num, &sha))
                            {
                                self.pending_review = Some(PendingReview {
                                    pr_number: pr_num,
                                    head_sha: sha,
                                    base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                                    issue_number: None,
                                    force: false,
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
                            let sha_changed =
                                self.active_head_sha.as_deref() != Some(sha.as_str());
                            self.active_head_sha = Some(sha.clone());
                            if sha_changed
                                || self.last_check_conclusion != Some(CheckRunConclusion::Success)
                            {
                                self.pending_check = Some(PendingCheck {
                                    head_sha: sha,
                                    base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                                    pr_number: Some(pr_num),
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                });
                            } else if !self
                                .reviewed_keys
                                .contains(&review_idempotency_key(pr_num, &sha))
                            {
                                self.pending_review = Some(PendingReview {
                                    pr_number: pr_num,
                                    head_sha: sha,
                                    base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                                    issue_number: self.resolve_issue_number(sig.issue_number),
                                    force: false,
                                });
                            }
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
                        if let Some(running_sha) = running_head_sha
                            && running_sha != sha
                        {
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
                            });
                        } else {
                            self.pending_check = Some(PendingCheck {
                                head_sha: sha,
                                base_sha: sig.base_sha.or_else(|| self.last_base_sha.clone()),
                                pr_number: sig.pr_number.or(self.last_pr_number),
                                issue_number: sig.issue_number.or(self.last_issue_number),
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
