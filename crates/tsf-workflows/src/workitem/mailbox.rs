//! Mailbox signal routing, slash-command handling, and rework-epoch resets for [`WorkItemWorkflow`].

use tsf_policy::implement::{is_bot_status_comment, parse_clarification_marker};
use tsf_policy::workitem::{SlashCommand, WorkItemKind, parse_slash_command};

use super::{PendingCheck, RejectedClarificationNotice, WorkItemWorkflow};

impl WorkItemWorkflow {
    pub(crate) fn resolve_issue_number(&self, sig_issue: Option<u64>) -> Option<u64> {
        sig_issue
            .or(self.last_issue_number)
            .or_else(|| parse_issue_number_from_workitem_id(&self.workitem_id))
    }

    /// Start a fresh rework epoch per Spec §2.3: increment `epoch_id`, reset
    /// `rework_attempts_in_epoch` and `consecutive_runner_faults` to `0`, clear
    /// `seen_signatures_in_epoch`, and unhalt the Work item.
    pub(crate) fn reset_epoch(&mut self) {
        self.epoch_id = self.epoch_id.saturating_add(1);
        self.rework_attempts_in_epoch = 0;
        self.consecutive_runner_faults = 0;
        self.seen_signatures_in_epoch.clear();
        self.halted = false;
        self.stall_deadline_ms = None;
    }

    /// Drain all buffered signals, returning `true` if the currently running Check for
    /// `running_head_sha` (or currently running Implement when `running_implement == true`)
    /// must be cancelled immediately (superseded SHA or closed).
    pub(crate) fn process_mailbox(
        &mut self,
        checks_enabled: bool,
        implement_enabled: bool,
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

            let action = sig.action.as_deref().unwrap_or("");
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
            if sig.event_type == "pull_request_review" && action == "submitted" {
                // Any human PR review clears the active 8h stall timer.
                self.stall_deadline_ms = None;
            }

            // Implement lifecycle triggers on Delivery Work items (Spec §2.1 #1, §2.3).
            if implement_enabled && self.kind == Some(WorkItemKind::Delivery) {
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
                                    || self.completed_implement_runs > 0
                                    || self.completed_check_runs > 0
                                    || !self.seen_signatures_in_epoch.is_empty()
                                    || self.rework_attempts_in_epoch > 0);
                            if is_reapplied_ready {
                                // Spec §2.3: re-application of `tsf:ready` increments `epoch_id`,
                                // resets `rework_attempts_in_epoch`, and clears `seen_signatures_in_epoch`.
                                self.reset_epoch();
                            }
                            let already_landed = self.last_pr_number.is_some()
                                && self.active_head_sha.is_some()
                                && !self.halted
                                && !self.awaiting_clarification
                                && !is_reapplied_ready;
                            if !running_implement
                                && !already_landed
                                && let Some(issue_num) = self.resolve_issue_number(sig.issue_number)
                            {
                                self.halted = false;
                                self.consecutive_runner_faults = 0;
                                self.pending_implement = Some(issue_num);
                            }
                        } else if action == "edited" && self.awaiting_clarification {
                            // Operator edited ticket body while parked on NeedsClarification -> advance rev & resume!
                            if let Some(new_sha) = &sig.issue_body_sha256
                                && self.issue_body_sha256.as_deref() != Some(new_sha.as_str())
                            {
                                self.prompt_rev = self.prompt_rev.saturating_add(1);
                                self.issue_body_sha256 = Some(new_sha.clone());
                                self.awaiting_clarification = false;
                                if let Some(issue_num) = self.resolve_issue_number(sig.issue_number)
                                {
                                    self.pending_clarification_resumed = Some(issue_num);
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
                                Ok(SlashCommand::Retry) if is_operator => {
                                    // Spec §2.3: `/tsf retry` starts a fresh rework epoch.
                                    self.reset_epoch();
                                    if self.last_pr_number.is_none() {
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
                                Ok(SlashCommand::Rework { .. }) if is_operator => {
                                    // Spec §2.3: `/tsf rework` starts a fresh rework epoch and schedules rework/implement.
                                    self.reset_epoch();
                                    if let Some(issue_num) =
                                        self.resolve_issue_number(sig.issue_number)
                                    {
                                        self.pending_implement = Some(issue_num);
                                    }
                                }
                                _ if self.awaiting_clarification && is_operator => {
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
                                        self.pending_implement = Some(issue_num);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            } else if checks_enabled && sig.event_type == "issue_comment" && action == "created" {
                // Support `/tsf retry` epoch reset on check-only / PR-review Work items as well.
                let sender = sig.sender.as_deref().unwrap_or("");
                let is_operator =
                    !sender.is_empty() && sender.eq_ignore_ascii_case(&self.operator_login);
                let is_bot = sig.by_human == Some(false) || sender.ends_with("[bot]");
                let comment_body = sig.comment_body.as_deref().unwrap_or("");
                if !is_bot
                    && is_operator
                    && !is_bot_status_comment(comment_body)
                    && matches!(
                        parse_slash_command(comment_body),
                        Ok(SlashCommand::Retry | SlashCommand::Rework { .. })
                    )
                {
                    self.reset_epoch();
                    if let Some(sha) = self.active_head_sha.clone() {
                        self.pending_check = Some(PendingCheck {
                            head_sha: sha,
                            base_sha: self.last_base_sha.clone(),
                            pr_number: self.last_pr_number,
                            issue_number: self.resolve_issue_number(sig.issue_number),
                        });
                    }
                }
            }

            if !checks_enabled {
                continue;
            }

            match sig.event_type.as_str() {
                "pull_request" if matches!(action, "opened" | "synchronize" | "reopened") => {
                    if let Some(new_sha) = sig.head_sha.clone() {
                        // Avoid duplicating Check when GitHub echoes back `pull_request.opened`
                        // for the exact `head_sha` we just auto-queued after `Implement`.
                        if action == "opened"
                            && self.last_auto_checked_sha.as_deref() == Some(new_sha.as_str())
                        {
                            continue;
                        }
                        let sha_changed =
                            self.active_head_sha.as_deref() != Some(new_sha.as_str());
                        if sha_changed && sig.by_human.unwrap_or(true) {
                            self.reset_epoch();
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

pub(crate) fn parse_issue_number_from_workitem_id(workitem_id: &str) -> Option<u64> {
    workitem_id
        .rsplit_once("/issue/")
        .and_then(|(_, num)| num.parse::<u64>().ok())
        .filter(|n| *n > 0)
}
