use std::collections::BTreeSet;

use tsf_policy::config::AutonomyMode;
use tsf_policy::fault::{CheckRunConclusion, FaultCode, MAX_QUOTA_WAIT_MS, WorkItemLabel};
use tsf_policy::triage::{BaseCheckResult, CheckFailureTriageInput, FlakyRerunOutcome};
use tsf_policy::workitem::{
    BlockerCloseReason, BrakeOutcome, CheckOutcome, DEFAULT_MAX_REWORK_ATTEMPTS,
    DEFAULT_OPERATOR_LOGIN, ImplementOutcome, QuietHoursConfig, ReworkOutcome, SlashCommand,
    SlashCommandParseError, WorkItemEffect, WorkItemEvent, WorkItemKind, WorkItemPhase,
    WorkItemPolicyConfig, WorkItemState, WorkItemTask, WorkItemTimer, compute_waking_deadline_ms,
    format_quota_reset_utc, parse_slash_command, should_demote_autonomous_squash,
};

const HOUR_MS: u64 = 60 * 60 * 1000;
const DAY_MS: u64 = 24 * HOUR_MS;

fn delivery_config() -> WorkItemPolicyConfig {
    WorkItemPolicyConfig {
        kind: WorkItemKind::Delivery,
        autonomy_mode: AutonomyMode::HumanMerge,
        operator_login: DEFAULT_OPERATOR_LOGIN.into(),
        max_rework_attempts: DEFAULT_MAX_REWORK_ATTEMPTS,
        adversarial_enabled: false,
        flaky_reruns: 1,
        quiet_hours: QuietHoursConfig {
            tz_offset_minutes: 0, // UTC for crisp deterministic tests
            quiet_start_hour: 22,
            quiet_end_hour: 7,
            waking_stall_hours: 8,
        },
    }
}

fn pr_review_config() -> WorkItemPolicyConfig {
    WorkItemPolicyConfig {
        kind: WorkItemKind::PrReview,
        ..delivery_config()
    }
}

fn real_check_failure(step: &str, id: &str) -> CheckFailureTriageInput {
    CheckFailureTriageInput {
        check_step: step.into(),
        base_sha: "base0000".into(),
        exit_code: Some(101),
        raw_output: format!("test {id} ... FAILED\n"),
        failing_identifiers: vec![id.into()],
        preflight_failure: None,
        runner_failure: None,
        consecutive_runner_faults: 0,
        seen_signatures_in_epoch: BTreeSet::new(),
        flaky_reruns_allowed: 1,
        flaky_rerun_outcome: Some(FlakyRerunOutcome::Failed),
        base_check_cache: Some(BaseCheckResult::Passed),
        autonomy_mode: AutonomyMode::HumanMerge,
    }
}

#[test]
fn delivery_happy_path_runs_implement_check_cold_review_then_undrafts_before_requesting_review() {
    let mut sm = WorkItemState::new(delivery_config(), "sha-body-1".into());
    // 2026-12-09 10:00:00 UTC (waking hours: 07:00..22:00 UTC)
    let t0 = 10 * HOUR_MS;

    let effects = sm.apply(
        t0,
        WorkItemEvent::TicketReady {
            issue_body_sha256: "sha-body-1".into(),
            open_blockers: 0,
        },
    );
    assert!(matches!(
        sm.phase(),
        WorkItemPhase::Running {
            task: WorkItemTask::Implement,
            ..
        }
    ));
    assert!(effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Implement,
            epoch_id: 1,
            ..
        }
    )));

    // Implement produces CodeChange -> transitions to Check
    let effects = sm.apply(
        t0 + 60_000,
        WorkItemEvent::ImplementFinished(ImplementOutcome::CodeChange {
            head_sha: "sha-1".into(),
            base_sha: "base-1".into(),
        }),
    );
    assert!(matches!(
        sm.phase(),
        WorkItemPhase::Running {
            task: WorkItemTask::Check,
            ..
        }
    ));
    assert!(effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Check,
            head_sha: Some(s),
            ..
        } if s == "sha-1"
    )));

    // Check passes -> transitions to cold AutomatedReview
    let effects = sm.apply(
        t0 + 120_000,
        WorkItemEvent::CheckFinished(CheckOutcome::Passed),
    );
    assert!(matches!(
        sm.phase(),
        WorkItemPhase::Running {
            task: WorkItemTask::AutomatedReview,
            ..
        }
    ));
    assert!(effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::PublishCheckRun {
            check_name: "tsf/check",
            conclusion: CheckRunConclusion::Success,
            ..
        }
    )));
    assert!(effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::AutomatedReview,
            head_sha: Some(s),
            ..
        } if s == "sha-1"
    )));

    // AutomatedReview passes -> MarkPrReadyForReview MUST precede RequestHumanReview,
    // and schedules 8-waking-hour stall timer (10:00 + 8h = 18:00 UTC)
    let t_review_done = 10 * HOUR_MS + 180_000;
    let effects = sm.apply(
        t_review_done,
        WorkItemEvent::AutomatedReviewFinished(BrakeOutcome::Passed),
    );
    let undraft_idx = effects
        .iter()
        .position(|e| matches!(e, WorkItemEffect::MarkPrReadyForReview))
        .expect("must undraft PR before requesting review");
    let req_idx = effects
        .iter()
        .position(|e| {
            matches!(
                e,
                WorkItemEffect::RequestHumanReview { reviewer } if reviewer == "mikeacjones"
            )
        })
        .expect("must request human review from mikeacjones");
    assert!(
        undraft_idx < req_idx,
        "MarkPrReadyForReview must be emitted strictly before RequestHumanReview"
    );

    let expected_stall = t_review_done + 8 * HOUR_MS;
    assert!(effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::ScheduleTimer {
            timer: WorkItemTimer::HumanReviewStall,
            fire_at_ms,
        } if *fire_at_ms == expected_stall
    )));
    assert!(matches!(
        sm.phase(),
        WorkItemPhase::AwaitingHumanReview {
            stall_deadline_ms,
            ..
        } if *stall_deadline_ms == expected_stall
    ));
}

#[test]
fn quiet_hours_aware_8_waking_hour_stall_deadline_skips_overnight_quiet_window() {
    let quiet = QuietHoursConfig {
        tz_offset_minutes: 0, // UTC
        quiet_start_hour: 22, // 22:00..07:00 is quiet (9 quiet hours)
        quiet_end_hour: 7,
        waking_stall_hours: 8,
    };

    // Start at 20:00 UTC -> 2 waking hours until 22:00, skip 22:00..07:00 (9h),
    // then 6 waking hours from 07:00 -> 13:00 next day.
    let start = 20 * HOUR_MS;
    let deadline = compute_waking_deadline_ms(start, 8, &quiet);
    assert_eq!(deadline, DAY_MS + 13 * HOUR_MS);

    // Start inside quiet hours at 23:30 UTC -> 0 waking hours until 07:00 next day,
    // then 8 waking hours -> 15:00 next day.
    let start_quiet = 23 * HOUR_MS + 30 * 60 * 1000;
    let deadline_quiet = compute_waking_deadline_ms(start_quiet, 8, &quiet);
    assert_eq!(deadline_quiet, DAY_MS + 15 * HOUR_MS);

    // Start at 08:00 UTC -> 8 straight waking hours -> 16:00 same day.
    let start_morning = 8 * HOUR_MS;
    assert_eq!(
        compute_waking_deadline_ms(start_morning, 8, &quiet),
        16 * HOUR_MS
    );
}

#[test]
fn rework_epoch_caps_at_3_attempts_and_resets_on_human_push_review_slash_cmd_and_tsf_ready() {
    let mut sm = WorkItemState::new(delivery_config(), "body-1".into());
    let mut t = 10 * HOUR_MS;

    sm.apply(
        t,
        WorkItemEvent::TicketReady {
            issue_body_sha256: "body-1".into(),
            open_blockers: 0,
        },
    );
    sm.apply(
        t + 1_000,
        WorkItemEvent::ImplementFinished(ImplementOutcome::CodeChange {
            head_sha: "sha-1".into(),
            base_sha: "base0000".into(),
        }),
    );

    // 3 distinct Check failures -> 3 automated Rework attempts in epoch 1
    for attempt in 1..=3u8 {
        t += 10_000;
        let check_effects = sm.apply(
            t,
            WorkItemEvent::CheckFinished(CheckOutcome::Failed(Box::new(real_check_failure(
                "unit",
                &format!("test_case_{attempt}"),
            )))),
        );
        assert_eq!(sm.epoch_id(), 1);
        assert_eq!(sm.rework_attempts_in_epoch(), attempt);
        assert!(check_effects.iter().any(|e| matches!(
            e,
            WorkItemEffect::StartRun {
                task: WorkItemTask::Rework,
                epoch_id: 1,
                ..
            }
        )));

        t += 10_000;
        sm.apply(
            t,
            WorkItemEvent::ReworkFinished(ReworkOutcome::CodeChange {
                head_sha: format!("sha-rework-{attempt}"),
                base_sha: "base0000".into(),
            }),
        );
    }

    // 4th distinct Check failure in epoch 1 hits PolicyStop:ReworkCapReached
    t += 10_000;
    let cap_effects = sm.apply(
        t,
        WorkItemEvent::CheckFinished(CheckOutcome::Failed(Box::new(real_check_failure(
            "unit",
            "test_case_4",
        )))),
    );
    assert!(matches!(
        sm.phase(),
        WorkItemPhase::Halted {
            fault: FaultCode::ReworkCapReached,
            ..
        }
    ));
    assert!(cap_effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::EscalateLoud { mention, labels, .. }
            if mention == "mikeacjones" && labels.contains(&WorkItemLabel::NeedsHuman)
    )));
    let lifetime_before_resets = sm.total_lifetime_runs();

    // Reset #1: Human push to PR branch -> epoch 2, strikes = 0, starts Check
    t += 10_000;
    let push_effects = sm.apply(
        t,
        WorkItemEvent::PrUpdated {
            head_sha: "sha-human-1".into(),
            base_sha: "base0000".into(),
            is_draft: true,
            by_human: true,
        },
    );
    assert_eq!(sm.epoch_id(), 2);
    assert_eq!(sm.rework_attempts_in_epoch(), 0);
    assert!(sm.total_lifetime_runs() > lifetime_before_resets);
    assert!(push_effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Check,
            epoch_id: 2,
            ..
        }
    )));

    // Reset #2: Human review (changes_requested) -> epoch 3, strikes = 0, wakes Rework
    t += 10_000;
    sm.apply(t, WorkItemEvent::CheckFinished(CheckOutcome::Passed));
    sm.apply(
        t + 1_000,
        WorkItemEvent::AutomatedReviewFinished(BrakeOutcome::Passed),
    );
    let rev_effects = sm.apply(
        t + 2_000,
        WorkItemEvent::HumanReviewSubmitted {
            changes_requested: true,
            approved: false,
        },
    );
    assert_eq!(sm.epoch_id(), 3);
    assert_eq!(sm.rework_attempts_in_epoch(), 0);
    assert!(rev_effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Rework,
            epoch_id: 3,
            ..
        }
    )));

    // Reset #3: `/tsf retry` command -> epoch 4, strikes = 0
    t += 10_000;
    let retry_effects = sm.apply(
        t,
        WorkItemEvent::SlashCommandComment {
            author: "mikeacjones".into(),
            body: "/tsf retry".into(),
        },
    );
    assert_eq!(sm.epoch_id(), 4);
    assert_eq!(sm.rework_attempts_in_epoch(), 0);
    assert!(retry_effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::RemoveLabels { labels } if labels.contains(&WorkItemLabel::NeedsHuman)
    )));

    // Reset #4: re-applying `tsf:ready` -> epoch 5, strikes = 0
    t += 10_000;
    sm.apply(
        t,
        WorkItemEvent::SlashCommandComment {
            author: "mikeacjones".into(),
            body: "/tsf pause".into(),
        },
    );
    let ready_effects = sm.apply(
        t + 1_000,
        WorkItemEvent::LabelAdded {
            label: "tsf:ready".into(),
        },
    );
    assert_eq!(sm.epoch_id(), 5);
    assert_eq!(sm.rework_attempts_in_epoch(), 0);
    assert!(
        ready_effects
            .iter()
            .any(|e| matches!(e, WorkItemEffect::StartRun { epoch_id: 5, .. }))
    );
}

#[test]
fn hitl_clarification_enforces_prompt_rev_and_issue_body_sha256_transactional_match() {
    let mut sm = WorkItemState::new(delivery_config(), "sha-v1".into());
    let t = 10 * HOUR_MS;

    sm.apply(
        t,
        WorkItemEvent::TicketReady {
            issue_body_sha256: "sha-v1".into(),
            open_blockers: 0,
        },
    );
    let clarify_effects = sm.apply(
        t + 1_000,
        WorkItemEvent::ImplementFinished(ImplementOutcome::NeedsClarification {
            question: "Should CLI exit 2 or 1 on invalid flags?".into(),
        }),
    );
    assert_eq!(
        sm.phase(),
        &WorkItemPhase::AwaitingClarification {
            prompt_rev: 1,
            issue_body_sha256: "sha-v1".into(),
        }
    );
    assert!(clarify_effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::EscalateLoud { mention, labels, .. }
            if mention == "mikeacjones" && labels.contains(&WorkItemLabel::NeedsHuman)
    )));

    // Stale prompt_rev -> rejected, stays parked
    let stale_rev = sm.apply(
        t + 2_000,
        WorkItemEvent::HumanClarificationReply {
            observed_prompt_rev: 0,
            current_issue_body_sha256: "sha-v1".into(),
        },
    );
    assert!(stale_rev.iter().any(|e| matches!(
        e,
        WorkItemEffect::RejectHitlRevisionMismatch {
            expected_prompt_rev: 1,
            observed_prompt_rev: 0,
            ..
        }
    )));
    assert!(matches!(
        sm.phase(),
        WorkItemPhase::AwaitingClarification { prompt_rev: 1, .. }
    ));

    // Mutated issue_body_sha256 -> rejected, stays parked
    let stale_body = sm.apply(
        t + 3_000,
        WorkItemEvent::HumanClarificationReply {
            observed_prompt_rev: 1,
            current_issue_body_sha256: "sha-v2-edited".into(),
        },
    );
    assert!(
        stale_body
            .iter()
            .any(|e| matches!(e, WorkItemEffect::RejectHitlRevisionMismatch { .. }))
    );
    assert!(matches!(
        sm.phase(),
        WorkItemPhase::AwaitingClarification { prompt_rev: 1, .. }
    ));

    // Matching (prompt_rev, issue_body_sha256) -> clears needs-human and resumes Implement
    let ok_reply = sm.apply(
        t + 4_000,
        WorkItemEvent::HumanClarificationReply {
            observed_prompt_rev: 1,
            current_issue_body_sha256: "sha-v1".into(),
        },
    );
    assert!(ok_reply.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Implement,
            ..
        }
    )));
    assert!(ok_reply.iter().any(|e| matches!(
        e,
        WorkItemEffect::RemoveLabels { labels } if labels.contains(&WorkItemLabel::NeedsHuman)
    )));
}

#[test]
fn quota_exhausted_schedules_quiet_timer_within_24h_and_escalates_loudly_above_24h() {
    let mut sm = WorkItemState::new(delivery_config(), "body-1".into());
    let t0 = 10 * HOUR_MS;
    sm.apply(
        t0,
        WorkItemEvent::TicketReady {
            issue_body_sha256: "body-1".into(),
            open_blockers: 0,
        },
    );

    // Wait <= 24h -> quiet PausedQuota + zero strikes + timer
    let reset_ok = t0 + 2 * HOUR_MS;
    let effects = sm.apply(
        t0 + 1_000,
        WorkItemEvent::ImplementFinished(ImplementOutcome::QuotaExhausted {
            resets_at_ms: reset_ok,
        }),
    );
    assert_eq!(sm.rework_attempts_in_epoch(), 0);
    assert!(matches!(
        sm.phase(),
        WorkItemPhase::PausedQuota {
            resume_task: WorkItemTask::Implement,
            resume_at_ms,
        } if *resume_at_ms == reset_ok
    ));
    assert!(effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::ScheduleTimer {
            timer: WorkItemTimer::QuotaReset,
            fire_at_ms,
        } if *fire_at_ms == reset_ok
    )));
    assert!(effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::ApplyLabels { labels } if labels.contains(&WorkItemLabel::TsfPausedQuota)
    )));
    assert!(
        !effects
            .iter()
            .any(|e| matches!(e, WorkItemEffect::EscalateLoud { .. }))
    );

    // QuotaReset timer fires -> resumes Implement cleanly
    let resume_effects = sm.apply(
        reset_ok,
        WorkItemEvent::TimerFired(WorkItemTimer::QuotaReset),
    );
    assert!(resume_effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Implement,
            ..
        }
    )));

    // Wait > 24h -> loud escalation + needs-human
    let reset_too_long = reset_ok + MAX_QUOTA_WAIT_MS + 60_000;
    let long_effects = sm.apply(
        reset_ok + 1_000,
        WorkItemEvent::ImplementFinished(ImplementOutcome::QuotaExhausted {
            resets_at_ms: reset_too_long,
        }),
    );
    assert!(matches!(
        sm.phase(),
        WorkItemPhase::Halted {
            fault: FaultCode::QuotaExhausted,
            ..
        }
    ));
    assert!(long_effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::EscalateLoud { mention, labels, .. }
            if mention == "mikeacjones" && labels.contains(&WorkItemLabel::NeedsHuman)
    )));
}

#[test]
fn standalone_pr_review_runs_check_always_cold_review_when_non_draft_and_never_auto_reworks() {
    let mut sm = WorkItemState::new(pr_review_config(), String::new());
    let t = 10 * HOUR_MS;

    // Draft PR opened -> runs Check only
    let draft_effects = sm.apply(
        t,
        WorkItemEvent::PrUpdated {
            head_sha: "pr-sha-1".into(),
            base_sha: "main-1".into(),
            is_draft: true,
            by_human: true,
        },
    );
    assert!(draft_effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Check,
            ..
        }
    )));

    // Check passes on Draft PR -> stops without AutomatedReview
    let draft_pass = sm.apply(
        t + 1_000,
        WorkItemEvent::CheckFinished(CheckOutcome::Passed),
    );
    assert!(!draft_pass.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::AutomatedReview,
            ..
        }
    )));

    // Non-draft push cancels/replaces with Check, and after Check passes runs report-only AutomatedReview
    let non_draft = sm.apply(
        t + 2_000,
        WorkItemEvent::PrUpdated {
            head_sha: "pr-sha-2".into(),
            base_sha: "main-1".into(),
            is_draft: false,
            by_human: true,
        },
    );
    assert!(non_draft.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Check,
            head_sha: Some(s),
            ..
        } if s == "pr-sha-2"
    )));
    let check_pass = sm.apply(
        t + 3_000,
        WorkItemEvent::CheckFinished(CheckOutcome::Passed),
    );
    assert!(check_pass.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::AutomatedReview,
            head_sha: Some(s),
            ..
        } if s == "pr-sha-2"
    )));

    // Blocking review findings on standalone PR -> report-only stop (NEVER auto-wakes Rework)
    let review_fail = sm.apply(
        t + 4_000,
        WorkItemEvent::AutomatedReviewFinished(BrakeOutcome::Failed { blocking_count: 2 }),
    );
    assert!(!review_fail.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Rework,
            ..
        }
    )));
    assert!(matches!(sm.phase(), WorkItemPhase::ReportOnlyIdle { .. }));

    // Explicit `/tsf rework fix lint` from mikeacjones -> opt-in Rework
    let opt_in = sm.apply(
        t + 5_000,
        WorkItemEvent::SlashCommandComment {
            author: "mikeacjones".into(),
            body: "/tsf rework please fix the two review findings".into(),
        },
    );
    assert!(opt_in.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Rework,
            instructions: Some(msg),
            ..
        } if msg.contains("fix the two review findings")
    )));
}

#[test]
fn slash_commands_enforce_operator_auth_skip_review_constraints_and_parsing() {
    assert_eq!(parse_slash_command("/tsf retry"), Ok(SlashCommand::Retry));
    assert_eq!(
        parse_slash_command("Some context\n/tsf rework tighten error handling"),
        Ok(SlashCommand::Rework {
            instructions: Some("tighten error handling".into()),
        })
    );
    // Multi-line `/tsf rework` preserves fenced logs, bullet lists, and CRLF line endings
    assert_eq!(
        parse_slash_command(
            "/tsf rework Fix musl CI failure:\r\n\r\n```\r\nerror: UnknownHostName\r\n```\r\n- preserve indentation\r\n"
        ),
        Ok(SlashCommand::Rework {
            instructions: Some(
                "Fix musl CI failure:\n\n```\nerror: UnknownHostName\n```\n- preserve indentation"
                    .into(),
            ),
        })
    );
    // Bare `/tsf rework` followed by multi-line instructions preserves the following body
    assert_eq!(
        parse_slash_command("/tsf rework\n\nFix both items:\n- item 1\n- item 2\n"),
        Ok(SlashCommand::Rework {
            instructions: Some("Fix both items:\n- item 1\n- item 2".into()),
        })
    );
    // Bare `/tsf rework` with only trailing blank lines remains `instructions: None`
    assert_eq!(
        parse_slash_command("/tsf rework   \n\n  \n"),
        Ok(SlashCommand::Rework { instructions: None })
    );
    // Quoted `/tsf rework` lines are still ignored
    assert_eq!(
        parse_slash_command("> /tsf rework quoted directive"),
        Err(SlashCommandParseError::NotACommand)
    );
    assert_eq!(
        parse_slash_command("/tsf skip-review hotfix verified manually"),
        Ok(SlashCommand::SkipReview {
            reason: "hotfix verified manually".into(),
        })
    );
    assert_eq!(
        parse_slash_command("/tsf skip-review"),
        Err(SlashCommandParseError::MissingReason {
            command: "skip-review",
        })
    );
    assert_eq!(parse_slash_command("/tsf pause"), Ok(SlashCommand::Pause));
    assert_eq!(
        parse_slash_command("/tsf approve-plan"),
        Ok(SlashCommand::ApprovePlan)
    );

    // Unauthorized user is ignored without mutating state
    let mut sm = WorkItemState::new(delivery_config(), "body-1".into());
    let t = 10 * HOUR_MS;
    let ignored = sm.apply(
        t,
        WorkItemEvent::SlashCommandComment {
            author: "random-contributor".into(),
            body: "/tsf pause".into(),
        },
    );
    assert!(ignored.iter().any(|e| matches!(
        e,
        WorkItemEffect::IgnoreUnauthorizedCommand { author } if author == "random-contributor"
    )));
    assert_eq!(sm.phase(), &WorkItemPhase::Idle);

    // `/tsf skip-review <reason>` posts `neutral` conclusion in human_merge mode
    let skip_ok = sm.apply(
        t + 1_000,
        WorkItemEvent::SlashCommandComment {
            author: "mikeacjones".into(),
            body: "/tsf skip-review urgent build fix".into(),
        },
    );
    assert!(skip_ok.iter().any(|e| matches!(
        e,
        WorkItemEffect::PublishCheckRun {
            check_name: "tsf/automated-review",
            conclusion: CheckRunConclusion::Neutral,
            ..
        }
    )));

    // `/tsf skip-review` is refused under autonomous_squash
    let mut auto_cfg = delivery_config();
    auto_cfg.autonomy_mode = AutonomyMode::AutonomousSquash;
    let mut auto_sm = WorkItemState::new(auto_cfg, "body-1".into());
    let skip_refused = auto_sm.apply(
        t + 2_000,
        WorkItemEvent::SlashCommandComment {
            author: "mikeacjones".into(),
            body: "/tsf skip-review trying to bypass".into(),
        },
    );
    assert!(!skip_refused.iter().any(|e| matches!(
        e,
        WorkItemEffect::PublishCheckRun {
            conclusion: CheckRunConclusion::Neutral,
            ..
        }
    )));
}

#[test]
fn blocker_wakeup_superseded_sha_cancellation_and_autonomy_circuit_breakers_work() {
    let mut sm = WorkItemState::new(delivery_config(), "body-1".into());
    let t = 10 * HOUR_MS;

    // Ticket with open blocker parks in BlockedOnDependencies
    sm.apply(
        t,
        WorkItemEvent::TicketReady {
            issue_body_sha256: "body-1".into(),
            open_blockers: 1,
        },
    );
    assert_eq!(
        sm.phase(),
        &WorkItemPhase::BlockedOnDependencies { open_blockers: 1 }
    );

    // Blocker closed as completed with 0 remaining -> auto-starts Implement
    let wake = sm.apply(
        t + 1_000,
        WorkItemEvent::BlockerClosed {
            reason: BlockerCloseReason::Completed,
            remaining_open_blockers: 0,
        },
    );
    assert!(wake.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Implement,
            ..
        }
    )));

    // Move to active Check on sha-1, then push sha-2 -> cancels active Check run immediately
    sm.apply(
        t + 2_000,
        WorkItemEvent::ImplementFinished(ImplementOutcome::CodeChange {
            head_sha: "sha-1".into(),
            base_sha: "base-1".into(),
        }),
    );
    let sup = sm.apply(
        t + 3_000,
        WorkItemEvent::PrUpdated {
            head_sha: "sha-2".into(),
            base_sha: "base-1".into(),
            is_draft: true,
            by_human: true,
        },
    );
    assert!(
        sup.iter()
            .any(|e| matches!(e, WorkItemEffect::CancelActiveRun { .. }))
    );
    assert!(sup.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Check,
            head_sha: Some(s),
            ..
        } if s == "sha-2"
    )));

    // Blocker closed as not_planned escalates needs-human
    let mut blocked_sm = WorkItemState::new(delivery_config(), "body-2".into());
    blocked_sm.apply(
        t,
        WorkItemEvent::TicketReady {
            issue_body_sha256: "body-2".into(),
            open_blockers: 1,
        },
    );
    let esc = blocked_sm.apply(
        t + 1_000,
        WorkItemEvent::BlockerClosed {
            reason: BlockerCloseReason::NotPlanned,
            remaining_open_blockers: 0,
        },
    );
    assert!(esc.iter().any(|e| matches!(
        e,
        WorkItemEffect::EscalateLoud { labels, .. } if labels.contains(&WorkItemLabel::NeedsHuman)
    )));

    // 3 autonomous_squash auto-demotion circuit-breakers
    assert!(should_demote_autonomous_squash(
        &[true, true, true],
        true,
        false
    ));
    assert!(should_demote_autonomous_squash(
        &[true, true, true],
        false,
        true
    ));
    assert!(!should_demote_autonomous_squash(
        &[true, false, true, true, true],
        false,
        false
    ));
    assert!(should_demote_autonomous_squash(
        &[true, false, true, false, true],
        false,
        false
    ));
}

#[test]
fn tsf_pause_halts_all_automated_triggers_until_tsf_retry_or_tsf_ready() {
    let t = 10 * HOUR_MS;

    // 1. Delivery Work item paused via `/tsf pause`
    let mut sm = WorkItemState::new(delivery_config(), "body-1".into());
    sm.apply(
        t,
        WorkItemEvent::TicketReady {
            issue_body_sha256: "body-1".into(),
            open_blockers: 0,
        },
    );
    sm.apply(
        t + 1_000,
        WorkItemEvent::ImplementFinished(ImplementOutcome::CodeChange {
            head_sha: "sha-1".into(),
            base_sha: "main-1".into(),
        }),
    );

    let pause_effects = sm.apply(
        t + 2_000,
        WorkItemEvent::SlashCommandComment {
            author: "mikeacjones".into(),
            body: "/tsf pause".into(),
        },
    );
    assert_eq!(sm.phase(), &WorkItemPhase::PausedByOperator);
    assert!(pause_effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::CancelActiveRun { .. }
    )));
    assert!(pause_effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::ApplyLabels { labels } if labels.contains(&WorkItemLabel::TsfPaused)
    )));

    // Automated Triggers while paused must be ignored and keep PausedByOperator
    let pr_upd = sm.apply(
        t + 3_000,
        WorkItemEvent::PrUpdated {
            head_sha: "sha-2".into(),
            base_sha: "main-1".into(),
            is_draft: false,
            by_human: true,
        },
    );
    assert!(pr_upd.is_empty(), "PrUpdated must not emit effects while paused: {pr_upd:?}");
    assert_eq!(sm.phase(), &WorkItemPhase::PausedByOperator);

    let blocker_done = sm.apply(
        t + 4_000,
        WorkItemEvent::BlockerClosed {
            reason: BlockerCloseReason::Completed,
            remaining_open_blockers: 0,
        },
    );
    assert!(blocker_done.is_empty(), "BlockerClosed(Completed) must be ignored while paused");
    assert_eq!(sm.phase(), &WorkItemPhase::PausedByOperator);

    let blocker_np = sm.apply(
        t + 5_000,
        WorkItemEvent::BlockerClosed {
            reason: BlockerCloseReason::NotPlanned,
            remaining_open_blockers: 0,
        },
    );
    assert!(blocker_np.is_empty(), "BlockerClosed(NotPlanned) must be ignored while paused");
    assert_eq!(sm.phase(), &WorkItemPhase::PausedByOperator);

    let review_label = sm.apply(
        t + 6_000,
        WorkItemEvent::LabelAdded {
            label: "tsf:review".into(),
        },
    );
    assert!(review_label.is_empty(), "LabelAdded(tsf:review) must be ignored while paused");
    assert_eq!(sm.phase(), &WorkItemPhase::PausedByOperator);

    let human_review = sm.apply(
        t + 7_000,
        WorkItemEvent::HumanReviewSubmitted {
            changes_requested: true,
            approved: false,
        },
    );
    assert!(human_review.is_empty(), "HumanReviewSubmitted must be ignored while paused");
    assert_eq!(sm.phase(), &WorkItemPhase::PausedByOperator);

    // `/tsf retry` resumes execution cleanly and removes tsf:paused
    let retry_effects = sm.apply(
        t + 8_000,
        WorkItemEvent::SlashCommandComment {
            author: "mikeacjones".into(),
            body: "/tsf retry".into(),
        },
    );
    assert!(retry_effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::RemoveLabels { labels } if labels.contains(&WorkItemLabel::TsfPaused)
    )));
    assert!(retry_effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Check,
            ..
        }
    )));
    assert!(matches!(sm.phase(), WorkItemPhase::Running { task: WorkItemTask::Check, .. }));

    // 2. Standalone PR Work item paused via `/tsf pause` blocks PrMarkedReadyForReview & resumes on tsf:ready
    let mut pr_sm = WorkItemState::new(pr_review_config(), String::new());
    pr_sm.apply(
        t,
        WorkItemEvent::PrUpdated {
            head_sha: "pr-sha-1".into(),
            base_sha: "main-1".into(),
            is_draft: true,
            by_human: true,
        },
    );
    pr_sm.apply(
        t + 1_000,
        WorkItemEvent::SlashCommandComment {
            author: "mikeacjones".into(),
            body: "/tsf pause".into(),
        },
    );
    assert_eq!(pr_sm.phase(), &WorkItemPhase::PausedByOperator);

    let ready_for_review = pr_sm.apply(t + 2_000, WorkItemEvent::PrMarkedReadyForReview);
    assert!(
        ready_for_review.is_empty(),
        "PrMarkedReadyForReview must be ignored while paused"
    );
    assert_eq!(pr_sm.phase(), &WorkItemPhase::PausedByOperator);

    let resume_via_label = pr_sm.apply(
        t + 3_000,
        WorkItemEvent::LabelAdded {
            label: "tsf:ready".into(),
        },
    );
    assert!(resume_via_label.iter().any(|e| matches!(
        e,
        WorkItemEffect::RemoveLabels { labels } if labels.contains(&WorkItemLabel::TsfPaused)
    )));
    assert!(resume_via_label.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun { .. }
    )));
    assert!(matches!(pr_sm.phase(), WorkItemPhase::Running { .. }));
}

#[test]
fn quota_reset_utc_formatting_renders_rfc3339_and_unknown() {
    // Issue #64 exact dogfooding timestamp: 1797050801000 -> 2026-12-12T04:46:41Z
    assert_eq!(
        format_quota_reset_utc(Some(1_797_050_801_000)),
        "2026-12-12T04:46:41Z"
    );
    assert_eq!(format_quota_reset_utc(None), "unknown");
    assert_eq!(format_quota_reset_utc(Some(0)), "1970-01-01T00:00:00Z");
    // Leap-day boundary (2024 is a leap year).
    assert_eq!(
        format_quota_reset_utc(Some(1_709_251_199_000)),
        "2024-02-29T23:59:59Z"
    );
    assert_eq!(
        format_quota_reset_utc(Some(1_709_251_200_000)),
        "2024-03-01T00:00:00Z"
    );

    // State machine QuotaExhausted pinned comment uses human-readable RFC3339, never raw ms.
    let mut sm = WorkItemState::new(delivery_config(), "body-64".into());
    let reset_ms = 1_797_050_801_000u64;
    let now_ms = reset_ms - 60 * 60 * 1_000;
    sm.apply(
        now_ms,
        WorkItemEvent::TicketReady {
            issue_body_sha256: "body-64".into(),
            open_blockers: 0,
        },
    );
    let effects = sm.apply(
        now_ms + 1_000,
        WorkItemEvent::ImplementFinished(ImplementOutcome::QuotaExhausted {
            resets_at_ms: reset_ms,
        }),
    );
    assert!(effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::UpdatePinnedComment { message }
            if message.contains("2026-12-12T04:46:41Z") && !message.contains("1797050801000")
    )));
}

#[test]
fn skip_review_cancels_active_automated_review_run_in_human_merge_mode() {
    let mut sm = WorkItemState::new(delivery_config(), "body-72".into());
    let t = 10 * HOUR_MS;
    sm.apply(
        t,
        WorkItemEvent::TicketReady {
            issue_body_sha256: "body-72".into(),
            open_blockers: 0,
        },
    );
    sm.apply(
        t + 1_000,
        WorkItemEvent::ImplementFinished(ImplementOutcome::CodeChange {
            head_sha: "sha-72".into(),
            base_sha: "base-72".into(),
        }),
    );
    sm.apply(
        t + 2_000,
        WorkItemEvent::CheckFinished(CheckOutcome::Passed),
    );
    assert!(matches!(
        sm.phase(),
        WorkItemPhase::Running {
            task: WorkItemTask::AutomatedReview,
            ..
        }
    ));

    let effects = sm.apply(
        t + 3_000,
        WorkItemEvent::SlashCommandComment {
            author: DEFAULT_OPERATOR_LOGIN.into(),
            body: "/tsf skip-review hotfix verified manually".into(),
        },
    );
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, WorkItemEffect::CancelActiveRun { .. })),
        "expected /tsf skip-review to cancel active AutomatedReview run; effects={effects:?}"
    );
    assert!(effects.iter().any(|e| matches!(
        e,
        WorkItemEffect::PublishCheckRun {
            check_name: "tsf/automated-review",
            conclusion: CheckRunConclusion::Neutral,
            ..
        }
    )));
}
