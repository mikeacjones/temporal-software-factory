//! Pure, clock-injected (`now_ms: u64`) Work item policy engine for Phase 1 `delivery`
//! and standalone `pr-review` lifecycles (Spec §2.1, §2.3, ADR-0009).
//!
//! Zero I/O, zero `SystemTime`, zero `HashMap`/`HashSet` — designed to run in `< 0.5s`
//! in unit tests and deterministically inside Temporal `WorkItemWorkflow`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::AutonomyMode;
use crate::fault::{
    CheckRunConclusion, FaultCode, FaultContext, MAX_QUOTA_WAIT_MS, RetryAction, SurfacingMode,
    WorkItemLabel, classify_fault,
};
use crate::triage::{CheckFailureTriageInput, TriageDecision, evaluate_six_gate_triage};

/// Default per-epoch automated `Rework` attempt ceiling (Spec §2.3).
pub const DEFAULT_MAX_REWORK_ATTEMPTS: u8 = 3;

/// Default authorized operator GitHub login for `/tsf` slash commands (Spec §2.3).
pub const DEFAULT_OPERATOR_LOGIN: &str = "mikeacjones";

/// Default waking-hour stall deadline for human PR review (Spec §2.1).
pub const DEFAULT_STALL_WAKING_HOURS: u32 = 8;

/// Quiet-hours configuration for computing waking-hour stall deadlines purely from `now_ms: u64`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuietHoursConfig {
    /// Fixed local timezone offset from UTC in minutes (e.g., `-480` for UTC-8, `0` for UTC).
    pub tz_offset_minutes: i32,
    /// Local hour (`0..24`) when quiet hours begin (e.g., `22` for 22:00).
    pub quiet_start_hour: u8,
    /// Local hour (`0..24`) when quiet hours end (e.g., `7` for 07:00).
    pub quiet_end_hour: u8,
    /// Number of waking hours before a review-ready PR triggers a stall reminder (default `8`).
    pub waking_stall_hours: u32,
}

impl Default for QuietHoursConfig {
    fn default() -> Self {
        Self {
            tz_offset_minutes: 0,
            quiet_start_hour: 22,
            quiet_end_hour: 7,
            waking_stall_hours: DEFAULT_STALL_WAKING_HOURS,
        }
    }
}

impl QuietHoursConfig {
    /// Operator quiet-hours window (`22:00..08:00` Eastern `UTC-5`, `8` waking hours).
    pub const fn america_new_york_default() -> Self {
        Self {
            tz_offset_minutes: -300,
            quiet_start_hour: 22,
            quiet_end_hour: 8,
            waking_stall_hours: DEFAULT_STALL_WAKING_HOURS,
        }
    }
}

/// Compute the Unix millisecond timestamp when `waking_hours` of non-quiet time have
/// elapsed starting at `start_ms`, skipping `[quiet_start_hour, quiet_end_hour)` in local time.
pub fn compute_waking_deadline_ms(
    start_ms: u64,
    waking_hours: u32,
    quiet: &QuietHoursConfig,
) -> u64 {
    compute_waking_deadline_for_budget_ms(
        start_ms,
        u64::from(waking_hours).saturating_mul(3_600_000),
        quiet,
    )
}

/// Compute the Unix millisecond timestamp when `waking_budget_ms` of non-quiet time have
/// elapsed starting at `start_ms`, skipping `[quiet_start_hour, quiet_end_hour)` in local time.
pub fn compute_waking_deadline_for_budget_ms(
    start_ms: u64,
    waking_budget_ms: u64,
    quiet: &QuietHoursConfig,
) -> u64 {
    const HOUR_MS: i128 = 3_600_000;
    const DAY_MS: i128 = 24 * HOUR_MS;

    let mut remaining_ms = waking_budget_ms;
    if remaining_ms == 0 {
        return start_ms;
    }

    let qs = i128::from(quiet.quiet_start_hour % 24) * HOUR_MS;
    let qe = i128::from(quiet.quiet_end_hour % 24) * HOUR_MS;
    if qs == qe {
        return start_ms.saturating_add(remaining_ms);
    }

    let tz_offset_ms = i128::from(quiet.tz_offset_minutes) * 60_000;
    let mut cur_ms = start_ms;

    while remaining_ms > 0 {
        let local_ms = i128::from(cur_ms) + tz_offset_ms;
        let tod_ms = local_ms.rem_euclid(DAY_MS);

        if qs > qe {
            // Overnight quiet window (e.g., 22:00 .. 07:00)
            if tod_ms >= qs || tod_ms < qe {
                let skip_ms = if tod_ms < qe {
                    qe - tod_ms
                } else {
                    DAY_MS - tod_ms + qe
                };
                cur_ms = cur_ms.saturating_add(skip_ms as u64);
            } else {
                let avail_ms = (qs - tod_ms) as u64;
                let step = remaining_ms.min(avail_ms);
                cur_ms = cur_ms.saturating_add(step);
                remaining_ms -= step;
            }
        } else {
            // Same-day quiet window (e.g., 01:00 .. 06:00)
            if tod_ms >= qs && tod_ms < qe {
                let skip_ms = (qe - tod_ms) as u64;
                cur_ms = cur_ms.saturating_add(skip_ms);
            } else {
                let avail_ms = if tod_ms < qs {
                    (qs - tod_ms) as u64
                } else {
                    (DAY_MS - tod_ms + qs) as u64
                };
                let step = remaining_ms.min(avail_ms);
                cur_ms = cur_ms.saturating_add(step);
                remaining_ms -= step;
            }
        }
    }

    cur_ms
}

/// Format an optional Unix millisecond quota reset timestamp as human-readable UTC RFC3339
/// (e.g., `"2026-12-12T04:46:41Z"`), or `"unknown"` when `None` (`#64`).
///
/// Pure integer civil-date conversion (Howard Hinnant's algorithm); zero I/O or system clock.
pub fn format_quota_reset_utc(resets_at_ms: Option<u64>) -> String {
    let Some(ms) = resets_at_ms else {
        return "unknown".to_string();
    };
    let total_secs = ms / 1_000;
    let days = (total_secs / 86_400) as i64;
    let rem_secs = total_secs % 86_400;
    let hour = rem_secs / 3_600;
    let minute = (rem_secs % 3_600) / 60;
    let second = rem_secs % 60;

    // Howard Hinnant's civil-from-days algorithm (days since 1970-01-01 -> proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Authorized `/tsf` slash commands recognized in Ticket tracker / Git host comments (Spec §2.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlashCommand {
    Retry,
    Rework { instructions: Option<String> },
    Review,
    Verify,
    SkipReview { reason: String },
    SkipVerify { reason: String },
    Explore,
    Decompose,
    ApprovePlan,
    Pause,
    StageRelease { version_spec: Option<String> },
}

/// Errors produced when parsing a comment body for a `/tsf` slash command.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SlashCommandParseError {
    #[error("comment does not contain a /tsf slash command")]
    NotACommand,
    #[error("unknown /tsf subcommand '{0}'")]
    UnknownCommand(String),
    #[error("/tsf {command} requires a non-empty reason")]
    MissingReason { command: &'static str },
    #[error("/tsf {command} invalid argument '{value}': {detail}")]
    InvalidArgument {
        command: &'static str,
        value: String,
        detail: &'static str,
    },
}

/// Parse the first `/tsf <subcommand> [args...]` directive from a comment body.
///
/// For `/tsf rework`, preserves both inline instructions on the directive line and any
/// subsequent lines in the comment body (e.g. pasted CI failure logs, code blocks, or
/// bulleted checklists) so multi-line operator directives are never silently truncated.
pub fn parse_slash_command(comment_body: &str) -> Result<SlashCommand, SlashCommandParseError> {
    let lines: Vec<&str> = comment_body.lines().collect();
    let (cmd_idx, cmd_line) = lines
        .iter()
        .enumerate()
        .find_map(|(idx, raw)| {
            let trimmed = raw.trim();
            (trimmed == "/tsf" || trimmed.starts_with("/tsf ")).then_some((idx, trimmed))
        })
        .ok_or(SlashCommandParseError::NotACommand)?;

    let rest = cmd_line.strip_prefix("/tsf").unwrap_or("").trim();
    if rest.is_empty() {
        return Err(SlashCommandParseError::UnknownCommand(String::new()));
    }

    let (verb, tail) = match rest.split_once(char::is_whitespace) {
        Some((v, t)) => (v.trim(), t.trim()),
        None => (rest, ""),
    };

    match verb {
        "retry" => Ok(SlashCommand::Retry),
        "rework" => {
            let trailing_lines = &lines[cmd_idx + 1..];
            let trailing_joined = trailing_lines.join("\n");
            let trailing_trimmed_end = trailing_joined.trim_end();
            let instructions = match (tail.is_empty(), trailing_trimmed_end.trim().is_empty()) {
                (true, true) => None,
                (false, true) => Some(tail.to_string()),
                (true, false) => Some(
                    trailing_trimmed_end
                        .trim_start_matches('\n')
                        .to_string(),
                ),
                (false, false) => Some(format!("{tail}\n{trailing_trimmed_end}")),
            };
            Ok(SlashCommand::Rework { instructions })
        }
        "review" => Ok(SlashCommand::Review),
        "verify" => Ok(SlashCommand::Verify),
        "skip-review" => {
            if tail.is_empty() {
                Err(SlashCommandParseError::MissingReason {
                    command: "skip-review",
                })
            } else {
                Ok(SlashCommand::SkipReview {
                    reason: tail.to_string(),
                })
            }
        }
        "skip-verify" => {
            if tail.is_empty() {
                Err(SlashCommandParseError::MissingReason {
                    command: "skip-verify",
                })
            } else {
                Ok(SlashCommand::SkipVerify {
                    reason: tail.to_string(),
                })
            }
        }
        "explore" => Ok(SlashCommand::Explore),
        "decompose" => Ok(SlashCommand::Decompose),
        "approve-plan" => Ok(SlashCommand::ApprovePlan),
        "pause" => Ok(SlashCommand::Pause),
        "stage-release" => {
            if tail.is_empty() {
                Ok(SlashCommand::StageRelease { version_spec: None })
            } else {
                let mut tokens = tail.split_whitespace();
                let spec = tokens.next().unwrap_or("");
                if tokens.next().is_some() || !is_valid_stage_release_spec(spec) {
                    Err(SlashCommandParseError::InvalidArgument {
                        command: "stage-release",
                        value: tail.to_string(),
                        detail: "expected 'patch', 'minor', 'major', or strict SemVer 'X.Y.Z'",
                    })
                } else {
                    Ok(SlashCommand::StageRelease {
                        version_spec: Some(spec.to_string()),
                    })
                }
            }
        }
        other => Err(SlashCommandParseError::UnknownCommand(other.to_string())),
    }
}

fn is_valid_stage_release_spec(spec: &str) -> bool {
    if matches!(spec, "patch" | "minor" | "major") {
        return true;
    }
    let candidate = if spec.starts_with('v') {
        spec.to_string()
    } else {
        format!("v{spec}")
    };
    crate::public_release::SemverReleaseTag::parse(&candidate).is_some()
}

/// Extract an explicit `plan_sha256` digest from a `/tsf approve-plan <sha256>` or
/// `/tsf approve-plan plan_sha256=<sha256>` command comment (Spec §8.3, ADR-0019).
///
/// Returns `None` for legacy bare `/tsf approve-plan` commands or malformed tokens so
/// feature parent workitems fail closed unless an exact matching `plan_sha256` is supplied.
pub fn parse_approve_plan_sha256(comment_body: &str) -> Option<String> {
    let cmd_line = comment_body
        .lines()
        .map(str::trim)
        .find(|line| *line == "/tsf" || line.starts_with("/tsf "))?;
    let rest = cmd_line.strip_prefix("/tsf")?.trim();
    let (verb, tail) = rest.split_once(char::is_whitespace)?;
    if verb.trim() != "approve-plan" {
        return None;
    }
    let mut tokens = tail.split_whitespace();
    let first = tokens.next()?;
    if tokens.next().is_some() {
        return None;
    }
    let digest = first
        .strip_prefix("plan_sha256=")
        .or_else(|| first.strip_prefix("sha256="))
        .unwrap_or(first)
        .trim();
    if digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(digest.to_ascii_lowercase())
    } else {
        None
    }
}

/// Lifecycle kind of a tracked Work item (Spec §1.2, §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkItemKind {
    Delivery,
    PrReview,
    Inception,
    PublicRelease,
    Planning,
}

impl WorkItemKind {
    /// Returns `true` for issue/ticket-driven Work items (`Delivery` and `Planning`) that share
    /// the single-writer `workitem/<owner>/<repo>/issue/<n>` lifecycle.
    pub const fn is_ticket_workitem(self) -> bool {
        matches!(self, Self::Delivery | Self::Planning)
    }
}

/// Factory Task currently executing or scheduled on a Work item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkItemTask {
    Implement,
    Check,
    AdversarialVerify,
    AutomatedReview,
    Rework,
    Explore,
    Decompose,
}

/// Durable timers scheduled by the Work item state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkItemTimer {
    QuotaReset,
    HumanReviewStall,
}

/// Current lifecycle phase of a Work item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkItemPhase {
    Idle,
    BlockedOnDependencies {
        open_blockers: u32,
    },
    Running {
        task: WorkItemTask,
        head_sha: Option<String>,
    },
    AwaitingClarification {
        prompt_rev: u32,
        issue_body_sha256: String,
    },
    PausedQuota {
        resume_task: WorkItemTask,
        resume_at_ms: u64,
    },
    PausedByOperator,
    AwaitingHumanReview {
        pr_head_sha: String,
        stall_deadline_ms: u64,
    },
    ReadyToAutonomousMerge {
        pr_head_sha: String,
    },
    ReportOnlyIdle {
        last_reviewed_sha: Option<String>,
    },
    Halted {
        fault: FaultCode,
        resume_task: Option<WorkItemTask>,
    },
    Completed,
}

/// Static policy parameters injected into a Work item state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkItemPolicyConfig {
    pub kind: WorkItemKind,
    pub autonomy_mode: AutonomyMode,
    pub operator_login: String,
    pub max_rework_attempts: u8,
    pub adversarial_enabled: bool,
    pub flaky_reruns: u8,
    pub quiet_hours: QuietHoursConfig,
}

impl Default for WorkItemPolicyConfig {
    fn default() -> Self {
        Self {
            kind: WorkItemKind::Delivery,
            autonomy_mode: AutonomyMode::HumanMerge,
            operator_login: DEFAULT_OPERATOR_LOGIN.into(),
            max_rework_attempts: DEFAULT_MAX_REWORK_ATTEMPTS,
            adversarial_enabled: false,
            flaky_reruns: 1,
            quiet_hours: QuietHoursConfig::default(),
        }
    }
}

/// Reason a blocking ticket was closed (Spec §2.1 `Implement` reverse-dependency wakeup).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockerCloseReason {
    Completed,
    NotPlanned,
    Duplicate,
}

/// Result of an `Implement` Run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImplementOutcome {
    CodeChange { head_sha: String, base_sha: String },
    NeedsClarification { question: String },
    QuotaExhausted { resets_at_ms: u64 },
    Fault { fault_code: FaultCode },
}

/// Result of a deterministic `Check` Brake Run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    Passed,
    Failed(Box<CheckFailureTriageInput>),
    QuotaExhausted { resets_at_ms: u64 },
}

/// Result of `AdversarialVerify` or cold `AutomatedReview` Brake Run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrakeOutcome {
    Passed,
    Failed { blocking_count: u32 },
    QuotaExhausted { resets_at_ms: u64 },
    Fault { fault_code: FaultCode },
}

/// Result of a `Rework` Run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReworkOutcome {
    CodeChange { head_sha: String, base_sha: String },
    NeedsClarification { question: String },
    QuotaExhausted { resets_at_ms: u64 },
    Fault { fault_code: FaultCode },
}

/// External Trigger or child Run completion fed into [`WorkItemState::apply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkItemEvent {
    TicketReady {
        issue_body_sha256: String,
        open_blockers: u32,
    },
    BlockerClosed {
        reason: BlockerCloseReason,
        remaining_open_blockers: u32,
    },
    PrUpdated {
        head_sha: String,
        base_sha: String,
        is_draft: bool,
        by_human: bool,
    },
    PrMarkedReadyForReview,
    LabelAdded {
        label: String,
    },
    HumanReviewSubmitted {
        changes_requested: bool,
        approved: bool,
    },
    HumanClarificationReply {
        observed_prompt_rev: u32,
        current_issue_body_sha256: String,
    },
    SlashCommandComment {
        author: String,
        body: String,
    },
    ImplementFinished(ImplementOutcome),
    CheckFinished(CheckOutcome),
    AdversarialFinished(BrakeOutcome),
    AutomatedReviewFinished(BrakeOutcome),
    ReworkFinished(ReworkOutcome),
    TimerFired(WorkItemTimer),
    PrMerged,
}

/// Deterministic side-effect directive emitted by [`WorkItemState::apply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkItemEffect {
    StartRun {
        run_seq: u64,
        task: WorkItemTask,
        epoch_id: u32,
        head_sha: Option<String>,
        instructions: Option<String>,
    },
    CancelActiveRun {
        run_seq: u64,
        reason: String,
    },
    PublishCheckRun {
        check_name: &'static str,
        conclusion: CheckRunConclusion,
        summary: String,
    },
    MarkPrReadyForReview,
    RequestHumanReview {
        reviewer: String,
    },
    TriggerAutonomousSquashMerge {
        head_sha: String,
    },
    ScheduleTimer {
        timer: WorkItemTimer,
        fire_at_ms: u64,
    },
    CancelTimer {
        timer: WorkItemTimer,
    },
    UpdatePinnedComment {
        message: String,
    },
    EscalateLoud {
        mention: String,
        labels: BTreeSet<WorkItemLabel>,
        message: String,
    },
    ApplyLabels {
        labels: BTreeSet<WorkItemLabel>,
    },
    RemoveLabels {
        labels: BTreeSet<WorkItemLabel>,
    },
    RecordFlakeSighting {
        failure_sig_hash: String,
    },
    RequestBaseCheck {
        base_sha: String,
        failure_sig_hash: String,
    },
    TriggerGlobalOps {
        fault: FaultCode,
        send_terminal_notifier: bool,
    },
    RejectHitlRevisionMismatch {
        expected_prompt_rev: u32,
        observed_prompt_rev: u32,
        expected_body_sha: String,
        observed_body_sha: String,
    },
    IgnoreUnauthorizedCommand {
        author: String,
    },
    PromoteDecomposeSubIssues,
}

/// Pure, serializable state of a single Work item (`delivery` or `pr-review`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkItemState {
    config: WorkItemPolicyConfig,
    phase: WorkItemPhase,
    epoch_id: u32,
    rework_attempts_in_epoch: u8,
    total_lifetime_runs: u32,
    next_run_seq: u64,
    active_run_seq: Option<u64>,
    prompt_rev: u32,
    issue_body_sha256: String,
    head_sha: Option<String>,
    base_sha: Option<String>,
    pr_is_draft: bool,
    has_tsf_ready_label: bool,
    has_tsf_review_label: bool,
    consecutive_runner_faults: u8,
    seen_failure_signatures_in_epoch: BTreeSet<String>,
    reviewed_shas: BTreeSet<String>,
}

impl WorkItemState {
    /// Initialize a new Work item state machine in `Idle` at epoch `1`.
    pub fn new(config: WorkItemPolicyConfig, issue_body_sha256: String) -> Self {
        let pr_is_draft = config.kind.is_ticket_workitem();
        Self {
            config,
            phase: WorkItemPhase::Idle,
            epoch_id: 1,
            rework_attempts_in_epoch: 0,
            total_lifetime_runs: 0,
            next_run_seq: 1,
            active_run_seq: None,
            prompt_rev: 0,
            issue_body_sha256,
            head_sha: None,
            base_sha: None,
            pr_is_draft,
            has_tsf_ready_label: false,
            has_tsf_review_label: false,
            consecutive_runner_faults: 0,
            seen_failure_signatures_in_epoch: BTreeSet::new(),
            reviewed_shas: BTreeSet::new(),
        }
    }

    pub fn phase(&self) -> &WorkItemPhase {
        &self.phase
    }

    pub fn epoch_id(&self) -> u32 {
        self.epoch_id
    }

    pub fn rework_attempts_in_epoch(&self) -> u8 {
        self.rework_attempts_in_epoch
    }

    pub fn total_lifetime_runs(&self) -> u32 {
        self.total_lifetime_runs
    }

    pub fn prompt_rev(&self) -> u32 {
        self.prompt_rev
    }

    pub fn head_sha(&self) -> Option<&str> {
        self.head_sha.as_deref()
    }

    /// Deterministically process one event at `now_ms`, returning ordered side-effect directives.
    pub fn apply(&mut self, now_ms: u64, event: WorkItemEvent) -> Vec<WorkItemEffect> {
        let mut effects = Vec::new();

        match event {
            WorkItemEvent::TicketReady {
                issue_body_sha256,
                open_blockers,
            } => {
                self.issue_body_sha256 = issue_body_sha256;
                self.has_tsf_ready_label = true;
                if self.phase == WorkItemPhase::PausedByOperator {
                    effects.push(WorkItemEffect::RemoveLabels {
                        labels: one_label(WorkItemLabel::TsfPaused),
                    });
                }
                if open_blockers > 0 {
                    self.phase = WorkItemPhase::BlockedOnDependencies { open_blockers };
                    effects.push(WorkItemEffect::UpdatePinnedComment {
                        message: format!("waiting on {open_blockers} open blocker(s)"),
                    });
                } else {
                    self.start_task(WorkItemTask::Implement, None, &mut effects);
                }
            }

            WorkItemEvent::BlockerClosed {
                reason,
                remaining_open_blockers,
            } => {
                if self.phase == WorkItemPhase::PausedByOperator {
                    return effects;
                }
                match reason {
                    BlockerCloseReason::Completed => {
                        if remaining_open_blockers == 0 && self.has_tsf_ready_label {
                            if matches!(
                                self.phase,
                                WorkItemPhase::BlockedOnDependencies { .. } | WorkItemPhase::Idle
                            ) {
                                self.start_task(WorkItemTask::Implement, None, &mut effects);
                            }
                        } else if remaining_open_blockers > 0 {
                            self.phase = WorkItemPhase::BlockedOnDependencies {
                                open_blockers: remaining_open_blockers,
                            };
                        }
                    }
                    BlockerCloseReason::NotPlanned | BlockerCloseReason::Duplicate => {
                        self.phase = WorkItemPhase::Halted {
                            fault: FaultCode::NeedsClarification,
                            resume_task: Some(WorkItemTask::Implement),
                        };
                        effects.push(WorkItemEffect::EscalateLoud {
                            mention: self.config.operator_login.clone(),
                            labels: one_label(WorkItemLabel::NeedsHuman),
                            message: format!(
                                "blocking issue closed as {reason:?}; human confirmation required"
                            ),
                        });
                    }
                }
            }

            WorkItemEvent::PrUpdated {
                head_sha,
                base_sha,
                is_draft,
                by_human,
            } => {
                let sha_changed = self.head_sha.as_deref() != Some(head_sha.as_str());
                self.head_sha = Some(head_sha.clone());
                self.base_sha = Some(base_sha);
                self.pr_is_draft = is_draft;

                if self.phase == WorkItemPhase::PausedByOperator {
                    return effects;
                }

                // Cancel superseded in-flight Check / Adversarial / AutomatedReview immediately
                if sha_changed
                    && let Some(run_seq) = self.active_run_seq
                    && matches!(
                        self.phase,
                        WorkItemPhase::Running {
                            task: WorkItemTask::Check
                                | WorkItemTask::AdversarialVerify
                                | WorkItemTask::AutomatedReview,
                            ..
                        }
                    )
                {
                    effects.push(WorkItemEffect::CancelActiveRun {
                        run_seq,
                        reason: format!("superseded by new head_sha {head_sha}"),
                    });
                    self.active_run_seq = None;
                }

                if by_human && self.config.kind.is_ticket_workitem() {
                    self.reset_epoch(&mut effects);
                }

                if sha_changed || self.active_run_seq.is_none() {
                    self.start_task(WorkItemTask::Check, None, &mut effects);
                }
            }

            WorkItemEvent::PrMarkedReadyForReview => {
                self.pr_is_draft = false;
                if self.phase == WorkItemPhase::PausedByOperator {
                    return effects;
                }
                if self.config.kind == WorkItemKind::PrReview
                    && self.active_run_seq.is_none()
                    && let Some(sha) = self.head_sha.clone()
                    && !self.reviewed_shas.contains(&sha)
                {
                    self.start_task(WorkItemTask::AutomatedReview, None, &mut effects);
                }
            }

            WorkItemEvent::LabelAdded { label } => {
                if label == "tsf:ready" {
                    self.has_tsf_ready_label = true;
                    let resume_task = self.default_resume_task();
                    self.reset_epoch(&mut effects);
                    self.start_task(resume_task, None, &mut effects);
                } else if label == "tsf:review" {
                    self.has_tsf_review_label = true;
                    if self.phase == WorkItemPhase::PausedByOperator {
                        return effects;
                    }
                    if self.active_run_seq.is_none() && self.head_sha.is_some() {
                        self.start_task(WorkItemTask::AutomatedReview, None, &mut effects);
                    }
                }
            }

            WorkItemEvent::HumanReviewSubmitted {
                changes_requested,
                approved,
            } => {
                if self.phase == WorkItemPhase::PausedByOperator {
                    return effects;
                }
                effects.push(WorkItemEffect::CancelTimer {
                    timer: WorkItemTimer::HumanReviewStall,
                });
                if changes_requested {
                    self.reset_epoch(&mut effects);
                    self.start_task(WorkItemTask::Rework, None, &mut effects);
                } else if approved {
                    effects.push(WorkItemEffect::UpdatePinnedComment {
                        message: "human review approved; ready for merge".into(),
                    });
                }
            }

            WorkItemEvent::HumanClarificationReply {
                observed_prompt_rev,
                current_issue_body_sha256,
            } => {
                if let WorkItemPhase::AwaitingClarification {
                    prompt_rev,
                    issue_body_sha256,
                } = &self.phase
                {
                    if observed_prompt_rev != *prompt_rev
                        || current_issue_body_sha256 != *issue_body_sha256
                    {
                        effects.push(WorkItemEffect::RejectHitlRevisionMismatch {
                            expected_prompt_rev: *prompt_rev,
                            observed_prompt_rev,
                            expected_body_sha: issue_body_sha256.clone(),
                            observed_body_sha: current_issue_body_sha256,
                        });
                        effects.push(WorkItemEffect::UpdatePinnedComment {
                            message: "clarification reply ignored: prompt_rev or issue_body_sha256 mismatch".into(),
                        });
                    } else {
                        self.issue_body_sha256 = current_issue_body_sha256;
                        effects.push(WorkItemEffect::RemoveLabels {
                            labels: one_label(WorkItemLabel::NeedsHuman),
                        });
                        let task = if self.head_sha.is_some() {
                            WorkItemTask::Rework
                        } else {
                            WorkItemTask::Implement
                        };
                        self.start_task(task, None, &mut effects);
                    }
                }
            }

            WorkItemEvent::SlashCommandComment { author, body } => {
                self.handle_slash_command(&author, &body, &mut effects);
            }

            WorkItemEvent::ImplementFinished(outcome) => {
                self.active_run_seq = None;
                if self.phase == WorkItemPhase::PausedByOperator {
                    if let ImplementOutcome::CodeChange { head_sha, base_sha } = outcome {
                        self.head_sha = Some(head_sha);
                        self.base_sha = Some(base_sha);
                    }
                    return effects;
                }
                match outcome {
                    ImplementOutcome::CodeChange { head_sha, base_sha } => {
                        self.consecutive_runner_faults = 0;
                        self.head_sha = Some(head_sha);
                        self.base_sha = Some(base_sha);
                        self.start_task(WorkItemTask::Check, None, &mut effects);
                    }
                    ImplementOutcome::NeedsClarification { question } => {
                        self.park_for_clarification(&question, &mut effects);
                    }
                    ImplementOutcome::QuotaExhausted { resets_at_ms } => {
                        self.handle_quota_exhausted(
                            now_ms,
                            resets_at_ms,
                            WorkItemTask::Implement,
                            &mut effects,
                        );
                    }
                    ImplementOutcome::Fault { fault_code } => {
                        self.handle_run_fault(fault_code, WorkItemTask::Implement, &mut effects);
                    }
                }
            }

            WorkItemEvent::CheckFinished(outcome) => {
                self.active_run_seq = None;
                if self.phase == WorkItemPhase::PausedByOperator {
                    return effects;
                }
                match outcome {
                    CheckOutcome::Passed => {
                        self.consecutive_runner_faults = 0;
                        effects.push(WorkItemEffect::PublishCheckRun {
                            check_name: "tsf/check",
                            conclusion: CheckRunConclusion::Success,
                            summary: "all deterministic checks passed".into(),
                        });
                        self.advance_after_check_passed(&mut effects);
                    }
                    CheckOutcome::Failed(mut triage_input) => {
                        // Synchronize state-owned epoch signatures, runner fault count, and config into triage.
                        triage_input
                            .seen_signatures_in_epoch
                            .extend(self.seen_failure_signatures_in_epoch.iter().cloned());
                        triage_input.consecutive_runner_faults = self.consecutive_runner_faults;
                        triage_input.flaky_reruns_allowed = self.config.flaky_reruns;
                        triage_input.autonomy_mode = self.config.autonomy_mode;

                        let decision = evaluate_six_gate_triage(&triage_input);
                        self.apply_check_triage_decision(decision, &mut effects);
                    }
                    CheckOutcome::QuotaExhausted { resets_at_ms } => {
                        self.handle_quota_exhausted(
                            now_ms,
                            resets_at_ms,
                            WorkItemTask::Check,
                            &mut effects,
                        );
                    }
                }
            }

            WorkItemEvent::AdversarialFinished(outcome) => {
                self.active_run_seq = None;
                if self.phase == WorkItemPhase::PausedByOperator {
                    return effects;
                }
                match outcome {
                    BrakeOutcome::Passed => {
                        self.consecutive_runner_faults = 0;
                        effects.push(WorkItemEffect::PublishCheckRun {
                            check_name: "tsf/adversarial-verify",
                            conclusion: CheckRunConclusion::Success,
                            summary: "adversarial verification passed".into(),
                        });
                        self.start_task(WorkItemTask::AutomatedReview, None, &mut effects);
                    }
                    BrakeOutcome::Failed { blocking_count } => {
                        effects.push(WorkItemEffect::PublishCheckRun {
                            check_name: "tsf/adversarial-verify",
                            conclusion: CheckRunConclusion::Failure,
                            summary: format!(
                                "adversarial verification found {blocking_count} blocking defect(s)"
                            ),
                        });
                        self.wake_automated_rework(FaultCode::AdversarialFailed, &mut effects);
                    }
                    BrakeOutcome::QuotaExhausted { resets_at_ms } => {
                        self.handle_quota_exhausted(
                            now_ms,
                            resets_at_ms,
                            WorkItemTask::AdversarialVerify,
                            &mut effects,
                        );
                    }
                    BrakeOutcome::Fault { fault_code } => {
                        self.handle_run_fault(
                            fault_code,
                            WorkItemTask::AdversarialVerify,
                            &mut effects,
                        );
                    }
                }
            }

            WorkItemEvent::AutomatedReviewFinished(outcome) => {
                self.active_run_seq = None;
                if self.phase == WorkItemPhase::PausedByOperator {
                    return effects;
                }
                match outcome {
                    BrakeOutcome::Passed => {
                        self.consecutive_runner_faults = 0;
                        if let Some(sha) = self.head_sha.clone() {
                            self.reviewed_shas.insert(sha);
                        }
                        effects.push(WorkItemEffect::PublishCheckRun {
                            check_name: "tsf/automated-review",
                            conclusion: CheckRunConclusion::Success,
                            summary: "cold automated review passed with 0 blocking findings".into(),
                        });
                        self.handoff_after_all_brakes_passed(now_ms, &mut effects);
                    }
                    BrakeOutcome::Failed { blocking_count } => {
                        if let Some(sha) = self.head_sha.clone() {
                            self.reviewed_shas.insert(sha);
                        }
                        effects.push(WorkItemEffect::PublishCheckRun {
                            check_name: "tsf/automated-review",
                            conclusion: CheckRunConclusion::Failure,
                            summary: format!(
                                "cold automated review found {blocking_count} blocking finding(s)"
                            ),
                        });
                        if self.config.kind == WorkItemKind::PrReview {
                            // Standalone human PRs are report-only; never auto-wake Rework.
                            self.phase = WorkItemPhase::ReportOnlyIdle {
                                last_reviewed_sha: self.head_sha.clone(),
                            };
                            effects.push(WorkItemEffect::UpdatePinnedComment {
                                message: format!(
                                    "standalone PR cold review posted {blocking_count} blocking finding(s); reply `/tsf rework` to opt into automated fixes"
                                ),
                            });
                        } else {
                            self.wake_automated_rework(
                                FaultCode::ReviewChangesRequested,
                                &mut effects,
                            );
                        }
                    }
                    BrakeOutcome::QuotaExhausted { resets_at_ms } => {
                        self.handle_quota_exhausted(
                            now_ms,
                            resets_at_ms,
                            WorkItemTask::AutomatedReview,
                            &mut effects,
                        );
                    }
                    BrakeOutcome::Fault { fault_code } => {
                        self.handle_run_fault(
                            fault_code,
                            WorkItemTask::AutomatedReview,
                            &mut effects,
                        );
                    }
                }
            }

            WorkItemEvent::ReworkFinished(outcome) => {
                self.active_run_seq = None;
                if self.phase == WorkItemPhase::PausedByOperator {
                    if let ReworkOutcome::CodeChange { head_sha, base_sha } = outcome {
                        self.head_sha = Some(head_sha);
                        self.base_sha = Some(base_sha);
                    }
                    return effects;
                }
                match outcome {
                    ReworkOutcome::CodeChange { head_sha, base_sha } => {
                        self.consecutive_runner_faults = 0;
                        self.head_sha = Some(head_sha);
                        self.base_sha = Some(base_sha);
                        self.start_task(WorkItemTask::Check, None, &mut effects);
                    }
                    ReworkOutcome::NeedsClarification { question } => {
                        self.park_for_clarification(&question, &mut effects);
                    }
                    ReworkOutcome::QuotaExhausted { resets_at_ms } => {
                        self.handle_quota_exhausted(
                            now_ms,
                            resets_at_ms,
                            WorkItemTask::Rework,
                            &mut effects,
                        );
                    }
                    ReworkOutcome::Fault { fault_code } => {
                        self.handle_run_fault(fault_code, WorkItemTask::Rework, &mut effects);
                    }
                }
            }

            WorkItemEvent::TimerFired(timer) => match timer {
                WorkItemTimer::QuotaReset => {
                    if let WorkItemPhase::PausedQuota { resume_task, .. } = self.phase {
                        effects.push(WorkItemEffect::RemoveLabels {
                            labels: one_label(WorkItemLabel::TsfPausedQuota),
                        });
                        self.start_task(resume_task, None, &mut effects);
                    }
                }
                WorkItemTimer::HumanReviewStall => {
                    if let WorkItemPhase::AwaitingHumanReview {
                        pr_head_sha,
                        stall_deadline_ms,
                    } = &self.phase
                        && now_ms >= *stall_deadline_ms
                    {
                        effects.push(WorkItemEffect::UpdatePinnedComment {
                            message: format!(
                                "PR at {pr_head_sha} has waited {} waking hours for human review",
                                self.config.quiet_hours.waking_stall_hours
                            ),
                        });
                    }
                }
            },

            WorkItemEvent::PrMerged => {
                self.active_run_seq = None;
                effects.push(WorkItemEffect::CancelTimer {
                    timer: WorkItemTimer::HumanReviewStall,
                });
                self.phase = WorkItemPhase::Completed;
            }
        }

        effects
    }

    fn start_task(
        &mut self,
        task: WorkItemTask,
        instructions: Option<String>,
        effects: &mut Vec<WorkItemEffect>,
    ) {
        let run_seq = self.next_run_seq;
        self.next_run_seq += 1;
        self.total_lifetime_runs += 1;
        self.active_run_seq = Some(run_seq);
        self.phase = WorkItemPhase::Running {
            task,
            head_sha: self.head_sha.clone(),
        };
        effects.push(WorkItemEffect::StartRun {
            run_seq,
            task,
            epoch_id: self.epoch_id,
            head_sha: self.head_sha.clone(),
            instructions,
        });
    }

    fn reset_epoch(&mut self, effects: &mut Vec<WorkItemEffect>) {
        self.epoch_id += 1;
        self.rework_attempts_in_epoch = 0;
        self.consecutive_runner_faults = 0;
        self.seen_failure_signatures_in_epoch.clear();
        effects.push(WorkItemEffect::RemoveLabels {
            labels: [
                WorkItemLabel::NeedsHuman,
                WorkItemLabel::TsfFault,
                WorkItemLabel::TsfPaused,
            ]
            .into_iter()
            .collect(),
        });
    }

    fn default_resume_task(&self) -> WorkItemTask {
        match &self.phase {
            WorkItemPhase::Halted {
                resume_task: Some(task),
                ..
            } => *task,
            WorkItemPhase::PausedQuota { resume_task, .. } => *resume_task,
            _ if self.head_sha.is_some() => WorkItemTask::Check,
            _ => WorkItemTask::Implement,
        }
    }

    fn park_for_clarification(&mut self, question: &str, effects: &mut Vec<WorkItemEffect>) {
        self.prompt_rev += 1;
        let prompt_rev = self.prompt_rev;
        let issue_body_sha256 = self.issue_body_sha256.clone();
        self.phase = WorkItemPhase::AwaitingClarification {
            prompt_rev,
            issue_body_sha256,
        };
        effects.push(WorkItemEffect::EscalateLoud {
            mention: self.config.operator_login.clone(),
            labels: one_label(WorkItemLabel::NeedsHuman),
            message: format!("needs clarification (prompt_rev={prompt_rev}): {question}"),
        });
    }

    fn handle_quota_exhausted(
        &mut self,
        now_ms: u64,
        resets_at_ms: u64,
        resume_task: WorkItemTask,
        effects: &mut Vec<WorkItemEffect>,
    ) {
        let wait_ms = resets_at_ms.saturating_sub(now_ms);
        let decision = classify_fault(
            FaultCode::QuotaExhausted,
            &FaultContext {
                quota_wait_duration_ms: Some(wait_ms),
                autonomy_mode: self.config.autonomy_mode,
                ..FaultContext::default()
            },
        );

        if wait_ms <= MAX_QUOTA_WAIT_MS && decision.retry_action == RetryAction::WaitQuotaTimer {
            self.phase = WorkItemPhase::PausedQuota {
                resume_task,
                resume_at_ms: resets_at_ms,
            };
            effects.push(WorkItemEffect::ApplyLabels {
                labels: decision.surfacing.add_labels,
            });
            effects.push(WorkItemEffect::UpdatePinnedComment {
                message: format!(
                    "paused on quota reset until {}",
                    format_quota_reset_utc(Some(resets_at_ms))
                ),
            });
            effects.push(WorkItemEffect::ScheduleTimer {
                timer: WorkItemTimer::QuotaReset,
                fire_at_ms: resets_at_ms,
            });
        } else {
            self.phase = WorkItemPhase::Halted {
                fault: FaultCode::QuotaExhausted,
                resume_task: Some(resume_task),
            };
            effects.push(WorkItemEffect::EscalateLoud {
                mention: self.config.operator_login.clone(),
                labels: decision.surfacing.add_labels,
                message: format!(
                    "quota reset window ({wait_ms}ms) exceeds 24h ceiling; manual intervention required"
                ),
            });
        }
    }

    fn handle_run_fault(
        &mut self,
        fault_code: FaultCode,
        task: WorkItemTask,
        effects: &mut Vec<WorkItemEffect>,
    ) {
        let decision = classify_fault(
            fault_code,
            &FaultContext {
                consecutive_runner_faults: self.consecutive_runner_faults,
                autonomy_mode: self.config.autonomy_mode,
                ..FaultContext::default()
            },
        );

        if decision.global_ops.file_tsf_ops_ticket {
            effects.push(WorkItemEffect::TriggerGlobalOps {
                fault: fault_code,
                send_terminal_notifier: decision.global_ops.send_terminal_notifier,
            });
        }

        match decision.retry_action {
            RetryAction::FreshRunnerRetryOnce => {
                self.consecutive_runner_faults += 1;
                effects.push(WorkItemEffect::UpdatePinnedComment {
                    message: format!(
                        "quiet 1x fresh-Runner retry after {fault_code} (0 epoch strikes)"
                    ),
                });
                self.start_task(task, None, effects);
            }
            RetryAction::WakeRework => {
                self.wake_automated_rework(fault_code, effects);
            }
            RetryAction::BackoffRetry => {
                effects.push(WorkItemEffect::UpdatePinnedComment {
                    message: format!("transient fault {fault_code}; retrying with backoff"),
                });
                self.start_task(task, None, effects);
            }
            _ => {
                self.phase = WorkItemPhase::Halted {
                    fault: fault_code,
                    resume_task: Some(task),
                };
                if decision.surfacing.mode == SurfacingMode::LoudEscalation {
                    effects.push(WorkItemEffect::EscalateLoud {
                        mention: self.config.operator_login.clone(),
                        labels: decision.surfacing.add_labels,
                        message: format!("Work item halted on {fault_code}"),
                    });
                } else {
                    if !decision.surfacing.add_labels.is_empty() {
                        effects.push(WorkItemEffect::ApplyLabels {
                            labels: decision.surfacing.add_labels,
                        });
                    }
                    effects.push(WorkItemEffect::UpdatePinnedComment {
                        message: format!("Work item paused on {fault_code}"),
                    });
                }
            }
        }
    }

    fn advance_after_check_passed(&mut self, effects: &mut Vec<WorkItemEffect>) {
        match self.config.kind {
            WorkItemKind::Delivery | WorkItemKind::Planning => {
                if self.config.adversarial_enabled {
                    self.start_task(WorkItemTask::AdversarialVerify, None, effects);
                } else {
                    self.start_task(WorkItemTask::AutomatedReview, None, effects);
                }
            }
            WorkItemKind::PrReview => {
                let should_review = !self.pr_is_draft || self.has_tsf_review_label;
                if should_review
                    && self
                        .head_sha
                        .as_deref()
                        .is_some_and(|sha| !self.reviewed_shas.contains(sha))
                {
                    self.start_task(WorkItemTask::AutomatedReview, None, effects);
                } else {
                    self.phase = WorkItemPhase::ReportOnlyIdle {
                        last_reviewed_sha: None,
                    };
                    effects.push(WorkItemEffect::UpdatePinnedComment {
                        message: "tsf/check passed on Draft PR (cold review deferred until ready or tsf:review)".into(),
                    });
                }
            }
            WorkItemKind::Inception | WorkItemKind::PublicRelease => {}
        }
    }

    fn apply_check_triage_decision(
        &mut self,
        decision: TriageDecision,
        effects: &mut Vec<WorkItemEffect>,
    ) {
        match decision {
            TriageDecision::RetryFreshRunner { fault, .. } => {
                self.consecutive_runner_faults += 1;
                effects.push(WorkItemEffect::UpdatePinnedComment {
                    message: format!("gate 1 quiet 1x fresh-Runner retry after {fault}"),
                });
                self.start_task(WorkItemTask::Check, None, effects);
            }
            TriageDecision::RequestFlakyRerun { .. } => {
                effects.push(WorkItemEffect::UpdatePinnedComment {
                    message: "gate 4 requesting 1x fresh-Runner flaky rerun".into(),
                });
                self.start_task(WorkItemTask::Check, None, effects);
            }
            TriageDecision::ResolvedAsFlake {
                failure_sig_hash, ..
            } => {
                effects.push(WorkItemEffect::RecordFlakeSighting { failure_sig_hash });
                effects.push(WorkItemEffect::PublishCheckRun {
                    check_name: "tsf/check",
                    conclusion: CheckRunConclusion::Success,
                    summary: "check passed on Gate-4 flaky rerun".into(),
                });
                self.advance_after_check_passed(effects);
            }
            TriageDecision::RequestBaseCheck {
                base_sha,
                failure_sig_hash,
                ..
            } => {
                effects.push(WorkItemEffect::RequestBaseCheck {
                    base_sha,
                    failure_sig_hash,
                });
            }
            TriageDecision::Halt {
                fault,
                conclusion,
                reason,
                triggers_autonomy_demotion,
                ..
            } => {
                let policy = classify_fault(
                    fault,
                    &FaultContext {
                        consecutive_runner_faults: self.consecutive_runner_faults.max(1),
                        autonomy_mode: self.config.autonomy_mode,
                        ..FaultContext::default()
                    },
                );
                effects.push(WorkItemEffect::PublishCheckRun {
                    check_name: "tsf/check",
                    conclusion,
                    summary: reason.clone(),
                });
                self.phase = WorkItemPhase::Halted {
                    fault,
                    resume_task: Some(WorkItemTask::Check),
                };
                effects.push(WorkItemEffect::EscalateLoud {
                    mention: self.config.operator_login.clone(),
                    labels: policy.surfacing.add_labels,
                    message: reason,
                });
                if triggers_autonomy_demotion {
                    effects.push(WorkItemEffect::TriggerGlobalOps {
                        fault: FaultCode::AutonomyDemoted,
                        send_terminal_notifier: true,
                    });
                }
            }
            TriageDecision::WakeRework {
                fault,
                failure_sig_hash,
            } => {
                self.seen_failure_signatures_in_epoch
                    .insert(failure_sig_hash);
                effects.push(WorkItemEffect::PublishCheckRun {
                    check_name: "tsf/check",
                    conclusion: CheckRunConclusion::Failure,
                    summary: "deterministic check failed (passed all 6 triage gates)".into(),
                });
                if self.config.kind == WorkItemKind::PrReview {
                    self.phase = WorkItemPhase::ReportOnlyIdle {
                        last_reviewed_sha: None,
                    };
                    effects.push(WorkItemEffect::UpdatePinnedComment {
                        message: "tsf/check failed on standalone PR (opt-in `/tsf rework` to request automated fix)".into(),
                    });
                } else {
                    self.wake_automated_rework(fault, effects);
                }
            }
        }
    }

    fn wake_automated_rework(&mut self, fault: FaultCode, effects: &mut Vec<WorkItemEffect>) {
        if self.rework_attempts_in_epoch >= self.config.max_rework_attempts {
            let cap_policy = classify_fault(FaultCode::ReworkCapReached, &FaultContext::default());
            self.phase = WorkItemPhase::Halted {
                fault: FaultCode::ReworkCapReached,
                resume_task: Some(WorkItemTask::Rework),
            };
            effects.push(WorkItemEffect::EscalateLoud {
                mention: self.config.operator_login.clone(),
                labels: cap_policy.surfacing.add_labels,
                message: format!(
                    "rework cap reached ({}/{}) in epoch {} after {fault}",
                    self.rework_attempts_in_epoch, self.config.max_rework_attempts, self.epoch_id
                ),
            });
            return;
        }

        self.rework_attempts_in_epoch += 1;
        effects.push(WorkItemEffect::UpdatePinnedComment {
            message: format!(
                "starting automated Rework {}/{} in epoch {} ({fault})",
                self.rework_attempts_in_epoch, self.config.max_rework_attempts, self.epoch_id
            ),
        });
        self.start_task(WorkItemTask::Rework, None, effects);
    }

    fn handoff_after_all_brakes_passed(&mut self, now_ms: u64, effects: &mut Vec<WorkItemEffect>) {
        let head_sha = self.head_sha.clone().unwrap_or_default();

        match self.config.kind {
            WorkItemKind::Inception | WorkItemKind::PublicRelease => {}
            WorkItemKind::PrReview => {
                self.phase = WorkItemPhase::ReportOnlyIdle {
                    last_reviewed_sha: Some(head_sha),
                };
            }
            WorkItemKind::Delivery | WorkItemKind::Planning => match self.config.autonomy_mode {
                AutonomyMode::HumanMerge => {
                    // Ordering invariant (Spec §2.1 & ADR-0009):
                    // GraphQL markPullRequestReadyForReview MUST run BEFORE requesting review.
                    self.pr_is_draft = false;
                    effects.push(WorkItemEffect::MarkPrReadyForReview);
                    effects.push(WorkItemEffect::RequestHumanReview {
                        reviewer: self.config.operator_login.clone(),
                    });
                    let stall_deadline_ms = compute_waking_deadline_ms(
                        now_ms,
                        self.config.quiet_hours.waking_stall_hours,
                        &self.config.quiet_hours,
                    );
                    effects.push(WorkItemEffect::ScheduleTimer {
                        timer: WorkItemTimer::HumanReviewStall,
                        fire_at_ms: stall_deadline_ms,
                    });
                    self.phase = WorkItemPhase::AwaitingHumanReview {
                        pr_head_sha: head_sha,
                        stall_deadline_ms,
                    };
                }
                AutonomyMode::AutonomousSquash => {
                    self.pr_is_draft = false;
                    effects.push(WorkItemEffect::MarkPrReadyForReview);
                    effects.push(WorkItemEffect::TriggerAutonomousSquashMerge {
                        head_sha: head_sha.clone(),
                    });
                    self.phase = WorkItemPhase::ReadyToAutonomousMerge {
                        pr_head_sha: head_sha,
                    };
                }
            },
        }
    }

    fn handle_slash_command(
        &mut self,
        author: &str,
        body: &str,
        effects: &mut Vec<WorkItemEffect>,
    ) {
        let parsed = match parse_slash_command(body) {
            Ok(cmd) => cmd,
            Err(SlashCommandParseError::NotACommand) => return,
            Err(err) => {
                effects.push(WorkItemEffect::UpdatePinnedComment {
                    message: format!("ignored invalid /tsf command: {err}"),
                });
                return;
            }
        };

        if !author.eq_ignore_ascii_case(&self.config.operator_login) {
            effects.push(WorkItemEffect::IgnoreUnauthorizedCommand {
                author: author.to_string(),
            });
            return;
        }

        match parsed {
            SlashCommand::Retry => {
                let resume = self.default_resume_task();
                self.reset_epoch(effects);
                self.start_task(resume, None, effects);
            }
            SlashCommand::Rework { instructions } => {
                self.reset_epoch(effects);
                self.start_task(WorkItemTask::Rework, instructions, effects);
            }
            SlashCommand::Review => {
                self.start_task(WorkItemTask::AutomatedReview, None, effects);
            }
            SlashCommand::Verify => {
                self.start_task(WorkItemTask::AdversarialVerify, None, effects);
            }
            SlashCommand::SkipReview { reason } => {
                if self.config.autonomy_mode != AutonomyMode::HumanMerge {
                    effects.push(WorkItemEffect::UpdatePinnedComment {
                        message: "/tsf skip-review is only permitted on human_merge Projects"
                            .into(),
                    });
                    return;
                }
                if matches!(
                    self.phase,
                    WorkItemPhase::Running {
                        task: WorkItemTask::AutomatedReview,
                        ..
                    }
                ) && let Some(run_seq) = self.active_run_seq.take()
                {
                    effects.push(WorkItemEffect::CancelActiveRun {
                        run_seq,
                        reason: format!("operator issued /tsf skip-review: {reason}"),
                    });
                }
                effects.push(WorkItemEffect::PublishCheckRun {
                    check_name: "tsf/automated-review",
                    conclusion: CheckRunConclusion::Neutral,
                    summary: format!("skipped by {}: {reason}", self.config.operator_login),
                });
            }
            SlashCommand::SkipVerify { reason } => {
                if self.config.autonomy_mode != AutonomyMode::HumanMerge {
                    effects.push(WorkItemEffect::UpdatePinnedComment {
                        message: "/tsf skip-verify is only permitted on human_merge Projects"
                            .into(),
                    });
                    return;
                }
                effects.push(WorkItemEffect::PublishCheckRun {
                    check_name: "tsf/adversarial-verify",
                    conclusion: CheckRunConclusion::Neutral,
                    summary: format!("skipped by {}: {reason}", self.config.operator_login),
                });
            }
            SlashCommand::Explore => {
                self.start_task(WorkItemTask::Explore, None, effects);
            }
            SlashCommand::Decompose => {
                self.start_task(WorkItemTask::Decompose, None, effects);
            }
            SlashCommand::ApprovePlan => {
                effects.push(WorkItemEffect::PromoteDecomposeSubIssues);
            }
            SlashCommand::Pause => {
                if let Some(run_seq) = self.active_run_seq.take()
                    && matches!(
                        self.phase,
                        WorkItemPhase::Running {
                            task: WorkItemTask::Check,
                            ..
                        }
                    )
                {
                    effects.push(WorkItemEffect::CancelActiveRun {
                        run_seq,
                        reason: "operator issued /tsf pause".into(),
                    });
                }
                self.phase = WorkItemPhase::PausedByOperator;
                effects.push(WorkItemEffect::ApplyLabels {
                    labels: one_label(WorkItemLabel::TsfPaused),
                });
                effects.push(WorkItemEffect::UpdatePinnedComment {
                    message: "Work item paused by operator (/tsf pause)".into(),
                });
            }
            SlashCommand::StageRelease { .. } => {
                // `/tsf stage-release` is dispatched by webhook ingress directly to
                // `ReleaseStagingWorkflow` (`release-stage/<owner>/<primary>/<version>`).
            }
        }
    }
}

/// Evaluate the three Spec §2.3 `autonomous_squash` automatic auto-demotion circuit-breakers:
/// 1. Post-merge `Check` failure on `base_branch` (or `BaseBranchBroken`).
/// 2. Human push/merge of a `Revert` of a factory commit on `base_branch`.
/// 3. `>= 2` Work item failures (`false`) within the most recent rolling window of `5` outcomes.
pub fn should_demote_autonomous_squash(
    rolling_outcomes: &[bool],
    post_merge_check_failed: bool,
    human_reverted: bool,
) -> bool {
    if post_merge_check_failed || human_reverted {
        return true;
    }
    let window_start = rolling_outcomes.len().saturating_sub(5);
    let recent_failures = rolling_outcomes[window_start..]
        .iter()
        .filter(|&&passed| !passed)
        .count();
    recent_failures >= 2
}

fn one_label(label: WorkItemLabel) -> BTreeSet<WorkItemLabel> {
    let mut set = BTreeSet::new();
    set.insert(label);
    set
}

#[cfg(test)]
mod approve_plan_sha_tests {
    use super::*;

    #[test]
    fn parses_explicit_plan_sha256_and_rejects_legacy_bare_command() {
        let sha = "a".repeat(64);
        assert_eq!(parse_approve_plan_sha256("/tsf approve-plan"), None);
        assert_eq!(
            parse_approve_plan_sha256(&format!("/tsf approve-plan {sha}")),
            Some(sha.clone())
        );
        assert_eq!(
            parse_approve_plan_sha256(&format!("/tsf approve-plan plan_sha256={}", sha.to_uppercase())),
            Some(sha)
        );
        assert_eq!(parse_approve_plan_sha256("/tsf approve-plan not-a-sha"), None);
        assert_eq!(parse_approve_plan_sha256("/tsf approve-plan aaaa extra"), None);
    }
}
