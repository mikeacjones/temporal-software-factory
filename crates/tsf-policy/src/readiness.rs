//! Pure, deterministic policy for Phase 2B (`#50`, Spec §1.2, §1.4, §1.6, §2.1 #7/#11,
//! §2.2 #3, §3.4 Rungs 1–3, ADR-0012, ADR-0013):
//! - SQL graduation gate evaluator (`tsf ctl project readiness`) for Rungs 1, 2, and 3,
//! - Temporal Schedule ID (`tsf-sched/<project>/<repo>/<name>`) & workflow prefix
//!   (`sched/<project>/<name>`) builders and pure reconciliation diff planner,
//! - `Scout` two-layer duplicate prevention (`ticket_dedupe` Layer 1 + lexical/symbol/FTS5
//!   similarity Layer 2 downgrade to `tsf:intake` `possible-duplicate-of #<n>`), downward
//!   `scheduled_ticket_policy` clamping, and `<= 32 KiB` prompt packet builder, and
//! - `1-in-10` `Retro` watermark predicate, recurring `>= 2` `review-finding@1` /
//!   `flake-sighting@1` clustering, executable-check retirement validator, `base_branch`
//!   latent-occurrence follow-up ticket markers, and `tsf/retro-*` `force_human_merge = true`
//!   branch/PR detection.
//!
//! Strictly pure and deterministic (`BTreeMap`/`BTreeSet` only, zero I/O, zero `SystemTime`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{
    AutonomyMode, ProjectEntry, RepoConfig, RunnerPool, ScheduleConfig, ScheduleTask,
    ScheduledTicketPolicy,
};
use crate::contract::{VerificationContract, render_verification_contract_marker};
use crate::evidence::{EvidenceBlackboardInput, render_evidence_blackboard_for_role};
use crate::fault::CheckRunConclusion;
use crate::id::RunId;
use crate::implement::MAX_PROMPT_PACKET_BYTES;
use crate::mcp::{AgentTaskRole, ProposedTicket};
use crate::triage::sha256_hex;
use crate::truncate_utf8_bytes;
use crate::workitem::{WorkItemKind, should_demote_autonomous_squash};

/// Canonical `source_kind` stored in `runs-ledger.db` `ticket_dedupe` for scheduled `Scout` tickets.
pub const SCOUT_DEDUPE_SOURCE_KIND: &str = "scout";

/// Canonical `source_kind` stored in `runs-ledger.db` `ticket_dedupe` for `Retro` latent-occurrence tickets.
pub const RETRO_DEDUPE_SOURCE_KIND: &str = "retro";

/// Minimum elapsed time (`7 days` in milliseconds) required between supplemental comments on an
/// open `Scout` ticket (`<= 1` supplement per `7d`, Spec §2.2 #3).
pub const SCOUT_SUPPLEMENT_COOLDOWN_MS: i64 = 7 * 24 * 60 * 60 * 1_000;

/// Temporal Schedule `catchup_window` (`2 hours = 7200s`, Spec §1.1, ADR-0012).
pub const PROJECT_SCHEDULE_CATCHUP_WINDOW_SECS: u64 = 2 * 60 * 60;

/// Default Temporal Schedule random jitter (`15 minutes = 900s`, Spec §1.1, ADR-0012).
pub const PROJECT_SCHEDULE_DEFAULT_JITTER_SECS: u64 = 15 * 60;

/// Watermark interval (`10` merged `delivery` PRs) triggering automatic `Retro` Runs (Spec §2.1 #11).
pub const RETRO_PR_WATERMARK_INTERVAL: i64 = 10;

/// Minimum recurring defect or flake occurrences required before `Retro` authors a permanent check (`>= 2`).
pub const RETRO_MIN_RECURRING_OCCURRENCES: usize = 2;

/// Hidden HTML marker embedded in `Retro` PR descriptions locking `force_human_merge = true`.
pub const RETRO_FORCE_HUMAN_MERGE_MARKER: &str = "<!-- tsf-retro: force_human_merge=true -->";

/// HTML comment prefix embedding a structured latent-occurrence follow-up ticket discovered during
/// a `Retro` `base_branch` sweep (`<!-- tsf-retro-latent-ticket ... -->`, ADR-0013, `#50` AC 4).
pub const RETRO_LATENT_TICKET_MARKER_PREFIX: &str = "<!-- tsf-retro-latent-ticket";

// ── 1. Rung 1 / Rung 2 / Rung 3 SQL Graduation Gate (`tsf ctl project readiness`) ────

/// Ledger- and config-derived metrics evaluated by [`evaluate_project_readiness`] (Spec §3.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectReadinessMetrics {
    pub project_id: String,
    pub has_non_empty_checks: bool,
    pub adversarial_stage1_enabled: bool,
    pub adversarial_stage2_enabled: bool,
    pub merged_delivery_prs: u64,
    pub post_merge_base_branch_breaks: u64,
    pub trailing_20_post_merge_breaks: u64,
    pub human_reverts: u64,
    pub trailing_20_human_reverts: u64,
    pub total_runs: u64,
    pub ci_refused_or_runner_fault_runs: u64,
    pub consecutive_triaged_scheduled_tickets: u64,
    pub accepted_triaged_scheduled_tickets: u64,
    pub duplicate_escapes: u64,
    pub trailing_ready_for_review_prs: u64,
    pub clean_human_merge_accepted_prs: u64,
    pub total_check_evaluations: u64,
    pub flaky_rerun_sightings: u64,
    pub trailing_adversarial_pass_streak: u64,
}

impl ProjectReadinessMetrics {
    /// Floating-point `CIRefused` / `RunnerFault` rate (`[0.0, 1.0]`) for display/JSON reporting.
    pub fn ci_refused_or_runner_fault_rate(&self) -> f64 {
        if self.total_runs == 0 {
            0.0
        } else {
            (self.ci_refused_or_runner_fault_runs as f64) / (self.total_runs as f64)
        }
    }

    /// Floating-point scheduled-ticket triage precision (`[0.0, 1.0]`) for display/JSON reporting.
    pub fn scheduled_ticket_precision(&self) -> f64 {
        if self.consecutive_triaged_scheduled_tickets == 0 {
            0.0
        } else {
            (self.accepted_triaged_scheduled_tickets as f64)
                / (self.consecutive_triaged_scheduled_tickets as f64)
        }
    }

    /// Floating-point clean human-merge acceptance rate (`[0.0, 1.0]`) across trailing Ready-for-Review PRs.
    pub fn clean_human_merge_rate(&self) -> f64 {
        if self.trailing_ready_for_review_prs == 0 {
            0.0
        } else {
            (self.clean_human_merge_accepted_prs as f64)
                / (self.trailing_ready_for_review_prs as f64)
        }
    }

    /// Floating-point Gate-4 flaky-rerun rate (`[0.0, 1.0]`).
    pub fn flaky_rerun_rate(&self) -> f64 {
        if self.total_check_evaluations == 0 {
            0.0
        } else {
            (self.flaky_rerun_sightings as f64) / (self.total_check_evaluations as f64)
        }
    }
}

/// Pass/fail evaluation of one named criterion within a graduation rung.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReadinessCriterionResult {
    pub name: String,
    pub passed: bool,
    pub observed: String,
    pub required: String,
}

/// Pass/fail verdict for one graduation rung (`Rung 1`, `Rung 2`, or `Rung 3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RungReadinessVerdict {
    pub rung: u8,
    pub title: String,
    pub passed: bool,
    pub criteria: Vec<ReadinessCriterionResult>,
}

/// Complete Rung 1–3 SQL graduation gate report for a Project (`tsf ctl project readiness`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProjectReadinessReport {
    pub project_id: String,
    pub max_eligible_rung: u8,
    pub rung1: RungReadinessVerdict,
    pub rung2: RungReadinessVerdict,
    pub rung3: RungReadinessVerdict,
    pub metrics: ProjectReadinessMetrics,
}

/// Evaluate Rung 1, Rung 2, and Rung 3 graduation criteria strictly from [`ProjectReadinessMetrics`]
/// using exact integer cross-multiplication so boundary ratios (`10%`, `80%`, `85%`, `5%`) never
/// suffer from floating-point rounding drift (Spec §3.4, `#50` AC 1).
pub fn evaluate_project_readiness(metrics: &ProjectReadinessMetrics) -> ProjectReadinessReport {
    // ── Rung 1 (`schedules_enabled = true`, `scheduled_ticket_policy = "intake"`) ──
    let fault_rate_ok = if metrics.total_runs == 0 {
        true
    } else {
        metrics.ci_refused_or_runner_fault_runs.saturating_mul(100)
            < metrics.total_runs.saturating_mul(10)
    };
    let rung1_criteria = vec![
        ReadinessCriterionResult {
            name: "merged_delivery_prs".into(),
            passed: metrics.merged_delivery_prs >= 10,
            observed: format!("{}", metrics.merged_delivery_prs),
            required: ">= 10".into(),
        },
        ReadinessCriterionResult {
            name: "post_merge_base_branch_breaks".into(),
            passed: metrics.post_merge_base_branch_breaks == 0,
            observed: format!("{}", metrics.post_merge_base_branch_breaks),
            required: "== 0".into(),
        },
        ReadinessCriterionResult {
            name: "human_reverts".into(),
            passed: metrics.human_reverts == 0,
            observed: format!("{}", metrics.human_reverts),
            required: "== 0".into(),
        },
        ReadinessCriterionResult {
            name: "ci_refused_or_runner_fault_rate".into(),
            passed: fault_rate_ok,
            observed: format!(
                "{}/{} ({:.1}%)",
                metrics.ci_refused_or_runner_fault_runs,
                metrics.total_runs,
                metrics.ci_refused_or_runner_fault_rate() * 100.0
            ),
            required: "< 10.0%".into(),
        },
        ReadinessCriterionResult {
            name: "non_empty_checks".into(),
            passed: metrics.has_non_empty_checks,
            observed: format!("{}", metrics.has_non_empty_checks),
            required: "true".into(),
        },
    ];
    let rung1_passed = rung1_criteria.iter().all(|c| c.passed);

    // ── Rung 2 (`scheduled_ticket_policy = "auto_ready"`, `human_merge` on PRs) ──
    let triage_count_ok = metrics.consecutive_triaged_scheduled_tickets >= 10;
    let triage_precision_ok = triage_count_ok
        && metrics
            .accepted_triaged_scheduled_tickets
            .saturating_mul(100)
            >= metrics
                .consecutive_triaged_scheduled_tickets
                .saturating_mul(80);
    let rung2_criteria = vec![
        ReadinessCriterionResult {
            name: "rung1_prerequisite".into(),
            passed: rung1_passed,
            observed: format!("{rung1_passed}"),
            required: "true".into(),
        },
        ReadinessCriterionResult {
            name: "triaged_scheduled_tickets".into(),
            passed: triage_count_ok,
            observed: format!("{}", metrics.consecutive_triaged_scheduled_tickets),
            required: ">= 10 consecutive".into(),
        },
        ReadinessCriterionResult {
            name: "scheduled_ticket_precision".into(),
            passed: triage_precision_ok,
            observed: format!(
                "{}/{} ({:.1}%)",
                metrics.accepted_triaged_scheduled_tickets,
                metrics.consecutive_triaged_scheduled_tickets,
                metrics.scheduled_ticket_precision() * 100.0
            ),
            required: ">= 80.0%".into(),
        },
        ReadinessCriterionResult {
            name: "duplicate_escapes".into(),
            passed: metrics.duplicate_escapes == 0,
            observed: format!("{}", metrics.duplicate_escapes),
            required: "== 0".into(),
        },
        ReadinessCriterionResult {
            name: "adversarial_stage1_active".into(),
            passed: metrics.adversarial_stage1_enabled,
            observed: format!("{}", metrics.adversarial_stage1_enabled),
            required: "true".into(),
        },
    ];
    let rung2_passed = rung2_criteria.iter().all(|c| c.passed);

    // ── Rung 3 (`autonomy_mode = "autonomous_squash"`) ──
    let clean_merge_ok = metrics.trailing_ready_for_review_prs >= 20
        && metrics.clean_human_merge_accepted_prs.saturating_mul(100)
            >= metrics.trailing_ready_for_review_prs.saturating_mul(85);
    let flaky_rate_ok = metrics.total_check_evaluations > 0
        && metrics.flaky_rerun_sightings.saturating_mul(100)
            <= metrics.total_check_evaluations.saturating_mul(5);
    let adversarial_full_ok = metrics.adversarial_stage1_enabled
        && metrics.adversarial_stage2_enabled
        && metrics.trailing_adversarial_pass_streak >= 10;

    let rung3_criteria = vec![
        ReadinessCriterionResult {
            name: "non_empty_checks_and_low_fault_rate".into(),
            passed: metrics.has_non_empty_checks && fault_rate_ok,
            observed: format!(
                "checks={}, fault_rate_ok={}",
                metrics.has_non_empty_checks, fault_rate_ok
            ),
            required: "checks=true && fault_rate < 10.0%".into(),
        },
        ReadinessCriterionResult {
            name: "merged_delivery_prs".into(),
            passed: metrics.merged_delivery_prs >= 25,
            observed: format!("{}", metrics.merged_delivery_prs),
            required: ">= 25".into(),
        },
        ReadinessCriterionResult {
            name: "trailing_20_post_merge_breaks_and_reverts".into(),
            passed: metrics.trailing_20_post_merge_breaks == 0
                && metrics.trailing_20_human_reverts == 0,
            observed: format!(
                "breaks={}, reverts={}",
                metrics.trailing_20_post_merge_breaks, metrics.trailing_20_human_reverts
            ),
            required: "breaks == 0 && reverts == 0 across trailing 20 merges".into(),
        },
        ReadinessCriterionResult {
            name: "clean_human_merge_acceptance".into(),
            passed: clean_merge_ok,
            observed: format!(
                "{}/{} ({:.1}%)",
                metrics.clean_human_merge_accepted_prs,
                metrics.trailing_ready_for_review_prs,
                metrics.clean_human_merge_rate() * 100.0
            ),
            required: ">= 85.0% across trailing 20 Ready-for-Review PRs".into(),
        },
        ReadinessCriterionResult {
            name: "flaky_rerun_rate".into(),
            passed: flaky_rate_ok,
            observed: format!(
                "{}/{} ({:.1}%)",
                metrics.flaky_rerun_sightings,
                metrics.total_check_evaluations,
                metrics.flaky_rerun_rate() * 100.0
            ),
            required: "<= 5.0%".into(),
        },
        ReadinessCriterionResult {
            name: "adversarial_stage1_stage2_streak".into(),
            passed: adversarial_full_ok,
            observed: format!(
                "stage1={}, stage2={}, streak={}",
                metrics.adversarial_stage1_enabled,
                metrics.adversarial_stage2_enabled,
                metrics.trailing_adversarial_pass_streak
            ),
            required: "stage1=true && stage2=true && streak >= 10 consecutive PRs".into(),
        },
    ];
    let rung3_passed = rung3_criteria.iter().all(|c| c.passed);

    let max_eligible_rung = if rung3_passed {
        3
    } else if rung2_passed {
        2
    } else if rung1_passed {
        1
    } else {
        0
    };

    ProjectReadinessReport {
        project_id: metrics.project_id.clone(),
        max_eligible_rung,
        rung1: RungReadinessVerdict {
            rung: 1,
            title: "Rung 1 (schedules_enabled = true, scheduled_ticket_policy = \"intake\")".into(),
            passed: rung1_passed,
            criteria: rung1_criteria,
        },
        rung2: RungReadinessVerdict {
            rung: 2,
            title: "Rung 2 (scheduled_ticket_policy = \"auto_ready\", human_merge PRs)".into(),
            passed: rung2_passed,
            criteria: rung2_criteria,
        },
        rung3: RungReadinessVerdict {
            rung: 3,
            title: "Rung 3 (autonomy_mode = \"autonomous_squash\")".into(),
            passed: rung3_passed,
            criteria: rung3_criteria,
        },
        metrics: metrics.clone(),
    }
}

// ── 2. Temporal Schedule IDs & Atomic Reconciliation Planner (`tsf-sched/...`) ────────

/// Prefix of all Project-owned Temporal Schedule IDs (`tsf-sched/<project>/<repo>/<name>`).
pub const PROJECT_SCHEDULE_ID_PREFIX: &str = "tsf-sched/";

/// Parsed components of a Project Temporal Schedule ID (`tsf-sched/<project>/<repo>/<name>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ParsedProjectScheduleId {
    pub project_id: String,
    pub repo_name: String,
    pub schedule_name: String,
}

/// Build the canonical Temporal Schedule ID `tsf-sched/<project>/<repo>/<name>` (ADR-0012, `#50` AC 2).
pub fn project_schedule_id(project_id: &str, repo_name: &str, schedule_name: &str) -> String {
    format!(
        "tsf-sched/{}/{}/{}",
        project_id.trim(),
        repo_name.trim(),
        schedule_name.trim()
    )
}

/// Parse a Temporal Schedule ID of the form `tsf-sched/<project>/<repo>/<name>`, returning `None`
/// for `_factory` schedules (`sched/_factory/*`) or malformed IDs.
pub fn parse_project_schedule_id(schedule_id: &str) -> Option<ParsedProjectScheduleId> {
    let rest = schedule_id
        .trim()
        .strip_prefix(PROJECT_SCHEDULE_ID_PREFIX)?;
    let mut parts = rest.split('/');
    let project_id = parts.next()?.trim();
    let repo_name = parts.next()?.trim();
    let schedule_name = parts.next()?.trim();
    if parts.next().is_some()
        || project_id.is_empty()
        || repo_name.is_empty()
        || schedule_name.is_empty()
    {
        return None;
    }
    Some(ParsedProjectScheduleId {
        project_id: project_id.to_string(),
        repo_name: repo_name.to_string(),
        schedule_name: schedule_name.to_string(),
    })
}

/// Build the thin `ScheduledTriggerWorkflow` Workflow ID prefix `sched/<project>/<name>`
/// (Temporal Server appends `-<rfc3339>` on each scheduled action, Spec §1.2).
pub fn project_schedule_workflow_id_prefix(project_id: &str, schedule_name: &str) -> String {
    format!("sched/{}/{}", project_id.trim(), schedule_name.trim())
}

/// Desired Temporal Schedule specification derived deterministically from `projects.toml` + `.tsf.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesiredProjectSchedule {
    pub schedule_id: String,
    pub workflow_id_prefix: String,
    pub project_id: String,
    pub owner: String,
    pub repo_name: String,
    pub schedule_name: String,
    pub cron: String,
    pub timezone: String,
    pub task: ScheduleTask,
    pub climb: String,
    pub prompt_file: String,
    pub pool: RunnerPool,
    pub effective_ticket_policy: ScheduledTicketPolicy,
    pub allow_noop: bool,
    pub paused: bool,
    pub max_scheduled_runs_per_day: u32,
    pub catchup_window_secs: u64,
    pub jitter_secs: u64,
    pub note: String,
}

impl DesiredProjectSchedule {
    /// Construct the desired Temporal Schedule specification for one `.tsf.toml` `[[schedules]]` entry.
    pub fn from_configs(
        project: &ProjectEntry,
        owner: &str,
        repo_name: &str,
        sched: &ScheduleConfig,
    ) -> Self {
        let schedule_id = project_schedule_id(&project.project_id, repo_name, &sched.name);
        let workflow_id_prefix =
            project_schedule_workflow_id_prefix(&project.project_id, &sched.name);
        let effective_ticket_policy = RepoConfig::effective_ticket_policy(
            project.scheduled_ticket_policy,
            sched.ticket_policy,
        );
        let paused = !project.enabled || !project.schedules_enabled;
        let note = if !project.enabled {
            format!("Paused: project '{}' enabled = false", project.project_id)
        } else if !project.schedules_enabled {
            format!(
                "Paused: project '{}' schedules_enabled = false (requires Rung 1 readiness)",
                project.project_id
            )
        } else {
            format!(
                "Active TSF {:?} schedule for {}/{} (max_scheduled_runs_per_day={})",
                sched.task, owner, repo_name, project.max_scheduled_runs_per_day
            )
        };

        Self {
            schedule_id,
            workflow_id_prefix,
            project_id: project.project_id.clone(),
            owner: owner.trim().to_string(),
            repo_name: repo_name.trim().to_string(),
            schedule_name: sched.name.trim().to_string(),
            cron: sched.cron.trim().to_string(),
            timezone: sched.timezone.trim().to_string(),
            task: sched.task,
            climb: sched.climb.trim().to_string(),
            prompt_file: sched.prompt_file.trim().to_string(),
            pool: sched.pool,
            effective_ticket_policy,
            allow_noop: sched.allow_noop,
            paused,
            max_scheduled_runs_per_day: project.max_scheduled_runs_per_day,
            catchup_window_secs: PROJECT_SCHEDULE_CATCHUP_WINDOW_SECS,
            jitter_secs: PROJECT_SCHEDULE_DEFAULT_JITTER_SECS,
            note,
        }
    }
}

/// Deterministic create/update/delete plan reconciling `.tsf.toml` `[[schedules]]` into Temporal.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScheduleReconcilePlan {
    pub to_create: Vec<DesiredProjectSchedule>,
    pub to_update: Vec<DesiredProjectSchedule>,
    pub to_delete: Vec<String>,
}

/// Compute the atomic reconciliation plan between desired `.tsf.toml` schedules and existing
/// Temporal Schedule IDs.
///
/// Only `tsf-sched/<project>/...` schedules (filtered to `project_filter` when `Some`) are eligible
/// for deletion; `_factory` maintenance schedules (`sched/_factory/*`) and other Projects are never
/// deleted.
pub fn plan_project_schedule_reconciliation(
    desired: &[DesiredProjectSchedule],
    existing_schedule_ids: &BTreeSet<String>,
    project_filter: Option<&str>,
) -> ScheduleReconcilePlan {
    let mut desired_by_id: BTreeMap<String, DesiredProjectSchedule> = BTreeMap::new();
    for item in desired {
        if let Some(proj) = project_filter
            && item.project_id != proj
        {
            continue;
        }
        desired_by_id.insert(item.schedule_id.clone(), item.clone());
    }

    let mut to_create = Vec::new();
    let mut to_update = Vec::new();
    for (id, spec) in &desired_by_id {
        if existing_schedule_ids.contains(id) {
            to_update.push(spec.clone());
        } else {
            to_create.push(spec.clone());
        }
    }

    let mut to_delete = Vec::new();
    for existing_id in existing_schedule_ids {
        let Some(parsed) = parse_project_schedule_id(existing_id) else {
            continue;
        };
        if let Some(proj) = project_filter
            && parsed.project_id != proj
        {
            continue;
        }
        if !desired_by_id.contains_key(existing_id) {
            to_delete.push(existing_id.clone());
        }
    }

    ScheduleReconcilePlan {
        to_create,
        to_update,
        to_delete,
    }
}

// ── 3. `Scout` Two-Layer Duplicate Prevention, Label Clamping & Prompt Builder ────────

/// Return `true` when `dedupe_key` carries an explicit version or commit pin
/// (e.g. `sdk-core:v1.5.0`, `abs-api:v2.21:/api/items`, `zig@0.14.0`, `sha:a1b2c3d4`).
pub fn is_version_pinned_dedupe_key(dedupe_key: &str) -> bool {
    let trimmed = dedupe_key.trim();
    if trimmed.is_empty() {
        return false;
    }
    for seg in trimmed.split([':', '/', '@', ' ']) {
        let s = seg.trim();
        if s.is_empty() {
            continue;
        }
        let lower = s.to_ascii_lowercase();
        // `v<digit>...` (e.g. `v1`, `v1.5.0`, `v2.21`)
        if let Some(after_v) = lower.strip_prefix('v')
            && after_v.as_bytes().first().is_some_and(u8::is_ascii_digit)
        {
            return true;
        }
        // Dotted numeric version `<digit>.<digit>` (e.g. `1.5.0`, `2.21`)
        let bytes = lower.as_bytes();
        for idx in 1..bytes.len().saturating_sub(1) {
            if bytes[idx] == b'.'
                && bytes[idx - 1].is_ascii_digit()
                && bytes[idx + 1].is_ascii_digit()
            {
                return true;
            }
        }
        // Commit SHA pin (`7..=40` hex chars when prefixed by `sha` or pure hex >= 8 chars with both letters & digits)
        if (7..=40).contains(&lower.len())
            && lower.bytes().all(|b| b.is_ascii_hexdigit())
            && lower.bytes().any(|b| b.is_ascii_digit())
            && lower.bytes().any(|b| matches!(b, b'a'..=b'f'))
        {
            return true;
        }
    }
    false
}

/// Compute a deterministic SHA-256 evidence digest for a proposed `Scout` ticket.
pub fn scout_ticket_evidence_sha256(ticket: &ProposedTicket) -> String {
    let contract_json = serde_json::to_string(&ticket.contract).unwrap_or_default();
    let canonical = format!(
        "title:{}\nbody:{}\ncontract:{}",
        ticket.title.trim(),
        ticket.body_md.trim(),
        contract_json
    );
    sha256_hex(canonical.as_bytes())
}

/// Existing `ticket_dedupe` state projected for pure Layer-1 `Scout` evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExistingScoutDedupe {
    pub issue_number: u64,
    pub issue_state: String,
    pub evidence_sha256: String,
    pub last_supplemented_at_ms: Option<i64>,
}

/// Layer-1 `ticket_dedupe` decision for a proposed `Scout` ticket (`Spec §2.2 #3`, `#50` AC 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoutDedupeDecision {
    CreateTicket,
    AppendSupplement {
        issue_number: u64,
    },
    SkipOpenUnchanged {
        issue_number: u64,
    },
    SkipOpenCooldown {
        issue_number: u64,
        next_allowed_at_ms: i64,
    },
    SkipCompleted {
        issue_number: u64,
    },
    SkipTombstoned {
        issue_number: u64,
    },
}

/// Evaluate Layer-1 `ticket_dedupe(project_id, "scout", dedupe_key)` rules:
/// - Permanently skips `not_planned` (`tombstoned_not_planned`) and `duplicate` tombstones.
/// - Skips version-pinned `completed` keys (and any `completed` key whose `evidence_sha256` is unchanged).
/// - Skips `open` (or `ready`) keys unless `evidence_sha256` changed AND the `7d` supplement cooldown elapsed.
pub fn evaluate_scout_dedupe(
    dedupe_key: &str,
    existing: Option<&ExistingScoutDedupe>,
    new_evidence_sha256: &str,
    now_ms: i64,
) -> ScoutDedupeDecision {
    let Some(row) = existing else {
        return ScoutDedupeDecision::CreateTicket;
    };

    let state = row.issue_state.trim().to_ascii_lowercase();
    if matches!(
        state.as_str(),
        "not_planned" | "tombstoned_not_planned" | "duplicate"
    ) {
        return ScoutDedupeDecision::SkipTombstoned {
            issue_number: row.issue_number,
        };
    }

    if state == "completed" {
        if is_version_pinned_dedupe_key(dedupe_key) || row.evidence_sha256 == new_evidence_sha256 {
            return ScoutDedupeDecision::SkipCompleted {
                issue_number: row.issue_number,
            };
        }
        return ScoutDedupeDecision::CreateTicket;
    }

    // Open issue (`"open"` or `"ready"` while still open on GitHub):
    if row.evidence_sha256 == new_evidence_sha256 {
        return ScoutDedupeDecision::SkipOpenUnchanged {
            issue_number: row.issue_number,
        };
    }

    if let Some(last_ms) = row.last_supplemented_at_ms {
        let next_allowed_at_ms = last_ms.saturating_add(SCOUT_SUPPLEMENT_COOLDOWN_MS);
        if now_ms < next_allowed_at_ms {
            return ScoutDedupeDecision::SkipOpenCooldown {
                issue_number: row.issue_number,
                next_allowed_at_ms,
            };
        }
    }

    ScoutDedupeDecision::AppendSupplement {
        issue_number: row.issue_number,
    }
}

/// Open/recent primary issue summary inspected by Layer-2 similarity checking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimilarityCandidateIssue {
    pub issue_number: u64,
    pub title: String,
    pub body_excerpt: String,
}

/// Final planned GitHub issue payload after Layer-2 similarity checks and downward policy clamping.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedScoutTicketFiling {
    pub dedupe_key: String,
    pub title: String,
    pub rendered_body_md: String,
    pub labels: Vec<String>,
    pub effective_policy: ScheduledTicketPolicy,
    pub downgraded_to_intake: bool,
    pub possible_duplicate_of: Option<u64>,
}

const SIMILARITY_STOP_WORDS: &[&str] = &[
    "a",
    "an",
    "and",
    "are",
    "as",
    "at",
    "be",
    "by",
    "for",
    "from",
    "in",
    "into",
    "is",
    "it",
    "of",
    "on",
    "or",
    "that",
    "the",
    "this",
    "to",
    "with",
    "add",
    "adds",
    "adopt",
    "fix",
    "fixes",
    "handle",
    "implement",
    "support",
    "update",
    "use",
    "when",
];

fn extract_significant_tokens(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut current = String::new();
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/') {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            push_filtered_token(&mut out, &current);
            current.clear();
        }
    }
    if !current.is_empty() {
        push_filtered_token(&mut out, &current);
    }
    out
}

fn push_filtered_token(out: &mut BTreeSet<String>, raw: &str) {
    let clean = raw.trim_matches(|c: char| matches!(c, '.' | '-' | '_' | '/'));
    if clean.len() < 3 {
        return;
    }
    if SIMILARITY_STOP_WORDS.contains(&clean) {
        return;
    }
    out.insert(clean.to_string());
}

fn extract_backticked_symbols(text: &str) -> BTreeSet<String> {
    let mut symbols = BTreeSet::new();
    let mut inside = false;
    let mut buf = String::new();
    for ch in text.chars() {
        if ch == '`' {
            if inside {
                let sym = buf.trim().to_ascii_lowercase();
                if sym.len() >= 3 && !sym.contains(char::is_whitespace) {
                    symbols.insert(sym);
                }
                buf.clear();
                inside = false;
            } else {
                inside = true;
            }
        } else if inside {
            buf.push(ch);
        }
    }
    symbols
}

/// Detect the best matching existing open issue `#<n>` if a proposed `Scout` ticket collides
/// via `runs_fts` match or open-issue title/symbol lexical overlap (Spec §2.2 #3, `#50` AC 3).
pub fn find_layer2_possible_duplicate_issue(
    ticket: &ProposedTicket,
    open_issues: &[SimilarityCandidateIssue],
    fts_matched_issue_numbers: &BTreeSet<u64>,
) -> Option<u64> {
    let proposed_title_tokens = extract_significant_tokens(&ticket.title);
    let proposed_symbols = {
        let mut s = extract_backticked_symbols(&ticket.title);
        s.extend(extract_backticked_symbols(&ticket.body_md));
        s
    };

    let mut best_match: Option<(usize, u64)> = None;

    for cand in open_issues {
        let cand_title_tokens = extract_significant_tokens(&cand.title);
        let cand_all_tokens = {
            let mut t = cand_title_tokens.clone();
            t.extend(extract_significant_tokens(&cand.body_excerpt));
            t
        };
        let cand_symbols = {
            let mut s = extract_backticked_symbols(&cand.title);
            s.extend(extract_backticked_symbols(&cand.body_excerpt));
            s
        };

        let shared_title = proposed_title_tokens
            .intersection(&cand_title_tokens)
            .count();
        let shared_symbols = proposed_symbols.intersection(&cand_symbols).count();
        let shared_all = proposed_title_tokens.intersection(&cand_all_tokens).count();
        let min_title_len = proposed_title_tokens
            .len()
            .min(cand_title_tokens.len())
            .max(1);

        // Near-collision if:
        // - >= 50% of significant title tokens overlap (with >= 2 shared tokens), OR
        // - >= 1 shared code symbol AND >= 2 shared title/body tokens, OR
        // - FTS5 matched this open issue AND >= 1 shared title/symbol token.
        let title_collision = shared_title >= 2 && shared_title * 2 >= min_title_len;
        let symbol_collision = shared_symbols >= 1 && (shared_title >= 1 || shared_all >= 2);
        let fts_collision = fts_matched_issue_numbers.contains(&cand.issue_number)
            && (shared_title >= 1 || shared_symbols >= 1);

        if title_collision || symbol_collision || fts_collision {
            let score = shared_title * 10 + shared_symbols * 15 + shared_all;
            match best_match {
                Some((best_score, best_num))
                    if score < best_score
                        || (score == best_score && cand.issue_number >= best_num) => {}
                _ => best_match = Some((score, cand.issue_number)),
            }
        }
    }

    if let Some((_, issue_num)) = best_match {
        return Some(issue_num);
    }

    // Fallback: if `runs_fts` directly matched an issue number not present in `open_issues` slice.
    fts_matched_issue_numbers.iter().copied().next()
}

fn is_privileged_factory_label(label: &str) -> bool {
    let lower = label.trim().to_ascii_lowercase();
    lower.starts_with("tsf:") || lower == "needs-human" || lower.starts_with("wayfinder:")
}

/// Apply downward `scheduled_ticket_policy` clamping (`projects.toml` ceiling), Layer-2 similarity
/// downgrade (`tsf:ready` -> `tsf:intake` + `possible-duplicate-of #<n>`), and immutable
/// `<!-- tsf-verification-contract ... -->` stamping (`#50` AC 3).
pub fn plan_scout_ticket_filing(
    ticket: &ProposedTicket,
    project_policy: ScheduledTicketPolicy,
    schedule_override: Option<ScheduledTicketPolicy>,
    open_issues: &[SimilarityCandidateIssue],
    fts_matched_issue_numbers: &BTreeSet<u64>,
) -> PlannedScoutTicketFiling {
    let clamped_policy = RepoConfig::effective_ticket_policy(project_policy, schedule_override);
    let possible_duplicate_of =
        find_layer2_possible_duplicate_issue(ticket, open_issues, fts_matched_issue_numbers);

    let (effective_policy, downgraded_to_intake) = match (clamped_policy, possible_duplicate_of) {
        (ScheduledTicketPolicy::AutoReady, Some(_)) => (ScheduledTicketPolicy::Intake, true),
        (policy, _) => (policy, false),
    };

    let primary_label = match effective_policy {
        ScheduledTicketPolicy::Intake => "tsf:intake",
        ScheduledTicketPolicy::AutoReady => "tsf:ready",
    };

    let mut label_set = BTreeSet::new();
    for raw in &ticket.labels {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !is_privileged_factory_label(trimmed) {
            label_set.insert(trimmed.to_string());
        }
    }
    let mut labels = Vec::with_capacity(1 + label_set.len());
    labels.push(primary_label.to_string());
    labels.extend(label_set);

    let mut rendered_body_md = String::new();
    let _ = writeln!(
        &mut rendered_body_md,
        "<!-- tsf-scout-ticket: dedupe_key={} -->",
        ticket.dedupe_key.trim()
    );
    if let Some(dup_num) = possible_duplicate_of {
        let _ = writeln!(
            &mut rendered_body_md,
            "> **Triage Note**: `possible-duplicate-of #{dup_num}` — routed to `tsf:intake` by Layer-2 similarity guard.\n"
        );
    }
    rendered_body_md.push_str(ticket.body_md.trim());
    rendered_body_md.push_str("\n\n");
    rendered_body_md.push_str(&render_verification_contract_marker(&ticket.contract));
    rendered_body_md.push('\n');

    PlannedScoutTicketFiling {
        dedupe_key: ticket.dedupe_key.trim().to_string(),
        title: ticket.title.trim().to_string(),
        rendered_body_md,
        labels,
        effective_policy,
        downgraded_to_intake,
        possible_duplicate_of,
    }
}

/// Render a bounded supplemental comment appended to an open `Scout` issue when `evidence_sha256`
/// changes after the `7d` cooldown (`<= 1` supplement/`7d`).
pub fn render_scout_supplement_comment(schedule_name: &str, ticket: &ProposedTicket) -> String {
    format!(
        "<!-- tsf-scout-supplement: schedule={} dedupe_key={} -->\n\
         ### Scheduled Scout Update (`{}`)\n\n\
         **Title**: {}\n\n\
         {}\n",
        schedule_name.trim(),
        ticket.dedupe_key.trim(),
        schedule_name.trim(),
        ticket.title.trim(),
        ticket.body_md.trim()
    )
}

/// Inputs for building a bounded (`<= 32 KiB`) `Scout` turn-0 prompt packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoutPromptInput {
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub schedule_name: String,
    pub prompt_file_path: String,
    pub prompt_file_contents: String,
    pub cursor_json: Option<String>,
    pub open_issues: Vec<SimilarityCandidateIssue>,
    pub blackboard: EvidenceBlackboardInput,
}

/// Build a role-gated `<= 32 KiB` prompt packet for `AgentTaskRole::Scout` (`Spec §2.1 #7`).
pub fn build_scout_prompt_packet(input: &ScoutPromptInput) -> String {
    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "# Scheduled Scout Run — `{}/{}` (`{}`)\n",
        input.owner, input.repo, input.schedule_name
    );
    let _ = writeln!(&mut out, "- **Project**: `{}`", input.project_id);
    let _ = writeln!(&mut out, "- **Prompt File**: `{}`", input.prompt_file_path);
    let cursor = input
        .cursor_json
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("{}");
    let _ = writeln!(&mut out, "- **Previous Cursor JSON**: `{cursor}`\n");

    out.push_str("## Scout Charter\n\n");
    out.push_str(input.prompt_file_contents.trim());
    out.push_str("\n\n");

    if !input.open_issues.is_empty() {
        out.push_str("## Open & Recent Primary Tickets (Do Not Duplicate)\n\n");
        for iss in input.open_issues.iter().take(25) {
            let _ = writeln!(
                &mut out,
                "- **#{}**: {}",
                iss.issue_number,
                iss.title.trim()
            );
        }
        out.push('\n');
    }

    let rendered_bb = render_evidence_blackboard_for_role(AgentTaskRole::Scout, &input.blackboard);
    if !rendered_bb.markdown.is_empty() {
        out.push_str(&rendered_bb.markdown);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }

    out.push_str(
        "## Submission Contract\n\n\
         - If nothing actionable and concrete has changed since `Previous Cursor JSON`, call \
           `submit_proposal` with `ScoutReport { status: \"noop\", reason: \"...\", next_cursor_json: \"...\" }`.\n\
         - Otherwise propose **at most 3** high-signal tickets (`status: \"propose_tickets\"`), \
           each carrying a version-pinned `dedupe_key` (e.g. `sdk-core:v1.5.0`) and a complete \
           `contract: VerificationContract` (`expected_change_kind`, executable `verifications`, \
           `must_touch_globs`, `must_not_modify_globs`, and positive/negative `behavioral_criteria`).\n",
    );

    truncate_utf8_bytes(&out, MAX_PROMPT_PACKET_BYTES).to_string()
}

// ── 4. `1-in-10` `Retro` Watermark, `>= 2` Clustering & `base_branch` Sweep Policy ───

/// Return `true` when `merged_delivery_prs - retro_watermark_pr_count >= 10` and no open
/// `tsf/retro-*` PR currently exists on the Project (`Spec §2.1 #11`, `#50` AC 4).
pub const fn should_trigger_watermark_retro(
    merged_delivery_prs: i64,
    retro_watermark_pr_count: i64,
    has_open_retro_pr: bool,
) -> bool {
    !has_open_retro_pr
        && merged_delivery_prs.saturating_sub(retro_watermark_pr_count)
            >= RETRO_PR_WATERMARK_INTERVAL
}

/// Return `true` when a scheduled `task = "retro"` trigger is permitted to run (suppressed whenever
/// an open `tsf/retro-*` PR already exists on the Project).
pub const fn should_trigger_scheduled_retro(has_open_retro_pr: bool) -> bool {
    !has_open_retro_pr
}

/// Branch prefix matched to enforce at most one open `Retro` PR (`retro-` when
/// `branch_prefix` is empty, or `<prefix>/retro-` when explicitly configured).
pub fn retro_branch_prefix(branch_prefix: &str) -> String {
    let prefix = branch_prefix.trim();
    if prefix.is_empty() {
        "retro-".to_string()
    } else if prefix.ends_with('/') {
        format!("{prefix}retro-")
    } else {
        format!("{prefix}/retro-")
    }
}

/// Canonical `retro-<ulid8>` (or `<prefix>/retro-<ulid8>`) branch name for a `Retro` PR (`Spec §2.1 #11`).
pub fn retro_branch_name(branch_prefix: &str, run_id: RunId) -> String {
    let norm_prefix = retro_branch_prefix(branch_prefix);
    let ulid_lower = run_id.to_string().to_ascii_lowercase();
    let suffix = &ulid_lower[..ulid_lower.len().min(8)];
    format!("{norm_prefix}{suffix}")
}

/// Return `true` when a branch name (`tsf/retro-*` or `<prefix>/retro-*`) or PR body
/// (`<!-- tsf-retro: force_human_merge=true -->`) identifies a `Retro` PR (`force_human_merge = true`).
pub fn is_retro_branch_or_pr(head_branch: Option<&str>, pr_body: Option<&str>) -> bool {
    if let Some(branch) = head_branch {
        let short = branch
            .trim()
            .strip_prefix("refs/heads/")
            .unwrap_or(branch.trim());
        if short.starts_with("tsf/retro-")
            || short.starts_with("retro-")
            || short
                .split_once('/')
                .is_some_and(|(_, tail)| tail.starts_with("retro-"))
        {
            return true;
        }
    }
    if let Some(body) = pr_body
        && body.contains(RETRO_FORCE_HUMAN_MERGE_MARKER)
    {
        return true;
    }
    false
}

/// Origin of a historical defect or flake candidate inspected for `Retro` retirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetroFindingSource {
    ReviewFinding,
    FlakeSighting,
    CheckFailure,
}

impl RetroFindingSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReviewFinding => "review-finding@1",
            Self::FlakeSighting => "flake-sighting@1",
            Self::CheckFailure => "check-failure@1",
        }
    }
}

/// One raw defect or flake sighting projected from `runs-ledger.db` (`events` / `ci_health`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetroFindingCandidate {
    pub source: RetroFindingSource,
    pub repo: String,
    pub step_or_path: String,
    pub raw_key_or_message: String,
    #[serde(default)]
    pub workitem_id: Option<String>,
}

/// One recurring (`>= 2` occurrences) defect or flake class targeted for permanent check retirement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecurringRetroClass {
    pub class_key: String,
    pub source: RetroFindingSource,
    pub repo: String,
    pub occurrences: usize,
    pub sample_paths_or_steps: Vec<String>,
    pub representative_summary: String,
    pub workitem_ids: Vec<String>,
}

/// Normalize a `review-finding@1` message into a stable defect-class key by stripping backticked
/// one-off symbol names, line numbers, PR/issue numbers, and hex hashes while preserving the
/// core defect description.
pub fn normalize_defect_class_stem(raw: &str) -> String {
    // Strip backticked identifier literals (`fooBar`) so identical defect classes across different
    // functions/files cluster together.
    let mut stripped = String::with_capacity(raw.len());
    let mut in_ticks = false;
    for ch in raw.chars() {
        if ch == '`' {
            in_ticks = !in_ticks;
            stripped.push(' ');
        } else if !in_ticks {
            stripped.push(ch);
        }
    }

    let mut words = Vec::new();
    for raw_tok in stripped.split_whitespace() {
        let clean: String = raw_tok
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect::<String>()
            .to_ascii_lowercase();
        if clean.is_empty() {
            continue;
        }
        if clean == "line" || clean == "lines" || clean == "pr" || clean == "issue" {
            continue;
        }
        if clean.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        if clean.len() >= 7 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        words.push(clean);
        if words.len() >= 12 {
            break;
        }
    }
    words.join(" ")
}

/// Cluster historical `review-finding@1`, `flake-sighting@1`, and `check-failure@1` sightings and
/// retain strictly classes occurring `>= 2` times (`RETRO_MIN_RECURRING_OCCURRENCES`, `#50` AC 4).
pub fn cluster_recurring_retro_findings(
    candidates: &[RetroFindingCandidate],
) -> Vec<RecurringRetroClass> {
    struct Accum {
        source: RetroFindingSource,
        repo: String,
        occurrences: usize,
        paths_or_steps: BTreeSet<String>,
        representative_summary: String,
        workitem_ids: BTreeSet<String>,
    }

    let mut grouped: BTreeMap<String, Accum> = BTreeMap::new();

    for item in candidates {
        let stem = match item.source {
            RetroFindingSource::FlakeSighting | RetroFindingSource::CheckFailure => {
                let sig = item.raw_key_or_message.trim().to_ascii_lowercase();
                if sig.is_empty() {
                    item.step_or_path.trim().to_ascii_lowercase()
                } else {
                    format!("{}::{}", item.step_or_path.trim().to_ascii_lowercase(), sig)
                }
            }
            RetroFindingSource::ReviewFinding => {
                normalize_defect_class_stem(&item.raw_key_or_message)
            }
        };
        if stem.is_empty() {
            continue;
        }

        let class_key = format!(
            "{}|{}|{}",
            item.source.as_str(),
            item.repo.trim().to_ascii_lowercase(),
            stem
        );
        let entry = grouped.entry(class_key).or_insert_with(|| Accum {
            source: item.source,
            repo: item.repo.trim().to_string(),
            occurrences: 0,
            paths_or_steps: BTreeSet::new(),
            representative_summary: item.raw_key_or_message.trim().to_string(),
            workitem_ids: BTreeSet::new(),
        });
        entry.occurrences += 1;
        if !item.step_or_path.trim().is_empty() && entry.paths_or_steps.len() < 8 {
            entry
                .paths_or_steps
                .insert(item.step_or_path.trim().to_string());
        }
        if let Some(wi) = &item.workitem_id
            && !wi.trim().is_empty()
        {
            entry.workitem_ids.insert(wi.trim().to_string());
        }
    }

    let mut out: Vec<RecurringRetroClass> = grouped
        .into_iter()
        .filter(|(_, acc)| acc.occurrences >= RETRO_MIN_RECURRING_OCCURRENCES)
        .map(|(class_key, acc)| RecurringRetroClass {
            class_key,
            source: acc.source,
            repo: acc.repo,
            occurrences: acc.occurrences,
            sample_paths_or_steps: acc.paths_or_steps.into_iter().collect(),
            representative_summary: acc.representative_summary,
            workitem_ids: acc.workitem_ids.into_iter().collect(),
        })
        .collect();

    out.sort_by(|a, b| {
        b.occurrences
            .cmp(&a.occurrences)
            .then_with(|| a.class_key.cmp(&b.class_key))
    });
    out
}

fn is_executable_check_or_test_path(raw_path: &str) -> bool {
    let p = raw_path.trim().trim_start_matches("./");
    let lower = p.to_ascii_lowercase();
    if lower.is_empty()
        || lower.ends_with(".md")
        || lower.ends_with(".txt")
        || lower.ends_with(".rst")
    {
        return false;
    }
    if lower == ".tsf.toml"
        || lower == "clippy.toml"
        || lower == "deny.toml"
        || lower.starts_with("scripts/")
        || lower.starts_with("tests/")
        || lower.contains("/tests/")
        || lower.contains("test")
        || lower.contains("lint")
        || lower.contains("check")
        || lower.ends_with(".sh")
        || lower.ends_with(".zig")
        || lower.ends_with(".blood")
        || lower.ends_with(".rs")
        || lower.ends_with(".swift")
        || lower.ends_with(".py")
        || lower.ends_with(".go")
        || lower.ends_with(".ts")
    {
        return true;
    }
    false
}

/// Verify that a `Retro` `CodeChange` retires recurring defects/flakes into an executable check,
/// lint, or deterministic test rather than prose-only `AGENTS.md` / documentation edits (`Spec §2.1 #11`).
///
/// Also verifies that if `.tsf.toml` was modified, no `base_sha` `[[checks]]` step was deleted.
pub fn validate_retro_diff_retires_into_executable_check(
    changed_paths: &[String],
    base_repo_config: Option<&RepoConfig>,
    head_repo_config: Option<&RepoConfig>,
) -> Result<Vec<String>, String> {
    if changed_paths.is_empty() {
        return Err("Retro CodeChange modified zero repository files".into());
    }

    let mut newly_added_check_cmds = Vec::new();
    if let (Some(base_cfg), Some(head_cfg)) = (base_repo_config, head_repo_config) {
        let base_names: BTreeMap<&str, &str> = base_cfg
            .checks
            .iter()
            .map(|c| (c.name.as_str(), c.cmd.as_str()))
            .collect();
        for base_name in base_names.keys() {
            if !head_cfg
                .checks
                .iter()
                .any(|c| c.name.as_str() == *base_name)
            {
                return Err(format!(
                    "Retro PR must not remove existing base_branch [[checks]] step '{base_name}'"
                ));
            }
        }
        for check in &head_cfg.checks {
            match base_names.get(check.name.as_str()) {
                None => newly_added_check_cmds.push(check.cmd.clone()),
                Some(prev_cmd) if *prev_cmd != check.cmd.as_str() => {
                    newly_added_check_cmds.push(check.cmd.clone());
                }
                _ => {}
            }
        }
    }

    let touches_executable = !newly_added_check_cmds.is_empty()
        || changed_paths
            .iter()
            .any(|p| p.trim() != ".tsf.toml" && is_executable_check_or_test_path(p));

    if !touches_executable {
        return Err(
            "Retro PR must author or strengthen an executable deterministic check, lint script, \
             or test (prose-only AGENTS.md / documentation edits are rejected; Spec §2.1 #11)"
                .into(),
        );
    }

    Ok(newly_added_check_cmds)
}

/// Errors encountered when parsing `<!-- tsf-retro-latent-ticket ... -->` blocks.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RetroLatentTicketParseError {
    #[error("unclosed <!-- tsf-retro-latent-ticket HTML comment marker")]
    UnclosedMarker,
    #[error("invalid ProposedTicket JSON in <!-- tsf-retro-latent-ticket -->: {0}")]
    InvalidJson(String),
    #[error("invalid latent ProposedTicket contract/fields: {0}")]
    ValidationFailed(String),
}

/// Render a [`ProposedTicket`] as a `<!-- tsf-retro-latent-ticket ... -->` marker for latent
/// `base_branch` occurrences discovered during a `Retro` sweep (`ADR-0013`, `#50` AC 4).
pub fn render_retro_latent_ticket_marker(ticket: &ProposedTicket) -> String {
    let json = serde_json::to_string_pretty(ticket)
        .expect("ProposedTicket JSON serialization cannot fail");
    format!("{RETRO_LATENT_TICKET_MARKER_PREFIX}\n{json}\n-->")
}

/// Parse and validate all `<!-- tsf-retro-latent-ticket ... -->` markers from `Retro` Markdown
/// (`summary_md` / `evidence_md`), enforcing `<= 3` tickets, non-empty `dedupe_key`, and a valid
/// [`VerificationContract`] on each latent-occurrence ticket.
pub fn extract_retro_latent_tickets(
    markdown: &str,
) -> Result<Vec<ProposedTicket>, RetroLatentTicketParseError> {
    let mut rest = markdown;
    let mut out = Vec::new();
    let mut seen_keys = BTreeSet::new();

    while let Some(start) = rest.find(RETRO_LATENT_TICKET_MARKER_PREFIX) {
        let after_prefix = &rest[start + RETRO_LATENT_TICKET_MARKER_PREFIX.len()..];
        let Some(end) = after_prefix.find("-->") else {
            return Err(RetroLatentTicketParseError::UnclosedMarker);
        };
        let raw_inner = after_prefix[..end].trim();
        let json_slice = raw_inner.strip_prefix(':').unwrap_or(raw_inner).trim();
        let ticket: ProposedTicket = serde_json::from_str(json_slice)
            .map_err(|e| RetroLatentTicketParseError::InvalidJson(e.to_string()))?;
        if ticket.dedupe_key.trim().is_empty() {
            return Err(RetroLatentTicketParseError::ValidationFailed(
                "dedupe_key must not be empty".into(),
            ));
        }
        if ticket.title.trim().is_empty() || ticket.body_md.trim().is_empty() {
            return Err(RetroLatentTicketParseError::ValidationFailed(
                "title and body_md must not be empty".into(),
            ));
        }
        if !seen_keys.insert(ticket.dedupe_key.trim().to_string()) {
            return Err(RetroLatentTicketParseError::ValidationFailed(format!(
                "duplicate latent ticket dedupe_key '{}'",
                ticket.dedupe_key
            )));
        }
        if let Err(errs) = ticket.contract.validate() {
            return Err(RetroLatentTicketParseError::ValidationFailed(
                errs.join("; "),
            ));
        }
        out.push(ticket);
        if out.len() > 3 {
            return Err(RetroLatentTicketParseError::ValidationFailed(
                "Retro may file at most 3 latent-occurrence tickets per Run".into(),
            ));
        }
        rest = &after_prefix[end + 3..];
    }

    Ok(out)
}

/// Inputs for building a bounded (`<= 32 KiB`) `Retro` turn-0 prompt packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetroPromptInput {
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub trigger_label: String,
    pub merged_delivery_prs: i64,
    pub retro_watermark_pr_count: i64,
    pub recurring_classes: Vec<RecurringRetroClass>,
    pub custom_prompt_md: Option<String>,
    pub blackboard: EvidenceBlackboardInput,
}

/// Build a role-gated `<= 32 KiB` prompt packet for `AgentTaskRole::Retro` (`heavy` tier,
/// `Spec §2.1 #11`, `ADR-0013`).
pub fn build_retro_prompt_packet(input: &RetroPromptInput) -> String {
    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "# Quality-Compounding Retro Run — `{}/{}` (`{}`)\n",
        input.owner, input.repo, input.trigger_label
    );
    let _ = writeln!(
        &mut out,
        "- **Project**: `{}` (`merged_delivery_prs={}`, `retro_watermark_pr_count={}`)\n",
        input.project_id, input.merged_delivery_prs, input.retro_watermark_pr_count
    );

    if let Some(custom) = &input.custom_prompt_md
        && !custom.trim().is_empty()
    {
        out.push_str("## Project Retro Charter\n\n");
        out.push_str(custom.trim());
        out.push_str("\n\n");
    }

    out.push_str("## Recurring Defect & Flake Classes (`>= 2` Occurrences)\n\n");
    for (idx, cls) in input.recurring_classes.iter().enumerate() {
        let _ = writeln!(
            &mut out,
            "{}. **[{}] `{}`** (`occurrences={}`): {}",
            idx + 1,
            cls.source.as_str(),
            cls.repo,
            cls.occurrences,
            cls.representative_summary
        );
        if !cls.sample_paths_or_steps.is_empty() {
            let _ = writeln!(
                &mut out,
                "   - Paths / Steps: `{}`",
                cls.sample_paths_or_steps.join("`, `")
            );
        }
    }
    out.push('\n');

    let rendered_bb = render_evidence_blackboard_for_role(AgentTaskRole::Retro, &input.blackboard);
    if !rendered_bb.markdown.is_empty() {
        out.push_str(&rendered_bb.markdown);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }

    out.push_str(
        "## Retro Execution & Base-Branch Sweep Contract (ADR-0013)\n\n\
         1. Retire recurring defect or flake classes (`>= 2` occurrences) into a permanent \
            **deterministic executable lint, test, or `.tsf.toml` `[[checks]]` gate** \
            (prose-only `AGENTS.md` edits without an executable check/test are rejected).\n\
         2. **Mandatory `base_branch` Sweep**: Execute your newly authored check across the \
            entire `base_branch` workspace before finishing. Remediate latent instances inline \
            in your commit so all `[[checks]]` pass clean-room; if any latent occurrence is \
            too large to remediate inline without scoping its own PR, narrow/exclude it cleanly \
            and embed a `<!-- tsf-retro-latent-ticket { ... } -->` JSON block in `evidence_md` \
            with a `dedupe_key` and full `VerificationContract`.\n\
         3. Call `submit_proposal(CodeChange)` (every Retro PR is automatically flagged \
            `force_human_merge = true`), or `ScoutReport { status: \"noop\", reason: \"...\" }` \
            if no deterministic check clears the bar.\n",
    );

    truncate_utf8_bytes(&out, MAX_PROMPT_PACKET_BYTES).to_string()
}

// ── 5. Rung-3 `autonomous_squash` Merge Gate & Auto-Demotion Circuit-Breakers (`#52`) ──

/// Rolling Work-item window size (`5`) evaluated by Circuit-Breaker #3 (Spec §2.3, `#52` AC 4).
pub const AUTONOMY_CIRCUIT_BREAKER_WINDOW: usize = 5;

/// Minimum failing Work items (`2`) within [`AUTONOMY_CIRCUIT_BREAKER_WINDOW`] tripping Circuit-Breaker #3.
pub const AUTONOMY_CIRCUIT_BREAKER_MIN_FAILURES: usize = 2;

/// Input to [`is_eligible_for_autonomous_squash_merge`] (`#52` AC 3, Spec §2.1 #3, §2.3).
#[derive(Debug, Clone)]
pub struct AutonomousMergeEligibilityInput<'a> {
    pub autonomy_mode: AutonomyMode,
    pub kind: WorkItemKind,
    pub force_human_merge: bool,
    pub head_branch: Option<&'a str>,
    pub pr_body: Option<&'a str>,
    pub paused: bool,
    pub halted: bool,
    pub check_conclusion: Option<CheckRunConclusion>,
    pub adversarial_conclusion: Option<CheckRunConclusion>,
    pub review_conclusion: Option<CheckRunConclusion>,
}

/// Return `true` when `head_branch` is a Wayfinder docs/research branch (`wayfinder/...`)
/// whose commits are strictly scoped by policy to `docs/**`, `GLOSSARY.md`, and `PARITY.md`
/// (Fix #62c).
pub fn is_wayfinder_docs_branch(head_branch: Option<&str>) -> bool {
    head_branch
        .map(str::trim)
        .is_some_and(|b| b.starts_with("wayfinder/"))
}

/// Return `true` strictly when a PR is eligible for unattended `autonomous_squash` merge:
/// - `autonomy_mode == AutonomyMode::AutonomousSquash`,
/// - `kind == WorkItemKind::Delivery` (covering `delivery` and `climb` PRs) OR
///   `kind == WorkItemKind::PrReview` on a Wayfinder docs branch (`wayfinder/...`, Fix #62c),
/// - `force_human_merge == false` and NOT a `Retro` PR (`tsf/retro-*` / `<!-- tsf-retro -->`),
/// - Work item is neither `paused` nor `halted`, and
/// - All three automated Brakes (`tsf/check`, `tsf/adversarial-verify`, `tsf/automated-review`)
///   completed with `CheckRunConclusion::Success` (never `Neutral` skips!).
pub fn is_eligible_for_autonomous_squash_merge(
    input: &AutonomousMergeEligibilityInput<'_>,
) -> bool {
    if input.autonomy_mode != AutonomyMode::AutonomousSquash {
        return false;
    }
    let allowed_kind = input.kind == WorkItemKind::Delivery
        || (input.kind == WorkItemKind::PrReview && is_wayfinder_docs_branch(input.head_branch));
    if !allowed_kind {
        return false;
    }
    if input.force_human_merge || input.paused || input.halted {
        return false;
    }
    if is_retro_branch_or_pr(input.head_branch, input.pr_body) {
        return false;
    }
    input.check_conclusion == Some(CheckRunConclusion::Success)
        && input.adversarial_conclusion == Some(CheckRunConclusion::Success)
        && input.review_conclusion == Some(CheckRunConclusion::Success)
}

/// Detect whether a `base_branch` push or merged PR represents a human `Revert` commit/PR
/// (`#52` AC 4, Spec §2.3 Circuit-Breaker #2).
pub fn is_human_revert_commit_or_pr(
    sender: Option<&str>,
    commit_or_pr_messages: &[&str],
    head_branch: Option<&str>,
) -> bool {
    if sender.is_some_and(|s| s.trim().ends_with("[bot]")) {
        return false;
    }
    if let Some(branch) = head_branch {
        let lower_branch = branch.trim().to_ascii_lowercase();
        if lower_branch.starts_with("revert-") || lower_branch.contains("/revert-") {
            return true;
        }
    }
    commit_or_pr_messages.iter().any(|msg| {
        let lower = msg.trim().to_ascii_lowercase();
        lower.starts_with("revert \"")
            || lower.starts_with("revert:")
            || lower.starts_with("revert(")
            || lower.contains("this reverts commit ")
            || (lower.starts_with("merge pull request #") && lower.contains("/revert-"))
    })
}

/// Specific circuit-breaker that tripped automatic `autonomous_squash` demotion (`#52` AC 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "breaker", rename_all = "snake_case")]
pub enum AutonomyCircuitBreakerReason {
    /// Circuit-Breaker #1: Post-merge `base_branch` `Check` failure or `PolicyStop:BaseBranchBroken`.
    PostMergeBaseBranchBroken { detail: String },
    /// Circuit-Breaker #2: Human `Revert` of a factory commit on `base_branch`.
    HumanRevertOnBaseBranch { commit_sha: String },
    /// Circuit-Breaker #3: `>= 2` Work items in a rolling window of `5` hitting `ReworkCapReached`
    /// or post-eligibility failure.
    RollingFailureThresholdExceeded {
        recent_failures: usize,
        window_size: usize,
        #[serde(default)]
        triggering_workitem_id: Option<String>,
    },
}

impl AutonomyCircuitBreakerReason {
    pub fn summary(&self, project_id: &str) -> String {
        match self {
            Self::PostMergeBaseBranchBroken { detail } => format!(
                "Circuit-Breaker #1 tripped on '{project_id}': post-merge base_branch Check / BaseBranchBroken ({detail})"
            ),
            Self::HumanRevertOnBaseBranch { commit_sha } => format!(
                "Circuit-Breaker #2 tripped on '{project_id}': human Revert landed on base_branch ({commit_sha})"
            ),
            Self::RollingFailureThresholdExceeded {
                recent_failures,
                window_size,
                triggering_workitem_id,
            } => format!(
                "Circuit-Breaker #3 tripped on '{project_id}': {recent_failures}/{window_size} recent Work items hit ReworkCapReached or post-eligibility failure (trigger={})",
                triggering_workitem_id.as_deref().unwrap_or("unknown")
            ),
        }
    }
}

/// Input evaluated by [`evaluate_autonomy_circuit_breaker`].
#[derive(Debug, Clone)]
pub struct AutonomyCircuitBreakerInput<'a> {
    pub autonomy_mode: AutonomyMode,
    pub post_merge_base_broken_detail: Option<String>,
    pub human_revert_commit: Option<String>,
    pub rolling_workitem_outcomes: &'a [bool],
    pub triggering_workitem_id: Option<String>,
}

/// Evaluate all three Spec §2.3 `autonomous_squash` auto-demotion circuit-breakers (`#52` AC 4).
pub fn evaluate_autonomy_circuit_breaker(
    input: &AutonomyCircuitBreakerInput<'_>,
) -> Option<AutonomyCircuitBreakerReason> {
    if input.autonomy_mode != AutonomyMode::AutonomousSquash {
        return None;
    }
    if let Some(ref detail) = input.post_merge_base_broken_detail {
        return Some(AutonomyCircuitBreakerReason::PostMergeBaseBranchBroken {
            detail: detail.clone(),
        });
    }
    if let Some(ref rev_sha) = input.human_revert_commit {
        return Some(AutonomyCircuitBreakerReason::HumanRevertOnBaseBranch {
            commit_sha: rev_sha.clone(),
        });
    }
    if should_demote_autonomous_squash(input.rolling_workitem_outcomes, false, false) {
        let window_start = input
            .rolling_workitem_outcomes
            .len()
            .saturating_sub(AUTONOMY_CIRCUIT_BREAKER_WINDOW);
        let slice = &input.rolling_workitem_outcomes[window_start..];
        let recent_failures = slice.iter().filter(|&&passed| !passed).count();
        return Some(
            AutonomyCircuitBreakerReason::RollingFailureThresholdExceeded {
                recent_failures,
                window_size: slice.len().max(1),
                triggering_workitem_id: input.triggering_workitem_id.clone(),
            },
        );
    }
    None
}

/// Summary of mutations applied to a [`ProjectEntry`] during automatic `autonomous_squash` demotion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectAutonomyDemotionDiff {
    pub demoted_from_autonomous_squash: bool,
    pub paused_scheduled_auto_ready: bool,
    pub paused_explore_auto_ready: bool,
}

/// Apply automatic circuit-breaker demotion to an enrolled [`ProjectEntry`]:
/// - Sets `autonomy_mode = AutonomyMode::HumanMerge`,
/// - Downgrades `scheduled_ticket_policy = ScheduledTicketPolicy::AutoReady` to `Intake`, and
/// - Sets `explore_auto_ready = false` (pausing all `"auto_ready"` promotions, `#52` AC 4).
pub fn apply_autonomy_demotion_to_project(
    project: &mut ProjectEntry,
) -> ProjectAutonomyDemotionDiff {
    let demoted_from_autonomous_squash = project.autonomy_mode == AutonomyMode::AutonomousSquash;
    project.autonomy_mode = AutonomyMode::HumanMerge;

    let paused_scheduled_auto_ready =
        project.scheduled_ticket_policy == ScheduledTicketPolicy::AutoReady;
    if paused_scheduled_auto_ready {
        project.scheduled_ticket_policy = ScheduledTicketPolicy::Intake;
    }

    let paused_explore_auto_ready = project.explore_auto_ready;
    if paused_explore_auto_ready {
        project.explore_auto_ready = false;
    }

    ProjectAutonomyDemotionDiff {
        demoted_from_autonomous_squash,
        paused_scheduled_auto_ready,
        paused_explore_auto_ready,
    }
}

#[allow(dead_code)]
fn _assert_contract_send_sync() {
    fn check<T: Send + Sync>() {}
    check::<VerificationContract>();
}
