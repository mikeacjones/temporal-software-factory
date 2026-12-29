//! Pure, deterministic policy helpers for the `Rework` Task (`#33`, Spec §2.1 #4, §2.3):
//! - Strictly active failure packet formatting (failing check logs via `get_check_log`,
//!   `blocking` cold review findings, coalesced human `changes_requested` review summary +
//!   inline diff hunks, operator `/tsf rework [instructions]`, or pre-merge base conflict),
//! - `<= 3` prior-attempt rollups cap (`MAX_PRIOR_ATTEMPT_ROLLUPS = 3`),
//! - `<= 8 KiB` / `<= 20` active `<project>/discoveries` cap, and
//! - `<= 32 KiB` total UTF-8 prompt packet bound.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::contract::{
    VerificationContract, render_contract_prompt_section, resolve_workitem_verification_contract,
};
use crate::evidence::{EvidenceBlackboardInput, render_evidence_blackboard_for_role};
use crate::external_ci::ExternalCiFailureDetail;
use crate::implement::{
    MAX_PROMPT_PACKET_BYTES, PromptCommentInput, PromptDiscoveryInput, compute_issue_body_sha256,
    is_bot_status_comment,
};
use crate::mcp::{AdversarialProbeOutcome, AgentTaskRole, ReviewFinding, RunProposal};
use crate::truncate_utf8_bytes;
use crate::workitem::DEFAULT_OPERATOR_LOGIN;

/// Maximum number of prior-attempt rollups injected into a `Rework` Run (Spec §1.5, §2.1 #4).
pub const MAX_PRIOR_ATTEMPT_ROLLUPS: usize = 3;

/// Maximum number of accumulated Stage-2 invariants injected into a `Rework` Run (ADR-0027).
pub const MAX_ACCUMULATED_INVARIANTS: usize = 8;

/// Rework execution mode controlling prompt framing and frontier model escalation (ADR-0027).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReworkMode {
    /// Standard targeted rework on the active failure packet.
    #[default]
    Incremental,
    /// Triggered on subsystem thrash (`>= 2` distinct prior Stage-2 rejections) or late epoch
    /// attempt: escalates to `[models].rework_escalation` (`RoutingTier::Heavy`) and instructs
    /// root-cause architectural redesign across all accumulated Stage-2 invariants.
    ArchitecturalEscalation,
    /// Final autonomous arbiter pass before `PolicyStop:ReworkCapReached`: runs on
    /// `[models].rework_escalation` (`RoutingTier::Heavy`) with the complete invariant ledger.
    FinalArbiter,
}

impl ReworkMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Incremental => "incremental",
            Self::ArchitecturalEscalation => "architectural_escalation",
            Self::FinalArbiter => "final_arbiter",
        }
    }

    pub const fn is_escalated(self) -> bool {
        !matches!(self, Self::Incremental)
    }
}

/// One prior Stage-2 counterexample or blocking review finding preserved as a non-regression
/// invariant across rework attempts and epochs (ADR-0027).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccumulatedInvariantEntry {
    pub run_ulid: String,
    pub epoch_id: u32,
    /// `"adversarial_probe"` or `"automated_review"`.
    pub source: String,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    pub title: String,
    pub invariant: String,
}

/// Deterministic summary emitted when a PR is thrashing on Stage-2 rejections (ADR-0027).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsystemThrashSummary {
    pub distinct_failing_runs: usize,
    pub distinct_failing_shas: usize,
    pub overlapping_paths: Vec<String>,
}

/// Extract non-regression [`AccumulatedInvariantEntry`] items from a persisted Stage-2
/// [`RunProposal`] (`AdversarialProbeResult` or `ReviewVerdict`, ADR-0027).
pub fn extract_invariants_from_proposal(
    run_ulid: &str,
    epoch_id: u32,
    head_sha: Option<&str>,
    proposal: &RunProposal,
) -> Vec<AccumulatedInvariantEntry> {
    match proposal {
        RunProposal::AdversarialProbeResult(probe)
            if probe.outcome == AdversarialProbeOutcome::CounterexampleFound =>
        {
            let diff_paths = probe
                .test_diff
                .as_deref()
                .map(extract_diff_paths)
                .unwrap_or_default();
            let probe_title = probe
                .test_diff
                .as_deref()
                .and_then(extract_probe_test_title)
                .or_else(|| {
                    probe
                        .failing_step
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|s| format!("failing step `{s}`"))
                })
                .unwrap_or_else(|| "Stage-2 adversarial counterexample".to_string());
            let mut detail_parts = Vec::new();
            if let Some(step) = probe
                .failing_step
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                detail_parts.push(format!("step `{step}`"));
            }
            if let Some(excerpt) = probe
                .failure_excerpt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                detail_parts.push(truncate_utf8_bytes(&collapse_whitespace(excerpt), 360).to_string());
            }
            let invariant = if detail_parts.is_empty() {
                "Adversarial Stage-2 probe found a counterexample against this implementation."
                    .to_string()
            } else {
                detail_parts.join(" — ")
            };
            vec![AccumulatedInvariantEntry {
                run_ulid: run_ulid.to_string(),
                epoch_id,
                source: "adversarial_probe".to_string(),
                head_sha: head_sha.map(ToString::to_string),
                paths: diff_paths,
                title: probe_title,
                invariant,
            }]
        }
        RunProposal::ReviewVerdict(verdict) if !verdict.blocking.is_empty() => verdict
            .blocking
            .iter()
            .take(4)
            .map(|f| {
                let first_para = f
                    .message
                    .trim()
                    .split("\n\n")
                    .next()
                    .unwrap_or(f.message.trim());
                AccumulatedInvariantEntry {
                    run_ulid: run_ulid.to_string(),
                    epoch_id,
                    source: "automated_review".to_string(),
                    head_sha: head_sha.map(ToString::to_string),
                    paths: if f.path.trim().is_empty() {
                        Vec::new()
                    } else {
                        vec![f.path.trim().to_string()]
                    },
                    title: format!("{}:{}-{}", f.path.trim(), f.start_line, f.end_line),
                    invariant: truncate_utf8_bytes(&collapse_whitespace(first_para), 360)
                        .to_string(),
                }
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Detect whether accumulated Stage-2 invariants demonstrate repeated subsystem thrashing
/// (`>= 2` distinct failing Stage-2 runs on this PR, ADR-0027).
pub fn detect_subsystem_thrash(
    invariants: &[AccumulatedInvariantEntry],
) -> Option<SubsystemThrashSummary> {
    let mut distinct_runs: BTreeSet<&str> = BTreeSet::new();
    let mut distinct_shas: BTreeSet<&str> = BTreeSet::new();
    let mut path_run_counts: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for inv in invariants {
        distinct_runs.insert(inv.run_ulid.as_str());
        if let Some(sha) = inv.head_sha.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            distinct_shas.insert(sha);
        }
        for p in &inv.paths {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                path_run_counts
                    .entry(trimmed)
                    .or_default()
                    .insert(inv.run_ulid.as_str());
            }
        }
    }

    if distinct_runs.len() < 2 {
        return None;
    }

    let overlapping_paths: Vec<String> = path_run_counts
        .into_iter()
        .filter_map(|(path, runs)| (runs.len() >= 2).then(|| path.to_string()))
        .collect();

    Some(SubsystemThrashSummary {
        distinct_failing_runs: distinct_runs.len(),
        distinct_failing_shas: distinct_shas.len(),
        overlapping_paths,
    })
}

fn extract_diff_paths(diff: &str) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() && trimmed != "/dev/null" {
                paths.insert(trimmed.to_string());
            }
        }
    }
    paths.into_iter().collect()
}

fn extract_probe_test_title(diff: &str) -> Option<String> {
    let mut titles = Vec::new();
    for line in diff.lines() {
        let Some(added) = line.strip_prefix('+') else {
            continue;
        };
        if added.starts_with("++") {
            continue;
        }
        let trimmed = added.trim();
        if let Some(rest) = trimmed.strip_prefix("test \"")
            && let Some(end) = rest.find('"')
        {
            let name = rest[..end].trim();
            if !name.is_empty() {
                titles.push(format!("test \"{name}\""));
                break;
            }
        }
        if let Some(rest) = trimmed
            .strip_prefix("priv layer ")
            .or_else(|| trimmed.strip_prefix("layer "))
            && let Some(name) = rest.split([':', '{', ' ']).next()
            && !name.is_empty()
        {
            titles.push(name.to_string());
        }
        if let Some(rest) = trimmed.strip_prefix("fn test_")
            && let Some(name) = rest.split(['(', '<', ' ']).next()
            && !name.is_empty()
        {
            titles.push(format!("test_{name}"));
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("func test")
            && let Some(name) = rest.split(['(', ' ']).next()
            && !name.is_empty()
        {
            titles.push(format!("test{name}"));
            break;
        }
    }
    if titles.is_empty() {
        None
    } else {
        Some(truncate_utf8_bytes(&titles.join(" / "), 140).to_string())
    }
}

fn collapse_whitespace(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Bounded rollup of an earlier Run on the same Work item (`prior_attempts.md`, `<= 3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorAttemptRollup {
    pub run_ulid: String,
    pub task: String,
    pub epoch_id: u32,
    #[serde(default)]
    pub fault_code: Option<String>,
    #[serde(default)]
    pub head_sha: Option<String>,
    pub summary: String,
}

/// One inline diff-anchored review comment coalesced under a single `pull_request_review.submitted`
/// `review_id` (`GET /repos/{owner}/{repo}/pulls/{pr}/reviews/{review_id}/comments`, Spec §2.1 #4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoalescedReviewComment {
    pub comment_id: u64,
    pub path: String,
    #[serde(default)]
    pub line: Option<i64>,
    #[serde(default)]
    pub diff_hunk: String,
    pub body: String,
    pub author: String,
}

/// Strictly the single active failure packet waking `Rework` (Spec §2.1 #4, ADR-0009).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActiveFailurePacket {
    CheckFailed {
        check_run_id: String,
        failing_step: String,
        #[serde(default)]
        exit_code: Option<i32>,
        excerpt: String,
    },
    AutomatedReviewBlocking {
        findings: Vec<ReviewFinding>,
    },
    AdversarialFailed {
        stage: String,
        summary: String,
        #[serde(default)]
        failure_reasons: Vec<String>,
        #[serde(default)]
        excerpt: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        concurrent_review_findings: Vec<ReviewFinding>,
    },
    HumanChangesRequested {
        review_id: u64,
        reviewer: String,
        #[serde(default)]
        summary_body: String,
        #[serde(default)]
        inline_comments: Vec<CoalescedReviewComment>,
    },
    OperatorSlashRework {
        #[serde(default)]
        instructions: Option<String>,
        #[serde(default)]
        active_blocking_findings: Vec<ReviewFinding>,
    },
    BaseMergeConflict {
        base_branch: String,
        base_sha: String,
        head_branch: String,
        head_sha: String,
        #[serde(default)]
        conflicted_files: Vec<String>,
        #[serde(default)]
        rebase_allowed: bool,
    },
    ExternalCiFailed {
        head_sha: String,
        #[serde(default)]
        failed_checks: Vec<ExternalCiFailureDetail>,
    },
}

/// Origin context of the Work item undergoing `Rework`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ReworkOrigin {
    Delivery {
        issue_number: u64,
        issue_title: String,
        issue_body: String,
        #[serde(default)]
        comments: Vec<PromptCommentInput>,
    },
    StandalonePr {
        pr_number: u64,
        pr_title: String,
    },
}

/// Input to [`build_rework_prompt_packet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReworkPromptInput {
    pub owner: String,
    pub repo: String,
    pub pr_number: u64,
    pub head_branch: String,
    pub head_sha: String,
    pub base_branch: String,
    pub base_sha: String,
    pub epoch_id: u32,
    pub attempt_in_epoch: u8,
    pub max_attempts_in_epoch: u8,
    pub origin: ReworkOrigin,
    pub active_failure: ActiveFailurePacket,
    #[serde(default)]
    pub rework_mode: ReworkMode,
    #[serde(default)]
    pub accumulated_invariants: Vec<AccumulatedInvariantEntry>,
    #[serde(default)]
    pub prior_attempts: Vec<PriorAttemptRollup>,
    #[serde(default)]
    pub discoveries: Vec<PromptDiscoveryInput>,
}

/// Bounded `/run/context/workitem.md` prompt packet built for `Rework`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReworkPromptPacket {
    pub markdown: String,
    #[serde(default)]
    pub issue_body_sha256: Option<String>,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
    pub included_comments: usize,
    pub stripped_bot_comments: usize,
    pub included_prior_attempts: usize,
    pub included_discoveries: usize,
    pub discoveries_bytes: usize,
    #[serde(default)]
    pub included_invariants: usize,
    #[serde(default)]
    pub thrash_detected: bool,
}

/// Assemble a deterministic `<= 32 KiB` `/run/context/workitem.md` prompt packet for `Rework`
/// containing strictly the active failure packet, `<= 3` prior-attempt rollups, ticket spec +
/// human clarifications (bot status stripped), and `<= 8 KiB` `<project>/discoveries`.
pub fn build_rework_prompt_packet(input: &ReworkPromptInput) -> ReworkPromptPacket {
    // 1. Format active discoveries (`<= 20` entries, `<= 8 KiB`) via the role-gated blackboard renderer.
    let rendered_blackboard = render_evidence_blackboard_for_role(
        AgentTaskRole::Rework,
        &EvidenceBlackboardInput {
            discoveries: input.discoveries.clone(),
            ci_health: Vec::new(),
        },
    );
    let discoveries_section = rendered_blackboard.markdown;
    let included_discoveries = rendered_blackboard.included_discoveries;
    let discoveries_bytes = rendered_blackboard.discoveries_bytes;

    // 2. Format `<= 3` prior-attempt rollups.
    let mut prior_section = String::new();
    let mut included_prior_attempts = 0usize;
    if !input.prior_attempts.is_empty() {
        prior_section.push_str("## Prior Attempts (<= 3 Rollups)\n\n");
        for rollup in input.prior_attempts.iter().take(MAX_PRIOR_ATTEMPT_ROLLUPS) {
            let fault_label = rollup.fault_code.as_deref().unwrap_or("none");
            let sha_label = rollup.head_sha.as_deref().unwrap_or("none");
            let summary_slice = truncate_utf8_bytes(rollup.summary.trim(), 512);
            let _ = writeln!(
                &mut prior_section,
                "- `{}` (`task={}`, `epoch={}`, `fault={fault_label}`, `head={sha_label}`): {summary_slice}",
                rollup.run_ulid, rollup.task, rollup.epoch_id
            );
            included_prior_attempts += 1;
        }
        prior_section.push('\n');
    }

    // 2b. Format accumulated Stage-2 invariants (ADR-0027) so fixing bug N never re-breaks bugs 1..N-1.
    let thrash_summary = detect_subsystem_thrash(&input.accumulated_invariants);
    let thrash_detected = thrash_summary.is_some();
    let mut invariants_section = String::new();
    let mut included_invariants = 0usize;
    if !input.accumulated_invariants.is_empty() {
        invariants_section
            .push_str("## Accumulated Stage-2 Invariants (Do Not Regress)\n\n");
        invariants_section.push_str(
            "Every prior Stage-2 adversarial counterexample and blocking review finding below ALREADY failed on this PR. Your fix MUST satisfy the active failure packet AND preserve EVERY invariant below simultaneously:\n\n",
        );
        for (idx, inv) in input
            .accumulated_invariants
            .iter()
            .take(MAX_ACCUMULATED_INVARIANTS)
            .enumerate()
        {
            let sha_label = inv
                .head_sha
                .as_deref()
                .map(|s| &s[..s.len().min(8)])
                .unwrap_or("unknown");
            let paths_suffix = if inv.paths.is_empty() {
                String::new()
            } else {
                format!(" (`{}`)", inv.paths.join("`, `"))
            };
            let inv_slice = truncate_utf8_bytes(inv.invariant.trim(), 360);
            let _ = writeln!(
                &mut invariants_section,
                "{}. **[{} | epoch {} | `{}`]** `{}`{}: {}",
                idx + 1,
                inv.source,
                inv.epoch_id,
                sha_label,
                inv.title.trim(),
                paths_suffix,
                inv_slice
            );
            included_invariants += 1;
        }
        invariants_section.push('\n');
    }

    // 2c. Format Architectural Escalation / Final Autonomous Arbiter directive when active.
    let escalation_section = render_escalation_directive(input.rework_mode, thrash_summary.as_ref());

    // 3. Format STRICTLY the single active failure packet.
    let active_section = render_active_failure_section(&input.active_failure);

    // 4. Format header + origin specification & human comments (bot status stripped).
    let mut header = String::new();
    let _ = writeln!(
        &mut header,
        "# Rework Context — PR #{} (`{}/{}`)\n",
        input.pr_number, input.owner, input.repo
    );
    let _ = writeln!(
        &mut header,
        "- **Branch**: `{}` at `{}` (base `{}` at `{}`)",
        input.head_branch, input.head_sha, input.base_branch, input.base_sha
    );
    let _ = writeln!(
        &mut header,
        "- **Epoch**: `{}` (automated rework attempt `{}/{}`)\n",
        input.epoch_id, input.attempt_in_epoch, input.max_attempts_in_epoch
    );

    let mut issue_body_sha256 = None;
    let mut contract_sha256 = None;
    let mut verification_contract = None;
    let mut stripped_bot_comments = 0usize;
    let mut included_comments = 0usize;
    let mut spec_body = String::new();
    let mut comments_section = String::new();

    match &input.origin {
        ReworkOrigin::Delivery {
            issue_number,
            issue_title,
            issue_body,
            comments,
        } => {
            let sha = compute_issue_body_sha256(issue_body);
            let _ = writeln!(
                &mut header,
                "## Originating Ticket #{}: {}\n",
                issue_number,
                issue_title.trim()
            );
            if let Ok(Some(parsed)) = resolve_workitem_verification_contract(
                issue_body,
                comments,
                DEFAULT_OPERATOR_LOGIN,
            ) {
                let _ = writeln!(&mut header, "- **Issue Body SHA-256**: `{sha}`");
                let _ = writeln!(
                    &mut header,
                    "- **Verification Contract SHA-256**: `{}`\n",
                    parsed.contract_sha256
                );
                header.push_str(&render_contract_prompt_section(
                    &parsed.contract,
                    &parsed.contract_sha256,
                ));
                contract_sha256 = Some(parsed.contract_sha256);
                verification_contract = Some(parsed.contract);
            } else {
                let _ = writeln!(&mut header, "- **Issue Body SHA-256**: `{sha}`\n");
            }
            issue_body_sha256 = Some(sha);
            spec_body = issue_body.trim().to_string();

            let mut human_comments = Vec::new();
            for c in comments {
                if is_bot_status_comment(&c.body) {
                    stripped_bot_comments += 1;
                } else if !c.body.trim().is_empty() {
                    human_comments.push(c);
                }
            }
            if !human_comments.is_empty() {
                comments_section.push_str("\n## Clarifications & Comments\n\n");
                for c in human_comments {
                    let _ = writeln!(
                        &mut comments_section,
                        "### @{} (comment #{})\n\n{}\n",
                        c.author,
                        c.id,
                        c.body.trim()
                    );
                    included_comments += 1;
                }
            }
        }
        ReworkOrigin::StandalonePr {
            pr_number,
            pr_title,
        } => {
            let _ = writeln!(
                &mut header,
                "## Standalone Pull Request #{}: {}\n",
                pr_number,
                pr_title.trim()
            );
        }
    }

    // Prioritize escalation directive, active failure packet, accumulated invariants,
    // prior-attempt rollups, and bounded discoveries so an oversized ticket body can never
    // truncate the active failure instructions or invariant ledger!
    let mut trailer = String::new();
    if !escalation_section.is_empty() {
        trailer.push('\n');
        trailer.push_str(&escalation_section);
    }
    trailer.push('\n');
    trailer.push_str(&active_section);
    if !invariants_section.is_empty() {
        trailer.push('\n');
        trailer.push_str(&invariants_section);
    }
    if !prior_section.is_empty() {
        trailer.push('\n');
        trailer.push_str(&prior_section);
    }
    if !discoveries_section.is_empty() {
        trailer.push('\n');
        trailer.push_str(&discoveries_section);
    }

    let fixed_bytes = header.len() + trailer.len();
    let remaining_for_spec = MAX_PROMPT_PACKET_BYTES.saturating_sub(fixed_bytes);

    let mut markdown = String::new();
    markdown.push_str(&header);
    if spec_body.len() + comments_section.len() <= remaining_for_spec {
        if !spec_body.is_empty() {
            markdown.push_str(&spec_body);
            markdown.push('\n');
        }
        markdown.push_str(&comments_section);
    } else {
        let comments_budget = comments_section.len().min(remaining_for_spec / 3);
        let body_budget = remaining_for_spec
            .saturating_sub(comments_budget)
            .saturating_sub(48);
        if spec_body.len() > body_budget {
            markdown.push_str(truncate_utf8_bytes(&spec_body, body_budget));
            markdown.push_str("\n...[truncated]\n");
        } else if !spec_body.is_empty() {
            markdown.push_str(&spec_body);
            markdown.push('\n');
        }
        if comments_section.len() > comments_budget {
            markdown.push_str(truncate_utf8_bytes(
                &comments_section,
                comments_budget.saturating_sub(18),
            ));
            markdown.push_str("\n...[truncated]\n");
        } else {
            markdown.push_str(&comments_section);
        }
    }
    markdown.push_str(&trailer);

    if markdown.len() > MAX_PROMPT_PACKET_BYTES {
        markdown = truncate_utf8_bytes(&markdown, MAX_PROMPT_PACKET_BYTES).to_string();
    }

    ReworkPromptPacket {
        markdown,
        issue_body_sha256,
        contract_sha256,
        verification_contract,
        included_comments,
        stripped_bot_comments,
        included_prior_attempts,
        included_discoveries,
        discoveries_bytes,
        included_invariants,
        thrash_detected,
    }
}

fn render_escalation_directive(
    mode: ReworkMode,
    thrash: Option<&SubsystemThrashSummary>,
) -> String {
    let mut out = String::new();
    match mode {
        ReworkMode::Incremental => {}
        ReworkMode::ArchitecturalEscalation => {
            out.push_str("## Architectural Escalation Directive (Subsystem Thrash Recovery)\n\n");
            if let Some(t) = thrash {
                let paths = if t.overlapping_paths.is_empty() {
                    String::new()
                } else {
                    format!(
                        " repeatedly hitting `{}`",
                        t.overlapping_paths.join("`, `")
                    )
                };
                let _ = writeln!(
                    &mut out,
                    "This PR has failed Stage-2 verification across **{} distinct runs ({} SHAs)**{paths}. Incremental special-case patches are causing whack-a-mole regressions.\n",
                    t.distinct_failing_runs, t.distinct_failing_shas
                );
            } else {
                out.push_str(
                    "Prior incremental patches failed to converge under cold Stage-2 verification.\n\n",
                );
            }
            out.push_str(
                "**Required approach for this escalated run:**\n\
1. **STOP bolting on special-case flags or heuristics** to patch the latest symptom.\n\
2. Read the Active Failure Packet AND every item in `Accumulated Stage-2 Invariants` below as ONE joint specification.\n\
3. Identify the underlying state-machine / data-model flaw causing these regressions and refactor that subsystem cleanly from first principles so ALL invariants hold simultaneously by construction.\n\
4. Remove redundant/contradictory patch scaffolding while preserving focused regression tests covering every accumulated counterexample.\n",
            );
        }
        ReworkMode::FinalArbiter => {
            out.push_str("## Final Autonomous Arbiter Directive (Frontier Escalation)\n\n");
            if let Some(t) = thrash {
                let paths = if t.overlapping_paths.is_empty() {
                    String::new()
                } else {
                    format!(
                        " repeatedly hitting `{}`",
                        t.overlapping_paths.join("`, `")
                    )
                };
                let _ = writeln!(
                    &mut out,
                    "This is the **final autonomous arbiter pass** before `PolicyStop:ReworkCapReached`. Prior attempts failed Stage-2 across **{} distinct runs ({} SHAs)**{paths}.\n",
                    t.distinct_failing_runs, t.distinct_failing_shas
                );
            } else {
                out.push_str(
                    "This is the **final autonomous arbiter pass** before `PolicyStop:ReworkCapReached`.\n\n",
                );
            }
            out.push_str(
                "**Required approach as Final Autonomous Arbiter:**\n\
1. Treat the Active Failure Packet AND ALL `Accumulated Stage-2 Invariants` below as one unified formal specification.\n\
2. Do NOT add another narrow workaround on top of failing heuristics — step back, derive a provably minimal state representation/invariant, and replace brittle state flags cleanly.\n\
3. Verify edge-case interactions (cancellation, replay/re-entry, ordering, timeouts, multi-future joins/selects) end-to-end with targeted tests before committing.\n\
4. Only call `submit_proposal(NeedsClarification)` if the originating specification itself contains an unresolvable human product contradiction — never merely because the implementation is complex.\n",
            );
        }
    }
    out
}

fn render_active_failure_section(active: &ActiveFailurePacket) -> String {
    let mut out = String::new();
    match active {
        ActiveFailurePacket::CheckFailed {
            check_run_id,
            failing_step,
            exit_code,
            excerpt,
        } => {
            out.push_str("## Active Failure Packet: `tsf/check` Brake Failed\n\n");
            let _ = writeln!(&mut out, "- **Check Run Key**: `{check_run_id}`");
            let _ = writeln!(&mut out, "- **Failing Step**: `{failing_step}`");
            if let Some(code) = exit_code {
                let _ = writeln!(&mut out, "- **Exit Code**: `{code}`");
            }
            out.push_str(
                "- **Log Inspection**: Call MCP tool `get_check_log` (optionally filtering by `step`, `regex`, `start_line`, `max_lines`) to inspect full failing output.\n\n",
            );
            let bounded_excerpt = truncate_utf8_bytes(excerpt.trim(), 6 * 1024);
            if !bounded_excerpt.is_empty() {
                out.push_str("### Failing Excerpt\n\n```text\n");
                out.push_str(bounded_excerpt);
                out.push_str("\n```\n");
            }
        }

        ActiveFailurePacket::AutomatedReviewBlocking { findings } => {
            out.push_str("## Active Failure Packet: Blocking Automated Review Findings\n\n");
            out.push_str(
                "Fix strictly the blocking findings below via an append-only commit on top of the current PR `HEAD`:\n\n",
            );
            for (idx, f) in findings.iter().enumerate() {
                let _ = writeln!(
                    &mut out,
                    "{}. **`{}` `{}:{}-{}`**: {}",
                    idx + 1,
                    f.repo,
                    f.path,
                    f.start_line,
                    f.end_line,
                    f.message.trim()
                );
                if let Some(sug) = &f.suggestion
                    && !sug.trim().is_empty()
                {
                    let _ = writeln!(&mut out, "   - Suggested fix: `{}`", sug.trim());
                }
            }
        }

        ActiveFailurePacket::AdversarialFailed {
            stage,
            summary,
            failure_reasons,
            excerpt,
            concurrent_review_findings,
        } => {
            out.push_str(
                "## Active Failure Packet: `tsf/adversarial-verify` Brake Failed\n\n",
            );
            let _ = writeln!(&mut out, "- **Stage**: `{stage}`");
            let _ = writeln!(&mut out, "- **Summary**: {}", summary.trim());
            if !failure_reasons.is_empty() {
                out.push_str("\n### Violations to Resolve\n\n");
                for (idx, reason) in failure_reasons.iter().enumerate() {
                    let _ = writeln!(&mut out, "{}. {}", idx + 1, reason.trim());
                }
            }
            let bounded_excerpt = truncate_utf8_bytes(excerpt.trim(), 6 * 1024);
            if !bounded_excerpt.is_empty() {
                out.push_str("\n### Failing Proof / Transplant Excerpt\n\n```text\n");
                out.push_str(bounded_excerpt);
                out.push_str("\n```\n");
            }
            if !concurrent_review_findings.is_empty() {
                out.push_str("\n### Concurrent Blocking Automated Review Findings\n\n");
                out.push_str(
                    "The parallel `tsf/automated-review` run on this same SHA also found the blocking defects below. Resolve BOTH the adversarial violations above AND every blocking review finding below in this single rework commit:\n\n",
                );
                for (idx, f) in concurrent_review_findings.iter().enumerate() {
                    let _ = writeln!(
                        &mut out,
                        "{}. **`{}` `{}:{}-{}`**: {}",
                        idx + 1,
                        f.repo,
                        f.path,
                        f.start_line,
                        f.end_line,
                        f.message.trim()
                    );
                    if let Some(sug) = &f.suggestion
                        && !sug.trim().is_empty()
                    {
                        let _ = writeln!(&mut out, "   - Suggested fix: `{}`", sug.trim());
                    }
                }
            }
        }

        ActiveFailurePacket::HumanChangesRequested {
            review_id,
            reviewer,
            summary_body,
            inline_comments,
        } => {
            let _ = writeln!(
                &mut out,
                "## Active Failure Packet: Human Review Changes Requested (Review #{review_id} by @{reviewer})\n"
            );
            if !summary_body.trim().is_empty() {
                let _ = writeln!(
                    &mut out,
                    "### Review Summary\n\n{}\n",
                    truncate_utf8_bytes(summary_body.trim(), 4 * 1024)
                );
            }
            if !inline_comments.is_empty() {
                out.push_str("### Coalesced Inline Review Threads\n\n");
                for c in inline_comments {
                    let line_label = c.line.map(|l| format!(":{l}")).unwrap_or_default();
                    let _ = writeln!(
                        &mut out,
                        "#### Thread `{}` — `{}{line_label}` (@{})\n",
                        c.comment_id, c.path, c.author
                    );
                    if !c.diff_hunk.trim().is_empty() {
                        out.push_str("```diff\n");
                        out.push_str(truncate_utf8_bytes(c.diff_hunk.trim(), 1024));
                        out.push_str("\n```\n\n");
                    }
                    let _ = writeln!(&mut out, "{}\n", truncate_utf8_bytes(c.body.trim(), 1024));
                }
            }
        }

        ActiveFailurePacket::OperatorSlashRework {
            instructions,
            active_blocking_findings,
        } => {
            out.push_str("## Active Failure Packet: Operator `/tsf rework` Directive\n\n");
            if let Some(instr) = instructions
                && !instr.trim().is_empty()
            {
                let _ = writeln!(&mut out, "{}\n", instr.trim());
            } else {
                out.push_str(
                    "Address the active review/check findings on the current PR head.\n\n",
                );
            }
            if !active_blocking_findings.is_empty() {
                out.push_str("### Active Blocking Findings\n\n");
                for f in active_blocking_findings {
                    let _ = writeln!(
                        &mut out,
                        "- `{}:{}-{}`: {}",
                        f.path,
                        f.start_line,
                        f.end_line,
                        f.message.trim()
                    );
                }
            }
        }

        ActiveFailurePacket::BaseMergeConflict {
            base_branch,
            base_sha,
            head_branch,
            head_sha,
            conflicted_files,
            rebase_allowed,
        } => {
            out.push_str("## Active Failure Packet: Pre-Merge Base Branch Conflict (`mergeable == false`)\n\n");
            let _ = writeln!(
                &mut out,
                "- **Base Branch**: `{base_branch}` advanced to `{base_sha}`"
            );
            let _ = writeln!(&mut out, "- **PR Branch**: `{head_branch}` at `{head_sha}`");
            let mode = if *rebase_allowed {
                "Pre-review Draft PR: you may rebase cleanly onto base_sha or merge base_sha."
            } else {
                "Post-review PR: preserve commit history by merging base_sha append-only onto HEAD (do NOT rewrite prior commits)."
            };
            let _ = writeln!(&mut out, "- **Resolution Policy**: {mode}");
            if !conflicted_files.is_empty() {
                let _ = writeln!(
                    &mut out,
                    "- **Conflicted Files**: `{}`",
                    conflicted_files.join("`, `")
                );
            }
            out.push_str(
                "\nIf the conflict is semantically ambiguous, escalate via `submit_proposal(NeedsClarification)` instead of guessing.\n",
            );
        }

        ActiveFailurePacket::ExternalCiFailed {
            head_sha,
            failed_checks,
        } => {
            out.push_str("## Active Failure Packet: External CI Checks Failed\n\n");
            let _ = writeln!(
                &mut out,
                "All TSF local checks passed on `{head_sha}`, but one or more external repository CI checks failed on the same commit. The PR cannot be considered ready or merged while external CI is red.\n"
            );
            for (idx, check) in failed_checks.iter().enumerate() {
                let url_suffix = check
                    .details_url
                    .as_deref()
                    .filter(|u| !u.trim().is_empty())
                    .map(|u| format!(" ({u})"))
                    .unwrap_or_default();
                let _ = writeln!(
                    &mut out,
                    "{}. **`{}`** — conclusion `{}`{url_suffix}",
                    idx + 1,
                    check.name,
                    check.conclusion
                );
                if let Some(summary) = check.summary.as_deref().filter(|s| !s.trim().is_empty()) {
                    let bounded = truncate_utf8_bytes(summary.trim(), 2048);
                    out.push_str("   ```text\n");
                    out.push_str(bounded);
                    out.push_str("\n   ```\n");
                }
            }
            out.push_str(
                "\nFix genuine code, test, formatting, changelog, or cross-platform failures via an append-only commit on this PR branch. If the failure is purely external CI/runner infrastructure unrelated to repository code (for example, a runner checkout/network outage or missing host tool), call `submit_proposal(NeedsClarification)` explaining the external infra failure instead of making speculative code edits.\n",
            );
        }
    }
    out
}
