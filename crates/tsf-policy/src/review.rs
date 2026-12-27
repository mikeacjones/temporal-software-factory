//! Pure, deterministic policy helpers for the cross-family cold `Automated review` Brake
//! (`tsf/automated-review`) and standalone `pr-review` Work items (Spec §1.5, §2.1 #3, ADR-0006):
//! - compile-time cold prompt packet assembly (physically excluding agent PR prose,
//!   `<project>/discoveries`, `<project>/ci-health`, `prior_attempts`, and prior review rounds),
//! - explicit `.tsf.toml` diff highlight callouts,
//! - `(pr_number, head_sha)` review idempotency keys,
//! - coding model family inference for `RoutingTier::CrossFamilyBrake`, and
//! - `blocking` vs non-blocking `judgement_call` Check Run conclusion & inline `COMMENT`
//!   review thread formatting.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::contract::{
    VerificationContract, render_contract_prompt_section, resolve_workitem_verification_contract,
};
use crate::fault::CheckRunConclusion;
use crate::harness::{HarnessKind, ModelFamily};
use crate::implement::{
    CLARIFICATION_MARKER_PREFIX, MAX_PROMPT_PACKET_BYTES, PromptCommentInput,
    is_bot_status_comment,
};
use crate::mcp::{
    JudgementCallAction, JudgementCallDisposition, JudgementCallDispositionsProposal,
    ReviewFinding, ReviewVerdictProposal,
};
use crate::truncate_utf8_bytes;
use crate::workitem::DEFAULT_OPERATOR_LOGIN;

/// Canonical GitHub Check Run name for the cold `Automated review` Brake (Spec §2.1 #3).
pub const AUTOMATED_REVIEW_CHECK_NAME: &str = "tsf/automated-review";

/// Hidden HTML marker prefix identifying PR reviews already posted for a specific `RunId`.
pub const REVIEW_RUN_MARKER_PREFIX: &str = "<!-- tsf-review-run:";

/// Canonical `(pr_number, head_sha)` idempotency key preventing duplicate cold reviews
/// on an already-reviewed commit SHA unless forced via `/tsf review` or `rerequested`.
pub fn review_idempotency_key(pr_number: u64, head_sha: &str) -> String {
    format!("{pr_number}:{head_sha}")
}

/// Build the hidden HTML marker stamping a PR review summary body with `run_id`.
pub fn review_run_marker(run_id: &str) -> String {
    format!("{REVIEW_RUN_MARKER_PREFIX} {run_id} -->")
}

/// Return `true` when `body` already embeds the deduplication marker for `run_id`.
pub fn contains_review_run_marker(body: &str, run_id: &str) -> bool {
    let exact = review_run_marker(run_id);
    body.contains(&exact)
}

/// Infer which [`ModelFamily`] authored the latest coding Run so cold `AutomatedReview`
/// dispatches across the opposite model family (`RoutingTier::CrossFamilyBrake`, Spec §1.5).
pub fn infer_coding_model_family(
    harness: Option<HarnessKind>,
    model: Option<&str>,
) -> ModelFamily {
    if let Some(m) = model {
        let lower = m.to_ascii_lowercase();
        if lower.contains("claude")
            || lower.contains("opus")
            || lower.contains("sonnet")
            || lower.contains("haiku")
            || lower.contains("fable")
        {
            return ModelFamily::Claude;
        }
        if lower.contains("gpt-")
            || lower.contains("astra")
            || lower.contains("codex")
            || lower.contains("openai")
        {
            return ModelFamily::OpenAi;
        }
        if lower.contains("gemini") {
            return ModelFamily::Gemini;
        }
    }

    match harness {
        Some(HarnessKind::Claude) => ModelFamily::Claude,
        Some(HarnessKind::Codex) => ModelFamily::OpenAi,
        // Default Gemini-first coding tier (and standalone human PRs).
        Some(HarnessKind::Agy) | None => ModelFamily::Gemini,
    }
}

/// Origin metadata permitted across the cold `Automated review` read barrier.
///
/// Notice what is physically absent from this type:
/// - zero `discoveries`,
/// - zero `ci_health`,
/// - zero `prior_attempts`,
/// - zero `prior_reviews` / `pr_threads`, and
/// - zero agent-authored `CodeChangeProposal` PR prose on `Delivery` Work items!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ColdReviewOrigin {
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
        pr_author: String,
        #[serde(default)]
        pr_author_is_bot: bool,
        #[serde(default)]
        pr_body: String,
    },
}

/// Input to [`build_cold_review_prompt_packet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdReviewPromptInput {
    pub owner: String,
    pub repo: String,
    pub pr_number: u64,
    pub base_branch: String,
    pub base_sha: String,
    pub head_branch: String,
    pub head_sha: String,
    pub origin: ColdReviewOrigin,
    #[serde(default)]
    pub changed_paths: Vec<String>,
    #[serde(default)]
    pub tsf_toml_diff: Option<String>,
}

/// Bounded `<= 32 KiB` cold review prompt packet staged at `/run/context/workitem.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdReviewPromptPacket {
    pub markdown: String,
    pub has_tsf_toml_diff: bool,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
    pub included_human_comments: usize,
    pub stripped_bot_comments: usize,
}

/// Assemble a stateless `<= 32 KiB` cold-review prompt packet highlighting `.tsf.toml` diffs
/// and stripping all bot/agent prose (Spec §2.1 #3).
pub fn build_cold_review_prompt_packet(input: &ColdReviewPromptInput) -> ColdReviewPromptPacket {
    let tsf_diff_trimmed = input
        .tsf_toml_diff
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let touches_tsf_toml = tsf_diff_trimmed.is_some()
        || input
            .changed_paths
            .iter()
            .any(|p| p == ".tsf.toml" || p.ends_with("/.tsf.toml"));

    let mut header = String::new();
    let _ = writeln!(
        &mut header,
        "# Cold Automated Review — `{}/{}` PR #{}\n",
        input.owner, input.repo, input.pr_number
    );
    let _ = writeln!(
        &mut header,
        "- **Base**: `{}` (`{}`)",
        input.base_branch, input.base_sha
    );
    let _ = writeln!(
        &mut header,
        "- **Head**: `{}` (`{}`)",
        input.head_branch, input.head_sha
    );
    let _ = writeln!(
        &mut header,
        "- **Diff Command**: `git diff --merge-base {} {}`\n",
        input.base_sha, input.head_sha
    );

    // Highlight `.tsf.toml` diffs prominently at the top of the packet so they can never be truncated away.
    let mut tsf_alert = String::new();
    if touches_tsf_toml {
        tsf_alert.push_str("## Security & Brake Integrity Alert: `.tsf.toml` Modified\n\n");
        tsf_alert.push_str(
            "This change modifies `.tsf.toml`. Scrutinize every modified check command, tier, \
             preflight rule, immutable glob, and timeout to verify no quality gate was weakened, \
             skipped, or narrowed without explicit ticket specification requirement.\n\n",
        );
        if let Some(diff) = tsf_diff_trimmed {
            let capped_diff = truncate_utf8_bytes(diff, 6 * 1024);
            let _ = writeln!(&mut tsf_alert, "```diff\n{capped_diff}\n```\n");
        }
    }

    let mut changed_section = String::new();
    if !input.changed_paths.is_empty() {
        changed_section.push_str("## Changed Paths\n\n");
        for path in input.changed_paths.iter().take(200) {
            let _ = writeln!(&mut changed_section, "- `{path}`");
        }
        if input.changed_paths.len() > 200 {
            let _ = writeln!(
                &mut changed_section,
                "- ... ({} additional files)",
                input.changed_paths.len() - 200
            );
        }
        changed_section.push('\n');
    }

    let mut included_human_comments = 0usize;
    let mut stripped_bot_comments = 0usize;
    let mut spec_section = String::new();
    let mut contract_sha256 = None;
    let mut verification_contract = None;

    match &input.origin {
        ColdReviewOrigin::Delivery {
            issue_number,
            issue_title,
            issue_body,
            comments,
        } => {
            if let Ok(Some(parsed)) = resolve_workitem_verification_contract(
                issue_body,
                comments,
                DEFAULT_OPERATOR_LOGIN,
            ) {
                spec_section.push_str(&render_contract_prompt_section(
                    &parsed.contract,
                    &parsed.contract_sha256,
                ));
                contract_sha256 = Some(parsed.contract_sha256);
                verification_contract = Some(parsed.contract);
            }
            let _ = writeln!(
                &mut spec_section,
                "## Originating Ticket #{}: {}\n\n{}\n",
                issue_number,
                issue_title.trim(),
                issue_body.trim()
            );

            let mut human_comments = Vec::new();
            for c in comments {
                let is_bot_or_factory = c.is_bot
                    || c.author.ends_with("[bot]")
                    || is_bot_status_comment(&c.body)
                    || c.body.contains(CLARIFICATION_MARKER_PREFIX);
                if is_bot_or_factory {
                    stripped_bot_comments += 1;
                } else if !c.body.trim().is_empty() {
                    human_comments.push(c);
                }
            }

            if !human_comments.is_empty() {
                spec_section.push_str("\n## Human Clarifications\n\n");
                for c in human_comments {
                    let _ = writeln!(
                        &mut spec_section,
                        "### @{} (comment #{})\n\n{}\n",
                        c.author,
                        c.id,
                        c.body.trim()
                    );
                    included_human_comments += 1;
                }
            }
        }
        ColdReviewOrigin::StandalonePr {
            pr_number,
            pr_title,
            pr_author,
            pr_author_is_bot,
            pr_body,
        } => {
            let _ = writeln!(
                &mut spec_section,
                "## Standalone Pull Request #{}: {}\n\n- **Author**: `@{}`\n",
                pr_number,
                pr_title.trim(),
                pr_author
            );
            let is_bot_prose = *pr_author_is_bot
                || pr_author.ends_with("[bot]")
                || pr_body.contains("<!-- tsf-workitem:");
            if !is_bot_prose && !pr_body.trim().is_empty() {
                let _ = writeln!(
                    &mut spec_section,
                    "### Human PR Context\n\n{}\n",
                    pr_body.trim()
                );
            }
        }
    }

    let mut markdown = String::new();
    markdown.push_str(&header);
    markdown.push_str(&tsf_alert);
    markdown.push_str(&changed_section);

    let remaining = MAX_PROMPT_PACKET_BYTES.saturating_sub(markdown.len());
    if spec_section.len() <= remaining {
        markdown.push_str(&spec_section);
    } else {
        let budget = remaining.saturating_sub(24);
        markdown.push_str(truncate_utf8_bytes(&spec_section, budget));
        markdown.push_str("\n...[truncated]\n");
    }

    if markdown.len() > MAX_PROMPT_PACKET_BYTES {
        markdown = truncate_utf8_bytes(&markdown, MAX_PROMPT_PACKET_BYTES).to_string();
    }

    ColdReviewPromptPacket {
        markdown,
        has_tsf_toml_diff: touches_tsf_toml,
        contract_sha256,
        verification_contract,
        included_human_comments,
        stripped_bot_comments,
    }
}

/// Evaluate the `tsf/automated-review` Check Run conclusion from a [`ReviewVerdictProposal`].
///
/// Only `blocking` findings fail the Brake (`CheckRunConclusion::Failure`); non-blocking
/// `judgement_calls` still yield `CheckRunConclusion::Success` when `blocking` is empty.
pub fn evaluate_review_verdict_conclusion(verdict: &ReviewVerdictProposal) -> CheckRunConclusion {
    if verdict.blocking.is_empty() {
        CheckRunConclusion::Success
    } else {
        CheckRunConclusion::Failure
    }
}

/// One rendered inline diff-anchored review comment ready for GitHub's
/// `POST /repos/{owner}/{repo}/pulls/{pr_number}/reviews` (`side = "RIGHT"`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedReviewComment {
    pub repo: String,
    pub path: String,
    /// Populated strictly when `start_line < line` (multi-line anchor); omitted (`None`) on
    /// single-line comments because GitHub REST rejects `start_line == line` with HTTP `422`.
    #[serde(default)]
    pub start_line: Option<i64>,
    pub line: i64,
    pub body: String,
    /// `true` for `blocking` findings, `false` for non-blocking `judgement_calls`.
    pub actionable: bool,
}

fn format_finding_comment(finding: &ReviewFinding, blocking: bool) -> RenderedReviewComment {
    let badge = if blocking {
        "**[Blocking]**"
    } else {
        "**[Judgement call]**"
    };
    let mut body = format!("{badge} {}", finding.message.trim());
    if let Some(suggestion) = &finding.suggestion
        && !suggestion.trim().is_empty()
    {
        let _ = write!(&mut body, "\n\n```suggestion\n{}\n```", suggestion.trim_end());
    }

    let start_line = (finding.start_line < finding.end_line).then_some(finding.start_line);
    RenderedReviewComment {
        repo: finding.repo.clone(),
        path: finding.path.clone(),
        start_line,
        line: finding.end_line,
        body,
        actionable: blocking,
    }
}

/// Render all `blocking` and `judgement_call` findings into inline diff-anchored comments.
pub fn render_inline_review_comments(
    verdict: &ReviewVerdictProposal,
) -> Vec<RenderedReviewComment> {
    let mut out = Vec::with_capacity(verdict.blocking.len() + verdict.judgement_calls.len());
    for f in &verdict.blocking {
        out.push(format_finding_comment(f, true));
    }
    for f in &verdict.judgement_calls {
        out.push(format_finding_comment(f, false));
    }
    out
}

/// Render the top-level GitHub PR review summary body (`event: "COMMENT"`), embedding
/// `<!-- tsf-review-run: <run_id> -->` for retry deduplication.
pub fn render_pull_request_review_body(
    run_id: &str,
    pr_number: u64,
    head_sha: &str,
    verdict: &ReviewVerdictProposal,
) -> String {
    let marker = review_run_marker(run_id);
    let short_sha = &head_sha[..head_sha.len().min(12)];
    let status = if verdict.blocking.is_empty() {
        "passed (`0` blocking defects)"
    } else {
        "found blocking defects"
    };
    format!(
        "{marker}\n`{AUTOMATED_REVIEW_CHECK_NAME}` on PR #{pr_number} (`{short_sha}`) {status}: **{}** blocking, **{}** judgement call(s).",
        verdict.blocking.len(),
        verdict.judgement_calls.len(),
    )
}

// --- #83: Cross-Model Judgement-Call Responder (Arbiter) & Superseded Bot Thread Resolution ---

/// One pull request inline review thread inspected after a clean `tsf/automated-review` (`#83`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenReviewThread {
    pub thread_id: String,
    pub path: String,
    #[serde(default)]
    pub line: Option<i64>,
    pub author_login: String,
    pub body: String,
    pub is_resolved: bool,
}

fn is_bot_review_author(author_login: &str) -> bool {
    let lower = author_login.trim().to_ascii_lowercase();
    lower.ends_with("[bot]")
        || lower == "tsf-factory"
        || lower.starts_with("tsf-factory-")
        || lower.ends_with("-bot")
}

/// One resolved bot `**[Judgement call]**` thread that a prior `JudgementCallArbiter` pass
/// on the same PR already accepted (`**[Cross-model arbiter — accepted]**`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorArbiterAcceptance {
    pub path: String,
    #[serde(default)]
    pub line: Option<i64>,
    pub thread_body: String,
    pub arbiter_reply: String,
}

/// Return `true` when `thread` is a resolved bot `**[Judgement call]**` inline review thread.
pub fn is_resolved_bot_judgement_call_thread(thread: &OpenReviewThread) -> bool {
    thread.is_resolved
        && is_bot_review_author(&thread.author_login)
        && thread.body.contains("**[Judgement call]**")
}

/// Return `true` when `thread` is an unresolved bot `**[Judgement call]**` inline review thread.
pub fn is_bot_judgement_call_thread(thread: &OpenReviewThread) -> bool {
    !thread.is_resolved
        && is_bot_review_author(&thread.author_login)
        && thread.body.contains("**[Judgement call]**")
}

/// Return `true` when `thread` is an unresolved bot `**[Blocking]**` inline review thread from
/// an earlier superseded review round.
pub fn is_bot_blocking_thread(thread: &OpenReviewThread) -> bool {
    !thread.is_resolved
        && is_bot_review_author(&thread.author_login)
        && thread.body.contains("**[Blocking]**")
}

/// Assemble the cold `(system_prompt, user_prompt)` for the cross-model
/// `AgentTaskRole::JudgementCallArbiter` turn (`#83`).
#[allow(clippy::too_many_arguments)]
pub fn build_judgement_call_arbiter_prompt(
    owner: &str,
    repo: &str,
    pr_number: u64,
    base_sha: &str,
    head_sha: &str,
    pr_title: &str,
    prompt_packet_md: &str,
    threads: &[OpenReviewThread],
) -> (String, String) {
    build_judgement_call_arbiter_prompt_with_prior_acceptances(
        owner,
        repo,
        pr_number,
        base_sha,
        head_sha,
        pr_title,
        prompt_packet_md,
        threads,
        &[],
    )
}

/// Assemble the cold `(system_prompt, user_prompt)` for `AgentTaskRole::JudgementCallArbiter`,
/// optionally supplying previously accepted arbiter dispositions from earlier passes on this PR
/// so subsequent cold-review passes do not flip-flop accepted non-blocking trade-offs into
/// redundant rework cycles on unchanged logic.
#[allow(clippy::too_many_arguments)]
pub fn build_judgement_call_arbiter_prompt_with_prior_acceptances(
    owner: &str,
    repo: &str,
    pr_number: u64,
    base_sha: &str,
    head_sha: &str,
    pr_title: &str,
    prompt_packet_md: &str,
    threads: &[OpenReviewThread],
    prior_acceptances: &[PriorArbiterAcceptance],
) -> (String, String) {
    let prior_consistency_rule = if prior_acceptances.is_empty() {
        String::new()
    } else {
        "\n- Consistency with prior arbiter passes: Earlier arbiter passes on this PR already accepted \
and resolved the non-blocking trade-offs listed under `Previously Accepted Arbiter Decisions`. \
If an open cold-review thread raises the same non-blocking point on unchanged logic, keep \
`action = \"accept\"` unless a subsequent commit actually introduced a new regression or broke \
the cited invariant."
            .to_string()
    };
    let system_prompt = format!(
        "You are executing the stateless cold cross-model Judgement-Call Arbiter for \
{owner}/{repo} PR #{pr_number} (`{base_sha}`...`{head_sha}`). \
`{AUTOMATED_REVIEW_CHECK_NAME}` already passed with `0` blocking defects, leaving {} unresolved \
non-blocking `**[Judgement call]**` inline review thread(s) that block merge under \
`required_review_thread_resolution: true`. \
Inspect the clean-room checkout, `git diff --merge-base {base_sha} {head_sha}`, the ticket \
specification/acceptance criteria, and repository standards (`AGENTS.md`, `GLOSSARY.md`, \
`docs/adr/`, `.tsf.toml`). Before deciding thread dispositions, read and apply the staged \
engineering skills (`code-review`, `codebase-design`, `domain-modeling`). Do not commit or rely on dirty working-tree edits (this is a read-only turn). \
For EVERY open `thread_id` listed in the prompt, decide one action:\n\
- `accept`: The implementation satisfies the spec and standards and the trade-off is sound. \
Provide a concise, specific `reply` explaining the rationale; the orchestrator will reply and resolve the thread.\n\
- `rework`: The judgement call actually exposes a real spec violation, correctness or security bug, missing edge case, \
or weakened test guarantee that warrants automated rework. Remember that choosing `rework` invalidates all passing \
checks and re-runs the full build, test, adversarial, review, and CI pipeline — NEVER trigger `rework` solely for \
doc-comment wording, optional style/naming polish, or documenting already-spec-compliant behavior when you agree \
the implementation itself is sound; choose `accept` and note the trade-off in the thread reply instead. \
When `rework` is genuinely warranted, provide a clear `reply` and a concrete \
`rework_instruction` describing the exact fix required (specify targeted checks/tests to verify the fix; \
do NOT ask Rework to run the full multi-profile CI/ReleaseSafe test matrix inside the coding container, \
because clean-room `tsf/check` automatically runs the full matrix after push).\n\
- `escalate_human`: The thread raises a genuine product/API/policy ambiguity requiring human operator judgement. \
Provide a clear `reply` framing the decision; the orchestrator will tag the operator and leave the thread open.{prior_consistency_rule}\n\
Finish by calling `submit_proposal(JudgementCallDispositions)` covering EVERY listed `thread_id` \
with zero missing or unknown thread IDs.",
        threads.len(),
    );

    let mut user_prompt = String::new();
    let _ = writeln!(
        &mut user_prompt,
        "# Judgement-Call Arbitration — `{owner}/{repo}` PR #{pr_number}: {}\n",
        pr_title.trim()
    );
    let _ = writeln!(
        &mut user_prompt,
        "- **Base**: `{base_sha}`\n- **Head**: `{head_sha}`\n- **Diff Command**: `git diff --merge-base {base_sha} {head_sha}`\n"
    );
    let _ = writeln!(
        &mut user_prompt,
        "## Open `[Judgement call]` Threads ({})\n",
        threads.len()
    );

    for (idx, t) in threads.iter().enumerate() {
        let loc = match t.line {
            Some(line) => format!("{}:{line}", t.path),
            None => t.path.clone(),
        };
        let _ = writeln!(
            &mut user_prompt,
            "### {}. Thread `{}` (`{}` — @{})\n\n{}\n",
            idx + 1,
            t.thread_id,
            loc,
            t.author_login,
            t.body.trim(),
        );
    }

    if !prior_acceptances.is_empty() {
        const MAX_PRIOR_ACCEPTANCES_BYTES: usize = 4096;
        let mut prior_section = format!(
            "## Previously Accepted Arbiter Decisions on This PR ({})\n\n",
            prior_acceptances.len()
        );
        for (idx, p) in prior_acceptances.iter().enumerate() {
            let loc = match p.line {
                Some(line) => format!("{}:{line}", p.path),
                None => p.path.clone(),
            };
            let entry = format!(
                "{}. `{loc}` — **Prior thread**: {}\n   **Accepted rationale**: {}\n\n",
                idx + 1,
                truncate_utf8_bytes(p.thread_body.trim(), 280),
                truncate_utf8_bytes(p.arbiter_reply.trim(), 480),
            );
            if prior_section.len() + entry.len() > MAX_PRIOR_ACCEPTANCES_BYTES {
                prior_section.push_str("...[additional prior acceptances omitted for budget]\n\n");
                break;
            }
            prior_section.push_str(&entry);
        }
        user_prompt.push_str(&prior_section);
    }

    user_prompt.push_str("## Cold Review Context Packet\n\n");
    let remaining = MAX_PROMPT_PACKET_BYTES.saturating_sub(user_prompt.len());
    if prompt_packet_md.len() <= remaining {
        user_prompt.push_str(prompt_packet_md);
    } else if remaining > 32 {
        user_prompt.push_str(truncate_utf8_bytes(prompt_packet_md, remaining - 24));
        user_prompt.push_str("\n...[truncated]\n");
    }

    (system_prompt, user_prompt)
}

/// Overall routing disposition computed from validated per-thread arbiter dispositions (`#83`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JudgementCallOverallDisposition {
    /// Every open judgement-call thread was accepted and can be resolved cleanly.
    AllAccepted,
    /// At least one thread warrants automated rework before handoff/automerge.
    NeedsRework(Vec<ReviewFinding>),
    /// No thread requires rework, but at least one requires human operator decision (never auto-merge).
    NeedsHumanEscalation,
}

/// Validated, partitioned summary of an arbiter's [`JudgementCallDispositionsProposal`] (`#83`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgementCallArbiterSummary {
    pub summary: String,
    pub accepted: Vec<JudgementCallDisposition>,
    pub rework: Vec<JudgementCallDisposition>,
    pub escalated_human: Vec<JudgementCallDisposition>,
    pub overall: JudgementCallOverallDisposition,
}

/// Validate that `proposal` covers every expected open judgement-call `thread_id` exactly once
/// with zero unknown IDs (shared by `HostMcpBroker` in-turn validation and workflow evaluation).
pub fn validate_expected_judgement_thread_ids(
    expected_ids: &[String],
    proposal: &JudgementCallDispositionsProposal,
) -> Result<(), Vec<String>> {
    let expected: BTreeSet<&str> = expected_ids
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let mut seen = BTreeSet::new();
    let mut errors = Vec::new();

    for disp in &proposal.dispositions {
        let tid = disp.thread_id.trim();
        if tid.is_empty() {
            continue;
        }
        if !expected.contains(tid) {
            errors.push(format!(
                "unknown thread_id '{tid}' (expected one of: {})",
                expected.iter().copied().collect::<Vec<_>>().join(", ")
            ));
        } else if !seen.insert(tid) {
            errors.push(format!("duplicate disposition for thread_id '{tid}'"));
        }
    }

    let missing: Vec<&str> = expected
        .iter()
        .copied()
        .filter(|id| !seen.contains(id))
        .collect();
    if !missing.is_empty() {
        errors.push(format!(
            "missing disposition(s) for open judgement-call thread_id(s): {}",
            missing.join(", ")
        ));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validate and partition a [`JudgementCallDispositionsProposal`] against the exact open
/// judgement-call threads fetched from GitHub, computing the overall workflow disposition (`#83`).
pub fn evaluate_judgement_call_dispositions(
    threads: &[OpenReviewThread],
    proposal: &JudgementCallDispositionsProposal,
) -> Result<JudgementCallArbiterSummary, String> {
    if proposal.summary.trim().is_empty() {
        return Err("JudgementCallDispositions.summary must not be empty".into());
    }

    let mut thread_by_id: BTreeMap<&str, &OpenReviewThread> = BTreeMap::new();
    for t in threads {
        let tid = t.thread_id.trim();
        if !tid.is_empty() {
            thread_by_id.insert(tid, t);
        }
    }

    let expected_ids: Vec<String> = thread_by_id.keys().map(|k| (*k).to_string()).collect();
    if let Err(errs) = validate_expected_judgement_thread_ids(&expected_ids, proposal) {
        return Err(errs.join("; "));
    }

    let mut accepted = Vec::new();
    let mut rework = Vec::new();
    let mut escalated_human = Vec::new();
    let mut rework_findings = Vec::new();

    for disp in &proposal.dispositions {
        let tid = disp.thread_id.trim();
        if disp.reply.trim().is_empty() {
            return Err(format!("disposition for thread_id '{tid}' has empty reply"));
        }
        match disp.action {
            JudgementCallAction::Accept => accepted.push(disp.clone()),
            JudgementCallAction::Rework => {
                if let Some(thread) = thread_by_id.get(tid) {
                    let line = thread.line.unwrap_or(1).max(1);
                    let instruction = disp
                        .rework_instruction
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| disp.reply.trim());
                    rework_findings.push(ReviewFinding {
                        repo: String::new(),
                        path: thread.path.clone(),
                        start_line: line,
                        end_line: line,
                        message: format!(
                            "[Judgement-call arbiter rework on thread `{tid}`] {instruction}"
                        ),
                        suggestion: None,
                    });
                }
                rework.push(disp.clone());
            }
            JudgementCallAction::EscalateHuman => escalated_human.push(disp.clone()),
        }
    }

    let overall = if !rework.is_empty() {
        JudgementCallOverallDisposition::NeedsRework(rework_findings)
    } else if !escalated_human.is_empty() {
        JudgementCallOverallDisposition::NeedsHumanEscalation
    } else {
        JudgementCallOverallDisposition::AllAccepted
    };

    Ok(JudgementCallArbiterSummary {
        summary: proposal.summary.trim().to_string(),
        accepted,
        rework,
        escalated_human,
        overall,
    })
}

/// Exact verbatim operator instruction for the post-review `Simplify` pass (`#86`).
pub const SIMPLIFY_DIFF_VERBATIM_DIRECTIVE: &str = "Now do a pass through this diff and look for any simplification opportunities (result in net less code). We want to avoid overdefensive validations that are already asserted ahead of time or result in acceptable errors downstream. We want to avoid overly generalized functions or small one-time-use helpers. We want to avoid tests that are redundant or not valuable enough. There may be none. If so, just say so.";

/// Assemble the stateless `(system_prompt, user_prompt)` for the post-review
/// `AgentTaskRole::Simplify` pass (`#86`, `#87`).
#[allow(clippy::too_many_arguments)]
pub fn build_simplify_prompt(
    owner: &str,
    repo: &str,
    pr_number: u64,
    base_sha: &str,
    head_sha: &str,
    pr_title: &str,
    context_markdown: &str,
) -> (String, String) {
    let system_prompt = format!(
        "You are executing the stateless post-review Simplify pass for {owner}/{repo} PR #{pr_number} \
(`{base_sha}`...`{head_sha}`).\n\n\
{SIMPLIFY_DIFF_VERBATIM_DIRECTIVE}\n\n\
Before making any simplification decisions, read and apply the staged engineering skills \
(`codebase-design`, `tdd`, `domain-modeling`) along with repository standards (`AGENTS.md`, \
`GLOSSARY.md`, `docs/adr/`, `.tsf.toml`).\n\n\
Workflow & enforcement rules:\n\
1. Inspect the full PR diff with `git diff --merge-base {base_sha} {head_sha}`.\n\
2. If you identify concrete, behavior-preserving simplification opportunities, apply them, verify \
your edits with targeted tests, leave the working tree clean, and commit cleanly on top of \
`{head_sha}` (append-only; do NOT amend or rewrite `{head_sha}`).\n\
3. Strict net-less-code gate: when `changed` is `true`, `git diff --numstat {head_sha}..HEAD` MUST \
have strictly more deleted lines than added lines (`deletions > additions`). Do not touch forbidden \
paths (`.github/workflows/**`, `.agents/**`) or weaken `.tsf.toml`.\n\
4. Finish by calling `submit_proposal(SimplifyOutcome {{ changed, summary, changes_made }})`:\n\
   - If you committed net-less-code simplifications, set `changed: true`, provide a clear `summary`, \
and list the simplifications in `changes_made`.\n\
   - If no worthwhile net-less-code simplification exists, leave the working tree clean with `0` \
new commits ahead of `{head_sha}` and submit `changed: false`, `changes_made: []`, and a concise `summary`."
    );

    let mut user_prompt = String::new();
    let _ = writeln!(
        &mut user_prompt,
        "# Post-Review Simplify Pass — `{owner}/{repo}` PR #{pr_number}: {}\n",
        pr_title.trim()
    );
    let _ = writeln!(
        &mut user_prompt,
        "- **Base**: `{base_sha}`\n- **Head**: `{head_sha}`\n- **Diff Command**: `git diff --merge-base {base_sha} {head_sha}`\n"
    );
    let _ = writeln!(&mut user_prompt, "{SIMPLIFY_DIFF_VERBATIM_DIRECTIVE}\n");
    user_prompt.push_str("## Review Context Packet\n\n");
    let remaining = MAX_PROMPT_PACKET_BYTES.saturating_sub(user_prompt.len());
    if context_markdown.len() <= remaining {
        user_prompt.push_str(context_markdown);
    } else if remaining > 32 {
        user_prompt.push_str(truncate_utf8_bytes(context_markdown, remaining - 24));
        user_prompt.push_str("\n...[truncated]\n");
    }

    (system_prompt, user_prompt)
}
