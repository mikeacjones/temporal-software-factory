//! Pure, deterministic policy helpers for the cross-family cold `Automated review` Brake
//! (`tsf/automated-review`) and standalone `pr-review` Work items (Spec §1.5, §2.1 #3, ADR-0006):
//! - compile-time cold prompt packet assembly (physically excluding agent PR prose,
//!   `<project>/discoveries`, `<project>/ci-health`, `prior_attempts`, and prior review rounds),
//! - explicit `.tsf.toml` diff highlight callouts,
//! - `(pr_number, head_sha)` review idempotency keys,
//! - coding model family inference for `RoutingTier::CrossFamilyBrake`, and
//! - `blocking` vs non-blocking `judgement_call` Check Run conclusion & inline `COMMENT`
//!   review thread formatting.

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
use crate::mcp::{ReviewFinding, ReviewVerdictProposal};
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
        if lower.contains("gemini") {
            return ModelFamily::Gemini;
        }
    }

    match harness {
        Some(HarnessKind::Claude) => ModelFamily::Claude,
        // Default Gemini-first coding tier (and standalone human PRs) route cold review
        // to `Claude` `opus`/`fable` -> `Agy` `claude-opus-5-5-high`.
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
