//! Pure, deterministic policy helpers for the `Implement` Task:
//! - `<= 32 KiB` prompt packet builder (stripping bot pinned status comments and capping
//!   active `<project>/discoveries` at `<= 20` entries / `<= 8 KiB`),
//! - `tsf/issue-<n>-<slug>` delivery branch naming,
//! - silent Draft PR Markdown rendering (`<!-- tsf-workitem: issue/<n> -->`, `Closes #<n>`,
//!   `tsf-artifact://` link rewriting),
//! - `(prompt_rev, issue_body_sha256)` `NeedsClarification` markers & rendering, and
//! - `<= 24h` `QuotaExhausted` timer evaluation (Spec §1.5, §2.1 #1, §2.4).

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::contract::{
    VerificationContract, render_contract_prompt_section, resolve_workitem_verification_contract,
};
use crate::evidence::{EvidenceBlackboardInput, render_evidence_blackboard_for_role};
use crate::mcp::{AgentTaskRole, CodeChangeProposal, NeedsClarificationProposal};
use crate::truncate_utf8_bytes;
use crate::triage::sha256_hex;
use crate::workitem::DEFAULT_OPERATOR_LOGIN;

/// Hard UTF-8 byte ceiling for `/run/context/workitem.md` (`32 KiB`, Spec §2.1 #1).
pub const MAX_PROMPT_PACKET_BYTES: usize = 32 * 1024;

/// Hard UTF-8 byte ceiling for the active `<project>/discoveries` section (`8 KiB`, Spec §1.5).
pub const MAX_DISCOVERIES_BYTES: usize = 8 * 1024;

/// Hard entry count ceiling for active `<project>/discoveries` injected into a prompt (`20`).
pub const MAX_DISCOVERIES_COUNT: usize = 20;

/// Maximum ASCII kebab-case slug length appended to `tsf/issue-<n>-<slug>`.
pub const MAX_BRANCH_SLUG_LEN: usize = 48;

/// Prefix of the hidden HTML marker identifying TSF's single pinned status comment.
pub const PINNED_STATUS_COMMENT_PREFIX: &str = "<!-- tsf-status-comment";

/// Prefix of the hidden HTML marker stamping `NeedsClarification` comments.
pub const CLARIFICATION_MARKER_PREFIX: &str = "<!-- tsf-clarification:";

/// Compute the deterministic lowercase hex SHA-256 digest of a ticket body.
pub fn compute_issue_body_sha256(body: &str) -> String {
    sha256_hex(body.as_bytes())
}

/// Return `true` if a comment body is a factory pinned status comment that must be stripped
/// from agent prompt packets (Spec §2.1 #1).
pub fn is_bot_status_comment(body: &str) -> bool {
    body.contains(PINNED_STATUS_COMMENT_PREFIX)
}

/// One comment fetched from the Ticket tracker for prompt packet assembly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptCommentInput {
    pub id: u64,
    pub author: String,
    #[serde(default)]
    pub is_bot: bool,
    pub body: String,
}

/// One active `<project>/discoveries` row fetched from `RunsLedger`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptDiscoveryInput {
    pub kind: String,
    pub repo: String,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub symbol: Option<String>,
    pub summary: String,
}

/// One deterministic repository `[[checks]]` step from `.tsf.toml` surfaced in the
/// `Implement` prompt packet so the agent knows what clean-room `tsf/check` runs automatically
/// right after `Implement` (`#67`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptCheckInput {
    pub name: String,
    pub cmd: String,
}

/// Render the `[[checks]]`-aware time-budget guidance section included in `Implement` prompt
/// packets so agents run targeted unit/contract tests (`-Dtest-filter`, single-crate tests, `fmt`,
/// `lint`) instead of burning their 25-minute timeout on redundant full multi-mode test suites
/// already executed automatically by clean-room `tsf/check` (`#67`).
pub fn render_implement_time_budget_section(repo_checks: &[PromptCheckInput]) -> String {
    let mut out = String::new();
    out.push_str("## Verification & Time-Budget Guidance (`tsf/check`)\n\n");
    out.push_str(
        "You are operating under a strict wall-clock budget (~25 minutes). Clean-room `tsf/check` \
         automatically runs the repository's full `[[checks]]` matrix (and any `VerificationContract` \
         checks) immediately after you commit and call `mcp__tsf__submit_proposal`.\n",
    );
    if !repo_checks.is_empty() {
        out.push_str("\n`tsf/check` will automatically run these `[[checks]]` commands:\n");
        for check in repo_checks {
            let _ = writeln!(&mut out, "- `{}`: `{}`", check.name.trim(), check.cmd.trim());
        }
    }
    out.push_str(
        "\nInside `Implement`, run only fast **targeted** verification covering your change \
         (for example `-Dtest-filter`, single-crate/single-test invocations, `fmt`, and `lint`) \
         rather than burning your timeout on redundant full multi-mode test suites (such as full \
         Debug + full ReleaseSafe runs) that `tsf/check` already executes. Once targeted tests \
         and formatting/lint checks pass, commit your changes and call `mcp__tsf__submit_proposal` \
         promptly.\n\n",
    );
    out
}

/// Input to [`build_implement_prompt_packet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptPacketInput {
    pub owner: String,
    pub repo: String,
    pub issue_number: u64,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub comments: Vec<PromptCommentInput>,
    #[serde(default)]
    pub discoveries: Vec<PromptDiscoveryInput>,
}

/// Bounded `/run/context/workitem.md` prompt packet built for `Implement`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptPacket {
    pub markdown: String,
    pub issue_body_sha256: String,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
    pub included_comments: usize,
    pub stripped_bot_comments: usize,
    pub included_discoveries: usize,
    pub discoveries_bytes: usize,
}

/// Build a deterministic `<= 32 KiB` prompt packet containing:
/// - Ticket title and body (`issue_body_sha256` computed over raw `input.body`),
/// - `[[checks]]`-aware `tsf/check` time-budget guidance (`#67`),
/// - Human clarifications (with bot pinned status comments stripped), and
/// - Active `<project>/discoveries` capped at `<= 20` entries and `<= 8 KiB`.
pub fn build_implement_prompt_packet(input: &PromptPacketInput) -> PromptPacket {
    build_implement_prompt_packet_with_checks(input, &[])
}

/// Build a deterministic `<= 32 KiB` `Implement` prompt packet enriched with the repository's
/// `.tsf.toml` `[[checks]]` commands so the coding agent avoids duplicating full multi-mode test
/// suites that clean-room `tsf/check` runs automatically (`#67`).
pub fn build_implement_prompt_packet_with_checks(
    input: &PromptPacketInput,
    repo_checks: &[PromptCheckInput],
) -> PromptPacket {
    let issue_body_sha256 = compute_issue_body_sha256(&input.body);
    let parsed_contract = resolve_workitem_verification_contract(
        &input.body,
        &input.comments,
        DEFAULT_OPERATOR_LOGIN,
    )
    .ok()
    .flatten();
    let contract_sha256 = parsed_contract.as_ref().map(|p| p.contract_sha256.clone());
    let verification_contract = parsed_contract.map(|p| p.contract);

    // 1. Format active discoveries bounded strictly to <= 20 entries and <= 8 KiB via the role-gated blackboard renderer.
    let rendered_blackboard = render_evidence_blackboard_for_role(
        AgentTaskRole::Implement,
        &EvidenceBlackboardInput {
            discoveries: input.discoveries.clone(),
            ci_health: Vec::new(),
        },
    );
    let discoveries_section = rendered_blackboard.markdown;
    let included_discoveries = rendered_blackboard.included_discoveries;
    let discoveries_bytes = rendered_blackboard.discoveries_bytes;

    // 2. Partition human comments vs bot pinned status comments.
    let mut stripped_bot_comments = 0usize;
    let mut human_comments: Vec<&PromptCommentInput> = Vec::new();
    for comment in &input.comments {
        if is_bot_status_comment(&comment.body) {
            stripped_bot_comments += 1;
        } else if !comment.body.trim().is_empty() {
            human_comments.push(comment);
        }
    }

    // 3. Assemble header + ticket body + human comments + discoveries within <= 32 KiB.
    let mut header = String::new();
    let _ = writeln!(
        &mut header,
        "# Ticket #{}: {}\n",
        input.issue_number,
        input.title.trim()
    );
    let _ = writeln!(&mut header, "- **Repository**: `{}/{}`", input.owner, input.repo);
    if let (Some(contract), Some(c_sha)) = (&verification_contract, &contract_sha256) {
        let _ = writeln!(&mut header, "- **Issue Body SHA-256**: `{issue_body_sha256}`");
        let _ = writeln!(&mut header, "- **Verification Contract SHA-256**: `{c_sha}`\n");
        header.push_str(&render_contract_prompt_section(contract, c_sha));
    } else {
        let _ = writeln!(&mut header, "- **Issue Body SHA-256**: `{issue_body_sha256}`\n");
    }
    header.push_str(&render_implement_time_budget_section(repo_checks));
    header.push_str("## Ticket Specification\n\n");

    let mut comments_section = String::new();
    let mut included_comments = 0usize;
    if !human_comments.is_empty() {
        comments_section.push_str("\n## Clarifications & Comments\n\n");
        for c in &human_comments {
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

    let trailer = if discoveries_section.is_empty() {
        String::new()
    } else {
        format!("\n{discoveries_section}")
    };

    // Reserve budget for header, comments, and discoveries so human clarifications and
    // bounded discoveries are preserved even on large ticket bodies; if comments themselves
    // exceed remaining budget, truncate comments safely at UTF-8 boundaries too.
    let mut markdown = String::new();
    let fixed_reserve = header.len() + trailer.len();
    let remaining_for_body_and_comments = MAX_PROMPT_PACKET_BYTES.saturating_sub(fixed_reserve);

    let body_trimmed = input.body.trim();
    if body_trimmed.len() + comments_section.len() <= remaining_for_body_and_comments {
        markdown.push_str(&header);
        markdown.push_str(body_trimmed);
        markdown.push('\n');
        markdown.push_str(&comments_section);
        markdown.push_str(&trailer);
    } else {
        markdown.push_str(&header);
        // Reserve up to half of remaining budget (capped at comments_section.len()) for comments.
        let comments_budget = comments_section
            .len()
            .min(remaining_for_body_and_comments / 2);
        let body_budget = remaining_for_body_and_comments
            .saturating_sub(comments_budget)
            .saturating_sub(32);
        if body_trimmed.len() > body_budget {
            let truncated = truncate_utf8_bytes(body_trimmed, body_budget);
            markdown.push_str(truncated);
            markdown.push_str("\n...[truncated]\n");
        } else {
            markdown.push_str(body_trimmed);
            markdown.push('\n');
        }

        if comments_section.len() > comments_budget {
            let truncated = truncate_utf8_bytes(&comments_section, comments_budget.saturating_sub(16));
            markdown.push_str(truncated);
            markdown.push_str("\n...[truncated]\n");
        } else {
            markdown.push_str(&comments_section);
        }

        markdown.push_str(&trailer);
    }

    // Final hard safety clamp at exact <= 32 KiB UTF-8 boundary.
    if markdown.len() > MAX_PROMPT_PACKET_BYTES {
        let clamped = truncate_utf8_bytes(&markdown, MAX_PROMPT_PACKET_BYTES).to_string();
        markdown = clamped;
    }

    PromptPacket {
        markdown,
        issue_body_sha256,
        contract_sha256,
        verification_contract,
        included_comments,
        stripped_bot_comments,
        included_discoveries,
        discoveries_bytes,
    }
}

/// Strip leading bracketed parent/ticket tracking tags like `[#51] ` so prefixless delivery
/// branches stay strictly descriptive of what the branch does.
fn strip_leading_ticket_tag(title: &str) -> &str {
    let mut rest = title.trim();
    loop {
        if let Some(after_open) = rest.strip_prefix("[#")
            && let Some(close_idx) = after_open.find(']')
            && close_idx > 0
            && after_open[..close_idx]
                .bytes()
                .all(|b| b.is_ascii_digit())
        {
            rest = after_open[close_idx + 1..].trim_start();
            continue;
        }
        break;
    }
    rest
}

/// Format a deterministic factory delivery branch name.
///
/// - When `branch_prefix` is empty (`""`, the default), emits a strictly descriptive kebab-case
///   branch name (`<slug>`) named for what it does — with no `tsf/` or `issue-<n>-` prefix,
///   clean word-boundary truncation, and reserved default-branch collision protection.
/// - When `branch_prefix` is explicitly non-empty (e.g. `"tsf/"`), emits
///   `<prefix>/issue-<n>-<slug>` for backwards compatibility with repos explicitly opting into a
///   branch prefix.
pub fn build_delivery_branch_name(
    issue_number: u64,
    issue_title: &str,
    branch_prefix: &str,
) -> String {
    let prefix = branch_prefix.trim().trim_end_matches('/');
    let effective_title = if prefix.is_empty() {
        strip_leading_ticket_tag(issue_title)
    } else {
        issue_title
    };

    let mut raw_slug = String::new();
    let mut prev_dash = false;
    for ch in effective_title.chars() {
        if ch.is_ascii_alphanumeric() {
            raw_slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !raw_slug.is_empty() && !prev_dash {
            raw_slug.push('-');
            prev_dash = true;
        }
    }
    let raw_slug = raw_slug.trim_matches('-');

    let slug = if raw_slug.len() <= MAX_BRANCH_SLUG_LEN {
        raw_slug
    } else {
        let cut = &raw_slug[..MAX_BRANCH_SLUG_LEN];
        let next_is_dash = raw_slug.as_bytes().get(MAX_BRANCH_SLUG_LEN) == Some(&b'-');
        if next_is_dash {
            cut.trim_end_matches('-')
        } else if let Some(last_dash) = cut.rfind('-')
            && last_dash >= MAX_BRANCH_SLUG_LEN / 2
        {
            cut[..last_dash].trim_end_matches('-')
        } else {
            cut.trim_end_matches('-')
        }
    };

    if prefix.is_empty() {
        if slug.is_empty() {
            return format!("change-{issue_number}");
        }
        if matches!(slug, "main" | "master" | "head" | "develop" | "trunk") {
            return format!("{slug}-{issue_number}");
        }
        slug.to_string()
    } else {
        let slug = if slug.is_empty() { "task" } else { slug };
        format!("{prefix}/issue-{issue_number}-{slug}")
    }
}

/// Rewrite all `tsf-artifact://<id>` occurrences in `text` using `rewrites`.
pub fn rewrite_tsf_artifact_links(text: &str, rewrites: &BTreeMap<String, String>) -> String {
    let mut out = text.to_string();
    for (artifact_id, url) in rewrites {
        let needle = format!("tsf-artifact://{artifact_id}");
        out = out.replace(&needle, url);
    }
    out
}

/// Render the structured silent Draft PR body embedding `<!-- tsf-workitem: issue/<n> -->`,
/// `Closes #<n>`, and `## Summary`, `## Evidence`, and `## Merge Danger` sections (Spec §2.1 #1).
pub fn render_draft_pr_body(
    issue_number: u64,
    proposal: &CodeChangeProposal,
    artifact_url_rewrites: &BTreeMap<String, String>,
) -> String {
    render_coordinated_draft_pr_body(
        issue_number,
        "",
        "",
        proposal,
        artifact_url_rewrites,
        &[],
    )
}

/// Render a Draft PR description that emits `Closes #<n>` strictly when `same_provider_and_repo`
/// is `true` (same provider AND same repository slug), and otherwise emits a canonical non-closing
/// `Tracks ...` reference so hybrid or cross-repo PRs NEVER close unrelated issues on the working
/// Git host (`P4H` P1-7, ADR-0020).
pub fn render_draft_pr_body_for_tracker(
    issue_number: u64,
    same_provider_and_repo: bool,
    tracker_repo: &str,
    tracker_web_url: Option<&str>,
    proposal: &CodeChangeProposal,
    artifact_url_rewrites: &BTreeMap<String, String>,
    sibling_prs: &[(String, u64, String)],
) -> String {
    let summary = rewrite_tsf_artifact_links(proposal.summary_md.trim(), artifact_url_rewrites);
    let evidence = rewrite_tsf_artifact_links(proposal.evidence_md.trim(), artifact_url_rewrites);
    let merge_danger =
        rewrite_tsf_artifact_links(proposal.merge_danger_md.trim(), artifact_url_rewrites);

    let issue_link_line = if same_provider_and_repo {
        format!("Closes #{issue_number}")
    } else if let Some(url) = tracker_web_url.map(str::trim).filter(|s| !s.is_empty()) {
        format!("Tracks [{tracker_repo}#{issue_number}]({url})")
    } else {
        format!("Tracks {tracker_repo}#{issue_number}")
    };

    let mut sibling_section = String::new();
    if !sibling_prs.is_empty() {
        sibling_section.push_str("\n## Coordinated Pull Requests\n\n");
        for (repo_slug, pr_num, pr_url) in sibling_prs {
            if pr_url.trim().is_empty() {
                let _ = writeln!(&mut sibling_section, "- `{repo_slug}` PR #{pr_num}");
            } else {
                let _ = writeln!(
                    &mut sibling_section,
                    "- [`{repo_slug}` #{pr_num}]({})",
                    pr_url.trim()
                );
            }
        }
    }

    format!(
        "<!-- tsf-workitem: issue/{issue_number} -->\n{issue_link_line}\n\n## Summary\n\n{summary}\n\n## Evidence\n\n{evidence}\n\n## Merge Danger\n\n{merge_danger}\n{sibling_section}"
    )
}

/// Render a structured silent Draft PR body for a `1..N` working-repository Project (`#34` AC 3):
/// - Embeds `<!-- tsf-workitem: issue/<n> -->` on all coordinated PRs so webhook events route to
///   `workitem/<owner>/<primary>/issue/<n>`.
/// - Uses `Closes #<n>` on the `primary` repository PR and `Part of <primary_owner>/<primary_repo>#<n>`
///   on `companion_working` repository PRs.
/// - Rewrites `tsf-artifact://<id>` inline screenshot URLs for the target repository's
///   `_tsf-artifacts/pr-<m>` branch.
/// - Cross-links sibling working PRs (`(full_repo, pr_number, pr_url)`) when `>= 2` repositories
///   were modified in the coordinated change.
pub fn render_coordinated_draft_pr_body(
    issue_number: u64,
    primary_full_repo: &str,
    target_full_repo: &str,
    proposal: &CodeChangeProposal,
    artifact_url_rewrites: &BTreeMap<String, String>,
    sibling_prs: &[(String, u64, String)],
) -> String {
    let summary = rewrite_tsf_artifact_links(proposal.summary_md.trim(), artifact_url_rewrites);
    let evidence = rewrite_tsf_artifact_links(proposal.evidence_md.trim(), artifact_url_rewrites);
    let merge_danger =
        rewrite_tsf_artifact_links(proposal.merge_danger_md.trim(), artifact_url_rewrites);

    let is_companion = !primary_full_repo.is_empty()
        && !target_full_repo.is_empty()
        && !primary_full_repo.eq_ignore_ascii_case(target_full_repo);

    let issue_link_line = if is_companion {
        format!("Part of {primary_full_repo}#{issue_number}")
    } else {
        format!("Closes #{issue_number}")
    };

    let mut sibling_section = String::new();
    if !sibling_prs.is_empty() {
        sibling_section.push_str("\n## Coordinated Pull Requests\n\n");
        for (repo_slug, pr_num, pr_url) in sibling_prs {
            if pr_url.trim().is_empty() {
                let _ = writeln!(&mut sibling_section, "- `{repo_slug}` PR #{pr_num}");
            } else {
                let _ = writeln!(
                    &mut sibling_section,
                    "- [`{repo_slug}` #{pr_num}]({})",
                    pr_url.trim()
                );
            }
        }
    }

    format!(
        "<!-- tsf-workitem: issue/{issue_number} -->\n{issue_link_line}\n\n## Summary\n\n{summary}\n\n## Evidence\n\n{evidence}\n\n## Merge Danger\n\n{merge_danger}\n{sibling_section}"
    )
}

const STANDALONE_PR_EVIDENCE_START: &str = "<!-- tsf-pr-rework-evidence:start -->";
const STANDALONE_PR_EVIDENCE_END: &str = "<!-- tsf-pr-rework-evidence:end -->";

/// Append or refresh inline `Rework` evidence/screenshots on a standalone human PR (`pr-review`)
/// while preserving the human-authored PR body verbatim and NEVER injecting `Closes #<pr>` or
/// `<!-- tsf-workitem: issue/... -->` markers.
pub fn append_standalone_pr_screenshots_body(
    existing_pr_body: &str,
    proposal: &CodeChangeProposal,
    artifact_url_rewrites: &BTreeMap<String, String>,
) -> String {
    let base_body = if let Some(start) = existing_pr_body.find(STANDALONE_PR_EVIDENCE_START) {
        if let Some(end_rel) = existing_pr_body[start..].find(STANDALONE_PR_EVIDENCE_END) {
            let after_end = start + end_rel + STANDALONE_PR_EVIDENCE_END.len();
            format!(
                "{}{}",
                existing_pr_body[..start].trim_end(),
                existing_pr_body[after_end..].trim_end()
            )
        } else {
            existing_pr_body[..start].trim_end().to_string()
        }
    } else {
        existing_pr_body.trim_end().to_string()
    };

    let evidence = rewrite_tsf_artifact_links(proposal.evidence_md.trim(), artifact_url_rewrites);
    if base_body.is_empty() {
        format!(
            "{STANDALONE_PR_EVIDENCE_START}\n## Rework Evidence\n\n{evidence}\n{STANDALONE_PR_EVIDENCE_END}"
        )
    } else {
        format!(
            "{base_body}\n\n{STANDALONE_PR_EVIDENCE_START}\n## Rework Evidence\n\n{evidence}\n{STANDALONE_PR_EVIDENCE_END}"
        )
    }
}

/// Build the hidden HTML marker stamping a `NeedsClarification` escalation comment with
/// `(prompt_rev, issue_body_sha256)`.
pub fn clarification_marker(prompt_rev: u32, issue_body_sha256: &str) -> String {
    format!("<!-- tsf-clarification: prompt_rev={prompt_rev} issue_body_sha256={issue_body_sha256} -->")
}

/// Parse `<!-- tsf-clarification: prompt_rev=<rev> issue_body_sha256=<sha> -->` from text.
pub fn parse_clarification_marker(text: &str) -> Option<(u32, String)> {
    let start = text.find(CLARIFICATION_MARKER_PREFIX)?;
    let after = &text[start + CLARIFICATION_MARKER_PREFIX.len()..];
    let end = after.find("-->")?;
    let inner = after[..end].trim();

    let mut prompt_rev: Option<u32> = None;
    let mut body_sha: Option<String> = None;
    for token in inner.split_whitespace() {
        if let Some(val) = token.strip_prefix("prompt_rev=") {
            prompt_rev = val.parse::<u32>().ok();
        } else if let Some(val) = token.strip_prefix("issue_body_sha256=")
            && !val.is_empty()
        {
            body_sha = Some(val.to_string());
        }
    }

    match (prompt_rev, body_sha) {
        (Some(rev), Some(sha)) => Some((rev, sha)),
        _ => None,
    }
}

/// Render a loud `@operator` `NeedsClarification` comment stamped with `(prompt_rev, issue_body_sha256)`
/// and numbered options (Spec §2.1 #1, §2.4).
pub fn render_clarification_comment(
    operator_login: &str,
    prompt_rev: u32,
    issue_body_sha256: &str,
    proposal: &NeedsClarificationProposal,
) -> String {
    let marker = clarification_marker(prompt_rev, issue_body_sha256);
    let mut out = String::new();
    let _ = writeln!(&mut out, "{marker}\n");
    let _ = writeln!(
        &mut out,
        "@{operator_login} Clarification needed before `Implement` can proceed (revision `{prompt_rev}`):\n"
    );
    let _ = writeln!(&mut out, "{}", proposal.question_md.trim());
    if !proposal.options.is_empty() {
        out.push_str("\n### Options\n\n");
        for (idx, option) in proposal.options.iter().enumerate() {
            let _ = writeln!(&mut out, "{}. {}", idx + 1, option.trim());
        }
    }
    out.push_str("\nReply on this issue or update the issue description to resume automatically.\n");
    out
}

/// Policy decision for `QuotaExhausted` (Spec §2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaPauseDecision {
    SleepUntil { wait_ms: u64, resume_at_ms: u64 },
    EscalateNeedsHuman { reason: String },
}

/// Evaluate whether `QuotaExhausted` should sleep on a zero-slot Temporal timer under
/// `tsf:paused-quota` (`<= max_quota_wait_ms`, `24h` in production) or escalate `needs-human`.
pub fn evaluate_quota_pause(
    now_ms: u64,
    resets_at_ms: Option<u64>,
    max_quota_wait_ms: u64,
) -> QuotaPauseDecision {
    let Some(resume_at_ms) = resets_at_ms else {
        return QuotaPauseDecision::EscalateNeedsHuman {
            reason: "quota exhausted without a known reset timestamp".into(),
        };
    };

    let wait_ms = resume_at_ms.saturating_sub(now_ms);
    if wait_ms <= max_quota_wait_ms {
        QuotaPauseDecision::SleepUntil {
            wait_ms,
            resume_at_ms,
        }
    } else {
        QuotaPauseDecision::EscalateNeedsHuman {
            reason: format!(
                "quota reset window ({wait_ms}ms) exceeds {max_quota_wait_ms}ms ceiling"
            ),
        }
    }
}
