//! Pure, deterministic project-level agent prompt rules (`[prompts]`, ADR-0030).
//!
//! Strictly zero-I/O (`BTreeMap`/`BTreeSet` only, ADR-0010). Renders human-owned project
//! engineering rules from trusted `tsf.toml` + host-owned/base-pinned rule files into:
//! 1. A complete read-only Markdown document staged at `{guest_run_dir}/context/project-rules.md`, and
//! 2. A role-tailored, byte-bounded system-prompt section injected once at the central
//!    `execute_inside_container` choke point so every `AgentTaskRole` and CLI harness
//!    (Claude, Codex, Agy) receives and enforces them uniformly.

use std::fmt::Write as _;

use crate::config::{PromptsConfig, RuleSeverity};
use crate::mcp::AgentTaskRole;
use crate::truncate_utf8_bytes;

/// Maximum UTF-8 byte budget for inline project rules injected into `effective_system_prompt`
/// (`16 KiB`), keeping `agy`'s `SessionStart` hook safely below Linux's `128 KiB` `MAX_ARG_STRLEN`
/// while still surfacing all concise inline rules verbatim.
pub const MAX_INLINE_PROJECT_RULES_BYTES: usize = 16 * 1024;

/// Maximum UTF-8 byte size for a single loaded rule file (`64 KiB`).
pub const MAX_PROJECT_RULE_FILE_BYTES: usize = 64 * 1024;

/// Supported group aliases in `applies_to` alongside exact `AgentTaskRole::as_str()` names.
pub const PROJECT_RULE_GROUP_ALIASES: &[&str] = &[
    "all",
    "coding",
    "review",
    "planning",
    "maintenance",
];

/// Return `true` when `id` is a valid lowercase rule slug (`^[a-z0-9][a-z0-9_-]{0,63}$`).
pub fn is_valid_rule_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// Return `true` when `path` is a safe repository-relative / host-config-relative path
/// (no leading `/`, no `..` or `.` segments, no `\`, no control characters, no empty segments).
pub fn is_valid_rule_file_path(path: &str) -> bool {
    if path.is_empty() || path.len() > 256 || path.trim() != path {
        return false;
    }
    if path.starts_with('/') || path.contains('\\') || path.chars().any(|c| c.is_control()) {
        return false;
    }
    let mut segment_count = 0usize;
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        segment_count += 1;
    }
    segment_count > 0
}

/// Return `true` when `target` is `"all"`, a supported group alias, or a valid
/// `AgentTaskRole` `snake_case` name.
pub fn is_valid_rule_target(target: &str) -> bool {
    let trimmed = target.trim();
    PROJECT_RULE_GROUP_ALIASES.contains(&trimmed) || AgentTaskRole::parse(trimmed).is_some()
}

/// Return `true` when `role` matches at least one selector in `targets` (an empty slice
/// defaults to matching every role).
pub fn role_matches_targets(role: AgentTaskRole, targets: &[String]) -> bool {
    if targets.is_empty() {
        return true;
    }
    targets.iter().any(|raw| match raw.trim() {
        "all" => true,
        "coding" => matches!(
            role,
            AgentTaskRole::Implement
                | AgentTaskRole::Rework
                | AgentTaskRole::Simplify
                | AgentTaskRole::Optimize
                | AgentTaskRole::Ratchet
                | AgentTaskRole::Retro
                | AgentTaskRole::PublicRelease
                | AgentTaskRole::ReleasePrep
        ),
        "review" => matches!(
            role,
            AgentTaskRole::AutomatedReview
                | AgentTaskRole::JudgementCallArbiter
                | AgentTaskRole::AdversarialVerify
                | AgentTaskRole::DecisionArbiter
                | AgentTaskRole::DesignStepBack
        ),
        "planning" => matches!(
            role,
            AgentTaskRole::Explore
                | AgentTaskRole::Wayfinder
                | AgentTaskRole::Decompose
                | AgentTaskRole::DecisionArbiter
                | AgentTaskRole::DesignStepBack
        ),
        "maintenance" => matches!(
            role,
            AgentTaskRole::Scout
                | AgentTaskRole::Retro
                | AgentTaskRole::Ratchet
                | AgentTaskRole::UpstreamAssess
                | AgentTaskRole::ReleaseSteward
                | AgentTaskRole::PublicRelease
                | AgentTaskRole::ReleasePrep
        ),
        other => AgentTaskRole::parse(other) == Some(role),
    })
}

/// Role-tailored enforcement preamble injected at the top of the project-rules section.
pub fn role_enforcement_directive(role: AgentTaskRole) -> &'static str {
    match role {
        AgentTaskRole::AutomatedReview | AgentTaskRole::JudgementCallArbiter => {
            "**Reviewer Enforcement Mandate**: Treat every `[HARD]` rule below as a mandatory \
             blocking standard equivalent to a specification violation. Any PR diff that violates \
             a `[HARD]` rule MUST be flagged as a `blocking` defect in `ReviewVerdict` (or \
             `rework` in `JudgementCallDispositions`), citing the rule ID (e.g. `[rule:<id>]`). \
             Never downgrade a `[HARD]` rule violation to an optional style nit or accept it as \
             a non-blocking trade-off."
        }
        AgentTaskRole::AdversarialVerify => {
            "**Adversarial Verification Mandate**: Actively probe and falsify compliance with \
             every `[HARD]` rule below alongside `VerificationContract.behavioral_criteria`. If \
             the candidate implementation violates an API, architectural, capability, or naming \
             invariant declared `[HARD]` below, fail verification with `counterexample_found` \
             citing the violated rule ID (e.g. `[rule:<id>]`)."
        }
        AgentTaskRole::Decompose
        | AgentTaskRole::Wayfinder
        | AgentTaskRole::Explore
        | AgentTaskRole::DecisionArbiter => {
            "**Planning & Architecture Mandate**: Every map, specification, decision proposal, \
             challenger objection, and `DecomposePlan` `ChildSpec` (including \
             `VerificationContract` target filepaths, public interfaces, and \
             `behavioral_criteria`) MUST strictly comply with every `[HARD]` rule below. Reject \
             or revise any design that conflicts with a `[HARD]` project rule."
        }
        AgentTaskRole::DesignStepBack => {
            "**Design Step-Back Mandate**: Audit the PR's module boundaries, public seams, and \
             file sizes against every `[HARD]` rule below. If rework churn stems from violating \
             a `[HARD]` architectural or module-size rule, issue `structural_pivot` (with \
             concrete `rip_out_targets`) or `re_slice_ticket` citing `[rule:<id>]` — NEVER \
             `defer_as_follow_up` a `[HARD]` rule violation."
        }
        _ => {
            "**Implementation & Execution Mandate**: Strictly obey every `[HARD]` rule below \
             when designing, writing, refactoring, simplifying, or assessing code and tickets. \
             Never introduce code, public APIs, or proposals that violate a `[HARD]` rule."
        }
    }
}

/// One resolved external rule file loaded from a trusted host config dir or `base_sha` mirror.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedProjectRuleFile {
    pub path: String,
    pub origin_label: String,
    pub severity: RuleSeverity,
    pub content: String,
}

/// Deterministic dual-surface rendering output for a single agent Run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedProjectRules {
    /// Complete, untruncated Markdown document streamed to `{guest_run_dir}/context/project-rules.md`.
    pub staged_markdown: String,
    /// Bounded Markdown section appended directly to `effective_system_prompt`.
    pub system_prompt_section: String,
    pub inline_rule_count: usize,
    pub file_count: usize,
    pub truncated_for_inline: bool,
}

fn severity_tag(severity: RuleSeverity) -> &'static str {
    match severity {
        RuleSeverity::Hard => "HARD",
        RuleSeverity::Advisory => "ADVISORY",
    }
}

/// Render all matching project rules and loaded rule files for `role`.
///
/// Returns `None` when no `global_rules`, matching `rules`, or `loaded_files` apply to `role`.
pub fn render_project_rules_for_role(
    role: AgentTaskRole,
    prompts: &PromptsConfig,
    loaded_files: &[LoadedProjectRuleFile],
    guest_rules_path: &str,
) -> Option<RenderedProjectRules> {
    let mut inline_blocks: Vec<String> = Vec::new();
    for (idx, raw) in prompts.global_rules.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rule_id = format!("global-{}", idx + 1);
        inline_blocks.push(format!("### [HARD] [rule:{rule_id}]\n{trimmed}\n"));
    }
    for rule in &prompts.rules {
        if !role_matches_targets(role, &rule.applies_to) {
            continue;
        }
        let sev = severity_tag(rule.severity);
        let heading = match rule.title.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
            Some(title) => format!("### [{sev}] [rule:{}] — {title}", rule.id),
            None => format!("### [{sev}] [rule:{}]", rule.id),
        };
        inline_blocks.push(format!("{heading}\n{}\n", rule.text.trim()));
    }

    let mut file_blocks: Vec<String> = Vec::new();
    for file in loaded_files {
        let trimmed = file.content.trim();
        if trimmed.is_empty() {
            continue;
        }
        let sev = severity_tag(file.severity);
        file_blocks.push(format!(
            "### [{sev}] Rule File `{}` ({})\n{trimmed}\n",
            file.path, file.origin_label
        ));
    }

    if inline_blocks.is_empty() && file_blocks.is_empty() {
        return None;
    }

    let directive = role_enforcement_directive(role);

    // 1. Complete, untruncated staged Markdown document (`/run/context/project-rules.md`).
    let mut staged = String::new();
    let _ = writeln!(
        &mut staged,
        "# Project-Level Engineering Rules (Host-Owned Constitution)\n"
    );
    let _ = writeln!(&mut staged, "- **Role**: `{}`", role.as_str());
    let _ = writeln!(
        &mut staged,
        "- **Active rules**: {} inline rule(s), {} rule file(s)\n",
        inline_blocks.len(),
        file_blocks.len()
    );
    let _ = writeln!(&mut staged, "{directive}\n");
    for block in &inline_blocks {
        staged.push_str(block);
        staged.push('\n');
    }
    for block in &file_blocks {
        staged.push_str(block);
        staged.push('\n');
    }

    // 2. Bounded system-prompt section (inline rules prioritized ahead of large rule files).
    let header = format!(
        "\n\n## Project-Level Engineering Rules (Host-Owned Constitution)\n\n\
         {directive}\n\n\
         The complete, read-only project rules packet is staged at `{guest_rules_path}`.\n\n"
    );
    let truncation_footer = format!(
        "\n\n> [Project rules truncated to the {} KiB inline system-prompt budget; you MUST read `{guest_rules_path}` in full before planning, editing, or reviewing.]",
        MAX_INLINE_PROJECT_RULES_BYTES / 1024
    );

    let mut body = String::new();
    let mut truncated_for_inline = false;
    let body_budget = MAX_INLINE_PROJECT_RULES_BYTES
        .saturating_sub(header.len())
        .saturating_sub(truncation_footer.len());

    for block in inline_blocks.iter().chain(file_blocks.iter()) {
        if body.len() + block.len() < body_budget {
            body.push_str(block);
            body.push('\n');
        } else {
            let remaining = body_budget.saturating_sub(body.len());
            if remaining > 64 {
                let slice = truncate_utf8_bytes(block, remaining).trim_end();
                if !slice.is_empty() {
                    body.push_str(slice);
                }
            }
            truncated_for_inline = true;
            break;
        }
    }

    let mut system_prompt_section = String::with_capacity(
        header.len() + body.len() + if truncated_for_inline { truncation_footer.len() } else { 0 },
    );
    system_prompt_section.push_str(&header);
    system_prompt_section.push_str(body.trim_end());
    if truncated_for_inline {
        system_prompt_section.push_str(&truncation_footer);
    }

    Some(RenderedProjectRules {
        staged_markdown: staged,
        system_prompt_section,
        inline_rule_count: inline_blocks.len(),
        file_count: file_blocks.len(),
        truncated_for_inline,
    })
}
