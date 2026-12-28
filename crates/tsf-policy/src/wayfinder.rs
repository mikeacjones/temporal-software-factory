//! Pure, deterministic policy helpers for stateless per-turn `Wayfinder` planning
//! (`wayfinder:map`, `wayfinder:grilling`, and parallel AFK `wayfinder:research`,
//! `#48`, Spec §1.5, §2.1 #5 & #13, §3.4 `P2B`, ADR-0012, ADR-0013).
//!
//! Strictly pure (`BTreeMap`/`BTreeSet`/`VecDeque` only, zero I/O, zero wall-clock).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::AutonomyMode;
use crate::contract::{
    VERIFICATION_CONTRACT_MARKER_PREFIX, VerificationContract, render_verification_contract_marker,
    strip_untrusted_public_issue_spans,
};
use crate::decompose::{
    DECOMPOSE_MARKER_PREFIX, initial_decompose_child_label, render_decomposed_child_issue_body,
    validate_decompose_node_slug,
};
use crate::evidence::{EvidenceBlackboardInput, render_evidence_blackboard_for_role};
use crate::implement::{
    MAX_PROMPT_PACKET_BYTES, PromptCommentInput, PromptDiscoveryInput, clarification_marker,
    compute_issue_body_sha256, is_bot_status_comment,
};
use crate::inception::INCEPTION_WAYFINDER_LABEL;
use crate::mcp::{
    AgentTaskRole, ChildSpec, MAX_DECOMPOSE_CHILDREN, WayfinderAction, WayfinderTurnProposal,
    validate_changed_paths,
};
use crate::truncate_utf8_bytes;

/// Canonical GitHub issue label for Wayfinder architecture/planning maps (`wayfinder:map`).
pub const WAYFINDER_MAP_LABEL: &str = INCEPTION_WAYFINDER_LABEL;

/// Canonical GitHub issue label for interactive HITL decision sub-issues (`wayfinder:grilling`).
pub const WAYFINDER_GRILLING_LABEL: &str = "wayfinder:grilling";

/// Canonical GitHub issue label for parallel AFK primary-source research sub-issues (`wayfinder:research`).
pub const WAYFINDER_RESEARCH_LABEL: &str = "wayfinder:research";

/// HTML comment marker prefix stamping Wayfinder `AskRound` frontier question comments.
pub const WAYFINDER_TURN_MARKER_PREFIX: &str = "<!-- tsf-wayfinder-turn:";

/// HTML comment marker prefix stamping Wayfinder-spawned sub-issues (`parent=<n> node=<slug> kind=<kind>`).
pub const WAYFINDER_CHILD_MARKER_PREFIX: &str = "<!-- tsf-wayfinder-child:";

/// HTML comment marker prefix stamping completed `wayfinder:research` report comments on parent maps.
pub const WAYFINDER_RESEARCH_REPORT_MARKER_PREFIX: &str = "<!-- tsf-wayfinder-research-report:";

/// HTML comment marker prefix stamping resolved `wayfinder:grilling` decision pointers on parent maps.
pub const WAYFINDER_DECISION_MARKER_PREFIX: &str = "<!-- tsf-wayfinder-decision:";

/// HTML comment marker stamped onto a completed `wayfinder:map` destination specification ready for `Decompose`.
pub const WAYFINDER_DESTINATION_READY_MARKER: &str =
    "<!-- tsf-wayfinder-destination-spec: ready_for_decompose=true -->";

/// Maximum kebab-case slug length appended after `research/` or `wayfinder/issue-<n>-`.
pub const MAX_WAYFINDER_BRANCH_SLUG_LEN: usize = 48;

/// Classification of an active `wayfinder:*` planning or research ticket.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum WayfinderTicketMode {
    Map,
    Grilling,
    Research,
}

impl WayfinderTicketMode {
    pub const fn label_name(self) -> &'static str {
        match self {
            Self::Map => WAYFINDER_MAP_LABEL,
            Self::Grilling => WAYFINDER_GRILLING_LABEL,
            Self::Research => WAYFINDER_RESEARCH_LABEL,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Map => "map",
            Self::Grilling => "grilling",
            Self::Research => "research",
        }
    }

    /// Return `true` for interactive HITL modes (`wayfinder:map`, `wayfinder:grilling`)
    /// that converse with the operator via `(prompt_rev, issue_body_sha256)`-guarded rounds,
    /// and `false` for parallel AFK `wayfinder:research` Runs.
    pub const fn is_interactive_hitl(self) -> bool {
        matches!(self, Self::Map | Self::Grilling)
    }
}

/// Kind of sub-issue spawned in `WayfinderTurnProposal::new_tickets` (`#48` AC 2).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum WayfinderChildKind {
    Grilling,
    Research,
    Implementation,
}

impl WayfinderChildKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Grilling => "grilling",
            Self::Research => "research",
            Self::Implementation => "implementation",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim() {
            "grilling" | WAYFINDER_GRILLING_LABEL => Some(Self::Grilling),
            "research" | WAYFINDER_RESEARCH_LABEL => Some(Self::Research),
            "implementation" | "delivery" | "task" => Some(Self::Implementation),
            _ => None,
        }
    }

    pub const fn initial_label(self, autonomy_mode: AutonomyMode) -> &'static str {
        match self {
            Self::Grilling => WAYFINDER_GRILLING_LABEL,
            Self::Research => WAYFINDER_RESEARCH_LABEL,
            Self::Implementation => initial_decompose_child_label(autonomy_mode),
        }
    }
}

/// Classify a single GitHub label string into a [`WayfinderTicketMode`] (case-insensitive).
pub fn classify_wayfinder_label(label: &str) -> Option<WayfinderTicketMode> {
    let trimmed = label.trim();
    if trimmed.eq_ignore_ascii_case(WAYFINDER_RESEARCH_LABEL) {
        Some(WayfinderTicketMode::Research)
    } else if trimmed.eq_ignore_ascii_case(WAYFINDER_GRILLING_LABEL) {
        Some(WayfinderTicketMode::Grilling)
    } else if trimmed.eq_ignore_ascii_case(WAYFINDER_MAP_LABEL) {
        Some(WayfinderTicketMode::Map)
    } else {
        None
    }
}

/// Classify an issue's full label set into its effective [`WayfinderTicketMode`].
///
/// When multiple `wayfinder:*` labels are present, specific child modes (`Research` > `Grilling`)
/// take precedence over `Map`.
pub fn classify_wayfinder_issue_labels(labels: &[String]) -> Option<WayfinderTicketMode> {
    let mut best: Option<WayfinderTicketMode> = None;
    for raw in labels {
        if let Some(mode) = classify_wayfinder_label(raw) {
            best = Some(match (best, mode) {
                (Some(WayfinderTicketMode::Research), _) | (_, WayfinderTicketMode::Research) => {
                    WayfinderTicketMode::Research
                }
                (Some(WayfinderTicketMode::Grilling), _) | (_, WayfinderTicketMode::Grilling) => {
                    WayfinderTicketMode::Grilling
                }
                _ => WayfinderTicketMode::Map,
            });
        }
    }
    best
}

fn sanitize_wayfinder_slug(raw: &str, max_len: usize) -> String {
    let mut stripped = raw.trim();
    for prefix in [
        "Research:",
        "research:",
        "Grilling:",
        "grilling:",
        "Grill:",
        "grill:",
        "Decision:",
        "decision:",
        "Wayfinder Map:",
        "wayfinder map:",
    ] {
        if let Some(rest) = stripped.strip_prefix(prefix) {
            stripped = rest.trim();
            break;
        }
    }
    if let Some(without_git) = stripped.strip_suffix(".git") {
        stripped = without_git;
    }

    let mut slug = String::new();
    let mut last_dash = true;
    for ch in stripped.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= max_len {
            break;
        }
    }

    let cleaned = slug.trim_matches('-').to_string();
    if cleaned.is_empty() {
        "investigation".into()
    } else {
        cleaned
    }
}

/// Build a safe, deterministic throwaway `research/<slug>` git branch name for an AFK
/// `wayfinder:research` Run (`#48` AC 3, Spec §2.1 #13).
pub fn build_research_branch_name(raw_slug_or_title: &str, issue_number: Option<u64>) -> String {
    let slug = sanitize_wayfinder_slug(raw_slug_or_title, MAX_WAYFINDER_BRANCH_SLUG_LEN);
    match issue_number.filter(|&n| n > 0) {
        Some(num) => {
            let prefix = format!("issue-{num}-");
            if slug.starts_with(&prefix) || slug == format!("issue-{num}") {
                format!("research/{slug}")
            } else {
                format!("research/issue-{num}-{slug}")
            }
        }
        None => format!("research/{slug}"),
    }
}

/// Build a safe, deterministic `wayfinder/issue-<n>-<slug>` branch name for `Verified`
/// `GLOSSARY.md` / `docs/adr/` / spec updates committed during `Wayfinder` (`#48` AC 2).
///
/// Deliberately uses `wayfinder/` rather than `tsf/issue-<n>-` so standalone domain-doc PRs
/// do not hijack the planning ticket's `WorkItemWorkflow` as an `Implement` delivery PR.
pub fn build_wayfinder_docs_branch_name(issue_number: u64, title: &str) -> String {
    let slug = sanitize_wayfinder_slug(title, MAX_WAYFINDER_BRANCH_SLUG_LEN);
    format!("wayfinder/issue-{issue_number}-{slug}")
}

/// Return `true` when `markdown` contains at least one numbered frontier question (`1. ...` or `1) ...`).
pub fn contains_numbered_frontier_questions(markdown: &str) -> bool {
    for raw_line in markdown.lines() {
        let trimmed = raw_line.trim_start();
        let digits = trimmed
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits > 0 {
            let rest = &trimmed[digits..];
            if let Some(after) = rest.strip_prefix('.').or_else(|| rest.strip_prefix(')'))
                && after.starts_with(char::is_whitespace)
                && !after.trim().is_empty()
            {
                return true;
            }
        }
    }
    false
}

/// Classify a single [`ChildSpec`] inside `WayfinderTurnProposal::new_tickets`.
pub fn classify_wayfinder_child_spec(
    child: &ChildSpec,
    explicit_modes: &BTreeMap<String, WayfinderChildKind>,
) -> Option<WayfinderChildKind> {
    if let Some(&explicit) = explicit_modes.get(&child.id) {
        return Some(explicit);
    }
    if child.contract.is_some() {
        return Some(WayfinderChildKind::Implementation);
    }

    let id_lower = child.id.to_ascii_lowercase();
    let title_lower = child.title.trim().to_ascii_lowercase();
    if id_lower == "research"
        || id_lower.starts_with("research-")
        || id_lower.starts_with("research_")
        || title_lower.starts_with("research:")
        || title_lower.starts_with("[research]")
        || child.body_md.contains(WAYFINDER_RESEARCH_LABEL)
    {
        return Some(WayfinderChildKind::Research);
    }

    if id_lower == "grilling"
        || id_lower.starts_with("grill-")
        || id_lower.starts_with("grill_")
        || id_lower.starts_with("grilling-")
        || id_lower.starts_with("grilling_")
        || id_lower.starts_with("decision-")
        || id_lower.starts_with("decision_")
        || title_lower.starts_with("grill:")
        || title_lower.starts_with("grilling:")
        || title_lower.starts_with("decision:")
        || title_lower.starts_with("[grilling]")
        || child.body_md.contains(WAYFINDER_GRILLING_LABEL)
    {
        return Some(WayfinderChildKind::Grilling);
    }

    None
}

/// Topologically ordered child specification entry validated for `WayfinderTurnProposal::new_tickets`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedWayfinderChild {
    pub child_index: usize,
    pub kind: WayfinderChildKind,
}

/// Validate `WayfinderTurnProposal` (numbered frontier questions on `AskRound`, `0..=25` acyclic
/// `new_tickets`, mandatory `VerificationContract` on `Implementation` children) and return
/// a deterministic topological ordering of `new_tickets`.
pub fn order_wayfinder_children(
    turn: &WayfinderTurnProposal,
) -> Result<Vec<OrderedWayfinderChild>, Vec<String>> {
    let mut errors = Vec::new();
    if turn.markdown_body.trim().is_empty() {
        errors.push("WayfinderTurn.markdown_body must not be empty".into());
    } else if turn.action == WayfinderAction::AskRound
        && !contains_numbered_frontier_questions(&turn.markdown_body)
    {
        errors.push(
            "WayfinderTurn with action=ask_round must post numbered frontier questions (e.g. '1. ...')"
                .into(),
        );
    }

    if turn.new_tickets.len() > MAX_DECOMPOSE_CHILDREN {
        errors.push(format!(
            "WayfinderTurn.new_tickets may spawn at most {MAX_DECOMPOSE_CHILDREN} sub-issues per turn (got {})",
            turn.new_tickets.len()
        ));
        return Err(errors);
    }

    let mut slug_to_index: BTreeMap<&str, usize> = BTreeMap::new();
    let mut kinds = Vec::with_capacity(turn.new_tickets.len());

    for (idx, child) in turn.new_tickets.iter().enumerate() {
        let raw_id = child.id.as_str();
        if raw_id.trim().is_empty() {
            errors.push(format!("new_tickets[{idx}].id must not be empty"));
        } else if let Err(slug_err) = validate_decompose_node_slug(raw_id) {
            errors.push(format!("new_tickets[{idx}].id: {slug_err}"));
        } else if slug_to_index.insert(raw_id, idx).is_some() {
            errors.push(format!("duplicate new_tickets child id '{raw_id}'"));
        }

        if child.title.trim().is_empty() {
            errors.push(format!("new_tickets[{idx}].title must not be empty"));
        }
        if child.body_md.trim().is_empty() {
            errors.push(format!("new_tickets[{idx}].body_md must not be empty"));
        }

        match classify_wayfinder_child_spec(child, &turn.child_modes) {
            None => {
                errors.push(format!(
                    "new_tickets[{idx}] ('{raw_id}'): specify child_modes['{raw_id}'] ('research' | 'grilling' | 'implementation') or attach a VerificationContract"
                ));
                kinds.push(WayfinderChildKind::Implementation);
            }
            Some(kind) => {
                if kind == WayfinderChildKind::Implementation {
                    match &child.contract {
                        None => {
                            errors.push(format!(
                                "new_tickets[{idx}] ('{raw_id}'): implementation sub-issues require a non-empty VerificationContract"
                            ));
                        }
                        Some(contract) => {
                            if contract.verifications.is_empty() {
                                errors.push(format!(
                                    "new_tickets[{idx}] ('{raw_id}'): VerificationContract.verifications must contain at least 1 executable check"
                                ));
                            }
                            if let Err(cerrs) = contract.validate() {
                                for cerr in cerrs {
                                    errors.push(format!("new_tickets[{idx}] ('{raw_id}'): {cerr}"));
                                }
                            }
                        }
                    }
                } else if let Some(contract) = &child.contract
                    && let Err(cerrs) = contract.validate()
                {
                    for cerr in cerrs {
                        errors.push(format!("new_tickets[{idx}] ('{raw_id}'): {cerr}"));
                    }
                }
                kinds.push(kind);
            }
        }
    }

    for key in turn.child_modes.keys() {
        if !slug_to_index.contains_key(key.as_str()) {
            errors.push(format!(
                "WayfinderTurn.child_modes references unknown child id '{key}'"
            ));
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    if turn.new_tickets.is_empty() {
        return Ok(Vec::new());
    }

    let n = turn.new_tickets.len();
    let mut indegree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];

    for (child_idx, child) in turn.new_tickets.iter().enumerate() {
        let mut seen_ext_blockers = BTreeSet::new();
        for &ext_num in &child.external_blocked_by {
            if ext_num <= 0 {
                errors.push(format!(
                    "child '{}' external_blocked_by issue number must be > 0 (got {ext_num})",
                    child.id
                ));
            } else if !seen_ext_blockers.insert(ext_num) {
                errors.push(format!(
                    "child '{}' lists duplicate external_blocked_by issue #{ext_num}",
                    child.id
                ));
            }
        }
        let mut seen_deps = BTreeSet::new();
        for dep in &child.depends_on {
            if dep == &child.id {
                errors.push(format!("child '{}' cannot depend on itself", child.id));
                continue;
            }
            let Some(&dep_idx) = slug_to_index.get(dep.as_str()) else {
                errors.push(format!(
                    "child '{}' depends on unknown child '{}'",
                    child.id, dep
                ));
                continue;
            };
            if !seen_deps.insert(dep.as_str()) {
                errors.push(format!(
                    "child '{}' lists duplicate dependency '{}'",
                    child.id, dep
                ));
                continue;
            }
            dependents[dep_idx].push(child_idx);
            indegree[child_idx] += 1;
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let mut queue: VecDeque<usize> = indegree
        .iter()
        .enumerate()
        .filter_map(|(idx, &deg)| (deg == 0).then_some(idx))
        .collect();
    let mut order = Vec::with_capacity(n);

    while let Some(idx) = queue.pop_front() {
        order.push(OrderedWayfinderChild {
            child_index: idx,
            kind: kinds[idx],
        });
        for &next_idx in &dependents[idx] {
            indegree[next_idx] -= 1;
            if indegree[next_idx] == 0 {
                queue.push_back(next_idx);
            }
        }
    }

    if order.len() != n {
        errors.push("WayfinderTurn.new_tickets dependency graph contains a cycle".into());
        return Err(errors);
    }

    Ok(order)
}

/// Validate `WayfinderTurnProposal` against the ticket's [`WayfinderTicketMode`].
///
/// Rejects `AskRound` on parallel AFK `wayfinder:research` tickets because research Runs
/// must finish autonomously without waiting on human replies (`#48` AC 3).
pub fn validate_wayfinder_turn_for_mode(
    mode: WayfinderTicketMode,
    turn: &WayfinderTurnProposal,
) -> Result<Vec<OrderedWayfinderChild>, Vec<String>> {
    let ordered = order_wayfinder_children(turn)?;
    if mode == WayfinderTicketMode::Research {
        let mut errs = Vec::new();
        if turn.action == WayfinderAction::AskRound {
            errs.push(
                "AFK wayfinder:research Runs cannot submit action=ask_round; finish findings and submit action=resolve_ticket"
                    .into(),
            );
        }
        if !turn.new_tickets.is_empty() {
            errs.push(
                "AFK wayfinder:research Runs must report findings without spawning nested sub-issues"
                    .into(),
            );
        }
        if !errs.is_empty() {
            return Err(errs);
        }
    }
    Ok(ordered)
}

fn is_allowed_wayfinder_doc_path(mode: WayfinderTicketMode, normalized_path: &str) -> bool {
    if normalized_path == ".tsf.toml" {
        return false;
    }
    match mode {
        WayfinderTicketMode::Map | WayfinderTicketMode::Grilling => {
            normalized_path == "GLOSSARY.md"
                || normalized_path.ends_with("/GLOSSARY.md")
                || normalized_path == "README.md"
                || normalized_path == "AGENTS.md"
                || normalized_path.starts_with("docs/")
                || normalized_path.ends_with(".md")
        }
        WayfinderTicketMode::Research => {
            normalized_path.starts_with("docs/")
                || normalized_path.starts_with("research/")
                || normalized_path.ends_with(".md")
        }
    }
}

/// Validate repository paths committed by a `Wayfinder` Run (`#48` AC 2 & AC 3).
///
/// Enforces `ForbiddenPath` (`.github/workflows/**`, `.agents/**`, `immutable_globs`) and confines
/// Wayfinder commits strictly to domain docs (`GLOSSARY.md`, `docs/**`, ADRs, specs, Markdown
/// research reports) rather than unverified production code.
pub fn validate_wayfinder_committed_paths(
    mode: WayfinderTicketMode,
    changed_paths: &[String],
    immutable_globs: &[String],
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if let Err(base_errs) = validate_changed_paths(changed_paths, immutable_globs) {
        errors.extend(base_errs);
    }

    for raw_path in changed_paths {
        let path = raw_path.trim().trim_start_matches("./");
        if path.is_empty()
            || path == ".github/workflows"
            || path.starts_with(".github/workflows/")
            || path == ".agents"
            || path.starts_with(".agents/")
        {
            continue;
        }
        if !is_allowed_wayfinder_doc_path(mode, path) {
            errors.push(format!(
                "ForbiddenPath: Wayfinder '{}' Runs may only commit domain docs, ADRs, specs, or Markdown reports (disallowed path '{path}')",
                mode.label_name()
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Render an interactive `Wayfinder` `AskRound` comment stamped with `(prompt_rev, issue_body_sha256)`
/// for both `parse_wayfinder_turn_marker` and `parse_clarification_marker` (`#48` AC 1 & AC 2).
pub fn render_wayfinder_ask_round_comment(
    operator_login: &str,
    prompt_rev: u32,
    issue_body_sha256: &str,
    markdown_body: &str,
) -> String {
    let wf_marker = format!(
        "{WAYFINDER_TURN_MARKER_PREFIX} action=ask_round prompt_rev={prompt_rev} issue_body_sha256={issue_body_sha256} -->"
    );
    let hitl_marker = clarification_marker(prompt_rev, issue_body_sha256);
    format!(
        "{wf_marker}\n{hitl_marker}\n\n@{operator_login} **Wayfinder Frontier Questions** (round `{prompt_rev}`):\n\n{}\n\nReply on this ticket (or update the ticket description) to trigger the next stateless `Wayfinder` round.\n",
        markdown_body.trim()
    )
}

/// Parse `(prompt_rev, issue_body_sha256)` from a `<!-- tsf-wayfinder-turn: ... -->` marker.
pub fn parse_wayfinder_turn_marker(text: &str) -> Option<(u32, String)> {
    let sanitized = strip_untrusted_public_issue_spans(text);
    let start = sanitized.find(WAYFINDER_TURN_MARKER_PREFIX)?;
    let after = &sanitized[start + WAYFINDER_TURN_MARKER_PREFIX.len()..];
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

/// Parsed `<!-- tsf-wayfinder-child: parent=<n> node=<slug> kind=<kind> -->` idempotency marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WayfinderChildMarker {
    pub parent_issue_number: u64,
    pub node_slug: String,
    pub kind: WayfinderChildKind,
}

/// Render `<!-- tsf-wayfinder-child: parent=<n> node=<slug> kind=<kind> -->`.
pub fn render_wayfinder_child_marker(
    parent_issue_number: u64,
    node_slug: &str,
    kind: WayfinderChildKind,
) -> String {
    format!(
        "{WAYFINDER_CHILD_MARKER_PREFIX} parent={parent_issue_number} node={node_slug} kind={} -->",
        kind.as_str()
    )
}

/// Extract a trusted `<!-- tsf-wayfinder-child: ... -->` marker after stripping
/// `<untrusted_public_issue>` spans.
pub fn parse_wayfinder_child_marker(raw_text: &str) -> Option<WayfinderChildMarker> {
    let sanitized = strip_untrusted_public_issue_spans(raw_text);
    let mut rest = sanitized.as_str();
    let mut latest = None;

    while let Some(start) = rest.find(WAYFINDER_CHILD_MARKER_PREFIX) {
        let after = &rest[start + WAYFINDER_CHILD_MARKER_PREFIX.len()..];
        let Some(end) = after.find("-->") else {
            break;
        };
        let inner = after[..end].trim();
        let mut parent_num: Option<u64> = None;
        let mut node_slug: Option<String> = None;
        let mut kind: Option<WayfinderChildKind> = None;

        for token in inner.split_whitespace() {
            if let Some(val) = token.strip_prefix("parent=") {
                parent_num = val.parse::<u64>().ok().filter(|&n| n > 0);
            } else if let Some(val) = token.strip_prefix("node=")
                && validate_decompose_node_slug(val).is_ok()
            {
                node_slug = Some(val.to_string());
            } else if let Some(val) = token.strip_prefix("kind=") {
                kind = WayfinderChildKind::parse_str(val);
            }
        }

        if let (Some(parent_issue_number), Some(node_slug), Some(kind)) =
            (parent_num, node_slug, kind)
        {
            latest = Some(WayfinderChildMarker {
                parent_issue_number,
                node_slug,
                kind,
            });
        }
        rest = &after[end + 3..];
    }

    latest
}

/// Discover a parent map/ticket number from either `<!-- tsf-wayfinder-child: parent=<n> ... -->`
/// or a leading `Part of #<n>` lineage line.
pub fn extract_wayfinder_parent_issue_number(raw_body: &str) -> Option<u64> {
    if let Some(marker) = parse_wayfinder_child_marker(raw_body) {
        return Some(marker.parent_issue_number);
    }
    let sanitized = strip_untrusted_public_issue_spans(raw_body);
    for line in sanitized.lines() {
        let trimmed = line.trim();
        if let Some(after) = trimmed.strip_prefix("Part of #") {
            let digits: String = after
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(num) = digits.parse::<u64>()
                && num > 0
            {
                return Some(num);
            }
        }
    }
    None
}

fn strip_comment_blocks_with_prefix(input: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find(prefix) {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + prefix.len()..];
        if let Some(end) = after_prefix.find("-->") {
            rest = &after_prefix[end + 3..];
        } else {
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Render the canonical GitHub issue body for a sub-issue spawned by `Wayfinder` (`#48` AC 2):
/// - Stamps `<!-- tsf-wayfinder-child: parent=<n> node=<slug> kind=<kind> -->` idempotently;
/// - For `Implementation` sub-issues, also stamps `<!-- tsf-decompose: parent=<n> node=<slug> -->`
///   and `<!-- tsf-verification-contract ... -->` via [`render_decomposed_child_issue_body`].
pub fn render_wayfinder_child_issue_body(
    parent_issue_number: u64,
    child: &ChildSpec,
    kind: WayfinderChildKind,
    contract: Option<&VerificationContract>,
    blocker_issue_numbers: &[u64],
) -> String {
    let wf_marker = render_wayfinder_child_marker(parent_issue_number, &child.id, kind);
    if kind == WayfinderChildKind::Implementation
        && let Some(c) = contract
    {
        let mut cleaned_child = child.clone();
        cleaned_child.body_md =
            strip_comment_blocks_with_prefix(&child.body_md, WAYFINDER_CHILD_MARKER_PREFIX);
        let decomposed = render_decomposed_child_issue_body(
            parent_issue_number,
            &cleaned_child,
            c,
            blocker_issue_numbers,
        );
        return format!("{wf_marker}\n{decomposed}");
    }

    let without_wf =
        strip_comment_blocks_with_prefix(&child.body_md, WAYFINDER_CHILD_MARKER_PREFIX);
    let without_dec = strip_comment_blocks_with_prefix(&without_wf, DECOMPOSE_MARKER_PREFIX);
    let cleaned =
        strip_comment_blocks_with_prefix(&without_dec, VERIFICATION_CONTRACT_MARKER_PREFIX);

    let parent_line_prefix = format!("Part of #{parent_issue_number}");
    let filtered_lines: Vec<&str> = cleaned
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !(trimmed.starts_with(&parent_line_prefix)
                && (trimmed == parent_line_prefix || trimmed.contains("Depends on")))
        })
        .collect();
    let core_body = filtered_lines.join("\n").trim().to_string();

    let mut lineage_line = format!("Part of #{parent_issue_number}");
    if !blocker_issue_numbers.is_empty() {
        let mut sorted = blocker_issue_numbers.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let refs: Vec<String> = sorted.into_iter().map(|n| format!("#{n}")).collect();
        let _ = write!(&mut lineage_line, " · Depends on {}", refs.join(", "));
    }

    match contract {
        Some(c) => {
            let contract_marker = render_verification_contract_marker(c);
            format!("{wf_marker}\n\n{lineage_line}\n\n{core_body}\n\n{contract_marker}\n")
        }
        None => format!("{wf_marker}\n\n{lineage_line}\n\n{core_body}\n"),
    }
}

/// Render the completion summary comment posted on an AFK `wayfinder:research` ticket and its
/// parent map/ticket after pushing primary-source findings to `research/<slug>` (`#48` AC 3).
pub fn render_wayfinder_research_completion_comment(
    research_issue_number: u64,
    research_branch: &str,
    commit_sha: &str,
    findings_summary_md: &str,
) -> String {
    format!(
        "{WAYFINDER_RESEARCH_REPORT_MARKER_PREFIX} issue={research_issue_number} branch={research_branch} sha={commit_sha} -->\n\n**Wayfinder AFK Research Completed** (#{research_issue_number} → `{research_branch}` @ `{commit_sha}`)\n\n{}\n",
        findings_summary_md.trim()
    )
}

/// Render the decision pointer comment posted back to a parent `wayfinder:map` when a
/// `wayfinder:grilling` decision sub-issue resolves and closes (`#48` AC 2).
pub fn render_wayfinder_grilling_decision_comment(
    grilling_issue_number: u64,
    docs_branch_and_pr: Option<(&str, Option<u64>)>,
    decision_summary_md: &str,
) -> String {
    let commit_note = match docs_branch_and_pr {
        Some((branch, Some(pr))) => format!(" (domain docs PR #{pr} on `{branch}`)"),
        Some((branch, None)) => format!(" (domain docs branch `{branch}`)"),
        None => String::new(),
    };
    format!(
        "{WAYFINDER_DECISION_MARKER_PREFIX} issue={grilling_issue_number} -->\n\n**Wayfinder Decision Resolved** (#{grilling_issue_number}{commit_note})\n\n{}\n",
        decision_summary_md.trim()
    )
}

/// Return `true` when `issue_body` has been finalized as a self-contained Wayfinder destination
/// specification ready for `tsf:decompose` / `/tsf decompose` (`#48` AC 4).
pub fn is_wayfinder_destination_spec_ready(issue_body: &str) -> bool {
    let sanitized = strip_untrusted_public_issue_spans(issue_body);
    sanitized.contains(WAYFINDER_DESTINATION_READY_MARKER)
}

/// Render the updated `wayfinder:map` issue body containing the self-contained destination
/// specification ready for `tsf:decompose` / `/tsf decompose`, preserving any greenfield
/// `<!-- tsf-inception: ... -->` dedupe marker at the top (`#48` AC 4).
pub fn render_wayfinder_destination_spec_body(
    existing_issue_body: &str,
    destination_spec_md: &str,
) -> String {
    let mut preserved_inception_marker: Option<String> = None;
    for line in existing_issue_body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("<!-- tsf-inception:") && trimmed.ends_with("-->") {
            preserved_inception_marker = Some(trimmed.to_string());
            break;
        }
    }

    let cleaned_spec = strip_comment_blocks_with_prefix(
        destination_spec_md,
        "<!-- tsf-wayfinder-destination-spec:",
    )
    .trim()
    .to_string();

    match preserved_inception_marker {
        Some(inc) => {
            format!("{inc}\n{WAYFINDER_DESTINATION_READY_MARKER}\n\n{cleaned_spec}\n")
        }
        None => format!("{WAYFINDER_DESTINATION_READY_MARKER}\n\n{cleaned_spec}\n"),
    }
}

/// Summary of an existing sub-issue injected into the `Wayfinder` prompt packet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WayfinderExistingSubIssue {
    pub issue_number: u64,
    #[serde(default)]
    pub node_slug: Option<String>,
    #[serde(default)]
    pub kind: Option<WayfinderChildKind>,
    pub title: String,
    pub state: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub open_blockers: u32,
}

/// Input to [`build_wayfinder_prompt_packet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WayfinderPromptPacketInput {
    pub owner: String,
    pub repo: String,
    pub issue_number: u64,
    pub mode: WayfinderTicketMode,
    #[serde(default)]
    pub parent_issue_number: Option<u64>,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub prompt_rev: u32,
    #[serde(default)]
    pub comments: Vec<PromptCommentInput>,
    #[serde(default)]
    pub discoveries: Vec<PromptDiscoveryInput>,
    #[serde(default)]
    pub existing_sub_issues: Vec<WayfinderExistingSubIssue>,
    #[serde(default)]
    pub glossary_excerpt: Option<String>,
    #[serde(default)]
    pub adr_summary: Option<String>,
}

/// Bounded `<= 32 KiB` `/run/context/workitem.md` prompt packet built for `Wayfinder`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WayfinderPromptPacket {
    pub markdown: String,
    pub issue_body_sha256: String,
    pub included_comments: usize,
    pub stripped_bot_comments: usize,
    pub included_discoveries: usize,
    pub discoveries_bytes: usize,
}

/// Build the system prompt for `AgentTaskRole::Wayfinder` (`heavy` `--effort high`, Spec §2.1 #13).
pub fn build_wayfinder_system_prompt(
    owner: &str,
    repo: &str,
    issue_number: u64,
    mode: WayfinderTicketMode,
    base_sha: &str,
) -> String {
    match mode {
        WayfinderTicketMode::Map => format!(
            "You are executing one stateless Wayfinder map planning turn (heavy --effort high) for {owner}/{repo} \
issue #{issue_number} ({label}) at base {base_sha}. Inspect /workspace/{repo} (GLOSSARY.md, docs/adr/, .tsf.toml), \
/run/context/workitem.md, sub-issues, and discoveries. \
Read and apply the staged host engineering skills (`grilling`, `domain-modeling`, `codebase-design`, `research`) as relevant while resolving architecture, public API, and domain trade-offs. \
If frontier design ambiguity remains, do NOT commit files; submit submit_proposal(kind=\"wayfinder_turn\", action=\"ask_round\") \
with concise numbered frontier questions (1., 2., ...) and optional parallel AFK research sub-issues in new_tickets (child_modes[id]=\"research\"). \
Once decisions are clear, optionally commit GLOSSARY.md / docs/adr/ updates cleanly in /workspace/{repo}, and submit \
submit_proposal(kind=\"wayfinder_turn\", action=\"resolve_ticket\") either spawning wayfinder:grilling / wayfinder:research / \
VerificationContract-stamped implementation sub-issues, or—when this map converges on a concrete, self-contained destination spec (`/to-spec`)—setting `action=\"resolve_ticket\"` with `map_ready_for_decompose=true` to hand the spec cleanly into `Decompose` (`/to-tickets`) for parallel slicing.",
            label = mode.label_name()
        ),
        WayfinderTicketMode::Grilling => format!(
            "You are executing one stateless Wayfinder grilling turn (heavy --effort high) for {owner}/{repo} \
decision ticket #{issue_number} ({label}) at base {base_sha}. Inspect /workspace/{repo}, GLOSSARY.md, docs/adr/, \
and /run/context/workitem.md. Read and apply the staged host engineering skills (`grilling`, `domain-modeling`, `codebase-design`, `research`) as relevant. \
Ask numbered frontier questions via submit_proposal(kind=\"wayfinder_turn\", action=\"ask_round\") \
until the decision is locked; once resolved, optionally commit GLOSSARY.md / docs/adr/ updates and call \
submit_proposal(kind=\"wayfinder_turn\", action=\"resolve_ticket\") to close this decision ticket and record the outcome.",
            label = mode.label_name()
        ),
        WayfinderTicketMode::Research => format!(
            "You are executing a parallel AFK Wayfinder research Run (heavy --effort high) for {owner}/{repo} \
research ticket #{issue_number} ({label}) at base {base_sha}. Read and apply the staged host engineering skills \
(`research`, `domain-modeling`, `codebase-design`, `grilling`) as relevant. Investigate primary sources in /workspace/{repo} \
and commit a cited Markdown report under docs/research/, then finish immediately by calling \
submit_proposal(kind=\"wayfinder_turn\", action=\"resolve_ticket\") with the executive summary and citations in markdown_body \
(never call action=\"ask_round\" and never spawn nested new_tickets).",
            label = mode.label_name()
        ),
    }
}

/// Infer the active [`WayfinderTicketMode`] from the `({label})` marker stamped into the
/// opening sentence of [`build_wayfinder_system_prompt`].
pub fn infer_wayfinder_mode_from_prompt(system_prompt: &str) -> Option<WayfinderTicketMode> {
    let head = system_prompt.lines().next().unwrap_or(system_prompt);
    if head.contains("(wayfinder:research)") {
        Some(WayfinderTicketMode::Research)
    } else if head.contains("(wayfinder:grilling)") {
        Some(WayfinderTicketMode::Grilling)
    } else if head.contains("(wayfinder:map)") {
        Some(WayfinderTicketMode::Map)
    } else {
        None
    }
}
/// - Ticket mode (`wayfinder:map` | `wayfinder:grilling` | `wayfinder:research`), `prompt_rev`, & `issue_body_sha256`,
/// - Existing sub-issues with open blocker counts and `<!-- tsf-wayfinder-child -->` kinds,
/// - `GLOSSARY.md` and `docs/adr/` excerpts,
/// - Operator conversation & completed child research/decision comments (stripping pinned bot status comments), and
/// - Active `<project>/discoveries` (`<= 20` entries, `<= 8 KiB`; `<project>/ci-health` hidden per Spec §1.5).
pub fn build_wayfinder_prompt_packet(input: &WayfinderPromptPacketInput) -> WayfinderPromptPacket {
    let issue_body_sha256 = compute_issue_body_sha256(&input.body);

    let rendered_blackboard = render_evidence_blackboard_for_role(
        AgentTaskRole::Wayfinder,
        &EvidenceBlackboardInput {
            discoveries: input.discoveries.clone(),
            ci_health: Vec::new(),
        },
    );
    let discoveries_section = rendered_blackboard.markdown;
    let included_discoveries = rendered_blackboard.included_discoveries;
    let discoveries_bytes = rendered_blackboard.discoveries_bytes;

    let mut stripped_bot_comments = 0usize;
    let mut conversation_comments: Vec<&PromptCommentInput> = Vec::new();
    for comment in &input.comments {
        if is_bot_status_comment(&comment.body) {
            stripped_bot_comments += 1;
        } else if !comment.body.trim().is_empty() {
            conversation_comments.push(comment);
        }
    }

    let mut header = String::new();
    let _ = writeln!(
        &mut header,
        "# Wayfinder {} Ticket #{}: {}\n",
        input.mode.label_name(),
        input.issue_number,
        input.title.trim()
    );
    let _ = writeln!(&mut header, "- **Repository**: `{}/{}`", input.owner, input.repo);
    let _ = writeln!(&mut header, "- **Mode**: `{}`", input.mode.label_name());
    if let Some(parent_num) = input.parent_issue_number {
        let _ = writeln!(&mut header, "- **Parent Map Ticket**: `#{parent_num}`");
    }
    let _ = writeln!(&mut header, "- **Prompt Revision**: `{}`", input.prompt_rev);
    let _ = writeln!(&mut header, "- **Issue Body SHA-256**: `{issue_body_sha256}`\n");

    if !input.existing_sub_issues.is_empty() {
        header.push_str("## Map Sub-Issues & Frontier State\n\n");
        for sub in &input.existing_sub_issues {
            let slug_note = sub
                .node_slug
                .as_deref()
                .map(|s| format!(" `node={s}`"))
                .unwrap_or_default();
            let kind_note = sub
                .kind
                .map(|k| format!(" ({})", k.as_str()))
                .unwrap_or_default();
            let _ = writeln!(
                &mut header,
                "- #{} [{}]{}{} (open_blockers={}): {}",
                sub.issue_number,
                sub.state,
                slug_note,
                kind_note,
                sub.open_blockers,
                sub.title.trim()
            );
        }
        header.push('\n');
    }

    if let Some(glossary) = input
        .glossary_excerpt
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        header.push_str("## Domain Glossary (`GLOSSARY.md`)\n\n");
        header.push_str(truncate_utf8_bytes(glossary, 2048));
        header.push_str("\n\n");
    }

    if let Some(adrs) = input
        .adr_summary
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        header.push_str("## Architecture Decision Records (`docs/adr/`)\n\n");
        header.push_str(truncate_utf8_bytes(adrs, 2048));
        header.push_str("\n\n");
    }

    header.push_str("## Ticket Body\n\n");

    let mut comments_section = String::new();
    let mut included_comments = 0usize;
    if !conversation_comments.is_empty() {
        comments_section.push_str("\n## Conversation, Decisions & Research Findings\n\n");
        for c in &conversation_comments {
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

    let mut markdown = String::new();
    let fixed_reserve = header.len() + trailer.len();
    let remaining = MAX_PROMPT_PACKET_BYTES.saturating_sub(fixed_reserve);
    let body_trimmed = input.body.trim();

    if body_trimmed.len() + comments_section.len() <= remaining {
        markdown.push_str(&header);
        markdown.push_str(body_trimmed);
        markdown.push('\n');
        markdown.push_str(&comments_section);
        markdown.push_str(&trailer);
    } else {
        markdown.push_str(&header);
        let comments_budget = comments_section.len().min(remaining / 2);
        let body_budget = remaining
            .saturating_sub(comments_budget)
            .saturating_sub(32);
        if body_trimmed.len() > body_budget {
            markdown.push_str(truncate_utf8_bytes(body_trimmed, body_budget));
            markdown.push_str("\n...[truncated]\n");
        } else {
            markdown.push_str(body_trimmed);
            markdown.push('\n');
        }
        if comments_section.len() > comments_budget {
            markdown.push_str(truncate_utf8_bytes(
                &comments_section,
                comments_budget.saturating_sub(16),
            ));
            markdown.push_str("\n...[truncated]\n");
        } else {
            markdown.push_str(&comments_section);
        }
        markdown.push_str(&trailer);
    }

    if markdown.len() > MAX_PROMPT_PACKET_BYTES {
        markdown = truncate_utf8_bytes(&markdown, MAX_PROMPT_PACKET_BYTES).to_string();
    }

    WayfinderPromptPacket {
        markdown,
        issue_body_sha256,
        included_comments,
        stripped_bot_comments,
        included_discoveries,
        discoveries_bytes,
    }
}

/// Summary of a reconciled child ticket spawned during a `Wayfinder` turn.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciledWayfinderChildSummary {
    pub node_slug: String,
    pub kind: WayfinderChildKind,
    pub issue_number: u64,
    pub issue_database_id: u64,
    pub title: String,
    pub created: bool,
    #[serde(default)]
    pub blocked_by_issue_numbers: Vec<u64>,
    pub initial_label: String,
    #[serde(default)]
    pub contract_sha256: Option<String>,
}

/// Input parameters for [`render_wayfinder_pinned_summary`].
#[derive(Debug, Clone)]
pub struct WayfinderPinnedSummaryInput<'a> {
    pub issue_number: u64,
    pub mode: WayfinderTicketMode,
    pub action: WayfinderAction,
    pub prompt_rev: u32,
    pub committed_branch: Option<&'a str>,
    pub docs_pr_number: Option<u64>,
    pub spawned: &'a [ReconciledWayfinderChildSummary],
    pub ready_for_decompose: bool,
    pub auto_chaining_to_decompose: bool,
}

/// Render a quiet Markdown summary for the single pinned status comment after a `Wayfinder` turn.
pub fn render_wayfinder_pinned_summary(params: &WayfinderPinnedSummaryInput<'_>) -> String {
    let mut out = String::new();
    match (params.mode, params.action) {
        (_, WayfinderAction::AskRound) => {
            let _ = writeln!(
                &mut out,
                "**Wayfinder Turn Completed** (`{}` #{}, round `{}` — awaiting operator reply, `0` Runner/CLI slots held)",
                params.mode.label_name(),
                params.issue_number,
                params.prompt_rev
            );
        }
        (WayfinderTicketMode::Research, WayfinderAction::ResolveTicket) => {
            let branch = params.committed_branch.unwrap_or("research/completed");
            let _ = writeln!(
                &mut out,
                "**Wayfinder AFK Research Completed** (#{} → `{branch}`, zero PRs opened)",
                params.issue_number
            );
        }
        (_, WayfinderAction::ResolveTicket) => {
            let _ = writeln!(
                &mut out,
                "**Wayfinder Turn Resolved** (`{}` #{})",
                params.mode.label_name(),
                params.issue_number
            );
        }
    }

    if let Some(branch) = params.committed_branch
        && params.mode != WayfinderTicketMode::Research
    {
        match params.docs_pr_number {
            Some(pr) => {
                let _ = writeln!(
                    &mut out,
                    "- Verified domain/ADR commits pushed to `{branch}` (PR #{pr})"
                );
            }
            None => {
                let _ = writeln!(
                    &mut out,
                    "- Verified domain/ADR commits pushed to `{branch}`"
                );
            }
        }
    }

    if !params.spawned.is_empty() {
        out.push_str("\n### Reconciled Sub-Issues\n\n");
        for node in params.spawned {
            let verb = if node.created { "created" } else { "reconciled" };
            let _ = writeln!(
                &mut out,
                "- `{}` → #{} ({verb}, `{}`, {}): {}",
                node.node_slug,
                node.issue_number,
                node.initial_label,
                node.kind.as_str(),
                node.title
            );
        }
    }

    if params.ready_for_decompose {
        if params.auto_chaining_to_decompose {
            out.push_str(
                "\nDestination specification is complete (`tsf:decompose` applied); chaining automatically into `Decompose` (`/to-tickets`).",
            );
        } else {
            out.push_str(
                "\nDestination specification is self-contained and ready for decomposition: apply `tsf:decompose` or comment `/tsf decompose`.",
            );
        }
    }

    out
}
