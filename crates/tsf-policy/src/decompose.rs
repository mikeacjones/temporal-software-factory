//! Pure, deterministic policy helpers for the `Decompose` Task (`<= 25` acyclic,
//! `VerificationContract`-stamped GitHub Sub-issues) and `/tsf approve-plan` frontier
//! batch-promotion (`#49`, Spec §1.5, §2.1 #9, §2.2 #4, §2.3, ADR-0012, ADR-0013).
//!
//! Strictly pure (`BTreeMap`/`BTreeSet`/`VecDeque` only, zero I/O, zero wall-clock).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::config::AutonomyMode;
use crate::contract::{
    VERIFICATION_CONTRACT_MARKER_PREFIX, VerificationContract, render_verification_contract_marker,
    strip_untrusted_public_issue_spans,
};
use crate::evidence::{EvidenceBlackboardInput, render_evidence_blackboard_for_role};
use crate::feature::{CheckpointTicketNode, PlanAuthorization};
use crate::triage::sha256_hex;
use crate::implement::{
    MAX_PROMPT_PACKET_BYTES, PromptCommentInput, PromptDiscoveryInput, compute_issue_body_sha256,
    is_bot_status_comment,
};
use crate::mcp::{AgentTaskRole, ChildSpec, DecomposePlanProposal, MAX_DECOMPOSE_CHILDREN};
use crate::truncate_utf8_bytes;

/// HTML comment marker prefix stamping each decomposed child sub-issue (`Spec §2.1 #9, §2.2 #4`).
pub const DECOMPOSE_MARKER_PREFIX: &str = "<!-- tsf-decompose:";

/// Maximum ASCII length of a `ChildSpec` node slug (`id`).
pub const MAX_DECOMPOSE_NODE_SLUG_LEN: usize = 64;

/// Parsed `<!-- tsf-decompose: parent=<n> node=<slug> -->` idempotency marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecomposeMarker {
    pub parent_issue_number: u64,
    pub node_slug: String,
}

/// Validate that `slug` is a safe, deterministic `ChildSpec` node identifier
/// (`1..=64` lowercase ASCII `[a-z0-9][a-z0-9_-]*`, starting and ending with `[a-z0-9]`).
pub fn validate_decompose_node_slug(slug: &str) -> Result<(), String> {
    if slug.is_empty() {
        return Err("node slug must not be empty".into());
    }
    if slug.len() > MAX_DECOMPOSE_NODE_SLUG_LEN {
        return Err(format!(
            "node slug '{slug}' exceeds {MAX_DECOMPOSE_NODE_SLUG_LEN} characters"
        ));
    }
    let bytes = slug.as_bytes();
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    let is_lower_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_lower_alnum(first) || !is_lower_alnum(last) {
        return Err(format!(
            "node slug '{slug}' must start and end with a lowercase ASCII letter or digit"
        ));
    }
    for &b in bytes {
        if !(is_lower_alnum(b) || b == b'-' || b == b'_') {
            return Err(format!(
                "node slug '{slug}' may only contain lowercase ASCII letters, digits, '-', or '_'"
            ));
        }
    }
    Ok(())
}

/// Render a canonical `<!-- tsf-decompose: parent=<n> node=<slug> -->` HTML marker.
pub fn render_decompose_marker(parent_issue_number: u64, node_slug: &str) -> String {
    format!("{DECOMPOSE_MARKER_PREFIX} parent={parent_issue_number} node={node_slug} -->")
}

/// Extract a trusted `<!-- tsf-decompose: parent=<n> node=<slug> -->` marker after stripping
/// `<untrusted_public_issue>` spans so untrusted public intake bodies can never spoof markers.
pub fn parse_decompose_marker(raw_text: &str) -> Option<DecomposeMarker> {
    let sanitized = strip_untrusted_public_issue_spans(raw_text);
    let mut rest = sanitized.as_str();
    let mut latest = None;

    while let Some(start) = rest.find(DECOMPOSE_MARKER_PREFIX) {
        let after_prefix = &rest[start + DECOMPOSE_MARKER_PREFIX.len()..];
        let Some(end) = after_prefix.find("-->") else {
            break;
        };
        let inner = after_prefix[..end].trim();
        let mut parent_num: Option<u64> = None;
        let mut node_slug: Option<String> = None;

        for token in inner.split_whitespace() {
            if let Some(val) = token.strip_prefix("parent=") {
                parent_num = val.parse::<u64>().ok().filter(|&n| n > 0);
            } else if let Some(val) = token.strip_prefix("node=")
                && validate_decompose_node_slug(val).is_ok()
            {
                node_slug = Some(val.to_string());
            }
        }

        if let (Some(parent_issue_number), Some(node_slug)) = (parent_num, node_slug) {
            latest = Some(DecomposeMarker {
                parent_issue_number,
                node_slug,
            });
        }
        rest = &after_prefix[end + 3..];
    }

    latest
}

/// Validate a [`DecomposePlanProposal`] (`1..=25` unique contract-complete nodes, zero cycles)
/// and return a deterministic topological ordering of child indices (`0..plan.children.len()`)
/// so upstream dependencies are always created/reconciled before downstream dependents.
pub fn topological_order_children(plan: &DecomposePlanProposal) -> Result<Vec<usize>, Vec<String>> {
    topological_order_children_with_ci_config(plan, None)
}

/// Validate a [`DecomposePlanProposal`] DAG & contracts with optional `[ci_automation]` policy
/// (ADR-0023, Fix #64), returning deterministic Kahn topological indices.
pub fn topological_order_children_with_ci_config(
    plan: &DecomposePlanProposal,
    ci_automation: Option<&crate::config::CiAutomationConfig>,
) -> Result<Vec<usize>, Vec<String>> {
    let mut errors = Vec::new();
    if plan.children.is_empty() || plan.children.len() > MAX_DECOMPOSE_CHILDREN {
        errors.push(format!(
            "DecomposePlan requires 1..={MAX_DECOMPOSE_CHILDREN} children (got {})",
            plan.children.len()
        ));
        return Err(errors);
    }

    let mut slug_to_index: BTreeMap<&str, usize> = BTreeMap::new();
    for (idx, child) in plan.children.iter().enumerate() {
        let raw_id = child.id.as_str();
        if raw_id.trim().is_empty() {
            errors.push(format!("children[{idx}].id must not be empty"));
        } else if let Err(slug_err) = validate_decompose_node_slug(raw_id) {
            errors.push(format!("children[{idx}].id: {slug_err}"));
        } else if slug_to_index.insert(raw_id, idx).is_some() {
            errors.push(format!("duplicate child id '{raw_id}'"));
        }

        if child.title.trim().is_empty() {
            errors.push(format!("children[{idx}].title must not be empty"));
        }
        if child.body_md.trim().is_empty() {
            errors.push(format!("children[{idx}].body_md must not be empty"));
        }

        let mut seen_ext_blockers = BTreeSet::new();
        for &ext_num in &child.external_blocked_by {
            if ext_num <= 0 {
                errors.push(format!(
                    "children[{idx}] ('{raw_id}'): external_blocked_by issue number must be > 0 (got {ext_num})"
                ));
            } else if !seen_ext_blockers.insert(ext_num) {
                errors.push(format!(
                    "children[{idx}] ('{raw_id}'): duplicate external_blocked_by issue #{ext_num}"
                ));
            }
        }

        match &child.contract {
            None => {
                errors.push(format!(
                    "children[{idx}] ('{raw_id}'): missing VerificationContract definition"
                ));
            }
            Some(contract) => {
                if contract.verifications.is_empty() {
                    errors.push(format!(
                        "children[{idx}] ('{raw_id}'): VerificationContract.verifications must contain at least 1 executable check"
                    ));
                }
                if let Err(contract_errs) = contract.validate() {
                    for cerr in contract_errs {
                        errors.push(format!("children[{idx}] ('{raw_id}'): {cerr}"));
                    }
                }
                if let Err(fp_errs) = crate::mcp::validate_must_touch_globs_for_ci_config(
                    &contract.must_touch_globs,
                    ci_automation,
                ) {
                    for ferr in fp_errs {
                        errors.push(format!("children[{idx}] ('{raw_id}'): {ferr}"));
                    }
                }
                for (b_idx, crit) in contract.behavioral_criteria.iter().enumerate() {
                    if crit.trim().is_empty() {
                        errors.push(format!(
                            "children[{idx}] ('{raw_id}'): VerificationContract.behavioral_criteria[{b_idx}] must not be empty"
                        ));
                    }
                }
            }
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let n = plan.children.len();
    let mut indegree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];

    for (child_idx, child) in plan.children.iter().enumerate() {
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
        order.push(idx);
        for &next_idx in &dependents[idx] {
            indegree[next_idx] -= 1;
            if indegree[next_idx] == 0 {
                queue.push_back(next_idx);
            }
        }
    }

    if order.len() != n {
        errors.push("DecomposePlan dependency graph contains a cycle".into());
        return Err(errors);
    }

    Ok(order)
}

/// Initial ticket readiness label applied to newly decomposed sub-issues (`#49` AC 3, Spec §2.1 #9).
pub const fn initial_decompose_child_label(autonomy_mode: AutonomyMode) -> &'static str {
    match autonomy_mode {
        AutonomyMode::HumanMerge => "tsf:intake",
        AutonomyMode::AutonomousSquash => "tsf:ready",
    }
}

/// Decoupled ticket readiness label evaluating `PlanAuthorization` strictly independently of
/// Project `AutonomyMode` (Spec §8.3, §8.7, ADR-0019).
///
/// - `Some(OperatorApproved { .. }) | Some(PolicyAuthorized { .. })` → `"tsf:ready"` **regardless
///   of `autonomy_mode`** (even on a Rung 0 `human_merge` Project).
/// - `Some(AwaitingOperator)` → `"tsf:proposed"` (held until operator approves the plan).
/// - `None` → preserves legacy `initial_decompose_child_label(autonomy_mode)` for existing callers/replay.
pub fn initial_decompose_child_label_with_plan_auth(
    autonomy_mode: AutonomyMode,
    plan_auth: Option<PlanAuthorization>,
) -> &'static str {
    match plan_auth {
        Some(PlanAuthorization::OperatorApproved { .. })
        | Some(PlanAuthorization::PolicyAuthorized { .. }) => "tsf:ready",
        Some(PlanAuthorization::AwaitingOperator) => "tsf:proposed",
        None => initial_decompose_child_label(autonomy_mode),
    }
}

/// Return `true` when `Decompose` should immediately promote and launch the unblocked root
/// frontier after establishing native `blocked_by` edges (Spec §8.3, ADR-0019).
pub fn plan_auth_promotes_immediately(
    autonomy_mode: AutonomyMode,
    plan_auth: Option<&PlanAuthorization>,
) -> bool {
    match plan_auth {
        Some(PlanAuthorization::OperatorApproved { .. })
        | Some(PlanAuthorization::PolicyAuthorized { .. }) => true,
        Some(PlanAuthorization::AwaitingOperator) => false,
        None => autonomy_mode == AutonomyMode::AutonomousSquash,
    }
}

/// Deterministically compute a canonical SHA-256 digest over a validated [`DecomposePlanProposal`]
/// for cryptographic binding in [`PlanAuthorization`] (`Spec §8.3`, `§8.6`).
pub fn compute_decompose_plan_sha256(plan: &DecomposePlanProposal) -> String {
    let mut children = plan.children.clone();
    children.sort_by(|a, b| a.id.cmp(&b.id));
    for child in &mut children {
        child.depends_on.sort();
        child.depends_on.dedup();
    }
    let payload = serde_json::json!({
        "rationale_md": plan.rationale_md.as_deref().unwrap_or("").trim(),
        "children": children,
    });
    let canonical = serde_json::to_vec(&payload).unwrap_or_default();
    sha256_hex(&canonical)
}

/// Canonical frozen snapshot of one materialized decomposed child issue used to detect
/// post-approval GitHub mutations (title, body, VerificationContract, or `blocked_by` edges)
/// during both initial frontier promotion (`approve_decompose_plan`) and incremental
/// reconciliation (`reconcile_feature_frontier`, Spec §8.3, ADR-0019).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveDecomposeChildSnapshot {
    pub issue_number: u64,
    pub node_slug: String,
    pub title: String,
    pub issue_body_sha256: String,
    pub contract_sha256: String,
    #[serde(default)]
    pub blocked_by_issue_numbers: Vec<u64>,
}

/// Persisted parent-level reconciled child DAG snapshot used to verify live GitHub child
/// titles, bodies, VerificationContracts, and `blocked_by` edges after plan approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenParentDagSnapshot {
    pub parent_issue_number: u64,
    pub live_dag_sha256: String,
    #[serde(default)]
    pub children: Vec<LiveDecomposeChildSnapshot>,
}

/// Persisted plan-authorization snapshot binding `(planning_revision, plan_sha256, spec_summary_md,
/// ticket_dag)` so live GitHub child contracts and edges can be hashed and verified against
/// `PlanAuthorization::plan_sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenPlanAuthSnapshot {
    pub planning_revision: u64,
    pub plan_sha256: String,
    pub spec_summary_md: String,
    #[serde(default)]
    pub ticket_dag: Vec<CheckpointTicketNode>,
}

/// Deterministically compute a canonical SHA-256 digest over materialized live child issue
/// contracts and dependency edges so post-approval GitHub edits fail closed.
pub fn compute_live_decompose_dag_sha256(children: &[LiveDecomposeChildSnapshot]) -> String {
    let mut sorted = children.to_vec();
    sorted.sort_by(|a, b| {
        a.issue_number
            .cmp(&b.issue_number)
            .then_with(|| a.node_slug.cmp(&b.node_slug))
    });
    for child in &mut sorted {
        child.blocked_by_issue_numbers.sort_unstable();
        child.blocked_by_issue_numbers.dedup();
    }
    let canonical = serde_json::to_vec(&sorted).unwrap_or_default();
    sha256_hex(&canonical)
}

/// Fail-closed verification comparing live GitHub child issue titles, bodies, VerificationContracts,
/// and `blocked_by` dependency edges against the frozen snapshot captured at decomposition/approval.
pub fn verify_live_decompose_dag_integrity(
    approved_issue_numbers: &[u64],
    expected: &[LiveDecomposeChildSnapshot],
    live: &[LiveDecomposeChildSnapshot],
) -> Result<(), String> {
    if approved_issue_numbers.is_empty() {
        return Err("approved_child_issue_numbers must not be empty".into());
    }
    let expected_map: BTreeMap<u64, &LiveDecomposeChildSnapshot> =
        expected.iter().map(|c| (c.issue_number, c)).collect();
    let live_map: BTreeMap<u64, &LiveDecomposeChildSnapshot> =
        live.iter().map(|c| (c.issue_number, c)).collect();

    let mut approved_sorted: Vec<u64> = approved_issue_numbers.to_vec();
    approved_sorted.sort_unstable();
    approved_sorted.dedup();

    let mut expected_subset = Vec::with_capacity(approved_sorted.len());
    let mut live_subset = Vec::with_capacity(approved_sorted.len());

    for num in approved_sorted {
        let Some(&exp) = expected_map.get(&num) else {
            return Err(format!(
                "approved child issue #{num} is missing from frozen approved plan snapshot"
            ));
        };
        let Some(&cur) = live_map.get(&num) else {
            return Err(format!(
                "approved child issue #{num} is missing from live GitHub sub-issues"
            ));
        };
        if cur.node_slug != exp.node_slug {
            return Err(format!(
                "post-approval DAG mutation on #{num}: node_slug changed from '{}' to '{}'",
                exp.node_slug, cur.node_slug
            ));
        }
        if cur.title != exp.title {
            return Err(format!(
                "post-approval DAG mutation on #{num}: title changed from '{}' to '{}'",
                exp.title, cur.title
            ));
        }
        if !exp.issue_body_sha256.is_empty() && cur.issue_body_sha256 != exp.issue_body_sha256 {
            return Err(format!(
                "post-approval DAG mutation on #{num}: issue body SHA-256 changed from '{}' to '{}'",
                exp.issue_body_sha256, cur.issue_body_sha256
            ));
        }
        if !exp.contract_sha256.is_empty() && cur.contract_sha256 != exp.contract_sha256 {
            return Err(format!(
                "post-approval DAG mutation on #{num}: VerificationContract SHA-256 changed from '{}' to '{}'",
                exp.contract_sha256, cur.contract_sha256
            ));
        }
        let mut exp_deps = exp.blocked_by_issue_numbers.clone();
        exp_deps.sort_unstable();
        exp_deps.dedup();
        let mut cur_deps = cur.blocked_by_issue_numbers.clone();
        cur_deps.sort_unstable();
        cur_deps.dedup();
        if cur_deps != exp_deps {
            return Err(format!(
                "post-approval DAG mutation on #{num}: blocked_by dependencies changed from {exp_deps:?} to {cur_deps:?}"
            ));
        }
        expected_subset.push(exp.clone());
        live_subset.push(cur.clone());
    }

    let exp_sha = compute_live_decompose_dag_sha256(&expected_subset);
    let cur_sha = compute_live_decompose_dag_sha256(&live_subset);
    if cur_sha != exp_sha {
        return Err(format!(
            "post-approval DAG digest mismatch: expected '{exp_sha}', live '{cur_sha}'"
        ));
    }
    Ok(())
}

fn strip_comment_blocks_with_prefix(input: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find(prefix) {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + prefix.len()..];
        let end_opt = if prefix == VERIFICATION_CONTRACT_MARKER_PREFIX {
            crate::contract::find_verification_contract_marker_end(after_prefix)
        } else {
            after_prefix.find("-->")
        };
        if let Some(end) = end_opt {
            rest = &after_prefix[end + 3..];
        } else {
            // Unclosed marker: drop remainder rather than leaving broken HTML comment.
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Returns `true` when `text` (issue body or explore prompt packet) carries a `tsf:decompose`
/// child marker (`<!-- tsf-decompose:` or `<!-- tsf-plan-item: decompose:`).
///
/// Decomposed child issues created under `tsf:intake` must remain parked quietly awaiting
/// `/tsf approve-plan` (and upstream blocker resolution) instead of firing automatic
/// `IntakeTriage` `Explore` runs against stale `main` before the plan is approved.
pub fn has_decompose_child_marker(text: &str) -> bool {
    text.contains(DECOMPOSE_MARKER_PREFIX) || text.contains("<!-- tsf-plan-item: decompose:")
}

/// Render the canonical GitHub issue body for a decomposed child sub-issue, stamping both
/// `<!-- tsf-decompose: parent=<n> node=<slug> -->` and `<!-- tsf-verification-contract ... -->`
/// idempotently (stripping any pre-existing markers or auto-generated header lines so retries
/// produce the exact same bytes).
pub fn render_decomposed_child_issue_body(
    parent_issue_number: u64,
    child: &ChildSpec,
    contract: &VerificationContract,
    blocker_issue_numbers: &[u64],
) -> String {
    let without_decompose =
        strip_comment_blocks_with_prefix(&child.body_md, DECOMPOSE_MARKER_PREFIX);
    let cleaned_markers =
        strip_comment_blocks_with_prefix(&without_decompose, VERIFICATION_CONTRACT_MARKER_PREFIX);

    let parent_line_prefix = format!("Part of #{parent_issue_number}");
    let filtered_lines: Vec<&str> = cleaned_markers
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !(trimmed.starts_with(&parent_line_prefix)
                && (trimmed == parent_line_prefix || trimmed.contains("Depends on")))
        })
        .collect();
    let core_body = filtered_lines.join("\n").trim().to_string();

    let decompose_marker = render_decompose_marker(parent_issue_number, &child.id);
    let contract_marker = render_verification_contract_marker(contract);

    let mut lineage_line = format!("Part of #{parent_issue_number}");
    if !blocker_issue_numbers.is_empty() {
        let mut sorted = blocker_issue_numbers.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let refs: Vec<String> = sorted.into_iter().map(|n| format!("#{n}")).collect();
        let _ = write!(&mut lineage_line, " · Depends on {}", refs.join(", "));
    }

    format!("{decompose_marker}\n\n{lineage_line}\n\n{core_body}\n\n{contract_marker}\n")
}

/// Candidate sub-issue inspected during `/tsf approve-plan` frontier batch-promotion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecomposeSubIssuePromotionCandidate {
    pub issue_number: u64,
    #[serde(default)]
    pub node_slug: Option<String>,
    pub is_open: bool,
    #[serde(default)]
    pub labels: Vec<String>,
    pub open_blockers: u32,
    pub issue_body_sha256: String,
}

/// Promoted frontier child ready for immediate `WorkItemWorkflow` kickoff (`open_blockers == 0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromotedFrontierChild {
    pub issue_number: u64,
    #[serde(default)]
    pub node_slug: Option<String>,
    pub issue_body_sha256: String,
}

/// Pure batch-promotion plan computed for `/tsf approve-plan` (and `autonomous_squash` frontier kickoff).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontierPromotionPlan {
    /// Open non-paused sub-issues promoted from `tsf:intake` / `tsf:proposed` to `tsf:ready`.
    pub promoted_issue_numbers: Vec<u64>,
    /// Subset of promoted open sub-issues that need `tsf:intake` removed on GitHub.
    pub remove_intake_issue_numbers: Vec<u64>,
    /// Subset of promoted open sub-issues that need `tsf:proposed` removed on GitHub (Spec §8.3).
    #[serde(default)]
    pub remove_proposed_issue_numbers: Vec<u64>,
    /// Subset of promoted open sub-issues that need `tsf:ready` added on GitHub.
    pub add_ready_issue_numbers: Vec<u64>,
    /// Open `tsf:ready` sub-issues with `open_blockers == 0` ready to start `Implement` immediately.
    pub unblocked_frontier: Vec<PromotedFrontierChild>,
    /// Open `tsf:ready` sub-issues with `open_blockers > 0` waiting for `issues.closed` / merge wakeups.
    pub blocked_issue_numbers: Vec<u64>,
}

/// Partition sub-issues of `<parent>` into label mutations, unblocked frontier items (`open_blockers == 0`),
/// and blocked downstream items (`open_blockers > 0`).
pub fn plan_frontier_promotion(
    candidates: &[DecomposeSubIssuePromotionCandidate],
) -> FrontierPromotionPlan {
    let mut plan = FrontierPromotionPlan::default();
    let mut sorted: Vec<&DecomposeSubIssuePromotionCandidate> = candidates.iter().collect();
    sorted.sort_by_key(|c| c.issue_number);

    for cand in sorted {
        if !cand.is_open {
            continue;
        }
        if cand.labels.iter().any(|l| l == "tsf:paused") {
            continue;
        }

        plan.promoted_issue_numbers.push(cand.issue_number);
        if cand.labels.iter().any(|l| l == "tsf:intake") {
            plan.remove_intake_issue_numbers.push(cand.issue_number);
        }
        if cand.labels.iter().any(|l| l == "tsf:proposed") {
            plan.remove_proposed_issue_numbers.push(cand.issue_number);
        }
        if !cand.labels.iter().any(|l| l == "tsf:ready") {
            plan.add_ready_issue_numbers.push(cand.issue_number);
        }

        if cand.open_blockers == 0 {
            plan.unblocked_frontier.push(PromotedFrontierChild {
                issue_number: cand.issue_number,
                node_slug: cand.node_slug.clone(),
                issue_body_sha256: cand.issue_body_sha256.clone(),
            });
        } else {
            plan.blocked_issue_numbers.push(cand.issue_number);
        }
    }

    plan
}

/// Partition sub-issues strictly honoring a frozen [`PlanAuthorization`] member set (Spec §8.3, ADR-0019):
/// - `None` preserves legacy [`plan_frontier_promotion`].
/// - `Some(AwaitingOperator)` promotes nothing (returns empty plan).
/// - `Some(OperatorApproved { approved_child_issue_numbers, .. } | PolicyAuthorized { approved_child_issue_numbers, .. })`
///   promotes ONLY candidates explicitly listed in `approved_child_issue_numbers` — an empty
///   authorized set fails closed and promotes ZERO children (never a wildcard promote-all!).
pub fn plan_frontier_promotion_for_authorization(
    candidates: &[DecomposeSubIssuePromotionCandidate],
    plan_auth: Option<&PlanAuthorization>,
) -> FrontierPromotionPlan {
    match plan_auth {
        None => plan_frontier_promotion(candidates),
        Some(PlanAuthorization::AwaitingOperator) => FrontierPromotionPlan::default(),
        Some(
            PlanAuthorization::OperatorApproved {
                approved_child_issue_numbers,
                ..
            }
            | PlanAuthorization::PolicyAuthorized {
                approved_child_issue_numbers,
                ..
            },
        ) => {
            if approved_child_issue_numbers.is_empty() {
                return FrontierPromotionPlan::default();
            }
            let allowed: BTreeSet<u64> = approved_child_issue_numbers.iter().copied().collect();
            let filtered: Vec<DecomposeSubIssuePromotionCandidate> = candidates
                .iter()
                .filter(|c| allowed.contains(&c.issue_number))
                .cloned()
                .collect();
            plan_frontier_promotion(&filtered)
        }
    }
}

/// Summary of an existing sub-issue injected into the `Decompose` prompt packet so retries or
/// re-runs preserve existing `node=<slug>` identifiers cleanly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecomposeExistingSubIssue {
    pub issue_number: u64,
    #[serde(default)]
    pub node_slug: Option<String>,
    pub title: String,
    pub state: String,
}

/// Input to [`build_decompose_prompt_packet`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecomposePromptPacketInput {
    pub owner: String,
    pub repo: String,
    pub parent_issue_number: u64,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub comments: Vec<PromptCommentInput>,
    #[serde(default)]
    pub discoveries: Vec<PromptDiscoveryInput>,
    #[serde(default)]
    pub existing_sub_issues: Vec<DecomposeExistingSubIssue>,
    #[serde(default)]
    pub glossary_excerpt: Option<String>,
    #[serde(default)]
    pub adr_summary: Option<String>,
}

/// Bounded `<= 32 KiB` `/run/context/workitem.md` prompt packet built for `Decompose`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecomposePromptPacket {
    pub markdown: String,
    pub issue_body_sha256: String,
    pub included_comments: usize,
    pub stripped_bot_comments: usize,
    pub included_discoveries: usize,
    pub discoveries_bytes: usize,
}

/// System prompt for the `Decompose` Task (`heavy` `--effort high`, Spec §2.1 #9, ADR-0013).
pub fn build_decompose_system_prompt(
    owner: &str,
    repo: &str,
    parent_issue_number: u64,
    base_sha: &str,
) -> String {
    format!(
        "You are executing the read-only Decompose Task (heavy --effort high) for {owner}/{repo} \
parent spec issue #{parent_issue_number} at base {base_sha}. \
Inspect /workspace/{repo} (including GLOSSARY.md, docs/adr/, and .tsf.toml or /run/context/tsf.toml), /run/context/workitem.md, \
and slice the specification into 1..=25 acyclic, vertical-slice ChildSpec nodes. \
Every ChildSpec MUST use a unique lowercase slug id ([a-z0-9][a-z0-9_-]*), preserve any existing \
reconciled sub-issue node=<slug> ids when updating a plan, declare minimal depends_on sibling slugs, \
declare external_blocked_by (existing GitHub issue numbers outside this plan that must close before \
this child can start, e.g. cross-epic prerequisites), and \
include a complete VerificationContract (expected_change_kind, >= 1 non-empty executable verifications, \
must_touch_globs / must_not_modify_globs invariance boundaries, explicit target filepaths and public \
interfaces whenever downstream children depend on it, and balanced positive/negative behavioral_criteria). \
Vertical-slice complexity ceiling: keep every ChildSpec narrowly focused on 1..=2 cohesive behaviors so \
each PR converges cleanly under cold adversarial verification — NEVER bundle 4+ tightly coupled stateful \
runtime/engine subsystems (for example, journal/replay core + timers + activities + cancellation scopes + \
patching + failure routing) into a single monolithic ChildSpec; instead create a foundational ChildSpec \
for the core state-machine/replay invariant first and layer additional capabilities on top via depends_on. \
Host-enforced ForbiddenPath guardrails: (1) agent runs may NEVER modify `.github/workflows/**` or `.agents/**`, \
so NEVER put `.github/workflows/**` in must_touch_globs or require editing workflow YAML in a ChildSpec — wire \
new verification through repo scripts or additive checks and note any human-only CI workflow \
hook as a manual follow-up; (2) when factory config is host-owned (`/run/context/tsf.toml`), NEVER put \
`.tsf.toml` or `.tsf/**` in must_touch_globs or require editing them; for repo-local `.tsf.toml` under \
`autonomous_squash`, edits may ONLY append new `[[checks]]` steps and may NEVER modify/relax existing \
`[[checks]]` commands or widen `[adversarial].allow_untested_globs`. \
Do NOT create git commits; finish by calling submit_proposal(DecomposePlan)."
    )
}

/// Build a deterministic `<= 32 KiB` prompt packet for `Decompose` containing:
/// - Parent specification ticket title & body (`issue_body_sha256`),
/// - Existing sub-issues (with any `<!-- tsf-decompose -->` node slugs),
/// - Optional `GLOSSARY.md` & `docs/adr/` excerpts,
/// - Human comments (bot status comments stripped), and
/// - Active `<project>/discoveries` (`<= 20` entries, `<= 8 KiB`; `<project>/ci-health` hidden per Spec §1.5).
pub fn build_decompose_prompt_packet(input: &DecomposePromptPacketInput) -> DecomposePromptPacket {
    let issue_body_sha256 = compute_issue_body_sha256(&input.body);

    let rendered_blackboard = render_evidence_blackboard_for_role(
        AgentTaskRole::Decompose,
        &EvidenceBlackboardInput {
            discoveries: input.discoveries.clone(),
            ci_health: Vec::new(),
        },
    );
    let discoveries_section = rendered_blackboard.markdown;
    let included_discoveries = rendered_blackboard.included_discoveries;
    let discoveries_bytes = rendered_blackboard.discoveries_bytes;

    let mut stripped_bot_comments = 0usize;
    let mut human_comments: Vec<&PromptCommentInput> = Vec::new();
    for comment in &input.comments {
        if is_bot_status_comment(&comment.body) {
            stripped_bot_comments += 1;
        } else if !comment.body.trim().is_empty() {
            human_comments.push(comment);
        }
    }

    let mut header = String::new();
    let _ = writeln!(
        &mut header,
        "# Decompose Spec Ticket #{}: {}\n",
        input.parent_issue_number,
        input.title.trim()
    );
    let _ = writeln!(&mut header, "- **Repository**: `{}/{}`", input.owner, input.repo);
    let _ = writeln!(&mut header, "- **Issue Body SHA-256**: `{issue_body_sha256}`\n");

    if !input.existing_sub_issues.is_empty() {
        header.push_str("## Existing Reconciled Sub-Issues\n\n");
        for sub in &input.existing_sub_issues {
            let slug_note = sub
                .node_slug
                .as_deref()
                .map(|s| format!(" (`node={s}`)"))
                .unwrap_or_default();
            let _ = writeln!(
                &mut header,
                "- #{} [{}]{}: {}",
                sub.issue_number,
                sub.state,
                slug_note,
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
        header.push_str("## Domain Glossary Excerpt (`GLOSSARY.md`)\n\n");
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

    header.push_str("## Parent Ticket Specification\n\n");

    let mut comments_section = String::new();
    let mut included_comments = 0usize;
    if !human_comments.is_empty() {
        comments_section.push_str("\n## Clarifications & Operator Notes\n\n");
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
        let comments_budget = comments_section.len().min(remaining / 3);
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

    DecomposePromptPacket {
        markdown,
        issue_body_sha256,
        included_comments,
        stripped_bot_comments,
        included_discoveries,
        discoveries_bytes,
    }
}

/// Summary row for rendering `<parent>`'s quiet pinned status comment after `Decompose`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciledDecomposeNodeSummary {
    pub node_slug: String,
    pub issue_number: u64,
    pub issue_database_id: u64,
    pub title: String,
    pub created: bool,
    #[serde(default)]
    pub blocked_by_issue_numbers: Vec<u64>,
    pub initial_label: String,
    pub contract_sha256: String,
}

/// Render a quiet Markdown status summary for `<parent>`'s single pinned status comment.
pub fn render_decompose_pinned_summary(
    parent_issue_number: u64,
    autonomy_mode: AutonomyMode,
    nodes: &[ReconciledDecomposeNodeSummary],
    frontier_started: &[u64],
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "**Decompose Plan Reconciled** (`{}` sub-issue(s) for #{parent_issue_number})\n",
        nodes.len()
    );
    for node in nodes {
        let action = if node.created { "created" } else { "reconciled" };
        let deps = if node.blocked_by_issue_numbers.is_empty() {
            "frontier (unblocked)".to_string()
        } else {
            let list: Vec<String> = node
                .blocked_by_issue_numbers
                .iter()
                .map(|n| format!("#{n}"))
                .collect();
            format!("blocked by {}", list.join(", "))
        };
        let _ = writeln!(
            &mut out,
            "- `{}` → #{} ({action}, `{}`, {deps}): {}",
            node.node_slug, node.issue_number, node.initial_label, node.title
        );
    }
    out.push('\n');
    match autonomy_mode {
        AutonomyMode::HumanMerge => {
            out.push_str(
                "All sub-issues landed as `tsf:intake`. Comment `/tsf approve-plan` to batch-promote them to `tsf:ready` and launch unblocked frontier Work items.",
            );
        }
        AutonomyMode::AutonomousSquash => {
            let started_refs: Vec<String> =
                frontier_started.iter().map(|n| format!("#{n}")).collect();
            let _ = write!(
                &mut out,
                "Autonomous mode active: sub-issues promoted to `tsf:ready` (started frontier: {}).",
                if started_refs.is_empty() {
                    "none".into()
                } else {
                    started_refs.join(", ")
                }
            );
        }
    }
    out
}

/// Render a quiet Markdown status summary for `<parent>`'s single pinned status comment,
/// reflecting decoupled [`PlanAuthorization`] independently of Project [`AutonomyMode`] (Spec §8.3, §8.7).
pub fn render_decompose_pinned_summary_with_plan_auth(
    parent_issue_number: u64,
    autonomy_mode: AutonomyMode,
    plan_auth: Option<&PlanAuthorization>,
    nodes: &[ReconciledDecomposeNodeSummary],
    frontier_started: &[u64],
) -> String {
    let Some(auth) = plan_auth else {
        return render_decompose_pinned_summary(
            parent_issue_number,
            autonomy_mode,
            nodes,
            frontier_started,
        );
    };
    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "**Decompose Plan Reconciled** (`{}` sub-issue(s) for #{parent_issue_number})\n",
        nodes.len()
    );
    for node in nodes {
        let action = if node.created { "created" } else { "reconciled" };
        let deps = if node.blocked_by_issue_numbers.is_empty() {
            "frontier (unblocked)".to_string()
        } else {
            let list: Vec<String> = node
                .blocked_by_issue_numbers
                .iter()
                .map(|n| format!("#{n}"))
                .collect();
            format!("blocked by {}", list.join(", "))
        };
        let _ = writeln!(
            &mut out,
            "- `{}` → #{} ({action}, `{}`, {deps}): {}",
            node.node_slug, node.issue_number, node.initial_label, node.title
        );
    }
    out.push('\n');
    let merge_note = match autonomy_mode {
        AutonomyMode::HumanMerge => "Project PR merge authority remains `human_merge`.",
        AutonomyMode::AutonomousSquash => "Project PR merge authority is `autonomous_squash`.",
    };
    match auth {
        PlanAuthorization::AwaitingOperator => {
            let _ = write!(
                &mut out,
                "Plan authorization is `awaiting_operator`: sub-issues landed as `tsf:proposed`. Approve the checkpoint plan to promote unblocked frontier Work items. {merge_note}"
            );
        }
        PlanAuthorization::OperatorApproved {
            planning_revision, ..
        }
        | PlanAuthorization::PolicyAuthorized {
            planning_revision, ..
        } => {
            let started_refs: Vec<String> =
                frontier_started.iter().map(|n| format!("#{n}")).collect();
            let _ = write!(
                &mut out,
                "Plan authorization `{}` (rev {planning_revision}): unblocked frontier promoted to `tsf:ready` (started frontier: {}). {merge_note}",
                auth.state_str(),
                if started_refs.is_empty() {
                    "none".into()
                } else {
                    started_refs.join(", ")
                }
            );
        }
    }
    out
}

#[cfg(test)]
mod plan_auth_tests {
    use super::*;

    #[test]
    fn initial_decompose_child_label_decouples_plan_auth_from_autonomy_mode() {
        // Legacy None preserves AutonomyMode behavior
        assert_eq!(
            initial_decompose_child_label_with_plan_auth(AutonomyMode::HumanMerge, None),
            "tsf:intake"
        );
        assert_eq!(
            initial_decompose_child_label_with_plan_auth(AutonomyMode::AutonomousSquash, None),
            "tsf:ready"
        );

        // AwaitingOperator always yields tsf:proposed regardless of AutonomyMode
        assert_eq!(
            initial_decompose_child_label_with_plan_auth(
                AutonomyMode::HumanMerge,
                Some(PlanAuthorization::AwaitingOperator)
            ),
            "tsf:proposed"
        );
        assert_eq!(
            initial_decompose_child_label_with_plan_auth(
                AutonomyMode::AutonomousSquash,
                Some(PlanAuthorization::AwaitingOperator)
            ),
            "tsf:proposed"
        );

        // OperatorApproved & PolicyAuthorized always yield tsf:ready EVEN ON HumanMerge!
        let op = PlanAuthorization::OperatorApproved {
            planning_revision: 1,
            plan_sha256: "abc".into(),
            approved_child_issue_numbers: vec![101, 102],
        };
        let policy = PlanAuthorization::PolicyAuthorized {
            planning_revision: 1,
            plan_sha256: "abc".into(),
            approved_child_issue_numbers: vec![101, 102],
        };
        assert_eq!(
            initial_decompose_child_label_with_plan_auth(AutonomyMode::HumanMerge, Some(op)),
            "tsf:ready"
        );
        assert_eq!(
            initial_decompose_child_label_with_plan_auth(AutonomyMode::HumanMerge, Some(policy)),
            "tsf:ready"
        );
    }

    #[test]
    fn frontier_promotion_enforces_frozen_approved_child_set() {
        let candidates = vec![
            DecomposeSubIssuePromotionCandidate {
                issue_number: 101,
                node_slug: Some("a".into()),
                is_open: true,
                labels: vec!["tsf:proposed".into()],
                open_blockers: 0,
                issue_body_sha256: "sha1".into(),
            },
            DecomposeSubIssuePromotionCandidate {
                issue_number: 102,
                node_slug: Some("b".into()),
                is_open: true,
                labels: vec!["tsf:proposed".into()],
                open_blockers: 1,
                issue_body_sha256: "sha2".into(),
            },
            DecomposeSubIssuePromotionCandidate {
                issue_number: 999,
                node_slug: Some("rogue".into()),
                is_open: true,
                labels: vec!["tsf:proposed".into()],
                open_blockers: 0,
                issue_body_sha256: "sha999".into(),
            },
        ];

        // AwaitingOperator promotes nothing
        let empty = plan_frontier_promotion_for_authorization(
            &candidates,
            Some(&PlanAuthorization::AwaitingOperator),
        );
        assert!(empty.promoted_issue_numbers.is_empty());
        assert!(empty.unblocked_frontier.is_empty());

        // Frozen approved_child_issue_numbers strictly ignores unapproved #999
        let auth = PlanAuthorization::OperatorApproved {
            planning_revision: 1,
            plan_sha256: "plan-sha".into(),
            approved_child_issue_numbers: vec![101, 102],
        };
        let promo = plan_frontier_promotion_for_authorization(&candidates, Some(&auth));
        assert_eq!(promo.promoted_issue_numbers, vec![101, 102]);
        assert_eq!(promo.remove_proposed_issue_numbers, vec![101, 102]);
        assert_eq!(
            promo
                .unblocked_frontier
                .iter()
                .map(|c| c.issue_number)
                .collect::<Vec<_>>(),
            vec![101]
        );
        assert_eq!(promo.blocked_issue_numbers, vec![102]);

        // Empty approved_child_issue_numbers MUST fail closed (promote ZERO children, never wildcard!).
        for empty_auth in [
            PlanAuthorization::OperatorApproved {
                planning_revision: 1,
                plan_sha256: "plan-sha".into(),
                approved_child_issue_numbers: vec![],
            },
            PlanAuthorization::PolicyAuthorized {
                planning_revision: 1,
                plan_sha256: "plan-sha".into(),
                approved_child_issue_numbers: vec![],
            },
        ] {
            let zero = plan_frontier_promotion_for_authorization(&candidates, Some(&empty_auth));
            assert!(zero.promoted_issue_numbers.is_empty());
            assert!(zero.unblocked_frontier.is_empty());
            assert!(zero.blocked_issue_numbers.is_empty());
            assert!(zero.add_ready_issue_numbers.is_empty());
        }
    }

    #[test]
    fn verify_live_decompose_dag_integrity_rejects_post_approval_mutations() {
        let base = vec![
            LiveDecomposeChildSnapshot {
                issue_number: 101,
                node_slug: "root-a".into(),
                title: "Root A".into(),
                issue_body_sha256: "body-101".into(),
                contract_sha256: "contract-101".into(),
                blocked_by_issue_numbers: vec![],
            },
            LiveDecomposeChildSnapshot {
                issue_number: 102,
                node_slug: "dep-b".into(),
                title: "Dep B".into(),
                issue_body_sha256: "body-102".into(),
                contract_sha256: "contract-102".into(),
                blocked_by_issue_numbers: vec![101],
            },
        ];

        assert!(verify_live_decompose_dag_integrity(&[101, 102], &base, &base).is_ok());

        // Title edit fails closed
        let mut mutated_title = base.clone();
        mutated_title[0].title = "Root A (tampered)".into();
        assert!(verify_live_decompose_dag_integrity(&[101, 102], &base, &mutated_title).is_err());

        // Body/contract edit fails closed
        let mut mutated_body = base.clone();
        mutated_body[1].issue_body_sha256 = "body-102-tampered".into();
        assert!(verify_live_decompose_dag_integrity(&[101, 102], &base, &mutated_body).is_err());

        // Dependency edge removal fails closed
        let mut mutated_edge = base.clone();
        mutated_edge[1].blocked_by_issue_numbers.clear();
        assert!(verify_live_decompose_dag_integrity(&[101, 102], &base, &mutated_edge).is_err());

        // Empty approved set fails closed
        assert!(verify_live_decompose_dag_integrity(&[], &base, &base).is_err());
    }
}
