//! Immutable per-Work-item `VerificationContract` parsing, `<untrusted_public_issue>` stripping,
//! `contract_sha256` hashing, `base_sha`-anchored `.tsf.toml` floor evaluation, interactive UI
//! `ContractCheck` validation, and single-line greppable `ERROR` failure summaries (`#46`, ADR-0013).
//!
//! Strictly pure and deterministic (`BTreeMap`/`BTreeSet` only, zero I/O, zero `u64`/`usize` in
//! `JsonSchema` types so `claude` and `agy` Draft-07 schema validators never emit `"uint64"`).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{
    AdversarialConfig, AdversarialProbeMode, AutonomyMode, CheckStepConfig, CheckTier, ClimbConfig,
    ClimbDirection, EvidenceConfig, PerfGuardConfig, PerfGuardMode, PerfOptimizeConfig, RepoConfig,
    TriageConfig,
};
use crate::execution_plan::{ResourceTier, RunnerArch, RunnerOs};
use crate::fault::FaultCode;
use crate::implement::{PromptCommentInput, is_bot_status_comment};
use crate::mcp::{ChangeKind, CodeChangeProposal, glob_match, validate_glob_pattern};
use crate::triage::sha256_hex;

/// HTML comment prefix embedding an immutable JSON `VerificationContract` in a ticket body or
/// pre-code `Explore` comment (`<!-- tsf-verification-contract ... -->`, ADR-0013).
pub const VERIFICATION_CONTRACT_MARKER_PREFIX: &str = "<!-- tsf-verification-contract";

const fn default_hermetic_tier() -> CheckTier {
    CheckTier::Hermetic
}

/// One executable per-Work-item verification step locked inside a [`VerificationContract`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ContractCheck {
    /// Human/log-readable step identifier (auto-derived if empty).
    #[serde(default)]
    pub name: String,
    /// Shell command or test-target selector executed in clean-room `Check` (and on `base_sha`
    /// during Stage-1 `Adversarial verification` when `expect_fail_on_base == true`).
    pub cmd: String,
    /// Execution environment tier (`"hermetic"` | `"host"` | `"simulator"`).
    #[serde(default = "default_hermetic_tier")]
    pub tier: CheckTier,
    /// When `true`, Stage-1 `Adversarial verification` executes `cmd` on `base_sha` and requires
    /// a non-zero exit on `base_sha` paired with a zero exit on `head_sha`.
    #[serde(default)]
    pub expect_fail_on_base: bool,
}

impl ContractCheck {
    /// Deterministic step name used in `Check` logs and `CheckStepResult` (`contract:<name>`).
    pub fn effective_name(&self, index: usize) -> String {
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            format!("contract-check-{}", index + 1)
        } else {
            trimmed.to_string()
        }
    }
}

/// Immutable per-Work-item `Verification contract` fixed before `Implement` writes code (ADR-0013).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerificationContract {
    /// Expected change category locking `CodeChange.change_kind` and Stage-1 `Red-on-Base` rules.
    pub expected_change_kind: ChangeKind,
    /// Executable per-Work-item verification commands run after repo-wide `.tsf.toml` `[[checks]]`.
    #[serde(default)]
    pub verifications: Vec<ContractCheck>,
    /// Repository-relative globs where each glob must match at least one modified path.
    #[serde(default)]
    pub must_touch_globs: Vec<String>,
    /// Repository-relative globs locked against any modification (`PolicyStop:ForbiddenPath`).
    #[serde(default)]
    pub must_not_modify_globs: Vec<String>,
    /// Balanced positive and negative behavioral criteria passed across the cold barrier to
    /// `Adversarial verification` and `Automated review`.
    #[serde(default)]
    pub behavioral_criteria: Vec<String>,
}

impl VerificationContract {
    /// Validate structural invariants of a parsed `VerificationContract`.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        for (idx, v) in self.verifications.iter().enumerate() {
            if v.cmd.trim().is_empty() {
                errors.push(format!(
                    "VerificationContract.verifications[{idx}].cmd must not be empty"
                ));
            }
        }
        for (idx, g) in self.must_touch_globs.iter().enumerate() {
            if g.trim().is_empty() {
                errors.push(format!(
                    "VerificationContract.must_touch_globs[{idx}] must not be empty"
                ));
            } else if let Err(err) = validate_glob_pattern(g) {
                errors.push(format!(
                    "VerificationContract.must_touch_globs[{idx}] invalid glob '{g}': {err}"
                ));
            }
        }
        for (idx, g) in self.must_not_modify_globs.iter().enumerate() {
            if g.trim().is_empty() {
                errors.push(format!(
                    "VerificationContract.must_not_modify_globs[{idx}] must not be empty"
                ));
            } else if let Err(err) = validate_glob_pattern(g) {
                errors.push(format!(
                    "VerificationContract.must_not_modify_globs[{idx}] invalid glob '{g}': {err}"
                ));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

/// Parsed `VerificationContract` together with its canonical SHA-256 hex digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedVerificationContract {
    pub contract: VerificationContract,
    pub contract_sha256: String,
}

/// Errors encountered when parsing a trusted `<!-- tsf-verification-contract ... -->` block.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContractParseError {
    #[error("unclosed <!-- tsf-verification-contract HTML comment marker")]
    UnclosedMarker,
    #[error("invalid VerificationContract JSON inside <!-- tsf-verification-contract -->: {0}")]
    InvalidJson(String),
    #[error("invalid VerificationContract fields: {0}")]
    ValidationFailed(String),
}

/// Strip all `<untrusted_public_issue ...>...</untrusted_public_issue>` spans (case-insensitive,
/// handling nested tags and stripping unclosed `<untrusted_public_issue` tags to EOF) BEFORE
/// scanning ticket text for `<!-- tsf-verification-contract ... -->` blocks (ADR-0013).
pub fn strip_untrusted_public_issue_spans(text: &str) -> String {
    const OPEN_PREFIX: &str = "<untrusted_public_issue";
    const CLOSE_PREFIX: &str = "</untrusted_public_issue";

    let lower = text.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut depth = 0usize;

    while cursor < bytes.len() {
        let next_open = lower[cursor..]
            .find(OPEN_PREFIX)
            .map(|rel| cursor + rel)
            .filter(|&pos| {
                let after = pos + OPEN_PREFIX.len();
                after == bytes.len()
                    || bytes[after] == b'>'
                    || bytes[after].is_ascii_whitespace()
                    || bytes[after] == b'/'
            });
        let next_close = lower[cursor..]
            .find(CLOSE_PREFIX)
            .map(|rel| cursor + rel)
            .filter(|&pos| {
                let after = pos + CLOSE_PREFIX.len();
                after < bytes.len() && (bytes[after] == b'>' || bytes[after].is_ascii_whitespace())
            });

        if depth == 0 {
            match next_open {
                Some(open_pos) => {
                    out.push_str(&text[cursor..open_pos]);
                    if let Some(gt_rel) = lower[open_pos..].find('>') {
                        depth = 1;
                        cursor = open_pos + gt_rel + 1;
                    } else {
                        // Unclosed `<untrusted_public_issue` tag: fail closed by dropping to EOF.
                        break;
                    }
                }
                None => {
                    out.push_str(&text[cursor..]);
                    break;
                }
            }
        } else {
            match (next_open, next_close) {
                (Some(open_pos), Some(close_pos)) if open_pos < close_pos => {
                    if let Some(gt_rel) = lower[open_pos..].find('>') {
                        depth += 1;
                        cursor = open_pos + gt_rel + 1;
                    } else {
                        break;
                    }
                }
                (_, Some(close_pos)) => {
                    if let Some(gt_rel) = lower[close_pos..].find('>') {
                        depth -= 1;
                        cursor = close_pos + gt_rel + 1;
                    } else {
                        break;
                    }
                }
                (_, None) => {
                    // Unclosed `<untrusted_public_issue>` span: fail closed by dropping to EOF.
                    break;
                }
            }
        }
    }

    out
}

/// Compute the deterministic canonical SHA-256 hex digest of a [`VerificationContract`].
pub fn compute_contract_sha256(contract: &VerificationContract) -> String {
    let canonical = serde_json::to_vec(contract)
        .expect("VerificationContract canonical JSON serialization cannot fail");
    sha256_hex(&canonical)
}

/// Render a [`VerificationContract`] as a canonical `<!-- tsf-verification-contract ... -->` HTML marker.
///
/// Escapes `-->` and `<!--` using standard RFC 8259 JSON `\uXXXX` escapes so literal HTML
/// comment tokens or arrows inside contract strings (e.g. `<!-- example: unchecked -->`)
/// never prematurely terminate the enclosing HTML comment in GitHub Markdown or on round-trip
/// parsing.
pub fn render_verification_contract_marker(contract: &VerificationContract) -> String {
    let json = serde_json::to_string_pretty(contract)
        .expect("VerificationContract JSON serialization cannot fail")
        .replace("-->", "--\\u003e")
        .replace("<!--", "\\u003c!--");
    format!("{VERIFICATION_CONTRACT_MARKER_PREFIX}\n{json}\n-->")
}

/// Find the byte offset of the closing `-->` delimiter for a `<!-- tsf-verification-contract`
/// marker without truncating on literal `-->` substrings inside JSON string values.
pub fn find_verification_contract_marker_end(after_prefix: &str) -> Option<usize> {
    let bytes = after_prefix.as_bytes();
    let mut in_string = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if b == b'-' && bytes[i..].starts_with(b"-->") {
            return Some(i);
        }
        i += 1;
    }
    // Fallback for malformed markers containing an unclosed quote before `-->` so callers fail
    // closed with `InvalidJson` rather than silently misreporting `UnclosedMarker`.
    after_prefix.find("-->")
}

/// Extract and validate a trusted `<!-- tsf-verification-contract ... -->` JSON block after
/// stripping all `<untrusted_public_issue>` spans.
///
/// If multiple trusted markers appear (e.g., an operator or pre-code `Explore` superseded an
/// earlier draft), the last valid trusted marker wins; any malformed trusted marker fails closed.
pub fn parse_verification_contract(
    raw_text: &str,
) -> Result<Option<ParsedVerificationContract>, ContractParseError> {
    let sanitized = strip_untrusted_public_issue_spans(raw_text);
    let mut rest = sanitized.as_str();
    let mut latest: Option<ParsedVerificationContract> = None;

    while let Some(start) = rest.find(VERIFICATION_CONTRACT_MARKER_PREFIX) {
        let after_prefix = &rest[start + VERIFICATION_CONTRACT_MARKER_PREFIX.len()..];
        // Ensure marker boundary (whitespace, `:`, `{`, or newline) so longer prefixes don't collide.
        if let Some(first_ch) = after_prefix.chars().next()
            && !first_ch.is_whitespace()
            && first_ch != ':'
            && first_ch != '{'
        {
            rest = after_prefix;
            continue;
        }
        let Some(end) = find_verification_contract_marker_end(after_prefix) else {
            return Err(ContractParseError::UnclosedMarker);
        };
        let raw_inner = after_prefix[..end].trim();
        let json_slice = raw_inner.strip_prefix(':').unwrap_or(raw_inner).trim();
        let contract: VerificationContract = serde_json::from_str(json_slice)
            .map_err(|e| ContractParseError::InvalidJson(e.to_string()))?;
        if let Err(errs) = contract.validate() {
            return Err(ContractParseError::ValidationFailed(errs.join("; ")));
        }
        let contract_sha256 = compute_contract_sha256(&contract);
        latest = Some(ParsedVerificationContract {
            contract,
            contract_sha256,
        });
        rest = &after_prefix[end + 3..];
    }

    Ok(latest)
}

/// Resolve a Work item's trusted [`VerificationContract`] from `issue_body` first, falling back
/// to trusted factory/operator comments (`is_bot`, `*[bot]`, or `operator_login`, excluding pinned
/// status comments) when `issue_body` has no embedded contract (e.g. pre-code `Explore` comment).
/// Untrusted third-party comments and `<untrusted_public_issue>` spans are never trusted.
pub fn resolve_workitem_verification_contract(
    issue_body: &str,
    comments: &[PromptCommentInput],
    operator_login: &str,
) -> Result<Option<ParsedVerificationContract>, ContractParseError> {
    if let Some(from_body) = parse_verification_contract(issue_body)? {
        return Ok(Some(from_body));
    }
    let current_body_sha = crate::implement::compute_issue_body_sha256(issue_body);
    let mut latest_trusted = None;
    for comment in comments {
        if is_bot_status_comment(&comment.body) {
            continue;
        }
        let trusted_author = comment.is_bot
            || comment.author.ends_with("[bot]")
            || (!operator_login.is_empty()
                && comment.author.eq_ignore_ascii_case(operator_login));
        if !trusted_author {
            continue;
        }
        if let Some(parsed) = parse_verification_contract(&comment.body)? {
            // If a bot-synthesized `Explore` comment stamped `(issue_body_sha256, contract_sha256)`
            // for an OLDER `issue_body` and the human has NOT edited the contract in-place
            // (`parsed.contract_sha256 == marker.contract_sha256`), treat that untouched bot
            // contract as superseded by the edited ticket body (`#47` AC 4).
            if let Some(marker) = crate::explore::parse_explore_report_marker(&comment.body)
                && marker.issue_body_sha256 != current_body_sha
                && marker.contract_sha256.as_deref() == Some(parsed.contract_sha256.as_str())
            {
                continue;
            }
            latest_trusted = Some(parsed);
        }
    }
    Ok(latest_trusted)
}

/// Format a compact Markdown summary of a locked [`VerificationContract`] for prompt packets
/// (including positive & negative `behavioral_criteria` across cold barriers).
pub fn render_contract_prompt_section(
    contract: &VerificationContract,
    contract_sha256: &str,
) -> String {
    let mut out = String::new();
    out.push_str("## Locked Verification Contract\n\n");
    let _ = writeln!(&mut out, "- **Contract SHA-256**: `{contract_sha256}`");
    let kind_json = serde_json::to_string(&contract.expected_change_kind)
        .unwrap_or_else(|_| "\"unknown\"".into());
    let _ = writeln!(
        &mut out,
        "- **Expected Change Kind**: `{}`",
        kind_json.trim_matches('"')
    );
    if !contract.must_touch_globs.is_empty() {
        let _ = writeln!(
            &mut out,
            "- **Must Touch Globs**: `{}`",
            contract.must_touch_globs.join("`, `")
        );
    }
    if !contract.must_not_modify_globs.is_empty() {
        let _ = writeln!(
            &mut out,
            "- **Must Not Modify Globs**: `{}`",
            contract.must_not_modify_globs.join("`, `")
        );
    }
    if !contract.verifications.is_empty() {
        out.push_str("- **Executable Verifications**:\n");
        for (idx, check) in contract.verifications.iter().enumerate() {
            let tier_json =
                serde_json::to_string(&check.tier).unwrap_or_else(|_| "\"hermetic\"".into());
            let _ = writeln!(
                &mut out,
                "  - `{}` (`tier={}`, `expect_fail_on_base={}`): `{}`",
                check.effective_name(idx),
                tier_json.trim_matches('"'),
                check.expect_fail_on_base,
                check.cmd.trim()
            );
        }
    }
    if !contract.behavioral_criteria.is_empty() {
        out.push_str("- **Behavioral Criteria**:\n");
        for crit in &contract.behavioral_criteria {
            let _ = writeln!(&mut out, "  - {}", crit.trim());
        }
    }
    out.push('\n');
    out
}

/// Structured failure returned when a [`CodeChangeProposal`] or its modified paths violate the
/// Work item's immutable [`VerificationContract`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractValidationFailure {
    pub fault_code: FaultCode,
    pub errors: Vec<String>,
}

fn change_kind_str(kind: ChangeKind) -> &'static str {
    match kind {
        ChangeKind::Bugfix => "bugfix",
        ChangeKind::NewFeature => "new_feature",
        ChangeKind::Refactor => "refactor",
        ChangeKind::Chore => "chore",
    }
}

/// Synchronously enforce `CodeChange.change_kind == contract.expected_change_kind` plus
/// `must_touch_globs` and `must_not_modify_globs` invariance boundaries (`#46` AC 1).
pub fn validate_code_change_against_contract(
    proposal: &CodeChangeProposal,
    changed_paths: &[String],
    contract: &VerificationContract,
) -> Result<(), ContractValidationFailure> {
    let mut errors = Vec::new();
    let mut hit_forbidden_path = false;

    let normalized_paths: Vec<&str> = changed_paths
        .iter()
        .map(|p| p.trim().trim_start_matches("./"))
        .filter(|p| !p.is_empty())
        .collect();

    if proposal.change_kind != contract.expected_change_kind {
        errors.push(format!(
            "CodeChange.change_kind '{}' does not match VerificationContract.expected_change_kind '{}'",
            change_kind_str(proposal.change_kind),
            change_kind_str(contract.expected_change_kind),
        ));
    }

    for raw_glob in &contract.must_not_modify_globs {
        let pat = raw_glob.trim();
        if pat.is_empty() {
            continue;
        }
        for &path in &normalized_paths {
            if glob_match(pat, path) {
                hit_forbidden_path = true;
                errors.push(format!(
                    "ForbiddenPath: modified path '{path}' matches VerificationContract.must_not_modify_globs '{pat}'"
                ));
            }
        }
    }

    for raw_glob in &contract.must_touch_globs {
        let pat = raw_glob.trim();
        if pat.is_empty() {
            continue;
        }
        let touched = normalized_paths.iter().any(|&path| glob_match(pat, path));
        if !touched {
            errors.push(format!(
                "VerificationContract.must_touch_globs '{pat}' did not match any modified path"
            ));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(ContractValidationFailure {
            fault_code: if hit_forbidden_path {
                FaultCode::ForbiddenPath
            } else {
                FaultCode::SchemaProposalInvalid
            },
            errors,
        })
    }
}

/// Result of anchoring `.tsf.toml` policy floors (`[[checks]]`, `[[check_groups]]`, `[adversarial]`,
/// `[evidence]`, `[triage]`, `[[climbs]]`, `[[perf_guards]]`, `[perf_optimize]`) to `base_sha` while
/// unioning strictly additive `head_sha` gates (`#46` AC 2, ADR-0013, ADR-0021).
#[derive(Debug, Clone, PartialEq)]
pub struct EffectiveRepoPolicyFloor {
    pub effective_checks: Vec<CheckStepConfig>,
    pub effective_check_groups: Vec<crate::config::CheckGroupConfig>,
    pub effective_adversarial: Option<AdversarialConfig>,
    pub effective_evidence: Option<EvidenceConfig>,
    pub effective_triage: TriageConfig,
    pub effective_climbs: Vec<ClimbConfig>,
    pub effective_perf_guards: Vec<PerfGuardConfig>,
    pub effective_perf_optimize: Option<PerfOptimizeConfig>,
    pub relaxations: Vec<String>,
    pub force_human_merge: bool,
    pub rejected_fault: Option<FaultCode>,
}

const fn probe_strictness_rank(mode: AdversarialProbeMode) -> u8 {
    match mode {
        AdversarialProbeMode::Never => 0,
        AdversarialProbeMode::AutonomousOnly => 1,
        AdversarialProbeMode::Always => 2,
    }
}

const fn resource_tier_rank(tier: ResourceTier) -> u8 {
    match tier {
        ResourceTier::Standard => 1,
        ResourceTier::Heavy => 2,
        ResourceTier::MacosSlot => 3,
    }
}

fn prep_commands_preserve_base_order(base: &[String], head: &[String]) -> bool {
    let mut head_idx = 0usize;
    for b in base {
        let mut found = false;
        while head_idx < head.len() {
            if &head[head_idx] == b {
                head_idx += 1;
                found = true;
                break;
            }
            head_idx += 1;
        }
        if !found {
            return false;
        }
    }
    true
}

/// Compare `head_sha:.tsf.toml` against `base_sha:.tsf.toml`:
/// - Anchors `[[checks]]` / `[[check_groups]]`, `[adversarial]`, `[evidence]`, `[triage]`, and
///   `[[climbs]]` to `base_sha`.
/// - Unions strictly additive `head_sha` `[[checks]]` / `[[check_groups]]` (and additive
///   screenshot/test globs or new climbs).
/// - On any gate deletion/relaxation:
///   - Under [`AutonomyMode::AutonomousSquash`], sets `rejected_fault = Some(FaultCode::ForbiddenPath)`.
///   - Under [`AutonomyMode::HumanMerge`], sets `force_human_merge = true` while preserving `base_sha` floors.
pub fn evaluate_base_anchored_repo_config(
    base_cfg: Option<&RepoConfig>,
    head_cfg: &RepoConfig,
    autonomy_mode: AutonomyMode,
) -> EffectiveRepoPolicyFloor {
    let Some(base) = base_cfg else {
        let effective_check_groups = head_cfg.effective_check_groups();
        let effective_checks = if !head_cfg.checks.is_empty() {
            head_cfg.checks.clone()
        } else {
            effective_check_groups
                .iter()
                .flat_map(|g| g.checks.iter().cloned())
                .collect()
        };
        return EffectiveRepoPolicyFloor {
            effective_checks,
            effective_check_groups,
            effective_adversarial: head_cfg.adversarial.clone(),
            effective_evidence: head_cfg.evidence.clone(),
            effective_triage: head_cfg.triage.clone(),
            effective_climbs: head_cfg.climbs.clone(),
            effective_perf_guards: head_cfg.perf_guards.clone(),
            effective_perf_optimize: head_cfg.perf_optimize.clone(),
            relaxations: Vec::new(),
            force_human_merge: false,
            rejected_fault: None,
        };
    };

    let mut relaxations = Vec::new();

    // 1. `[[checks]]` (v1) and `[[check_groups]]` (v2) base-anchored floor + additive union.
    let base_groups = base.effective_check_groups();
    let head_groups = head_cfg.effective_check_groups();
    let is_flat_v1_pair = base.version == 1 && head_cfg.version == 1;

    let mut effective_check_groups = Vec::with_capacity(base_groups.len().max(head_groups.len()));
    let mut base_group_names = BTreeSet::new();

    for base_group in &base_groups {
        base_group_names.insert(base_group.name.as_str());
        let base_req = base_group.effective_requirements(&base.runner);
        match head_groups.iter().find(|h| h.name == base_group.name) {
            None => {
                relaxations.push(format!(
                    "[[check_groups]] '{}' was deleted from base_sha .tsf.toml",
                    base_group.name
                ));
                let mut restored_group = base_group.clone();
                restored_group.os = base_req.os.parse::<RunnerOs>().ok().or(base_group.os);
                restored_group.arch = base_req
                    .arch
                    .as_deref()
                    .and_then(|a| a.parse::<RunnerArch>().ok())
                    .or(base_group.arch);
                restored_group.resources = Some(base_req.resources);
                restored_group.requires = base_req
                    .requires
                    .iter()
                    .map(|c| c.as_str().to_string())
                    .collect();
                effective_check_groups.push(restored_group);
            }
            Some(head_group) => {
                let head_req = head_group.effective_requirements(&head_cfg.runner);
                let mut merged_group = base_group.clone();

                // a. Base-anchored floor on `os`, `arch`, `resources`, and `requires`.
                // Materialize ALL effective requirements directly onto `merged_group` so
                // inherited `[runner]` capabilities/arch/resources in either base or head are
                // never masked by explicit group-level fields.
                if head_req.os != base_req.os {
                    relaxations.push(format!(
                        "[[check_groups]] '{}' os was altered from '{}' to '{}'",
                        base_group.name, base_req.os, head_req.os
                    ));
                }
                merged_group.os = base_req.os.parse::<RunnerOs>().ok().or(base_group.os);

                if base_req.arch.is_some() && head_req.arch != base_req.arch {
                    relaxations.push(format!(
                        "[[check_groups]] '{}' arch was altered from '{:?}' to '{:?}'",
                        base_group.name, base_req.arch, head_req.arch
                    ));
                }
                merged_group.arch = base_req
                    .arch
                    .as_deref()
                    .or(head_req.arch.as_deref())
                    .and_then(|a| a.parse::<RunnerArch>().ok())
                    .or(base_group.arch)
                    .or(head_group.arch);

                let merged_resources = if resource_tier_rank(head_req.resources)
                    < resource_tier_rank(base_req.resources)
                {
                    relaxations.push(format!(
                        "[[check_groups]] '{}' resources was downgraded from {:?} to {:?}",
                        base_group.name, base_req.resources, head_req.resources
                    ));
                    base_req.resources
                } else {
                    head_req.resources
                };
                merged_group.resources = Some(merged_resources);

                for base_cap in &base_req.requires {
                    if !head_req.requires.contains(base_cap) {
                        relaxations.push(format!(
                            "[[check_groups]] '{}' removed required capability '{}'",
                            base_group.name,
                            base_cap.as_str()
                        ));
                    }
                }
                let mut merged_caps: Vec<String> = Vec::new();
                let mut seen_caps: BTreeSet<String> = BTreeSet::new();
                for cap in base_req.requires.iter().chain(head_req.requires.iter()) {
                    if seen_caps.insert(cap.as_str().to_string()) {
                        merged_caps.push(cap.as_str().to_string());
                    }
                }
                merged_group.requires = merged_caps;

                // b. Base-anchored floor on `prep_commands`.
                if !base_group.prep_commands.is_empty() {
                    let mut prep_relaxed = false;
                    let head_prep_set: BTreeSet<&str> = head_group
                        .prep_commands
                        .iter()
                        .map(String::as_str)
                        .collect();
                    for base_cmd in &base_group.prep_commands {
                        if !head_prep_set.contains(base_cmd.as_str()) {
                            prep_relaxed = true;
                            relaxations.push(format!(
                                "[[check_groups]] '{}' prep_command '{}' was removed or altered from base_sha .tsf.toml",
                                base_group.name, base_cmd
                            ));
                        }
                    }
                    if !prep_relaxed
                        && !prep_commands_preserve_base_order(
                            &base_group.prep_commands,
                            &head_group.prep_commands,
                        )
                    {
                        prep_relaxed = true;
                        relaxations.push(format!(
                            "[[check_groups]] '{}' prep_commands order was altered from base_sha .tsf.toml",
                            base_group.name
                        ));
                    }
                    if prep_relaxed {
                        merged_group.prep_commands = base_group.prep_commands.clone();
                    } else {
                        merged_group.prep_commands = head_group.prep_commands.clone();
                    }
                } else if !head_group.prep_commands.is_empty() {
                    merged_group.prep_commands = head_group.prep_commands.clone();
                }

                // c. Base-anchored floor on `checks` steps + additive union.
                let mut base_step_names = BTreeSet::new();
                for base_step in &base_group.checks {
                    base_step_names.insert(base_step.name.as_str());
                    match head_group.checks.iter().find(|h| h.name == base_step.name) {
                        None => {
                            if is_flat_v1_pair {
                                relaxations.push(format!(
                                    "[[checks]] step '{}' was deleted from base_sha .tsf.toml",
                                    base_step.name
                                ));
                            } else {
                                relaxations.push(format!(
                                    "[[check_groups]] '{}' step '{}' was deleted from base_sha .tsf.toml",
                                    base_group.name, base_step.name
                                ));
                            }
                        }
                        Some(head_step) => {
                            if head_step.cmd != base_step.cmd {
                                if is_flat_v1_pair {
                                    relaxations.push(format!(
                                        "[[checks]] step '{}' cmd was altered from '{}' to '{}'",
                                        base_step.name, base_step.cmd, head_step.cmd
                                    ));
                                } else {
                                    relaxations.push(format!(
                                        "[[check_groups]] '{}' step '{}' cmd was altered from '{}' to '{}'",
                                        base_group.name, base_step.name, base_step.cmd, head_step.cmd
                                    ));
                                }
                            }
                            if head_step.tier != base_step.tier {
                                if is_flat_v1_pair {
                                    relaxations.push(format!(
                                        "[[checks]] step '{}' tier was altered from {:?} to {:?}",
                                        base_step.name, base_step.tier, head_step.tier
                                    ));
                                } else {
                                    relaxations.push(format!(
                                        "[[check_groups]] '{}' step '{}' tier was altered from {:?} to {:?}",
                                        base_group.name, base_step.name, base_step.tier, head_step.tier
                                    ));
                                }
                            }
                        }
                    }
                }
                for head_step in &head_group.checks {
                    if !base_step_names.contains(head_step.name.as_str()) {
                        merged_group.checks.push(head_step.clone());
                    }
                }

                // d. Base-anchored floor on `artifacts_on_failure` + additive union.
                let head_art_set: BTreeSet<&str> = head_group
                    .artifacts_on_failure
                    .iter()
                    .map(String::as_str)
                    .collect();
                for base_glob in &base_group.artifacts_on_failure {
                    if !head_art_set.contains(base_glob.as_str()) {
                        relaxations.push(format!(
                            "[[check_groups]] '{}' artifacts_on_failure removed base_sha pattern '{base_glob}'",
                            base_group.name
                        ));
                    }
                }
                let base_art_set: BTreeSet<&str> = base_group
                    .artifacts_on_failure
                    .iter()
                    .map(String::as_str)
                    .collect();
                for glob in &head_group.artifacts_on_failure {
                    if !base_art_set.contains(glob.as_str()) {
                        merged_group.artifacts_on_failure.push(glob.clone());
                    }
                }
                effective_check_groups.push(merged_group);
            }
        }
    }
    for head_group in &head_groups {
        if !base_group_names.contains(head_group.name.as_str()) {
            effective_check_groups.push(head_group.clone());
        }
    }

    let effective_checks: Vec<CheckStepConfig> = effective_check_groups
        .iter()
        .flat_map(|g| g.checks.iter().cloned())
        .collect();

    // 2. `[adversarial]` floor.
    let effective_adversarial = match (&base.adversarial, &head_cfg.adversarial) {
        (None, head_opt) => head_opt.clone(),
        (Some(base_adv), None) => {
            relaxations.push("[adversarial] section was removed from base_sha .tsf.toml".into());
            Some(base_adv.clone())
        }
        (Some(base_adv), Some(head_adv)) => {
            if base_adv.enabled && !head_adv.enabled {
                relaxations.push("[adversarial].enabled was weakened from true to false".into());
            }
            if probe_strictness_rank(head_adv.probe) < probe_strictness_rank(base_adv.probe) {
                relaxations.push(format!(
                    "[adversarial].probe was weakened from {:?} to {:?}",
                    base_adv.probe, head_adv.probe
                ));
            }
            let head_test_set: BTreeSet<&str> =
                head_adv.test_globs.iter().map(String::as_str).collect();
            for g in &base_adv.test_globs {
                if !head_test_set.contains(g.as_str()) {
                    relaxations.push(format!(
                        "[adversarial].test_globs removed base_sha glob '{g}'"
                    ));
                }
            }
            let base_allow_set: BTreeSet<&str> = base_adv
                .allow_untested_globs
                .iter()
                .map(String::as_str)
                .collect();
            for g in &head_adv.allow_untested_globs {
                if !base_allow_set.contains(g.as_str()) {
                    relaxations.push(format!(
                        "[adversarial].allow_untested_globs widened with '{g}'"
                    ));
                }
            }

            let mut merged_test_globs = base_adv.test_globs.clone();
            let base_test_set: BTreeSet<&str> =
                base_adv.test_globs.iter().map(String::as_str).collect();
            for g in &head_adv.test_globs {
                if !base_test_set.contains(g.as_str()) {
                    merged_test_globs.push(g.clone());
                }
            }

            // `stage1_checks`: empty means ALL `effective_checks`.
            // - Base empty + Head non-empty narrows Stage-1 checks -> relaxation! Keep base (empty).
            // - Base non-empty + Head empty widens Stage-1 to all checks -> strictly stricter, keep empty!
            // - Both non-empty -> any removed base check is a relaxation; union additive head checks.
            let merged_stage1_checks = if base_adv.stage1_checks.is_empty() {
                if !head_adv.stage1_checks.is_empty() {
                    relaxations.push(format!(
                        "[adversarial].stage1_checks narrowed base_sha full-checks policy to subset [{}]",
                        head_adv.stage1_checks.join(", ")
                    ));
                }
                Vec::new()
            } else if head_adv.stage1_checks.is_empty() {
                // Widening from a subset to all effective checks is strictly stricter.
                Vec::new()
            } else {
                let head_s1_set: BTreeSet<&str> =
                    head_adv.stage1_checks.iter().map(String::as_str).collect();
                for name in &base_adv.stage1_checks {
                    if !head_s1_set.contains(name.as_str()) {
                        relaxations.push(format!(
                            "[adversarial].stage1_checks removed base_sha check '{name}'"
                        ));
                    }
                }
                let mut merged = base_adv.stage1_checks.clone();
                let base_s1_set: BTreeSet<&str> =
                    base_adv.stage1_checks.iter().map(String::as_str).collect();
                for name in &head_adv.stage1_checks {
                    if !base_s1_set.contains(name.as_str()) {
                        merged.push(name.clone());
                    }
                }
                merged
            };

            // `test_root_globs`: base-anchored union (never allow PR to remove base root globs).
            let head_root_set: BTreeSet<&str> =
                head_adv.test_root_globs.iter().map(String::as_str).collect();
            for g in &base_adv.test_root_globs {
                if !head_root_set.contains(g.as_str()) {
                    relaxations.push(format!(
                        "[adversarial].test_root_globs removed base_sha glob '{g}'"
                    ));
                }
            }
            let mut merged_test_root_globs = base_adv.test_root_globs.clone();
            let base_root_set: BTreeSet<&str> =
                base_adv.test_root_globs.iter().map(String::as_str).collect();
            for g in &head_adv.test_root_globs {
                if !base_root_set.contains(g.as_str()) {
                    merged_test_root_globs.push(g.clone());
                }
            }

            let stricter_probe =
                if probe_strictness_rank(head_adv.probe) > probe_strictness_rank(base_adv.probe) {
                    head_adv.probe
                } else {
                    base_adv.probe
                };
            Some(AdversarialConfig {
                enabled: base_adv.enabled || head_adv.enabled,
                test_globs: merged_test_globs,
                allow_untested_globs: base_adv.allow_untested_globs.clone(),
                probe: stricter_probe,
                stage1_checks: merged_stage1_checks,
                test_root_globs: merged_test_root_globs,
            })
        }
    };

    // 3. `[evidence]` floor.
    let effective_evidence = match (&base.evidence, &head_cfg.evidence) {
        (None, head_opt) => head_opt.clone(),
        (Some(base_ev), None) => {
            relaxations.push("[evidence] section was removed from base_sha .tsf.toml".into());
            Some(base_ev.clone())
        }
        (Some(base_ev), Some(head_ev)) => {
            let head_globs: BTreeSet<&str> = head_ev
                .require_pr_screenshots_on_globs
                .iter()
                .map(String::as_str)
                .collect();
            for g in &base_ev.require_pr_screenshots_on_globs {
                if !head_globs.contains(g.as_str()) {
                    relaxations.push(format!(
                        "[evidence].require_pr_screenshots_on_globs removed base_sha glob '{g}'"
                    ));
                }
            }
            if !base_ev.require_pr_screenshots_on_globs.is_empty()
                && base_ev.max_screenshots > 0
                && head_ev.max_screenshots == 0
            {
                relaxations.push(
                    "[evidence].max_screenshots was lowered to 0 while screenshot globs are active"
                        .into(),
                );
            }
            let mut merged_globs = base_ev.require_pr_screenshots_on_globs.clone();
            let base_globs: BTreeSet<&str> = base_ev
                .require_pr_screenshots_on_globs
                .iter()
                .map(String::as_str)
                .collect();
            for g in &head_ev.require_pr_screenshots_on_globs {
                if !base_globs.contains(g.as_str()) {
                    merged_globs.push(g.clone());
                }
            }
            Some(EvidenceConfig {
                require_pr_screenshots_on_globs: merged_globs,
                max_screenshots: base_ev.max_screenshots.max(head_ev.max_screenshots),
            })
        }
    };

    // 4. `[triage]` floor.
    if head_cfg.triage != base.triage {
        relaxations.push(format!(
            "[triage].flaky_reruns was altered from {} to {}",
            base.triage.flaky_reruns, head_cfg.triage.flaky_reruns
        ));
    }
    let effective_triage = base.triage.clone();

    // 5. `[[climbs]]` floor.
    let mut effective_climbs = base.climbs.clone();
    let mut base_climb_names = BTreeSet::new();
    for base_climb in &base.climbs {
        base_climb_names.insert(base_climb.name.as_str());
        match head_cfg.climbs.iter().find(|c| c.name == base_climb.name) {
            None => relaxations.push(format!(
                "[[climbs]] '{}' was deleted from base_sha .tsf.toml",
                base_climb.name
            )),
            Some(head_climb) => {
                if head_climb.metric_cmd != base_climb.metric_cmd {
                    relaxations.push(format!(
                        "[[climbs]] '{}' metric_cmd was altered",
                        base_climb.name
                    ));
                }
                if head_climb.direction != base_climb.direction {
                    relaxations.push(format!(
                        "[[climbs]] '{}' direction was altered",
                        base_climb.name
                    ));
                }
                if head_climb.min_delta < base_climb.min_delta {
                    relaxations.push(format!(
                        "[[climbs]] '{}' min_delta was lowered from {} to {}",
                        base_climb.name, base_climb.min_delta, head_climb.min_delta
                    ));
                }
                if head_climb.samples < base_climb.samples {
                    relaxations.push(format!(
                        "[[climbs]] '{}' samples was lowered from {} to {}",
                        base_climb.name, base_climb.samples, head_climb.samples
                    ));
                }
                match (base_climb.target_score, head_climb.target_score) {
                    (Some(b_t), None) => relaxations.push(format!(
                        "[[climbs]] '{}' target_score ({b_t}) was removed",
                        base_climb.name
                    )),
                    (Some(b_t), Some(h_t)) => {
                        let relaxed = match base_climb.direction {
                            ClimbDirection::Maximize => h_t < b_t,
                            ClimbDirection::Minimize => h_t > b_t,
                        };
                        if relaxed {
                            relaxations.push(format!(
                                "[[climbs]] '{}' target_score was relaxed from {b_t} to {h_t}",
                                base_climb.name
                            ));
                        }
                    }
                    (None, _) => {}
                }
                let head_imm: BTreeSet<&str> = head_climb
                    .immutable_globs
                    .iter()
                    .map(String::as_str)
                    .collect();
                for g in &base_climb.immutable_globs {
                    if !head_imm.contains(g.as_str()) {
                        relaxations.push(format!(
                            "[[climbs]] '{}' immutable_globs removed '{g}'",
                            base_climb.name
                        ));
                    }
                }
            }
        }
    }
    for head_climb in &head_cfg.climbs {
        if !base_climb_names.contains(head_climb.name.as_str()) {
            effective_climbs.push(head_climb.clone());
        }
    }

    // 6. `[[perf_guards]]` floor + additive union (ADR-0013 amendment).
    let mut effective_perf_guards = base.perf_guards.clone();
    let mut base_guard_names = BTreeSet::new();
    for base_guard in &base.perf_guards {
        base_guard_names.insert(base_guard.name.as_str());
        match head_cfg
            .perf_guards
            .iter()
            .find(|g| g.name == base_guard.name)
        {
            None => relaxations.push(format!(
                "[[perf_guards]] '{}' was deleted from base_sha .tsf.toml",
                base_guard.name
            )),
            Some(head_guard) => {
                if head_guard.cmd != base_guard.cmd {
                    relaxations.push(format!(
                        "[[perf_guards]] '{}' cmd was altered",
                        base_guard.name
                    ));
                }
                if head_guard.tier != base_guard.tier {
                    relaxations.push(format!(
                        "[[perf_guards]] '{}' tier was altered",
                        base_guard.name
                    ));
                }
                if head_guard.direction != base_guard.direction {
                    relaxations.push(format!(
                        "[[perf_guards]] '{}' direction was altered",
                        base_guard.name
                    ));
                }
                if base_guard.mode == PerfGuardMode::Blocking
                    && head_guard.mode == PerfGuardMode::Advisory
                {
                    relaxations.push(format!(
                        "[[perf_guards]] '{}' mode was weakened from blocking to advisory",
                        base_guard.name
                    ));
                }
                if head_guard.max_regression_abs > base_guard.max_regression_abs {
                    relaxations.push(format!(
                        "[[perf_guards]] '{}' max_regression_abs was widened from {} to {}",
                        base_guard.name, base_guard.max_regression_abs, head_guard.max_regression_abs
                    ));
                }
                if head_guard.max_regression_rel > base_guard.max_regression_rel {
                    relaxations.push(format!(
                        "[[perf_guards]] '{}' max_regression_rel was widened from {} to {}",
                        base_guard.name, base_guard.max_regression_rel, head_guard.max_regression_rel
                    ));
                }
                if head_guard.samples < base_guard.samples {
                    relaxations.push(format!(
                        "[[perf_guards]] '{}' samples was lowered from {} to {}",
                        base_guard.name, base_guard.samples, head_guard.samples
                    ));
                }
                if base_guard.trigger_globs.is_empty() && !head_guard.trigger_globs.is_empty() {
                    relaxations.push(format!(
                        "[[perf_guards]] '{}' trigger_globs narrowed base_sha always-run guard",
                        base_guard.name
                    ));
                } else if !base_guard.trigger_globs.is_empty()
                    && !head_guard.trigger_globs.is_empty()
                {
                    let head_trig: BTreeSet<&str> = head_guard
                        .trigger_globs
                        .iter()
                        .map(String::as_str)
                        .collect();
                    for g in &base_guard.trigger_globs {
                        if !head_trig.contains(g.as_str()) {
                            relaxations.push(format!(
                                "[[perf_guards]] '{}' trigger_globs removed '{g}'",
                                base_guard.name
                            ));
                        }
                    }
                }
                let head_imm: BTreeSet<&str> = head_guard
                    .immutable_globs
                    .iter()
                    .map(String::as_str)
                    .collect();
                for g in &base_guard.immutable_globs {
                    if !head_imm.contains(g.as_str()) {
                        relaxations.push(format!(
                            "[[perf_guards]] '{}' immutable_globs removed '{g}'",
                            base_guard.name
                        ));
                    }
                }
                let head_harness: BTreeSet<&str> = head_guard
                    .harness_globs
                    .iter()
                    .map(String::as_str)
                    .collect();
                for g in &base_guard.harness_globs {
                    if !head_harness.contains(g.as_str()) {
                        relaxations.push(format!(
                            "[[perf_guards]] '{}' harness_globs removed '{g}'",
                            base_guard.name
                        ));
                    }
                }
            }
        }
    }
    for head_guard in &head_cfg.perf_guards {
        if !base_guard_names.contains(head_guard.name.as_str()) {
            effective_perf_guards.push(head_guard.clone());
        }
    }

    // 7. `[perf_optimize]` anchored strictly to `base_sha`.
    let effective_perf_optimize = base.perf_optimize.clone();

    // 8. `[ci_automation]` (ADR-0023) and `[governance]` (ADR-0024) are part of the trusted
    //    Project Constitution and may never be altered or relaxed by a PR `.tsf.toml` edit.
    if head_cfg.ci_automation != base.ci_automation {
        relaxations.push(
            "[ci_automation] section was altered from base_sha .tsf.toml (requires human operator change)"
                .into(),
        );
    }
    if head_cfg.governance != base.governance {
        relaxations.push(
            "[governance] project constitution was altered from base_sha .tsf.toml (requires human operator change)"
                .into(),
        );
    }
    if head_cfg.self_healing != base.self_healing {
        relaxations.push(
            "[self_healing] policy was altered from base_sha .tsf.toml (requires human operator change)"
                .into(),
        );
    }
    if head_cfg.release != base.release {
        relaxations.push(
            "[release] pipeline configuration was altered from base_sha .tsf.toml (requires human operator change)"
                .into(),
        );
    }
    if head_cfg.prompts != base.prompts {
        relaxations.push(
            "[prompts] project rules were altered from base_sha .tsf.toml (requires human operator change)"
                .into(),
        );
    }

    let has_relaxations = !relaxations.is_empty();
    let (force_human_merge, rejected_fault) = if has_relaxations {
        match autonomy_mode {
            AutonomyMode::AutonomousSquash => (false, Some(FaultCode::ForbiddenPath)),
            AutonomyMode::HumanMerge => (true, None),
        }
    } else {
        (false, None)
    };

    EffectiveRepoPolicyFloor {
        effective_checks,
        effective_check_groups,
        effective_adversarial,
        effective_evidence,
        effective_triage,
        effective_climbs,
        effective_perf_guards,
        effective_perf_optimize,
        relaxations,
        force_human_merge,
        rejected_fault,
    }
}

/// Return `true` if `(tier, cmd)` exercises interactive Simulator (`XCUITest` / `AXe` / `simctl` /
/// `MobileBuildMCP`) or headless browser state-mutation automation (`Playwright` / `Cypress` /
/// `Puppeteer` / `WebDriver`), rejecting backend-only `curl` / `wget` probes (`#46` AC 3, ADR-0013).
pub fn is_interactive_ui_check(tier: CheckTier, cmd: &str) -> bool {
    let lower = cmd.trim().to_ascii_lowercase();
    if lower.is_empty() || lower == "true" || lower == ":" {
        return false;
    }

    const INTERACTIVE_UI_RUNNERS: &[&str] = &[
        "playwright",
        "cypress",
        "puppeteer",
        "webdriver",
        "selenium",
        "xcuitest",
        "uitest",
        "ui-test",
        "ui_test",
        "mobilebuildmcp",
        "simctl",
        "xcodebuild",
        "axe ",
        "/axe ",
    ];
    let has_ui_runner = INTERACTIVE_UI_RUNNERS.iter().any(|kw| lower.contains(kw))
        || lower.starts_with("axe")
        || lower.ends_with(" axe");

    let has_raw_http_probe = lower.starts_with("curl ")
        || lower.contains(" curl ")
        || lower.starts_with("wget ")
        || lower.contains(" wget ");

    if has_raw_http_probe && !has_ui_runner {
        return false;
    }

    tier == CheckTier::Simulator || has_ui_runner
}

/// Require interactive `tier = "simulator"` or browser state-mutation checks whenever modified
/// paths match `[evidence].require_pr_screenshots_on_globs` (`#46` AC 3).
pub fn validate_interactive_ui_checks(
    changed_paths: &[String],
    require_pr_screenshots_on_globs: &[String],
    repo_checks: &[CheckStepConfig],
    contract: Option<&VerificationContract>,
) -> Result<(), String> {
    if require_pr_screenshots_on_globs.is_empty() || changed_paths.is_empty() {
        return Ok(());
    }

    let mut matched_ui_paths = Vec::new();
    for raw_path in changed_paths {
        let path = raw_path.trim().trim_start_matches("./");
        if path.is_empty() {
            continue;
        }
        let repo_stripped = path.split_once('/').map(|(_, rest)| rest);
        for raw_glob in require_pr_screenshots_on_globs {
            let pat = raw_glob.trim();
            if pat.is_empty() {
                continue;
            }
            if glob_match(pat, path) || repo_stripped.is_some_and(|sub| glob_match(pat, sub)) {
                matched_ui_paths.push(format!("'{path}' (matched '{pat}')"));
                break;
            }
        }
    }

    if matched_ui_paths.is_empty() {
        return Ok(());
    }

    let has_interactive = match contract {
        Some(c) => c
            .verifications
            .iter()
            .any(|v| is_interactive_ui_check(v.tier, &v.cmd)),
        None => repo_checks
            .iter()
            .any(|s| is_interactive_ui_check(s.tier, &s.cmd)),
    };

    if has_interactive {
        return Ok(());
    }

    let triggers = matched_ui_paths
        .into_iter()
        .take(5)
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "modified UI path(s) {triggers} matched [evidence].require_pr_screenshots_on_globs, \
         requiring at least one interactive `tier = \"simulator\"` (XCUITest / AXe) or headless \
         browser (Playwright / Cypress / WebDriver) state-mutation check (backend unit tests or \
         `curl` probes alone are insufficient)"
    ))
}

const GREPPABLE_SUMMARY_HEADER: &str = "=== TSF CHECK ERROR SUMMARY ===";

fn looks_like_file_line_prefix(prefix: &str) -> bool {
    // Matches `<path>:<line>` or `<path>:<line>:<col>` where `<path>` has no spaces and `<line>` is digits.
    let parts: Vec<&str> = prefix.split(':').collect();
    if parts.len() < 2 || parts[0].is_empty() || parts[0].contains(char::is_whitespace) {
        return false;
    }
    let line_part = parts[1];
    !line_part.is_empty() && line_part.bytes().all(|b| b.is_ascii_digit())
}

/// Extract and format single-line greppable `ERROR` failure diagnostics with aggregate step
/// counts ahead of verbose raw logs (`#46` AC 3, Spec §2.1 #2).
pub fn format_greppable_check_error_summary(
    failing_step: &str,
    exit_code: Option<i32>,
    passed_steps: usize,
    total_steps: usize,
    raw_output: &str,
) -> String {
    let exit_str = exit_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| "none".into());
    let lines: Vec<&str> = raw_output.lines().collect();
    let mut error_lines: Vec<String> = Vec::new();
    let mut idx = 0usize;

    while idx < lines.len() && error_lines.len() < 20 {
        let trimmed = lines[idx].trim();
        if trimmed.is_empty() {
            idx += 1;
            continue;
        }

        // 1. Already a single-line `ERROR ...`
        if let Some(rest) = trimmed.strip_prefix("ERROR ") {
            error_lines.push(format!("ERROR {}", rest.trim()));
            idx += 1;
            continue;
        }

        // 2. Rust `error[E...]: <reason>` or `error: <reason>` optionally followed by `--> <file>:<line>:<col>`
        if (trimmed.starts_with("error[") || trimmed.starts_with("error:"))
            && !trimmed.starts_with("error: could not compile")
            && !trimmed.starts_with("error: test failed")
        {
            let mut location: Option<&str> = None;
            for lookahead in 1..=3 {
                if let Some(next_line) = lines.get(idx + lookahead)
                    && let Some(loc) = next_line.trim().strip_prefix("--> ")
                {
                    location = Some(loc.trim());
                    break;
                }
            }
            if let Some(loc) = location {
                error_lines.push(format!("ERROR {loc} [step={failing_step}] {trimmed}"));
            } else {
                error_lines.push(format!("ERROR [step={failing_step}] {trimmed}"));
            }
            idx += 1;
            continue;
        }

        // 3. Zig / Swift / Clang / GCC `<file>:<line>(:<col>)?: error: <reason>`
        if let Some((loc, reason)) = trimmed.split_once(": error:")
            && looks_like_file_line_prefix(loc.trim())
        {
            error_lines.push(format!(
                "ERROR {} [step={failing_step}] {}",
                loc.trim(),
                reason.trim()
            ));
            idx += 1;
            continue;
        }

        // 4. Rust panic `thread '...' panicked at <file>:<line>:<col>:`
        if let Some((_, after_panic)) = trimmed.split_once("panicked at ") {
            let loc = after_panic.trim_end_matches(':').trim();
            let detail = lines
                .get(idx + 1)
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("panic");
            error_lines.push(format!("ERROR {loc} [step={failing_step}] panicked: {detail}"));
            idx += 1;
            continue;
        }

        // 5. Common failing test lines (`test ... FAILED`, `--- FAIL: ...`, `FAILED ...`)
        if (trimmed.starts_with("test ") && trimmed.ends_with(" ... FAILED"))
            || trimmed.starts_with("--- FAIL: ")
            || trimmed.starts_with("FAILED ")
        {
            error_lines.push(format!("ERROR [step={failing_step}] {trimmed}"));
        }

        idx += 1;
    }

    if error_lines.is_empty() {
        let fallback_reason = lines
            .iter()
            .rev()
            .map(|l| l.trim())
            .find(|l| !l.is_empty() && !l.starts_with("=== check step:") && !l.starts_with("$ "))
            .unwrap_or("check command exited non-zero");
        error_lines.push(format!(
            "ERROR [step={failing_step} exit={exit_str}] {fallback_reason}"
        ));
    }

    let mut out = String::new();
    let _ = writeln!(&mut out, "{GREPPABLE_SUMMARY_HEADER}");
    let _ = writeln!(
        &mut out,
        "SUMMARY: {passed_steps}/{total_steps} check step(s) passed; failed step='{failing_step}' exit={exit_str}"
    );
    for line in error_lines {
        let _ = writeln!(&mut out, "{line}");
    }
    out
}

/// Prepend single-line greppable `ERROR` failure summary ahead of raw check logs (idempotently).
pub fn prepend_greppable_error_summary(
    failing_step: &str,
    exit_code: Option<i32>,
    passed_steps: usize,
    total_steps: usize,
    raw_output: &str,
) -> String {
    if raw_output.trim_start().starts_with(GREPPABLE_SUMMARY_HEADER) {
        return raw_output.to_string();
    }
    let summary = format_greppable_check_error_summary(
        failing_step,
        exit_code,
        passed_steps,
        total_steps,
        raw_output,
    );
    if raw_output.is_empty() {
        summary
    } else {
        format!("{summary}--- RAW CHECK LOG ---\n{raw_output}")
    }
}



