//! Pure, deterministic policy for declarative Hill-Climbing (`[[climbs]]` / `Ratchet`,
//! `#51`, Spec §1.4–§1.6, §2.1 #10, §2.3, §3.4 `P2C`, ADR-0012):
//! - `tsf:climb:<name>` label parsing, `tsf/climb-<name>-<ulid8>` branch naming, and
//!   `<!-- tsf-climb: ... -->` PR marker serialization/parsing,
//! - anti-Goodhart `immutable_globs` coverage validation over `.tsf.toml` and `metric_cmd`,
//! - deterministic `{"score": <f64>, "unit": "<str>"}` parsing, `1..=5`-sample median
//!   calculation, and directional `>= min_delta` Pareto evaluation, and
//! - bounded (`<= 32 KiB`) `AgentTaskRole::Ratchet` prompt packet construction injecting
//!   prior `dead_end` discoveries and rolling-30d `ci-health` summaries.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::config::{ClimbConfig, ClimbDirection};
use crate::evidence::{EvidenceBlackboardInput, render_evidence_blackboard_for_role};
use crate::id::RunId;
use crate::implement::MAX_PROMPT_PACKET_BYTES;
use crate::mcp::{AgentTaskRole, glob_match};
use crate::truncate_utf8_bytes;

/// Issue label prefix triggering a manual `Ratchet` climb Run (`tsf:climb:<name>`, Spec §2.1 #10).
pub const CLIMB_LABEL_PREFIX: &str = "tsf:climb:";

/// HTML comment marker prefix embedding climb metadata into Draft PR bodies.
pub const CLIMB_MARKER_PREFIX: &str = "<!-- tsf-climb:";

/// Maximum `metric_cmd` samples permitted per clean-room `Check` (`1..=5`).
pub const CLIMB_MAX_SAMPLES: u8 = 5;

/// Parse a `tsf:climb:<name>` label into its trimmed climb name.
pub fn parse_climb_label(label: &str) -> Option<String> {
    let name = label.trim().strip_prefix(CLIMB_LABEL_PREFIX)?.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// Sanitize a climb objective name into a lowercase branch-safe slug (`[a-z0-9-]`).
pub fn sanitize_climb_slug(name: &str) -> String {
    let mut slug = String::with_capacity(name.len());
    let mut last_dash = true;
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "climb".to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_branch_prefix(branch_prefix: &str) -> String {
    let prefix = branch_prefix.trim();
    if prefix.is_empty() {
        String::new()
    } else if prefix.ends_with('/') {
        prefix.to_string()
    } else {
        format!("{prefix}/")
    }
}

/// Branch prefix matched to enforce at most one open PR per climb objective (`tsf/climb-<slug>-`).
pub fn climb_branch_prefix(branch_prefix: &str, climb_name: &str) -> String {
    let norm = normalize_branch_prefix(branch_prefix);
    let slug = sanitize_climb_slug(climb_name);
    format!("{norm}climb-{slug}-")
}

/// Deterministic candidate branch name for one `Ratchet` Run (`tsf/climb-<slug>-<ulid8>`).
pub fn climb_branch_name(branch_prefix: &str, climb_name: &str, run_id: RunId) -> String {
    let prefix = climb_branch_prefix(branch_prefix, climb_name);
    let ulid_lower = run_id.to_string().to_ascii_lowercase();
    let suffix = &ulid_lower[..ulid_lower.len().min(8)];
    format!("{prefix}{suffix}")
}

/// Structured marker persisted inside a climb candidate PR body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClimbPrMarker {
    pub climb_name: String,
    pub hypothesis: String,
    #[serde(default)]
    pub changed_paths: Vec<String>,
}

/// Render a `<!-- tsf-climb: {...} -->` HTML marker for a climb candidate PR body.
pub fn render_climb_pr_marker(
    climb_name: &str,
    hypothesis: &str,
    changed_paths: &[String],
) -> String {
    let clean_hypothesis = hypothesis
        .replace("<!--", "")
        .replace("-->", "")
        .trim()
        .to_string();
    let payload = ClimbPrMarker {
        climb_name: climb_name.trim().to_string(),
        hypothesis: clean_hypothesis,
        changed_paths: changed_paths.to_vec(),
    };
    let json = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into());
    format!("{CLIMB_MARKER_PREFIX} {json} -->")
}

/// Parse a `<!-- tsf-climb: {...} -->` marker from a PR body.
pub fn parse_climb_pr_marker(body: &str) -> Option<ClimbPrMarker> {
    let mut rest = body;
    while let Some(start) = rest.find(CLIMB_MARKER_PREFIX) {
        let after = &rest[start + CLIMB_MARKER_PREFIX.len()..];
        let end = after.find("-->")?;
        let raw_inner = after[..end].trim();
        if let Ok(parsed) = serde_json::from_str::<ClimbPrMarker>(raw_inner)
            && !parsed.climb_name.trim().is_empty()
        {
            return Some(parsed);
        }
        rest = &after[end + 3..];
    }
    None
}

/// Extract the climb objective name from a PR's `<!-- tsf-climb: ... -->` body marker
/// or its branch name (`tsf/climb-<slug>-<ulid8>`).
pub fn extract_climb_name_from_pr(
    head_branch: Option<&str>,
    pr_body: Option<&str>,
) -> Option<String> {
    if let Some(body) = pr_body
        && let Some(marker) = parse_climb_pr_marker(body)
    {
        return Some(marker.climb_name);
    }

    let branch = head_branch?.trim();
    let short = branch.strip_prefix("refs/heads/").unwrap_or(branch);
    let after_prefix = if let Some(rest) = short.strip_prefix("climb-") {
        rest
    } else if let Some((_, rest)) = short.split_once("/climb-") {
        rest
    } else {
        return None;
    };

    let (slug, suffix) = after_prefix.rsplit_once('-')?;
    if slug.is_empty() || suffix.is_empty() {
        return None;
    }
    Some(slug.to_string())
}

/// Return `true` when a branch name or PR body identifies a hill-climbing `Ratchet` PR.
pub fn is_climb_branch_or_pr(head_branch: Option<&str>, pr_body: Option<&str>) -> bool {
    extract_climb_name_from_pr(head_branch, pr_body).is_some()
}

/// Extract repository-relative script or fixture paths referenced inside `metric_cmd`.
pub fn extract_metric_cmd_script_paths(metric_cmd: &str) -> Vec<String> {
    const KNOWN_EXTS: &[&str] = &[
        ".sh", ".bash", ".zsh", ".py", ".zig", ".blood", ".rs", ".ts", ".js", ".mjs", ".rb", ".pl",
        ".awk", ".jq", ".toml", ".json", ".yaml", ".yml", ".csv", ".txt", ".sql",
    ];
    let mut paths = BTreeSet::new();
    let tokens = split_shell_tokens(metric_cmd);
    for token in tokens {
        let trimmed = token.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('-')
            || matches!(trimmed, "|" | "||" | "&&" | ";" | ">" | ">>" | "<" | "2>&1")
        {
            continue;
        }
        // Skip shell environment variable assignments like `FOO=bar` unless RHS looks like a path.
        let candidate = if let Some((_, rhs)) = trimmed.split_once('=') {
            if trimmed
                .split_once('=')
                .is_some_and(|(lhs, _)| !lhs.is_empty() && lhs.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
            {
                rhs
            } else {
                trimmed
            }
        } else {
            trimmed
        };
        let norm = candidate.trim_start_matches("./");
        if norm.is_empty() || norm.starts_with('/') || norm.contains("://") {
            continue;
        }
        let has_slash = norm.contains('/');
        let has_ext = KNOWN_EXTS.iter().any(|ext| norm.ends_with(ext));
        if has_slash || has_ext {
            paths.insert(norm.to_string());
        }
    }
    paths.into_iter().collect()
}

fn split_shell_tokens(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escape = false;

    for ch in cmd.chars() {
        if escape {
            cur.push(ch);
            escape = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escape = true;
            continue;
        }
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => cur.push(ch),
            None => {
                if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                } else if ch.is_ascii_whitespace() || matches!(ch, ';' | '|' | '&') {
                    if !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                    }
                } else {
                    cur.push(ch);
                }
            }
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Enforce that `climb.immutable_globs` is non-empty and covers both `.tsf.toml` and any script or
/// file path referenced by `climb.metric_cmd` (`PolicyStop:ForbiddenPath`, `#51` AC 1).
pub fn validate_climb_immutable_coverage(climb: &ClimbConfig) -> Result<(), String> {
    if climb.immutable_globs.is_empty() {
        return Err(format!(
            "ForbiddenPath: climb '{}' immutable_globs must not be empty",
            climb.name
        ));
    }

    let covers_path = |path: &str| -> bool {
        climb
            .immutable_globs
            .iter()
            .any(|glob| glob_match(glob.trim(), path))
    };

    if !covers_path(".tsf.toml") {
        return Err(format!(
            "ForbiddenPath: climb '{}' immutable_globs ({:?}) must cover '.tsf.toml'",
            climb.name, climb.immutable_globs
        ));
    }

    for script_path in extract_metric_cmd_script_paths(&climb.metric_cmd) {
        if !covers_path(&script_path) {
            return Err(format!(
                "ForbiddenPath: climb '{}' immutable_globs ({:?}) must cover metric_cmd path '{}'",
                climb.name, climb.immutable_globs, script_path
            ));
        }
    }

    Ok(())
}

/// Union `climb.immutable_globs`, `.tsf.toml`, extracted `metric_cmd` paths, and `extra_globs`
/// into a deterministic sorted `Vec<String>` enforced in-turn and on host push.
pub fn effective_climb_immutable_globs(
    climb: &ClimbConfig,
    extra_globs: &[String],
) -> Vec<String> {
    let mut set = BTreeSet::new();
    set.insert(".tsf.toml".to_string());
    for g in &climb.immutable_globs {
        let trimmed = g.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_string());
        }
    }
    for path in extract_metric_cmd_script_paths(&climb.metric_cmd) {
        set.insert(path);
    }
    for g in extra_globs {
        let trimmed = g.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_string());
        }
    }
    set.into_iter().collect()
}

/// Parsed clean-room measurement produced by `[[climbs]].metric_cmd`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricSample {
    pub score: f64,
    pub unit: String,
}

/// Deterministically parse `{"score": <f64>, "unit": "<str>"}` from `metric_cmd` stdout.
///
/// Accepts either a pure JSON stdout payload or multi-line stdout whose final non-empty JSON
/// line contains `{"score": ..., "unit": ...}`.
pub fn parse_metric_sample_json(stdout: &str) -> Result<MetricSample, String> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err("metric_cmd produced empty stdout; expected {\"score\": <f64>, \"unit\": \"<str>\"}".into());
    }

    let val: serde_json::Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(full_err) => {
            let last_json_line = trimmed
                .lines()
                .rev()
                .map(str::trim)
                .find(|l| l.starts_with('{') && l.ends_with('}'));
            match last_json_line {
                Some(line) => serde_json::from_str(line).map_err(|line_err| {
                    format!("failed to parse metric_cmd JSON output: {line_err}")
                })?,
                None => {
                    return Err(format!(
                        "failed to parse metric_cmd JSON output: {full_err}"
                    ));
                }
            }
        }
    };

    let obj = val
        .as_object()
        .ok_or_else(|| "metric_cmd output must be a JSON object".to_string())?;
    let score = obj
        .get("score")
        .and_then(serde_json::Value::as_f64)
        .ok_or_else(|| "metric_cmd JSON must contain finite numeric 'score' field".to_string())?;
    if !score.is_finite() {
        return Err("metric_cmd 'score' must be finite".into());
    }
    let unit = obj
        .get("unit")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "metric_cmd JSON must contain string 'unit' field".to_string())?
        .trim()
        .to_string();

    Ok(MetricSample { score, unit })
}

/// Compute the deterministic median across `1..=5` finite metric samples.
pub fn compute_median_score(samples: &[f64]) -> Result<f64, String> {
    if samples.is_empty() {
        return Err("cannot compute median of empty sample list".into());
    }
    if samples.iter().any(|s| !s.is_finite()) {
        return Err("all metric samples must be finite f64 values".into());
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        Ok(sorted[mid])
    } else {
        Ok((sorted[mid - 1] + sorted[mid]) / 2.0)
    }
}

/// Inputs to the deterministic Pareto gate evaluating a candidate climb Run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClimbParetoInput {
    pub direction: ClimbDirection,
    pub min_delta: f64,
    pub target_score: Option<f64>,
    pub base_score: f64,
    pub candidate_score: f64,
    pub checks_passed: bool,
}

/// Deterministic verdict from [`evaluate_climb_pareto_gate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClimbParetoOutcome {
    pub accepted: bool,
    pub improvement: f64,
    pub base_score: f64,
    pub candidate_score: f64,
    pub target_reached: bool,
    pub reason: String,
}

/// Evaluate whether a candidate passed all deterministic `[[checks]]` AND strictly cleared
/// the directional `>= min_delta` Pareto threshold over `base_score`.
pub fn evaluate_climb_pareto_gate(input: &ClimbParetoInput) -> ClimbParetoOutcome {
    let improvement = match input.direction {
        ClimbDirection::Maximize => input.candidate_score - input.base_score,
        ClimbDirection::Minimize => input.base_score - input.candidate_score,
    };
    let target_reached = input.target_score.is_some_and(|target| match input.direction {
        ClimbDirection::Maximize => input.candidate_score >= target,
        ClimbDirection::Minimize => input.candidate_score <= target,
    });

    if !input.checks_passed {
        return ClimbParetoOutcome {
            accepted: false,
            improvement,
            base_score: input.base_score,
            candidate_score: input.candidate_score,
            target_reached: false,
            reason: "candidate failed one or more deterministic [[checks]] steps".into(),
        };
    }

    if !improvement.is_finite() || !input.min_delta.is_finite() || improvement < input.min_delta {
        return ClimbParetoOutcome {
            accepted: false,
            improvement,
            base_score: input.base_score,
            candidate_score: input.candidate_score,
            target_reached: false,
            reason: format!(
                "directional improvement {improvement:.4} < required min_delta {:.4} (base={:.4}, candidate={:.4})",
                input.min_delta, input.base_score, input.candidate_score
            ),
        };
    }

    ClimbParetoOutcome {
        accepted: true,
        improvement,
        base_score: input.base_score,
        candidate_score: input.candidate_score,
        target_reached,
        reason: format!(
            "uphill improvement {improvement:.4} >= min_delta {:.4} (base={:.4}, candidate={:.4})",
            input.min_delta, input.base_score, input.candidate_score
        ),
    }
}

/// Inputs for building a bounded (`<= 32 KiB`) `Ratchet` turn-0 prompt packet.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClimbPromptInput {
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub climb: ClimbConfig,
    pub base_sha: String,
    pub cached_base_score: Option<(f64, String)>,
    pub custom_prompt_md: Option<String>,
    pub issue_context_md: Option<String>,
    pub blackboard: EvidenceBlackboardInput,
}

/// Build a role-gated `<= 32 KiB` prompt packet for `AgentTaskRole::Ratchet` (`standard` tier).
pub fn build_climb_prompt_packet(input: &ClimbPromptInput) -> String {
    let dir_str = match input.climb.direction {
        ClimbDirection::Maximize => "maximize",
        ClimbDirection::Minimize => "minimize",
    };

    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "# Hill-Climbing Ratchet Run — `{}` on `{}/{}`\n",
        input.climb.name, input.owner, input.repo
    );
    let _ = writeln!(&mut out, "- **Project**: `{}`", input.project_id);
    let _ = writeln!(&mut out, "- **Base SHA**: `{}`", input.base_sha);
    let _ = writeln!(&mut out, "- **Objective**: `{}` (`{dir_str}`)", input.climb.name);
    let _ = writeln!(
        &mut out,
        "- **Metric Command**: `{}` (`samples={}`, `min_delta={}`)",
        input.climb.metric_cmd, input.climb.samples, input.climb.min_delta
    );
    if let Some(target) = input.climb.target_score {
        let _ = writeln!(&mut out, "- **Target Score**: `{target}`");
    }
    if let Some((base_score, unit)) = &input.cached_base_score {
        let _ = writeln!(
            &mut out,
            "- **Cached `score(base_sha)`**: `{base_score}` `{unit}`"
        );
    }
    let _ = writeln!(
        &mut out,
        "- **Immutable Globs (`ForbiddenPath`)**: `{}`\n",
        input.climb.immutable_globs.join("`, `")
    );

    if let Some(custom) = &input.custom_prompt_md
        && !custom.trim().is_empty()
    {
        out.push_str("## Objective Charter\n\n");
        out.push_str(custom.trim());
        out.push_str("\n\n");
    }

    if let Some(issue_md) = &input.issue_context_md
        && !issue_md.trim().is_empty()
    {
        out.push_str("## Triggering Ticket Context\n\n");
        out.push_str(issue_md.trim());
        out.push_str("\n\n");
    }

    let rendered_bb = render_evidence_blackboard_for_role(AgentTaskRole::Ratchet, &input.blackboard);
    if !rendered_bb.markdown.is_empty() {
        out.push_str(&rendered_bb.markdown);
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }

    out.push_str(
        "## Anti-Goodhart & Ratchet Rules (Spec §2.1 #10)\n\n\
         1. Attempt **one** bounded, well-tested optimization or migration hypothesis on top of \
            `base_sha`. Do **not** repeat any prior `dead_end` hypothesis listed above.\n\
         2. **Strictly Forbidden**: Never modify `.tsf.toml`, `metric_cmd` scripts, or any path \
            matching `immutable_globs` (`PolicyStop:ForbiddenPath`).\n\
         3. Clean-room `Check` will independently run all `[[checks]]` and measure the median of \
            `samples` executions of `metric_cmd` against `score(base_sha)`. Candidates failing \
            checks or gaining `< min_delta` are discarded automatically as `dead_end` notes.\n\
         4. If you abandon an approach mid-Run, record it via `record_discovery(kind=\"dead_end\")` \
            and call `submit_proposal(ClimbOutcome { status: \"noop\", hypothesis, reason })`. \
            Otherwise commit cleanly and call `submit_proposal(ClimbOutcome { status: \"candidate\", hypothesis, code_change })`.\n",
    );

    truncate_utf8_bytes(&out, MAX_PROMPT_PACKET_BYTES).to_string()
}
