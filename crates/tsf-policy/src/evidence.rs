//! Pure, deterministic Evidence blackboard policy (`<project>/discoveries` and
//! `<project>/ci-health`, Spec §1.5, §1.6, ADR-0012):
//! - discovery path canonicalization & `(project_id, kind, anchor_hash)` computation,
//! - base-branch push path-staleness intersection (exact, directory prefix, and POSIX glob),
//! - rolling `30d` `<project>/ci-health` rollup structs, and
//! - role-gated bounded prompt section rendering (`<= 20` active entries, `<= 8 KiB`)
//!   physically isolating cold `AutomatedReview` and Stage-2 `AdversarialVerify` Brakes.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::implement::{MAX_DISCOVERIES_BYTES, MAX_DISCOVERIES_COUNT, PromptDiscoveryInput};
use crate::mcp::{AgentTaskRole, ContextStreamKind, DiscoveryKind, can_read_context_stream, glob_match};
use crate::triage::sha256_hex;

/// Default time-to-live for active `<project>/discoveries` rows (`30 days` in ms, Spec §1.6).
pub const DISCOVERY_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Rolling lookback window for `<project>/ci-health` sightings (`30 days` in ms, Spec §1.6).
pub const CI_HEALTH_ROLLING_WINDOW_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Maximum active blackboard entries injected per authorized stream (`20`, Spec §1.5, §1.6).
pub const MAX_BLACKBOARD_ENTRIES_PER_STREAM: usize = MAX_DISCOVERIES_COUNT;

/// Hard UTF-8 byte ceiling for Evidence blackboard injection into a prompt packet (`8 KiB`).
pub const MAX_BLACKBOARD_BYTES: usize = MAX_DISCOVERIES_BYTES;

/// Typed `events.block_schema` emitted whenever `record_discovery` fsyncs a discovery (`Spec §1.6`).
pub const DISCOVERY_BLOCK_SCHEMA: &str = "discovery@1";

/// Typed `events.block_schema` emitted when Gate-4 flaky rerun resolves green (`Spec §1.6, §2.3`).
pub const FLAKE_SIGHTING_BLOCK_SCHEMA: &str = "flake-sighting@1";

/// Normalize a repository-relative path or glob pattern by trimming whitespace, stripping
/// leading `./` and `/` prefixes and trailing `/`, and collapsing consecutive slashes.
pub fn normalize_repo_path(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else {
            break;
        }
    }
    s = s.trim_end_matches('/');
    if s.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity(s.len());
    let mut prev_slash = false;
    for ch in s.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
                prev_slash = true;
            }
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out
}

/// Canonicalize, deduplicate, and sort `paths` into deterministic repository-relative paths.
pub fn normalize_discovery_paths(paths: &[String]) -> Vec<String> {
    let mut unique = BTreeSet::new();
    for raw in paths {
        let norm = normalize_repo_path(raw);
        if !norm.is_empty() {
            unique.insert(norm);
        }
    }
    unique.into_iter().collect()
}

/// Compute the canonical SHA-256 `anchor_hash` for `(project_id, repo, kind, normalized_paths, symbol)`.
pub fn compute_discovery_anchor_hash(
    project_id: &str,
    repo: &str,
    kind: DiscoveryKind,
    normalized_paths: &[String],
    symbol: Option<&str>,
) -> String {
    let paths_json = serde_json::to_string(normalized_paths).unwrap_or_else(|_| "[]".into());
    let clean_symbol = symbol.map(str::trim).unwrap_or("");
    let seed = format!(
        "{}|{}|{}|{}|{}",
        project_id.trim(),
        repo.trim(),
        kind.as_str(),
        paths_json,
        clean_symbol
    );
    sha256_hex(seed.as_bytes())
}

/// Derive the deterministic `disc-<16hex>` primary key from `anchor_hash`.
pub fn discovery_id_from_anchor_hash(anchor_hash: &str) -> String {
    let prefix = &anchor_hash[..anchor_hash.len().min(16)];
    format!("disc-{prefix}")
}

/// Return `true` when a discovery's recorded `discovery_repo` (`"owner/name"` or short `"name"`)
/// refers to the repository `(pushed_owner, pushed_repo_name)`.
pub fn discovery_repo_matches(
    discovery_repo: &str,
    pushed_owner: &str,
    pushed_repo_name: &str,
) -> bool {
    let trimmed = discovery_repo.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some((disc_owner, disc_name)) = trimmed.split_once('/') {
        disc_owner.eq_ignore_ascii_case(pushed_owner.trim())
            && disc_name.eq_ignore_ascii_case(pushed_repo_name.trim())
    } else {
        trimmed.eq_ignore_ascii_case(pushed_repo_name.trim())
    }
}

/// Return `true` if `modified_path` touches `discovery_pattern` by exact normalized match,
/// segment-safe directory prefix (`dir/file` touches `dir` and vice versa), or POSIX glob.
pub fn discovery_path_touched(discovery_pattern: &str, modified_path: &str) -> bool {
    let pat = normalize_repo_path(discovery_pattern);
    let touched = normalize_repo_path(modified_path);
    if pat.is_empty() || touched.is_empty() {
        return false;
    }
    if pat == touched {
        return true;
    }
    if pat.contains('*') || pat.contains('?') {
        return glob_match(&pat, &touched);
    }
    is_segment_prefix(&pat, &touched) || is_segment_prefix(&touched, &pat)
}

fn is_segment_prefix(prefix: &str, full: &str) -> bool {
    full.len() > prefix.len()
        && full.starts_with(prefix)
        && full.as_bytes().get(prefix.len()) == Some(&b'/')
}

/// Return `true` when a `base_branch` push on `(pushed_owner, pushed_repo_name)` modifying
/// `modified_paths` touches at least one anchored path in `discovery_paths`.
pub fn is_discovery_staled_by_push(
    discovery_repo: &str,
    discovery_paths: &[String],
    pushed_owner: &str,
    pushed_repo_name: &str,
    modified_paths: &[String],
) -> bool {
    if !discovery_repo_matches(discovery_repo, pushed_owner, pushed_repo_name) {
        return false;
    }
    if discovery_paths.is_empty() || modified_paths.is_empty() {
        return false;
    }
    for disc_path in discovery_paths {
        for mod_path in modified_paths {
            if discovery_path_touched(disc_path, mod_path) {
                return true;
            }
        }
    }
    false
}

/// Aggregated rolling `30d` `<project>/ci-health` counts for one `(repo, step_name)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CiHealthStepSummary {
    pub repo: String,
    pub step_name: String,
    pub pass_count: u64,
    pub flake_count: u64,
    pub fail_count: u64,
    pub refused_count: u64,
    pub latest_recorded_at_ms: i64,
}

/// Candidate Evidence blackboard inputs offered for prompt packet assembly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceBlackboardInput {
    #[serde(default)]
    pub discoveries: Vec<PromptDiscoveryInput>,
    #[serde(default)]
    pub ci_health: Vec<CiHealthStepSummary>,
}

/// Role-filtered, byte- and entry-bounded Evidence blackboard Markdown section.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderedEvidenceBlackboard {
    pub markdown: String,
    pub included_discoveries: usize,
    pub discoveries_bytes: usize,
    pub included_ci_health: usize,
    pub ci_health_bytes: usize,
}

/// Render the authorized Evidence blackboard stream(s) for `role`:
/// - Enforces `can_read_context_stream(role, Discoveries)` and `can_read_context_stream(role, CiHealth)`
///   in Rust so cold Brakes (`AutomatedReview`, `AdversarialVerify`) always receive empty output.
/// - Bounds each authorized stream to `<= 20` entries (`MAX_BLACKBOARD_ENTRIES_PER_STREAM`) and
///   caps total rendered blackboard bytes to `<= 8 KiB` (`MAX_BLACKBOARD_BYTES`).
pub fn render_evidence_blackboard_for_role(
    role: AgentTaskRole,
    input: &EvidenceBlackboardInput,
) -> RenderedEvidenceBlackboard {
    let allow_discoveries =
        can_read_context_stream(role, ContextStreamKind::Discoveries) && !input.discoveries.is_empty();
    let allow_ci_health =
        can_read_context_stream(role, ContextStreamKind::CiHealth) && !input.ci_health.is_empty();

    if !allow_discoveries && !allow_ci_health {
        return RenderedEvidenceBlackboard::default();
    }

    // Format rolling 30d CI health first (up to 4 KiB when sharing budget with discoveries, or 8 KiB alone)
    // so large discovery summaries never starve authorized ci-health rollups on Scout/Ratchet/Retro.
    let ci_budget = if allow_discoveries && allow_ci_health {
        MAX_BLACKBOARD_BYTES / 2
    } else if allow_ci_health {
        MAX_BLACKBOARD_BYTES
    } else {
        0
    };

    let (ci_section, included_ci_health) = if allow_ci_health {
        format_ci_health_section(&input.ci_health, ci_budget)
    } else {
        (String::new(), 0)
    };
    let ci_health_bytes = ci_section.len();

    let sep_len = usize::from(!ci_section.is_empty() && allow_discoveries);
    let disc_budget = MAX_BLACKBOARD_BYTES
        .saturating_sub(ci_health_bytes)
        .saturating_sub(sep_len);

    let (disc_section, included_discoveries) = if allow_discoveries && disc_budget > 0 {
        format_discoveries_section(&input.discoveries, disc_budget)
    } else {
        (String::new(), 0)
    };
    let discoveries_bytes = disc_section.len();

    let markdown = match (disc_section.is_empty(), ci_section.is_empty()) {
        (true, true) => String::new(),
        (false, true) => disc_section,
        (true, false) => ci_section,
        (false, false) => format!("{disc_section}\n{ci_section}"),
    };

    RenderedEvidenceBlackboard {
        markdown,
        included_discoveries,
        discoveries_bytes,
        included_ci_health,
        ci_health_bytes,
    }
}

fn format_discoveries_section(
    discoveries: &[PromptDiscoveryInput],
    max_bytes: usize,
) -> (String, usize) {
    let header = "## Project Discoveries\n\n";
    if max_bytes <= header.len() {
        return (String::new(), 0);
    }
    let mut section = String::from(header);
    let mut count = 0usize;
    for d in discoveries.iter().take(MAX_BLACKBOARD_ENTRIES_PER_STREAM) {
        let mut line = String::new();
        let _ = write!(&mut line, "- **[{}]** `{}`", d.kind, d.repo);
        if !d.paths.is_empty() {
            let _ = write!(&mut line, " ({})", d.paths.join(", "));
        }
        if let Some(sym) = &d.symbol
            && !sym.trim().is_empty()
        {
            let _ = write!(&mut line, " `{}`", sym.trim());
        }
        let _ = writeln!(&mut line, ": {}", d.summary.trim());

        if section.len() + line.len() > max_bytes {
            break;
        }
        section.push_str(&line);
        count += 1;
    }
    if count == 0 {
        (String::new(), 0)
    } else {
        (section, count)
    }
}

fn format_ci_health_section(
    summaries: &[CiHealthStepSummary],
    max_bytes: usize,
) -> (String, usize) {
    let header = "## Rolling 30-Day CI Health\n\n";
    if max_bytes <= header.len() {
        return (String::new(), 0);
    }
    let mut section = String::from(header);
    let mut count = 0usize;
    for s in summaries.iter().take(MAX_BLACKBOARD_ENTRIES_PER_STREAM) {
        let mut line = String::new();
        let _ = writeln!(
            &mut line,
            "- **`{}`** (`{}`): `pass={}`, `flake={}`, `fail={}`, `refused={}`",
            s.step_name.trim(),
            s.repo.trim(),
            s.pass_count,
            s.flake_count,
            s.fail_count,
            s.refused_count,
        );
        if section.len() + line.len() > max_bytes {
            break;
        }
        section.push_str(&line);
        count += 1;
    }
    if count == 0 {
        (String::new(), 0)
    } else {
        (section, count)
    }
}
