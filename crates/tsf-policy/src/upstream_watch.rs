//! Pure, deterministic policy for Upstream Release Watchers (`task = "upstream_watch"`,
//! Spec §2, ADR-0016): source fingerprinting, SemVer bump filtering, untrusted release notes
//! delimiter escaping and fencing (`<= 32 KiB`), host-controlled dedupe keys, and
//! policy-clamped label/routing evaluation.
//!
//! Strictly zero-I/O and deterministic (`BTreeMap`/`BTreeSet` only, ADR-0010).

use serde::{Deserialize, Serialize};

use crate::config::{ScheduledTicketPolicy, UpstreamWatchSource, VersionBumpKind};
use crate::mcp::UpstreamAssessmentAction;
use crate::triage::sha256_hex;
use crate::truncate_utf8_bytes;

/// Canonical `source_kind` stored in `runs-ledger.db` `ticket_dedupe` for upstream watches.
pub const UPSTREAM_WATCH_DEDUPE_SOURCE_KIND: &str = "upstream_watch";

/// Hidden HTML comment marker stamping upstream watch provenance onto created GitHub issues.
pub const UPSTREAM_WATCH_MARKER_PREFIX: &str = "<!-- tsf-upstream-watch:";

/// Maximum UTF-8 byte length of frozen untrusted upstream release evidence (`32 KiB`, Spec §2.3).
pub const MAX_UPSTREAM_EVIDENCE_BYTES: usize = 32 * 1024;

/// Format a canonical hidden `<!-- tsf-upstream-watch: assessment=<id> -->` marker.
pub fn render_upstream_watch_marker(assessment_id: &str) -> String {
    format!("{UPSTREAM_WATCH_MARKER_PREFIX} assessment={} -->", assessment_id.trim())
}

/// Extract the `assessment_id` from an embedded `<!-- tsf-upstream-watch: assessment=<id> -->` marker.
pub fn parse_upstream_watch_marker(text: &str) -> Option<String> {
    let start = text.find(UPSTREAM_WATCH_MARKER_PREFIX)?;
    let after = &text[start + UPSTREAM_WATCH_MARKER_PREFIX.len()..];
    let end = after.find("-->")?;
    let inner = after[..end].trim();
    for tok in inner.split_whitespace() {
        if let Some(val) = tok.strip_prefix("assessment=")
            && !val.is_empty()
        {
            return Some(val.to_string());
        }
    }
    None
}

/// Return `true` when `text` contains a `<!-- tsf-upstream-watch: ... -->` provenance marker.
pub fn has_upstream_watch_marker(text: &str) -> bool {
    parse_upstream_watch_marker(text).is_some()
}

/// Compute the deterministic `source_fingerprint` (`sha256`) for an [`UpstreamWatchSource`].
///
/// Changing `kind`, `repo`, `tag_prefix`, `gem`, or `pool` changes the fingerprint so cursor
/// observation resets cleanly without mutating historical assessments (Spec §2.2).
pub fn compute_upstream_source_fingerprint(source: &UpstreamWatchSource) -> String {
    let canonical = serde_json::to_string(source).unwrap_or_default();
    sha256_hex(canonical.as_bytes())
}

/// Compute the host-controlled canonical `ticket_dedupe` key for an upstream release (Spec §2.5):
/// `upstream:<provider>:<canonical_source>:<normalized_version>`.
pub fn upstream_dedupe_key(
    provider: &str,
    canonical_source: &str,
    normalized_version: &str,
) -> String {
    format!(
        "upstream:{}:{}:{}",
        provider.trim().to_ascii_lowercase(),
        canonical_source.trim().to_ascii_lowercase(),
        normalized_version.trim()
    )
}

/// Sanitize untrusted upstream release notes, strip control characters and delimiter breakouts
/// (`</untrusted_upstream_release`, `<untrusted_upstream_release`, `<!-- tsf-`), clamp to
/// `max_bytes`, and wrap strictly inside `<untrusted_upstream_release>...</untrusted_upstream_release>`.
pub fn sanitize_and_fence_upstream_release_notes(raw: &str, max_bytes: usize) -> String {
    let filtered: String = raw
        .chars()
        .filter(|&c| c == '\n' || c == '\t' || (!c.is_control() && c != '\u{feff}'))
        .collect();
    let escaped = escape_upstream_delimiters(&filtered);
    let open = "<untrusted_upstream_release>\n";
    let close = "\n</untrusted_upstream_release>";
    let budget = max_bytes.saturating_sub(open.len() + close.len());
    let bounded = if escaped.len() > budget {
        let trunc = truncate_utf8_bytes(&escaped, budget.saturating_sub(16));
        format!("{trunc}\n...[truncated]")
    } else {
        escaped
    };
    format!("{open}{bounded}{close}")
}

fn escape_upstream_delimiters(input: &str) -> String {
    let patterns: &[(&[u8], &str)] = &[
        (b"</untrusted_upstream_release", "&lt;/untrusted_upstream_release"),
        (b"<untrusted_upstream_release", "&lt;untrusted_upstream_release"),
        (b"<!-- tsf-", "&lt;!-- tsf-"),
        (b"<!--tsf-", "&lt;!--tsf-"),
    ];
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let mut matched = false;
        for &(pat, replacement) in patterns {
            if i + pat.len() <= bytes.len() && bytes[i..i + pat.len()].eq_ignore_ascii_case(pat) {
                out.push_str(replacement);
                i += pat.len();
                matched = true;
                break;
            }
        }
        if !matched {
            let ch = input[i..].chars().next().expect("valid utf-8 boundary");
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Parsed SemVer version supporting optional `tag_prefix` stripping and `MAJOR.MINOR[.PATCH]`
/// (for Xcode versions like `27.2` as well as standard `2.39.0` releases).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UpstreamSemver {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl UpstreamSemver {
    /// Parse a release tag/version string after optionally stripping `tag_prefix` (or leading `v`).
    pub fn parse(raw: &str, tag_prefix: Option<&str>) -> Option<Self> {
        let mut s = raw.trim();
        if let Some(prefix) = tag_prefix {
            s = s.strip_prefix(prefix)?;
        } else if let Some(rest) = s.strip_prefix('v') {
            s = rest;
        }
        // Strip build metadata (`+...`)
        let (before_build, _) = s.split_once('+').unwrap_or((s, ""));
        // Split optional prerelease (`-...`), treating canonical stable release markers like
        // Swift's `swift-6.4.4-RELEASE` as stable (`prerelease: None`).
        let (core, prerelease) = match before_build.split_once('-') {
            Some((c, pre)) if pre.eq_ignore_ascii_case("release") => (c, None),
            Some((c, pre)) if !pre.is_empty() => (c, Some(pre.to_string())),
            Some(_) => return None,
            None => (before_build, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        if parts.len() < 2 || parts.len() > 3 {
            return None;
        }
        let major = parts[0].parse::<u64>().ok()?;
        let minor = parts[1].parse::<u64>().ok()?;
        let patch = if parts.len() == 3 {
            parts[2].parse::<u64>().ok()?
        } else {
            0
        };
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    pub fn is_prerelease(&self) -> bool {
        self.prerelease.is_some()
    }

    /// Compare strictly upward bump from `baseline` to `self` against `min_bump`.
    ///
    /// Rejects equal or older versions (e.g. `2.37.9` backports after `2.38.0`).
    pub fn satisfies_min_bump(&self, baseline: &Self, min_bump: VersionBumpKind) -> bool {
        let base_tuple = (baseline.major, baseline.minor, baseline.patch);
        let cand_tuple = (self.major, self.minor, self.patch);
        if cand_tuple < base_tuple {
            return false;
        }
        if cand_tuple == base_tuple {
            // Only allow graduating from prerelease -> stable of same version when min_bump == Patch.
            return baseline.is_prerelease()
                && !self.is_prerelease()
                && min_bump == VersionBumpKind::Patch;
        }
        match min_bump {
            VersionBumpKind::Patch => true,
            VersionBumpKind::Minor => {
                self.major > baseline.major || self.minor > baseline.minor
            }
            VersionBumpKind::Major => self.major > baseline.major,
        }
    }
}

/// Policy-clamped GitHub issue routing plan for an [`UpstreamAssessmentAction`] (Spec §2.5, ADR-0016).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamWatchRoutePlan {
    pub create_issue: bool,
    pub labels: Vec<String>,
    pub parked_for_human: bool,
    pub stamp_verification_contract: bool,
}

/// Evaluate the Spec §2.5 policy-clamped label/routing matrix for an upstream assessment verdict.
pub fn evaluate_upstream_assessment_routing(
    action: UpstreamAssessmentAction,
    effective_ticket_policy: ScheduledTicketPolicy,
    explore_auto_ready: bool,
) -> UpstreamWatchRoutePlan {
    let auto_ready_allowed =
        effective_ticket_policy == ScheduledTicketPolicy::AutoReady && explore_auto_ready;
    match action {
        UpstreamAssessmentAction::Noop => UpstreamWatchRoutePlan {
            create_issue: false,
            labels: Vec::new(),
            parked_for_human: false,
            stamp_verification_contract: false,
        },
        UpstreamAssessmentAction::SinglePr => {
            if auto_ready_allowed {
                UpstreamWatchRoutePlan {
                    create_issue: true,
                    labels: vec!["tsf:ready".into()],
                    parked_for_human: false,
                    stamp_verification_contract: true,
                }
            } else {
                UpstreamWatchRoutePlan {
                    create_issue: true,
                    labels: vec!["tsf:intake".into()],
                    parked_for_human: true,
                    stamp_verification_contract: true,
                }
            }
        }
        UpstreamAssessmentAction::Decompose => {
            if auto_ready_allowed {
                UpstreamWatchRoutePlan {
                    create_issue: true,
                    labels: vec!["tsf:decompose".into()],
                    parked_for_human: false,
                    stamp_verification_contract: false,
                }
            } else {
                UpstreamWatchRoutePlan {
                    create_issue: true,
                    labels: vec!["tsf:intake".into(), "tsf:needs-human".into()],
                    parked_for_human: true,
                    stamp_verification_contract: false,
                }
            }
        }
        UpstreamAssessmentAction::Wayfinder => {
            if auto_ready_allowed {
                UpstreamWatchRoutePlan {
                    create_issue: true,
                    labels: vec!["wayfinder:map".into()],
                    parked_for_human: false,
                    stamp_verification_contract: false,
                }
            } else {
                UpstreamWatchRoutePlan {
                    create_issue: true,
                    labels: vec!["tsf:intake".into(), "tsf:needs-human".into()],
                    parked_for_human: true,
                    stamp_verification_contract: false,
                }
            }
        }
        UpstreamAssessmentAction::NeedsHuman => UpstreamWatchRoutePlan {
            create_issue: true,
            labels: vec!["tsf:needs-human".into()],
            parked_for_human: true,
            stamp_verification_contract: false,
        },
    }
}
