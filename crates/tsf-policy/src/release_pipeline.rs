//! Pure, deterministic generic library/SDK release pipeline policy (ADR-0026, Fix #67).
//!
//! Separates autonomous release decision (`ReleaseProposal` submitted by `ReleaseSteward` or an
//! operator) from the project's deterministic release pipeline rules (`[release]` in `tsf.toml`).
//!
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::cmp::Ordering;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::ReleaseConfig;

/// SemVer 2.0.0 version supporting both stable (`MAJOR.MINOR.PATCH`) and prerelease
/// (`MAJOR.MINOR.PATCH-alpha.1`, `MAJOR.MINOR.PATCH-rc.2`) releases.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SemverVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerelease: Option<String>,
}

impl SemverVersion {
    /// Parse `"v0.1.0"`, `"0.1.0"`, `"refs/tags/v0.1.0-rc.1"`, or `"0.1.0-alpha.2"` with an
    /// optional configurable `tag_prefix` (default `"v"`).
    pub fn parse_with_prefix(raw: &str, tag_prefix: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let stripped_ref = trimmed.strip_prefix("refs/tags/").unwrap_or(trimmed);
        let without_prefix = if !tag_prefix.is_empty() {
            stripped_ref.strip_prefix(tag_prefix).unwrap_or(stripped_ref)
        } else {
            stripped_ref
        };
        let (core, prerelease) = match without_prefix.split_once('-') {
            Some((c, pre)) => {
                let p = pre.trim();
                if p.is_empty()
                    || !p
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                {
                    return None;
                }
                (c, Some(p.to_string()))
            }
            None => (without_prefix, None),
        };
        let mut parts = core.split('.');
        let major = parse_semver_num(parts.next()?)?;
        let minor = parse_semver_num(parts.next()?)?;
        let patch = parse_semver_num(parts.next()?)?;
        if parts.next().is_some() {
            return None;
        }
        Some(Self {
            major,
            minor,
            patch,
            prerelease,
        })
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::parse_with_prefix(raw, "v")
    }

    pub fn is_prerelease(&self) -> bool {
        self.prerelease.is_some()
    }

    pub fn tag_name(&self, tag_prefix: &str) -> String {
        format!("{tag_prefix}{self}")
    }
}

impl fmt::Display for SemverVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.prerelease {
            Some(pre) => write!(f, "{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

impl Ord for SemverVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (&self.prerelease, &other.prerelease) {
                // SemVer 2.0.0: stable release has higher precedence than prerelease of same core.
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease_identifiers(a, b),
            })
    }
}

impl PartialOrd for SemverVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_semver_num(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok()
}

fn compare_prerelease_identifiers(a: &str, b: &str) -> Ordering {
    let a_parts: Vec<&str> = a.split('.').collect();
    let b_parts: Vec<&str> = b.split('.').collect();
    for (pa, pb) in a_parts.iter().zip(b_parts.iter()) {
        let ord = match (pa.parse::<u64>(), pb.parse::<u64>()) {
            (Ok(na), Ok(nb)) => na.cmp(&nb),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => pa.cmp(pb),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    a_parts.len().cmp(&b_parts.len())
}

/// Requested semantic version bump kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseBumpKind {
    Patch,
    Minor,
    Major,
    Prerelease,
}

impl ReleaseBumpKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Minor => "minor",
            Self::Major => "major",
            Self::Prerelease => "prerelease",
        }
    }
}

/// Structured decision submitted by `AgentTaskRole::ReleaseSteward` (or constructed by CLI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseStewardAction {
    NoReleaseNeeded,
    CutRelease,
    /// A milestone would be releasable except a concrete defect breaks a release gate
    /// (consumer smoke failure, packaging/capability error, artifact build error, etc.);
    /// triggers host-side deduplicated `tsf:self-heal` + `tsf:ready` repair ticket creation.
    ReportBlocker,
}

/// Structured proposal submitted via `submit_proposal` by `AgentTaskRole::ReleaseSteward`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ReleaseProposal {
    pub action: ReleaseStewardAction,
    /// Required when `action == CutRelease`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bump: Option<ReleaseBumpKind>,
    /// Optional prerelease channel label (e.g. `"alpha"`, `"rc"`) when `bump == Prerelease`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prerelease_channel: Option<String>,
    /// Concise human-readable justification for cutting, deferring, or reporting a blocker.
    pub rationale: String,
    /// Markdown release notes summarizing user-facing changes (required when `action == CutRelease`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_notes_md: Option<String>,
    /// Concise repair ticket title (required when `action == ReportBlocker`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocker_title: Option<String>,
    /// Stable lowercase dedupe key (e.g. `"consumer-smoke-pkg-temporal-caps"`) used to avoid
    /// opening duplicate repair tickets across scheduled steward ticks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocker_dedupe_key: Option<String>,
    /// Concrete diagnostics, failing command/output, and acceptance criteria for the autonomous
    /// repair ticket (required when `action == ReportBlocker`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocker_details_md: Option<String>,
}

impl ReleaseProposal {
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if self.rationale.trim().is_empty() {
            errs.push("ReleaseProposal.rationale must not be empty".into());
        }
        match self.action {
            ReleaseStewardAction::NoReleaseNeeded => {}
            ReleaseStewardAction::CutRelease => {
                if self.bump.is_none() {
                    errs.push("ReleaseProposal.bump is required when action=cut_release".into());
                }
                if self
                    .release_notes_md
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    errs.push(
                        "ReleaseProposal.release_notes_md must not be empty when action=cut_release"
                            .into(),
                    );
                }
            }
            ReleaseStewardAction::ReportBlocker => {
                if self
                    .blocker_title
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    errs.push(
                        "ReleaseProposal.blocker_title must not be empty when action=report_blocker"
                            .into(),
                    );
                }
                if self
                    .blocker_details_md
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    errs.push(
                        "ReleaseProposal.blocker_details_md must not be empty when action=report_blocker"
                            .into(),
                    );
                }
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }
}

/// Deterministically compute the next monotonic [`SemverVersion`] from the latest existing tag.
pub fn compute_next_release_version(
    latest: Option<&SemverVersion>,
    bump: ReleaseBumpKind,
    prerelease_channel: Option<&str>,
) -> Result<SemverVersion, String> {
    let channel = prerelease_channel
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("rc");
    if !channel
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(format!(
            "invalid prerelease channel '{channel}' (must be ASCII alphanumeric/hyphen)"
        ));
    }

    let next = match (latest, bump) {
        (None, ReleaseBumpKind::Patch | ReleaseBumpKind::Minor) => SemverVersion {
            major: 0,
            minor: 1,
            patch: 0,
            prerelease: None,
        },
        (None, ReleaseBumpKind::Major) => SemverVersion {
            major: 1,
            minor: 0,
            patch: 0,
            prerelease: None,
        },
        (None, ReleaseBumpKind::Prerelease) => SemverVersion {
            major: 0,
            minor: 1,
            patch: 0,
            prerelease: Some(format!("{channel}.1")),
        },
        (Some(cur), ReleaseBumpKind::Patch) => {
            if cur.is_prerelease() {
                // Promote `X.Y.Z-rc.N` -> `X.Y.Z`.
                SemverVersion {
                    major: cur.major,
                    minor: cur.minor,
                    patch: cur.patch,
                    prerelease: None,
                }
            } else {
                SemverVersion {
                    major: cur.major,
                    minor: cur.minor,
                    patch: cur.patch.saturating_add(1),
                    prerelease: None,
                }
            }
        }
        (Some(cur), ReleaseBumpKind::Minor) => {
            if cur.is_prerelease() && cur.patch == 0 {
                SemverVersion {
                    major: cur.major,
                    minor: cur.minor,
                    patch: 0,
                    prerelease: None,
                }
            } else {
                SemverVersion {
                    major: cur.major,
                    minor: cur.minor.saturating_add(1),
                    patch: 0,
                    prerelease: None,
                }
            }
        }
        (Some(cur), ReleaseBumpKind::Major) => {
            if cur.is_prerelease() && cur.minor == 0 && cur.patch == 0 {
                SemverVersion {
                    major: cur.major,
                    minor: 0,
                    patch: 0,
                    prerelease: None,
                }
            } else {
                SemverVersion {
                    major: cur.major.saturating_add(1),
                    minor: 0,
                    patch: 0,
                    prerelease: None,
                }
            }
        }
        (Some(cur), ReleaseBumpKind::Prerelease) => {
            if let Some(ref pre) = cur.prerelease
                && let Some((existing_chan, num_str)) = pre.rsplit_once('.')
                && existing_chan == channel
                && let Ok(n) = num_str.parse::<u64>()
            {
                SemverVersion {
                    major: cur.major,
                    minor: cur.minor,
                    patch: cur.patch,
                    prerelease: Some(format!("{channel}.{}", n.saturating_add(1))),
                }
            } else {
                SemverVersion {
                    major: cur.major,
                    minor: cur.minor.saturating_add(1),
                    patch: 0,
                    prerelease: Some(format!("{channel}.1")),
                }
            }
        }
    };

    if let Some(cur) = latest
        && next <= *cur
    {
        return Err(format!(
            "computed release version '{next}' is not strictly greater than latest tag '{cur}'"
        ));
    }
    Ok(next)
}

/// Host-observed state of `base_branch` HEAD evaluated against `[release]` policy gates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseEligibilityInput {
    pub latest_version: Option<SemverVersion>,
    pub commits_since_last_tag: usize,
    pub head_sha: String,
    pub post_merge_check_passed: bool,
    pub external_ci_passed: bool,
    pub active_quarantine_exists: bool,
    pub governance_clean: bool,
    pub open_self_heal_issues: usize,
    /// `true` when an operator explicitly approved this release (e.g. `tsf ctl release cut --approve`).
    pub human_approved: bool,
}

/// Deterministic gate outcome for a proposed release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseEligibilityOutcome {
    NoReleaseNeeded {
        reason: String,
    },
    BlockerReported {
        title: String,
        dedupe_key: String,
        details_md: String,
        rationale: String,
    },
    Approved {
        target_version: SemverVersion,
        tag_name: String,
        is_prerelease: bool,
    },
    RequiresHumanApproval {
        target_version: SemverVersion,
        tag_name: String,
        reason: String,
    },
    Blocked {
        reasons: Vec<String>,
    },
}

/// Deterministically evaluate whether a proposed release satisfies every gate declared in
/// the project's `[release]` pipeline configuration.
pub fn evaluate_release_eligibility(
    proposal: &ReleaseProposal,
    input: &ReleaseEligibilityInput,
    cfg: &ReleaseConfig,
) -> ReleaseEligibilityOutcome {
    if let Err(errs) = proposal.validate() {
        return ReleaseEligibilityOutcome::Blocked { reasons: errs };
    }
    if proposal.action == ReleaseStewardAction::NoReleaseNeeded {
        return ReleaseEligibilityOutcome::NoReleaseNeeded {
            reason: proposal.rationale.clone(),
        };
    }
    if proposal.action == ReleaseStewardAction::ReportBlocker {
        let title = proposal
            .blocker_title
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_string();
        let raw_key = proposal
            .blocker_dedupe_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(title.as_str());
        let dedupe_key: String = raw_key
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(80)
            .collect();
        let details_md = proposal
            .blocker_details_md
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_string();
        return ReleaseEligibilityOutcome::BlockerReported {
            title,
            dedupe_key,
            details_md,
            rationale: proposal.rationale.clone(),
        };
    }

    let mut reasons = Vec::new();
    if !cfg.enabled {
        reasons.push("[release].enabled is false for this repository".into());
    }
    if input.head_sha.trim().is_empty() {
        reasons.push("base_branch HEAD SHA is empty".into());
    }
    let min_commits = cfg.min_commits_since_last_tag as usize;
    if input.commits_since_last_tag < min_commits {
        reasons.push(format!(
            "only {} commit(s) since last tag (minimum required: {min_commits})",
            input.commits_since_last_tag
        ));
    }
    if cfg.require_clean_post_merge_check && !input.post_merge_check_passed {
        reasons.push(format!(
            "base_branch PostMergeCheck (tsf/check) has not passed on HEAD '{}'",
            &input.head_sha[..input.head_sha.len().min(12)]
        ));
    }
    if cfg.require_green_external_ci && !input.external_ci_passed {
        reasons.push(format!(
            "external CI checks have not passed on HEAD '{}'",
            &input.head_sha[..input.head_sha.len().min(12)]
        ));
    }
    if cfg.require_zero_quarantines && input.active_quarantine_exists {
        reasons.push("an active [self_healing] project quarantine is open".into());
    }
    if cfg.require_zero_quarantines && input.open_self_heal_issues > 0 {
        reasons.push(format!(
            "{} open tsf:self-heal issue(s) must resolve before releasing",
            input.open_self_heal_issues
        ));
    }
    if cfg.require_governance_clean && !input.governance_clean {
        reasons.push("[governance] project constitution audit is not clean on HEAD".into());
    }

    let bump = proposal.bump.expect("validated CutRelease requires bump");
    let target_version = match compute_next_release_version(
        input.latest_version.as_ref(),
        bump,
        proposal.prerelease_channel.as_deref(),
    ) {
        Ok(v) => v,
        Err(err) => {
            reasons.push(err);
            return ReleaseEligibilityOutcome::Blocked { reasons };
        }
    };

    if !reasons.is_empty() {
        return ReleaseEligibilityOutcome::Blocked { reasons };
    }

    let tag_prefix = cfg.effective_tag_prefix();
    let tag_name = target_version.tag_name(tag_prefix);
    let is_prerelease = target_version.is_prerelease();

    // Enforce channel autonomy vs. human approval policy.
    if !input.human_approved {
        let needs_human = match bump {
            ReleaseBumpKind::Major => cfg.require_human_approval_for_major,
            ReleaseBumpKind::Minor => !cfg.allow_autonomous_minor,
            ReleaseBumpKind::Patch => !cfg.allow_autonomous_patch,
            ReleaseBumpKind::Prerelease => !cfg.allow_autonomous_prerelease,
        };
        if needs_human {
            return ReleaseEligibilityOutcome::RequiresHumanApproval {
                target_version,
                tag_name: tag_name.clone(),
                reason: format!(
                    "release '{tag_name}' ({}) requires explicit human approval under [release] channel policy",
                    bump.as_str()
                ),
            };
        }
    }

    ReleaseEligibilityOutcome::Approved {
        target_version,
        tag_name,
        is_prerelease,
    }
}

/// Structured terminal outcome of executing the generic per-project `[release]` pipeline
/// (ADR-0026, Fix #67).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ExecuteLibraryReleaseOutcome {
    NoReleaseNeeded {
        reason: String,
    },
    Blocked {
        reasons: Vec<String>,
    },
    AwaitingHumanApproval {
        tag_name: String,
        version: String,
        target_sha: String,
        reason: String,
    },
    DryRunApproved {
        tag_name: String,
        version: String,
        target_sha: String,
        is_prerelease: bool,
        commits_since_last_tag: usize,
        artifact_count: usize,
        pre_tag_smoke_count: usize,
        post_tag_smoke_count: usize,
    },
    PreSmokeFailed {
        tag_name: String,
        command: String,
        exit_code: i32,
        output: String,
    },
    ArtifactBuildFailed {
        tag_name: String,
        artifact_name: String,
        exit_code: i32,
        output: String,
    },
    Published {
        tag_name: String,
        version: String,
        target_sha: String,
        tag_object_sha: String,
        release_url: String,
        is_prerelease: bool,
        uploaded_assets: Vec<String>,
        post_smoke_verified: bool,
        post_smoke_warning: Option<String>,
    },
}

/// Render a canonical `SHA256SUMS.txt` file sorted deterministically by filename.
pub fn render_sha256sums(artifacts: &[(String, String)]) -> String {
    let mut sorted = artifacts.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::new();
    for (filename, sha256) in sorted {
        out.push_str(&format!("{sha256}  {filename}\n"));
    }
    out
}

/// Render final GitHub Release Markdown body appending a checksum table when prebuilt artifacts
/// are attached.
pub fn render_release_notes_markdown(
    tag_name: &str,
    proposal_notes: &str,
    artifact_checksums: &[(String, String)],
) -> String {
    let mut body = proposal_notes.trim().to_string();
    if body.is_empty() {
        body = format!("Release `{tag_name}`.");
    }
    if !artifact_checksums.is_empty() {
        let mut sorted = artifact_checksums.to_vec();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        body.push_str("\n\n### Prebuilt Artifacts & SHA-256 Checksums\n\n| Asset | SHA-256 |\n|---|---|\n");
        for (name, sha) in sorted {
            body.push_str(&format!("| `{name}` | `{sha}` |\n"));
        }
    }
    body
}
