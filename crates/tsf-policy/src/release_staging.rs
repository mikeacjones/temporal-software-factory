//! Pure, deterministic policy for Trusted Host-Side iOS Release Staging & Paired Pre-Tag
//! `SpokenShelf` Draft PR orchestration (`ReleaseStagingWorkflow`, Spec §4, ADR-0015).
//!
//! Strictly zero-I/O and deterministic (`BTreeMap`/`BTreeSet` only, ADR-0010).

use serde::{Deserialize, Serialize};

use crate::public_release::SemverReleaseTag;

/// Dedicated host worker Task Queue for trusted Apple signing, TestFlight upload,
/// and App Store Connect polling (strictly isolated from disposable `runner-*` queues, ADR-0015).
pub const TRUSTED_MACOS_RELEASE_TASK_QUEUE: &str = "trusted-macos-release";

/// Canonical `ReleaseStagingWorkflow` ID (`release-stage/<owner>/<primary>/<version>`, Spec §4.2).
pub fn release_staging_workflow_id(
    primary_owner: &str,
    primary_repo: &str,
    version: &str,
) -> String {
    let clean_ver = version.trim().trim_start_matches('v');
    format!("release-stage/{primary_owner}/{primary_repo}/{clean_ver}")
}

/// Canonical private Draft PR branch name for Fastlane metadata + QA Test Plan (Spec §4.2).
pub fn stage_release_private_branch_name(version: &str) -> String {
    let clean_ver = version.trim().trim_start_matches('v');
    format!("tsf/stage-release-v{clean_ver}")
}

/// Lifecycle state persisted in `runs-ledger.db` `release_staging_records.state` (Spec §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseStagingState {
    Staging,
    Staged,
    Stale,
    PrematurePublicMerge,
    Finalized,
    Failed,
    Cancelled,
}

impl ReleaseStagingState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Staging => "staging",
            Self::Staged => "staged",
            Self::Stale => "stale",
            Self::PrematurePublicMerge => "premature_public_merge",
            Self::Finalized => "finalized",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Lifecycle state persisted in `runs-ledger.db` `release_staging_builds.state` (Spec §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseBuildState {
    Allocated,
    Archiving,
    Uploading,
    UploadUnknown,
    Processing,
    Valid,
    Failed,
    Invalid,
    Superseded,
}

impl ReleaseBuildState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allocated => "allocated",
            Self::Archiving => "archiving",
            Self::Uploading => "uploading",
            Self::UploadUnknown => "upload_unknown",
            Self::Processing => "processing",
            Self::Valid => "valid",
            Self::Failed => "failed",
            Self::Invalid => "invalid",
            Self::Superseded => "superseded",
        }
    }
}

/// Resolve the target [`SemverReleaseTag`] from the latest existing `vX.Y.Z` tag and an operator
/// version spec (`None` / `"patch"` | `"minor"` | `"major"` | `"X.Y.Z"` | `"vX.Y.Z"`).
pub fn resolve_target_release_version(
    latest_tag: Option<&SemverReleaseTag>,
    spec: Option<&str>,
) -> Result<SemverReleaseTag, String> {
    let raw = spec.unwrap_or("patch").trim();
    match raw {
        "patch" => {
            let (maj, min, pat) = match latest_tag {
                Some(t) => (t.major(), t.minor(), t.patch().saturating_add(1)),
                None => (0, 1, 0),
            };
            SemverReleaseTag::parse(&format!("v{maj}.{min}.{pat}"))
                .ok_or_else(|| "failed to construct patch release tag".into())
        }
        "minor" => {
            let (maj, min) = match latest_tag {
                Some(t) => (t.major(), t.minor().saturating_add(1)),
                None => (0, 1),
            };
            SemverReleaseTag::parse(&format!("v{maj}.{min}.0"))
                .ok_or_else(|| "failed to construct minor release tag".into())
        }
        "major" => {
            let maj = match latest_tag {
                Some(t) => t.major().saturating_add(1),
                None => 1,
            };
            SemverReleaseTag::parse(&format!("v{maj}.0.0"))
                .ok_or_else(|| "failed to construct major release tag".into())
        }
        explicit => {
            let candidate = if explicit.starts_with('v') {
                explicit.to_string()
            } else {
                format!("v{explicit}")
            };
            let parsed = SemverReleaseTag::parse(&candidate).ok_or_else(|| {
                format!(
                    "invalid release version spec '{raw}'; expected 'patch', 'minor', 'major', or strict SemVer 'X.Y.Z'"
                )
            })?;
            if let Some(prev) = latest_tag
                && (parsed.major(), parsed.minor(), parsed.patch())
                    <= (prev.major(), prev.minor(), prev.patch())
            {
                return Err(format!(
                    "target version '{}' must be strictly greater than latest tag '{}'",
                    parsed.tag(),
                    prev.tag()
                ));
            }
            Ok(parsed)
        }
    }
}
