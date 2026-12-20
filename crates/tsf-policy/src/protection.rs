//! Portable Git host protection intent, native capability reporting, and
//! fail-closed autonomy protection floor evaluation (ADR-0020, Spec §2.4).
//!
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::AutonomyMode;

/// Required `tsf/*` brake check contexts on working repositories in `human_merge` mode.
pub const WORKING_HUMAN_MERGE_CHECK_CONTEXTS: &[&str] = &["tsf/check", "tsf/automated-review"];

/// Required `tsf/*` brake check contexts on working repositories in `autonomous_squash` mode.
pub const WORKING_AUTONOMOUS_SQUASH_CHECK_CONTEXTS: &[&str] = &[
    "tsf/check",
    "tsf/automated-review",
    "tsf/adversarial-verify",
];

/// Provider-agnostic protection intent reconciled on a target repository (Spec §2.2, §2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProtectionIntent {
    pub default_branch_pr_only: bool,
    pub required_approving_review_count: u32,
    pub block_force_push: bool,
    pub block_deletion: bool,
    #[serde(default)]
    pub required_check_contexts: BTreeSet<String>,
    pub require_source_pinned_checks: bool,
    pub require_conditional_expected_sha_merge: bool,
    pub require_immutable_tags: bool,
    pub require_immutable_releases: bool,
    pub require_signed_commits: bool,
    pub require_review_thread_resolution: bool,
}

impl ProtectionIntent {
    /// Standard protection intent for a working repository under `autonomy_mode`.
    pub fn for_working_repository(autonomy_mode: AutonomyMode) -> Self {
        let (approvals, contexts) = match autonomy_mode {
            AutonomyMode::HumanMerge => (1, WORKING_HUMAN_MERGE_CHECK_CONTEXTS),
            AutonomyMode::AutonomousSquash => (0, WORKING_AUTONOMOUS_SQUASH_CHECK_CONTEXTS),
        };
        Self {
            default_branch_pr_only: true,
            required_approving_review_count: approvals,
            block_force_push: true,
            block_deletion: true,
            required_check_contexts: contexts.iter().map(|s| (*s).to_string()).collect(),
            require_source_pinned_checks: true,
            require_conditional_expected_sha_merge: true,
            require_immutable_tags: true,
            require_immutable_releases: true,
            require_signed_commits: true,
            require_review_thread_resolution: true,
        }
    }

    /// Standard protection intent for a clean `public_release` companion repository
    /// (zero `tsf/*` required checks).
    pub fn for_public_release() -> Self {
        Self {
            default_branch_pr_only: true,
            required_approving_review_count: 1,
            block_force_push: true,
            block_deletion: true,
            required_check_contexts: BTreeSet::new(),
            require_source_pinned_checks: false,
            require_conditional_expected_sha_merge: true,
            require_immutable_tags: true,
            require_immutable_releases: true,
            require_signed_commits: true,
            require_review_thread_resolution: true,
        }
    }
}

/// Strength of enforcement achieved by a Git host adapter for a protection capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NativeGuaranteeLevel {
    VerifiedNative,
    SoftwareFallbackOnly,
    Unavailable,
}

/// Named protection capability evaluated against [`ProtectionIntent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProtectionCapability {
    DefaultBranchProtection,
    SourcePinnedRequiredChecks,
    ConditionalExpectedShaMerge,
    ImmutableTags,
    ImmutableReleases,
    SignedCommits,
    ReviewThreadResolution,
}

/// Per-capability protection report returned by a `GitHost` adapter (Spec §2.2, §2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProtectionReport {
    pub default_branch_protection: NativeGuaranteeLevel,
    pub required_checks: NativeGuaranteeLevel,
    pub conditional_expected_sha_merge: NativeGuaranteeLevel,
    pub immutable_tags: NativeGuaranteeLevel,
    pub immutable_releases: NativeGuaranteeLevel,
    pub signed_commits: NativeGuaranteeLevel,
    pub review_thread_resolution: NativeGuaranteeLevel,
    pub integration_id_verified: bool,
    #[serde(default)]
    pub diagnostics: Vec<String>,
}

/// A single degraded or missing native guarantee surfaced to the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct DegradedProtectionGuarantee {
    pub capability: ProtectionCapability,
    pub achieved: NativeGuaranteeLevel,
    pub reason: String,
}

/// Outcome of evaluating a [`ProtectionReport`] against [`ProtectionIntent`] and [`AutonomyMode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ProtectionEvaluation {
    pub eligible: bool,
    pub autonomy_mode: AutonomyMode,
    pub operator_acknowledged_limitations: bool,
    #[serde(default)]
    pub degraded_guarantees: Vec<DegradedProtectionGuarantee>,
    #[serde(default)]
    pub blocking_reasons: Vec<String>,
}

/// Pure fail-closed evaluation of Git host protection guarantees against Project autonomy
/// (ADR-0020, Spec §2.4).
///
/// - Under [`AutonomyMode::AutonomousSquash`]: **MUST fail closed** unless default branch
///   protection, source-pinned required checks (`integration_id_verified == true`), conditional
///   expected-SHA merge, immutable tags, and immutable releases are ALL
///   [`NativeGuaranteeLevel::VerifiedNative`] (plus any additional native guarantees required by
///   `intent`). Operator acknowledgement never overrides missing native protections for
///   `autonomous_squash`.
/// - Under [`AutonomyMode::HumanMerge`]: permits reduced native capabilities **only** when
///   `operator_acknowledged_limitations == true`, returning the explicit list of degraded
///   guarantees; fails closed whenever unacknowledged limitations exist.
struct FloorAccumulator {
    autonomous: bool,
    degraded: Vec<DegradedProtectionGuarantee>,
    blocking_reasons: Vec<String>,
}

impl FloorAccumulator {
    fn new(autonomous: bool) -> Self {
        Self {
            autonomous,
            degraded: Vec::new(),
            blocking_reasons: Vec::new(),
        }
    }

    fn record(
        &mut self,
        capability: ProtectionCapability,
        achieved: NativeGuaranteeLevel,
        reason: String,
    ) {
        self.degraded.push(DegradedProtectionGuarantee {
            capability,
            achieved,
            reason: reason.clone(),
        });
        if self.autonomous {
            self.blocking_reasons.push(reason);
        }
    }

    fn require_native(
        &mut self,
        required: bool,
        capability: ProtectionCapability,
        achieved: NativeGuaranteeLevel,
        subject: &str,
    ) {
        if required && achieved != NativeGuaranteeLevel::VerifiedNative {
            self.record(
                capability,
                achieved,
                format!("{subject} {achieved:?} (expected verified_native)"),
            );
        }
    }
}

pub fn evaluate_autonomy_protection_floor(
    intent: &ProtectionIntent,
    report: &ProtectionReport,
    autonomy_mode: AutonomyMode,
    operator_acknowledged_limitations: bool,
) -> ProtectionEvaluation {
    let autonomous = autonomy_mode == AutonomyMode::AutonomousSquash;
    let mut acc = FloorAccumulator::new(autonomous);

    // 1. Default branch protection
    acc.require_native(
        autonomous || intent.default_branch_pr_only || intent.block_force_push || intent.block_deletion,
        ProtectionCapability::DefaultBranchProtection,
        report.default_branch_protection,
        "default branch protection is",
    );

    // 2. Source-pinned required checks (integration_id_verified == true)
    let checks_required = autonomous
        || intent.require_source_pinned_checks
        || !intent.required_check_contexts.is_empty();
    if checks_required
        && (report.required_checks != NativeGuaranteeLevel::VerifiedNative
            || !report.integration_id_verified)
    {
        let achieved = if report.required_checks == NativeGuaranteeLevel::VerifiedNative
            && !report.integration_id_verified
        {
            NativeGuaranteeLevel::SoftwareFallbackOnly
        } else {
            report.required_checks
        };
        let reason = if !report.integration_id_verified {
            format!(
                "required check source-pinning is unverified (integration_id_verified=false, required_checks={:?})",
                report.required_checks
            )
        } else {
            format!(
                "required checks are {:?} (expected verified_native with integration_id_verified=true)",
                report.required_checks
            )
        };
        acc.record(
            ProtectionCapability::SourcePinnedRequiredChecks,
            achieved,
            reason,
        );
    }

    // 3. Conditional expected-SHA merge
    acc.require_native(
        autonomous || intent.require_conditional_expected_sha_merge,
        ProtectionCapability::ConditionalExpectedShaMerge,
        report.conditional_expected_sha_merge,
        "conditional expected-SHA merge is",
    );

    // 4. Immutable tags
    acc.require_native(
        autonomous || intent.require_immutable_tags,
        ProtectionCapability::ImmutableTags,
        report.immutable_tags,
        "immutable tags are",
    );

    // 5. Immutable releases
    acc.require_native(
        autonomous || intent.require_immutable_releases,
        ProtectionCapability::ImmutableReleases,
        report.immutable_releases,
        "immutable releases are",
    );

    // 6. Required signatures (when requested by intent)
    acc.require_native(
        intent.require_signed_commits,
        ProtectionCapability::SignedCommits,
        report.signed_commits,
        "required commit signatures are",
    );

    // 7. Required review thread resolution (when requested by intent)
    acc.require_native(
        intent.require_review_thread_resolution,
        ProtectionCapability::ReviewThreadResolution,
        report.review_thread_resolution,
        "review thread resolution is",
    );

    if !autonomous && !acc.degraded.is_empty() && !operator_acknowledged_limitations {
        acc.blocking_reasons.push(format!(
            "human_merge with {} degraded native protection guarantee(s) requires operator_acknowledged_limitations=true",
            acc.degraded.len()
        ));
    }

    ProtectionEvaluation {
        eligible: acc.blocking_reasons.is_empty(),
        autonomy_mode,
        operator_acknowledged_limitations,
        degraded_guarantees: acc.degraded,
        blocking_reasons: acc.blocking_reasons,
    }
}

/// Alias for [`evaluate_autonomy_protection_floor`] matching Spec §2.4 naming.
pub fn evaluate_protection_floor(
    intent: &ProtectionIntent,
    report: &ProtectionReport,
    autonomy_mode: AutonomyMode,
    operator_acknowledged_limitations: bool,
) -> ProtectionEvaluation {
    evaluate_autonomy_protection_floor(
        intent,
        report,
        autonomy_mode,
        operator_acknowledged_limitations,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_native_report() -> ProtectionReport {
        ProtectionReport {
            default_branch_protection: NativeGuaranteeLevel::VerifiedNative,
            required_checks: NativeGuaranteeLevel::VerifiedNative,
            conditional_expected_sha_merge: NativeGuaranteeLevel::VerifiedNative,
            immutable_tags: NativeGuaranteeLevel::VerifiedNative,
            immutable_releases: NativeGuaranteeLevel::VerifiedNative,
            signed_commits: NativeGuaranteeLevel::VerifiedNative,
            review_thread_resolution: NativeGuaranteeLevel::VerifiedNative,
            integration_id_verified: true,
            diagnostics: Vec::new(),
        }
    }

    #[test]
    fn autonomous_squash_requires_all_native_guarantees_and_integration_id() {
        let intent = ProtectionIntent::for_working_repository(AutonomyMode::AutonomousSquash);
        let ok = evaluate_autonomy_protection_floor(
            &intent,
            &full_native_report(),
            AutonomyMode::AutonomousSquash,
            false,
        );
        assert!(ok.eligible);
        assert!(ok.degraded_guarantees.is_empty());
        assert!(ok.blocking_reasons.is_empty());

        // Missing integration_id_verified MUST fail closed even when operator acknowledged!
        let mut unpinned = full_native_report();
        unpinned.integration_id_verified = false;
        let eval = evaluate_autonomy_protection_floor(
            &intent,
            &unpinned,
            AutonomyMode::AutonomousSquash,
            true,
        );
        assert!(!eval.eligible);
        assert!(
            eval.degraded_guarantees
                .iter()
                .any(|d| d.capability == ProtectionCapability::SourcePinnedRequiredChecks)
        );
        assert!(
            eval.blocking_reasons
                .iter()
                .any(|r| r.contains("integration_id_verified=false"))
        );

        // Software fallback on immutable_releases / tags / expected_sha / branch protection MUST fail closed.
        for mutate in [
            |r: &mut ProtectionReport| {
                r.default_branch_protection = NativeGuaranteeLevel::SoftwareFallbackOnly
            },
            |r: &mut ProtectionReport| {
                r.conditional_expected_sha_merge = NativeGuaranteeLevel::Unavailable
            },
            |r: &mut ProtectionReport| {
                r.immutable_tags = NativeGuaranteeLevel::SoftwareFallbackOnly
            },
            |r: &mut ProtectionReport| r.immutable_releases = NativeGuaranteeLevel::Unavailable,
        ] {
            let mut report = full_native_report();
            mutate(&mut report);
            let res = evaluate_autonomy_protection_floor(
                &intent,
                &report,
                AutonomyMode::AutonomousSquash,
                true,
            );
            assert!(!res.eligible);
            assert!(!res.blocking_reasons.is_empty());
        }
    }

    #[test]
    fn human_merge_requires_explicit_operator_acknowledgement_when_degraded() {
        let intent = ProtectionIntent::for_working_repository(AutonomyMode::HumanMerge);
        let mut forgejo_like = full_native_report();
        forgejo_like.required_checks = NativeGuaranteeLevel::SoftwareFallbackOnly;
        forgejo_like.integration_id_verified = false;
        forgejo_like.immutable_releases = NativeGuaranteeLevel::Unavailable;

        let unacked = evaluate_autonomy_protection_floor(
            &intent,
            &forgejo_like,
            AutonomyMode::HumanMerge,
            false,
        );
        assert!(!unacked.eligible);
        assert_eq!(unacked.degraded_guarantees.len(), 2);
        assert!(!unacked.blocking_reasons.is_empty());

        let acked = evaluate_autonomy_protection_floor(
            &intent,
            &forgejo_like,
            AutonomyMode::HumanMerge,
            true,
        );
        assert!(acked.eligible);
        assert_eq!(acked.degraded_guarantees.len(), 2);
        assert!(acked.blocking_reasons.is_empty());
    }

    #[test]
    fn protection_types_round_trip_serde() {
        let intent = ProtectionIntent::for_public_release();
        let report = full_native_report();
        let eval = evaluate_autonomy_protection_floor(
            &intent,
            &report,
            AutonomyMode::HumanMerge,
            false,
        );
        let json = serde_json::to_string(&eval).unwrap();
        let back: ProtectionEvaluation = serde_json::from_str(&json).unwrap();
        assert_eq!(back, eval);
    }
}
