//! Provider-agnostic normalized triggers, authority context, and durable Brake
//! publication contracts (ADR-0020, Phase 4 Spec §2.2, §2.5, §2.6).
//!
//! Pure, deterministic, zero I/O, zero `HashMap`/`HashSet`.

use std::collections::BTreeSet;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::config::RepoRole;
use crate::fault::CheckRunConclusion;
use crate::identity::{PullRequestRef, RepositoryRef, TicketRef, VerificationTarget};

/// Authority split between factory automation tokens and operator credentials
/// (ADR-0004, ADR-0020, Spec §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AuthorityContext {
    Factory,
    Operator,
}

/// Target surface policy for durable Brake publication (Spec §2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BrakePublicationPolicy {
    LedgerOnly,
    PullRequest,
    BaseBranch,
}

/// Provider-agnostic ticket change category decoded inside `tsf-adapters`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TicketChangeKind {
    Opened,
    Edited,
    Labeled,
    Unlabeled,
    Commented,
    Closed,
    Reopened,
    Assigned,
    Other,
}

/// Provider-agnostic pull request review outcome decoded inside `tsf-adapters`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewDecisionKind {
    Approved,
    ChangesRequested,
    Commented,
    Dismissed,
}

/// Delivery metadata preserved on every [`NormalizedTrigger`] for deduplication and replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TriggerDeliveryMetadata {
    pub provider_delivery_id: String,
    pub received_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor: Option<String>,
    #[serde(default)]
    pub replayed: bool,
}

/// Provider-agnostic domain trigger emitted by `tsf-adapters` webhook/polling decoders
/// (Spec §2.5). Zero provider event strings or refspecs appear at this layer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NormalizedTrigger {
    TicketChanged {
        repository: RepositoryRef,
        ticket: TicketRef,
        change_kind: TicketChangeKind,
        #[serde(default)]
        labels: BTreeSet<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        comment_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_sha256: Option<String>,
        delivery: TriggerDeliveryMetadata,
    },
    DependencyResolved {
        repository: RepositoryRef,
        ticket: TicketRef,
        resolved_dependency: TicketRef,
        delivery: TriggerDeliveryMetadata,
    },
    PullRequestHeadChanged {
        pull_request: PullRequestRef,
        base_branch: String,
        head_branch: String,
        head_sha: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        base_sha: Option<String>,
        verification_target: VerificationTarget,
        #[serde(default)]
        is_draft: bool,
        delivery: TriggerDeliveryMetadata,
    },
    ReviewSubmitted {
        pull_request: PullRequestRef,
        review_id: String,
        reviewer: String,
        decision: ReviewDecisionKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        head_sha: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body_sha256: Option<String>,
        delivery: TriggerDeliveryMetadata,
    },
    BrakeRerunRequested {
        repository: RepositoryRef,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pull_request: Option<PullRequestRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ticket: Option<TicketRef>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        check_branch: Option<String>,
        head_sha: String,
        check_context: String,
        authority: AuthorityContext,
        delivery: TriggerDeliveryMetadata,
    },
    BaseBranchAdvanced {
        repository: RepositoryRef,
        branch: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        before_sha: Option<String>,
        after_sha: String,
        delivery: TriggerDeliveryMetadata,
    },
}

impl NormalizedTrigger {
    /// Return the provider delivery metadata carried by this trigger.
    pub fn delivery(&self) -> &TriggerDeliveryMetadata {
        match self {
            Self::TicketChanged { delivery, .. }
            | Self::DependencyResolved { delivery, .. }
            | Self::PullRequestHeadChanged { delivery, .. }
            | Self::ReviewSubmitted { delivery, .. }
            | Self::BrakeRerunRequested { delivery, .. }
            | Self::BaseBranchAdvanced { delivery, .. } => delivery,
        }
    }

    /// Return the primary [`RepositoryRef`] targeted by this trigger.
    pub fn repository(&self) -> &RepositoryRef {
        match self {
            Self::TicketChanged { repository, .. }
            | Self::DependencyResolved { repository, .. }
            | Self::BrakeRerunRequested { repository, .. }
            | Self::BaseBranchAdvanced { repository, .. } => repository,
            Self::PullRequestHeadChanged { pull_request, .. }
            | Self::ReviewSubmitted { pull_request, .. } => &pull_request.repository,
        }
    }
}

/// Durable receipt persisted after publishing a Brake verdict to a Git host (Spec §2.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PublicationReceipt {
    pub external_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_check_id: Option<String>,
    pub published_sha: String,
    pub context_name: String,
    pub published_at_ms: i64,
}

/// Deterministic reconciliation identifier `tsf/<project>/<workitem>/<run_id>` (Spec §2.6).
pub fn deterministic_brake_external_id(project_id: &str, workitem_id: &str, run_id: &str) -> String {
    format!("tsf/{project_id}/{workitem_id}/{run_id}")
}

/// Provider-agnostic checkout target requested by workflows and translated into provider
/// fetch refspecs strictly inside `tsf-adapters` (ADR-0020, Spec §2.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CheckoutTarget {
    PullRequestHead {
        pull_request: PullRequestRef,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha: Option<String>,
    },
    ProposedMerge {
        pull_request: PullRequestRef,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha: Option<String>,
    },
    BaseBranch {
        repository: RepositoryRef,
        branch: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_sha: Option<String>,
    },
    CommitSha {
        repository: RepositoryRef,
        sha: String,
    },
}

impl CheckoutTarget {
    /// Return the target [`RepositoryRef`] associated with this checkout target.
    pub fn repository(&self) -> &RepositoryRef {
        match self {
            Self::PullRequestHead { pull_request, .. }
            | Self::ProposedMerge { pull_request, .. } => &pull_request.repository,
            Self::BaseBranch { repository, .. } | Self::CommitSha { repository, .. } => repository,
        }
    }
}

/// Durable ledger status of an independently retryable Brake publication (Spec §2.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BrakePublicationStatus {
    Pending,
    Published,
    Exhausted,
    NotRequired,
}

impl BrakePublicationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Published => "published",
            Self::Exhausted => "exhausted",
            Self::NotRequired => "not_required",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "pending" => Some(Self::Pending),
            "published" => Some(Self::Published),
            "exhausted" => Some(Self::Exhausted),
            "not_required" => Some(Self::NotRequired),
            _ => None,
        }
    }
}

/// Durable intent persisted atomically in `runs-ledger.db` BEFORE any external Git host
/// Brake publication call (ADR-0020, Spec §2.6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrakePublicationIntent {
    pub external_id: String,
    pub project_id: String,
    pub workitem_id: String,
    pub run_id: String,
    pub repository: RepositoryRef,
    pub head_sha: String,
    pub policy: BrakePublicationPolicy,
    pub conclusion: CheckRunConclusion,
    pub summary_title: String,
    pub summary_markdown: String,
    pub created_at_ms: i64,
    /// Optional provider pull request number associated with this Brake publication (nullable for
    /// base-branch or legacy rows; enables direct PR-to-ticket and PR-to-brake lookup).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    /// Optional explicit revision target evaluated by this Brake (`pull_request_head`,
    /// `proposed_merge`, or `base_branch`) so `LedgerOnly` base comparisons never guess from IDs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_target: Option<VerificationTarget>,
    /// Optional explicit Brake check context name (e.g. `"tsf/check"`, `"tsf/adversarial-verify"`)
    /// preserved while `Pending`/`Retrying`/`FailedLocalPreserved` before a receipt is recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_name: Option<String>,
}

/// Durable Brake publication state row stored in `runs-ledger.db` (`brake_publications`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrakePublicationRecord {
    pub external_id: String,
    pub project_id: String,
    pub workitem_id: String,
    pub run_id: String,
    pub repository: RepositoryRef,
    pub head_sha: String,
    pub policy: BrakePublicationPolicy,
    pub conclusion: CheckRunConclusion,
    pub summary_title: String,
    pub summary_markdown: String,
    pub status: BrakePublicationStatus,
    pub attempt_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<PublicationReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_target: Option<VerificationTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_name: Option<String>,
}

/// Deterministically resolve the [`BrakePublicationPolicy`] for a completed Brake (Spec §2.6).
///
/// - `RepoRole::PublicRelease` is ALWAYS [`BrakePublicationPolicy::LedgerOnly`] (zero bot footprint).
/// - Internal base-comparison Brakes (`is_base_comparison == true`) are ALWAYS `LedgerOnly`.
/// - Post-merge base-branch checks (`is_base_check == true`) publish to `BaseBranch` only when
///   `publish_base_checks == true`, otherwise `LedgerOnly`.
/// - All other working-repo PR Brakes publish to `PullRequest`.
pub const fn resolve_brake_publication_policy(
    role: RepoRole,
    is_base_check: bool,
    is_base_comparison: bool,
    publish_base_checks: bool,
) -> BrakePublicationPolicy {
    if matches!(role, RepoRole::PublicRelease) {
        return BrakePublicationPolicy::LedgerOnly;
    }
    if is_base_comparison {
        return BrakePublicationPolicy::LedgerOnly;
    }
    if is_base_check {
        if publish_base_checks {
            BrakePublicationPolicy::BaseBranch
        } else {
            BrakePublicationPolicy::LedgerOnly
        }
    } else {
        BrakePublicationPolicy::PullRequest
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{GitHostId, TicketTrackerId};

    #[test]
    fn normalized_trigger_variants_round_trip_serde() {
        let repo = RepositoryRef::new(
            GitHostId::new("forgejo-local").unwrap(),
            "mike/shelfarr",
            Some("https://forgejo.local/mike/shelfarr".into()),
        )
        .unwrap();
        let ticket = TicketRef {
            tracker: TicketTrackerId::new("forgejo-local").unwrap(),
            ticket_id: "42".into(),
            display_key: "#42".into(),
            web_url: Some("https://forgejo.local/mike/shelfarr/issues/42".into()),
        };
        let dep_ticket = TicketRef {
            tracker: TicketTrackerId::new("forgejo-local").unwrap(),
            ticket_id: "41".into(),
            display_key: "#41".into(),
            web_url: None,
        };
        let pr = PullRequestRef {
            repository: repo.clone(),
            pull_request_id: "7".into(),
            display_key: "!7".into(),
            web_url: Some("https://forgejo.local/mike/shelfarr/pulls/7".into()),
        };
        let delivery = TriggerDeliveryMetadata {
            provider_delivery_id: "deliv-001".into(),
            received_at_ms: 1_766_000_000_000,
            actor: Some("mikeacjones".into()),
            replayed: false,
        };

        let triggers = vec![
            NormalizedTrigger::TicketChanged {
                repository: repo.clone(),
                ticket: ticket.clone(),
                change_kind: TicketChangeKind::Labeled,
                labels: BTreeSet::from(["tsf:ready".to_string()]),
                comment_id: None,
                body_sha256: Some("abc".into()),
                delivery: delivery.clone(),
            },
            NormalizedTrigger::DependencyResolved {
                repository: repo.clone(),
                ticket: ticket.clone(),
                resolved_dependency: dep_ticket,
                delivery: delivery.clone(),
            },
            NormalizedTrigger::PullRequestHeadChanged {
                pull_request: pr.clone(),
                base_branch: "main".into(),
                head_branch: "tsf/issue-42".into(),
                head_sha: "deadbeef".into(),
                base_sha: Some("cafebabe".into()),
                verification_target: VerificationTarget::ProposedMerge,
                is_draft: false,
                delivery: delivery.clone(),
            },
            NormalizedTrigger::ReviewSubmitted {
                pull_request: pr.clone(),
                review_id: "rev-9".into(),
                reviewer: "mikeacjones".into(),
                decision: ReviewDecisionKind::Approved,
                head_sha: Some("deadbeef".into()),
                body_sha256: None,
                delivery: delivery.clone(),
            },
            NormalizedTrigger::BrakeRerunRequested {
                repository: repo.clone(),
                pull_request: Some(pr),
                ticket: Some(ticket),
                check_branch: None,
                head_sha: "deadbeef".into(),
                check_context: "tsf/check".into(),
                authority: AuthorityContext::Operator,
                delivery: delivery.clone(),
            },
            NormalizedTrigger::BaseBranchAdvanced {
                repository: repo.clone(),
                branch: "main".into(),
                before_sha: Some("1111".into()),
                after_sha: "2222".into(),
                delivery,
            },
        ];

        for trigger in triggers {
            assert_eq!(trigger.delivery().provider_delivery_id, "deliv-001");
            assert_eq!(trigger.repository(), &repo);
            let json = serde_json::to_string(&trigger).unwrap();
            let back: NormalizedTrigger = serde_json::from_str(&json).unwrap();
            assert_eq!(back, trigger);
        }
    }

    #[test]
    fn publication_receipt_and_enums_round_trip() {
        let receipt = PublicationReceipt {
            external_id: deterministic_brake_external_id("shelfarr", "workitem/o/r/pr/7", "run-1"),
            external_check_id: Some("987654".into()),
            published_sha: "deadbeef".into(),
            context_name: "tsf/check".into(),
            published_at_ms: 1_766_000_123_000,
        };
        let json = serde_json::to_string(&receipt).unwrap();
        let back: PublicationReceipt = serde_json::from_str(&json).unwrap();
        assert_eq!(back, receipt);
        assert_eq!(receipt.external_id, "tsf/shelfarr/workitem/o/r/pr/7/run-1");

        for policy in [
            BrakePublicationPolicy::LedgerOnly,
            BrakePublicationPolicy::PullRequest,
            BrakePublicationPolicy::BaseBranch,
        ] {
            let p_json = serde_json::to_string(&policy).unwrap();
            let p_back: BrakePublicationPolicy = serde_json::from_str(&p_json).unwrap();
            assert_eq!(p_back, policy);
        }

        for auth in [AuthorityContext::Factory, AuthorityContext::Operator] {
            let a_json = serde_json::to_string(&auth).unwrap();
            let a_back: AuthorityContext = serde_json::from_str(&a_json).unwrap();
            assert_eq!(a_back, auth);
        }
    }

    #[test]
    fn checkout_target_and_brake_publication_policy_work() {
        let repo = RepositoryRef::new(GitHostId::github(), "mikeacjones/shelfarr", None).unwrap();
        let pr = PullRequestRef {
            repository: repo.clone(),
            pull_request_id: "17".into(),
            display_key: "#17".into(),
            web_url: None,
        };
        let targets = vec![
            CheckoutTarget::PullRequestHead {
                pull_request: pr.clone(),
                expected_sha: Some("aaaa".into()),
            },
            CheckoutTarget::ProposedMerge {
                pull_request: pr,
                expected_sha: None,
            },
            CheckoutTarget::BaseBranch {
                repository: repo.clone(),
                branch: "main".into(),
                expected_sha: Some("bbbb".into()),
            },
            CheckoutTarget::CommitSha {
                repository: repo.clone(),
                sha: "cccc".into(),
            },
        ];
        for t in targets {
            assert_eq!(t.repository(), &repo);
            let json = serde_json::to_string(&t).unwrap();
            let back: CheckoutTarget = serde_json::from_str(&json).unwrap();
            assert_eq!(back, t);
        }

        // PublicRelease -> ALWAYS LedgerOnly.
        assert_eq!(
            resolve_brake_publication_policy(RepoRole::PublicRelease, false, false, true),
            BrakePublicationPolicy::LedgerOnly
        );
        assert_eq!(
            resolve_brake_publication_policy(RepoRole::PublicRelease, true, false, true),
            BrakePublicationPolicy::LedgerOnly
        );
        // Base comparison -> ALWAYS LedgerOnly.
        assert_eq!(
            resolve_brake_publication_policy(RepoRole::Primary, false, true, true),
            BrakePublicationPolicy::LedgerOnly
        );
        assert_eq!(
            resolve_brake_publication_policy(RepoRole::Primary, true, true, true),
            BrakePublicationPolicy::LedgerOnly
        );
        // Base check -> respects publish_base_checks.
        assert_eq!(
            resolve_brake_publication_policy(RepoRole::Primary, true, false, false),
            BrakePublicationPolicy::LedgerOnly
        );
        assert_eq!(
            resolve_brake_publication_policy(RepoRole::Primary, true, false, true),
            BrakePublicationPolicy::BaseBranch
        );
        // Working PR check -> PullRequest.
        assert_eq!(
            resolve_brake_publication_policy(RepoRole::Primary, false, false, false),
            BrakePublicationPolicy::PullRequest
        );
        assert_eq!(
            resolve_brake_publication_policy(RepoRole::CompanionWorking, false, false, false),
            BrakePublicationPolicy::PullRequest
        );

        // BrakePublicationStatus round-trip.
        for status in [
            BrakePublicationStatus::Pending,
            BrakePublicationStatus::Published,
            BrakePublicationStatus::Exhausted,
        ] {
            assert_eq!(BrakePublicationStatus::parse(status.as_str()), Some(status));
        }
    }
}
