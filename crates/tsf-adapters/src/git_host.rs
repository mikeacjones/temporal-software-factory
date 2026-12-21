//! Narrow, intent-oriented `GitHost` adapter seam (ADR-0020, Phase 4 Spec §2.2).
//!
//! Keeps `tsf-policy`, `tsf-workflows`, and `tsf-activities` strictly free of provider
//! protocol details, provider-specific refspecs (`refs/pull/<n>/head`), and hardcoded URLs.

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tsf_policy::config::MergeMethod;
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::identity::{GitHostId, PullRequestRef, RepositoryRef, VerificationTarget};
use tsf_policy::protection::{ProtectionIntent, ProtectionReport};
use tsf_policy::trigger::{
    AuthorityContext, BrakePublicationPolicy, CheckoutTarget, PublicationReceipt,
};

/// Boxed `Send` future returned by object-safe [`GitHost`] methods.
pub type BoxGitHostFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, GitHostError>> + Send + 'a>>;

/// Provider-agnostic errors returned by a [`GitHost`] adapter.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GitHostError {
    #[error("invalid Git host target: {0}")]
    InvalidTarget(String),

    #[error(
        "unauthorized authority context for '{operation}': expected {expected:?}, got {actual:?}"
    )]
    UnauthorizedAuthority {
        operation: &'static str,
        expected: AuthorityContext,
        actual: AuthorityContext,
    },

    #[error("Git host resource not found: {0}")]
    NotFound(String),

    #[error("Git host concurrency or mergeability conflict: {0}")]
    Conflict(String),

    #[error("Git host rate limited (retry after {retry_after_secs}s): {message}")]
    RateLimited {
        retry_after_secs: u64,
        message: String,
    },

    #[error("unsupported Git host capability: {0}")]
    UnsupportedCapability(String),

    #[error("Git host provider error: {0}")]
    Provider(String),
}

/// Live repository snapshot returned by [`GitHost::inspect`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepositorySnapshot {
    pub repository: RepositoryRef,
    pub default_branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_branch_head_sha: Option<String>,
    pub is_private: bool,
    pub clone_url: String,
}

/// Provider-resolved fetch plan returned by [`GitHost::prepare_checkout`] without leaking
/// vendor-specific refspecs (`refs/pull/<n>/head`) above `tsf-adapters`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckoutSource {
    pub repository: RepositoryRef,
    pub remote_url: String,
    #[serde(default)]
    pub fetch_refspecs: Vec<String>,
    pub target_rev: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha: Option<String>,
}

/// Resolved commit revision verified for a pull request under [`VerificationTarget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedVerificationRevision {
    pub pull_request: PullRequestRef,
    pub target: VerificationTarget,
    pub resolved_sha: String,
    pub head_sha: String,
    pub base_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_mergeable: Option<bool>,
}

/// Durable Brake publication request dispatched to [`GitHost::publish_brake`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrakePublicationRequest {
    pub external_id: String,
    pub repository: RepositoryRef,
    pub head_sha: String,
    pub context_name: String,
    pub conclusion: CheckRunConclusion,
    pub summary_title: String,
    pub summary_markdown: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details_text: Option<String>,
    pub policy: BrakePublicationPolicy,
}

/// Intent to open a new pull request or update an existing one via [`GitHost::open_or_update_pr`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestMutation {
    pub repository: RepositoryRef,
    pub base_branch: String,
    pub head_branch: String,
    pub title: String,
    pub body: String,
    pub draft: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing_pull_request_id: Option<String>,
}

/// Live pull request state returned by [`GitHost::open_or_update_pr`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullRequestSnapshot {
    pub pull_request: PullRequestRef,
    pub title: String,
    pub body: String,
    pub state: String,
    pub is_draft: bool,
    pub merged: bool,
    pub head_branch: String,
    pub head_sha: String,
    pub base_branch: String,
    pub base_sha: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mergeable: Option<bool>,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub author_login: String,
    #[serde(default)]
    pub author_is_bot: bool,
}

/// Atomic conditional merge request requiring `expected_head_sha` (ADR-0011, ADR-0020).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConditionalMergeRequest {
    pub pull_request: PullRequestRef,
    pub expected_head_sha: String,
    pub merge_method: MergeMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit_message: Option<String>,
    pub authority: AuthorityContext,
}

/// Receipt returned by [`GitHost::merge_pr`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeReceipt {
    pub pull_request: PullRequestRef,
    pub merged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_commit_sha: Option<String>,
    pub message: String,
    pub head_sha_mismatch: bool,
    pub not_mergeable: bool,
}

/// Narrow, intent-oriented Git host adapter interface (ADR-0020, Spec §2.2).
pub trait GitHost: Send + Sync {
    /// Host-configured provider identifier (e.g. `"github"`, `"forgejo_local"`).
    fn host_id(&self) -> &GitHostId;

    /// Provider-generated canonical web URL for a repository (never constructed in UI).
    fn repository_web_url(&self, repository: &str) -> String;

    /// Provider-generated canonical web URL for a pull request.
    fn pull_request_web_url(&self, repository: &str, pull_request_id: &str) -> String;

    /// Provider-generated canonical web URL for a commit SHA.
    fn commit_web_url(&self, repository: &str, sha: &str) -> String;

    /// Provider-generated raw file URL on a branch (used for staged PR screenshot artifact links
    /// without hardcoding `raw.githubusercontent.com` for non-GitHub Git hosts, `P4H` P2-2).
    fn raw_blob_url(&self, repository: &str, branch: &str, path: &str) -> String {
        format!(
            "{}/raw/branch/{}/{}",
            self.repository_web_url(repository).trim_end_matches('/'),
            branch.trim_start_matches('/'),
            path.trim_start_matches('/')
        )
    }

    /// Inspect repository metadata, default branch, and default-branch HEAD commit SHA.
    fn inspect<'a>(&'a self, target: &'a RepositoryRef) -> BoxGitHostFuture<'a, RepositorySnapshot>;

    /// Translate a provider-agnostic [`CheckoutTarget`] into provider-specific fetch refspecs.
    fn prepare_checkout<'a>(
        &'a self,
        target: &'a CheckoutTarget,
    ) -> BoxGitHostFuture<'a, CheckoutSource>;

    /// Resolve the exact commit SHA to verify for a pull request under `mode`.
    fn resolve_verification_target<'a>(
        &'a self,
        target: &'a PullRequestRef,
        mode: VerificationTarget,
    ) -> BoxGitHostFuture<'a, ResolvedVerificationRevision>;

    /// Publish a Brake verdict idempotently, reconciling by deterministic `req.external_id`
    /// before creating a new check run/status.
    fn publish_brake<'a>(
        &'a self,
        req: &'a BrakePublicationRequest,
    ) -> BoxGitHostFuture<'a, PublicationReceipt>;

    /// Reconcile native Git host protections against `intent` under explicit `authority`,
    /// returning a capability [`ProtectionReport`] for `tsf_policy::protection::evaluate_protection_floor`.
    fn reconcile_protections<'a>(
        &'a self,
        target: &'a RepositoryRef,
        intent: &'a ProtectionIntent,
        authority: AuthorityContext,
    ) -> BoxGitHostFuture<'a, ProtectionReport>;

    /// Open a new pull request or update an existing one under explicit `authority`.
    fn open_or_update_pr<'a>(
        &'a self,
        req: &'a PullRequestMutation,
        authority: AuthorityContext,
    ) -> BoxGitHostFuture<'a, PullRequestSnapshot>;

    /// Fetch the live provider [`PullRequestSnapshot`] for `target` (`P4H` P1-4).
    fn get_pull_request<'a>(
        &'a self,
        target: &'a PullRequestRef,
    ) -> BoxGitHostFuture<'a, PullRequestSnapshot> {
        let host = self.host_id().clone();
        let pr_id = target.pull_request_id.clone();
        Box::pin(async move {
            Err(GitHostError::UnsupportedCapability(format!(
                "git host '{host}' does not implement get_pull_request(#{pr_id})"
            )))
        })
    }

    /// Perform the provider-native Draft -> Ready for review transition and reviewer request
    /// handoff for `target`, returning `(undrafted, review_requested)` (`P4H` P1-5, ADR-0009).
    fn handoff_pr_to_human_review<'a>(
        &'a self,
        _target: &'a PullRequestRef,
        _reviewer_login: &'a str,
    ) -> BoxGitHostFuture<'a, (bool, bool)> {
        Box::pin(async { Ok((false, false)) })
    }

    /// Find an open pull request in `repository` whose head branch matches `head_branch`
    /// (`P4H` P1-2, multi-repo companion PR review propagation).
    fn find_open_pr_for_branch<'a>(
        &'a self,
        repository: &'a RepositoryRef,
        _head_branch: &'a str,
    ) -> BoxGitHostFuture<'a, Option<PullRequestSnapshot>> {
        let host = self.host_id().clone();
        let repo = repository.repository.clone();
        Box::pin(async move {
            Err(GitHostError::UnsupportedCapability(format!(
                "git host '{host}' does not implement find_open_pr_for_branch({repo})"
            )))
        })
    }

    /// Publish a standalone pull-request discussion update (comment, pinned status, labels)
    /// directly onto the Git host that owns `target`, independent of the Project's Ticket tracker
    /// (`P4H` P1-7, ADR-0020).
    fn publish_pr_discussion_update<'a>(
        &'a self,
        target: &'a PullRequestRef,
        _kind: &'a crate::ticket_tracker::TicketUpdateKind,
        _authority: AuthorityContext,
    ) -> BoxGitHostFuture<'a, PublicationReceipt> {
        let host = self.host_id().clone();
        let pr_id = target.pull_request_id.clone();
        Box::pin(async move {
            Err(GitHostError::UnsupportedCapability(format!(
                "git host '{host}' does not implement publish_pr_discussion_update(#{pr_id})"
            )))
        })
    }

    /// Conditionally merge a pull request enforcing `req.expected_head_sha`.
    fn merge_pr<'a>(
        &'a self,
        req: &'a ConditionalMergeRequest,
    ) -> BoxGitHostFuture<'a, MergeReceipt>;
}
