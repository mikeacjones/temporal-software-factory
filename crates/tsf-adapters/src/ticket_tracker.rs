//! Narrow, intent-oriented `TicketTracker` adapter seam (ADR-0020, Phase 4 Spec §2.2).
//!
//! Strictly decoupled from [`crate::git_host::GitHost`] so a Project can pair any
//! configured Git host with any independently configured Ticket tracker.

use std::future::Future;
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tsf_policy::config::TicketTrackerAdapterKind;
use tsf_policy::identity::{RepositoryRef, TicketRef, TicketTrackerId};
use tsf_policy::trigger::{AuthorityContext, PublicationReceipt};

/// Boxed `Send` future returned by object-safe [`TicketTracker`] methods.
pub type BoxTicketTrackerFuture<'a, T> =
    Pin<Box<dyn Future<Output = Result<T, TicketTrackerError>> + Send + 'a>>;

/// Provider-agnostic errors returned by a [`TicketTracker`] adapter.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TicketTrackerError {
    #[error("invalid ticket target: {0}")]
    InvalidTarget(String),

    #[error(
        "unauthorized authority context for '{operation}': expected {expected:?}, got {actual:?}"
    )]
    UnauthorizedAuthority {
        operation: &'static str,
        expected: AuthorityContext,
        actual: AuthorityContext,
    },

    #[error("ticket not found: {0}")]
    NotFound(String),

    #[error("ticket tracker rate limited (retry after {retry_after_secs}s): {message}")]
    RateLimited {
        retry_after_secs: u64,
        message: String,
    },

    #[error("ticket tracker configuration error: {0}")]
    Configuration(String),

    #[error("ticket tracker provider error: {0}")]
    Provider(String),
}

/// One comment snapshot attached to a [`TicketSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketCommentSnapshot {
    pub comment_id: String,
    pub author: String,
    pub is_bot: bool,
    pub body: String,
}

/// Live ticket state returned by [`TicketTracker::read`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketSnapshot {
    pub ticket: TicketRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<RepositoryRef>,
    pub title: String,
    pub body: String,
    pub state: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub comments: Vec<TicketCommentSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_blocker_count: Option<u32>,
}

/// One ticket node inside an [`AuthorizedTicketPlan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedTicketItem {
    /// Deterministic idempotency key embedded in the ticket body for retry-safe reconciliation.
    pub stable_key: String,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub labels: Vec<String>,
    #[serde(default)]
    pub blocked_by_keys: Vec<String>,
}

/// Authorized decomposition plan reconciled onto a Ticket tracker via [`TicketTracker::reconcile_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedTicketPlan {
    pub repository: RepositoryRef,
    pub parent: TicketRef,
    #[serde(default)]
    pub items: Vec<PlannedTicketItem>,
    pub authority: AuthorityContext,
}

/// Receipt returned by [`TicketTracker::reconcile_plan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanReceipt {
    pub parent: TicketRef,
    #[serde(default)]
    pub created_tickets: Vec<TicketRef>,
    #[serde(default)]
    pub updated_tickets: Vec<TicketRef>,
    pub linked_dependencies: usize,
}

/// One directed `ticket is blocked_by blocker` dependency edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEdge {
    pub ticket: TicketRef,
    pub blocked_by: TicketRef,
    pub blocker_open: bool,
}

/// Reconciled dependency DAG snapshot returned by [`TicketTracker::reconcile_dependencies`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencySnapshot {
    pub parent: TicketRef,
    #[serde(default)]
    pub sub_tickets: Vec<TicketRef>,
    #[serde(default)]
    pub edges: Vec<DependencyEdge>,
    pub native_dependencies_supported: bool,
}

/// Mutation kind published to a ticket via [`TicketTracker::publish_update`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TicketUpdateKind {
    PinnedStatusComment {
        workitem_id: String,
        body: String,
    },
    Comment {
        body: String,
    },
    AddLabels {
        labels: Vec<String>,
    },
    RemoveLabel {
        label: String,
    },
    Close {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

/// Request published via [`TicketTracker::publish_update`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TicketUpdate {
    pub repository: RepositoryRef,
    pub ticket: TicketRef,
    pub kind: TicketUpdateKind,
    pub authority: AuthorityContext,
}

/// Narrow, intent-oriented Ticket tracker adapter interface (ADR-0020, Spec §2.2).
pub trait TicketTracker: Send + Sync {
    /// Host-configured Ticket tracker identifier (e.g. `"github"`, `"forgejo_local"`).
    fn tracker_id(&self) -> &TicketTrackerId;

    /// Adapter implementation kind backing this [`TicketTracker`].
    fn adapter_kind(&self) -> TicketTrackerAdapterKind {
        TicketTrackerAdapterKind::Github
    }

    /// Canonical Console v2 descriptor derived directly from this adapter's real metadata.
    fn descriptor(&self) -> tsf_policy::console_contracts_v2::TicketTrackerDescriptor {
        let cfg = tsf_policy::config::TicketTrackerConfig {
            adapter: self.adapter_kind(),
            base_url: None,
            credential_account: None,
        };
        ticket_tracker_descriptor_from_config(self.tracker_id(), &cfg)
    }

    /// Provider-generated canonical web URL for a ticket (never constructed in UI).
    fn ticket_web_url(&self, repository: &str, ticket_id: &str) -> String;

    /// Read live ticket state, comments, labels, and open blocker count.
    fn read<'a>(&'a self, ticket: &'a TicketRef) -> BoxTicketTrackerFuture<'a, TicketSnapshot>;

    /// Idempotently materialize an authorized ticket decomposition plan and its dependency edges.
    fn reconcile_plan<'a>(
        &'a self,
        plan: &'a AuthorizedTicketPlan,
    ) -> BoxTicketTrackerFuture<'a, PlanReceipt>;

    /// Inspect and reconcile sub-tickets and `blocked_by` dependency edges beneath `parent`.
    fn reconcile_dependencies<'a>(
        &'a self,
        parent: &'a TicketRef,
    ) -> BoxTicketTrackerFuture<'a, DependencySnapshot>;

    /// Publish a status comment, conversation comment, label update, or ticket closure.
    fn publish_update<'a>(
        &'a self,
        update: &'a TicketUpdate,
    ) -> BoxTicketTrackerFuture<'a, PublicationReceipt>;

    /// Enumerate open tickets in `repository` for scheduled triage / Explore (`P4H` P1-8).
    fn list_open_tickets<'a>(
        &'a self,
        _repository: &'a RepositoryRef,
    ) -> BoxTicketTrackerFuture<'a, Vec<TicketSnapshot>> {
        Box::pin(async {
            Err(TicketTrackerError::Configuration(
                "list_open_tickets is not supported by this TicketTracker".into(),
            ))
        })
    }
}

/// Resolve the canonical web base URL for a configured [`TicketTrackerConfig`] strictly inside
/// the adapter layer so upper layers never hardcode provider origins.
pub fn provider_ticket_tracker_web_base_url(
    cfg: &tsf_policy::config::TicketTrackerConfig,
) -> Option<String> {
    let explicit = cfg
        .base_url
        .as_deref()
        .and_then(crate::git_host::parse_http_web_base_url)
        .map(|u| u.as_str().trim_end_matches('/').to_string());
    match cfg.adapter {
        TicketTrackerAdapterKind::Github => {
            explicit.or_else(|| Some(crate::github_webhook::DEFAULT_GITHUB_WEB_BASE_URL.to_string()))
        }
        TicketTrackerAdapterKind::Forgejo => explicit,
    }
}

/// Build a Console v2 [`tsf_policy::console_contracts_v2::TicketTrackerDescriptor`] from a
/// host-configured [`tsf_policy::config::TicketTrackerConfig`].
pub fn ticket_tracker_descriptor_from_config(
    id: &TicketTrackerId,
    cfg: &tsf_policy::config::TicketTrackerConfig,
) -> tsf_policy::console_contracts_v2::TicketTrackerDescriptor {
    tsf_policy::console_contracts_v2::TicketTrackerDescriptor {
        id: id.clone(),
        adapter: cfg.adapter.as_str().to_string(),
        web_base_url: provider_ticket_tracker_web_base_url(cfg),
        supports_native_dependencies: matches!(
            cfg.adapter,
            TicketTrackerAdapterKind::Github | TicketTrackerAdapterKind::Forgejo
        ),
    }
}

/// Synthesize a provider-generated canonical ticket web URL from a configured
/// [`tsf_policy::config::TicketTrackerConfig`] without hardcoding provider URLs in upper layers.
pub fn provider_ticket_web_url(
    cfg: &tsf_policy::config::TicketTrackerConfig,
    repository: &str,
    ticket_id: &str,
) -> Option<String> {
    let base = provider_ticket_tracker_web_base_url(cfg)?;
    let num = ticket_id
        .rsplit_once('#')
        .map(|(_, n)| n)
        .unwrap_or(ticket_id)
        .trim();
    match cfg.adapter {
        TicketTrackerAdapterKind::Github | TicketTrackerAdapterKind::Forgejo => {
            crate::git_host::join_encoded_provider_url(&base, repository, &["issues", num])
        }
    }
}

#[cfg(test)]
mod url_tests {
    use super::*;

    #[test]
    fn structured_ticket_url_joining_encodes_segments_and_rejects_unsafe_inputs() {
        let gh = tsf_policy::config::TicketTrackerConfig {
            adapter: TicketTrackerAdapterKind::Github,
            base_url: None,
            credential_account: None,
        };
        assert_eq!(
            provider_ticket_web_url(&gh, "mikeacjones/shelfarr", "17").as_deref(),
            Some("https://github.com/mikeacjones/shelfarr/issues/17")
        );

        let fg = tsf_policy::config::TicketTrackerConfig {
            adapter: TicketTrackerAdapterKind::Forgejo,
            base_url: Some("https://forgejo.local/sub/".into()),
            credential_account: None,
        };
        assert_eq!(
            provider_ticket_web_url(&fg, "team space/demo-app", "3").as_deref(),
            Some("https://forgejo.local/sub/team%20space/demo-app/issues/3")
        );
        assert_eq!(provider_ticket_web_url(&fg, "operator/../bad", "3"), None);
        assert_eq!(provider_ticket_web_url(&fg, "operator/demo", "../3"), None);
    }
}
