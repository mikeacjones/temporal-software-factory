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
