//! Forgejo webhook signature verification, payload decoding into provider-agnostic
//! [`NormalizedTrigger`], and routing through [`tsf_policy::webhook::route_normalized_trigger`]
//! (ADR-0020, Phase 4 Spec §2.5, §2.7).
//!
//! All Forgejo/Gitea HTTP headers (`X-Forgejo-Signature`, `X-Gitea-Signature`,
//! `X-Forgejo-Delivery`, `X-Gitea-Delivery`, `X-Forgejo-Event`, `X-Gitea-Event`) and JSON paths
//! live strictly inside `tsf-adapters`, never leaking into `tsf-policy` or `tsf-workflows`.

use std::collections::BTreeSet;

use aws_lc_rs::hmac;
use http::HeaderMap;
use serde_json::Value;
use tsf_policy::climb::{is_climb_branch_or_pr, parse_climb_label};
use tsf_policy::config::{ProjectsConfig, RepoRole};
use tsf_policy::contract::parse_verification_contract;
use tsf_policy::evidence::normalize_discovery_paths;
use tsf_policy::identity::{
    GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId, VerificationTarget,
    WorkItemIdentity, format_workitem_workflow_id,
};
use tsf_policy::implement::{compute_issue_body_sha256, is_bot_status_comment};
use tsf_policy::readiness::is_retro_branch_or_pr;
use tsf_policy::trigger::{
    NormalizedTrigger, ReviewDecisionKind, TicketChangeKind, TriggerDeliveryMetadata,
};
use tsf_policy::wayfinder::{classify_wayfinder_issue_labels, classify_wayfinder_label};
use tsf_policy::webhook::{
    RoutedWebhookDetail, RoutedWebhookDispatch, WebhookDropReason, WebhookRouteDecision,
    WebhookRouteError, extract_factory_issue_number, route_normalized_trigger,
};
use tsf_policy::workitem::{
    BlockerCloseReason, SlashCommandParseError, WorkItemKind, parse_slash_command,
};

use crate::forgejo_git_host::is_forgejo_draft_pr;
use crate::ledger::{LedgerError, RunsLedger, WebhookDeliveryRow};

/// Canonical Forgejo HMAC-SHA256 signature header (raw lowercase hex).
pub const FORGEJO_SIGNATURE_HEADER: &str = "x-forgejo-signature";
/// Compatibility Gitea HMAC-SHA256 signature header (raw lowercase hex).
pub const GITEA_SIGNATURE_HEADER: &str = "x-gitea-signature";
/// Optional GitHub-style HMAC-SHA256 signature header (`sha256=<hex>`) also sent by Forgejo.
pub const HUB_SIGNATURE_256_HEADER: &str = "x-hub-signature-256";
/// Canonical Forgejo delivery UUID header.
pub const FORGEJO_DELIVERY_HEADER: &str = "x-forgejo-delivery";
/// Compatibility Gitea delivery UUID header.
pub const GITEA_DELIVERY_HEADER: &str = "x-gitea-delivery";
/// Canonical Forgejo event type header.
pub const FORGEJO_EVENT_HEADER: &str = "x-forgejo-event";
/// Compatibility Gitea event type header.
pub const GITEA_EVENT_HEADER: &str = "x-gitea-event";

/// Explicit binding associating a Forgejo Ticket tracker repository (e.g. `"operator/tickets-only"`
/// on tracker `"forgejo_local"`) with an enrolled Project whose primary Git host may live on a
/// different provider (such as GitHub).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgejoTrackerProjectBinding {
    pub tracker_id: TicketTrackerId,
    pub tracker_repository: String,
    pub project_id: String,
}

/// Compute Forgejo's `X-Forgejo-Signature` / `X-Gitea-Signature` value (64-char lowercase hex
/// HMAC-SHA256) over raw webhook payload bytes using `aws-lc-rs`.
pub fn compute_forgejo_webhook_signature(secret: &[u8], payload: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, payload);
    hex_encode(tag.as_ref())
}

/// Constant-time verification of a Forgejo (`X-Forgejo-Signature` / `X-Gitea-Signature`) or
/// `X-Hub-Signature-256` (`sha256=<hex>`) HMAC-SHA256 signature using `aws_lc_rs::hmac::verify`.
pub fn verify_forgejo_webhook_signature(
    secret: &[u8],
    payload: &[u8],
    signature_header: &str,
) -> bool {
    let trimmed = signature_header.trim();
    let hex_tag = trimmed.strip_prefix("sha256=").unwrap_or(trimmed);
    if hex_tag.len() != 64 {
        return false;
    }
    let Some(raw_tag) = hex_decode(hex_tag) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(&key, payload, &raw_tag).is_ok()
}

/// Extract the Forgejo delivery ID from `X-Forgejo-Delivery` or fallback `X-Gitea-Delivery`.
pub fn extract_forgejo_delivery_id(headers: &HeaderMap) -> Option<String> {
    header_str(headers, FORGEJO_DELIVERY_HEADER)
        .or_else(|| header_str(headers, GITEA_DELIVERY_HEADER))
        .map(str::to_string)
}

/// Extract the Forgejo event type from `X-Forgejo-Event` or fallback `X-Gitea-Event`.
pub fn extract_forgejo_event_type(headers: &HeaderMap) -> Option<String> {
    header_str(headers, FORGEJO_EVENT_HEADER)
        .or_else(|| header_str(headers, GITEA_EVENT_HEADER))
        .map(str::to_string)
}

/// Extract the Forgejo signature header (`X-Forgejo-Signature`, `X-Gitea-Signature`, or
/// `X-Hub-Signature-256`).
pub fn extract_forgejo_signature(headers: &HeaderMap) -> Option<String> {
    header_str(headers, FORGEJO_SIGNATURE_HEADER)
        .or_else(|| header_str(headers, GITEA_SIGNATURE_HEADER))
        .or_else(|| header_str(headers, HUB_SIGNATURE_256_HEADER))
        .map(str::to_string)
}

/// Outcome of end-to-end Forgejo webhook ingress verification, ledger deduplication, and routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgejoWebhookIngressOutcome {
    /// Signature verification failed (fail closed before touching the ledger or router).
    InvalidSignature,
    /// Required Forgejo delivery or event HTTP header was missing.
    MissingHeader { header: &'static str },
    /// Raw JSON body failed to parse.
    InvalidJson(String),
    /// Delivery UUID was already recorded in `RunsLedger` — short-circuited BEFORE routing/dispatch.
    DuplicateDelivery { delivery_id: String },
    /// Verified, newly claimed delivery decoded and routed cleanly.
    Routed {
        delivery_id: String,
        event_type: String,
        decision: WebhookRouteDecision,
    },
}

/// Errors returned by [`process_forgejo_webhook_with_dedupe`].
#[derive(Debug, thiserror::Error)]
pub enum ForgejoWebhookIngressError {
    #[error("webhook routing error: {0}")]
    Route(#[from] WebhookRouteError),
    #[error("webhook delivery deduplication ledger error: {0}")]
    Ledger(#[from] LedgerError),
}

/// Full Forgejo webhook ingress pipeline: constant-time HMAC-SHA256 verification -> header
/// extraction -> atomic `RunsLedger::record_webhook_delivery` deduplication ->
/// [`decode_and_route_forgejo_webhook_with_bindings`].
///
/// Guarantees a replayed Forgejo HTTP delivery with an already-seen `X-Forgejo-Delivery` /
/// `X-Gitea-Delivery` UUID short-circuits BEFORE routing/dispatch.
#[allow(clippy::too_many_arguments)]
pub fn process_forgejo_webhook_with_dedupe(
    ledger: &RunsLedger,
    webhook_secret: &[u8],
    headers: &HeaderMap,
    raw_body: &[u8],
    git_host: &GitHostId,
    web_base_url: &str,
    received_at_ms: i64,
    projects: &ProjectsConfig,
    tracker_bindings: &[ForgejoTrackerProjectBinding],
    operator_login: &str,
    base_branch_override: Option<&str>,
) -> Result<ForgejoWebhookIngressOutcome, ForgejoWebhookIngressError> {
    let Some(signature) = extract_forgejo_signature(headers) else {
        return Ok(ForgejoWebhookIngressOutcome::InvalidSignature);
    };
    if !verify_forgejo_webhook_signature(webhook_secret, raw_body, &signature) {
        return Ok(ForgejoWebhookIngressOutcome::InvalidSignature);
    }

    let Some(delivery_id) = extract_forgejo_delivery_id(headers) else {
        return Ok(ForgejoWebhookIngressOutcome::MissingHeader {
            header: FORGEJO_DELIVERY_HEADER,
        });
    };
    let Some(event_type) = extract_forgejo_event_type(headers) else {
        return Ok(ForgejoWebhookIngressOutcome::MissingHeader {
            header: FORGEJO_EVENT_HEADER,
        });
    };

    let payload: Value = match serde_json::from_slice(raw_body) {
        Ok(v) => v,
        Err(err) => return Ok(ForgejoWebhookIngressOutcome::InvalidJson(err.to_string())),
    };

    let repo_slug = extract_repository(&payload)
        .map(|(o, n)| format!("{o}/{n}"))
        .unwrap_or_default();
    let delivery_guid = format!("{}:{delivery_id}", git_host.as_str());
    let claimed = ledger.record_webhook_delivery(&WebhookDeliveryRow {
        delivery_guid: delivery_guid.clone(),
        owner_app: git_host.as_str().to_string(),
        event_type: event_type.clone(),
        repo: repo_slug,
        received_at_ms,
        dispatched_workflow_id: None,
    })?;
    if !claimed {
        return Ok(ForgejoWebhookIngressOutcome::DuplicateDelivery { delivery_id });
    }

    let decision = match decode_and_route_forgejo_webhook_with_bindings(
        git_host,
        web_base_url,
        &event_type,
        &delivery_id,
        received_at_ms,
        &payload,
        projects,
        tracker_bindings,
        operator_login,
        base_branch_override,
    ) {
        Ok(dec) => dec,
        Err(err) => {
            let _ = ledger.delete_webhook_delivery(&delivery_guid);
            return Err(ForgejoWebhookIngressError::Route(err));
        }
    };

    Ok(ForgejoWebhookIngressOutcome::Routed {
        delivery_id,
        event_type,
        decision,
    })
}

/// Decoded payload for a closed or merged Forgejo pull request (`action == "closed"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgejoPullRequestClosed {
    pub pull_request: PullRequestRef,
    pub merged: bool,
    pub merge_commit_sha: Option<String>,
    pub head_branch: String,
    pub head_sha: String,
    pub base_sha: Option<String>,
    pub delivery: TriggerDeliveryMetadata,
}

/// Outcome of decoding a verified Forgejo webhook payload into a provider-agnostic domain event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForgejoWebhookDecoded {
    Ping {
        hook_id: Option<u64>,
    },
    Trigger(Box<NormalizedTrigger>),
    /// Pull request closed or merged (`action == "closed"`), kept distinct from
    /// [`NormalizedTrigger::PullRequestHeadChanged`] so closed/merged PRs are never misclassified
    /// as head synchronizations.
    PullRequestClosed(Box<ForgejoPullRequestClosed>),
    Ignored(WebhookDropReason),
}

/// Decode a verified Forgejo webhook into a provider-agnostic [`ForgejoWebhookDecoded`] carrying
/// provider-generated canonical `{base_url}/{owner}/{repo}...` `web_url` fields.
#[allow(clippy::too_many_arguments)]
pub fn decode_forgejo_webhook(
    git_host: &GitHostId,
    ticket_tracker: &TicketTrackerId,
    web_base_url: &str,
    event_type: &str,
    delivery_id: &str,
    received_at_ms: i64,
    payload: &Value,
) -> Result<ForgejoWebhookDecoded, WebhookRouteError> {
    decode_forgejo_webhook_with_target_repo(
        git_host,
        ticket_tracker,
        web_base_url,
        event_type,
        delivery_id,
        received_at_ms,
        payload,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn decode_forgejo_webhook_with_target_repo(
    git_host: &GitHostId,
    ticket_tracker: &TicketTrackerId,
    web_base_url: &str,
    event_type: &str,
    delivery_id: &str,
    received_at_ms: i64,
    payload: &Value,
    target_repository_override: Option<RepositoryRef>,
) -> Result<ForgejoWebhookDecoded, WebhookRouteError> {
    if event_type == "ping" {
        return Ok(ForgejoWebhookDecoded::Ping {
            hook_id: u64_at(payload, &["hook_id"]),
        });
    }

    if !matches!(
        event_type,
        "issues"
            | "issue_comment"
            | "pull_request"
            | "pull_request_approved"
            | "pull_request_rejected"
            | "pull_request_comment"
            | "pull_request_review"
            | "push"
    ) {
        return Ok(ForgejoWebhookDecoded::Ignored(
            WebhookDropReason::UnsupportedEvent {
                event_type: event_type.to_string(),
            },
        ));
    }

    let Some((repo_owner, repo_name)) = extract_repository(payload) else {
        return Err(WebhookRouteError::MissingField {
            event_type: event_type.to_string(),
            field: "repository.owner.login / repository.name",
        });
    };

    let base_web = web_base_url.trim_end_matches('/');
    let source_repo_slug = format!("{repo_owner}/{repo_name}");
    let repository = target_repository_override.unwrap_or_else(|| RepositoryRef {
        git_host: git_host.clone(),
        repository: source_repo_slug.clone(),
        web_url: Some(format!("{base_web}/{source_repo_slug}")),
    });
    let sender = str_at(payload, &["sender", "login"])
        .or_else(|| str_at(payload, &["sender", "username"]))
        .map(str::to_string);
    let action = str_at(payload, &["action"]).unwrap_or("");
    let delivery = TriggerDeliveryMetadata {
        provider_delivery_id: delivery_id.to_string(),
        received_at_ms,
        actor: sender,
        replayed: false,
    };

    match event_type {
        "issues" => {
            let change_kind = match action {
                "opened" => TicketChangeKind::Opened,
                "reopened" => TicketChangeKind::Reopened,
                "labeled" | "label_updated" => TicketChangeKind::Labeled,
                "unlabeled" | "label_cleared" => TicketChangeKind::Unlabeled,
                "edited" => TicketChangeKind::Edited,
                "closed" => TicketChangeKind::Closed,
                _ => {
                    return Ok(ForgejoWebhookDecoded::Ignored(
                        WebhookDropReason::IgnoredAction {
                            event_type: event_type.to_string(),
                            action: action.to_string(),
                        },
                    ));
                }
            };
            if !matches!(action, "closed" | "reopened")
                && str_at(payload, &["issue", "state"])
                    .is_some_and(|s| s.eq_ignore_ascii_case("closed"))
            {
                return Ok(ForgejoWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredAction {
                        event_type: event_type.to_string(),
                        action: format!("{action}:closed"),
                    },
                ));
            }
            let issue_number =
                u64_at(payload, &["issue", "number"]).ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.to_string(),
                    field: "issue.number",
                })?;
            let removed_label = (action == "unlabeled")
                .then(|| str_at(payload, &["label", "name"]))
                .flatten();
            let mut labels = extract_label_set(payload, &["issue", "labels"], removed_label);
            if matches!(action, "labeled" | "label_updated")
                && let Some(added) = str_at(payload, &["label", "name"])
            {
                labels.insert(added.to_string());
            }
            let body_sha256 = str_at(payload, &["issue", "body"]).map(compute_issue_body_sha256);
            let ticket_web_url = str_at(payload, &["issue", "html_url"])
                .filter(|u| !u.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{base_web}/{source_repo_slug}/issues/{issue_number}"));
            let ticket = TicketRef {
                tracker: ticket_tracker.clone(),
                ticket_id: issue_number.to_string(),
                display_key: format!("#{issue_number}"),
                web_url: Some(ticket_web_url),
            };
            Ok(ForgejoWebhookDecoded::Trigger(Box::new(
                NormalizedTrigger::TicketChanged {
                    repository,
                    ticket,
                    change_kind,
                    labels,
                    comment_id: None,
                    body_sha256,
                    delivery,
                },
            )))
        }

        "issue_comment" => {
            if !matches!(action, "created" | "edited") {
                return Ok(ForgejoWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredAction {
                        event_type: event_type.to_string(),
                        action: action.to_string(),
                    },
                ));
            }
            if str_at(payload, &["issue", "state"])
                .is_some_and(|s| s.eq_ignore_ascii_case("closed"))
            {
                return Ok(ForgejoWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredAction {
                        event_type: event_type.to_string(),
                        action: format!("{action}:closed"),
                    },
                ));
            }
            let issue_number =
                u64_at(payload, &["issue", "number"]).ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.to_string(),
                    field: "issue.number",
                })?;
            let _comment_body =
                str_at(payload, &["comment", "body"]).ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.to_string(),
                    field: "comment.body",
                })?;
            let comment_id = u64_at(payload, &["comment", "id"]).map(|id| id.to_string());
            let labels = extract_label_set(payload, &["issue", "labels"], None);
            let ticket_web_url = str_at(payload, &["issue", "html_url"])
                .filter(|u| !u.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{base_web}/{source_repo_slug}/issues/{issue_number}"));
            let ticket = TicketRef {
                tracker: ticket_tracker.clone(),
                ticket_id: issue_number.to_string(),
                display_key: format!("#{issue_number}"),
                web_url: Some(ticket_web_url),
            };
            let mut delivery = delivery;
            // Strict actor attribution: on `created` attribute to comment author; on `edited`
            // keep `sender` (the editor) and NEVER attribute to the original comment author.
            if action == "created"
                && let Some(comment_author) = str_at(payload, &["comment", "user", "login"])
                    .or_else(|| str_at(payload, &["comment", "user", "username"]))
            {
                delivery.actor = Some(comment_author.to_string());
            }
            let issue_body_sha256 =
                str_at(payload, &["issue", "body"]).map(compute_issue_body_sha256);
            Ok(ForgejoWebhookDecoded::Trigger(Box::new(
                NormalizedTrigger::TicketChanged {
                    repository,
                    ticket,
                    change_kind: TicketChangeKind::Commented,
                    labels,
                    comment_id,
                    body_sha256: issue_body_sha256,
                    delivery,
                },
            )))
        }

        "pull_request" => {
            if !matches!(
                action,
                "opened"
                    | "reopened"
                    | "synchronized"
                    | "synchronize"
                    | "ready_for_review"
                    | "converted_to_draft"
                    | "labeled"
                    | "label_updated"
                    | "unlabeled"
                    | "label_cleared"
                    | "edited"
                    | "closed"
            ) {
                return Ok(ForgejoWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredAction {
                        event_type: event_type.to_string(),
                        action: action.to_string(),
                    },
                ));
            }
            let pr_number = u64_at(payload, &["pull_request", "number"])
                .or_else(|| u64_at(payload, &["number"]))
                .ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.to_string(),
                    field: "pull_request.number",
                })?;
            let base_branch = str_at(payload, &["pull_request", "base", "ref"])
                .unwrap_or("main")
                .to_string();
            let head_branch = str_at(payload, &["pull_request", "head", "ref"])
                .unwrap_or("")
                .to_string();
            let head_sha = str_at(payload, &["pull_request", "head", "sha"])
                .unwrap_or("")
                .to_string();
            let base_sha = str_at(payload, &["pull_request", "base", "sha"]).map(str::to_string);
            let pr_web_url = str_at(payload, &["pull_request", "html_url"])
                .filter(|u| !u.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{base_web}/{source_repo_slug}/pulls/{pr_number}"));
            let pull_request = PullRequestRef {
                repository,
                pull_request_id: pr_number.to_string(),
                display_key: format!("#{pr_number}"),
                web_url: Some(pr_web_url),
            };

            if action == "closed" {
                let merged = payload
                    .get("pull_request")
                    .and_then(|p| p.get("merged"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let merge_commit_sha = str_at(payload, &["pull_request", "merged_commit_sha"])
                    .or_else(|| str_at(payload, &["pull_request", "merge_commit_sha"]))
                    .filter(|s| !s.trim().is_empty())
                    .map(str::to_string);
                return Ok(ForgejoWebhookDecoded::PullRequestClosed(Box::new(
                    ForgejoPullRequestClosed {
                        pull_request,
                        merged,
                        merge_commit_sha,
                        head_branch,
                        head_sha,
                        base_sha,
                        delivery,
                    },
                )));
            }

            let draft_field = payload
                .get("pull_request")
                .and_then(|p| p.get("draft"))
                .and_then(Value::as_bool);
            let pr_title = str_at(payload, &["pull_request", "title"]).unwrap_or("");
            let is_draft = is_forgejo_draft_pr(draft_field, pr_title);

            Ok(ForgejoWebhookDecoded::Trigger(Box::new(
                NormalizedTrigger::PullRequestHeadChanged {
                    pull_request,
                    base_branch,
                    head_branch,
                    head_sha,
                    base_sha,
                    verification_target: VerificationTarget::PullRequestHead,
                    is_draft,
                    delivery,
                },
            )))
        }

        "pull_request_approved"
        | "pull_request_rejected"
        | "pull_request_comment"
        | "pull_request_review" => {
            if !action.is_empty() && !matches!(action, "reviewed" | "submitted") {
                return Ok(ForgejoWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredAction {
                        event_type: event_type.to_string(),
                        action: action.to_string(),
                    },
                ));
            }
            let pr_number = u64_at(payload, &["pull_request", "number"])
                .or_else(|| u64_at(payload, &["number"]))
                .ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.to_string(),
                    field: "pull_request.number",
                })?;
            let review_id = u64_at(payload, &["review", "id"]).unwrap_or(0);
            let decision = match event_type {
                "pull_request_approved" => ReviewDecisionKind::Approved,
                "pull_request_rejected" => ReviewDecisionKind::ChangesRequested,
                "pull_request_comment" => ReviewDecisionKind::Commented,
                _ => match str_at(payload, &["review", "type"])
                    .or_else(|| str_at(payload, &["review", "state"]))
                    .unwrap_or("commented")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "pull_request_review_approved" | "approved" => ReviewDecisionKind::Approved,
                    "pull_request_review_rejected" | "changes_requested" => {
                        ReviewDecisionKind::ChangesRequested
                    }
                    "dismissed" => ReviewDecisionKind::Dismissed,
                    _ => ReviewDecisionKind::Commented,
                },
            };
            let reviewer = str_at(payload, &["review", "user", "login"])
                .or_else(|| str_at(payload, &["review", "user", "username"]))
                .or_else(|| str_at(payload, &["sender", "login"]))
                .or_else(|| str_at(payload, &["sender", "username"]))
                .or(delivery.actor.as_deref())
                .unwrap_or("unknown")
                .to_string();
            let head_sha = str_at(payload, &["pull_request", "head", "sha"]).map(str::to_string);
            let body_sha256 = str_at(payload, &["review", "content"])
                .or_else(|| str_at(payload, &["review", "body"]))
                .map(compute_issue_body_sha256);
            let pr_web_url = str_at(payload, &["pull_request", "html_url"])
                .filter(|u| !u.trim().is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| format!("{base_web}/{source_repo_slug}/pulls/{pr_number}"));
            let pull_request = PullRequestRef {
                repository,
                pull_request_id: pr_number.to_string(),
                display_key: format!("#{pr_number}"),
                web_url: Some(pr_web_url),
            };
            Ok(ForgejoWebhookDecoded::Trigger(Box::new(
                NormalizedTrigger::ReviewSubmitted {
                    pull_request,
                    review_id: review_id.to_string(),
                    reviewer,
                    decision,
                    head_sha,
                    body_sha256,
                    delivery,
                },
            )))
        }

        "push" => {
            let git_ref = str_at(payload, &["ref"]).ok_or(WebhookRouteError::MissingField {
                event_type: event_type.to_string(),
                field: "ref",
            })?;
            let after_sha = str_at(payload, &["after"]).unwrap_or("").to_string();
            if after_sha.bytes().all(|b| b == b'0') && !after_sha.is_empty() {
                return Ok(ForgejoWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredPushRef {
                        git_ref: git_ref.to_string(),
                    },
                ));
            }
            let Some(branch) = git_ref.strip_prefix("refs/heads/") else {
                return Ok(ForgejoWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredPushRef {
                        git_ref: git_ref.to_string(),
                    },
                ));
            };
            let before_sha = str_at(payload, &["before"]).map(str::to_string);
            Ok(ForgejoWebhookDecoded::Trigger(Box::new(
                NormalizedTrigger::BaseBranchAdvanced {
                    repository,
                    branch: branch.to_string(),
                    before_sha,
                    after_sha,
                    delivery,
                },
            )))
        }

        _ => Ok(ForgejoWebhookDecoded::Ignored(
            WebhookDropReason::UnsupportedEvent {
                event_type: event_type.to_string(),
            },
        )),
    }
}

/// Decode a verified Forgejo webhook and route its [`NormalizedTrigger`] through the exact same
/// pure [`tsf_policy::webhook::route_normalized_trigger`] used by GitHub.
#[allow(clippy::too_many_arguments)]
pub fn decode_and_route_forgejo_webhook(
    git_host: &GitHostId,
    web_base_url: &str,
    event_type: &str,
    delivery_id: &str,
    received_at_ms: i64,
    payload: &Value,
    projects: &ProjectsConfig,
    operator_login: &str,
    base_branch_override: Option<&str>,
) -> Result<WebhookRouteDecision, WebhookRouteError> {
    decode_and_route_forgejo_webhook_with_bindings(
        git_host,
        web_base_url,
        event_type,
        delivery_id,
        received_at_ms,
        payload,
        projects,
        &[],
        operator_login,
        base_branch_override,
    )
}

/// Decode a verified Forgejo webhook with optional [`ForgejoTrackerProjectBinding`] entries for
/// hybrid configurations (such as GitHub Git host + Forgejo Ticket tracker), routing the real
/// Forgejo webhook through [`tsf_policy::webhook::route_normalized_trigger`] without mutating the
/// incoming payload or forging Git host identities.
#[allow(clippy::too_many_arguments)]
pub fn decode_and_route_forgejo_webhook_with_bindings(
    git_host: &GitHostId,
    web_base_url: &str,
    event_type: &str,
    delivery_id: &str,
    received_at_ms: i64,
    payload: &Value,
    projects: &ProjectsConfig,
    tracker_bindings: &[ForgejoTrackerProjectBinding],
    operator_login: &str,
    base_branch_override: Option<&str>,
) -> Result<WebhookRouteDecision, WebhookRouteError> {
    decode_and_route_forgejo_webhook_with_label_history(
        git_host,
        web_base_url,
        event_type,
        delivery_id,
        received_at_ms,
        payload,
        projects,
        tracker_bindings,
        operator_login,
        base_branch_override,
        None,
    )
}

/// Same as [`decode_and_route_forgejo_webhook_with_bindings`] with an optional `previous_labels`
/// snapshot from `RunsLedger` so Forgejo `label_updated` deliveries detect ONLY genuine
/// trigger-label transitions (preventing unrelated label additions while `tsf:ready` is already
/// present from falsely re-triggering paused/halted/awaiting-clarification Work items).
#[allow(clippy::too_many_arguments)]
pub fn decode_and_route_forgejo_webhook_with_label_history(
    git_host: &GitHostId,
    web_base_url: &str,
    event_type: &str,
    delivery_id: &str,
    received_at_ms: i64,
    payload: &Value,
    projects: &ProjectsConfig,
    tracker_bindings: &[ForgejoTrackerProjectBinding],
    operator_login: &str,
    base_branch_override: Option<&str>,
    previous_labels: Option<&BTreeSet<String>>,
) -> Result<WebhookRouteDecision, WebhookRouteError> {
    if event_type == "ping" {
        return Ok(WebhookRouteDecision::AcknowledgePing {
            zen: None,
            hook_id: u64_at(payload, &["hook_id"]),
        });
    }

    let Some((repo_owner, repo_name)) = extract_repository(payload) else {
        return Err(WebhookRouteError::MissingField {
            event_type: event_type.to_string(),
            field: "repository.owner.login / repository.name",
        });
    };

    let base_web = web_base_url.trim_end_matches('/');
    let source_repo_slug = format!("{repo_owner}/{repo_name}");
    let forgejo_repo_ref = RepositoryRef {
        git_host: git_host.clone(),
        repository: source_repo_slug.clone(),
        web_url: Some(format!("{base_web}/{source_repo_slug}")),
    };

    // Resolve enrolled project either directly via `git_host` repository enrollment OR, for ticket
    // events in hybrid configurations (e.g. GitHub Git host + Forgejo Ticket tracker), via an
    // explicit `ForgejoTrackerProjectBinding`. Independent provider IDs are permitted per ADR-0020
    // (`tracker_id` does not have to equal `git_host`).
    let is_ticket_event = event_type == "issues"
        || (event_type == "issue_comment"
            && payload
                .get("issue")
                .and_then(|i| i.get("pull_request"))
                .is_none());
    let (project, enrolled_repo, target_repo_override, matched_via_tracker_binding) =
        if let Some((p, r)) = projects.find_enrolled_repo_ref(&forgejo_repo_ref) {
            (p, r, None, false)
        } else if matches!(event_type, "issues" | "issue_comment") {
            let mut matching_bindings = tracker_bindings.iter().filter(|b| {
                b.tracker_repository
                    .trim()
                    .eq_ignore_ascii_case(&source_repo_slug)
            });
            let Some(binding) = matching_bindings.next() else {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnenrolledOrPausedRepo,
                });
            };
            // Fail closed if multiple ambiguous tracker bindings match the same repository.
            if matching_bindings.next().is_some() {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnenrolledOrPausedRepo,
                });
            }
            let Some(p) = projects.projects.iter().find(|p| {
                p.enabled
                    && p.project_id == binding.project_id
                    && p.effective_ticket_tracker_id() == binding.tracker_id
            }) else {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnenrolledOrPausedRepo,
                });
            };
            let Some(primary) = p.primary_repo() else {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnenrolledOrPausedRepo,
                });
            };
            let primary_ref = primary
                .to_repository_ref(None)
                .unwrap_or_else(|_| forgejo_repo_ref.clone());
            (p, primary, Some(primary_ref), true)
        } else {
            return Ok(WebhookRouteDecision::Drop {
                reason: WebhookDropReason::UnenrolledOrPausedRepo,
            });
        };

    // Reciprocal authoritative Ticket tracker guard (ADR-0020):
    // When a Forgejo Git repository matched directly (NOT via a tracker binding), reject Forgejo
    // `issues` and non-PR `issue_comment` events if:
    //  1. the Project's authoritative Ticket tracker is a different provider (e.g. `github`), OR
    //  2. the Project declares an explicit `ticket_tracker_repository` different from this repo!
    if is_ticket_event && !matched_via_tracker_binding {
        if project.effective_ticket_tracker_id().as_str() != git_host.as_str() {
            return Ok(WebhookRouteDecision::Drop {
                reason: WebhookDropReason::IgnoredAction {
                    event_type: event_type.to_string(),
                    action: format!(
                        "non_authoritative_ticket_tracker:{}",
                        project.effective_ticket_tracker_id().as_str()
                    ),
                },
            });
        }
        if let Some(configured_tracker_repo) = project
            .ticket_tracker_repository
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !configured_tracker_repo.eq_ignore_ascii_case(&source_repo_slug)
        {
            return Ok(WebhookRouteDecision::Drop {
                reason: WebhookDropReason::IgnoredAction {
                    event_type: event_type.to_string(),
                    action: format!("non_authoritative_ticket_repo:{configured_tracker_repo}"),
                },
            });
        }
    }

    if enrolled_repo.role == RepoRole::PublicRelease {
        return Ok(WebhookRouteDecision::Drop {
            reason: WebhookDropReason::PassivePublicReleaseRepo,
        });
    }

    let tracker_id = project.effective_ticket_tracker_id();
    let decoded = decode_forgejo_webhook_with_target_repo(
        git_host,
        &tracker_id,
        base_web,
        event_type,
        delivery_id,
        received_at_ms,
        payload,
        target_repo_override.clone(),
    )?;

    let primary_entry = project.primary_repo().unwrap_or(enrolled_repo);
    let primary_ref = primary_entry
        .to_repository_ref(None)
        .unwrap_or_else(|_| forgejo_repo_ref.clone());
    let primary_repo = primary_entry
        .effective_owner_and_name()
        .map(|(o, n)| (o.to_string(), n.to_string()))
        .unwrap_or_else(|| (primary_entry.owner.clone(), primary_entry.name.clone()));

    let trigger = match decoded {
        ForgejoWebhookDecoded::Ping { hook_id } => {
            return Ok(WebhookRouteDecision::AcknowledgePing { zen: None, hook_id });
        }
        ForgejoWebhookDecoded::Ignored(reason) => {
            return Ok(WebhookRouteDecision::Drop { reason });
        }
        ForgejoWebhookDecoded::PullRequestClosed(closed) => {
            let ForgejoPullRequestClosed {
                pull_request,
                merged: _,
                merge_commit_sha: _,
                head_branch,
                head_sha,
                base_sha,
                delivery,
            } = *closed;
            let pr_number = pull_request.pull_request_id.parse::<u64>().unwrap_or(0);
            let pr_body = str_at(payload, &["pull_request", "body"]);
            let linked_issue = extract_factory_issue_number(Some(&head_branch), pr_body);
            let (owner, repo, identity, workitem_kind) = match linked_issue {
                Some(issue_num) => (
                    primary_repo.0,
                    primary_repo.1,
                    WorkItemIdentity::Ticket {
                        repository: primary_ref,
                        ticket: TicketRef {
                            tracker: tracker_id,
                            ticket_id: issue_num.to_string(),
                            display_key: format!("#{issue_num}"),
                            web_url: None,
                        },
                    },
                    WorkItemKind::Delivery,
                ),
                None => {
                    let kind = if is_retro_branch_or_pr(Some(&head_branch), pr_body)
                        || is_climb_branch_or_pr(Some(&head_branch), pr_body)
                    {
                        WorkItemKind::Delivery
                    } else {
                        WorkItemKind::PrReview
                    };
                    (
                        repo_owner.to_string(),
                        repo_name.to_string(),
                        WorkItemIdentity::PullRequest { pull_request },
                        kind,
                    )
                }
            };
            let Ok(workflow_id) = format_workitem_workflow_id(&identity) else {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnroutableCheckEvent,
                });
            };
            let detail = RoutedWebhookDetail::PullRequest {
                pr_number,
                linked_issue,
                head_branch: Some(head_branch),
                head_sha: Some(head_sha),
                base_sha,
                is_draft: false,
                label: None,
                has_tsf_review_label: false,
                mergeable: None,
            };
            let payload_summary = serde_json::to_string(&detail).unwrap_or_default();
            // Emit `action = Some("closed")` verbatim to match `github_webhook.rs:808`,
            // `tsf-activities/src/webhook.rs:1253-1260`, and `WorkItemWorkflow` (`mailbox.rs:420`).
            return Ok(WebhookRouteDecision::Dispatch(Box::new(
                RoutedWebhookDispatch {
                    workflow_id,
                    project_id: project.project_id.clone(),
                    owner,
                    repo,
                    source_owner: repo_owner.to_string(),
                    source_repo_name: repo_name.to_string(),
                    source_repo: source_repo_slug,
                    workitem_kind,
                    event_type: "pull_request".into(),
                    action: Some("closed".into()),
                    sender: delivery.actor,
                    detail,
                    payload_summary,
                },
            )));
        }
        ForgejoWebhookDecoded::Trigger(trigger) => *trigger,
    };

    if let NormalizedTrigger::BaseBranchAdvanced { ref branch, .. } = trigger {
        let expected_base = base_branch_override
            .map(str::trim)
            .filter(|b| !b.is_empty())
            .or_else(|| str_at(payload, &["repository", "default_branch"]))
            .unwrap_or("main");
        if branch != expected_base {
            return Ok(WebhookRouteDecision::Drop {
                reason: WebhookDropReason::IgnoredPushRef {
                    git_ref: format!("refs/heads/{branch}"),
                },
            });
        }
    }

    let mut decision = route_normalized_trigger(&trigger, projects);

    // Note (P1-1): Keep `dispatch.source_owner`, `dispatch.source_repo_name`, and
    // `dispatch.source_repo` aligned with the project's primary Git host repository (as populated
    // by `route_normalized_trigger`) so `dispatch.is_companion_source()` stays `false` for primary
    // ticket work items on hybrid `GitHub + Forgejo` projects. Real Forgejo Ticket tracker
    // coordinates (`<owner>/<repo>#<n>` and `web_url`) live inside `NormalizedTrigger`/`TicketRef`.

    match (event_type, &mut decision) {
        ("push", WebhookRouteDecision::BaseBranchPush(push)) => {
            push.modified_paths = extract_push_modified_paths(payload);
            Ok(decision)
        }
        ("issues", WebhookRouteDecision::Dispatch(dispatch)) => {
            let issue_number = u64_at(payload, &["issue", "number"]).unwrap_or(0);
            let raw_act = str_at(payload, &["action"]).unwrap_or("");
            let mut normalized_act = match raw_act {
                "label_updated" => "labeled",
                "label_cleared" => "unlabeled",
                other => other,
            };
            let current_label_set = extract_label_set(
                payload,
                &["issue", "labels"],
                (normalized_act == "unlabeled")
                    .then(|| str_at(payload, &["label", "name"]))
                    .flatten(),
            );
            let labels_vec: Vec<String> = current_label_set.iter().cloned().collect();
            // Forgejo's `label_updated` webhook carries the full `issue.labels` array rather than
            // a single top-level `label.name` delta. When `previous_labels` is known, compute the
            // exact added/removed delta so adding an unrelated label (e.g. `priority:low`) while
            // `tsf:ready` is ALREADY present NEVER synthesizes a spurious `tsf:ready` trigger that
            // could unpause or reset a paused/halted/awaiting-clarification Work item!
            let label = if let Some(explicit) = str_at(payload, &["label", "name"]) {
                Some(explicit.to_string())
            } else if raw_act == "label_updated" {
                if let Some(prev) = previous_labels {
                    let added: Vec<String> = current_label_set.difference(prev).cloned().collect();
                    let removed: Vec<String> =
                        prev.difference(&current_label_set).cloned().collect();
                    if let Some(added_trigger) = infer_forgejo_trigger_label(&added) {
                        normalized_act = "labeled";
                        Some(added_trigger)
                    } else if let Some(removed_trigger) = infer_forgejo_trigger_label(&removed) {
                        normalized_act = "unlabeled";
                        Some(removed_trigger)
                    } else {
                        added.first().cloned().or_else(|| removed.first().cloned())
                    }
                } else {
                    infer_forgejo_trigger_label(&labels_vec)
                }
            } else if normalized_act == "labeled" {
                infer_forgejo_trigger_label(&labels_vec)
            } else {
                None
            };
            let raw_issue_body = str_at(payload, &["issue", "body"]);
            let contract_sha256 = raw_issue_body
                .and_then(|b| parse_verification_contract(b).ok().flatten())
                .map(|p| p.contract_sha256);
            let wayfinder_mode = if normalized_act == "labeled" {
                label
                    .as_deref()
                    .and_then(classify_wayfinder_label)
                    .or_else(|| classify_wayfinder_issue_labels(&labels_vec))
            } else {
                classify_wayfinder_issue_labels(&labels_vec)
            };
            let climb_name = label
                .as_deref()
                .and_then(parse_climb_label)
                .filter(|_| normalized_act == "labeled")
                .or_else(|| labels_vec.iter().find_map(|l| parse_climb_label(l)));

            if let RoutedWebhookDetail::Issue {
                issue_number: ref mut d_issue_num,
                label: ref mut d_label,
                wayfinder_mode: ref mut d_wf,
                contract_sha256: ref mut d_contract_sha,
                close_reason: ref mut d_close_reason,
                climb_name: ref mut d_climb,
                has_tsf_decompose_label,
                ..
            } = dispatch.detail
            {
                *d_issue_num = issue_number;
                *d_label = label;
                *d_wf = wayfinder_mode;
                *d_contract_sha = contract_sha256;
                *d_close_reason =
                    (normalized_act == "closed").then_some(BlockerCloseReason::Completed);
                *d_climb = climb_name;
                dispatch.workitem_kind = if wayfinder_mode.is_some() || has_tsf_decompose_label {
                    WorkItemKind::Planning
                } else {
                    WorkItemKind::Delivery
                };
            }
            dispatch.event_type = "issues".into();
            dispatch.action = Some(normalized_act.into());
            dispatch.payload_summary = serde_json::to_string(&dispatch.detail).unwrap_or_default();
            Ok(decision)
        }
        ("pull_request", WebhookRouteDecision::Dispatch(dispatch)) => {
            let raw_act = str_at(payload, &["action"]).unwrap_or("");
            let normalized_act = match raw_act {
                "synchronized" => "synchronize",
                "label_updated" => "labeled",
                "label_cleared" => "unlabeled",
                other => other,
            };
            let head_branch = str_at(payload, &["pull_request", "head", "ref"]).map(str::to_string);
            let pr_body = str_at(payload, &["pull_request", "body"]);
            let linked_issue = extract_factory_issue_number(head_branch.as_deref(), pr_body);
            let label = str_at(payload, &["label", "name"]).map(str::to_string);
            let has_tsf_review_label = label.as_deref() == Some("tsf:review")
                || extract_label_set(payload, &["pull_request", "labels"], None)
                    .contains("tsf:review");
            let mergeable = payload
                .get("pull_request")
                .and_then(|p| p.get("mergeable"))
                .and_then(Value::as_bool);

            if let Some(issue_num) = linked_issue {
                let identity = WorkItemIdentity::Ticket {
                    repository: primary_ref,
                    ticket: TicketRef {
                        tracker: tracker_id,
                        ticket_id: issue_num.to_string(),
                        display_key: format!("#{issue_num}"),
                        web_url: None,
                    },
                };
                if let Ok(wf_id) = format_workitem_workflow_id(&identity) {
                    dispatch.workflow_id = wf_id;
                }
                dispatch.owner = primary_repo.0;
                dispatch.repo = primary_repo.1;
                dispatch.workitem_kind = WorkItemKind::Delivery;
            } else {
                dispatch.workitem_kind = if is_retro_branch_or_pr(head_branch.as_deref(), pr_body)
                    || is_climb_branch_or_pr(head_branch.as_deref(), pr_body)
                {
                    WorkItemKind::Delivery
                } else {
                    WorkItemKind::PrReview
                };
            }

            if let RoutedWebhookDetail::PullRequest {
                linked_issue: ref mut d_linked,
                label: ref mut d_label,
                has_tsf_review_label: ref mut d_review,
                mergeable: ref mut d_mergeable,
                ..
            } = dispatch.detail
            {
                *d_linked = linked_issue;
                *d_label = label;
                *d_review = has_tsf_review_label;
                *d_mergeable = mergeable;
            }
            dispatch.event_type = "pull_request".into();
            dispatch.action = Some(normalized_act.into());
            dispatch.payload_summary = serde_json::to_string(&dispatch.detail).unwrap_or_default();
            Ok(decision)
        }
        (
            "pull_request_approved"
            | "pull_request_rejected"
            | "pull_request_comment"
            | "pull_request_review",
            WebhookRouteDecision::Dispatch(dispatch),
        ) => {
            let head_branch = str_at(payload, &["pull_request", "head", "ref"]);
            let pr_body = str_at(payload, &["pull_request", "body"]);
            let linked_issue = extract_factory_issue_number(head_branch, pr_body);
            let review_body = str_at(payload, &["review", "content"])
                .or_else(|| str_at(payload, &["review", "body"]))
                .map(str::to_string);

            if let Some(issue_num) = linked_issue {
                let identity = WorkItemIdentity::Ticket {
                    repository: primary_ref,
                    ticket: TicketRef {
                        tracker: tracker_id,
                        ticket_id: issue_num.to_string(),
                        display_key: format!("#{issue_num}"),
                        web_url: None,
                    },
                };
                if let Ok(wf_id) = format_workitem_workflow_id(&identity) {
                    dispatch.workflow_id = wf_id;
                }
                dispatch.owner = primary_repo.0;
                dispatch.repo = primary_repo.1;
                dispatch.workitem_kind = WorkItemKind::Delivery;
            } else if is_retro_branch_or_pr(head_branch, pr_body) {
                dispatch.workitem_kind = WorkItemKind::Delivery;
            }

            if let RoutedWebhookDetail::PullRequestReview {
                body: ref mut d_body,
                linked_issue: ref mut d_linked,
                ..
            } = dispatch.detail
            {
                *d_body = review_body;
                *d_linked = linked_issue;
            }
            dispatch.event_type = "pull_request_review".into();
            dispatch.action = Some("submitted".into());
            dispatch.payload_summary = serde_json::to_string(&dispatch.detail).unwrap_or_default();
            Ok(decision)
        }
        ("issue_comment", WebhookRouteDecision::Dispatch(dispatch)) => {
            let act = str_at(payload, &["action"]).unwrap_or("");
            let comment_body = str_at(payload, &["comment", "body"]).unwrap_or("");
            let sender_login = str_at(payload, &["sender", "login"])
                .or_else(|| str_at(payload, &["sender", "username"]));
            let comment_author = str_at(payload, &["comment", "user", "login"])
                .or_else(|| str_at(payload, &["comment", "user", "username"]));

            // Strict authority attribution matching `github_webhook.rs:856-910`:
            // - On `edited`, ONLY the editor (`sender`) is attributed; missing/non-operator
            //   editors fail closed (dropped as `IgnoredAction`), and slash commands NEVER
            //   execute from edited comments.
            // - On `created`, attribute to `comment.user` (fallback `sender`) and require
            //   non-empty matching `operator_login` for any `/tsf` slash command.
            let effective_actor = if act == "edited" {
                sender_login.unwrap_or("")
            } else {
                comment_author.or(sender_login).unwrap_or("")
            };

            if act == "edited"
                && (operator_login.trim().is_empty()
                    || effective_actor.is_empty()
                    || !effective_actor.eq_ignore_ascii_case(operator_login)
                    || is_bot_status_comment(comment_body))
            {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredAction {
                        event_type: event_type.into(),
                        action: act.into(),
                    },
                });
            }

            let slash_command = if act == "created" {
                match parse_slash_command(comment_body) {
                    Ok(cmd) => {
                        if operator_login.trim().is_empty()
                            || !effective_actor.eq_ignore_ascii_case(operator_login)
                        {
                            return Ok(WebhookRouteDecision::Drop {
                                reason: WebhookDropReason::UnauthorizedSlashCommand {
                                    author: effective_actor.to_string(),
                                },
                            });
                        }
                        Some(cmd)
                    }
                    Err(SlashCommandParseError::NotACommand) => None,
                    Err(other) => {
                        if operator_login.trim().is_empty()
                            || !effective_actor.eq_ignore_ascii_case(operator_login)
                        {
                            return Ok(WebhookRouteDecision::Drop {
                                reason: WebhookDropReason::UnauthorizedSlashCommand {
                                    author: effective_actor.to_string(),
                                },
                            });
                        }
                        return Ok(WebhookRouteDecision::Drop {
                            reason: WebhookDropReason::InvalidSlashCommand {
                                message: other.to_string(),
                            },
                        });
                    }
                }
            } else {
                None
            };

            let is_bot_author = effective_actor.ends_with("[bot]")
                || effective_actor.eq_ignore_ascii_case("tsf-factory")
                || is_bot_status_comment(comment_body);
            let issue_number = u64_at(payload, &["issue", "number"]).unwrap_or(0);
            let is_pr_comment = payload
                .get("issue")
                .and_then(|i| i.get("pull_request"))
                .is_some_and(|v| !v.is_null())
                || payload
                    .get("is_pull")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
            let issue_body = str_at(payload, &["issue", "body"]);
            let pr_head_ref = str_at(payload, &["issue", "pull_request", "head", "ref"]);

            let linked_issue = if is_pr_comment {
                match extract_factory_issue_number(pr_head_ref, issue_body) {
                    Some(ticket_num) => {
                        let identity = WorkItemIdentity::Ticket {
                            repository: primary_ref,
                            ticket: TicketRef {
                                tracker: tracker_id,
                                ticket_id: ticket_num.to_string(),
                                display_key: format!("#{ticket_num}"),
                                web_url: None,
                            },
                        };
                        if let Ok(wf_id) = format_workitem_workflow_id(&identity) {
                            dispatch.workflow_id = wf_id;
                        }
                        dispatch.owner = primary_repo.0;
                        dispatch.repo = primary_repo.1;
                        dispatch.workitem_kind = WorkItemKind::Delivery;
                        Some(ticket_num)
                    }
                    None => {
                        let pr_ref = PullRequestRef {
                            repository: enrolled_repo
                                .to_repository_ref(None)
                                .unwrap_or_else(|_| forgejo_repo_ref.clone()),
                            pull_request_id: issue_number.to_string(),
                            display_key: format!("#{issue_number}"),
                            web_url: None,
                        };
                        let identity = WorkItemIdentity::PullRequest {
                            pull_request: pr_ref,
                        };
                        if let Ok(wf_id) = format_workitem_workflow_id(&identity) {
                            dispatch.workflow_id = wf_id;
                        }
                        dispatch.owner = repo_owner.to_string();
                        dispatch.repo = repo_name.to_string();
                        dispatch.workitem_kind = if is_retro_branch_or_pr(pr_head_ref, issue_body)
                            || is_climb_branch_or_pr(pr_head_ref, issue_body)
                        {
                            WorkItemKind::Delivery
                        } else {
                            WorkItemKind::PrReview
                        };
                        None
                    }
                }
            } else {
                Some(issue_number)
            };

            if let RoutedWebhookDetail::IssueComment {
                issue_number: ref mut d_issue_num,
                is_pr_comment: ref mut d_is_pr,
                linked_issue: ref mut d_linked,
                slash_command: ref mut d_cmd,
                issue_body_sha256: ref mut d_issue_body_sha,
                comment_body: ref mut d_body,
                is_bot_author: ref mut d_bot,
                ..
            } = dispatch.detail
            {
                *d_issue_num = issue_number;
                *d_is_pr = is_pr_comment;
                *d_linked = linked_issue;
                *d_cmd = slash_command;
                *d_issue_body_sha = issue_body.map(compute_issue_body_sha256);
                *d_body = Some(comment_body.to_string());
                *d_bot = is_bot_author;
            }
            dispatch.event_type = "issue_comment".into();
            dispatch.action = Some(act.into());
            dispatch.sender = (!effective_actor.is_empty()).then(|| effective_actor.to_string());
            dispatch.payload_summary = serde_json::to_string(&dispatch.detail).unwrap_or_default();
            Ok(decision)
        }
        _ => Ok(decision),
    }
}

/// Deterministically select the highest-priority factory trigger label from Forgejo's
/// `issue.labels` array when `action == "label_updated"` omits a single `label.name` delta.
fn infer_forgejo_trigger_label(labels: &[String]) -> Option<String> {
    if labels.iter().any(|l| l == "tsf:decompose") {
        return Some("tsf:decompose".to_string());
    }
    if labels.iter().any(|l| l == "tsf:ready") {
        return Some("tsf:ready".to_string());
    }
    if let Some(climb) = labels.iter().find(|l| parse_climb_label(l).is_some()) {
        return Some(climb.clone());
    }
    if labels.iter().any(|l| l == "tsf:explore") {
        return Some("tsf:explore".to_string());
    }
    if labels.iter().any(|l| l == "tsf:intake") {
        return Some("tsf:intake".to_string());
    }
    if let Some(wf) = labels.iter().find(|l| classify_wayfinder_label(l).is_some()) {
        return Some(wf.clone());
    }
    None
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn str_at<'a>(val: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut cur = val;
    for key in path {
        cur = cur.get(*key)?;
    }
    cur.as_str()
}

fn u64_at(val: &Value, path: &[&str]) -> Option<u64> {
    let mut cur = val;
    for key in path {
        cur = cur.get(*key)?;
    }
    cur.as_u64()
}

fn extract_repository(payload: &Value) -> Option<(&str, &str)> {
    let owner = str_at(payload, &["repository", "owner", "login"])
        .or_else(|| str_at(payload, &["repository", "owner", "username"]));
    let name = str_at(payload, &["repository", "name"]);
    if let (Some(o), Some(n)) = (owner, name)
        && !o.is_empty()
        && !n.is_empty()
    {
        return Some((o, n));
    }
    let full = str_at(payload, &["repository", "full_name"])?;
    let (o, n) = full.split_once('/')?;
    (!o.is_empty() && !n.is_empty()).then_some((o, n))
}

fn extract_label_set(
    payload: &Value,
    path: &[&str],
    exclude: Option<&str>,
) -> BTreeSet<String> {
    let mut cur = payload;
    for key in path {
        let Some(next) = cur.get(*key) else {
            return BTreeSet::new();
        };
        cur = next;
    }
    cur.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|l| l.get("name").and_then(Value::as_str))
                .filter(|name| !exclude.is_some_and(|rem| rem.eq_ignore_ascii_case(name)))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn extract_push_modified_paths(payload: &Value) -> Vec<String> {
    let mut raw_paths = Vec::new();
    if let Some(commits) = payload.get("commits").and_then(Value::as_array) {
        for commit in commits {
            for key in ["added", "modified", "removed"] {
                if let Some(arr) = commit.get(key).and_then(Value::as_array) {
                    for p in arr.iter().filter_map(Value::as_str) {
                        raw_paths.push(p.to_string());
                    }
                }
            }
        }
    }
    normalize_discovery_paths(&raw_paths)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn hex_decode(hex: &str) -> Option<Vec<u8>> {
    let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[hi_b, lo_b] in chunks {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;
    use serde_json::json;
    use tsf_policy::workitem::SlashCommand;

    use super::*;

    fn sample_forgejo_projects() -> ProjectsConfig {
        ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "forgejo-demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"

[[projects.repos]]
git_host = "forgejo_local"
repository = "operator/demo"
role = "primary"
"#,
        )
        .unwrap()
    }

    #[test]
    fn verifies_forgejo_hmac_sha256_and_extracts_headers() {
        let secret = b"super-secret-forgejo-webhook-key";
        let body = br#"{"action":"opened","issue":{"number":4}}"#;
        let sig = compute_forgejo_webhook_signature(secret, body);
        assert_eq!(sig.len(), 64);
        assert!(verify_forgejo_webhook_signature(secret, body, &sig));
        assert!(verify_forgejo_webhook_signature(
            secret,
            body,
            &format!("sha256={sig}")
        ));
        assert!(!verify_forgejo_webhook_signature(b"wrong", body, &sig));
        assert!(!verify_forgejo_webhook_signature(secret, b"tampered", &sig));
        assert!(!verify_forgejo_webhook_signature(secret, body, "not-hex"));

        let mut headers = HeaderMap::new();
        headers.insert(FORGEJO_DELIVERY_HEADER, HeaderValue::from_static("deliv-123"));
        headers.insert(FORGEJO_EVENT_HEADER, HeaderValue::from_static("pull_request"));
        headers.insert(FORGEJO_SIGNATURE_HEADER, HeaderValue::from_str(&sig).unwrap());
        assert_eq!(
            extract_forgejo_delivery_id(&headers).as_deref(),
            Some("deliv-123")
        );
        assert_eq!(
            extract_forgejo_event_type(&headers).as_deref(),
            Some("pull_request")
        );
        assert_eq!(
            extract_forgejo_signature(&headers).as_deref(),
            Some(sig.as_str())
        );

        let mut gitea_headers = HeaderMap::new();
        gitea_headers.insert(GITEA_DELIVERY_HEADER, HeaderValue::from_static("gitea-99"));
        gitea_headers.insert(GITEA_EVENT_HEADER, HeaderValue::from_static("issues"));
        gitea_headers.insert(GITEA_SIGNATURE_HEADER, HeaderValue::from_str(&sig).unwrap());
        assert_eq!(
            extract_forgejo_delivery_id(&gitea_headers).as_deref(),
            Some("gitea-99")
        );
        assert_eq!(
            extract_forgejo_event_type(&gitea_headers).as_deref(),
            Some("issues")
        );
        assert_eq!(
            extract_forgejo_signature(&gitea_headers).as_deref(),
            Some(sig.as_str())
        );
    }

    #[test]
    fn decodes_and_routes_forgejo_webhooks_to_provider_qualified_v2_workflow_ids() {
        let projects = sample_forgejo_projects();
        let host_id = GitHostId::new("forgejo_local").unwrap();
        let issue_payload = json!({
            "action": "label_updated",
            "repository": {
                "name": "demo",
                "full_name": "operator/demo",
                "default_branch": "main",
                "owner": { "login": "operator" }
            },
            "sender": { "login": "operator" },
            "issue": {
                "number": 12,
                "state": "open",
                "body": "Implement feature X",
                "labels": [{ "name": "tsf:ready" }]
            }
        });

        let decision = decode_and_route_forgejo_webhook(
            &host_id,
            "http://127.0.0.1:3000",
            "issues",
            "deliv-issue-12",
            1_766_000_000_000,
            &issue_payload,
            &projects,
            "operator",
            None,
        )
        .unwrap();

        match decision {
            WebhookRouteDecision::Dispatch(d) => {
                assert_eq!(
                    d.workflow_id,
                    "workitem/v2/ticket/forgejo_local/forgejo_local/operator%2Fdemo/12"
                );
                assert_eq!(d.project_id, "forgejo-demo");
                assert_eq!(d.event_type, "issues");
                assert_eq!(d.action.as_deref(), Some("labeled"));
                assert!(matches!(
                    d.detail,
                    RoutedWebhookDetail::Issue {
                        issue_number: 12,
                        has_tsf_ready_label: true,
                        ..
                    }
                ));
            }
            other => panic!("expected Dispatch, got {other:?}"),
        }
    }

    #[test]
    fn edited_comments_never_execute_slash_commands_and_fail_closed_on_non_operator() {
        let projects = sample_forgejo_projects();
        let host_id = GitHostId::new("forgejo_local").unwrap();

        // 1. Non-operator edits operator's original comment to inject `/tsf retry` -> DROPPED!
        let attacker_edit = json!({
            "action": "edited",
            "repository": {
                "name": "demo",
                "full_name": "operator/demo",
                "owner": { "login": "operator" }
            },
            "sender": { "login": "attacker" },
            "issue": { "number": 12, "state": "open", "labels": [] },
            "comment": {
                "id": 77,
                "body": "/tsf retry",
                "user": { "login": "operator" }
            }
        });
        let dec = decode_and_route_forgejo_webhook(
            &host_id,
            "http://127.0.0.1:3000",
            "issue_comment",
            "deliv-edit-1",
            1_766_000_000_000,
            &attacker_edit,
            &projects,
            "operator",
            None,
        )
        .unwrap();
        assert_eq!(
            dec,
            WebhookRouteDecision::Drop {
                reason: WebhookDropReason::IgnoredAction {
                    event_type: "issue_comment".into(),
                    action: "edited".into(),
                }
            }
        );

        // 2. Even operator editing their own comment NEVER executes a slash command!
        let operator_edit = json!({
            "action": "edited",
            "repository": {
                "name": "demo",
                "full_name": "operator/demo",
                "owner": { "login": "operator" }
            },
            "sender": { "login": "operator" },
            "issue": { "number": 12, "state": "open", "labels": [] },
            "comment": {
                "id": 77,
                "body": "/tsf retry",
                "user": { "login": "operator" }
            }
        });
        let op_edit_dec = decode_and_route_forgejo_webhook(
            &host_id,
            "http://127.0.0.1:3000",
            "issue_comment",
            "deliv-edit-2",
            1_766_000_000_000,
            &operator_edit,
            &projects,
            "operator",
            None,
        )
        .unwrap();
        match op_edit_dec {
            WebhookRouteDecision::Dispatch(d) => {
                assert_eq!(d.action.as_deref(), Some("edited"));
                assert!(matches!(
                    d.detail,
                    RoutedWebhookDetail::IssueComment {
                        slash_command: None,
                        ..
                    }
                ));
            }
            other => panic!("expected Dispatch with slash_command=None, got {other:?}"),
        }

        // 3. Created comment with empty operator_login fails closed!
        let created_cmd = json!({
            "action": "created",
            "repository": {
                "name": "demo",
                "full_name": "operator/demo",
                "owner": { "login": "operator" }
            },
            "sender": { "login": "operator" },
            "issue": { "number": 12, "state": "open", "labels": [] },
            "comment": {
                "id": 78,
                "body": "/tsf retry",
                "user": { "login": "operator" }
            }
        });
        let empty_op = decode_and_route_forgejo_webhook(
            &host_id,
            "http://127.0.0.1:3000",
            "issue_comment",
            "deliv-create-1",
            1_766_000_000_000,
            &created_cmd,
            &projects,
            "",
            None,
        )
        .unwrap();
        assert!(matches!(
            empty_op,
            WebhookRouteDecision::Drop {
                reason: WebhookDropReason::UnauthorizedSlashCommand { .. }
            }
        ));

        // 4. Created comment by operator executes slash command!
        let ok_cmd = decode_and_route_forgejo_webhook(
            &host_id,
            "http://127.0.0.1:3000",
            "issue_comment",
            "deliv-create-2",
            1_766_000_000_000,
            &created_cmd,
            &projects,
            "operator",
            None,
        )
        .unwrap();
        match ok_cmd {
            WebhookRouteDecision::Dispatch(d) => {
                assert_eq!(d.action.as_deref(), Some("created"));
                assert!(matches!(
                    d.detail,
                    RoutedWebhookDetail::IssueComment {
                        slash_command: Some(SlashCommand::Retry),
                        ..
                    }
                ));
            }
            other => panic!("expected Dispatch with Retry slash command, got {other:?}"),
        }
    }

    #[test]
    fn closed_merged_prs_and_reviews_route_cleanly_to_linked_ticket() {
        let projects = sample_forgejo_projects();
        let host_id = GitHostId::new("forgejo_local").unwrap();
        let tracker_id = TicketTrackerId::new("forgejo_local").unwrap();

        let merged_pr_payload = json!({
            "action": "closed",
            "repository": {
                "name": "demo",
                "full_name": "operator/demo",
                "owner": { "login": "operator" }
            },
            "sender": { "login": "operator" },
            "pull_request": {
                "number": 9,
                "merged": true,
                "merged_commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "body": "<!-- tsf-workitem: issue/12 -->",
                "head": { "ref": "tsf/issue-12", "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
                "base": { "ref": "main", "sha": "cccccccccccccccccccccccccccccccccccccccc" }
            }
        });

        let decoded = decode_forgejo_webhook(
            &host_id,
            &tracker_id,
            "http://127.0.0.1:3000",
            "pull_request",
            "deliv-merge-1",
            1_766_000_000_000,
            &merged_pr_payload,
        )
        .unwrap();
        assert!(matches!(
            decoded,
            ForgejoWebhookDecoded::PullRequestClosed(ref c) if c.merged
        ));

        let routed_merge = decode_and_route_forgejo_webhook(
            &host_id,
            "http://127.0.0.1:3000",
            "pull_request",
            "deliv-merge-1",
            1_766_000_000_000,
            &merged_pr_payload,
            &projects,
            "operator",
            None,
        )
        .unwrap();
        match routed_merge {
            WebhookRouteDecision::Dispatch(d) => {
                assert_eq!(
                    d.workflow_id,
                    "workitem/v2/ticket/forgejo_local/forgejo_local/operator%2Fdemo/12"
                );
                assert_eq!(d.event_type, "pull_request");
                assert_eq!(d.action.as_deref(), Some("closed"));
            }
            other => panic!("expected closed Dispatch, got {other:?}"),
        }

        // Review submission on a factory-linked PR routes to the linked ticket workflow!
        let review_payload = json!({
            "action": "reviewed",
            "repository": {
                "name": "demo",
                "full_name": "operator/demo",
                "owner": { "login": "operator" }
            },
            "sender": { "login": "operator" },
            "review": {
                "id": 55,
                "type": "pull_request_review_approved",
                "content": "LGTM"
            },
            "pull_request": {
                "number": 9,
                "body": "<!-- tsf-workitem: issue/12 -->",
                "head": { "ref": "tsf/issue-12", "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
                "base": { "ref": "main", "sha": "cccccccccccccccccccccccccccccccccccccccc" }
            }
        });
        let routed_review = decode_and_route_forgejo_webhook(
            &host_id,
            "http://127.0.0.1:3000",
            "pull_request_approved",
            "deliv-rev-1",
            1_766_000_000_000,
            &review_payload,
            &projects,
            "operator",
            None,
        )
        .unwrap();
        match routed_review {
            WebhookRouteDecision::Dispatch(d) => {
                assert_eq!(
                    d.workflow_id,
                    "workitem/v2/ticket/forgejo_local/forgejo_local/operator%2Fdemo/12"
                );
                assert_eq!(d.event_type, "pull_request_review");
                assert_eq!(d.action.as_deref(), Some("submitted"));
                assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
                assert!(matches!(
                    d.detail,
                    RoutedWebhookDetail::PullRequestReview {
                        linked_issue: Some(12),
                        state: Some(ref s),
                        ..
                    } if s == "approved"
                ));
            }
            other => panic!("expected PullRequestReview Dispatch, got {other:?}"),
        }
    }

    #[test]
    fn hybrid_github_plus_forgejo_binding_routes_real_forgejo_ticket_webhook() {
        let projects = ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "hybrid-demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/demo"
role = "primary"
"#,
        )
        .unwrap();

        let bindings = vec![ForgejoTrackerProjectBinding {
            tracker_id: TicketTrackerId::new("forgejo_local").unwrap(),
            tracker_repository: "operator/tickets-only".into(),
            project_id: "hybrid-demo".into(),
        }];

        let real_forgejo_issue = json!({
            "action": "label_updated",
            "repository": {
                "name": "tickets-only",
                "full_name": "operator/tickets-only",
                "owner": { "login": "operator" }
            },
            "sender": { "login": "operator" },
            "issue": {
                "number": 7,
                "state": "open",
                "html_url": "http://127.0.0.1:3000/operator/tickets-only/issues/7",
                "body": "Hybrid ticket body",
                "labels": [{ "name": "tsf:ready" }]
            }
        });

        let routed = decode_and_route_forgejo_webhook_with_bindings(
            &GitHostId::new("forgejo_local").unwrap(),
            "http://127.0.0.1:3000",
            "issues",
            "deliv-hybrid-7",
            1_766_000_000_000,
            &real_forgejo_issue,
            &projects,
            &bindings,
            "operator",
            None,
        )
        .unwrap();

        match routed {
            WebhookRouteDecision::Dispatch(d) => {
                assert_eq!(
                    d.workflow_id,
                    "workitem/v2/ticket/github/forgejo_local/mikeacjones%2Fdemo/7"
                );
                assert_eq!(d.owner, "mikeacjones");
                assert_eq!(d.repo, "demo");
                assert_eq!(d.source_owner, "mikeacjones");
                assert_eq!(d.source_repo_name, "demo");
                assert_eq!(d.source_repo, "mikeacjones/demo");
                assert!(
                    !d.is_companion_source(),
                    "hybrid ticket dispatch must NOT be misclassified as companion_source"
                );
                assert!(matches!(
                    d.detail,
                    RoutedWebhookDetail::Issue {
                        issue_number: 7,
                        has_tsf_ready_label: true,
                        ..
                    }
                ));
            }
            other => panic!("expected hybrid Dispatch, got {other:?}"),
        }
    }

    #[test]
    fn process_forgejo_webhook_with_dedupe_short_circuits_replayed_delivery() {
        let dir = tempfile::TempDir::new().unwrap();
        let ledger = RunsLedger::open(dir.path().join("runs-ledger.db")).unwrap();
        let projects = sample_forgejo_projects();
        let host_id = GitHostId::new("forgejo_local").unwrap();
        let secret = b"dedupe-secret";
        let payload = json!({
            "action": "opened",
            "repository": {
                "name": "demo",
                "full_name": "operator/demo",
                "owner": { "login": "operator" }
            },
            "sender": { "login": "operator" },
            "issue": { "number": 3, "state": "open", "body": "Hi", "labels": [] }
        });
        let raw_body = serde_json::to_vec(&payload).unwrap();
        let sig = compute_forgejo_webhook_signature(secret, &raw_body);
        let mut headers = HeaderMap::new();
        headers.insert(FORGEJO_SIGNATURE_HEADER, HeaderValue::from_str(&sig).unwrap());
        headers.insert(FORGEJO_DELIVERY_HEADER, HeaderValue::from_static("uuid-replay-1"));
        headers.insert(FORGEJO_EVENT_HEADER, HeaderValue::from_static("issues"));

        let first = process_forgejo_webhook_with_dedupe(
            &ledger,
            secret,
            &headers,
            &raw_body,
            &host_id,
            "http://127.0.0.1:3000",
            1_766_000_000_000,
            &projects,
            &[],
            "operator",
            None,
        )
        .unwrap();
        assert!(matches!(
            first,
            ForgejoWebhookIngressOutcome::Routed {
                decision: WebhookRouteDecision::Dispatch(_),
                ..
            }
        ));

        // Exact replay MUST short-circuit as DuplicateDelivery before routing!
        let second = process_forgejo_webhook_with_dedupe(
            &ledger,
            secret,
            &headers,
            &raw_body,
            &host_id,
            "http://127.0.0.1:3000",
            1_766_000_000_100,
            &projects,
            &[],
            "operator",
            None,
        )
        .unwrap();
        assert_eq!(
            second,
            ForgejoWebhookIngressOutcome::DuplicateDelivery {
                delivery_id: "uuid-replay-1".into()
            }
        );
    }

    #[test]
    fn label_updated_populates_trigger_label_and_issue_comment_hashes_issue_body_and_hybrid_decouples_provider_ids()
    {
        use crate::github_webhook::decode_and_route_github_webhook;

        // 1. P2-3: Distinct `git_host` ("forgejo_webhook_host") and `tracker_id` ("forgejo_tickets")
        //    on a hybrid GitHub+Forgejo project route cleanly without requiring identical IDs.
        let projects = ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "hybrid-distinct"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_tickets"

[[projects.repos]]
git_host = "github"
owner = "mikeacjones"
name = "demo"
role = "primary"
"#,
        )
        .unwrap();

        let bindings = vec![ForgejoTrackerProjectBinding {
            tracker_id: TicketTrackerId::new("forgejo_tickets").unwrap(),
            tracker_repository: "operator/tickets-only".into(),
            project_id: "hybrid-distinct".into(),
        }];

        // P1-1: Forgejo `label_updated` with NO top-level `label.name` MUST populate `label: Some("tsf:ready")`.
        let label_updated = json!({
            "action": "label_updated",
            "repository": {
                "name": "tickets-only",
                "full_name": "operator/tickets-only",
                "owner": { "username": "operator" }
            },
            "sender": { "username": "operator" },
            "issue": {
                "number": 7,
                "state": "open",
                "body": "Original issue body",
                "labels": [{ "name": "tsf:ready" }]
            }
        });
        let routed = decode_and_route_forgejo_webhook_with_bindings(
            &GitHostId::new("forgejo_webhook_host").unwrap(),
            "http://127.0.0.1:3000",
            "issues",
            "deliv-label-updated-7",
            1_766_000_000_000,
            &label_updated,
            &projects,
            &bindings,
            "operator",
            None,
        )
        .unwrap();
        match routed {
            WebhookRouteDecision::Dispatch(d) => {
                assert_eq!(
                    d.workflow_id,
                    "workitem/v2/ticket/github/forgejo_tickets/mikeacjones%2Fdemo/7"
                );
                assert_eq!(d.action.as_deref(), Some("labeled"));
                assert!(matches!(
                    d.detail,
                    RoutedWebhookDetail::Issue {
                        issue_number: 7,
                        label: Some(ref lbl),
                        has_tsf_ready_label: true,
                        ..
                    } if lbl == "tsf:ready"
                ));
            }
            other => panic!("expected Dispatch, got {other:?}"),
        }

        // P2-4: `issue_comment` MUST pass `compute_issue_body_sha256(issue.body)`, NOT comment body!
        let comment_payload = json!({
            "action": "created",
            "repository": {
                "name": "tickets-only",
                "full_name": "operator/tickets-only",
                "owner": { "username": "operator" }
            },
            "sender": { "username": "operator" },
            "issue": {
                "number": 7,
                "state": "open",
                "body": "Original issue body",
                "labels": [{ "name": "tsf:ready" }]
            },
            "comment": {
                "id": 91,
                "body": "Here is my clarification reply",
                "user": { "username": "operator" }
            }
        });
        let comment_routed = decode_and_route_forgejo_webhook_with_bindings(
            &GitHostId::new("forgejo_webhook_host").unwrap(),
            "http://127.0.0.1:3000",
            "issue_comment",
            "deliv-comment-7",
            1_766_000_000_100,
            &comment_payload,
            &projects,
            &bindings,
            "operator",
            None,
        )
        .unwrap();
        match comment_routed {
            WebhookRouteDecision::Dispatch(d) => match d.detail {
                RoutedWebhookDetail::IssueComment {
                    issue_body_sha256,
                    comment_body,
                    ..
                } => {
                    assert_eq!(
                        issue_body_sha256.as_deref(),
                        Some(compute_issue_body_sha256("Original issue body").as_str())
                    );
                    assert_ne!(
                        issue_body_sha256.as_deref(),
                        Some(compute_issue_body_sha256("Here is my clarification reply").as_str())
                    );
                    assert_eq!(comment_body.as_deref(), Some("Here is my clarification reply"));
                }
                other => panic!("expected IssueComment, got {other:?}"),
            },
            other => panic!("expected Dispatch, got {other:?}"),
        }

        // P1-3: GitHub `issues.closed` on the hybrid project MUST be dropped so GitHub issue #7
        //       can NEVER collide with or terminate Forgejo ticket #7!
        let gh_issue_closed = json!({
            "action": "closed",
            "repository": {
                "name": "demo",
                "owner": { "login": "mikeacjones" }
            },
            "sender": { "login": "mikeacjones" },
            "issue": {
                "number": 7,
                "state": "closed",
                "state_reason": "completed",
                "body": "Unrelated GitHub issue #7",
                "labels": []
            }
        });
        let gh_dropped = decode_and_route_github_webhook(
            "issues",
            "gh-deliv-7",
            1_766_000_000_200,
            &gh_issue_closed,
            &projects,
            "mikeacjones",
            None,
        )
        .unwrap();
        assert!(
            matches!(
                gh_dropped,
                WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredAction { ref action, .. }
                } if action.contains("non_authoritative_ticket_tracker:forgejo_tickets")
            ),
            "GitHub issues.closed must be dropped on hybrid Forgejo tracker project, got {gh_dropped:?}"
        );

        // Linked GitHub PR on the same hybrid project STILL routes to the Forgejo ticket workflow!
        let gh_pr = json!({
            "action": "opened",
            "repository": {
                "name": "demo",
                "owner": { "login": "mikeacjones" }
            },
            "sender": { "login": "mikeacjones" },
            "pull_request": {
                "number": 42,
                "draft": false,
                "body": "Closes #7",
                "head": { "ref": "tsf/issue-7-fix", "sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
                "base": { "ref": "main", "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" }
            }
        });
        let gh_pr_routed = decode_and_route_github_webhook(
            "pull_request",
            "gh-deliv-pr-42",
            1_766_000_000_300,
            &gh_pr,
            &projects,
            "mikeacjones",
            None,
        )
        .unwrap();
        match gh_pr_routed {
            WebhookRouteDecision::Dispatch(d) => {
                assert_eq!(
                    d.workflow_id,
                    "workitem/v2/ticket/github/forgejo_tickets/mikeacjones%2Fdemo/7"
                );
            }
            other => panic!("linked GitHub PR must still route on hybrid project, got {other:?}"),
        }
    }
}
