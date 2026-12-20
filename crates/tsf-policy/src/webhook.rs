//! Pure, deterministic GitHub webhook routing and IP/CIDR ingress policy
//! (Spec §1.2, §1.4, §2.1, ADR-0004).
//!
//! Zero I/O, zero `HashMap`/`HashSet`, zero `SystemTime` — designed to run in
//! `< 0.5s` in `tsf-policy` tests and share canonical routing rules across both
//! `:7335` live webhook ingress and 3-minute `GET /app/hook/deliveries` replay.

use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::climb::{is_climb_branch_or_pr, parse_climb_label};
use crate::config::{ProjectEntry, ProjectRepoEntry, ProjectsConfig, RepoRole};
use crate::contract::parse_verification_contract;
use crate::evidence::normalize_discovery_paths;
use crate::identity::{TicketRef, WorkItemIdentity, format_workitem_workflow_id};
use crate::implement::{compute_issue_body_sha256, is_bot_status_comment};
use crate::public_release::{
    SemverReleaseTag, workitem_public_intake_workflow_id, workitem_release_workflow_id,
};
use crate::readiness::is_retro_branch_or_pr;
use crate::trigger::{NormalizedTrigger, ReviewDecisionKind, TicketChangeKind};
use crate::wayfinder::{
    WayfinderTicketMode, classify_wayfinder_issue_labels, classify_wayfinder_label,
};
use crate::workitem::{
    BlockerCloseReason, SlashCommand, SlashCommandParseError, WorkItemKind, parse_slash_command,
};

/// Canonical `workitem/<owner>/<repo>/issue/<n>` workflow ID format.
pub fn workitem_issue_workflow_id(owner: &str, repo: &str, issue_number: u64) -> String {
    format!("workitem/{owner}/{repo}/issue/{issue_number}")
}

/// Canonical `workitem/<owner>/<repo>/pr/<m>` workflow ID format.
pub fn workitem_pr_workflow_id(owner: &str, repo: &str, pr_number: u64) -> String {
    format!("workitem/{owner}/{repo}/pr/{pr_number}")
}

/// Errors returned when parsing IP/CIDR allowlist entries.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IpPolicyError {
    #[error("invalid CIDR '{input}': {reason}")]
    InvalidCidr { input: String, reason: String },
}

/// Parsed IPv4 or IPv6 CIDR range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CidrRange {
    V4 { network: u32, prefix_len: u8 },
    V6 { network: u128, prefix_len: u8 },
}

impl CidrRange {
    /// Parse a CIDR string (`"127.0.0.0/8"`, `"192.168.1.0/24"`, `"::1/128"`).
    pub fn parse(input: &str) -> Result<Self, IpPolicyError> {
        let trimmed = input.trim();
        let (addr_str, prefix_str) =
            trimmed
                .split_once('/')
                .ok_or_else(|| IpPolicyError::InvalidCidr {
                    input: input.to_string(),
                    reason: "expected '<ip>/<prefix_len>'".into(),
                })?;

        let ip = IpAddr::from_str(addr_str.trim()).map_err(|err| IpPolicyError::InvalidCidr {
            input: input.to_string(),
            reason: err.to_string(),
        })?;
        let prefix_len =
            prefix_str
                .trim()
                .parse::<u8>()
                .map_err(|err| IpPolicyError::InvalidCidr {
                    input: input.to_string(),
                    reason: err.to_string(),
                })?;

        match normalize_ip(ip) {
            IpAddr::V4(v4) => {
                if prefix_len > 32 {
                    return Err(IpPolicyError::InvalidCidr {
                        input: input.to_string(),
                        reason: format!("IPv4 prefix length {prefix_len} exceeds 32"),
                    });
                }
                let mask = ipv4_mask(prefix_len);
                Ok(Self::V4 {
                    network: u32::from(v4) & mask,
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                if prefix_len > 128 {
                    return Err(IpPolicyError::InvalidCidr {
                        input: input.to_string(),
                        reason: format!("IPv6 prefix length {prefix_len} exceeds 128"),
                    });
                }
                let mask = ipv6_mask(prefix_len);
                Ok(Self::V6 {
                    network: u128::from(v6) & mask,
                    prefix_len,
                })
            }
        }
    }

    /// Return `true` if `ip` (after normalizing IPv4-mapped IPv6) lies within this CIDR range.
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, normalize_ip(ip)) {
            (
                Self::V4 {
                    network,
                    prefix_len,
                },
                IpAddr::V4(v4),
            ) => (u32::from(v4) & ipv4_mask(prefix_len)) == network,
            (
                Self::V6 {
                    network,
                    prefix_len,
                },
                IpAddr::V6(v6),
            ) => (u128::from(v6) & ipv6_mask(prefix_len)) == network,
            _ => false,
        }
    }
}

/// Ordered collection of CIDR ranges governing `:7334` operator UI/health access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidrAllowlist {
    ranges: Vec<CidrRange>,
}

impl CidrAllowlist {
    /// Parse all configured CIDR strings into a reusable allowlist.
    pub fn from_strings(entries: &[String]) -> Result<Self, IpPolicyError> {
        let mut ranges = Vec::with_capacity(entries.len());
        for entry in entries {
            ranges.push(CidrRange::parse(entry)?);
        }
        Ok(Self { ranges })
    }

    /// Return `true` if `ip` matches any configured CIDR range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let normalized = normalize_ip(ip);
        self.ranges.iter().any(|range| range.contains(normalized))
    }

    /// Return parsed CIDR ranges.
    pub fn ranges(&self) -> &[CidrRange] {
        &self.ranges
    }
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:192.168.1.240`) to `IpAddr::V4`.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Check whether `peer_ip` matches one of `host.toml`'s exact `trusted_webhook_proxies`.
pub fn is_trusted_webhook_proxy(peer_ip: IpAddr, trusted_proxies: &[String]) -> bool {
    let normalized_peer = normalize_ip(peer_ip);
    trusted_proxies.iter().any(|entry| {
        IpAddr::from_str(entry.trim())
            .map(normalize_ip)
            .is_ok_and(|trusted| trusted == normalized_peer)
    })
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

/// Extract a factory-linked ticket number `<n>` from either a factory branch name
/// (`tsf/issue-<n>-<slug>` or `tsf/issue-<n>`) or an embedded PR description marker
/// (`<!-- tsf-workitem: issue/<n> -->`).
pub fn extract_factory_issue_number(
    branch_name: Option<&str>,
    pr_body: Option<&str>,
) -> Option<u64> {
    if let Some(branch) = branch_name
        && let Some(num) = parse_factory_branch_issue_number(branch)
    {
        return Some(num);
    }
    if let Some(body) = pr_body
        && let Some(num) = parse_body_workitem_marker(body)
    {
        return Some(num);
    }
    None
}

fn parse_factory_branch_issue_number(branch: &str) -> Option<u64> {
    let trimmed = branch.trim();
    let stripped = trimmed
        .strip_prefix("refs/heads/")
        .unwrap_or(trimmed)
        .strip_prefix("tsf/issue-")?;

    let digits_len = stripped
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if digits_len == 0 {
        return None;
    }

    let rest = &stripped[digits_len..];
    if !rest.is_empty() && !rest.starts_with('-') {
        return None;
    }

    let num = stripped[..digits_len].parse::<u64>().ok()?;
    (num > 0).then_some(num)
}

fn parse_body_workitem_marker(body: &str) -> Option<u64> {
    let mut cursor = body;
    while let Some(start) = cursor.find("<!--") {
        let after_open = &cursor[start + 4..];
        let Some(end) = after_open.find("-->") else {
            break;
        };
        let inner = after_open[..end].trim();
        if let Some(rest) = inner.strip_prefix("tsf-workitem:") {
            let token = rest.trim();
            if let Some(num_str) = token.strip_prefix("issue/") {
                let num_str = num_str.trim();
                if !num_str.is_empty()
                    && num_str.bytes().all(|b| b.is_ascii_digit())
                    && let Ok(num) = num_str.parse::<u64>()
                    && num > 0
                {
                    return Some(num);
                }
            }
        }
        cursor = &after_open[end + 3..];
    }
    None
}

/// Errors returned when a webhook payload is missing required structural fields.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WebhookRouteError {
    #[error("missing required field '{field}' in '{event_type}' webhook payload")]
    MissingField {
        event_type: String,
        field: &'static str,
    },
}

/// Reasons a valid GitHub webhook was intentionally dropped without dispatching a workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WebhookDropReason {
    UnenrolledOrPausedRepo,
    PassivePublicReleaseRepo,
    IgnoredStandaloneReviewComment,
    UnsupportedEvent { event_type: String },
    IgnoredAction { event_type: String, action: String },
    UnauthorizedSlashCommand { author: String },
    InvalidSlashCommand { message: String },
    UnroutableCheckEvent,
    IgnoredPushRef { git_ref: String },
}

/// Typed event detail extracted from a routed GitHub webhook payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RoutedWebhookDetail {
    Issue {
        issue_number: u64,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        has_tsf_ready_label: bool,
        #[serde(default)]
        has_tsf_explore_label: bool,
        #[serde(default)]
        has_tsf_intake_label: bool,
        #[serde(default)]
        has_tsf_decompose_label: bool,
        #[serde(default)]
        wayfinder_mode: Option<WayfinderTicketMode>,
        #[serde(default)]
        issue_body_sha256: Option<String>,
        #[serde(default)]
        contract_sha256: Option<String>,
        #[serde(default)]
        close_reason: Option<BlockerCloseReason>,
        #[serde(default)]
        climb_name: Option<String>,
    },
    PullRequest {
        pr_number: u64,
        linked_issue: Option<u64>,
        head_branch: Option<String>,
        head_sha: Option<String>,
        #[serde(default)]
        base_sha: Option<String>,
        #[serde(default)]
        is_draft: bool,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        has_tsf_review_label: bool,
        #[serde(default)]
        mergeable: Option<bool>,
    },
    PullRequestReview {
        pr_number: u64,
        review_id: u64,
        state: Option<String>,
        #[serde(default)]
        body: Option<String>,
        linked_issue: Option<u64>,
    },
    IssueComment {
        issue_number: u64,
        comment_id: Option<u64>,
        is_pr_comment: bool,
        linked_issue: Option<u64>,
        slash_command: Option<SlashCommand>,
        #[serde(default)]
        wayfinder_mode: Option<WayfinderTicketMode>,
        #[serde(default)]
        issue_body_sha256: Option<String>,
        #[serde(default)]
        contract_sha256: Option<String>,
        #[serde(default)]
        has_tsf_ready_label: bool,
        #[serde(default)]
        has_tsf_explore_label: bool,
        #[serde(default)]
        has_tsf_intake_label: bool,
        #[serde(default)]
        comment_body: Option<String>,
        #[serde(default)]
        is_bot_author: bool,
    },
    CheckRerequested {
        check_name: Option<String>,
        head_branch: Option<String>,
        head_sha: Option<String>,
        #[serde(default)]
        base_sha: Option<String>,
        pr_number: Option<u64>,
        linked_issue: Option<u64>,
    },
    PublicIssueIntake {
        public_issue_number: u64,
        title: String,
        body: String,
        author_login: String,
        #[serde(default)]
        latest_comment: Option<String>,
    },
    PublicReleaseTag {
        tag: String,
        #[serde(default)]
        target_sha: Option<String>,
    },
    PublicReleasePrClosed {
        tag: String,
        pr_number: u64,
        merged: bool,
        #[serde(default)]
        merge_commit_sha: Option<String>,
    },
}

/// Routed workflow dispatch directive produced by [`route_github_webhook`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutedWebhookDispatch {
    pub workflow_id: String,
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub source_owner: String,
    pub source_repo_name: String,
    pub source_repo: String,
    pub workitem_kind: WorkItemKind,
    pub event_type: String,
    pub action: Option<String>,
    pub sender: Option<String>,
    pub detail: RoutedWebhookDetail,
    pub payload_summary: String,
}

impl RoutedWebhookDispatch {
    /// Return `true` when this webhook originated on a `companion_working` repository
    /// rather than the Work item's owning (`primary`) repository.
    pub fn is_companion_source(&self) -> bool {
        !self.owner.eq_ignore_ascii_case(&self.source_owner)
            || !self.repo.eq_ignore_ascii_case(&self.source_repo_name)
    }
}

/// Base-branch push Trigger directive for Evidence blackboard path-staleness sweeping (`#42`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutedBaseBranchPush {
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub source_owner: String,
    pub source_repo_name: String,
    pub source_repo: String,
    pub branch: String,
    pub before_sha: Option<String>,
    pub after_sha: Option<String>,
    pub sender: Option<String>,
    pub modified_paths: Vec<String>,
}

/// Outcome of pure deterministic webhook routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum WebhookRouteDecision {
    AcknowledgePing {
        zen: Option<String>,
        hook_id: Option<u64>,
    },
    Drop {
        reason: WebhookDropReason,
    },
    Dispatch(Box<RoutedWebhookDispatch>),
    BaseBranchPush(Box<RoutedBaseBranchPush>),
}

/// Deterministically route a provider-agnostic [`NormalizedTrigger`] into a single serialized
/// `WorkItemWorkflow` (preserving legacy `workitem/<owner>/<repo>/{issue,pr}/<n>` IDs for default
/// `"github"` providers and emitting lossless `workitem/v2/...` IDs for non-default providers) or
/// a base-branch push event (ADR-0020, Spec §2.1, §2.5).
///
/// Inspects ZERO provider event strings or raw JSON paths.
pub fn route_normalized_trigger(
    trigger: &NormalizedTrigger,
    projects: &ProjectsConfig,
) -> WebhookRouteDecision {
    let target_repo = trigger.repository();
    let Some((project, enrolled_repo)) = projects.find_enrolled_repo_ref(target_repo) else {
        return WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnenrolledOrPausedRepo,
        };
    };

    if enrolled_repo.role == RepoRole::PublicRelease {
        return WebhookRouteDecision::Drop {
            reason: WebhookDropReason::PassivePublicReleaseRepo,
        };
    }

    let primary_entry = project.primary_repo().unwrap_or(enrolled_repo);
    let primary_repo_ref = primary_entry
        .to_repository_ref(None)
        .unwrap_or_else(|_| target_repo.clone());
    let (primary_owner, primary_name) = primary_entry
        .effective_owner_and_name()
        .map(|(o, n)| (o.to_string(), n.to_string()))
        .unwrap_or_else(|| (String::new(), primary_entry.canonical_repository()));
    let (source_owner, source_repo_name) = enrolled_repo
        .effective_owner_and_name()
        .map(|(o, n)| (o.to_string(), n.to_string()))
        .unwrap_or_else(|| (String::new(), enrolled_repo.canonical_repository()));
    let source_repo = enrolled_repo.canonical_repository();

    match trigger {
        NormalizedTrigger::TicketChanged {
            repository: _,
            ticket,
            change_kind,
            labels,
            comment_id,
            body_sha256,
            delivery,
        } => {
            let identity = WorkItemIdentity::Ticket {
                repository: primary_repo_ref,
                ticket: ticket.clone(),
            };
            let Ok(workflow_id) = format_workitem_workflow_id(&identity) else {
                return WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnroutableCheckEvent,
                };
            };
            let issue_number = ticket.ticket_id.parse::<u64>().unwrap_or(0);
            let labels_vec: Vec<String> = labels.iter().cloned().collect();
            let has_tsf_ready_label = labels.contains("tsf:ready");
            let has_tsf_explore_label = labels.contains("tsf:explore");
            let has_tsf_intake_label = labels.contains("tsf:intake");
            let has_tsf_decompose_label = labels.contains("tsf:decompose");
            let wayfinder_mode = classify_wayfinder_issue_labels(&labels_vec);
            let climb_name = labels.iter().find_map(|l| parse_climb_label(l));
            let workitem_kind = if wayfinder_mode.is_some() || has_tsf_decompose_label {
                WorkItemKind::Planning
            } else {
                WorkItemKind::Delivery
            };

            let (event_label, action_label, detail) = match change_kind {
                TicketChangeKind::Commented => {
                    let parsed_comment_id = comment_id
                        .as_deref()
                        .and_then(|id| id.parse::<u64>().ok());
                    let is_bot_author = delivery
                        .actor
                        .as_deref()
                        .is_some_and(|a| a.ends_with("[bot]"));
                    (
                        "ticket_commented",
                        "commented",
                        RoutedWebhookDetail::IssueComment {
                            issue_number,
                            comment_id: parsed_comment_id,
                            is_pr_comment: false,
                            linked_issue: Some(issue_number),
                            slash_command: None,
                            wayfinder_mode,
                            issue_body_sha256: body_sha256.clone(),
                            contract_sha256: None,
                            has_tsf_ready_label,
                            has_tsf_explore_label,
                            has_tsf_intake_label,
                            comment_body: None,
                            is_bot_author,
                        },
                    )
                }
                other => {
                    let action = match other {
                        TicketChangeKind::Opened => "opened",
                        TicketChangeKind::Edited => "edited",
                        TicketChangeKind::Labeled => "labeled",
                        TicketChangeKind::Unlabeled => "unlabeled",
                        TicketChangeKind::Closed => "closed",
                        TicketChangeKind::Reopened => "reopened",
                        TicketChangeKind::Assigned => "assigned",
                        TicketChangeKind::Other | TicketChangeKind::Commented => "other",
                    };
                    let close_reason =
                        (*other == TicketChangeKind::Closed).then_some(BlockerCloseReason::Completed);
                    (
                        "ticket_changed",
                        action,
                        RoutedWebhookDetail::Issue {
                            issue_number,
                            label: None,
                            has_tsf_ready_label,
                            has_tsf_explore_label,
                            has_tsf_intake_label,
                            has_tsf_decompose_label,
                            wayfinder_mode,
                            issue_body_sha256: body_sha256.clone(),
                            contract_sha256: None,
                            close_reason,
                            climb_name,
                        },
                    )
                }
            };
            let payload_summary = render_summary(&detail);

            WebhookRouteDecision::Dispatch(Box::new(RoutedWebhookDispatch {
                workflow_id,
                project_id: project.project_id.clone(),
                owner: primary_owner,
                repo: primary_name,
                source_owner,
                source_repo_name,
                source_repo,
                workitem_kind,
                event_type: event_label.into(),
                action: Some(action_label.into()),
                sender: delivery.actor.clone(),
                detail,
                payload_summary,
            }))
        }

        NormalizedTrigger::DependencyResolved {
            repository: _,
            ticket,
            resolved_dependency: _,
            delivery,
        } => {
            let identity = WorkItemIdentity::Ticket {
                repository: primary_repo_ref,
                ticket: ticket.clone(),
            };
            let Ok(workflow_id) = format_workitem_workflow_id(&identity) else {
                return WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnroutableCheckEvent,
                };
            };
            let issue_number = ticket.ticket_id.parse::<u64>().unwrap_or(0);
            let detail = RoutedWebhookDetail::Issue {
                issue_number,
                label: None,
                has_tsf_ready_label: false,
                has_tsf_explore_label: false,
                has_tsf_intake_label: false,
                has_tsf_decompose_label: false,
                wayfinder_mode: None,
                issue_body_sha256: None,
                contract_sha256: None,
                close_reason: Some(BlockerCloseReason::Completed),
                climb_name: None,
            };
            let payload_summary = render_summary(&detail);
            WebhookRouteDecision::Dispatch(Box::new(RoutedWebhookDispatch {
                workflow_id,
                project_id: project.project_id.clone(),
                owner: primary_owner,
                repo: primary_name,
                source_owner,
                source_repo_name,
                source_repo,
                workitem_kind: WorkItemKind::Delivery,
                event_type: "dependency_resolved".into(),
                action: Some("resolved".into()),
                sender: delivery.actor.clone(),
                detail,
                payload_summary,
            }))
        }

        NormalizedTrigger::PullRequestHeadChanged {
            pull_request,
            base_branch: _,
            head_branch,
            head_sha,
            base_sha,
            verification_target: _,
            is_draft,
            delivery,
        } => {
            let pr_number = pull_request.pull_request_id.parse::<u64>().unwrap_or(0);
            let linked_issue = extract_factory_issue_number(Some(head_branch), None);
            let (owner, repo, identity, workitem_kind) = match linked_issue {
                Some(issue_num) => {
                    let ticket = TicketRef {
                        tracker: project.effective_ticket_tracker_id(),
                        ticket_id: issue_num.to_string(),
                        display_key: format!("#{issue_num}"),
                        web_url: None,
                    };
                    (
                        primary_owner,
                        primary_name,
                        WorkItemIdentity::Ticket {
                            repository: primary_repo_ref,
                            ticket,
                        },
                        WorkItemKind::Delivery,
                    )
                }
                None => {
                    let kind = if is_retro_branch_or_pr(Some(head_branch), None)
                        || is_climb_branch_or_pr(Some(head_branch), None)
                    {
                        WorkItemKind::Delivery
                    } else {
                        WorkItemKind::PrReview
                    };
                    (
                        source_owner.clone(),
                        source_repo_name.clone(),
                        WorkItemIdentity::PullRequest {
                            pull_request: pull_request.clone(),
                        },
                        kind,
                    )
                }
            };
            let Ok(workflow_id) = format_workitem_workflow_id(&identity) else {
                return WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnroutableCheckEvent,
                };
            };
            let detail = RoutedWebhookDetail::PullRequest {
                pr_number,
                linked_issue,
                head_branch: Some(head_branch.clone()),
                head_sha: Some(head_sha.clone()),
                base_sha: base_sha.clone(),
                is_draft: *is_draft,
                label: None,
                has_tsf_review_label: false,
                mergeable: None,
            };
            let payload_summary = render_summary(&detail);
            WebhookRouteDecision::Dispatch(Box::new(RoutedWebhookDispatch {
                workflow_id,
                project_id: project.project_id.clone(),
                owner,
                repo,
                source_owner,
                source_repo_name,
                source_repo,
                workitem_kind,
                event_type: "pull_request_head_changed".into(),
                action: Some("synchronize".into()),
                sender: delivery.actor.clone(),
                detail,
                payload_summary,
            }))
        }

        NormalizedTrigger::ReviewSubmitted {
            pull_request,
            review_id,
            reviewer,
            decision,
            head_sha: _,
            body_sha256: _,
            delivery,
        } => {
            let pr_number = pull_request.pull_request_id.parse::<u64>().unwrap_or(0);
            let parsed_review_id = review_id.parse::<u64>().unwrap_or(0);
            let identity = WorkItemIdentity::PullRequest {
                pull_request: pull_request.clone(),
            };
            let Ok(workflow_id) = format_workitem_workflow_id(&identity) else {
                return WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnroutableCheckEvent,
                };
            };
            let state = match decision {
                ReviewDecisionKind::Approved => "approved",
                ReviewDecisionKind::ChangesRequested => "changes_requested",
                ReviewDecisionKind::Commented => "commented",
                ReviewDecisionKind::Dismissed => "dismissed",
            };
            let detail = RoutedWebhookDetail::PullRequestReview {
                pr_number,
                review_id: parsed_review_id,
                state: Some(state.into()),
                body: None,
                linked_issue: None,
            };
            let payload_summary = render_summary(&detail);
            WebhookRouteDecision::Dispatch(Box::new(RoutedWebhookDispatch {
                workflow_id,
                project_id: project.project_id.clone(),
                owner: source_owner.clone(),
                repo: source_repo_name.clone(),
                source_owner,
                source_repo_name,
                source_repo,
                workitem_kind: WorkItemKind::PrReview,
                event_type: "review_submitted".into(),
                action: Some("submitted".into()),
                sender: delivery.actor.clone().or_else(|| Some(reviewer.clone())),
                detail,
                payload_summary,
            }))
        }

        NormalizedTrigger::BrakeRerunRequested {
            repository: _,
            pull_request,
            ticket,
            head_sha,
            check_context,
            authority: _,
            delivery,
        } => {
            let (owner, repo, identity, workitem_kind, pr_number, linked_issue) =
                if let Some(t) = ticket {
                    let issue_num = t.ticket_id.parse::<u64>().ok();
                    let pr_num = pull_request
                        .as_ref()
                        .and_then(|p| p.pull_request_id.parse::<u64>().ok());
                    (
                        primary_owner,
                        primary_name,
                        WorkItemIdentity::Ticket {
                            repository: primary_repo_ref,
                            ticket: t.clone(),
                        },
                        WorkItemKind::Delivery,
                        pr_num,
                        issue_num,
                    )
                } else if let Some(pr) = pull_request {
                    let pr_num = pr.pull_request_id.parse::<u64>().ok();
                    (
                        source_owner.clone(),
                        source_repo_name.clone(),
                        WorkItemIdentity::PullRequest {
                            pull_request: pr.clone(),
                        },
                        WorkItemKind::PrReview,
                        pr_num,
                        None,
                    )
                } else {
                    return WebhookRouteDecision::Drop {
                        reason: WebhookDropReason::UnroutableCheckEvent,
                    };
                };
            let Ok(workflow_id) = format_workitem_workflow_id(&identity) else {
                return WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnroutableCheckEvent,
                };
            };
            let detail = RoutedWebhookDetail::CheckRerequested {
                check_name: Some(check_context.clone()),
                head_branch: None,
                head_sha: Some(head_sha.clone()),
                base_sha: None,
                pr_number,
                linked_issue,
            };
            let payload_summary = render_summary(&detail);
            WebhookRouteDecision::Dispatch(Box::new(RoutedWebhookDispatch {
                workflow_id,
                project_id: project.project_id.clone(),
                owner,
                repo,
                source_owner,
                source_repo_name,
                source_repo,
                workitem_kind,
                event_type: "brake_rerun_requested".into(),
                action: Some("rerequested".into()),
                sender: delivery.actor.clone(),
                detail,
                payload_summary,
            }))
        }

        NormalizedTrigger::BaseBranchAdvanced {
            repository: _,
            branch,
            before_sha,
            after_sha,
            delivery,
        } => WebhookRouteDecision::BaseBranchPush(Box::new(RoutedBaseBranchPush {
            project_id: project.project_id.clone(),
            owner: primary_owner,
            repo: primary_name,
            source_owner,
            source_repo_name,
            source_repo,
            branch: branch.clone(),
            before_sha: before_sha.clone(),
            after_sha: Some(after_sha.clone()),
            sender: delivery.actor.clone(),
            modified_paths: Vec::new(),
        })),
    }
}

/// Deterministically route a verified GitHub webhook event into a single serialized
/// `WorkItemWorkflow` (`workitem/<owner>/<primary>/issue/<n>` or `workitem/<owner>/<repo>/pr/<m>`),
/// a base-branch push staleness sweep (`BaseBranchPush`), acknowledging `ping` and quietly
/// dropping unenrolled/paused repositories and ignored events.
pub fn route_github_webhook(
    event_type: &str,
    payload: &Value,
    projects: &ProjectsConfig,
    operator_login: &str,
) -> Result<WebhookRouteDecision, WebhookRouteError> {
    route_github_webhook_with_base_branch_override(
        event_type,
        payload,
        projects,
        operator_login,
        None,
    )
}

/// Route a verified GitHub webhook event with an optional `.tsf.toml` `[git].base_branch` override.
pub fn route_github_webhook_with_base_branch_override(
    event_type: &str,
    payload: &Value,
    projects: &ProjectsConfig,
    operator_login: &str,
    base_branch_override: Option<&str>,
) -> Result<WebhookRouteDecision, WebhookRouteError> {
    if event_type == "ping" {
        return Ok(WebhookRouteDecision::AcknowledgePing {
            zen: str_at(payload, &["zen"]).map(str::to_string),
            hook_id: u64_at(payload, &["hook_id"]),
        });
    }

    if event_type == "pull_request_review_comment" {
        return Ok(WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredStandaloneReviewComment,
        });
    }

    if !matches!(
        event_type,
        "issues"
            | "pull_request"
            | "pull_request_review"
            | "issue_comment"
            | "check_run"
            | "check_suite"
            | "push"
            | "create"
    ) {
        return Ok(WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnsupportedEvent {
                event_type: event_type.into(),
            },
        });
    }

    let Some((repo_owner, repo_name)) = extract_repository(payload) else {
        return Err(WebhookRouteError::MissingField {
            event_type: event_type.to_string(),
            field: "repository.owner.login / repository.name",
        });
    };

    let Some((project, enrolled_repo)) = projects.find_enrolled_repo(repo_owner, repo_name) else {
        return Ok(WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnenrolledOrPausedRepo,
        });
    };

    let primary_repo = find_primary_repo(project);
    let source_owner = enrolled_repo.owner.clone();
    let source_repo_name = enrolled_repo.name.clone();
    let source_repo = format!("{source_owner}/{source_repo_name}");
    let sender = str_at(payload, &["sender", "login"]).map(str::to_string);
    let action = str_at(payload, &["action"]).map(str::to_string);

    if enrolled_repo.role == RepoRole::PublicRelease {
        return route_public_release_repo_webhook(
            event_type,
            payload,
            project,
            enrolled_repo,
            &primary_repo,
            operator_login,
        );
    }

    match event_type {
        "issues" => {
            let act = action.as_deref().unwrap_or("");
            if !matches!(
                act,
                "opened" | "reopened" | "labeled" | "unlabeled" | "edited" | "closed"
            ) {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredAction {
                        event_type: event_type.into(),
                        action: act.into(),
                    },
                });
            }
            if !matches!(act, "closed" | "reopened")
                && str_at(payload, &["issue", "state"])
                    .is_some_and(|s| s.eq_ignore_ascii_case("closed"))
            {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredAction {
                        event_type: event_type.into(),
                        action: format!("{act}:closed"),
                    },
                });
            }

            let issue_number =
                u64_at(payload, &["issue", "number"]).ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.into(),
                    field: "issue.number",
                })?;

            let label = str_at(payload, &["label", "name"]).map(str::to_string);
            let issue_has_label = |target: &str| {
                payload
                    .get("issue")
                    .and_then(|i| i.get("labels"))
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter().any(|l| {
                            l.get("name")
                                .and_then(Value::as_str)
                                .is_some_and(|name| name == target)
                        })
                    })
            };
            let has_tsf_ready_label = issue_has_label("tsf:ready")
                || (act == "labeled" && label.as_deref() == Some("tsf:ready"));
            let has_tsf_explore_label = issue_has_label("tsf:explore")
                || (act == "labeled" && label.as_deref() == Some("tsf:explore"));
            let has_tsf_intake_label = issue_has_label("tsf:intake")
                || (act == "labeled" && label.as_deref() == Some("tsf:intake"));
            let has_tsf_decompose_label = issue_has_label("tsf:decompose")
                || (act == "labeled" && label.as_deref() == Some("tsf:decompose"));
            let climb_name = label
                .as_deref()
                .and_then(parse_climb_label)
                .filter(|_| act == "labeled")
                .or_else(|| {
                    if matches!(act, "opened" | "reopened") {
                        payload
                            .get("issue")
                            .and_then(|i| i.get("labels"))
                            .and_then(Value::as_array)
                            .and_then(|arr| {
                                arr.iter().find_map(|l| {
                                    l.get("name").and_then(Value::as_str).and_then(parse_climb_label)
                                })
                            })
                    } else {
                        None
                    }
                });
            let issue_labels_vec: Vec<String> = payload
                .get("issue")
                .and_then(|i| i.get("labels"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|l| l.get("name").and_then(Value::as_str))
                        .filter(|name| {
                            !(act == "unlabeled"
                                && label
                                    .as_deref()
                                    .is_some_and(|removed| removed.eq_ignore_ascii_case(name)))
                        })
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            let wayfinder_mode = if act == "labeled" {
                label
                    .as_deref()
                    .and_then(classify_wayfinder_label)
                    .or_else(|| classify_wayfinder_issue_labels(&issue_labels_vec))
            } else {
                classify_wayfinder_issue_labels(&issue_labels_vec)
            };
            let raw_issue_body = payload
                .get("issue")
                .and_then(|i| i.get("body"))
                .and_then(Value::as_str);
            let issue_body_sha256 = raw_issue_body.map(compute_issue_body_sha256);
            let contract_sha256 = raw_issue_body
                .and_then(|b| parse_verification_contract(b).ok().flatten())
                .map(|p| p.contract_sha256);

            let close_reason = (act == "closed").then(|| {
                match str_at(payload, &["issue", "state_reason"]) {
                    Some(r) if r.eq_ignore_ascii_case("not_planned") => {
                        BlockerCloseReason::NotPlanned
                    }
                    Some(r) if r.eq_ignore_ascii_case("duplicate") => {
                        BlockerCloseReason::Duplicate
                    }
                    _ => BlockerCloseReason::Completed,
                }
            });

            let detail = RoutedWebhookDetail::Issue {
                issue_number,
                label,
                has_tsf_ready_label,
                has_tsf_explore_label,
                has_tsf_intake_label,
                has_tsf_decompose_label,
                wayfinder_mode,
                issue_body_sha256,
                contract_sha256,
                close_reason,
                climb_name,
            };
            let workflow_id =
                workitem_issue_workflow_id(&primary_repo.0, &primary_repo.1, issue_number);
            let payload_summary = render_summary(&detail);

            let workitem_kind = if wayfinder_mode.is_some() || has_tsf_decompose_label {
                WorkItemKind::Planning
            } else {
                WorkItemKind::Delivery
            };

            Ok(WebhookRouteDecision::Dispatch(Box::new(RoutedWebhookDispatch {
                workflow_id,
                project_id: project.project_id.clone(),
                owner: primary_repo.0,
                repo: primary_repo.1,
                source_owner,
                source_repo_name,
                source_repo,
                workitem_kind,
                event_type: event_type.into(),
                action,
                sender,
                detail,
                payload_summary,
            })))
        }

        "pull_request" => {
            let act = action.as_deref().unwrap_or("");
            if !matches!(
                act,
                "opened"
                    | "reopened"
                    | "synchronize"
                    | "ready_for_review"
                    | "converted_to_draft"
                    | "labeled"
                    | "unlabeled"
                    | "edited"
                    | "closed"
            ) {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredAction {
                        event_type: event_type.into(),
                        action: act.into(),
                    },
                });
            }

            let pr_number = u64_at(payload, &["pull_request", "number"]).ok_or(
                WebhookRouteError::MissingField {
                    event_type: event_type.into(),
                    field: "pull_request.number",
                },
            )?;
            let head_branch = str_at(payload, &["pull_request", "head", "ref"]).map(str::to_string);
            let head_sha = str_at(payload, &["pull_request", "head", "sha"]).map(str::to_string);
            let base_sha = str_at(payload, &["pull_request", "base", "sha"]).map(str::to_string);
            let is_draft = payload
                .get("pull_request")
                .and_then(|p| p.get("draft"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let label = str_at(payload, &["label", "name"]).map(str::to_string);
            let has_tsf_review_label = label.as_deref() == Some("tsf:review")
                || payload
                    .get("pull_request")
                    .and_then(|p| p.get("labels"))
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter()
                            .filter_map(|item| item.get("name").and_then(Value::as_str))
                            .any(|name| name == "tsf:review")
                    });
            let mergeable = payload
                .get("pull_request")
                .and_then(|p| p.get("mergeable"))
                .and_then(Value::as_bool);
            let pr_body = str_at(payload, &["pull_request", "body"]);
            let linked_issue = extract_factory_issue_number(head_branch.as_deref(), pr_body);

            let (owner, repo, workflow_id, workitem_kind) = match linked_issue {
                Some(issue_num) => {
                    let wf_id =
                        workitem_issue_workflow_id(&primary_repo.0, &primary_repo.1, issue_num);
                    (
                        primary_repo.0,
                        primary_repo.1,
                        wf_id,
                        WorkItemKind::Delivery,
                    )
                }
                None => {
                    let wf_id = workitem_pr_workflow_id(
                        &enrolled_repo.owner,
                        &enrolled_repo.name,
                        pr_number,
                    );
                    let kind = if is_retro_branch_or_pr(head_branch.as_deref(), pr_body)
                        || is_climb_branch_or_pr(head_branch.as_deref(), pr_body)
                    {
                        WorkItemKind::Delivery
                    } else {
                        WorkItemKind::PrReview
                    };
                    (
                        enrolled_repo.owner.clone(),
                        enrolled_repo.name.clone(),
                        wf_id,
                        kind,
                    )
                }
            };

            let detail = RoutedWebhookDetail::PullRequest {
                pr_number,
                linked_issue,
                head_branch,
                head_sha,
                base_sha,
                is_draft,
                label,
                has_tsf_review_label,
                mergeable,
            };
            let payload_summary = render_summary(&detail);

            Ok(WebhookRouteDecision::Dispatch(Box::new(RoutedWebhookDispatch {
                workflow_id,
                project_id: project.project_id.clone(),
                owner,
                repo,
                source_owner,
                source_repo_name,
                source_repo,
                workitem_kind,
                event_type: event_type.into(),
                action,
                sender,
                detail,
                payload_summary,
            })))
        }

        "pull_request_review" => {
            let act = action.as_deref().unwrap_or("");
            if act != "submitted" {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredAction {
                        event_type: event_type.into(),
                        action: act.into(),
                    },
                });
            }

            let pr_number = u64_at(payload, &["pull_request", "number"]).ok_or(
                WebhookRouteError::MissingField {
                    event_type: event_type.into(),
                    field: "pull_request.number",
                },
            )?;
            let review_id =
                u64_at(payload, &["review", "id"]).ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.into(),
                    field: "review.id",
                })?;
            let state = str_at(payload, &["review", "state"]).map(str::to_string);
            let body = str_at(payload, &["review", "body"]).map(str::to_string);
            let head_branch = str_at(payload, &["pull_request", "head", "ref"]);
            let pr_body = str_at(payload, &["pull_request", "body"]);
            let linked_issue = extract_factory_issue_number(head_branch, pr_body);

            let (owner, repo, workflow_id, workitem_kind) = match linked_issue {
                Some(issue_num) => {
                    let wf_id =
                        workitem_issue_workflow_id(&primary_repo.0, &primary_repo.1, issue_num);
                    (
                        primary_repo.0,
                        primary_repo.1,
                        wf_id,
                        WorkItemKind::Delivery,
                    )
                }
                None => {
                    let wf_id = workitem_pr_workflow_id(
                        &enrolled_repo.owner,
                        &enrolled_repo.name,
                        pr_number,
                    );
                    let kind = if is_retro_branch_or_pr(head_branch, pr_body) {
                        WorkItemKind::Delivery
                    } else {
                        WorkItemKind::PrReview
                    };
                    (
                        enrolled_repo.owner.clone(),
                        enrolled_repo.name.clone(),
                        wf_id,
                        kind,
                    )
                }
            };

            let detail = RoutedWebhookDetail::PullRequestReview {
                pr_number,
                review_id,
                state,
                body,
                linked_issue,
            };
            let payload_summary = render_summary(&detail);

            Ok(WebhookRouteDecision::Dispatch(Box::new(RoutedWebhookDispatch {
                workflow_id,
                project_id: project.project_id.clone(),
                owner,
                repo,
                source_owner,
                source_repo_name,
                source_repo,
                workitem_kind,
                event_type: event_type.into(),
                action,
                sender,
                detail,
                payload_summary,
            })))
        }

        "issue_comment" => {
            let act = action.as_deref().unwrap_or("");
            if !matches!(act, "created" | "edited") {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredAction {
                        event_type: event_type.into(),
                        action: act.into(),
                    },
                });
            }
            if str_at(payload, &["issue", "state"])
                .is_some_and(|s| s.eq_ignore_ascii_case("closed"))
            {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredAction {
                        event_type: event_type.into(),
                        action: format!("{act}:closed"),
                    },
                });
            }

            let issue_number =
                u64_at(payload, &["issue", "number"]).ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.into(),
                    field: "issue.number",
                })?;
            let comment_body =
                str_at(payload, &["comment", "body"]).ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.into(),
                    field: "comment.body",
                })?;
            let comment_id = u64_at(payload, &["comment", "id"]);
            // On `edited`, `sender.login` is the actor who edited the comment (e.g. operator
            // editing a bot-stamped VerificationContract comment), whereas on `created`
            // `comment.user.login` is the author.
            let effective_actor = if act == "edited" {
                sender
                    .as_deref()
                    .or_else(|| str_at(payload, &["comment", "user", "login"]))
                    .unwrap_or("")
            } else {
                str_at(payload, &["comment", "user", "login"])
                    .or(sender.as_deref())
                    .unwrap_or("")
            };

            // Only route `issue_comment.edited` when edited by the authorized operator (never bot
            // pinned-status comment updates!).
            if act == "edited"
                && (operator_login.is_empty()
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
                        if !effective_actor.eq_ignore_ascii_case(operator_login) {
                            return Ok(WebhookRouteDecision::Drop {
                                reason: WebhookDropReason::UnauthorizedSlashCommand {
                                    author: effective_actor.to_string(),
                                },
                            });
                        }
                        Some(cmd)
                    }
                    Err(SlashCommandParseError::NotACommand) => None,
                    Err(err) => {
                        if !effective_actor.eq_ignore_ascii_case(operator_login) {
                            return Ok(WebhookRouteDecision::Drop {
                                reason: WebhookDropReason::UnauthorizedSlashCommand {
                                    author: effective_actor.to_string(),
                                },
                            });
                        }
                        return Ok(WebhookRouteDecision::Drop {
                            reason: WebhookDropReason::InvalidSlashCommand {
                                message: err.to_string(),
                            },
                        });
                    }
                }
            } else {
                None
            };

            let is_pr_comment = payload
                .get("issue")
                .and_then(|i| i.get("pull_request"))
                .is_some_and(|v| !v.is_null());

            let pr_head_ref = str_at(payload, &["issue", "pull_request", "head", "ref"]);
            let issue_body = str_at(payload, &["issue", "body"]);

            let (linked_issue, owner, repo, workflow_id, workitem_kind) = if is_pr_comment {
                let linked = extract_factory_issue_number(pr_head_ref, issue_body);
                match linked {
                    Some(ticket_num) => {
                        let wf_id = workitem_issue_workflow_id(
                            &primary_repo.0,
                            &primary_repo.1,
                            ticket_num,
                        );
                        (
                            Some(ticket_num),
                            primary_repo.0,
                            primary_repo.1,
                            wf_id,
                            WorkItemKind::Delivery,
                        )
                    }
                    None => {
                        let wf_id = workitem_pr_workflow_id(
                            &enrolled_repo.owner,
                            &enrolled_repo.name,
                            issue_number,
                        );
                        let kind = if is_retro_branch_or_pr(pr_head_ref, issue_body)
                            || is_climb_branch_or_pr(pr_head_ref, issue_body)
                        {
                            WorkItemKind::Delivery
                        } else {
                            WorkItemKind::PrReview
                        };
                        (
                            None,
                            enrolled_repo.owner.clone(),
                            enrolled_repo.name.clone(),
                            wf_id,
                            kind,
                        )
                    }
                }
            } else {
                let wf_id =
                    workitem_issue_workflow_id(&primary_repo.0, &primary_repo.1, issue_number);
                let issue_labels_vec: Vec<String> = payload
                    .get("issue")
                    .and_then(|i| i.get("labels"))
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|l| l.get("name").and_then(Value::as_str))
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let is_planning_comment = classify_wayfinder_issue_labels(&issue_labels_vec)
                    .is_some()
                    || issue_labels_vec.iter().any(|l| l == "tsf:decompose")
                    || matches!(
                        slash_command,
                        Some(SlashCommand::Decompose | SlashCommand::ApprovePlan)
                    );
                let kind = if is_planning_comment {
                    WorkItemKind::Planning
                } else {
                    WorkItemKind::Delivery
                };
                (
                    Some(issue_number),
                    primary_repo.0,
                    primary_repo.1,
                    wf_id,
                    kind,
                )
            };

            let issue_has_label = |target: &str| {
                payload
                    .get("issue")
                    .and_then(|i| i.get("labels"))
                    .and_then(Value::as_array)
                    .is_some_and(|arr| {
                        arr.iter().any(|l| {
                            l.get("name")
                                .and_then(Value::as_str)
                                .is_some_and(|name| name == target)
                        })
                    })
            };
            let has_tsf_ready_label = issue_has_label("tsf:ready");
            let has_tsf_explore_label = issue_has_label("tsf:explore");
            let has_tsf_intake_label = issue_has_label("tsf:intake");
            let issue_body_sha256 = issue_body.map(compute_issue_body_sha256);
            let is_bot_author = if act == "edited" {
                effective_actor.ends_with("[bot]")
            } else {
                effective_actor.ends_with("[bot]")
                    || str_at(payload, &["comment", "user", "type"])
                        .is_some_and(|t| t.eq_ignore_ascii_case("Bot"))
            };
            let trusted_for_contract = is_bot_author
                || (!operator_login.is_empty()
                    && effective_actor.eq_ignore_ascii_case(operator_login));
            let contract_sha256 = if trusted_for_contract && !is_bot_status_comment(comment_body) {
                parse_verification_contract(comment_body)
                    .ok()
                    .flatten()
                    .map(|p| p.contract_sha256)
            } else {
                None
            };
            let wayfinder_mode = if is_pr_comment {
                None
            } else {
                let comment_issue_labels: Vec<String> = payload
                    .get("issue")
                    .and_then(|i| i.get("labels"))
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|l| l.get("name").and_then(Value::as_str).map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                classify_wayfinder_issue_labels(&comment_issue_labels)
            };

            let detail = RoutedWebhookDetail::IssueComment {
                issue_number,
                comment_id,
                is_pr_comment,
                linked_issue,
                slash_command,
                wayfinder_mode,
                issue_body_sha256,
                contract_sha256,
                has_tsf_ready_label,
                has_tsf_explore_label,
                has_tsf_intake_label,
                comment_body: Some(comment_body.to_string()),
                is_bot_author,
            };
            let payload_summary = render_summary(&detail);

            Ok(WebhookRouteDecision::Dispatch(Box::new(RoutedWebhookDispatch {
                workflow_id,
                project_id: project.project_id.clone(),
                owner,
                repo,
                source_owner,
                source_repo_name,
                source_repo,
                workitem_kind,
                event_type: event_type.into(),
                action,
                sender: if effective_actor.is_empty() {
                    sender
                } else {
                    Some(effective_actor.to_string())
                },
                detail,
                payload_summary,
            })))
        }

        "check_run" | "check_suite" => {
            let act = action.as_deref().unwrap_or("");
            if act != "rerequested" {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredAction {
                        event_type: event_type.into(),
                        action: act.into(),
                    },
                });
            }

            let (check_name, head_branch, head_sha, base_sha, pr_number, pr_head_ref) =
                if event_type == "check_run" {
                    let name = str_at(payload, &["check_run", "name"]).map(str::to_string);
                    let branch = str_at(payload, &["check_run", "check_suite", "head_branch"])
                        .map(str::to_string);
                    let sha = str_at(payload, &["check_run", "head_sha"]).map(str::to_string);
                    let first_pr = payload
                        .get("check_run")
                        .and_then(|c| c.get("pull_requests"))
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first());
                    let pr_num = first_pr.and_then(|p| p.get("number")).and_then(Value::as_u64);
                    let pr_ref = first_pr
                        .and_then(|p| p.get("head"))
                        .and_then(|h| h.get("ref"))
                        .and_then(Value::as_str);
                    let b_sha = first_pr
                        .and_then(|p| p.get("base"))
                        .and_then(|b| b.get("sha"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    (name, branch, sha, b_sha, pr_num, pr_ref)
                } else {
                    let branch =
                        str_at(payload, &["check_suite", "head_branch"]).map(str::to_string);
                    let sha = str_at(payload, &["check_suite", "head_sha"]).map(str::to_string);
                    let first_pr = payload
                        .get("check_suite")
                        .and_then(|c| c.get("pull_requests"))
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first());
                    let pr_num = first_pr.and_then(|p| p.get("number")).and_then(Value::as_u64);
                    let pr_ref = first_pr
                        .and_then(|p| p.get("head"))
                        .and_then(|h| h.get("ref"))
                        .and_then(Value::as_str);
                    let b_sha = first_pr
                        .and_then(|p| p.get("base"))
                        .and_then(|b| b.get("sha"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    (None, branch, sha, b_sha, pr_num, pr_ref)
                };

            let linked_issue = extract_factory_issue_number(head_branch.as_deref(), None)
                .or_else(|| extract_factory_issue_number(pr_head_ref, None));

            let (owner, repo, workflow_id, workitem_kind) = if let Some(issue_num) = linked_issue {
                let wf_id =
                    workitem_issue_workflow_id(&primary_repo.0, &primary_repo.1, issue_num);
                (
                    primary_repo.0,
                    primary_repo.1,
                    wf_id,
                    WorkItemKind::Delivery,
                )
            } else if let Some(pr_num) = pr_number {
                let wf_id =
                    workitem_pr_workflow_id(&enrolled_repo.owner, &enrolled_repo.name, pr_num);
                let kind = if is_retro_branch_or_pr(head_branch.as_deref().or(pr_head_ref), None)
                    || is_climb_branch_or_pr(head_branch.as_deref().or(pr_head_ref), None)
                {
                    WorkItemKind::Delivery
                } else {
                    WorkItemKind::PrReview
                };
                (
                    enrolled_repo.owner.clone(),
                    enrolled_repo.name.clone(),
                    wf_id,
                    kind,
                )
            } else {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnroutableCheckEvent,
                });
            };

            let detail = RoutedWebhookDetail::CheckRerequested {
                check_name,
                head_branch,
                head_sha,
                base_sha,
                pr_number,
                linked_issue,
            };
            let payload_summary = render_summary(&detail);

            Ok(WebhookRouteDecision::Dispatch(Box::new(RoutedWebhookDispatch {
                workflow_id,
                project_id: project.project_id.clone(),
                owner,
                repo,
                source_owner,
                source_repo_name,
                source_repo,
                workitem_kind,
                event_type: event_type.into(),
                action,
                sender,
                detail,
                payload_summary,
            })))
        }

        "create" => route_primary_tag_webhook(
            event_type,
            payload,
            project,
            enrolled_repo,
            &primary_repo,
            source_owner,
            source_repo_name,
            source_repo,
            sender,
            action,
        ),

        "push" => {
            let git_ref = str_at(payload, &["ref"]).ok_or(WebhookRouteError::MissingField {
                event_type: event_type.into(),
                field: "ref",
            })?;
            let deleted = payload
                .get("deleted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if deleted {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredPushRef {
                        git_ref: git_ref.to_string(),
                    },
                });
            }
            if git_ref.starts_with("refs/tags/") {
                if enrolled_repo.role == RepoRole::Primary
                    && project.public_release_repo().is_some()
                    && let Some(release_tag) = SemverReleaseTag::parse(git_ref)
                {
                    let target_sha = str_at(payload, &["after"])
                        .filter(|s| *s != "0000000000000000000000000000000000000000")
                        .map(str::to_string);
                    let workflow_id =
                        workitem_release_workflow_id(&primary_repo.0, &primary_repo.1, &release_tag);
                    let detail = RoutedWebhookDetail::PublicReleaseTag {
                        tag: release_tag.tag().to_string(),
                        target_sha,
                    };
                    let payload_summary = render_summary(&detail);
                    return Ok(WebhookRouteDecision::Dispatch(Box::new(
                        RoutedWebhookDispatch {
                            workflow_id,
                            project_id: project.project_id.clone(),
                            owner: primary_repo.0,
                            repo: primary_repo.1,
                            source_owner,
                            source_repo_name,
                            source_repo,
                            workitem_kind: WorkItemKind::PublicRelease,
                            event_type: event_type.into(),
                            action,
                            sender,
                            detail,
                            payload_summary,
                        },
                    )));
                }
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredPushRef {
                        git_ref: git_ref.to_string(),
                    },
                });
            }
            let Some(pushed_branch) = git_ref.strip_prefix("refs/heads/") else {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredPushRef {
                        git_ref: git_ref.to_string(),
                    },
                });
            };

            let expected_base = base_branch_override
                .map(str::trim)
                .filter(|b| !b.is_empty())
                .or_else(|| str_at(payload, &["repository", "default_branch"]))
                .unwrap_or("main");
            if pushed_branch != expected_base {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::IgnoredPushRef {
                        git_ref: git_ref.to_string(),
                    },
                });
            }

            let modified_paths = extract_push_modified_paths(payload);
            let before_sha = str_at(payload, &["before"]).map(str::to_string);
            let after_sha = str_at(payload, &["after"]).map(str::to_string);

            Ok(WebhookRouteDecision::BaseBranchPush(Box::new(
                RoutedBaseBranchPush {
                    project_id: project.project_id.clone(),
                    owner: primary_repo.0,
                    repo: primary_repo.1,
                    source_owner,
                    source_repo_name,
                    source_repo,
                    branch: pushed_branch.to_string(),
                    before_sha,
                    after_sha,
                    sender,
                    modified_paths,
                },
            )))
        }

        _ => Ok(WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnsupportedEvent {
                event_type: event_type.into(),
            },
        }),
    }
}

fn route_public_release_repo_webhook(
    event_type: &str,
    payload: &Value,
    project: &ProjectEntry,
    enrolled_repo: &ProjectRepoEntry,
    primary_repo: &(String, String),
    operator_login: &str,
) -> Result<WebhookRouteDecision, WebhookRouteError> {
    let source_owner = enrolled_repo.owner.clone();
    let source_repo_name = enrolled_repo.name.clone();
    let source_repo = format!("{source_owner}/{source_repo_name}");
    let sender = str_at(payload, &["sender", "login"]).map(str::to_string);
    let action = str_at(payload, &["action"]).map(str::to_string);

    // 1. Step 2 wakeup on `Release X.Y.Z` PR merge/close on `public_release` (same-repo PR only,
    //    never fork PRs opened by external users).
    if event_type == "pull_request" && action.as_deref() == Some("closed") {
        let head_branch = str_at(payload, &["pull_request", "head", "ref"]);
        let pr_title = str_at(payload, &["pull_request", "title"]);
        if let Some(release_tag) =
            SemverReleaseTag::from_release_branch_or_title(head_branch, pr_title)
        {
            let head_repo_matches = match str_at(
                payload,
                &["pull_request", "head", "repo", "full_name"],
            ) {
                Some(full) => full.eq_ignore_ascii_case(&source_repo),
                None => match (
                    str_at(payload, &["pull_request", "head", "repo", "owner", "login"]),
                    str_at(payload, &["pull_request", "head", "repo", "name"]),
                ) {
                    (Some(ho), Some(hn)) => {
                        ho.eq_ignore_ascii_case(&source_owner)
                            && hn.eq_ignore_ascii_case(&source_repo_name)
                    }
                    _ => true,
                },
            };
            let merged = payload
                .get("pull_request")
                .and_then(|p| p.get("merged"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let pr_author = str_at(payload, &["pull_request", "user", "login"]);
            let authorized_close = merged
                || sender
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(operator_login))
                || pr_author.is_some_and(|a| a.eq_ignore_ascii_case(operator_login));

            if head_repo_matches && authorized_close {
                let pr_number = u64_at(payload, &["pull_request", "number"]).ok_or(
                    WebhookRouteError::MissingField {
                        event_type: event_type.into(),
                        field: "pull_request.number",
                    },
                )?;
                let merge_commit_sha = str_at(payload, &["pull_request", "merge_commit_sha"])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let workflow_id =
                    workitem_release_workflow_id(&primary_repo.0, &primary_repo.1, &release_tag);
                let detail = RoutedWebhookDetail::PublicReleasePrClosed {
                    tag: release_tag.tag().to_string(),
                    pr_number,
                    merged,
                    merge_commit_sha,
                };
                let payload_summary = render_summary(&detail);
                return Ok(WebhookRouteDecision::Dispatch(Box::new(
                    RoutedWebhookDispatch {
                        workflow_id,
                        project_id: project.project_id.clone(),
                        owner: primary_repo.0.clone(),
                        repo: primary_repo.1.clone(),
                        source_owner,
                        source_repo_name,
                        source_repo,
                        workitem_kind: WorkItemKind::PublicRelease,
                        event_type: event_type.into(),
                        action,
                        sender,
                        detail,
                        payload_summary,
                    },
                )));
            }
        }
    }

    // 2. Inbound fenced `<untrusted_public_issue>` mirroring into `primary` `tsf:intake`
    //    ONLY when `ingest_public_issues = true` (zero slash commands, zero PR triggers).
    let ingest_enabled = project
        .public_sanitization
        .as_ref()
        .is_some_and(|s| s.ingest_public_issues);
    if !ingest_enabled {
        return Ok(WebhookRouteDecision::Drop {
            reason: WebhookDropReason::PassivePublicReleaseRepo,
        });
    }

    match event_type {
        "issues" if matches!(action.as_deref(), Some("opened" | "edited" | "reopened")) => {
            let public_issue_number =
                u64_at(payload, &["issue", "number"]).ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.into(),
                    field: "issue.number",
                })?;
            let title = str_at(payload, &["issue", "title"])
                .unwrap_or("")
                .to_string();
            let body = str_at(payload, &["issue", "body"])
                .unwrap_or("")
                .to_string();
            let author_login = str_at(payload, &["issue", "user", "login"])
                .or(sender.as_deref())
                .unwrap_or("unknown")
                .to_string();
            let workflow_id = workitem_public_intake_workflow_id(
                &primary_repo.0,
                &primary_repo.1,
                &source_owner,
                &source_repo_name,
                public_issue_number,
            );
            let detail = RoutedWebhookDetail::PublicIssueIntake {
                public_issue_number,
                title,
                body,
                author_login,
                latest_comment: None,
            };
            let payload_summary = render_summary(&detail);
            Ok(WebhookRouteDecision::Dispatch(Box::new(
                RoutedWebhookDispatch {
                    workflow_id,
                    project_id: project.project_id.clone(),
                    owner: primary_repo.0.clone(),
                    repo: primary_repo.1.clone(),
                    source_owner,
                    source_repo_name,
                    source_repo,
                    workitem_kind: WorkItemKind::PublicRelease,
                    event_type: event_type.into(),
                    action,
                    sender,
                    detail,
                    payload_summary,
                },
            )))
        }
        "issue_comment" if action.as_deref() == Some("created") => {
            let is_pr_comment = payload
                .get("issue")
                .and_then(|i| i.get("pull_request"))
                .is_some_and(|v| !v.is_null());
            if is_pr_comment {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::PassivePublicReleaseRepo,
                });
            }
            let comment_body =
                str_at(payload, &["comment", "body"]).ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.into(),
                    field: "comment.body",
                })?;
            // Never execute or acknowledge `/tsf` slash commands on a `public_release` repo.
            if !matches!(
                parse_slash_command(comment_body),
                Err(SlashCommandParseError::NotACommand)
            ) {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::PassivePublicReleaseRepo,
                });
            }
            let public_issue_number =
                u64_at(payload, &["issue", "number"]).ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.into(),
                    field: "issue.number",
                })?;
            let title = str_at(payload, &["issue", "title"])
                .unwrap_or("")
                .to_string();
            let body = str_at(payload, &["issue", "body"])
                .unwrap_or("")
                .to_string();
            let author_login = str_at(payload, &["issue", "user", "login"])
                .or_else(|| str_at(payload, &["comment", "user", "login"]))
                .or(sender.as_deref())
                .unwrap_or("unknown")
                .to_string();
            let workflow_id = workitem_public_intake_workflow_id(
                &primary_repo.0,
                &primary_repo.1,
                &source_owner,
                &source_repo_name,
                public_issue_number,
            );
            let detail = RoutedWebhookDetail::PublicIssueIntake {
                public_issue_number,
                title,
                body,
                author_login,
                latest_comment: Some(comment_body.to_string()),
            };
            let payload_summary = render_summary(&detail);
            Ok(WebhookRouteDecision::Dispatch(Box::new(
                RoutedWebhookDispatch {
                    workflow_id,
                    project_id: project.project_id.clone(),
                    owner: primary_repo.0.clone(),
                    repo: primary_repo.1.clone(),
                    source_owner,
                    source_repo_name,
                    source_repo,
                    workitem_kind: WorkItemKind::PublicRelease,
                    event_type: event_type.into(),
                    action,
                    sender,
                    detail,
                    payload_summary,
                },
            )))
        }
        _ => Ok(WebhookRouteDecision::Drop {
            reason: WebhookDropReason::PassivePublicReleaseRepo,
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn route_primary_tag_webhook(
    event_type: &str,
    payload: &Value,
    project: &ProjectEntry,
    enrolled_repo: &ProjectRepoEntry,
    primary_repo: &(String, String),
    source_owner: String,
    source_repo_name: String,
    source_repo: String,
    sender: Option<String>,
    action: Option<String>,
) -> Result<WebhookRouteDecision, WebhookRouteError> {
    if enrolled_repo.role == RepoRole::Primary && project.public_release_repo().is_some() {
        let maybe_tag_and_sha = if event_type == "push" {
            let deleted = payload
                .get("deleted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let raw_ref = str_at(payload, &["ref"]).unwrap_or("");
            let after_sha = str_at(payload, &["after"])
                .filter(|s| *s != "0000000000000000000000000000000000000000")
                .map(str::to_string);
            if !deleted && raw_ref.starts_with("refs/tags/") {
                SemverReleaseTag::parse(raw_ref).map(|t| (t, after_sha))
            } else {
                None
            }
        } else {
            let ref_type = str_at(payload, &["ref_type"]).unwrap_or("");
            let raw_ref = str_at(payload, &["ref"]).unwrap_or("");
            if ref_type == "tag" {
                SemverReleaseTag::parse(raw_ref).map(|t| (t, None))
            } else {
                None
            }
        };

        if let Some((release_tag, target_sha)) = maybe_tag_and_sha {
            let workflow_id =
                workitem_release_workflow_id(&primary_repo.0, &primary_repo.1, &release_tag);
            let detail = RoutedWebhookDetail::PublicReleaseTag {
                tag: release_tag.tag().to_string(),
                target_sha,
            };
            let payload_summary = render_summary(&detail);
            return Ok(WebhookRouteDecision::Dispatch(Box::new(
                RoutedWebhookDispatch {
                    workflow_id,
                    project_id: project.project_id.clone(),
                    owner: primary_repo.0.clone(),
                    repo: primary_repo.1.clone(),
                    source_owner,
                    source_repo_name,
                    source_repo,
                    workitem_kind: WorkItemKind::PublicRelease,
                    event_type: event_type.into(),
                    action,
                    sender,
                    detail,
                    payload_summary,
                },
            )));
        }
    }

    let raw_ref = str_at(payload, &["ref"]).unwrap_or("");
    Ok(WebhookRouteDecision::Drop {
        reason: WebhookDropReason::IgnoredAction {
            event_type: event_type.into(),
            action: raw_ref.into(),
        },
    })
}

fn find_primary_repo(project: &ProjectEntry) -> (String, String) {
    project
        .repos
        .iter()
        .find(|r| r.role == RepoRole::Primary)
        .map(|r| (r.owner.clone(), r.name.clone()))
        .unwrap_or_else(|| {
            let first = &project.repos[0];
            (first.owner.clone(), first.name.clone())
        })
}

fn extract_repository(payload: &Value) -> Option<(&str, &str)> {
    let owner = str_at(payload, &["repository", "owner", "login"])?;
    let name = str_at(payload, &["repository", "name"])?;
    Some((owner, name))
}

fn str_at<'a>(value: &'a Value, path: &[&str]) -> Option<&'a str> {
    let mut current = value;
    for segment in path {
        current = current.get(*segment)?;
    }
    current.as_str()
}

fn u64_at(value: &Value, path: &[&str]) -> Option<u64> {
    let mut current = value;
    for segment in path {
        current = current.get(*segment)?;
    }
    current.as_u64()
}

fn render_summary(detail: &RoutedWebhookDetail) -> String {
    serde_json::to_string(detail).unwrap_or_default()
}

/// Parse a serialized [`RoutedWebhookDetail`] summary produced by [`route_github_webhook`].
pub fn parse_routed_webhook_detail(summary: &str) -> Option<RoutedWebhookDetail> {
    serde_json::from_str(summary).ok()
}

fn extract_push_modified_paths(payload: &Value) -> Vec<String> {
    let mut raw_paths = Vec::new();
    let mut collect_commit = |commit: &Value| {
        for key in ["added", "removed", "modified"] {
            if let Some(arr) = commit.get(key).and_then(Value::as_array) {
                for entry in arr {
                    if let Some(path) = entry.as_str() {
                        raw_paths.push(path.to_string());
                    }
                }
            }
        }
    };
    if let Some(commits) = payload.get("commits").and_then(Value::as_array) {
        for commit in commits {
            collect_commit(commit);
        }
    }
    if let Some(head_commit) = payload.get("head_commit") {
        collect_commit(head_commit);
    }
    normalize_discovery_paths(&raw_paths)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn ipv4_and_ipv6_cidr_edge_cases_work() {
        let any_v4 = CidrRange::parse("0.0.0.0/0").unwrap();
        assert!(any_v4.contains(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1))));
        assert!(!any_v4.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));

        let loopback_v6 = CidrRange::parse("::1/128").unwrap();
        assert!(loopback_v6.contains(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!loopback_v6.contains(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        assert!(CidrRange::parse("192.168.1.0/33").is_err());
        assert!(CidrRange::parse("not-a-cidr").is_err());
    }
}
