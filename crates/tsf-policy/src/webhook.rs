//! Pure, deterministic provider-agnostic trigger routing and IP/CIDR ingress policy
//! (Spec §1.2, §1.4, §2.1, §2.5, ADR-0004, ADR-0020).
//!
//! Zero I/O, zero `HashMap`/`HashSet`, zero `SystemTime`, zero provider JSON path parsing —
//! designed to run in `< 0.5s` in `tsf-policy` tests and share canonical routing rules across
//! all Git host / ticket tracker adapters.

use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::climb::{is_climb_branch_or_pr, parse_climb_label};
use crate::config::{ProjectsConfig, RepoRole};
use crate::identity::{TicketRef, WorkItemIdentity, format_workitem_workflow_id};
use crate::readiness::is_retro_branch_or_pr;
use crate::trigger::{NormalizedTrigger, ReviewDecisionKind, TicketChangeKind};
use crate::wayfinder::{WayfinderTicketMode, classify_wayfinder_issue_labels};
use crate::workitem::{BlockerCloseReason, SlashCommand, WorkItemKind};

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

/// Reasons a valid webhook or trigger was intentionally dropped without dispatching a workflow.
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

/// Typed event detail extracted from a routed trigger or webhook payload.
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

/// Routed workflow dispatch directive produced by [`route_normalized_trigger`] or a provider adapter.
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
    /// Return `true` when this event originated on a `companion_working` repository
    /// rather than the Work item's owning (`primary`) repository.
    pub fn is_companion_source(&self) -> bool {
        !self.owner.eq_ignore_ascii_case(&self.source_owner)
            || !self.repo.eq_ignore_ascii_case(&self.source_repo_name)
    }
}

/// Base-branch push Trigger directive for Evidence blackboard path-staleness sweeping (`#42`)
/// and same-SHA base-branch `tsf/check` re-runs (Round 9 P1-3).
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
    /// Optional non-empty rerun identifier for operator-requested same-SHA base-branch check
    /// re-runs (e.g., GitHub `check_run` `rerequested`), yielding a unique Temporal workflow ID
    /// without colliding with the initial post-merge base check for `after_sha`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rerun_id: Option<String>,
}

/// Outcome of pure deterministic trigger/webhook routing.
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
            check_branch,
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
                } else if project.ci.publish_base_checks
                    && let Some(branch) = check_branch
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    && !head_sha.trim().is_empty()
                {
                    let sanitized_delivery: String = delivery
                        .provider_delivery_id
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                        .take(36)
                        .collect();
                    let rerun_id = if sanitized_delivery.is_empty() {
                        "rerun".to_string()
                    } else {
                        sanitized_delivery
                    };
                    return WebhookRouteDecision::BaseBranchPush(Box::new(RoutedBaseBranchPush {
                        project_id: project.project_id.clone(),
                        owner: primary_owner,
                        repo: primary_name,
                        source_owner,
                        source_repo_name,
                        source_repo,
                        branch: branch.to_string(),
                        before_sha: None,
                        after_sha: Some(head_sha.clone()),
                        sender: delivery.actor.clone(),
                        modified_paths: Vec::new(),
                        rerun_id: Some(rerun_id),
                    }));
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
            rerun_id: None,
        })),
    }
}

fn render_summary(detail: &RoutedWebhookDetail) -> String {
    serde_json::to_string(detail).unwrap_or_default()
}

/// Parse a serialized [`RoutedWebhookDetail`] summary produced by [`route_normalized_trigger`]
/// or a provider webhook adapter.
pub fn parse_routed_webhook_detail(summary: &str) -> Option<RoutedWebhookDetail> {
    serde_json::from_str(summary).ok()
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
