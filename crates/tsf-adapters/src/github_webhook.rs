//! GitHub webhook payload decoder into provider-agnostic [`NormalizedTrigger`] and
//! parity routing entry point (ADR-0020, Phase 4 Spec §2.5).
//!
//! All GitHub JSON field paths and event names (`issues`, `pull_request`, `issue_comment`,
//! `pull_request_review`, `check_run`, `check_suite`, `push`, `create`, `ping`) are decoded
//! strictly here inside `tsf-adapters`, never leaking into `tsf-policy` or `tsf-workflows`.

use std::collections::BTreeSet;

use serde_json::Value;
use tsf_policy::climb::{is_climb_branch_or_pr, parse_climb_label};
use tsf_policy::config::{ProjectEntry, ProjectRepoEntry, ProjectsConfig, RepoRole};
use tsf_policy::contract::parse_verification_contract;
use tsf_policy::evidence::normalize_discovery_paths;
use tsf_policy::identity::{
    GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId, VerificationTarget,
    WorkItemIdentity, format_workitem_workflow_id,
};
use tsf_policy::implement::{compute_issue_body_sha256, is_bot_status_comment};
use tsf_policy::public_release::{
    SemverReleaseTag, workitem_public_intake_workflow_id, workitem_release_workflow_id,
};
use tsf_policy::readiness::is_retro_branch_or_pr;
use tsf_policy::trigger::{
    AuthorityContext, NormalizedTrigger, ReviewDecisionKind, TicketChangeKind,
    TriggerDeliveryMetadata,
};
use tsf_policy::wayfinder::{classify_wayfinder_issue_labels, classify_wayfinder_label};
use tsf_policy::webhook::{
    RoutedBaseBranchPush, RoutedWebhookDetail, RoutedWebhookDispatch, WebhookDropReason,
    WebhookRouteDecision, WebhookRouteError, extract_factory_issue_number,
    route_normalized_trigger,
};
use tsf_policy::workitem::{
    BlockerCloseReason, SlashCommand, SlashCommandParseError, WorkItemKind, parse_slash_command,
};

/// Default canonical web origin used when generating GitHub `web_url` fields.
pub const DEFAULT_GITHUB_WEB_BASE_URL: &str = "https://github.com";

/// Outcome of decoding a raw GitHub webhook payload into a provider-agnostic domain event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitHubWebhookDecoded {
    Ping {
        zen: Option<String>,
        hook_id: Option<u64>,
    },
    Trigger(Box<NormalizedTrigger>),
    Ignored(WebhookDropReason),
}

/// Decode a verified GitHub webhook `(event_type, delivery_id, received_at_ms, payload)`
/// into a provider-agnostic [`GitHubWebhookDecoded`] containing a [`NormalizedTrigger`].
#[allow(clippy::too_many_arguments)]
pub fn decode_github_webhook(
    event_type: &str,
    delivery_id: &str,
    received_at_ms: i64,
    payload: &Value,
    git_host: &GitHostId,
    ticket_tracker: &TicketTrackerId,
    web_base_url: Option<&str>,
) -> Result<GitHubWebhookDecoded, WebhookRouteError> {
    if event_type == "ping" {
        return Ok(GitHubWebhookDecoded::Ping {
            zen: str_at(payload, &["zen"]).map(str::to_string),
            hook_id: u64_at(payload, &["hook_id"]),
        });
    }

    if event_type == "pull_request_review_comment" {
        return Ok(GitHubWebhookDecoded::Ignored(
            WebhookDropReason::IgnoredStandaloneReviewComment,
        ));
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
    ) {
        return Ok(GitHubWebhookDecoded::Ignored(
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

    let base_web = web_base_url
        .unwrap_or(DEFAULT_GITHUB_WEB_BASE_URL)
        .trim_end_matches('/');
    let repo_slug = format!("{repo_owner}/{repo_name}");
    let repository = RepositoryRef {
        git_host: git_host.clone(),
        repository: repo_slug.clone(),
        web_url: Some(format!("{base_web}/{repo_slug}")),
    };
    let sender = str_at(payload, &["sender", "login"]).map(str::to_string);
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
                "labeled" => TicketChangeKind::Labeled,
                "unlabeled" => TicketChangeKind::Unlabeled,
                "edited" => TicketChangeKind::Edited,
                "closed" => TicketChangeKind::Closed,
                _ => {
                    return Ok(GitHubWebhookDecoded::Ignored(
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
                return Ok(GitHubWebhookDecoded::Ignored(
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
            let mut labels: BTreeSet<String> = payload
                .get("issue")
                .and_then(|i| i.get("labels"))
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|l| l.get("name").and_then(Value::as_str))
                        .filter(|name| {
                            !removed_label.is_some_and(|rem| rem.eq_ignore_ascii_case(name))
                        })
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if action == "labeled"
                && let Some(added) = str_at(payload, &["label", "name"])
            {
                labels.insert(added.to_string());
            }
            let body_sha256 = str_at(payload, &["issue", "body"]).map(compute_issue_body_sha256);
            let ticket = TicketRef {
                tracker: ticket_tracker.clone(),
                ticket_id: issue_number.to_string(),
                display_key: format!("#{issue_number}"),
                web_url: Some(format!("{base_web}/{repo_slug}/issues/{issue_number}")),
            };
            Ok(GitHubWebhookDecoded::Trigger(Box::new(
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
                return Ok(GitHubWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredAction {
                        event_type: event_type.to_string(),
                        action: action.to_string(),
                    },
                ));
            }
            if str_at(payload, &["issue", "state"])
                .is_some_and(|s| s.eq_ignore_ascii_case("closed"))
            {
                return Ok(GitHubWebhookDecoded::Ignored(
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
            let comment_body =
                str_at(payload, &["comment", "body"]).ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.to_string(),
                    field: "comment.body",
                })?;
            let comment_id = u64_at(payload, &["comment", "id"]).map(|id| id.to_string());
            let labels: BTreeSet<String> = payload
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
            let ticket = TicketRef {
                tracker: ticket_tracker.clone(),
                ticket_id: issue_number.to_string(),
                display_key: format!("#{issue_number}"),
                web_url: Some(format!("{base_web}/{repo_slug}/issues/{issue_number}")),
            };
            let mut delivery = delivery;
            if let Some(comment_author) = str_at(payload, &["comment", "user", "login"])
                && action == "created"
            {
                delivery.actor = Some(comment_author.to_string());
            }
            Ok(GitHubWebhookDecoded::Trigger(Box::new(
                NormalizedTrigger::TicketChanged {
                    repository,
                    ticket,
                    change_kind: TicketChangeKind::Commented,
                    labels,
                    comment_id,
                    body_sha256: Some(compute_issue_body_sha256(comment_body)),
                    delivery,
                },
            )))
        }

        "pull_request" => {
            if !matches!(
                action,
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
                return Ok(GitHubWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredAction {
                        event_type: event_type.to_string(),
                        action: action.to_string(),
                    },
                ));
            }
            let pr_number = u64_at(payload, &["pull_request", "number"]).ok_or(
                WebhookRouteError::MissingField {
                    event_type: event_type.to_string(),
                    field: "pull_request.number",
                },
            )?;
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
            let is_draft = payload
                .get("pull_request")
                .and_then(|p| p.get("draft"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let pull_request = PullRequestRef {
                repository,
                pull_request_id: pr_number.to_string(),
                display_key: format!("#{pr_number}"),
                web_url: Some(format!("{base_web}/{repo_slug}/pull/{pr_number}")),
            };
            Ok(GitHubWebhookDecoded::Trigger(Box::new(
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

        "pull_request_review" => {
            if action != "submitted" {
                return Ok(GitHubWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredAction {
                        event_type: event_type.to_string(),
                        action: action.to_string(),
                    },
                ));
            }
            let pr_number = u64_at(payload, &["pull_request", "number"]).ok_or(
                WebhookRouteError::MissingField {
                    event_type: event_type.to_string(),
                    field: "pull_request.number",
                },
            )?;
            let review_id =
                u64_at(payload, &["review", "id"]).ok_or(WebhookRouteError::MissingField {
                    event_type: event_type.to_string(),
                    field: "review.id",
                })?;
            let decision = match str_at(payload, &["review", "state"])
                .unwrap_or("commented")
                .to_ascii_lowercase()
                .as_str()
            {
                "approved" => ReviewDecisionKind::Approved,
                "changes_requested" => ReviewDecisionKind::ChangesRequested,
                "dismissed" => ReviewDecisionKind::Dismissed,
                _ => ReviewDecisionKind::Commented,
            };
            let reviewer = str_at(payload, &["review", "user", "login"])
                .or(delivery.actor.as_deref())
                .unwrap_or("unknown")
                .to_string();
            let head_sha = str_at(payload, &["pull_request", "head", "sha"]).map(str::to_string);
            let body_sha256 = str_at(payload, &["review", "body"]).map(compute_issue_body_sha256);
            let pull_request = PullRequestRef {
                repository,
                pull_request_id: pr_number.to_string(),
                display_key: format!("#{pr_number}"),
                web_url: Some(format!("{base_web}/{repo_slug}/pull/{pr_number}")),
            };
            Ok(GitHubWebhookDecoded::Trigger(Box::new(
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

        "check_run" | "check_suite" => {
            if action != "rerequested" && action != "completed" {
                return Ok(GitHubWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredAction {
                        event_type: event_type.to_string(),
                        action: action.to_string(),
                    },
                ));
            }
            let (check_context, head_branch, head_sha, pr_number, pr_head_ref) =
                if event_type == "check_run" {
                    let name = str_at(payload, &["check_run", "name"])
                        .unwrap_or("tsf/check")
                        .to_string();
                    if action == "completed"
                        && tsf_policy::external_ci::is_tsf_internal_check_name(&name)
                    {
                        return Ok(GitHubWebhookDecoded::Ignored(
                            WebhookDropReason::IgnoredAction {
                                event_type: event_type.to_string(),
                                action: format!("{action}:internal_tsf_check"),
                            },
                        ));
                    }
                    let branch = str_at(payload, &["check_run", "check_suite", "head_branch"]);
                    let sha = str_at(payload, &["check_run", "head_sha"])
                        .unwrap_or("")
                        .to_string();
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
                    (name, branch, sha, pr_num, pr_ref)
                } else {
                    let branch = str_at(payload, &["check_suite", "head_branch"]);
                    let sha = str_at(payload, &["check_suite", "head_sha"])
                        .unwrap_or("")
                        .to_string();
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
                    ("tsf/check".to_string(), branch, sha, pr_num, pr_ref)
                };

            let linked_issue = extract_factory_issue_number(head_branch, None)
                .or_else(|| extract_factory_issue_number(pr_head_ref, None));
            if action == "completed" && pr_number.is_none() && linked_issue.is_none() {
                return Ok(GitHubWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredAction {
                        event_type: event_type.to_string(),
                        action: format!("{action}:non_pr"),
                    },
                ));
            }
            let pull_request = pr_number.map(|num| PullRequestRef {
                repository: repository.clone(),
                pull_request_id: num.to_string(),
                display_key: format!("#{num}"),
                web_url: Some(format!("{base_web}/{repo_slug}/pull/{num}")),
            });
            let ticket = linked_issue.map(|num| TicketRef {
                tracker: ticket_tracker.clone(),
                ticket_id: num.to_string(),
                display_key: format!("#{num}"),
                web_url: Some(format!("{base_web}/{repo_slug}/issues/{num}")),
            });

            let repo_default_branch =
                str_at(payload, &["repository", "default_branch"]).unwrap_or("main");
            let check_branch = head_branch
                .map(str::trim)
                .filter(|b| !b.is_empty() && *b == repo_default_branch)
                .map(str::to_string);

            Ok(GitHubWebhookDecoded::Trigger(Box::new(
                NormalizedTrigger::BrakeRerunRequested {
                    repository,
                    pull_request,
                    ticket,
                    check_branch,
                    head_sha,
                    check_context,
                    authority: AuthorityContext::Operator,
                    delivery,
                },
            )))
        }

        "push" => {
            let git_ref = str_at(payload, &["ref"]).ok_or(WebhookRouteError::MissingField {
                event_type: event_type.to_string(),
                field: "ref",
            })?;
            let deleted = payload
                .get("deleted")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if deleted {
                return Ok(GitHubWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredPushRef {
                        git_ref: git_ref.to_string(),
                    },
                ));
            }
            let Some(branch) = git_ref.strip_prefix("refs/heads/") else {
                return Ok(GitHubWebhookDecoded::Ignored(
                    WebhookDropReason::IgnoredPushRef {
                        git_ref: git_ref.to_string(),
                    },
                ));
            };
            let before_sha = str_at(payload, &["before"]).map(str::to_string);
            let after_sha = str_at(payload, &["after"]).unwrap_or("").to_string();
            Ok(GitHubWebhookDecoded::Trigger(Box::new(
                NormalizedTrigger::BaseBranchAdvanced {
                    repository,
                    branch: branch.to_string(),
                    before_sha,
                    after_sha,
                    delivery,
                },
            )))
        }

        _ => Ok(GitHubWebhookDecoded::Ignored(
            WebhookDropReason::UnsupportedEvent {
                event_type: event_type.to_string(),
            },
        )),
    }
}

/// Full-parity GitHub webhook decoder + router delegating normalized domain routing through
/// [`tsf_policy::webhook::route_normalized_trigger`] while preserving 100% parity with
/// slash commands, wayfinder labels, climb labels, VerificationContract hashes, push modified
/// paths, check_run/check_suite reruns, and `public_release` repo handling.
#[allow(clippy::too_many_arguments)]
pub fn decode_and_route_github_webhook(
    event_type: &str,
    delivery_id: &str,
    received_at_ms: i64,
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

    let gh_repo_slug = format!("{repo_owner}/{repo_name}");
    let gh_repo_ref = RepositoryRef {
        git_host: GitHostId::github(),
        repository: gh_repo_slug.clone(),
        web_url: Some(format!("{DEFAULT_GITHUB_WEB_BASE_URL}/{gh_repo_slug}")),
    };
    let is_non_pr_issue_comment = event_type == "issue_comment"
        && payload
            .get("issue")
            .and_then(|i| i.get("pull_request"))
            .is_none();
    let is_ticket_only_event = event_type == "issues" || is_non_pr_issue_comment;

    // P1-4 (Round 11/12): For GitHub ticket events (`issues` and non-PR `issue_comment`), resolve
    // against `effective_ticket_tracker_repository()` BEFORE working-repo routing so a separate
    // GitHub ticket repository (`org/tickets`) is routed authoritatively even without Git host
    // enrollment, while `org/code#N` is dropped when a Project delegates tickets elsewhere.
    // Fail closed if multiple enabled Projects claim the same GitHub tracker repository so
    // TOML order can never silently select the wrong Project (matching Forgejo webhook routing).
    let separate_tracker_project = if is_ticket_only_event {
        let mut matches = projects.projects.iter().filter(|p| {
            p.enabled
                && p.effective_ticket_tracker_id() == TicketTrackerId::github()
                && p.effective_ticket_tracker_repository()
                    .is_some_and(|tr| tr.eq_ignore_ascii_case(&gh_repo_slug))
        });
        let first = matches.next();
        if matches.next().is_some() {
            return Ok(WebhookRouteDecision::Drop {
                reason: WebhookDropReason::UnenrolledOrPausedRepo,
            });
        }
        first
    } else {
        None
    };

    let (project, enrolled_repo, routed_via_separate_tracker) =
        if let Some(proj) = separate_tracker_project {
            if let Some(primary) = proj.primary_repo() {
                (proj, primary, true)
            } else {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnenrolledOrPausedRepo,
                });
            }
        } else {
            let Some((proj, repo_entry)) = projects.find_enrolled_repo_ref(&gh_repo_ref) else {
                return Ok(WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnenrolledOrPausedRepo,
                });
            };
            (proj, repo_entry, false)
        };

    let primary_entry = project.primary_repo().unwrap_or(enrolled_repo);
    let primary_repo = primary_entry
        .effective_owner_and_name()
        .map(|(o, n)| (o.to_string(), n.to_string()))
        .unwrap_or_else(|| (primary_entry.owner.clone(), primary_entry.name.clone()));
    let (source_owner, source_repo_name) = if routed_via_separate_tracker {
        (repo_owner.to_string(), repo_name.to_string())
    } else {
        enrolled_repo
            .effective_owner_and_name()
            .map(|(o, n)| (o.to_string(), n.to_string()))
            .unwrap_or_else(|| (enrolled_repo.owner.clone(), enrolled_repo.name.clone()))
    };
    let source_repo = format!("{source_owner}/{source_repo_name}");
    let sender = str_at(payload, &["sender", "login"]).map(str::to_string);
    let action = str_at(payload, &["action"]).map(str::to_string);

    if !routed_via_separate_tracker && enrolled_repo.role == RepoRole::PublicRelease {
        return route_public_release_github_webhook(
            event_type,
            payload,
            project,
            enrolled_repo,
            &primary_repo,
            operator_login,
        );
    }

    let tracker_id = project.effective_ticket_tracker_id();
    let git_host_id = enrolled_repo.effective_git_host_id();

    // Enforce authoritative Ticket tracker boundary on hybrid AND separate-ticket-repo projects
    // (ADR-0020, Round-11 P1-4):
    // Drop GitHub `issues` and non-PR `issue_comment` events whenever either:
    //  - the Project's authoritative Ticket tracker is NOT GitHub (e.g. `forgejo_local`), OR
    //  - the Project's `effective_ticket_tracker_repository()` points to a DIFFERENT GitHub repo!
    if is_ticket_only_event {
        let wrong_tracker_provider = tracker_id != TicketTrackerId::github();
        let wrong_tracker_repo = !routed_via_separate_tracker
            && project
                .effective_ticket_tracker_repository()
                .is_some_and(|tr| !tr.eq_ignore_ascii_case(&gh_repo_slug));
        if wrong_tracker_provider || wrong_tracker_repo {
            return Ok(WebhookRouteDecision::Drop {
                reason: WebhookDropReason::IgnoredAction {
                    event_type: event_type.to_string(),
                    action: format!("non_authoritative_ticket_tracker:{}", tracker_id.as_str()),
                },
            });
        }
    }

    // Handle GitHub tag events (`create` / `push` to `refs/tags/...`) for paired `public_release`.
    if event_type == "create"
        || (event_type == "push"
            && str_at(payload, &["ref"]).is_some_and(|r| r.starts_with("refs/tags/")))
    {
        return route_github_primary_tag_webhook(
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
        );
    }

    // Decode into NormalizedTrigger and route via pure `tsf_policy::webhook::route_normalized_trigger`,
    // enriching GitHub-specific detail fields (slash commands, contract hashes, modified paths, etc.).
    let decoded = decode_github_webhook(
        event_type,
        delivery_id,
        received_at_ms,
        payload,
        &git_host_id,
        &tracker_id,
        Some(DEFAULT_GITHUB_WEB_BASE_URL),
    )?;

    let mut trigger = match decoded {
        GitHubWebhookDecoded::Ping { zen, hook_id } => {
            return Ok(WebhookRouteDecision::AcknowledgePing { zen, hook_id });
        }
        GitHubWebhookDecoded::Ignored(reason) => {
            return Ok(WebhookRouteDecision::Drop { reason });
        }
        GitHubWebhookDecoded::Trigger(trigger) => *trigger,
    };

    if routed_via_separate_tracker {
        let primary_slug = format!("{}/{}", primary_repo.0, primary_repo.1);
        let primary_git_host = primary_entry.effective_git_host_id();
        let primary_ref = RepositoryRef {
            git_host: primary_git_host.clone(),
            repository: primary_slug.clone(),
            web_url: (primary_git_host == GitHostId::github())
                .then(|| format!("{DEFAULT_GITHUB_WEB_BASE_URL}/{primary_slug}")),
        };
        if let NormalizedTrigger::TicketChanged { repository, .. } = &mut trigger {
            *repository = primary_ref;
        }
    }

    // Enforce base-branch filter on `BaseBranchAdvanced` before routing.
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

    // P2-3 (Round 12): Restore the original GitHub ticket-tracker repository as `source_*` when
    // routed via a separate tracker repository so downstream guards (e.g. primary-only slash
    // commands) see the true source repo rather than the rewritten primary code repo.
    if routed_via_separate_tracker
        && let WebhookRouteDecision::Dispatch(ref mut dispatch) = decision
    {
        dispatch.source_owner = source_owner.clone();
        dispatch.source_repo_name = source_repo_name.clone();
        dispatch.source_repo = source_repo.clone();
    }

    // Enrich normalized route decision with GitHub-specific webhook metadata for 100% parity.
    match (event_type, &mut decision) {
        ("push", WebhookRouteDecision::BaseBranchPush(push)) => {
            push.modified_paths = extract_push_modified_paths(payload);
            return Ok(decision);
        }
        ("issues", WebhookRouteDecision::Dispatch(dispatch)) => {
            let act = action.as_deref().unwrap_or("");
            let label = str_at(payload, &["label", "name"]).map(str::to_string);
            let raw_issue_body = str_at(payload, &["issue", "body"]);
            let issue_body_sha256 = raw_issue_body.map(compute_issue_body_sha256);
            let contract_sha256 = raw_issue_body
                .and_then(|b| parse_verification_contract(b).ok().flatten())
                .map(|p| p.contract_sha256);
            let close_reason = (act == "closed").then(|| {
                match str_at(payload, &["issue", "state_reason"]) {
                    Some(r) if r.eq_ignore_ascii_case("not_planned") => {
                        BlockerCloseReason::NotPlanned
                    }
                    Some(r) if r.eq_ignore_ascii_case("duplicate") => BlockerCloseReason::Duplicate,
                    _ => BlockerCloseReason::Completed,
                }
            });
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
                                    .is_some_and(|rem| rem.eq_ignore_ascii_case(name)))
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

            if let RoutedWebhookDetail::Issue {
                label: ref mut d_label,
                wayfinder_mode: ref mut d_wf,
                issue_body_sha256: ref mut d_body_sha,
                contract_sha256: ref mut d_contract_sha,
                close_reason: ref mut d_close_reason,
                climb_name: ref mut d_climb,
                has_tsf_decompose_label,
                ..
            } = dispatch.detail
            {
                *d_label = label;
                *d_wf = wayfinder_mode;
                *d_body_sha = issue_body_sha256;
                *d_contract_sha = contract_sha256;
                *d_close_reason = close_reason;
                *d_climb = climb_name;
                dispatch.workitem_kind = if wayfinder_mode.is_some() || has_tsf_decompose_label {
                    WorkItemKind::Planning
                } else {
                    WorkItemKind::Delivery
                };
            }
            dispatch.event_type = "issues".into();
            dispatch.action = action;
            dispatch.payload_summary = serde_json::to_string(&dispatch.detail).unwrap_or_default();
            return Ok(decision);
        }
        ("pull_request", WebhookRouteDecision::Dispatch(dispatch)) => {
            let pr_number = u64_at(payload, &["pull_request", "number"]).unwrap_or(0);
            let head_branch = str_at(payload, &["pull_request", "head", "ref"]).map(str::to_string);
            let pr_body = str_at(payload, &["pull_request", "body"]);
            let linked_issue = extract_factory_issue_number(head_branch.as_deref(), pr_body);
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

            if let Some(issue_num) = linked_issue {
                let primary_ref = primary_entry
                    .to_repository_ref(None)
                    .unwrap_or_else(|_| gh_repo_ref.clone());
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
                pr_number: ref mut d_pr,
                linked_issue: ref mut d_linked,
                label: ref mut d_label,
                has_tsf_review_label: ref mut d_review,
                mergeable: ref mut d_mergeable,
                ..
            } = dispatch.detail
            {
                *d_pr = pr_number;
                *d_linked = linked_issue;
                *d_label = label;
                *d_review = has_tsf_review_label;
                *d_mergeable = mergeable;
            }
            dispatch.event_type = "pull_request".into();
            dispatch.action = action;
            dispatch.payload_summary = serde_json::to_string(&dispatch.detail).unwrap_or_default();
            return Ok(decision);
        }
        ("pull_request_review", WebhookRouteDecision::Dispatch(dispatch)) => {
            let head_branch = str_at(payload, &["pull_request", "head", "ref"]);
            let pr_body = str_at(payload, &["pull_request", "body"]);
            let linked_issue = extract_factory_issue_number(head_branch, pr_body);
            let body = str_at(payload, &["review", "body"]).map(str::to_string);
            if let Some(issue_num) = linked_issue {
                let primary_ref = primary_entry
                    .to_repository_ref(None)
                    .unwrap_or_else(|_| gh_repo_ref.clone());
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
                *d_body = body;
                *d_linked = linked_issue;
            }
            dispatch.event_type = "pull_request_review".into();
            dispatch.action = action;
            dispatch.payload_summary = serde_json::to_string(&dispatch.detail).unwrap_or_default();
            return Ok(decision);
        }
        ("issue_comment", WebhookRouteDecision::Dispatch(dispatch)) => {
            let act = action.as_deref().unwrap_or("");
            let comment_body = str_at(payload, &["comment", "body"]).unwrap_or("");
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

            let issue_number = u64_at(payload, &["issue", "number"]).unwrap_or(0);
            let is_pr_comment = payload
                .get("issue")
                .and_then(|i| i.get("pull_request"))
                .is_some_and(|v| !v.is_null());
            let pr_head_ref = str_at(payload, &["issue", "pull_request", "head", "ref"]);
            let issue_body = str_at(payload, &["issue", "body"]);

            let linked_issue = if is_pr_comment {
                let linked = extract_factory_issue_number(pr_head_ref, issue_body);
                match linked {
                    Some(ticket_num) => {
                        let primary_ref = primary_entry
                            .to_repository_ref(None)
                            .unwrap_or_else(|_| gh_repo_ref.clone());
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
                                .unwrap_or_else(|_| gh_repo_ref.clone()),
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
                        dispatch.owner = source_owner;
                        dispatch.repo = source_repo_name;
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
                let labels_vec: Vec<String> = payload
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
                let is_planning = classify_wayfinder_issue_labels(&labels_vec).is_some()
                    || labels_vec.iter().any(|l| l == "tsf:decompose")
                    || matches!(
                        slash_command,
                        Some(SlashCommand::Decompose | SlashCommand::ApprovePlan)
                    );
                dispatch.workitem_kind = if is_planning {
                    WorkItemKind::Planning
                } else {
                    WorkItemKind::Delivery
                };
                Some(issue_number)
            };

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

            if let RoutedWebhookDetail::IssueComment {
                is_pr_comment: ref mut d_is_pr,
                linked_issue: ref mut d_linked,
                slash_command: ref mut d_cmd,
                wayfinder_mode: ref mut d_wf,
                issue_body_sha256: ref mut d_body_sha,
                contract_sha256: ref mut d_contract_sha,
                comment_body: ref mut d_comment_body,
                is_bot_author: ref mut d_bot,
                ..
            } = dispatch.detail
            {
                *d_is_pr = is_pr_comment;
                *d_linked = linked_issue;
                *d_cmd = slash_command;
                if is_pr_comment {
                    *d_wf = None;
                }
                *d_body_sha = issue_body.map(compute_issue_body_sha256);
                *d_contract_sha = contract_sha256;
                *d_comment_body = Some(comment_body.to_string());
                *d_bot = is_bot_author;
            }
            dispatch.event_type = "issue_comment".into();
            dispatch.action = action;
            dispatch.sender = if effective_actor.is_empty() {
                sender
            } else {
                Some(effective_actor.to_string())
            };
            dispatch.payload_summary = serde_json::to_string(&dispatch.detail).unwrap_or_default();
            return Ok(decision);
        }
        ("check_run" | "check_suite", WebhookRouteDecision::Dispatch(dispatch)) => {
            let (check_name, head_branch, base_sha) = if event_type == "check_run" {
                let first_pr = payload
                    .get("check_run")
                    .and_then(|c| c.get("pull_requests"))
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first());
                (
                    str_at(payload, &["check_run", "name"]).map(str::to_string),
                    str_at(payload, &["check_run", "check_suite", "head_branch"])
                        .map(str::to_string),
                    first_pr
                        .and_then(|p| p.get("base"))
                        .and_then(|b| b.get("sha"))
                        .and_then(Value::as_str)
                        .map(str::to_string),
                )
            } else {
                let first_pr = payload
                    .get("check_suite")
                    .and_then(|c| c.get("pull_requests"))
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first());
                (
                    None,
                    str_at(payload, &["check_suite", "head_branch"]).map(str::to_string),
                    first_pr
                        .and_then(|p| p.get("base"))
                        .and_then(|b| b.get("sha"))
                        .and_then(Value::as_str)
                        .map(str::to_string),
                )
            };
            if let RoutedWebhookDetail::CheckRerequested {
                check_name: ref mut d_name,
                head_branch: ref mut d_branch,
                base_sha: ref mut d_base,
                linked_issue,
                ..
            } = dispatch.detail
            {
                *d_name = check_name;
                *d_branch = head_branch.clone();
                *d_base = base_sha;
                if linked_issue.is_none()
                    && (is_retro_branch_or_pr(head_branch.as_deref(), None)
                        || is_climb_branch_or_pr(head_branch.as_deref(), None))
                {
                    dispatch.workitem_kind = WorkItemKind::Delivery;
                }
            }
            dispatch.event_type = event_type.into();
            dispatch.action = action;
            dispatch.payload_summary = serde_json::to_string(&dispatch.detail).unwrap_or_default();
            return Ok(decision);
        }
        _ => {}
    }

    Ok(decision)
}

fn route_public_release_github_webhook(
    event_type: &str,
    payload: &Value,
    project: &ProjectEntry,
    enrolled_repo: &ProjectRepoEntry,
    primary_repo: &(String, String),
    operator_login: &str,
) -> Result<WebhookRouteDecision, WebhookRouteError> {
    let (source_owner, source_repo_name) = enrolled_repo
        .effective_owner_and_name()
        .map(|(o, n)| (o.to_string(), n.to_string()))
        .unwrap_or_else(|| (enrolled_repo.owner.clone(), enrolled_repo.name.clone()));
    let source_repo = format!("{source_owner}/{source_repo_name}");
    let sender = str_at(payload, &["sender", "login"]).map(str::to_string);
    let action = str_at(payload, &["action"]).map(str::to_string);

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
                let payload_summary = serde_json::to_string(&detail).unwrap_or_default();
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
            let payload_summary = serde_json::to_string(&detail).unwrap_or_default();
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
            let payload_summary = serde_json::to_string(&detail).unwrap_or_default();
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
fn route_github_primary_tag_webhook(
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
            let payload_summary = serde_json::to_string(&detail).unwrap_or_default();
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
    if event_type == "push" {
        Ok(WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredPushRef {
                git_ref: raw_ref.into(),
            },
        })
    } else {
        Ok(WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredAction {
                event_type: event_type.into(),
                action: raw_ref.into(),
            },
        })
    }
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

#[allow(dead_code)]
fn _assert_push_type(_: &RoutedBaseBranchPush) {}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn separate_github_ticket_tracker_repository_routes_tickets_repo_and_drops_code_repo_issues() {
        let projects = ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "sep-gh-tickets"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "github"
ticket_tracker_repository = "org/tickets"

[[projects.repos]]
owner = "org"
name = "code"
role = "primary"
"#,
        )
        .unwrap();

        let tickets_payload = json!({
            "action": "labeled",
            "repository": { "name": "tickets", "owner": { "login": "org" } },
            "sender": { "login": "mikeacjones" },
            "label": { "name": "tsf:ready" },
            "issue": {
                "number": 7,
                "state": "open",
                "title": "Separate tracker issue",
                "body": "Authoritative issue",
                "labels": [{ "name": "tsf:ready" }]
            }
        });
        let routed = decode_and_route_github_webhook(
            "issues",
            "deliv-tickets-7",
            1_700_000_000_000,
            &tickets_payload,
            &projects,
            "mikeacjones",
            None,
        )
        .expect("decode separate github tickets repo");
        match &routed {
            WebhookRouteDecision::Dispatch(d) => {
                assert_eq!(d.project_id, "sep-gh-tickets");
                assert_eq!(d.owner, "org");
                assert_eq!(d.repo, "code");
                assert_eq!(d.source_owner, "org");
                assert_eq!(d.source_repo_name, "tickets");
                assert_eq!(d.source_repo, "org/tickets");
            }
            other => panic!("expected authoritative org/tickets#7 to dispatch, got {other:?}"),
        }

        let code_issue_payload = json!({
            "action": "labeled",
            "repository": { "name": "code", "owner": { "login": "org" } },
            "sender": { "login": "mikeacjones" },
            "label": { "name": "tsf:ready" },
            "issue": {
                "number": 7,
                "state": "open",
                "title": "Non-authoritative code repo issue",
                "body": "Must be dropped",
                "labels": [{ "name": "tsf:ready" }]
            }
        });
        let dropped = decode_and_route_github_webhook(
            "issues",
            "deliv-code-7",
            1_700_000_000_001,
            &code_issue_payload,
            &projects,
            "mikeacjones",
            None,
        )
        .expect("decode non-authoritative code repo issue");
        assert!(
            matches!(dropped, WebhookRouteDecision::Drop { .. }),
            "expected non-authoritative org/code#7 to be dropped, got {dropped:?}"
        );
    }

    #[test]
    fn ambiguous_github_ticket_tracker_repository_fails_closed_in_validation_and_routing_regardless_of_order() {
        let dup_toml = r#"
version = 1

[[projects]]
project_id = "proj-a"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "github"
ticket_tracker_repository = "org/shared-tickets"

[[projects.repos]]
owner = "org"
name = "code-a"
role = "primary"

[[projects]]
project_id = "proj-b"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "github"
ticket_tracker_repository = "org/shared-tickets"

[[projects.repos]]
owner = "org"
name = "code-b"
role = "primary"
"#;
        let err = ProjectsConfig::from_toml_str(dup_toml)
            .expect_err("ProjectsConfig::validate must reject duplicate enabled tracker repos");
        assert!(
            err.to_string().contains("shared-tickets"),
            "expected duplicate tracker repo validation error, got {err}"
        );

        // Even if constructed programmatically bypassing `validate()`, webhook routing MUST fail
        // closed identically regardless of Project declaration order (`[A, B]` vs `[B, A]`).
        let mut cfg_ab: ProjectsConfig = toml::from_str(dup_toml).unwrap();
        let mut cfg_ba = cfg_ab.clone();
        cfg_ba.projects.reverse();
        let payload = json!({
            "action": "labeled",
            "repository": { "name": "shared-tickets", "owner": { "login": "org" } },
            "sender": { "login": "mikeacjones" },
            "label": { "name": "tsf:ready" },
            "issue": {
                "number": 12,
                "state": "open",
                "title": "Ambiguous tracker issue",
                "body": "Must not pick by TOML order",
                "labels": [{ "name": "tsf:ready" }]
            }
        });
        for cfg in [&mut cfg_ab, &mut cfg_ba] {
            let decision = decode_and_route_github_webhook(
                "issues",
                "deliv-ambig-12",
                1_700_000_000_002,
                &payload,
                cfg,
                "mikeacjones",
                None,
            )
            .expect("route ambiguous shared tracker");
            assert!(
                matches!(
                    decision,
                    WebhookRouteDecision::Drop {
                        reason: WebhookDropReason::UnenrolledOrPausedRepo
                    }
                ),
                "ambiguous GitHub tracker MUST fail closed regardless of Project order, got {decision:?}"
            );
        }
    }
}
