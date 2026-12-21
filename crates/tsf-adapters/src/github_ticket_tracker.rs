//! GitHub implementation of the narrow [`TicketTracker`] adapter seam (ADR-0020, Spec §2.2).
//!
//! Wraps [`GitHubAppClient`] (`AuthorityContext::Factory`) and [`GhCliOperatorClient`]
//! (`AuthorityContext::Operator`) while keeping Factory App tokens and Operator `gh`
//! credentials strictly separated.

use std::collections::BTreeMap;
use std::sync::Arc;

use tsf_policy::config::TicketTrackerAdapterKind;
use tsf_policy::decompose::{parse_decompose_marker, validate_decompose_node_slug};
use tsf_policy::identity::{RepositoryRef, TicketRef, TicketTrackerId};
use tsf_policy::trigger::{AuthorityContext, PublicationReceipt};

use crate::gh_operator::{GhCliOperatorClient, GhOperatorError, OperatorGitHubClient};
use crate::github::{GitHubAppClient, GitHubError, HumanSurface};
use crate::github_webhook::DEFAULT_GITHUB_WEB_BASE_URL;
use crate::ticket_tracker::{
    AuthorizedTicketPlan, BoxTicketTrackerFuture, DependencyEdge, DependencySnapshot, PlanReceipt,
    TicketCommentSnapshot, TicketSnapshot, TicketTracker, TicketTrackerError, TicketUpdate,
    TicketUpdateKind,
};
use crate::time::current_unix_ms;

/// Production GitHub [`TicketTracker`] adapter wrapping [`GitHubAppClient`] (`Factory`) and
/// optional [`GhCliOperatorClient`] (`Operator`).
pub struct GitHubTicketTracker {
    tracker_id: TicketTrackerId,
    web_base_url: String,
    default_repository: Option<RepositoryRef>,
    app_client: Arc<GitHubAppClient>,
    operator_client: Option<Arc<GhCliOperatorClient>>,
}

impl GitHubTicketTracker {
    pub fn new(app_client: Arc<GitHubAppClient>) -> Self {
        Self {
            tracker_id: TicketTrackerId::github(),
            web_base_url: DEFAULT_GITHUB_WEB_BASE_URL.to_string(),
            default_repository: None,
            app_client,
            operator_client: None,
        }
    }

    pub fn with_tracker_id(mut self, tracker_id: TicketTrackerId) -> Self {
        self.tracker_id = tracker_id;
        self
    }

    pub fn with_web_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.web_base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    pub fn with_default_repository(mut self, repository: RepositoryRef) -> Self {
        self.default_repository = Some(repository);
        self
    }

    pub fn with_operator_client(mut self, client: Arc<GhCliOperatorClient>) -> Self {
        self.operator_client = Some(client);
        self
    }

    /// Resolve `(owner, repo, issue_number)` from a [`TicketRef`] using:
    /// 1. `<owner>/<repo>#<number>` in `ticket.ticket_id`,
    /// 2. `.../<owner>/<repo>/issues/<number>` in `ticket.web_url`, or
    /// 3. `self.default_repository` paired with numeric `ticket.ticket_id`.
    pub fn resolve_ticket_coordinates(
        &self,
        ticket: &TicketRef,
    ) -> Result<(String, String, u64), TicketTrackerError> {
        if let Some((repo_part, num_part)) = ticket.ticket_id.split_once('#')
            && let Some((owner, repo)) = repo_part.split_once('/')
            && !owner.is_empty()
            && !repo.is_empty()
            && !repo.contains('/')
            && let Ok(num) = num_part.parse::<u64>()
        {
            return Ok((owner.to_string(), repo.to_string(), num));
        }

        if let Some(url) = ticket.web_url.as_deref()
            && let Some(coords) = parse_github_issue_web_url(url)
        {
            return Ok(coords);
        }

        if let Some(default_repo) = &self.default_repository
            && let Some((owner, repo)) = default_repo.owner_and_repo()
            && let Ok(num) = ticket.ticket_id.parse::<u64>()
        {
            return Ok((owner.to_string(), repo.to_string(), num));
        }

        Err(TicketTrackerError::InvalidTarget(format!(
            "cannot resolve GitHub owner/repo#number from ticket_id='{}' (configure default_repository or include web_url)",
            ticket.ticket_id
        )))
    }

    fn map_github_error(err: GitHubError) -> TicketTrackerError {
        match err {
            GitHubError::RateLimited {
                retry_after,
                message,
                ..
            } => TicketTrackerError::RateLimited {
                retry_after_secs: retry_after.as_secs().max(1),
                message,
            },
            GitHubError::Api { status: 404, message } => TicketTrackerError::NotFound(message),
            other => TicketTrackerError::Provider(other.to_string()),
        }
    }

    fn require_operator_client(
        &self,
        operation: &'static str,
    ) -> Result<Arc<GhCliOperatorClient>, TicketTrackerError> {
        self.operator_client.clone().ok_or_else(|| {
            TicketTrackerError::Configuration(format!(
                "operator authority requested for '{operation}' but no GhCliOperatorClient is configured (refusing to fall back to Factory App credentials)"
            ))
        })
    }

    fn map_operator_error(err: GhOperatorError) -> TicketTrackerError {
        match err {
            GhOperatorError::Validation(msg) => TicketTrackerError::InvalidTarget(msg),
            other => TicketTrackerError::Provider(other.to_string()),
        }
    }
}

impl TicketTracker for GitHubTicketTracker {
    fn tracker_id(&self) -> &TicketTrackerId {
        &self.tracker_id
    }

    fn adapter_kind(&self) -> TicketTrackerAdapterKind {
        TicketTrackerAdapterKind::Github
    }

    fn descriptor(&self) -> tsf_policy::console_contracts_v2::TicketTrackerDescriptor {
        crate::ticket_tracker::ticket_tracker_descriptor_from_config(
            &self.tracker_id,
            &tsf_policy::config::TicketTrackerConfig {
                adapter: TicketTrackerAdapterKind::Github,
                base_url: Some(self.web_base_url.clone()),
                credential_account: None,
            },
        )
    }

    fn ticket_web_url(&self, repository: &str, ticket_id: &str) -> String {
        let num = ticket_id
            .rsplit_once('#')
            .map(|(_, n)| n)
            .unwrap_or(ticket_id)
            .trim();
        crate::git_host::join_encoded_provider_url(&self.web_base_url, repository, &["issues", num])
            .unwrap_or_default()
    }

    fn read<'a>(&'a self, ticket: &'a TicketRef) -> BoxTicketTrackerFuture<'a, TicketSnapshot> {
        Box::pin(async move {
            let (owner, repo, issue_number) = self.resolve_ticket_coordinates(ticket)?;
            let detail = HumanSurface::get_issue(
                self.app_client.as_ref(),
                &owner,
                &repo,
                issue_number,
            )
            .await
            .map_err(Self::map_github_error)?;
            let comments_raw = HumanSurface::list_issue_comments(
                self.app_client.as_ref(),
                &owner,
                &repo,
                issue_number,
            )
            .await
            .map_err(Self::map_github_error)?;
            let open_blockers = match HumanSurface::count_open_blockers(
                self.app_client.as_ref(),
                &owner,
                &repo,
                issue_number,
            )
            .await
            {
                Ok(count) => Some(count),
                Err(err) => match detail.summary_blocked_by {
                    Some(fallback) => Some(fallback),
                    None => return Err(Self::map_github_error(err)),
                },
            };

            let repo_slug = format!("{owner}/{repo}");
            let mut out_ticket = ticket.clone();
            if out_ticket.web_url.is_none() {
                out_ticket.web_url = Some(self.ticket_web_url(&repo_slug, &issue_number.to_string()));
            }
            let repo_ref = self.default_repository.clone().or_else(|| {
                RepositoryRef::new(
                    tsf_policy::identity::GitHostId::github(),
                    repo_slug.clone(),
                    Some(format!("{}/{repo_slug}", self.web_base_url)),
                )
                .ok()
            });

            Ok(TicketSnapshot {
                ticket: out_ticket,
                repository: repo_ref,
                title: detail.title,
                body: detail.body,
                state: detail.state,
                labels: detail.labels,
                comments: comments_raw
                    .into_iter()
                    .map(|c| TicketCommentSnapshot {
                        comment_id: c.id.to_string(),
                        author: c.author,
                        is_bot: c.is_bot,
                        body: c.body,
                    })
                    .collect(),
                open_blocker_count: open_blockers,
            })
        })
    }

    fn reconcile_plan<'a>(
        &'a self,
        plan: &'a AuthorizedTicketPlan,
    ) -> BoxTicketTrackerFuture<'a, PlanReceipt> {
        Box::pin(async move {
            let (owner, repo) = plan.repository.owner_and_repo().ok_or_else(|| {
                TicketTrackerError::InvalidTarget(format!(
                    "GitHub repository '{}' must be '<owner>/<repo>'",
                    plan.repository.repository
                ))
            })?;
            let parent_num = parse_issue_number(&plan.parent.ticket_id)?;

            match plan.authority {
                AuthorityContext::Factory => {
                    // Fetch existing repository issues strictly via Factory App client so
                    // reconciliation is idempotent by stable_key marker.
                    let existing = HumanSurface::list_repo_issues_detailed(
                        self.app_client.as_ref(),
                        owner,
                        repo,
                    )
                    .await
                    .map_err(Self::map_github_error)?;

                    let mut key_to_issue: BTreeMap<String, (u64, u64)> = BTreeMap::new();
                    let mut created_tickets = Vec::new();
                    let mut updated_tickets = Vec::new();

                    for item in &plan.items {
                        let marker = plan_item_marker(&item.stable_key);
                        let body_with_marker = if item.body.contains(&marker) {
                            item.body.clone()
                        } else {
                            format!("{marker}\n\n{}", item.body)
                        };

                        let matched = find_existing_plan_item(
                            &existing,
                            |iss| iss.body.as_str(),
                            parent_num,
                            item,
                            &marker,
                        );

                        let summary = match matched {
                            Some(curr) => {
                                let updated = HumanSurface::update_issue_ticket(
                                    self.app_client.as_ref(),
                                    owner,
                                    repo,
                                    curr.number,
                                    &item.title,
                                    &body_with_marker,
                                )
                                .await
                                .map_err(Self::map_github_error)?;
                                updated_tickets.push(TicketRef {
                                    tracker: self.tracker_id.clone(),
                                    ticket_id: updated.number.to_string(),
                                    display_key: format!("#{}", updated.number),
                                    web_url: Some(self.ticket_web_url(
                                        &plan.repository.repository,
                                        &updated.number.to_string(),
                                    )),
                                });
                                updated
                            }
                            None => {
                                let created = HumanSurface::create_sub_issue_ticket(
                                    self.app_client.as_ref(),
                                    owner,
                                    repo,
                                    &item.title,
                                    &body_with_marker,
                                    &item.labels,
                                )
                                .await
                                .map_err(Self::map_github_error)?;
                                created_tickets.push(TicketRef {
                                    tracker: self.tracker_id.clone(),
                                    ticket_id: created.number.to_string(),
                                    display_key: format!("#{}", created.number),
                                    web_url: Some(self.ticket_web_url(
                                        &plan.repository.repository,
                                        &created.number.to_string(),
                                    )),
                                });
                                created
                            }
                        };

                        HumanSurface::add_sub_issue_link(
                            self.app_client.as_ref(),
                            owner,
                            repo,
                            parent_num,
                            summary.id,
                        )
                        .await
                        .map_err(Self::map_github_error)?;

                        key_to_issue.insert(item.stable_key.clone(), (summary.number, summary.id));
                    }

                    // Link native `blocked_by` edges strictly via Factory App client.
                    let mut linked_dependencies = 0usize;
                    for item in &plan.items {
                        let Some(&(child_number, _)) = key_to_issue.get(&item.stable_key) else {
                            continue;
                        };
                        for blocker_key in &item.blocked_by_keys {
                            let Some(&(_, blocker_db_id)) = key_to_issue.get(blocker_key) else {
                                continue;
                            };
                            HumanSurface::add_blocked_by_dependency(
                                self.app_client.as_ref(),
                                owner,
                                repo,
                                child_number,
                                blocker_db_id,
                            )
                            .await
                            .map_err(Self::map_github_error)?;
                            linked_dependencies += 1;
                        }
                    }

                    Ok(PlanReceipt {
                        parent: plan.parent.clone(),
                        created_tickets,
                        updated_tickets,
                        linked_dependencies,
                    })
                }
                AuthorityContext::Operator => {
                    // Operator-authorized plan reconciliation MUST execute strictly through the
                    // configured operator `gh` client — NEVER touching `self.app_client`!
                    let op = self.require_operator_client("reconcile_plan")?;
                    let owner_s = owner.to_string();
                    let repo_s = repo.to_string();
                    let repo_slug = plan.repository.repository.clone();
                    let tracker_id = self.tracker_id.clone();
                    let web_base_url = self.web_base_url.clone();
                    let parent = plan.parent.clone();
                    let items = plan.items.clone();

                    tokio::task::spawn_blocking(move || {
                        let ticket_url = |num: u64| {
                            format!(
                                "{}/{}/issues/{num}",
                                web_base_url,
                                repo_slug.trim_matches('/')
                            )
                        };

                        let existing = op
                            .list_repo_issues_detailed(&owner_s, &repo_s)
                            .map_err(Self::map_operator_error)?;

                        let mut key_to_issue: BTreeMap<String, (u64, u64)> = BTreeMap::new();
                        let mut created_tickets = Vec::new();
                        let mut updated_tickets = Vec::new();

                        for item in &items {
                            let marker = plan_item_marker(&item.stable_key);
                            let body_with_marker = if item.body.contains(&marker) {
                                item.body.clone()
                            } else {
                                format!("{marker}\n\n{}", item.body)
                            };

                            let matched = find_existing_plan_item(
                                &existing,
                                |iss| iss.body.as_str(),
                                parent_num,
                                item,
                                &marker,
                            );

                            let summary = match matched {
                                Some(curr) => {
                                    let updated = op
                                        .update_issue_ticket(
                                            &owner_s,
                                            &repo_s,
                                            curr.number,
                                            &item.title,
                                            &body_with_marker,
                                        )
                                        .map_err(Self::map_operator_error)?;
                                    if !item.labels.is_empty() {
                                        op.add_labels(
                                            &owner_s,
                                            &repo_s,
                                            updated.number,
                                            &item.labels,
                                        )
                                        .map_err(Self::map_operator_error)?;
                                    }
                                    updated_tickets.push(TicketRef {
                                        tracker: tracker_id.clone(),
                                        ticket_id: updated.number.to_string(),
                                        display_key: format!("#{}", updated.number),
                                        web_url: Some(ticket_url(updated.number)),
                                    });
                                    updated
                                }
                                None => {
                                    let created = op
                                        .create_sub_issue_ticket(
                                            &owner_s,
                                            &repo_s,
                                            &item.title,
                                            &body_with_marker,
                                            &item.labels,
                                        )
                                        .map_err(Self::map_operator_error)?;
                                    created_tickets.push(TicketRef {
                                        tracker: tracker_id.clone(),
                                        ticket_id: created.number.to_string(),
                                        display_key: format!("#{}", created.number),
                                        web_url: Some(ticket_url(created.number)),
                                    });
                                    created
                                }
                            };

                            op.add_sub_issue_link(&owner_s, &repo_s, parent_num, summary.id)
                                .map_err(Self::map_operator_error)?;

                            key_to_issue
                                .insert(item.stable_key.clone(), (summary.number, summary.id));
                        }

                        let mut linked_dependencies = 0usize;
                        for item in &items {
                            let Some(&(child_number, _)) = key_to_issue.get(&item.stable_key)
                            else {
                                continue;
                            };
                            for blocker_key in &item.blocked_by_keys {
                                let Some(&(_, blocker_db_id)) = key_to_issue.get(blocker_key)
                                else {
                                    continue;
                                };
                                op.add_blocked_by_dependency(
                                    &owner_s,
                                    &repo_s,
                                    child_number,
                                    blocker_db_id,
                                )
                                .map_err(Self::map_operator_error)?;
                                linked_dependencies += 1;
                            }
                        }

                        Ok(PlanReceipt {
                            parent,
                            created_tickets,
                            updated_tickets,
                            linked_dependencies,
                        })
                    })
                    .await
                    .map_err(|e| TicketTrackerError::Provider(e.to_string()))?
                }
            }
        })
    }

    fn reconcile_dependencies<'a>(
        &'a self,
        parent: &'a TicketRef,
    ) -> BoxTicketTrackerFuture<'a, DependencySnapshot> {
        Box::pin(async move {
            let (owner, repo, parent_num) = self.resolve_ticket_coordinates(parent)?;
            let repo_slug = format!("{owner}/{repo}");
            let sub_issues = HumanSurface::list_sub_issues(
                self.app_client.as_ref(),
                &owner,
                &repo,
                parent_num,
            )
            .await
            .map_err(Self::map_github_error)?;

            let mut sub_tickets = Vec::with_capacity(sub_issues.len());
            let mut edges = Vec::new();
            for sub in &sub_issues {
                let sub_ref = TicketRef {
                    tracker: self.tracker_id.clone(),
                    ticket_id: sub.number.to_string(),
                    display_key: format!("#{}", sub.number),
                    web_url: Some(self.ticket_web_url(&repo_slug, &sub.number.to_string())),
                };
                let blockers = HumanSurface::list_blocked_by_dependencies(
                    self.app_client.as_ref(),
                    &owner,
                    &repo,
                    sub.number,
                )
                .await
                .map_err(Self::map_github_error)?;
                for blocker in blockers {
                    let blocker_ref = TicketRef {
                        tracker: self.tracker_id.clone(),
                        ticket_id: blocker.number.to_string(),
                        display_key: format!("#{}", blocker.number),
                        web_url: Some(self.ticket_web_url(&repo_slug, &blocker.number.to_string())),
                    };
                    let blocker_open =
                        blocker.state.is_empty() || blocker.state.eq_ignore_ascii_case("open");
                    edges.push(DependencyEdge {
                        ticket: sub_ref.clone(),
                        blocked_by: blocker_ref,
                        blocker_open,
                    });
                }
                sub_tickets.push(sub_ref);
            }

            Ok(DependencySnapshot {
                parent: parent.clone(),
                sub_tickets,
                edges,
                native_dependencies_supported: true,
            })
        })
    }

    fn list_open_tickets<'a>(
        &'a self,
        repository: &'a RepositoryRef,
    ) -> BoxTicketTrackerFuture<'a, Vec<TicketSnapshot>> {
        Box::pin(async move {
            let (owner, repo) = repository
                .repository
                .split_once('/')
                .filter(|(o, r)| !o.trim().is_empty() && !r.trim().is_empty() && !r.contains('/'))
                .ok_or_else(|| {
                    TicketTrackerError::InvalidTarget(format!(
                        "invalid repository '{}': expected 'owner/repo'",
                        repository.repository
                    ))
                })?;
            let issues = HumanSurface::list_repo_issues_detailed(self.app_client.as_ref(), owner, repo)
                .await
                .map_err(Self::map_github_error)?;
            let mut out = Vec::new();
            for issue in issues {
                if !issue.state.eq_ignore_ascii_case("open") {
                    continue;
                }
                let raw_comments = HumanSurface::list_issue_comments(
                    self.app_client.as_ref(),
                    owner,
                    repo,
                    issue.number,
                )
                .await
                .map_err(Self::map_github_error)?;
                let comments = raw_comments
                    .into_iter()
                    .map(|c| TicketCommentSnapshot {
                        comment_id: c.id.to_string(),
                        author: c.author,
                        is_bot: c.is_bot,
                        body: c.body,
                    })
                    .collect();
                let num_str = issue.number.to_string();
                out.push(TicketSnapshot {
                    ticket: TicketRef {
                        tracker: self.tracker_id.clone(),
                        ticket_id: format!("{owner}/{repo}#{num_str}"),
                        display_key: format!("#{num_str}"),
                        web_url: Some(self.ticket_web_url(&repository.repository, &num_str)),
                    },
                    repository: Some(repository.clone()),
                    title: issue.title,
                    body: issue.body,
                    state: issue.state,
                    labels: issue.labels,
                    comments,
                    open_blocker_count: None,
                });
            }
            Ok(out)
        })
    }

    fn publish_update<'a>(
        &'a self,
        update: &'a TicketUpdate,
    ) -> BoxTicketTrackerFuture<'a, PublicationReceipt> {
        Box::pin(async move {
            let (owner, repo) = update.repository.owner_and_repo().ok_or_else(|| {
                TicketTrackerError::InvalidTarget(format!(
                    "GitHub repository '{}' must be '<owner>/<repo>'",
                    update.repository.repository
                ))
            })?;
            let issue_number = parse_issue_number(&update.ticket.ticket_id)?;
            let now_ms = current_unix_ms();

            match (&update.authority, &update.kind) {
                (
                    AuthorityContext::Factory,
                    TicketUpdateKind::PinnedStatusComment { workitem_id, body },
                ) => {
                    let comment_id = HumanSurface::upsert_pinned_status_comment(
                        self.app_client.as_ref(),
                        owner,
                        repo,
                        issue_number,
                        workitem_id,
                        body,
                    )
                    .await
                    .map_err(Self::map_github_error)?;
                    Ok(PublicationReceipt {
                        external_id: format!("ticket/{owner}/{repo}/{issue_number}/pinned"),
                        external_check_id: Some(comment_id.to_string()),
                        published_sha: String::new(),
                        context_name: "ticket/pinned-status".into(),
                        published_at_ms: now_ms,
                    })
                }
                (AuthorityContext::Operator, TicketUpdateKind::PinnedStatusComment { .. }) => {
                    Err(TicketTrackerError::UnauthorizedAuthority {
                        operation: "publish_update(pinned_status_comment)",
                        expected: AuthorityContext::Factory,
                        actual: AuthorityContext::Operator,
                    })
                }
                (AuthorityContext::Factory, TicketUpdateKind::Comment { body }) => {
                    let comment_id = HumanSurface::create_comment(
                        self.app_client.as_ref(),
                        owner,
                        repo,
                        issue_number,
                        body,
                    )
                    .await
                    .map_err(Self::map_github_error)?;
                    Ok(PublicationReceipt {
                        external_id: format!("ticket/{owner}/{repo}/{issue_number}/comment/{comment_id}"),
                        external_check_id: Some(comment_id.to_string()),
                        published_sha: String::new(),
                        context_name: "ticket/comment".into(),
                        published_at_ms: now_ms,
                    })
                }
                (AuthorityContext::Operator, TicketUpdateKind::Comment { body }) => {
                    let op = self.require_operator_client("publish_update(comment)")?;
                    let owner_s = owner.to_string();
                    let repo_s = repo.to_string();
                    let body_s = body.clone();
                    let receipt = tokio::task::spawn_blocking(move || {
                        op.post_issue_comment(&owner_s, &repo_s, issue_number, &body_s)
                    })
                    .await
                    .map_err(|e| TicketTrackerError::Provider(e.to_string()))?
                    .map_err(Self::map_operator_error)?;
                    Ok(PublicationReceipt {
                        external_id: format!(
                            "ticket/{owner}/{repo}/{issue_number}/comment/{}",
                            receipt.comment_id
                        ),
                        external_check_id: Some(receipt.comment_id.to_string()),
                        published_sha: String::new(),
                        context_name: "ticket/comment".into(),
                        published_at_ms: now_ms,
                    })
                }
                (AuthorityContext::Factory, TicketUpdateKind::AddLabels { labels }) => {
                    HumanSurface::add_labels(
                        self.app_client.as_ref(),
                        owner,
                        repo,
                        issue_number,
                        labels,
                    )
                    .await
                    .map_err(Self::map_github_error)?;
                    Ok(PublicationReceipt {
                        external_id: format!("ticket/{owner}/{repo}/{issue_number}/labels"),
                        external_check_id: None,
                        published_sha: String::new(),
                        context_name: "ticket/labels".into(),
                        published_at_ms: now_ms,
                    })
                }
                (AuthorityContext::Operator, TicketUpdateKind::AddLabels { labels }) => {
                    let op = self.require_operator_client("publish_update(add_labels)")?;
                    let owner_s = owner.to_string();
                    let repo_s = repo.to_string();
                    let labels_owned = labels.clone();
                    tokio::task::spawn_blocking(move || {
                        op.add_labels(&owner_s, &repo_s, issue_number, &labels_owned)
                    })
                    .await
                    .map_err(|e| TicketTrackerError::Provider(e.to_string()))?
                    .map_err(Self::map_operator_error)?;
                    Ok(PublicationReceipt {
                        external_id: format!("ticket/{owner}/{repo}/{issue_number}/labels"),
                        external_check_id: None,
                        published_sha: String::new(),
                        context_name: "ticket/labels".into(),
                        published_at_ms: now_ms,
                    })
                }
                (AuthorityContext::Factory, TicketUpdateKind::RemoveLabel { label }) => {
                    HumanSurface::remove_label(
                        self.app_client.as_ref(),
                        owner,
                        repo,
                        issue_number,
                        label,
                    )
                    .await
                    .map_err(Self::map_github_error)?;
                    Ok(PublicationReceipt {
                        external_id: format!("ticket/{owner}/{repo}/{issue_number}/remove-label"),
                        external_check_id: None,
                        published_sha: String::new(),
                        context_name: "ticket/labels".into(),
                        published_at_ms: now_ms,
                    })
                }
                (AuthorityContext::Operator, TicketUpdateKind::RemoveLabel { label }) => {
                    let op = self.require_operator_client("publish_update(remove_label)")?;
                    let owner_s = owner.to_string();
                    let repo_s = repo.to_string();
                    let label_s = label.clone();
                    tokio::task::spawn_blocking(move || {
                        op.remove_label(&owner_s, &repo_s, issue_number, &label_s)
                    })
                    .await
                    .map_err(|e| TicketTrackerError::Provider(e.to_string()))?
                    .map_err(Self::map_operator_error)?;
                    Ok(PublicationReceipt {
                        external_id: format!("ticket/{owner}/{repo}/{issue_number}/remove-label"),
                        external_check_id: None,
                        published_sha: String::new(),
                        context_name: "ticket/labels".into(),
                        published_at_ms: now_ms,
                    })
                }
                (AuthorityContext::Factory, TicketUpdateKind::Close { .. }) => {
                    HumanSurface::close_issue(self.app_client.as_ref(), owner, repo, issue_number)
                        .await
                        .map_err(Self::map_github_error)?;
                    Ok(PublicationReceipt {
                        external_id: format!("ticket/{owner}/{repo}/{issue_number}/close"),
                        external_check_id: None,
                        published_sha: String::new(),
                        context_name: "ticket/close".into(),
                        published_at_ms: now_ms,
                    })
                }
                (AuthorityContext::Operator, TicketUpdateKind::Close { reason }) => {
                    let op = self.require_operator_client("publish_update(close)")?;
                    let owner_s = owner.to_string();
                    let repo_s = repo.to_string();
                    let reason_s = reason.clone();
                    tokio::task::spawn_blocking(move || {
                        op.close_issue(&owner_s, &repo_s, issue_number, reason_s.as_deref())
                    })
                    .await
                    .map_err(|e| TicketTrackerError::Provider(e.to_string()))?
                    .map_err(Self::map_operator_error)?;
                    Ok(PublicationReceipt {
                        external_id: format!("ticket/{owner}/{repo}/{issue_number}/close"),
                        external_check_id: None,
                        published_sha: String::new(),
                        context_name: "ticket/close".into(),
                        published_at_ms: now_ms,
                    })
                }
            }
        })
    }
}

fn plan_item_marker(stable_key: &str) -> String {
    format!("<!-- tsf-plan-item: {} -->", stable_key.trim())
}

/// Two-pass match for an existing repository issue during `reconcile_plan`:
/// 1. Pass 1: check ALL issues for an exact `<!-- tsf-plan-item: <stable_key> -->` marker FIRST.
/// 2. Pass 2: ONLY if no exact `tsf-plan-item` match exists, fall back to the legacy parent-scoped
///    `<!-- tsf-decompose: parent=<parent_num> node=<slug> -->` marker so pre-upgrade Decompose
///    children are adopted cleanly without letting an earlier-listed legacy ticket shadow an exact match.
fn find_existing_plan_item<'a, T>(
    existing: &'a [T],
    body_of: impl Fn(&T) -> &str,
    parent_num: u64,
    item: &crate::ticket_tracker::PlannedTicketItem,
    plan_marker: &str,
) -> Option<&'a T> {
    if let Some(exact) = existing
        .iter()
        .find(|iss| body_of(iss).contains(plan_marker))
    {
        return Some(exact);
    }

    existing
        .iter()
        .find(|iss| matches_legacy_decompose_plan_item(body_of(iss), parent_num, item))
}

fn matches_legacy_decompose_plan_item(
    existing_body: &str,
    parent_num: u64,
    item: &crate::ticket_tracker::PlannedTicketItem,
) -> bool {
    // Derive expected legacy decompose node slug from either `stable_key` (`decompose:<parent>:<slug>`)
    // or the rendered `<!-- tsf-decompose: parent=<parent> node=<slug> -->` marker in `item.body`.
    let expected_slug = item
        .stable_key
        .trim()
        .strip_prefix(&format!("decompose:{parent_num}:"))
        .filter(|s| validate_decompose_node_slug(s).is_ok())
        .map(str::to_string)
        .or_else(|| {
            parse_decompose_marker(&item.body)
                .filter(|m| m.parent_issue_number == parent_num)
                .map(|m| m.node_slug)
        });

    if let Some(ref slug) = expected_slug
        && let Some(existing_marker) = parse_decompose_marker(existing_body)
        && existing_marker.parent_issue_number == parent_num
        && existing_marker.node_slug == *slug
    {
        return true;
    }

    false
}

fn parse_issue_number(raw: &str) -> Result<u64, TicketTrackerError> {
    let tail = raw.rsplit_once('#').map(|(_, n)| n).unwrap_or(raw).trim();
    tail.parse::<u64>().map_err(|_| {
        TicketTrackerError::InvalidTarget(format!(
            "GitHub ticket_id '{raw}' must resolve to a numeric issue number"
        ))
    })
}

fn parse_github_issue_web_url(url: &str) -> Option<(String, String, u64)> {
    let trimmed = url.trim().trim_end_matches('/');
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() >= 4 && parts[parts.len() - 2] == "issues" {
        let num = parts[parts.len() - 1].parse::<u64>().ok()?;
        let repo = parts[parts.len() - 3];
        let owner = parts[parts.len() - 4];
        if !owner.is_empty() && !repo.is_empty() {
            return Some((owner.to_string(), repo.to_string(), num));
        }
    }
    None
}
