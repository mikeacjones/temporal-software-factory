//! Forgejo implementation of the narrow [`TicketTracker`] adapter seam (ADR-0020, Spec §2.7).
//!
//! Strictly decoupled from [`crate::git_host::GitHost`] so a Project can pair any Git host
//! (such as GitHub) with a Forgejo Ticket tracker (or pair Forgejo with Forgejo) while preserving
//! strict [`AuthorityContext::Factory`] vs [`AuthorityContext::Operator`] credential separation,
//! idempotent plan reconciliation, and native Forgejo issue dependency linking.

use std::collections::BTreeMap;
use std::sync::Arc;

use tsf_policy::config::TicketTrackerAdapterKind;
use tsf_policy::decompose::{parse_decompose_marker, validate_decompose_node_slug};
use tsf_policy::identity::{GitHostId, RepositoryRef, TicketRef, TicketTrackerId};
use tsf_policy::trigger::{AuthorityContext, PublicationReceipt};

use crate::forgejo_client::{
    ForgejoClient, ForgejoCreateIssue, ForgejoError, ForgejoIssue, ForgejoIssueDependencyRef,
    ForgejoUpdateIssue,
};
use crate::ticket_tracker::{
    AuthorizedTicketPlan, BoxTicketTrackerFuture, DependencyEdge, DependencySnapshot, PlanReceipt,
    PlannedTicketItem, TicketCommentSnapshot, TicketSnapshot, TicketTracker, TicketTrackerError,
    TicketUpdate, TicketUpdateKind,
};
use crate::time::current_unix_ms;

/// Production Forgejo [`TicketTracker`] adapter backed by [`ForgejoClient`].
pub struct ForgejoTicketTracker {
    tracker_id: TicketTrackerId,
    web_base_url: String,
    git_host_id: Option<GitHostId>,
    default_repository: Option<RepositoryRef>,
    client: Arc<ForgejoClient>,
}

impl ForgejoTicketTracker {
    /// Construct a new [`ForgejoTicketTracker`] for `tracker_id` using `client.base_url()` as its
    /// canonical web origin.
    pub fn new(tracker_id: TicketTrackerId, client: Arc<ForgejoClient>) -> Self {
        let web_base_url = client.base_url().trim_end_matches('/').to_string();
        Self {
            tracker_id,
            web_base_url,
            git_host_id: None,
            default_repository: None,
            client,
        }
    }

    /// Override the canonical web origin used to synthesize ticket `web_url` fields.
    pub fn with_web_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.web_base_url = base_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Explicitly configure the [`GitHostId`] associated with repositories returned on
    /// [`TicketSnapshot::repository`] (never inferred from `tracker_id`).
    pub fn with_git_host_id(mut self, git_host_id: GitHostId) -> Self {
        self.git_host_id = Some(git_host_id);
        self
    }

    /// Set the default repository used when resolving bare numeric `ticket_id` values.
    pub fn with_default_repository(mut self, repository: RepositoryRef) -> Self {
        self.default_repository = Some(repository);
        self
    }

    /// Underlying [`ForgejoClient`].
    pub fn client(&self) -> &Arc<ForgejoClient> {
        &self.client
    }

    fn validate_tracker(&self, ticket: &TicketRef) -> Result<(), TicketTrackerError> {
        if ticket.tracker != self.tracker_id {
            return Err(TicketTrackerError::InvalidTarget(format!(
                "ticket tracker '{}' does not match ForgejoTicketTracker '{}'",
                ticket.tracker, self.tracker_id
            )));
        }
        Ok(())
    }

    /// Resolve `(owner, repo, issue_number)` from a [`TicketRef`] while validating tracker identity
    /// and failing closed on malformed qualified IDs or conflicting coordinates between `ticket_id`
    /// and `web_url`.
    pub fn resolve_ticket_coordinates(
        &self,
        ticket: &TicketRef,
    ) -> Result<(String, String, u64), TicketTrackerError> {
        self.validate_tracker(ticket)?;

        let trimmed_id = ticket.ticket_id.trim();
        let has_qualified_sep = trimmed_id.contains('/') || trimmed_id.contains('#');
        let id_qualified = if has_qualified_sep {
            let parsed = parse_qualified_ticket_id(trimmed_id).ok_or_else(|| {
                TicketTrackerError::InvalidTarget(format!(
                    "malformed qualified Forgejo ticket_id '{}'; expected '<owner>/<repo>#<positive_number>'",
                    ticket.ticket_id
                ))
            })?;
            Some(parsed)
        } else {
            None
        };
        let id_bare_num = if !has_qualified_sep {
            let num = trimmed_id.parse::<u64>().map_err(|_| {
                TicketTrackerError::InvalidTarget(format!(
                    "Forgejo ticket_id '{}' must be a positive issue number or '<owner>/<repo>#<number>'",
                    ticket.ticket_id
                ))
            })?;
            if num == 0 {
                return Err(TicketTrackerError::InvalidTarget(format!(
                    "Forgejo ticket_id '{}' must be > 0",
                    ticket.ticket_id
                )));
            }
            Some(num)
        } else {
            None
        };
        let url_coords = ticket
            .web_url
            .as_deref()
            .and_then(parse_forgejo_issue_web_url);

        if let (Some((io, ir, inum)), Some((uo, ur, unum))) = (&id_qualified, &url_coords)
            && (!io.eq_ignore_ascii_case(uo) || !ir.eq_ignore_ascii_case(ur) || inum != unum)
        {
            return Err(TicketTrackerError::InvalidTarget(format!(
                "conflicting Forgejo ticket coordinates between ticket_id '{}' and web_url '{}'",
                ticket.ticket_id,
                ticket.web_url.as_deref().unwrap_or("")
            )));
        }

        if let (Some(num), Some((_, _, unum))) = (id_bare_num, &url_coords)
            && num != *unum
        {
            return Err(TicketTrackerError::InvalidTarget(format!(
                "conflicting Forgejo ticket number between ticket_id '{}' and web_url '{}'",
                ticket.ticket_id,
                ticket.web_url.as_deref().unwrap_or("")
            )));
        }

        if let Some(coords) = id_qualified {
            return Ok(coords);
        }

        if let Some(coords) = url_coords {
            return Ok(coords);
        }

        if let Some(default_repo) = &self.default_repository
            && let Some((owner, repo)) = default_repo.owner_and_repo()
            && let Some(num) = id_bare_num
        {
            return Ok((owner.to_string(), repo.to_string(), num));
        }

        Err(TicketTrackerError::InvalidTarget(format!(
            "cannot resolve Forgejo owner/repo#number from ticket_id='{}' (configure default_repository or include web_url)",
            ticket.ticket_id
        )))
    }

    fn resolve_target_repo_and_issue(
        &self,
        repository: &RepositoryRef,
        ticket: &TicketRef,
    ) -> Result<(String, String, u64), TicketTrackerError> {
        self.validate_tracker(ticket)?;
        let (owner, repo) = repository.owner_and_repo().ok_or_else(|| {
            TicketTrackerError::InvalidTarget(format!(
                "Forgejo repository '{}' must be '<owner>/<repo>'",
                repository.repository
            ))
        })?;
        let issue_num = parse_issue_number(&ticket.ticket_id)?;

        // If ticket_id or web_url embeds explicit `<owner>/<repo>`, verify it matches `repository`.
        if let Some((to, tr, tnum)) = parse_qualified_ticket_id(&ticket.ticket_id)
            && (!to.eq_ignore_ascii_case(owner) || !tr.eq_ignore_ascii_case(repo) || tnum != issue_num)
        {
            return Err(TicketTrackerError::InvalidTarget(format!(
                "ticket_id '{}' conflicts with repository '{}'",
                ticket.ticket_id, repository.repository
            )));
        }
        if let Some(url) = ticket.web_url.as_deref()
            && let Some((uo, ur, unum)) = parse_forgejo_issue_web_url(url)
            && (!uo.eq_ignore_ascii_case(owner) || !ur.eq_ignore_ascii_case(repo) || unum != issue_num)
        {
            return Err(TicketTrackerError::InvalidTarget(format!(
                "ticket web_url '{url}' conflicts with repository '{}' or ticket_id '{}'",
                repository.repository, ticket.ticket_id
            )));
        }

        Ok((owner.to_string(), repo.to_string(), issue_num))
    }

    fn map_forgejo_error(err: ForgejoError) -> TicketTrackerError {
        match err {
            ForgejoError::MissingAuthorityToken { .. } => {
                TicketTrackerError::Configuration(err.to_string())
            }
            ForgejoError::RateLimited {
                retry_after_secs,
                message,
            } => TicketTrackerError::RateLimited {
                retry_after_secs,
                message,
            },
            ForgejoError::Api {
                status: 404,
                message,
            } => TicketTrackerError::NotFound(message),
            other => TicketTrackerError::Provider(other.to_string()),
        }
    }
}

impl TicketTracker for ForgejoTicketTracker {
    fn tracker_id(&self) -> &TicketTrackerId {
        &self.tracker_id
    }

    fn adapter_kind(&self) -> TicketTrackerAdapterKind {
        TicketTrackerAdapterKind::Forgejo
    }

    fn descriptor(&self) -> tsf_policy::console_contracts_v2::TicketTrackerDescriptor {
        crate::ticket_tracker::ticket_tracker_descriptor_from_config(
            &self.tracker_id,
            &tsf_policy::config::TicketTrackerConfig {
                adapter: TicketTrackerAdapterKind::Forgejo,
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
            let issue = self
                .client
                .get_issue(&owner, &repo, issue_number, AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;
            let comments_raw = self
                .client
                .list_issue_comments(&owner, &repo, issue_number, AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;
            let dependencies = self
                .client
                .list_issue_dependencies(&owner, &repo, issue_number, AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;

            let open_blocker_count = dependencies
                .iter()
                .filter(|d| d.state.is_empty() || d.state.eq_ignore_ascii_case("open"))
                .count() as u32;

            let repo_slug = format!("{owner}/{repo}");
            let mut out_ticket = ticket.clone();
            if out_ticket.web_url.is_none() {
                out_ticket.web_url = if !issue.html_url.trim().is_empty() {
                    Some(issue.html_url)
                } else {
                    Some(self.ticket_web_url(&repo_slug, &issue_number.to_string()))
                };
            }
            // Resolve `TicketSnapshot.repository` strictly from explicitly configured `git_host_id`
            // or `default_repository.git_host` (NEVER inferring `GitHostId` from `self.tracker_id`),
            // always paired with the ACTUAL fetched `(owner, repo)` slug.
            let configured_git_host = self
                .git_host_id
                .clone()
                .or_else(|| self.default_repository.as_ref().map(|r| r.git_host.clone()));
            let repo_ref = configured_git_host.and_then(|host_id| {
                RepositoryRef::new(
                    host_id,
                    repo_slug.clone(),
                    Some(format!("{}/{repo_slug}", self.web_base_url)),
                )
                .ok()
            });

            Ok(TicketSnapshot {
                ticket: out_ticket,
                repository: repo_ref,
                title: issue.title,
                body: issue.body,
                state: issue.state,
                labels: issue.labels.into_iter().map(|l| l.name).collect(),
                comments: comments_raw
                    .into_iter()
                    .map(|c| {
                        let author = c
                            .user
                            .as_ref()
                            .map(|u| u.effective_login().to_string())
                            .unwrap_or_default();
                        let is_bot = author.ends_with("[bot]")
                            || author.eq_ignore_ascii_case("tsf-factory");
                        TicketCommentSnapshot {
                            comment_id: c.id.to_string(),
                            author,
                            is_bot,
                            body: c.body,
                        }
                    })
                    .collect(),
                open_blocker_count: Some(open_blocker_count),
            })
        })
    }

    fn reconcile_plan<'a>(
        &'a self,
        plan: &'a AuthorizedTicketPlan,
    ) -> BoxTicketTrackerFuture<'a, PlanReceipt> {
        Box::pin(async move {
            let (owner, repo, parent_num) =
                self.resolve_target_repo_and_issue(&plan.repository, &plan.parent)?;
            let owner = owner.as_str();
            let repo = repo.as_str();
            let authority = plan.authority;

            // Fetch ALL existing repository issues with full pagination under `plan.authority`
            // so reconciliation is strictly authority-scoped and idempotent.
            let existing = self
                .client
                .list_issues(owner, repo, "all", authority)
                .await
                .map_err(Self::map_forgejo_error)?;

            let parent_marker = parent_ticket_marker(parent_num);
            let mut key_to_number: BTreeMap<String, u64> = BTreeMap::new();
            let mut created_tickets = Vec::new();
            let mut updated_tickets = Vec::new();

            for item in &plan.items {
                let marker = plan_item_marker(&item.stable_key);
                let body_with_markers =
                    render_plan_item_body(&marker, &parent_marker, &item.body);

                let matched = find_existing_plan_item(
                    &existing,
                    parent_num,
                    item,
                    &marker,
                    &parent_marker,
                );

                let label_ids = self
                    .client
                    .ensure_label_ids(owner, repo, &item.labels, authority)
                    .await
                    .map_err(Self::map_forgejo_error)?;

                let issue = match matched {
                    Some(curr) => {
                        let updated = self
                            .client
                            .update_issue(
                                owner,
                                repo,
                                curr.number,
                                &ForgejoUpdateIssue {
                                    title: Some(item.title.clone()),
                                    body: Some(body_with_markers),
                                    state: None,
                                },
                                authority,
                            )
                            .await
                            .map_err(Self::map_forgejo_error)?;
                        let missing_label_ids: Vec<u64> = label_ids
                            .iter()
                            .copied()
                            .filter(|id| !curr.labels.iter().any(|l| l.id == *id))
                            .collect();
                        if !missing_label_ids.is_empty() {
                            self.client
                                .add_issue_labels(
                                    owner,
                                    repo,
                                    updated.number,
                                    &missing_label_ids,
                                    authority,
                                )
                                .await
                                .map_err(Self::map_forgejo_error)?;
                        }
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
                        let created = self
                            .client
                            .create_issue(
                                owner,
                                repo,
                                &ForgejoCreateIssue {
                                    title: item.title.clone(),
                                    body: body_with_markers,
                                    labels: label_ids,
                                },
                                authority,
                            )
                            .await
                            .map_err(Self::map_forgejo_error)?;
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

                key_to_number.insert(item.stable_key.clone(), issue.number);
            }

            // Link native Forgejo issue dependencies (`child` blocked by `blocker`) under `authority`.
            let mut linked_dependencies = 0usize;
            for item in &plan.items {
                let Some(&child_num) = key_to_number.get(&item.stable_key) else {
                    continue;
                };
                if item.blocked_by_keys.is_empty() {
                    continue;
                }
                let existing_deps = self
                    .client
                    .list_issue_dependencies(owner, repo, child_num, authority)
                    .await
                    .map_err(Self::map_forgejo_error)?;
                for blocker_key in &item.blocked_by_keys {
                    let Some(&blocker_num) = key_to_number.get(blocker_key) else {
                        continue;
                    };
                    if !existing_deps.iter().any(|d| d.number == blocker_num) {
                        self.client
                            .add_issue_dependency(
                                owner,
                                repo,
                                child_num,
                                ForgejoIssueDependencyRef {
                                    owner,
                                    repo,
                                    index: blocker_num,
                                },
                                authority,
                            )
                            .await
                            .map_err(Self::map_forgejo_error)?;
                    }
                    linked_dependencies += 1;
                }
            }

            Ok(PlanReceipt {
                parent: plan.parent.clone(),
                created_tickets,
                updated_tickets,
                linked_dependencies,
            })
        })
    }

    fn reconcile_dependencies<'a>(
        &'a self,
        parent: &'a TicketRef,
    ) -> BoxTicketTrackerFuture<'a, DependencySnapshot> {
        Box::pin(async move {
            let (owner, repo, parent_num) = self.resolve_ticket_coordinates(parent)?;
            let repo_slug = format!("{owner}/{repo}");

            let all_issues = self
                .client
                .list_issues(&owner, &repo, "all", AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;

            let mut children: Vec<&ForgejoIssue> = all_issues
                .iter()
                .filter(|iss| {
                    iss.number != parent_num && issue_belongs_to_parent(&iss.body, parent_num)
                })
                .collect();
            children.sort_by_key(|iss| iss.number);

            let mut sub_tickets = Vec::with_capacity(children.len());
            let mut edges = Vec::new();
            for child in children {
                let child_ref = TicketRef {
                    tracker: self.tracker_id.clone(),
                    ticket_id: child.number.to_string(),
                    display_key: format!("#{}", child.number),
                    web_url: Some(self.ticket_web_url(&repo_slug, &child.number.to_string())),
                };
                let deps = self
                    .client
                    .list_issue_dependencies(&owner, &repo, child.number, AuthorityContext::Factory)
                    .await
                    .map_err(Self::map_forgejo_error)?;
                for dep in deps {
                    let blocker_ref = TicketRef {
                        tracker: self.tracker_id.clone(),
                        ticket_id: dep.number.to_string(),
                        display_key: format!("#{}", dep.number),
                        web_url: Some(self.ticket_web_url(&repo_slug, &dep.number.to_string())),
                    };
                    let blocker_open =
                        dep.state.is_empty() || dep.state.eq_ignore_ascii_case("open");
                    edges.push(DependencyEdge {
                        ticket: child_ref.clone(),
                        blocked_by: blocker_ref,
                        blocker_open,
                    });
                }
                sub_tickets.push(child_ref);
            }

            // Also include any native Forgejo dependencies attached directly to `parent`.
            let parent_deps = self
                .client
                .list_issue_dependencies(&owner, &repo, parent_num, AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;
            for dep in parent_deps {
                let blocker_ref = TicketRef {
                    tracker: self.tracker_id.clone(),
                    ticket_id: dep.number.to_string(),
                    display_key: format!("#{}", dep.number),
                    web_url: Some(self.ticket_web_url(&repo_slug, &dep.number.to_string())),
                };
                let blocker_open = dep.state.is_empty() || dep.state.eq_ignore_ascii_case("open");
                edges.push(DependencyEdge {
                    ticket: parent.clone(),
                    blocked_by: blocker_ref,
                    blocker_open,
                });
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
            let issues = self
                .client
                .list_issues(owner, repo, "open", AuthorityContext::Factory)
                .await
                .map_err(Self::map_forgejo_error)?;
            let mut out = Vec::new();
            for issue in issues {
                if issue.pull_request.is_some() {
                    continue;
                }
                let raw_comments = self
                    .client
                    .list_issue_comments(owner, repo, issue.number, AuthorityContext::Factory)
                    .await
                    .map_err(Self::map_forgejo_error)?;
                let comments = raw_comments
                    .into_iter()
                    .map(|c| {
                        let author = c
                            .user
                            .as_ref()
                            .map(|u| u.login.clone())
                            .unwrap_or_default();
                        let is_bot = author.ends_with("[bot]")
                            || author.eq_ignore_ascii_case("tsf-factory");
                        TicketCommentSnapshot {
                            comment_id: c.id.to_string(),
                            author,
                            is_bot,
                            body: c.body,
                        }
                    })
                    .collect();
                let ticket = TicketRef {
                    tracker: self.tracker_id.clone(),
                    ticket_id: format!("{owner}/{repo}#{}", issue.number),
                    display_key: format!("#{}", issue.number),
                    web_url: Some(self.ticket_web_url(&format!("{owner}/{repo}"), &issue.number.to_string())),
                };
                out.push(TicketSnapshot {
                    ticket,
                    repository: Some(repository.clone()),
                    title: issue.title,
                    body: issue.body,
                    state: issue.state,
                    labels: issue.labels.into_iter().map(|l| l.name).collect(),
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
            let (owner, repo, issue_number) =
                self.resolve_target_repo_and_issue(&update.repository, &update.ticket)?;
            let owner = owner.as_str();
            let repo = repo.as_str();
            let now_ms = current_unix_ms();

            match (&update.authority, &update.kind) {
                (
                    AuthorityContext::Factory,
                    TicketUpdateKind::PinnedStatusComment { workitem_id, body },
                ) => {
                    let marker = pinned_status_marker(workitem_id);
                    let rendered = if body.contains(&marker) {
                        body.clone()
                    } else {
                        format!("{marker}\n\n{body}")
                    };
                    let comments = self
                        .client
                        .list_issue_comments(owner, repo, issue_number, AuthorityContext::Factory)
                        .await
                        .map_err(Self::map_forgejo_error)?;
                    let comment = if let Some(existing) =
                        comments.iter().find(|c| c.body.contains(&marker))
                    {
                        self.client
                            .update_issue_comment(
                                owner,
                                repo,
                                existing.id,
                                &rendered,
                                AuthorityContext::Factory,
                            )
                            .await
                            .map_err(Self::map_forgejo_error)?
                    } else {
                        self.client
                            .create_issue_comment(
                                owner,
                                repo,
                                issue_number,
                                &rendered,
                                AuthorityContext::Factory,
                            )
                            .await
                            .map_err(Self::map_forgejo_error)?
                    };
                    Ok(PublicationReceipt {
                        external_id: format!("ticket/{owner}/{repo}/{issue_number}/pinned"),
                        external_check_id: Some(comment.id.to_string()),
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
                (authority, TicketUpdateKind::Comment { body }) => {
                    let comment = self
                        .client
                        .create_issue_comment(owner, repo, issue_number, body, *authority)
                        .await
                        .map_err(Self::map_forgejo_error)?;
                    Ok(PublicationReceipt {
                        external_id: format!(
                            "ticket/{owner}/{repo}/{issue_number}/comment/{}",
                            comment.id
                        ),
                        external_check_id: Some(comment.id.to_string()),
                        published_sha: String::new(),
                        context_name: "ticket/comment".into(),
                        published_at_ms: now_ms,
                    })
                }
                (authority, TicketUpdateKind::AddLabels { labels }) => {
                    let ids = self
                        .client
                        .ensure_label_ids(owner, repo, labels, *authority)
                        .await
                        .map_err(Self::map_forgejo_error)?;
                    if !ids.is_empty() {
                        self.client
                            .add_issue_labels(owner, repo, issue_number, &ids, *authority)
                            .await
                            .map_err(Self::map_forgejo_error)?;
                    }
                    Ok(PublicationReceipt {
                        external_id: format!("ticket/{owner}/{repo}/{issue_number}/labels"),
                        external_check_id: None,
                        published_sha: String::new(),
                        context_name: "ticket/labels".into(),
                        published_at_ms: now_ms,
                    })
                }
                (authority, TicketUpdateKind::RemoveLabel { label }) => {
                    let repo_labels = self
                        .client
                        .list_repo_labels(owner, repo, *authority)
                        .await
                        .map_err(Self::map_forgejo_error)?;
                    if let Some(found) = repo_labels
                        .iter()
                        .find(|l| l.name.eq_ignore_ascii_case(label.trim()))
                    {
                        self.client
                            .remove_issue_label(owner, repo, issue_number, found.id, *authority)
                            .await
                            .map_err(Self::map_forgejo_error)?;
                    }
                    Ok(PublicationReceipt {
                        external_id: format!("ticket/{owner}/{repo}/{issue_number}/remove-label"),
                        external_check_id: None,
                        published_sha: String::new(),
                        context_name: "ticket/labels".into(),
                        published_at_ms: now_ms,
                    })
                }
                (authority, TicketUpdateKind::Close { reason }) => {
                    if let Some(note) = reason.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        let _ = self
                            .client
                            .create_issue_comment(
                                owner,
                                repo,
                                issue_number,
                                &format!("Closing ticket ({note})."),
                                *authority,
                            )
                            .await
                            .map_err(Self::map_forgejo_error)?;
                    }
                    self.client
                        .update_issue(
                            owner,
                            repo,
                            issue_number,
                            &ForgejoUpdateIssue {
                                title: None,
                                body: None,
                                state: Some("closed".to_string()),
                            },
                            *authority,
                        )
                        .await
                        .map_err(Self::map_forgejo_error)?;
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

fn parent_ticket_marker(parent_num: u64) -> String {
    format!("<!-- tsf-parent-ticket: {parent_num} -->")
}

fn pinned_status_marker(workitem_id: &str) -> String {
    format!("<!-- tsf-status: {} -->", workitem_id.trim())
}

fn render_plan_item_body(plan_marker: &str, parent_marker: &str, body: &str) -> String {
    let mut prefix = String::new();
    if !body.contains(plan_marker) {
        prefix.push_str(plan_marker);
        prefix.push('\n');
    }
    if !body.contains(parent_marker) {
        prefix.push_str(parent_marker);
        prefix.push('\n');
    }
    if prefix.is_empty() {
        body.to_string()
    } else {
        format!("{prefix}\n{body}")
    }
}

/// Parse an explicit `<!-- tsf-parent-ticket: <n> -->` marker from an issue body.
fn explicit_parent_ticket_number(body: &str) -> Option<u64> {
    let mut cursor = body;
    while let Some(start) = cursor.find("<!--") {
        let after_open = &cursor[start + 4..];
        let Some(end) = after_open.find("-->") else {
            break;
        };
        let inner = after_open[..end].trim();
        if let Some(rest) = inner.strip_prefix("tsf-parent-ticket:")
            && let Ok(num) = rest.trim().parse::<u64>()
            && num > 0
        {
            return Some(num);
        }
        cursor = &after_open[end + 3..];
    }
    None
}

/// Parent-ownership check giving strict precedence to explicit `<!-- tsf-parent-ticket: <n> -->`
/// markers over legacy `<!-- tsf-decompose: parent=<n> ... -->` markers.
fn issue_belongs_to_parent(body: &str, parent_num: u64) -> bool {
    if let Some(explicit_parent) = explicit_parent_ticket_number(body) {
        return explicit_parent == parent_num;
    }
    parse_decompose_marker(body).is_some_and(|m| m.parent_issue_number == parent_num)
}

/// Two-pass parent-scoped match for an existing repository issue during `reconcile_plan`:
/// 1. Pass 1: exact `<!-- tsf-plan-item: <stable_key> -->` marker scoped to `parent_num`
///    (with explicit `<!-- tsf-parent-ticket: <n> -->` taking strict precedence over legacy
///    decompose markers so conflicting parents NEVER collide or overwrite each other).
/// 2. Pass 2: legacy parent-scoped `<!-- tsf-decompose: parent=<parent_num> node=<slug> -->`
///    marker ONLY when no explicit `tsf-parent-ticket` marker assigns another parent.
fn find_existing_plan_item<'a>(
    existing: &'a [ForgejoIssue],
    parent_num: u64,
    item: &PlannedTicketItem,
    plan_marker: &str,
    _parent_marker: &str,
) -> Option<&'a ForgejoIssue> {
    if let Some(exact) = existing
        .iter()
        .find(|iss| iss.body.contains(plan_marker) && issue_belongs_to_parent(&iss.body, parent_num))
    {
        return Some(exact);
    }

    existing.iter().find(|iss| {
        explicit_parent_ticket_number(&iss.body).is_none_or(|p| p == parent_num)
            && matches_legacy_decompose_plan_item(&iss.body, parent_num, item)
    })
}

fn matches_legacy_decompose_plan_item(
    existing_body: &str,
    parent_num: u64,
    item: &PlannedTicketItem,
) -> bool {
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

fn is_valid_repo_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_qualified_ticket_id(ticket_id: &str) -> Option<(String, String, u64)> {
    let trimmed = ticket_id.trim();
    let (repo_part, num_part) = trimmed.split_once('#')?;
    if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (owner, repo) = repo_part.split_once('/')?;
    if !is_valid_repo_segment(owner) || !is_valid_repo_segment(repo) {
        return None;
    }
    let num = num_part.parse::<u64>().ok()?;
    (num > 0).then(|| (owner.to_string(), repo.to_string(), num))
}

fn parse_issue_number(ticket_id: &str) -> Result<u64, TicketTrackerError> {
    let trimmed = ticket_id.trim();
    if trimmed.contains('/') || trimmed.contains('#') {
        return parse_qualified_ticket_id(trimmed)
            .map(|(_, _, num)| num)
            .ok_or_else(|| {
                TicketTrackerError::InvalidTarget(format!(
                    "malformed qualified Forgejo ticket_id '{ticket_id}'; expected '<owner>/<repo>#<positive_number>'"
                ))
            });
    }
    let num = trimmed.parse::<u64>().map_err(|_| {
        TicketTrackerError::InvalidTarget(format!(
            "Forgejo ticket_id '{ticket_id}' must be a positive numeric issue number or '<owner>/<repo>#<number>'"
        ))
    })?;
    if num == 0 {
        return Err(TicketTrackerError::InvalidTarget(format!(
            "Forgejo ticket_id '{ticket_id}' must be > 0"
        )));
    }
    Ok(num)
}

fn parse_forgejo_issue_web_url(url: &str) -> Option<(String, String, u64)> {
    let stripped = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))?;
    let (_, path) = stripped.split_once('/')?;
    let path_clean = path.split(['?', '#']).next().unwrap_or(path);
    let segments: Vec<&str> = path_clean.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() >= 4 && segments[segments.len() - 2] == "issues" {
        let num = segments[segments.len() - 1].parse::<u64>().ok()?;
        let repo = segments[segments.len() - 3];
        let owner = segments[segments.len() - 4];
        if !owner.is_empty() && !repo.is_empty() {
            return Some((owner.to_string(), repo.to_string(), num));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_forgejo_ticket_coordinates_and_web_urls() {
        let tracker_id = TicketTrackerId::new("forgejo_local").unwrap();
        let client = Arc::new(ForgejoClient::new("http://127.0.0.1:3000/").unwrap());
        let repo_ref =
            RepositoryRef::new(GitHostId::new("forgejo_local").unwrap(), "operator/demo", None)
                .unwrap();
        let tracker =
            ForgejoTicketTracker::new(tracker_id.clone(), client).with_default_repository(repo_ref);

        assert_eq!(tracker.adapter_kind(), TicketTrackerAdapterKind::Forgejo);
        assert_eq!(
            tracker.ticket_web_url("operator/demo", "42"),
            "http://127.0.0.1:3000/operator/demo/issues/42"
        );

        let by_id = TicketRef {
            tracker: tracker_id.clone(),
            ticket_id: "org/app#19".into(),
            display_key: "#19".into(),
            web_url: None,
        };
        assert_eq!(
            tracker.resolve_ticket_coordinates(&by_id).unwrap(),
            ("org".into(), "app".into(), 19)
        );

        let by_url = TicketRef {
            tracker: tracker_id.clone(),
            ticket_id: "23".into(),
            display_key: "#23".into(),
            web_url: Some("http://127.0.0.1:3000/team/svc/issues/23".into()),
        };
        assert_eq!(
            tracker.resolve_ticket_coordinates(&by_url).unwrap(),
            ("team".into(), "svc".into(), 23)
        );

        let by_default = TicketRef {
            tracker: tracker_id.clone(),
            ticket_id: "7".into(),
            display_key: "#7".into(),
            web_url: None,
        };
        assert_eq!(
            tracker.resolve_ticket_coordinates(&by_default).unwrap(),
            ("operator".into(), "demo".into(), 7)
        );

        // Mismatched tracker ID MUST fail closed.
        let wrong_tracker = TicketRef {
            tracker: TicketTrackerId::github(),
            ticket_id: "7".into(),
            display_key: "#7".into(),
            web_url: None,
        };
        assert!(matches!(
            tracker.resolve_ticket_coordinates(&wrong_tracker),
            Err(TicketTrackerError::InvalidTarget(_))
        ));

        // Conflicting ticket_id vs web_url MUST fail closed.
        let conflicting = TicketRef {
            tracker: tracker_id.clone(),
            ticket_id: "org/app#19".into(),
            display_key: "#19".into(),
            web_url: Some("http://127.0.0.1:3000/other/repo/issues/99".into()),
        };
        assert!(matches!(
            tracker.resolve_ticket_coordinates(&conflicting),
            Err(TicketTrackerError::InvalidTarget(_))
        ));

        // Malformed qualified ticket_ids MUST fail closed (never fall through to numeric suffix!).
        for bad_id in [
            "bad#19",
            "a/b/c#19",
            "/repo#19",
            "owner/#19",
            "org/ #19",
            " /repo#1",
            "../repo#1",
            "owner/repo #19",
            "owner/repo#0",
            "0",
            "a/b",
        ] {
            let bad = TicketRef {
                tracker: tracker_id.clone(),
                ticket_id: bad_id.into(),
                display_key: bad_id.into(),
                web_url: Some("http://127.0.0.1:3000/operator/demo/issues/19".into()),
            };
            assert!(
                matches!(
                    tracker.resolve_ticket_coordinates(&bad),
                    Err(TicketTrackerError::InvalidTarget(_))
                ),
                "expected InvalidTarget for malformed ticket_id '{bad_id}'"
            );
            assert!(
                matches!(
                    parse_issue_number(bad_id),
                    Err(TicketTrackerError::InvalidTarget(_))
                ),
                "expected parse_issue_number InvalidTarget for '{bad_id}'"
            );
        }
    }

    #[test]
    fn explicit_parent_marker_takes_strict_precedence_over_legacy_decompose_marker() {
        let existing = vec![ForgejoIssue {
            id: 101,
            number: 10,
            title: "Parent 1 child with conflicting legacy marker".into(),
            body: "<!-- tsf-plan-item: shared-step -->\n<!-- tsf-parent-ticket: 1 -->\n<!-- tsf-decompose: parent=2 node=shared-step -->\n\nBody"
                .into(),
            state: "open".into(),
            html_url: String::new(),
            labels: Vec::new(),
            user: None,
            pull_request: None,
        }];
        let item_for_parent_2 = PlannedTicketItem {
            stable_key: "decompose:2:shared-step".into(),
            title: "Parent 2 child".into(),
            body: "<!-- tsf-decompose: parent=2 node=shared-step -->\n\nBody".into(),
            labels: Vec::new(),
            blocked_by_keys: Vec::new(),
        };
        let marker = plan_item_marker("shared-step");
        assert!(
            find_existing_plan_item(
                &existing,
                1,
                &PlannedTicketItem {
                    stable_key: "shared-step".into(),
                    title: "Parent 1 child".into(),
                    body: "Body".into(),
                    labels: Vec::new(),
                    blocked_by_keys: Vec::new(),
                },
                &marker,
                &parent_ticket_marker(1)
            )
            .is_some(),
            "explicit parent=1 MUST match parent 1"
        );
        assert!(
            find_existing_plan_item(
                &existing,
                2,
                &item_for_parent_2,
                &marker,
                &parent_ticket_marker(2)
            )
            .is_none(),
            "explicit parent=1 MUST prevent matching parent 2 even when legacy decompose marker mentions parent=2"
        );
        assert!(issue_belongs_to_parent(&existing[0].body, 1));
        assert!(!issue_belongs_to_parent(&existing[0].body, 2));
    }

    #[tokio::test]
    async fn read_returns_actual_fetched_repository_coordinates_instead_of_default_repository() {
        use axum::routing::get;
        use axum::{Json, Router};
        use tokio::net::TcpListener;

        let app = Router::new()
            .route(
                "/api/v1/repos/other/service/issues/9",
                get(|| async {
                    Json(serde_json::json!({
                        "id": 900,
                        "number": 9,
                        "title": "Other repo ticket",
                        "body": "Body",
                        "state": "open",
                        "html_url": "http://127.0.0.1/other/service/issues/9",
                        "labels": []
                    }))
                }),
            )
            .route(
                "/api/v1/repos/other/service/issues/9/comments",
                get(|| async { Json(serde_json::json!([])) }),
            )
            .route(
                "/api/v1/repos/other/service/issues/9/dependencies",
                get(|| async { Json(serde_json::json!([])) }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let tracker_id = TicketTrackerId::new("forgejo-tracker").unwrap();
        let client = Arc::new(
            ForgejoClient::new(format!("http://{addr}"))
                .unwrap()
                .with_factory_token("tok"),
        );

        // 1. With explicit git_host_id = "github" != tracker_id = "forgejo-tracker" and a
        //    different default_repository, read() MUST return actual fetched slug "other/service"
        //    paired with the configured git_host ("github"), NEVER inferring from tracker_id!
        let default_repo =
            RepositoryRef::new(GitHostId::github(), "operator/demo", None).unwrap();
        let tracker = ForgejoTicketTracker::new(tracker_id.clone(), Arc::clone(&client))
            .with_git_host_id(GitHostId::github())
            .with_default_repository(default_repo);

        let ticket = TicketRef {
            tracker: tracker_id.clone(),
            ticket_id: "other/service#9".into(),
            display_key: "#9".into(),
            web_url: None,
        };
        let snap = tracker.read(&ticket).await.unwrap();
        let repo = snap.repository.expect("repository snapshot");
        assert_eq!(
            repo.repository, "other/service",
            "read() MUST report actual fetched repo, not default_repository"
        );
        assert_eq!(
            repo.git_host,
            GitHostId::github(),
            "read() MUST use configured git_host_id, NEVER infer GitHostId from tracker_id"
        );

        // 2. Without configured git_host_id or default_repository, read() MUST NOT synthesize
        //    a bogus GitHostId from tracker_id (returns repository = None instead).
        let bare_tracker = ForgejoTicketTracker::new(tracker_id, client);
        let bare_snap = bare_tracker.read(&ticket).await.unwrap();
        assert!(
            bare_snap.repository.is_none(),
            "read() must NOT infer GitHostId from tracker_id when no git host is configured"
        );
    }

    #[test]
    fn plan_item_matching_is_strictly_parent_scoped() {
        let existing = vec![ForgejoIssue {
            id: 101,
            number: 10,
            title: "Parent 1 child".into(),
            body: "<!-- tsf-plan-item: shared-step -->\n<!-- tsf-parent-ticket: 1 -->\n\nBody"
                .into(),
            state: "open".into(),
            html_url: String::new(),
            labels: Vec::new(),
            user: None,
            pull_request: None,
        }];
        let item = PlannedTicketItem {
            stable_key: "shared-step".into(),
            title: "Parent 2 child".into(),
            body: "Body".into(),
            labels: Vec::new(),
            blocked_by_keys: Vec::new(),
        };
        let marker = plan_item_marker(&item.stable_key);
        assert!(
            find_existing_plan_item(
                &existing,
                1,
                &item,
                &marker,
                &parent_ticket_marker(1)
            )
            .is_some(),
            "same parent MUST match"
        );
        assert!(
            find_existing_plan_item(
                &existing,
                2,
                &item,
                &marker,
                &parent_ticket_marker(2)
            )
            .is_none(),
            "different parent with identical stable_key MUST NOT match or overwrite"
        );
    }
}
