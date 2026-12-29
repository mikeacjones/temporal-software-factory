//! Live `FetchWorkItemContext` and retryable `PublishImplementEffects` activity executors
//! on the `orchestrator` Task Queue (Spec §1.5, §2.1 #1, §2.4, ADR-0004, ADR-0006, ADR-0007).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::git_host::{GitHost, GitHostError, PullRequestMutation};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth};
use tsf_adapters::git_publish::{
    ArtifactBranchPublishRequest, BundlePublishRequest, CiWorkflowPublishPolicy, GitPublishError,
    inspect_bundle_against_base, inspect_bundle_changed_paths_with_ci_policy, ls_remote_branch_sha,
    publish_bundle_signed_and_guarded_with_ci_policy, publish_staged_artifacts_branch,
    resolve_effective_base_in_git_dir,
};
use tsf_adapters::github::{
    CreatePullRequestRequest, HumanSurface, OpsFaultReport, PullRequestInfo,
};
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::{EventInsert, RunFtsEntry, RunRecord, RunsLedger};
use tsf_adapters::runner::RunArchiveManifest;
use tsf_adapters::signing::SshCommitSigner;
use tsf_adapters::ticket_tracker::{
    TicketTracker, TicketTrackerError, TicketUpdate, TicketUpdateKind,
};
use tsf_adapters::time::{current_unix_ms, current_utc_rfc3339};
use tsf_policy::ci_workflow_policy::is_workflow_path;
use tsf_policy::config::{AutonomyMode, ProjectsConfig, RepoConfig};
use tsf_policy::identity::{
    GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId,
};
use tsf_policy::trigger::AuthorityContext;
use tsf_policy::contract::{
    evaluate_base_anchored_repo_config, validate_code_change_against_contract,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::implement::{
    MAX_DISCOVERIES_COUNT, PromptCheckInput, PromptCommentInput, PromptDiscoveryInput,
    PromptPacketInput, append_standalone_pr_screenshots_body, build_delivery_branch_name,
    build_implement_prompt_packet_with_checks, is_bot_status_comment, render_clarification_comment,
    render_coordinated_draft_pr_body, render_draft_pr_body_for_tracker,
};
use tsf_policy::mcp::{
    AgentTaskRole, NeedsClarificationProposal, RunProposal, validate_required_screenshots,
};
use tsf_policy::webhook::extract_factory_issue_number;
use tsf_workflows::activities::{
    BrokerContextItemDto, BrokerContextSnapshot, FetchWorkItemContextInput,
    FetchWorkItemContextOutput, ImplementEffectKind, PublishImplementEffectsInput,
    PublishImplementEffectsOutput, PublishedRepoEffect,
};

use crate::runner_common::{
    PersistedCompanionBundleMeta, load_companion_working_repos_excluding_host,
    read_companion_bundles_meta, resolve_non_github_repo_remote_and_auth_for_host,
};
use crate::{OpsAlertSink, github_error_to_activity_error};

pub(crate) fn ticket_tracker_error_to_activity_error(
    op: &str,
    err: TicketTrackerError,
) -> ActivityError {
    match err {
        TicketTrackerError::RateLimited {
            retry_after_secs,
            message,
        } => ActivityError::Application(Box::new(
            ApplicationFailure::builder(format!(
                "ticket tracker '{op}' rate limited (retry after {retry_after_secs}s): {message}"
            ))
            .type_name(FaultCode::NetworkBlip.as_str().to_string())
            .next_retry_delay(Duration::from_secs(retry_after_secs.max(1)))
            .build(),
        )),
        TicketTrackerError::Provider(msg) => ActivityError::Application(Box::new(
            ApplicationFailure::builder(format!("ticket tracker '{op}' transient failure: {msg}"))
                .type_name(FaultCode::NetworkBlip.as_str().to_string())
                .build(),
        )),
        other => ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
            "ticket tracker '{op}' failed: {other}"
        )))),
    }
}

pub(crate) fn git_host_error_to_activity_error(op: &str, err: GitHostError) -> ActivityError {
    match err {
        GitHostError::RateLimited {
            retry_after_secs,
            message,
        } => ActivityError::Application(Box::new(
            ApplicationFailure::builder(format!(
                "git host '{op}' rate limited (retry after {retry_after_secs}s): {message}"
            ))
            .type_name(FaultCode::NetworkBlip.as_str().to_string())
            .next_retry_delay(Duration::from_secs(retry_after_secs.max(1)))
            .build(),
        )),
        GitHostError::Provider(msg) | GitHostError::Conflict(msg) => {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!("git host '{op}' transient failure: {msg}"))
                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                    .build(),
            ))
        }
        other => ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
            "git host '{op}' failed: {other}"
        )))),
    }
}

pub(crate) struct ResolvedProjectProviderBindings {
    pub(crate) tracker_id: TicketTrackerId,
    pub(crate) tracker_repo_slug: String,
    pub(crate) primary_git_host: GitHostId,
    pub(crate) standalone_pr_mode: bool,
}

/// Resolve authoritative per-project Git host and Ticket tracker bindings from
/// `<state_dir>/projects.toml`, failing closed when `projects.toml` is present on disk (or when
/// non-GitHub providers are configured) and the project is missing, corrupt, or disabled (`P4H` P1-2).
pub(crate) fn resolve_project_provider_bindings(
    state_dir: &Path,
    project_id: &str,
    owner: &str,
    repo: &str,
    has_non_github_adapters: bool,
    has_github: bool,
) -> Result<ResolvedProjectProviderBindings, ActivityError> {
    let projects_path = state_dir.join("projects.toml");
    if projects_path.exists() {
        let raw = std::fs::read_to_string(&projects_path).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "failed to read '{}': {e}",
                projects_path.display()
            ))))
        })?;
        let cfg = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "invalid projects.toml '{}': {e}",
                projects_path.display()
            ))))
        })?;
        let project = cfg
            .projects
            .into_iter()
            .find(|p| p.project_id == project_id)
            .ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "project '{project_id}' is not enrolled in '{}' (refusing implicit provider fallback)",
                    projects_path.display()
                ))))
            })?;
        if !project.enabled {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!(
                    "project '{project_id}' is disabled in '{}'",
                    projects_path.display()
                ))
                .type_name(tsf_policy::fault::PROJECT_DISABLED_ERROR_TYPE.to_string())
                .non_retryable(true)
                .build(),
            )));
        }
        let tracker_id = project.effective_ticket_tracker_id();
        let primary_git_host = project
            .primary_repo()
            .map(|r| r.effective_git_host_id())
            .unwrap_or_else(GitHostId::github);
        let tracker_repo_slug = project
            .effective_ticket_tracker_repository()
            .unwrap_or_else(|| format!("{owner}/{repo}"));
        return Ok(ResolvedProjectProviderBindings {
            tracker_id,
            tracker_repo_slug,
            primary_git_host,
            standalone_pr_mode: false,
        });
    }

    if has_non_github_adapters || !has_github {
        return Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(format!(
                "missing '{}' for project '{project_id}' on multi-provider/non-GitHub worker (refusing implicit GitHub fallback)",
                projects_path.display()
            )),
        )));
    }

    Ok(ResolvedProjectProviderBindings {
        tracker_id: TicketTrackerId::github(),
        tracker_repo_slug: format!("{owner}/{repo}"),
        primary_git_host: GitHostId::github(),
        standalone_pr_mode: false,
    })
}

/// Injectable execution seam for `OrchestratorActivities::fetch_workitem_context`.
pub trait WorkItemContextFetcher: Send + Sync {
    fn fetch_workitem_context<'a>(
        &'a self,
        input: FetchWorkItemContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchWorkItemContextOutput, ActivityError>> + Send + 'a>>;
}

/// Injectable execution seam for `OrchestratorActivities::publish_implement_effects`.
pub trait ImplementEffectsPublisher: Send + Sync {
    fn publish_implement_effects<'a>(
        &'a self,
        input: PublishImplementEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishImplementEffectsOutput, ActivityError>> + Send + 'a>,
    >;
}

/// Production `FetchWorkItemContext` executor assembling `<= 32 KiB` prompt packets
/// (ticket spec + human clarifications with bot status stripped + `<= 8 KiB` active
/// `<project>/discoveries`) and checking native open `blocked_by` dependencies.
///
/// Independently selects the configured [`TicketTracker`] and [`GitHost`] per Project from
/// `projects.toml` (`P4H`, ADR-0020) so Forgejo and hybrid Projects never read unrelated GitHub
/// issues or branches.
pub struct LiveWorkItemContextFetcher {
    state_dir: PathBuf,
    ledger: Arc<Mutex<RunsLedger>>,
    github: Option<Arc<dyn HumanSurface>>,
    git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
    ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
}

impl LiveWorkItemContextFetcher {
    pub fn new(
        state_dir: PathBuf,
        ledger: Arc<Mutex<RunsLedger>>,
        github: Arc<dyn HumanSurface>,
    ) -> Self {
        Self {
            state_dir,
            ledger,
            github: Some(github),
            git_hosts: BTreeMap::new(),
            ticket_trackers: BTreeMap::new(),
        }
    }

    /// Construct a multi-provider [`LiveWorkItemContextFetcher`] serving any mix of GitHub,
    /// Forgejo, and hybrid Projects independently (`P4H`, ADR-0020).
    pub fn new_multi_provider(
        state_dir: PathBuf,
        ledger: Arc<Mutex<RunsLedger>>,
        github: Option<Arc<dyn HumanSurface>>,
        git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
        ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
    ) -> Self {
        Self {
            state_dir,
            ledger,
            github,
            git_hosts,
            ticket_trackers,
        }
    }

    pub fn with_git_hosts(mut self, git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>) -> Self {
        self.git_hosts.extend(git_hosts);
        self
    }

    pub fn with_ticket_trackers(
        mut self,
        ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
    ) -> Self {
        self.ticket_trackers.extend(ticket_trackers);
        self
    }
}

impl WorkItemContextFetcher for LiveWorkItemContextFetcher {
    fn fetch_workitem_context<'a>(
        &'a self,
        input: FetchWorkItemContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchWorkItemContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            // 0. Resolve per-project Git host and Ticket tracker bindings from `projects.toml`
            //    fail-closed (P1-2).
            let has_non_github = self.git_hosts.keys().any(|k| *k != GitHostId::github())
                || self
                    .ticket_trackers
                    .keys()
                    .any(|k| *k != TicketTrackerId::github());
            let bindings = resolve_project_provider_bindings(
                &self.state_dir,
                &input.project_id,
                &input.owner,
                &input.repo,
                has_non_github,
                self.github.is_some(),
            )?;
            let tracker_id = bindings.tracker_id;
            let primary_git_host = bindings.primary_git_host;
            let tracker_repo_slug = bindings.tracker_repo_slug;

            // 1. Fetch issue details, comments, and native open `blocked_by` count from the
            //    authoritative Ticket tracker (never routing non-GitHub trackers to GitHub!).
            let (issue_title, issue_body, open_blockers, issue_comments): (
                String,
                String,
                u32,
                Vec<PromptCommentInput>,
            ) = if let Some(tracker) = self.ticket_trackers.get(&tracker_id) {
                let ticket_ref = TicketRef {
                    tracker: tracker_id.clone(),
                    ticket_id: format!("{tracker_repo_slug}#{}", input.issue_number),
                    display_key: format!("#{}", input.issue_number),
                    web_url: None,
                };
                let snap = tracker
                    .read(&ticket_ref)
                    .await
                    .map_err(|err| ticket_tracker_error_to_activity_error("read", err))?;
                let Some(open_blockers) = snap.open_blocker_count else {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::builder(format!(
                            "ticket tracker '{}' did not return open_blocker_count for {} (failing closed so blocked dependencies cannot be bypassed)",
                            tracker_id, ticket_ref.ticket_id
                        ))
                        .type_name(FaultCode::NetworkBlip.as_str().to_string())
                        .build(),
                    )));
                };
                let comments = snap
                    .comments
                    .into_iter()
                    .map(|c| PromptCommentInput {
                        id: c.comment_id.parse::<u64>().unwrap_or(0),
                        author: c.author,
                        is_bot: c.is_bot,
                        body: c.body,
                    })
                    .collect();
                (snap.title, snap.body, open_blockers, comments)
            } else if tracker_id == TicketTrackerId::github()
                && let Some(gh) = &self.github
            {
                let issue = gh
                    .get_issue(&input.owner, &input.repo, input.issue_number)
                    .await
                    .map_err(|err| github_error_to_activity_error("get_issue", err))?;

                let open_blockers = gh
                    .count_open_blockers(&input.owner, &input.repo, input.issue_number)
                    .await
                    .map_err(|err| github_error_to_activity_error("count_open_blockers", err))?;

                let gh_comments = gh
                    .list_issue_comments(&input.owner, &input.repo, input.issue_number)
                    .await
                    .map_err(|err| github_error_to_activity_error("list_issue_comments", err))?;

                let comments = gh_comments
                    .into_iter()
                    .map(|c| PromptCommentInput {
                        id: c.id,
                        author: c.author,
                        is_bot: c.is_bot,
                        body: c.body,
                    })
                    .collect();
                (issue.title, issue.body, open_blockers, comments)
            } else {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "ticket tracker '{}' is not configured on this worker for project '{}' (refusing cross-provider fallback)",
                        tracker_id, input.project_id
                    )),
                )));
            };

            // 2. Fetch active `<project>/discoveries` & check active project failure-cluster
            //    quarantine (`ADR-0025`, Fix #66) from `RunsLedger`.
            let now_ms = current_unix_ms();
            let mut open_blockers = open_blockers;
            let discoveries: Vec<PromptDiscoveryInput> = {
                let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                if let Ok(Some(quarantine)) =
                    guard.active_project_quarantine(&input.project_id, now_ms)
                    && quarantine.repair_issue_number != Some(input.issue_number)
                {
                    let _ = guard.record_quarantine_parked_workitem(
                        &quarantine.quarantine_id,
                        &input.workitem_id,
                    );
                    tracing::info!(
                        project_id = %input.project_id,
                        workitem_id = %input.workitem_id,
                        issue_number = input.issue_number,
                        cluster_key = %quarantine.cluster_key,
                        repair_issue = ?quarantine.repair_issue_number,
                        "parking non-repair WorkItem quietly while project failure-cluster quarantine is active (ADR-0025)"
                    );
                    open_blockers = open_blockers.max(1);
                }
                let rows = guard
                    .list_active_discoveries(&input.project_id, now_ms, MAX_DISCOVERIES_COUNT)
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("list_active_discoveries failed: {e}"),
                        )))
                    })?;
                rows.into_iter()
                    .map(|r| {
                        let paths: Vec<String> =
                            serde_json::from_str(&r.paths_json).unwrap_or_default();
                        PromptDiscoveryInput {
                            kind: r.kind,
                            repo: r.repo,
                            paths,
                            symbol: r.symbol,
                            summary: r.summary,
                        }
                    })
                    .collect()
            };

            // 3. Resolve configured `input.base_branch` tip SHA via the Project's authoritative
            //    Git host adapter (or local bare mirror fallback) — never routing Forgejo Git hosts
            //    to GitHub and never silently substituting default-branch SHA when a non-default
            //    `input.base_branch` was requested (P1-6).
            let mirrors = BareMirrorStore::in_state_dir(&self.state_dir);
            let mut is_default_branch_match = true;
            let remote_base_sha: Option<String> = if primary_git_host == GitHostId::github()
                && let Some(gh) = &self.github
            {
                gh.get_branch_sha(&input.owner, &input.repo, &input.base_branch)
                    .await
                    .map_err(|err| github_error_to_activity_error("get_branch_sha", err))?
            } else if let Some(host) = self.git_hosts.get(&primary_git_host) {
                let repo_ref = RepositoryRef {
                    git_host: primary_git_host.clone(),
                    repository: format!("{}/{}", input.owner, input.repo),
                    web_url: None,
                };
                match host.inspect(&repo_ref).await {
                    Ok(snap) => {
                        if snap.default_branch == input.base_branch {
                            snap.default_branch_head_sha
                        } else {
                            is_default_branch_match = false;
                            None
                        }
                    }
                    Err(err) => {
                        return Err(git_host_error_to_activity_error("inspect", err));
                    }
                }
            } else {
                None
            };
            let base_sha = match remote_base_sha {
                Some(sha) => sha,
                None => {
                    // P2-3: Resolve non-default branches strictly via `refs/heads/<branch>`
                    // (or `refs/remotes/origin/<branch>`) so a same-named tag cannot satisfy a
                    // missing branch lookup!
                    let exact = mirrors
                        .resolve_commit_sha_for_host(
                            &primary_git_host,
                            &input.owner,
                            &input.repo,
                            &format!("refs/heads/{}", input.base_branch),
                        )
                        .or_else(|_| {
                            mirrors.resolve_commit_sha_for_host(
                                &primary_git_host,
                                &input.owner,
                                &input.repo,
                                &format!("refs/remotes/origin/{}", input.base_branch),
                            )
                        });
                    let resolved = if is_default_branch_match {
                        exact.or_else(|_| {
                            mirrors.resolve_commit_sha_for_host(
                                &primary_git_host,
                                &input.owner,
                                &input.repo,
                                "HEAD",
                            )
                        })
                    } else {
                        exact
                    };
                    resolved.map_err(|e| {
                        ActivityError::Application(Box::new(
                            ApplicationFailure::builder(format!(
                                "unable to resolve base branch '{}' for {}/{}: {e}",
                                input.base_branch, input.owner, input.repo
                            ))
                            .type_name(FaultCode::NetworkBlip.as_str().to_string())
                            .build(),
                        ))
                    })?
                }
            };

            let parsed_repo_cfg = mirrors
                .read_blob_for_host(
                    &primary_git_host,
                    &input.owner,
                    &input.repo,
                    &base_sha,
                    ".tsf.toml",
                )
                .ok()
                .flatten()
                .or_else(|| {
                    mirrors
                        .read_blob_for_host(
                            &primary_git_host,
                            &input.owner,
                            &input.repo,
                            "HEAD",
                            ".tsf.toml",
                        )
                        .ok()
                        .flatten()
                })
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .and_then(|raw| RepoConfig::from_toml_str(&raw).ok());

            let effective_branch_prefix = parsed_repo_cfg
                .as_ref()
                .map(|cfg| cfg.git.branch_prefix.clone())
                .unwrap_or_else(|| input.branch_prefix.clone());

            let repo_checks: Vec<PromptCheckInput> = parsed_repo_cfg
                .map(|cfg| {
                    cfg.checks
                        .into_iter()
                        .map(|c| PromptCheckInput {
                            name: c.name,
                            cmd: c.cmd,
                        })
                        .collect()
                })
                .unwrap_or_default();

            // 4. Build deterministic `<= 32 KiB` prompt packet (bot status stripped, `<= 8 KiB`
            //    discoveries, `[[checks]]`-aware time-budget guidance) and populate structured
            //    `BrokerContextSnapshot` for live `HostMcpBroker` queries.
            let broker_issue_comments: Vec<BrokerContextItemDto> = issue_comments
                .iter()
                .filter(|c| !c.is_bot && !is_bot_status_comment(&c.body))
                .map(|c| {
                    let trimmed = c.body.trim();
                    let excerpt = if trimmed.len() > 1024 {
                        format!("{}...", &trimmed[..trimmed.floor_char_boundary(1024)])
                    } else {
                        trimmed.to_string()
                    };
                    BrokerContextItemDto {
                        id: format!("comment-{}", c.id),
                        summary: format!("@{}: {excerpt}", c.author),
                        unresolved: false,
                    }
                })
                .collect();

            let packet = build_implement_prompt_packet_with_checks(
                &PromptPacketInput {
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    issue_number: input.issue_number,
                    title: issue_title.clone(),
                    body: issue_body.clone(),
                    comments: issue_comments,
                    discoveries,
                },
                &repo_checks,
            );

            // 5. Compute deterministic delivery branch name and check for any existing open PR
            //    (strictly on GitHub when `primary_git_host == github`; never cross-routing Forgejo).
            let mut branch_name = build_delivery_branch_name(
                input.issue_number,
                &issue_title,
                &effective_branch_prefix,
            );
            if branch_name.eq_ignore_ascii_case(&input.base_branch) {
                branch_name = format!("{branch_name}-{}", input.issue_number);
            }
            let prefixless = effective_branch_prefix.trim().trim_end_matches('/').is_empty();
            let (existing_pr_number, existing_head_sha) = if primary_git_host == GitHostId::github()
                && let Some(gh) = &self.github
            {
                let mut existing_pr = gh
                    .find_open_pr_for_branch(&input.owner, &input.repo, &branch_name)
                    .await
                    .map_err(|err| github_error_to_activity_error("find_open_pr_for_branch", err))?;

                // Guard against branch-slug collisions on prefixless descriptive branches: if an
                // open PR already exists on `branch_name` for a DIFFERENT issue (or a non-factory
                // PR with no matching `<!-- tsf-workitem: issue/<n> -->` marker), disambiguate
                // with `-<issue_number>` so we never hijack an unrelated PR or branch.
                if let Some(pr) = &existing_pr {
                    let pr_issue =
                        extract_factory_issue_number(Some(&pr.head_ref), Some(&pr.body));
                    let belongs_to_other = match pr_issue {
                        Some(other) => other != input.issue_number,
                        None => prefixless,
                    };
                    if belongs_to_other {
                        branch_name = format!("{branch_name}-{}", input.issue_number);
                        existing_pr = gh
                            .find_open_pr_for_branch(&input.owner, &input.repo, &branch_name)
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("find_open_pr_for_branch", err)
                            })?;
                    }
                }

                let existing_head_sha = match &existing_pr {
                    Some(pr) if !pr.head_sha.is_empty() => Some(pr.head_sha.clone()),
                    _ => gh
                        .get_branch_sha(&input.owner, &input.repo, &branch_name)
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("get_branch_sha(delivery)", err)
                        })?,
                };
                (existing_pr.map(|p| p.number), existing_head_sha)
            } else {
                // P2-1: Resolve any existing remote delivery branch head SHA on non-GitHub
                // Git hosts via `ls-remote` so follow-up pushes receive the real push lease.
                let existing_head = match crate::runner_common::resolve_non_github_repo_remote_and_auth_for_host(
                    &self.state_dir,
                    &input.owner,
                    &input.repo,
                    Some(&primary_git_host),
                ) {
                    Ok(Some((_, base_url, auth))) => {
                        let remote_url = format!(
                            "{}/{}/{}.git",
                            base_url.trim_end_matches('/'),
                            input.owner,
                            input.repo
                        );
                        let mirror_path = mirrors
                            .repo_mirror_path_for_host(&primary_git_host, &input.owner, &input.repo)
                            .unwrap_or_else(|_| self.state_dir.clone());
                        ls_remote_branch_sha(&mirror_path, &remote_url, &branch_name, &auth)
                            .ok()
                            .flatten()
                    }
                    _ => None,
                };
                (None, existing_head)
            };

            let mut broker_commits = Vec::new();
            if let Some(ref head_sha) = existing_head_sha {
                broker_commits.push(BrokerContextItemDto {
                    id: head_sha.clone(),
                    summary: format!("delivery branch '{branch_name}' head on base '{base_sha}'"),
                    unresolved: false,
                });
            }

            Ok(FetchWorkItemContextOutput {
                issue_number: input.issue_number,
                issue_title,
                issue_body_sha256: packet.issue_body_sha256,
                open_blockers,
                base_branch: input.base_branch,
                base_sha,
                branch_name,
                existing_pr_number,
                existing_head_sha,
                prompt_packet_md: packet.markdown,
                included_discoveries: packet.included_discoveries,
                stripped_bot_comments: packet.stripped_bot_comments,
                broker_context: BrokerContextSnapshot {
                    issue_comments: broker_issue_comments,
                    pr_threads: Vec::new(),
                    commits: broker_commits,
                    pr_prose: Vec::new(),
                    check_logs: BTreeMap::new(),
                    ..Default::default()
                },
                contract_sha256: packet.contract_sha256,
                verification_contract: packet.verification_contract,
            })
        })
    }
}

/// Configuration for [`LiveImplementEffectsPublisher`].
#[derive(Clone)]
pub struct ImplementPublisherConfig {
    pub state_dir: PathBuf,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub github: Arc<dyn HumanSurface>,
    pub secret_store: Arc<dyn SecretStore>,
    /// Keychain account holding the OpenSSH Ed25519 signing private key (default `github-ssh-signing-ed25519`).
    pub signing_key_account: String,
    pub committer_name: String,
    pub committer_email: String,
    /// Optional local/test git remote base directory or URL (defaults to `https://github.com`).
    pub git_remote_base_url: Option<String>,
    /// Optional raw artifact URL base override (defaults to `https://raw.githubusercontent.com`).
    pub raw_artifact_url_base: Option<String>,
    pub ops_sink: Option<Arc<dyn OpsAlertSink>>,
}

/// Production retryable `PublishImplementEffects` executor on `orchestrator` (Spec §2.1 #1, ADR-0004).
///
/// Independently routes ticket-side updates to the Project's configured [`TicketTracker`] and
/// Git/PR operations to each repository's configured [`GitHost`] (`P4H`, ADR-0020).
pub struct LiveImplementEffectsPublisher {
    state_dir: PathBuf,
    ledger: Arc<Mutex<RunsLedger>>,
    github: Option<Arc<dyn HumanSurface>>,
    secret_store: Arc<dyn SecretStore>,
    signing_key_account: String,
    committer_name: String,
    committer_email: String,
    git_remote_base_url: Option<String>,
    raw_artifact_url_base: Option<String>,
    ops_sink: Option<Arc<dyn OpsAlertSink>>,
    git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
    ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
    circuit_breaker: Option<Arc<crate::automerge::AutonomyCircuitBreakerController>>,
}

impl LiveImplementEffectsPublisher {
    pub fn new(cfg: ImplementPublisherConfig) -> Self {
        Self {
            state_dir: cfg.state_dir,
            ledger: cfg.ledger,
            github: Some(cfg.github),
            secret_store: cfg.secret_store,
            signing_key_account: cfg.signing_key_account,
            committer_name: cfg.committer_name,
            committer_email: cfg.committer_email,
            git_remote_base_url: cfg.git_remote_base_url,
            raw_artifact_url_base: cfg.raw_artifact_url_base,
            ops_sink: cfg.ops_sink,
            git_hosts: BTreeMap::new(),
            ticket_trackers: BTreeMap::new(),
            circuit_breaker: None,
        }
    }

    /// Construct a multi-provider [`LiveImplementEffectsPublisher`] serving GitHub, Forgejo,
    /// and hybrid Projects independently — including Forgejo-only workers without a GitHub App
    /// (`P4H`, ADR-0020).
    #[allow(clippy::too_many_arguments)]
    pub fn new_multi_provider(
        state_dir: PathBuf,
        ledger: Arc<Mutex<RunsLedger>>,
        github: Option<Arc<dyn HumanSurface>>,
        secret_store: Arc<dyn SecretStore>,
        signing_key_account: String,
        committer_name: String,
        committer_email: String,
        git_remote_base_url: Option<String>,
        raw_artifact_url_base: Option<String>,
        ops_sink: Option<Arc<dyn OpsAlertSink>>,
        git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
        ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
    ) -> Self {
        Self {
            state_dir,
            ledger,
            github,
            secret_store,
            signing_key_account,
            committer_name,
            committer_email,
            git_remote_base_url,
            raw_artifact_url_base,
            ops_sink,
            git_hosts,
            ticket_trackers,
            circuit_breaker: None,
        }
    }

    pub fn with_git_hosts(mut self, git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>) -> Self {
        self.git_hosts.extend(git_hosts);
        self
    }

    pub fn with_ticket_trackers(
        mut self,
        ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
    ) -> Self {
        self.ticket_trackers.extend(ticket_trackers);
        self
    }

    pub fn with_circuit_breaker(
        mut self,
        breaker: Arc<crate::automerge::AutonomyCircuitBreakerController>,
    ) -> Self {
        self.circuit_breaker = Some(breaker);
        self
    }

    fn resolve_bindings(
        &self,
        input: &PublishImplementEffectsInput,
    ) -> Result<ResolvedProjectProviderBindings, ActivityError> {
        let has_non_github = self.git_hosts.keys().any(|k| *k != GitHostId::github())
            || self
                .ticket_trackers
                .keys()
                .any(|k| *k != TicketTrackerId::github());
        resolve_project_provider_bindings(
            &self.state_dir,
            &input.project_id,
            &input.owner,
            &input.repo,
            has_non_github,
            self.github.is_some(),
        )
    }

    fn ticket_update_refs(
        bindings: &ResolvedProjectProviderBindings,
        issue_number: u64,
    ) -> (RepositoryRef, TicketRef) {
        let repo_ref = RepositoryRef {
            git_host: GitHostId::new(bindings.tracker_id.as_str())
                .unwrap_or_else(|_| bindings.primary_git_host.clone()),
            repository: bindings.tracker_repo_slug.clone(),
            web_url: None,
        };
        let ticket_ref = TicketRef {
            tracker: bindings.tracker_id.clone(),
            ticket_id: format!("{}#{issue_number}", bindings.tracker_repo_slug),
            display_key: format!("#{issue_number}"),
            web_url: None,
        };
        (repo_ref, ticket_ref)
    }

    async fn publish_standalone_pr_discussion(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        pr_number: u64,
        kind: TicketUpdateKind,
    ) -> Result<u64, ActivityError> {
        let host_id = &bindings.primary_git_host;
        if let Some(host) = self.git_hosts.get(host_id) {
            let repo_slug = format!("{owner}/{repo}");
            let pr_ref = PullRequestRef {
                repository: RepositoryRef {
                    git_host: host_id.clone(),
                    repository: repo_slug.clone(),
                    web_url: Some(host.repository_web_url(&repo_slug)),
                },
                pull_request_id: pr_number.to_string(),
                display_key: format!("#{pr_number}"),
                web_url: Some(host.pull_request_web_url(&repo_slug, &pr_number.to_string())),
            };
            let receipt = host
                .publish_pr_discussion_update(&pr_ref, &kind, AuthorityContext::Factory)
                .await
                .map_err(|err| {
                    git_host_error_to_activity_error("publish_pr_discussion_update", err)
                })?;
            return Ok(receipt
                .external_check_id
                .as_deref()
                .and_then(|id| id.parse::<u64>().ok())
                .or_else(|| receipt.external_id.parse::<u64>().ok())
                .unwrap_or(0));
        }
        if *host_id == GitHostId::github()
            && let Some(gh) = &self.github
        {
            return match kind {
                TicketUpdateKind::AddLabels { labels } => {
                    gh.add_labels(owner, repo, pr_number, &labels)
                        .await
                        .map_err(|err| github_error_to_activity_error("add_labels", err))?;
                    Ok(0)
                }
                TicketUpdateKind::RemoveLabel { label } => {
                    gh.remove_label(owner, repo, pr_number, &label)
                        .await
                        .map_err(|err| github_error_to_activity_error("remove_label", err))?;
                    Ok(0)
                }
                TicketUpdateKind::Comment { body } => gh
                    .create_comment(owner, repo, pr_number, &body)
                    .await
                    .map_err(|err| github_error_to_activity_error("create_comment", err)),
                TicketUpdateKind::PinnedStatusComment { workitem_id, body } => gh
                    .upsert_pinned_status_comment(owner, repo, pr_number, &workitem_id, &body)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("upsert_pinned_status_comment", err)
                    }),
                TicketUpdateKind::Close { .. } => Ok(0),
            };
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(format!(
                "git host '{}' is not configured for standalone PR discussion update (refusing cross-provider fallback)",
                host_id
            )),
        )))
    }

    async fn ticket_add_labels(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        issue_number: u64,
        labels: &[String],
    ) -> Result<(), ActivityError> {
        if bindings.standalone_pr_mode {
            return self
                .publish_standalone_pr_discussion(
                    bindings,
                    owner,
                    repo,
                    issue_number,
                    TicketUpdateKind::AddLabels {
                        labels: labels.to_vec(),
                    },
                )
                .await
                .map(|_| ());
        }
        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let (repository, ticket) = Self::ticket_update_refs(bindings, issue_number);
            tracker
                .publish_update(&TicketUpdate {
                    repository,
                    ticket,
                    kind: TicketUpdateKind::AddLabels {
                        labels: labels.to_vec(),
                    },
                    authority: AuthorityContext::Factory,
                })
                .await
                .map(|_| ())
                .map_err(|err| ticket_tracker_error_to_activity_error("add_labels", err))
        } else if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.github
        {
            gh.add_labels(owner, repo, issue_number, labels)
                .await
                .map_err(|err| github_error_to_activity_error("add_labels", err))
        } else {
            Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "ticket tracker '{}' is not configured for add_labels (refusing cross-provider fallback)",
                    bindings.tracker_id
                )),
            )))
        }
    }

    async fn ticket_remove_label(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        issue_number: u64,
        label: &str,
    ) -> Result<(), ActivityError> {
        if bindings.standalone_pr_mode {
            return self
                .publish_standalone_pr_discussion(
                    bindings,
                    owner,
                    repo,
                    issue_number,
                    TicketUpdateKind::RemoveLabel {
                        label: label.to_string(),
                    },
                )
                .await
                .map(|_| ());
        }
        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let (repository, ticket) = Self::ticket_update_refs(bindings, issue_number);
            tracker
                .publish_update(&TicketUpdate {
                    repository,
                    ticket,
                    kind: TicketUpdateKind::RemoveLabel {
                        label: label.to_string(),
                    },
                    authority: AuthorityContext::Factory,
                })
                .await
                .map(|_| ())
                .map_err(|err| ticket_tracker_error_to_activity_error("remove_label", err))
        } else if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.github
        {
            gh.remove_label(owner, repo, issue_number, label)
                .await
                .map_err(|err| github_error_to_activity_error("remove_label", err))
        } else {
            Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "ticket tracker '{}' is not configured for remove_label (refusing cross-provider fallback)",
                    bindings.tracker_id
                )),
            )))
        }
    }

    async fn ticket_create_comment(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        issue_number: u64,
        body: &str,
    ) -> Result<(), ActivityError> {
        if bindings.standalone_pr_mode {
            return self
                .publish_standalone_pr_discussion(
                    bindings,
                    owner,
                    repo,
                    issue_number,
                    TicketUpdateKind::Comment {
                        body: body.to_string(),
                    },
                )
                .await
                .map(|_| ());
        }
        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let (repository, ticket) = Self::ticket_update_refs(bindings, issue_number);
            tracker
                .publish_update(&TicketUpdate {
                    repository,
                    ticket,
                    kind: TicketUpdateKind::Comment {
                        body: body.to_string(),
                    },
                    authority: AuthorityContext::Factory,
                })
                .await
                .map(|_| ())
                .map_err(|err| ticket_tracker_error_to_activity_error("create_comment", err))
        } else if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.github
        {
            gh.create_comment(owner, repo, issue_number, body)
                .await
                .map(|_| ())
                .map_err(|err| github_error_to_activity_error("create_comment", err))
        } else {
            Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "ticket tracker '{}' is not configured for create_comment (refusing cross-provider fallback)",
                    bindings.tracker_id
                )),
            )))
        }
    }

    async fn ticket_upsert_pinned_status(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        issue_number: u64,
        workitem_id: &str,
        body: &str,
    ) -> Result<u64, ActivityError> {
        if bindings.standalone_pr_mode {
            return self
                .publish_standalone_pr_discussion(
                    bindings,
                    owner,
                    repo,
                    issue_number,
                    TicketUpdateKind::PinnedStatusComment {
                        workitem_id: workitem_id.to_string(),
                        body: body.to_string(),
                    },
                )
                .await;
        }
        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let (repository, ticket) = Self::ticket_update_refs(bindings, issue_number);
            let receipt = tracker
                .publish_update(&TicketUpdate {
                    repository,
                    ticket,
                    kind: TicketUpdateKind::PinnedStatusComment {
                        workitem_id: workitem_id.to_string(),
                        body: body.to_string(),
                    },
                    authority: AuthorityContext::Factory,
                })
                .await
                .map_err(|err| {
                    ticket_tracker_error_to_activity_error("upsert_pinned_status_comment", err)
                })?;
            Ok(receipt
                .external_check_id
                .as_deref()
                .and_then(|id| id.parse::<u64>().ok())
                .or_else(|| receipt.external_id.parse::<u64>().ok())
                .unwrap_or(0))
        } else if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.github
        {
            gh.upsert_pinned_status_comment(owner, repo, issue_number, workitem_id, body)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("upsert_pinned_status_comment", err)
                })
        } else {
            Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "ticket tracker '{}' is not configured for upsert_pinned_status_comment (refusing cross-provider fallback)",
                    bindings.tracker_id
                )),
            )))
        }
    }

    async fn resolve_target_remote_and_auth(
        &self,
        owner: &str,
        repo: &str,
        target_git_host: &GitHostId,
        include_workflows_write: bool,
    ) -> Result<(String, GitAuth), ActivityError> {
        if let Some(base) = &self.git_remote_base_url {
            let url = format!("{}/{owner}/{repo}.git", base.trim_end_matches('/'));
            let is_local = url.starts_with('/')
                || url.starts_with("./")
                || url.starts_with("../")
                || url.starts_with("file://");
            if is_local {
                return Ok((url, GitAuth::None));
            }
            if *target_git_host != GitHostId::github() {
                let auth = resolve_non_github_repo_remote_and_auth_for_host(
                    &self.state_dir,
                    owner,
                    repo,
                    Some(target_git_host),
                )
                .map_err(|err| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "failed to resolve non-GitHub push credentials for {target_git_host}:{owner}/{repo}: {err}"
                    ))))
                })?
                .map(|(_, _, a)| a)
                .unwrap_or(GitAuth::None);
                return Ok((url, auth));
            }
            let gh = self.github.as_ref().ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    "GitHub client not configured for mint_contents_write_token",
                )))
            })?;
            let tok = if include_workflows_write {
                gh.mint_contents_and_workflows_write_token(owner, repo)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error(
                            "mint_contents_and_workflows_write_token",
                            err,
                        )
                    })?
            } else {
                gh.mint_contents_write_token(owner, repo)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("mint_contents_write_token", err)
                    })?
            };
            return Ok((url, GitAuth::HttpsBearerToken(tok)));
        }

        if *target_git_host != GitHostId::github() {
            let resolved = resolve_non_github_repo_remote_and_auth_for_host(
                &self.state_dir,
                owner,
                repo,
                Some(target_git_host),
            )
            .map_err(|err| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "failed to resolve non-GitHub remote/auth for {target_git_host}:{owner}/{repo}: {err}"
                ))))
            })?;
            if let Some((_, base_url, auth)) = resolved {
                return Ok((
                    format!("{}/{owner}/{repo}.git", base_url.trim_end_matches('/')),
                    auth,
                ));
            }
            if let Some(host) = self.git_hosts.get(target_git_host) {
                let web = host.repository_web_url(&format!("{owner}/{repo}"));
                return Ok((format!("{}.git", web.trim_end_matches('/')), GitAuth::None));
            }
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "non-GitHub git_host '{target_git_host}' is not configured for {owner}/{repo}"
                )),
            )));
        }

        let gh = self.github.as_ref().ok_or_else(|| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                "GitHub client not configured for mint_contents_write_token",
            )))
        })?;
        let tok = if include_workflows_write {
            gh.mint_contents_and_workflows_write_token(owner, repo)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("mint_contents_and_workflows_write_token", err)
                })?
        } else {
            gh.mint_contents_write_token(owner, repo)
                .await
                .map_err(|err| github_error_to_activity_error("mint_contents_write_token", err))?
        };
        Ok((
            format!("https://github.com/{owner}/{repo}.git"),
            GitAuth::HttpsBearerToken(tok),
        ))
    }

    fn load_signer(&self) -> Result<SshCommitSigner, ActivityError> {
        let pem_bytes = self
            .secret_store
            .read_secret(&self.signing_key_account)
            .map_err(|e| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!(
                        "failed to read SSH signing key '{}' from keychain: {e}",
                        self.signing_key_account
                    ))
                    .type_name(FaultCode::AuthFailed.as_str().to_string())
                    .non_retryable(true)
                    .build(),
                ))
            })?;
        let pem_str = std::str::from_utf8(pem_bytes.as_slice()).map_err(|e| {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!("SSH signing key is not valid UTF-8: {e}"))
                    .type_name(FaultCode::AuthFailed.as_str().to_string())
                    .non_retryable(true)
                    .build(),
            ))
        })?;
        SshCommitSigner::from_openssh_pem(pem_str).map_err(|e| {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!("invalid Ed25519 SSH signing key: {e}"))
                    .type_name(FaultCode::AuthFailed.as_str().to_string())
                    .non_retryable(true)
                    .build(),
            ))
        })
    }

    fn record_ledger_run(
        &self,
        input: &PublishImplementEffectsInput,
        entry: ImplementLedgerEntry<'_>,
    ) -> Result<(), ActivityError> {
        let now_ms = if input.finished_at_ms > 0 {
            input.finished_at_ms
        } else {
            current_unix_ms()
        };
        let started_at_ms = if input.started_at_ms > 0 {
            input.started_at_ms
        } else {
            now_ms
        };
        let repo_slug = format!("{}/{}", input.owner, input.repo);
        let landed_at_ms = entry.head_sha.as_ref().map(|_| now_ms);
        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
        let record = RunRecord {
            run_ulid: input.run_id.to_string(),
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            repo: repo_slug,
            task: entry.task_name.into(),
            tier: "standard".into(),
            runner_pool: input.pool.as_str().into(),
            harness: input.harness.map(|h| h.as_str().to_string()),
            model: input.model.clone(),
            effort: Some(
                tsf_policy::harness::infer_ledger_effort(input.harness, input.model.as_deref())
                    .into(),
            ),
            epoch_id: i64::from(input.epoch_id),
            base_sha: entry.base_sha,
            head_sha: entry.head_sha,
            failure_bucket: entry.fault_code.map(|f| f.bucket().as_str().to_string()),
            fault_code: entry.fault_code.map(|f| f.as_str().to_string()),
            failure_sig_hash: None,
            duration_ms: Some(input.duration_ms as i64),
            turns: None,
            input_tokens: Some(input.usage.input_tokens as i64),
            output_tokens: Some(input.usage.output_tokens as i64),
            cache_read_tokens: Some(input.usage.cache_read_tokens as i64),
            thinking_tokens: Some(input.usage.thinking_tokens as i64),
            landed_at_ms,
            archive_pruned_stage: 0,
            started_at_ms,
            finished_at_ms: Some(now_ms),
        };
        let fts = RunFtsEntry {
            summary_text: entry.summary.to_string(),
            findings_text: entry
                .fault_code
                .map(|f| f.as_str().to_string())
                .unwrap_or_default(),
            check_excerpt: String::new(),
            tool_signatures: String::new(),
        };
        guard.upsert_run(&record, Some(&fts)).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "RunsLedger::upsert_run failed: {e}"
            ))))
        })?;

        // Spec §1.6: emit strictly Spec-defined `ops-fault@1` on `"ops/"` for global ops faults;
        // never pollute `events` with non-spec `<project>/issues` rows.
        if entry.emit_ops_fault_event
            && let Some(fc) = entry.fault_code
        {
            let _ = guard.append_event(&EventInsert {
                project_id: input.project_id.clone(),
                channel_path: "ops/".into(),
                thread_id: input.workitem_id.clone(),
                workitem_id: Some(input.workitem_id.clone()),
                run_ulid: Some(input.run_id.to_string()),
                block_schema: "ops-fault@1".into(),
                actionable: true,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: serde_json::json!({
                    "fault_code": fc.as_str(),
                    "summary": entry.summary,
                })
                .to_string(),
                created_at_ms: now_ms,
            });
        }
        Ok(())
    }
}

struct ImplementLedgerEntry<'a> {
    task_name: &'a str,
    base_sha: Option<String>,
    head_sha: Option<String>,
    fault_code: Option<FaultCode>,
    summary: &'a str,
    emit_ops_fault_event: bool,
}

impl ImplementEffectsPublisher for LiveImplementEffectsPublisher {
    fn publish_implement_effects<'a>(
        &'a self,
        input: PublishImplementEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishImplementEffectsOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let mut bindings = self.resolve_bindings(&input)?;
            // P1-7 (Round 9) & P1-4 (Round 10): Standalone PR Rework (`workitem/.../pr/<n>`)
            // carries the PR number on the PR's OWN Git host (including companion repos!).
            // Resolve the owning repository's GitHostId and route discussion updates strictly
            // through `GitHost::publish_pr_discussion_update`!
            let is_standalone_pr_workitem = input.workitem_id.contains("/pr/");
            if is_standalone_pr_workitem {
                bindings.primary_git_host = crate::runner_common::resolve_workitem_repo_git_host(
                    &self.state_dir,
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                )
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e)))
                })?;
                bindings.standalone_pr_mode = true;
            }
            let effective_role = match &input.effect {
                ImplementEffectKind::CodeChange { task_role, .. } => task_role.or(input.task_role),
                ImplementEffectKind::ReworkCapReached { .. } => Some(AgentTaskRole::Rework),
                _ => input.task_role,
            };
            let (default_task_name, default_task_display) = match effective_role {
                Some(AgentTaskRole::Rework) => ("rework", "Rework"),
                Some(AgentTaskRole::Simplify) => ("simplify", "Simplify"),
                _ => ("implement", "Implement"),
            };

            match &input.effect {
                ImplementEffectKind::BlockedOnDependencies { open_blockers } => {
                    let msg = format!(
                        "`Implement` parked quietly: waiting on **{open_blockers}** open `blocked_by` dependency issue(s)."
                    );
                    let cid = self
                        .ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            &msg,
                        )
                        .await?;
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: None,
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: Some(cid),
                        fault_code: None,
                        fault_detail: None,
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    })
                }

                ImplementEffectKind::CodeChange {
                    proposal,
                    base_branch,
                    base_sha,
                    branch_name,
                    expected_remote_tip,
                    bundle_path,
                    proposal_path,
                    staged_artifact_ids,
                    immutable_globs,
                    task_role,
                    pr_number_hint,
                    allow_force_with_lease_rebase,
                    verification_contract,
                    contract_sha256: _,
                    autonomy_mode,
                } => {
                    let is_rework = matches!(task_role, Some(AgentTaskRole::Rework));
                    let is_simplify = matches!(task_role, Some(AgentTaskRole::Simplify));
                    let (task_name, task_display) = match task_role {
                        Some(AgentTaskRole::Rework) => ("rework", "Rework"),
                        Some(AgentTaskRole::Simplify) => ("simplify", "Simplify"),
                        _ => ("implement", "Implement"),
                    };
                    // 1. Load host-persisted artifacts from `runs/<ulid>/` so retries NEVER re-spend LLM tokens.
                    let run_dir = self
                        .state_dir
                        .join("runs")
                        .join(input.run_id.to_string());
                    let resolved_bundle =
                        bundle_path
                            .as_deref()
                            .map(PathBuf::from)
                            .unwrap_or_else(|| {
                                run_dir.join(format!("workspace-{}.bundle", input.repo))
                            });
                    let resolved_proposal_path = proposal_path
                        .as_deref()
                        .map(PathBuf::from)
                        .unwrap_or_else(|| run_dir.join("proposal.json"));

                    let effective_proposal = if resolved_proposal_path.exists() {
                        std::fs::read(&resolved_proposal_path)
                            .ok()
                            .and_then(|bytes| serde_json::from_slice::<RunProposal>(&bytes).ok())
                            .and_then(|p| match p {
                                RunProposal::CodeChange(cc) => Some(cc),
                                _ => None,
                            })
                            .unwrap_or_else(|| (**proposal).clone())
                    } else {
                        (**proposal).clone()
                    };

                    let manifest_ts_secs = std::fs::read(run_dir.join("manifest.json"))
                        .ok()
                        .and_then(|b| serde_json::from_slice::<RunArchiveManifest>(&b).ok())
                        .map(|m| m.finished_at_ms / 1_000)
                        .filter(|ts| *ts > 0)
                        .unwrap_or_else(|| {
                            if input.finished_at_ms > 0 {
                                input.finished_at_ms / 1_000
                            } else {
                                current_unix_ms() / 1_000
                            }
                        });

                    // 2. Load Ed25519 SSH signing key strictly in memory & discover modified working bundles
                    //    (`primary` + any enrolled `companion_working`, physically excluding `public_release`).
                    let signer = self.load_signer()?;
                    let mirrors = BareMirrorStore::in_state_dir(&self.state_dir);

                    let enrolled_companions = load_companion_working_repos_excluding_host(
                        &self.state_dir,
                        &input.project_id,
                        &bindings.primary_git_host,
                        &input.owner,
                        &input.repo,
                    );
                    // P1-3 (Round 17) & P2-2 (Round 18): Fail closed on malformed/unreadable
                    // `companion-bundles.json`, missing `.bundle` files on disk, or 0 / >1
                    // matching enrolled companion repos BEFORE any push executes!
                    let staged_companion_metas =
                        read_companion_bundles_meta(&self.state_dir, input.run_id).map_err(
                            |e| {
                                ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "refusing partial publication due to invalid companion bundle metadata: {e}"
                                    )),
                                ))
                            },
                        )?;
                    let mut active_companions: Vec<(PersistedCompanionBundleMeta, GitHostId)> =
                        Vec::new();
                    for meta in staged_companion_metas {
                        let comp_bundle_path = run_dir.join(&meta.bundle_filename);
                        if !comp_bundle_path.is_file() {
                            return Err(ActivityError::Application(Box::new(
                                ApplicationFailure::non_retryable(format!(
                                    "staged companion bundle file '{}' ({}/{}, git_host={:?}) referenced in companion-bundles.json is missing on disk; refusing partial publication",
                                    meta.bundle_filename, meta.owner, meta.repo, meta.git_host
                                )),
                            )));
                        }
                        let matches: Vec<&tsf_policy::config::ProjectRepoEntry> =
                            enrolled_companions
                                .iter()
                                .filter(|c| {
                                    let host_ok = match meta.git_host.as_deref() {
                                        Some(h) => c.effective_git_host_id().as_str() == h,
                                        None => true,
                                    };
                                    host_ok
                                        && c.owner.eq_ignore_ascii_case(&meta.owner)
                                        && c.name.eq_ignore_ascii_case(&meta.repo)
                                })
                                .collect();
                        match matches.as_slice() {
                            [single] => {
                                let comp_host = meta
                                    .git_host
                                    .as_deref()
                                    .and_then(|h| GitHostId::new(h).ok())
                                    .unwrap_or_else(|| single.effective_git_host_id());
                                active_companions.push((meta, comp_host));
                            }
                            [] => {
                                return Err(ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "staged companion bundle '{}' ({}/{}, git_host={:?}) does not match any enrolled companion_working repository in project '{}'",
                                        meta.bundle_filename,
                                        meta.owner,
                                        meta.repo,
                                        meta.git_host,
                                        input.project_id
                                    )),
                                )));
                            }
                            many => {
                                let hosts: Vec<String> = many
                                    .iter()
                                    .map(|c| c.effective_git_host_id().to_string())
                                    .collect();
                                return Err(ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "staged companion bundle '{}' ({}/{}) is ambiguous across multiple enrolled Git hosts ({}) in project '{}'",
                                        meta.bundle_filename,
                                        meta.owner,
                                        meta.repo,
                                        hosts.join(", "),
                                        input.project_id
                                    )),
                                )));
                            }
                        }
                    }

                    struct WorkingPublishTarget {
                        is_primary: bool,
                        git_host: GitHostId,
                        owner: String,
                        repo: String,
                        base_branch: String,
                        base_sha: String,
                        expected_remote_tip: Option<String>,
                        bundle_path: PathBuf,
                        immutable_globs: Vec<String>,
                        require_pr_screenshots_on_globs: Vec<String>,
                        ci_workflow_policy: Option<CiWorkflowPublishPolicy>,
                        touches_workflows: bool,
                    }

                    let mut targets = Vec::new();
                    if bundle_path.is_some() && !resolved_bundle.is_file() {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "primary workspace bundle '{}' referenced by CodeChange is missing on disk; refusing partial publication",
                                resolved_bundle.display()
                            )),
                        )));
                    }
                    if resolved_bundle.exists() {
                        let primary_repo_cfg = mirrors
                            .read_blob_for_host(
                                &bindings.primary_git_host,
                                &input.owner,
                                &input.repo,
                                base_sha,
                                ".tsf.toml",
                            )
                            .ok()
                            .flatten()
                            .and_then(|b| String::from_utf8(b).ok())
                            .and_then(|s| RepoConfig::from_toml_str(&s).ok());
                        let primary_screen_globs = primary_repo_cfg
                            .as_ref()
                            .and_then(|c| c.evidence.as_ref())
                            .map(|e| e.require_pr_screenshots_on_globs.clone())
                            .unwrap_or_default();
                        let primary_ci_policy = primary_repo_cfg
                            .as_ref()
                            .filter(|c| c.ci_automation.enabled)
                            .map(|c| CiWorkflowPublishPolicy {
                                config: c.ci_automation.clone(),
                                authorized_globs: verification_contract
                                    .as_ref()
                                    .map(|vc| vc.must_touch_globs.clone())
                                    .unwrap_or_default(),
                            });
                        let mut primary_immutable_globs = immutable_globs.clone();
                        if let Some(ref cfg) = primary_repo_cfg {
                            for pat in cfg.governance.effective_protected_license_files() {
                                if !primary_immutable_globs.iter().any(|g| g == &pat) {
                                    primary_immutable_globs.push(pat);
                                }
                            }
                        }
                        targets.push(WorkingPublishTarget {
                            is_primary: true,
                            git_host: bindings.primary_git_host.clone(),
                            owner: input.owner.clone(),
                            repo: input.repo.clone(),
                            base_branch: base_branch.clone(),
                            base_sha: base_sha.clone(),
                            expected_remote_tip: expected_remote_tip.clone(),
                            bundle_path: resolved_bundle,
                            immutable_globs: primary_immutable_globs,
                            require_pr_screenshots_on_globs: primary_screen_globs,
                            ci_workflow_policy: primary_ci_policy,
                            touches_workflows: false,
                        });
                    }
                    for (comp, comp_host) in active_companions {
                        targets.push(WorkingPublishTarget {
                            is_primary: false,
                            git_host: comp_host,
                            owner: comp.owner,
                            repo: comp.repo,
                            base_branch: comp.base_branch,
                            base_sha: comp.base_sha,
                            expected_remote_tip: comp.expected_remote_tip,
                            bundle_path: run_dir.join(comp.bundle_filename),
                            immutable_globs: comp.immutable_globs,
                            require_pr_screenshots_on_globs: comp.require_pr_screenshots_on_globs,
                            ci_workflow_policy: None,
                            touches_workflows: false,
                        });
                    }

                    if targets.is_empty() {
                        let detail = format!(
                            "no modified working repository git bundle found in '{}'",
                            run_dir.display()
                        );
                        let pinned_id = self
                            .ticket_upsert_pinned_status(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                &input.workitem_id,
                                &format!(
                                    "`{task_display}` refused (`SchemaProposalInvalid`): {detail}\n\nNo branch was pushed."
                                ),
                            )
                            .await
                            .ok();
                        self.record_ledger_run(
                            &input,
                            ImplementLedgerEntry {
                                task_name,
                                base_sha: Some(base_sha.clone()),
                                head_sha: None,
                                fault_code: Some(FaultCode::SchemaProposalInvalid),
                                summary: &detail,
                                emit_ops_fault_event: false,
                            },
                        )?;
                        return Ok(PublishImplementEffectsOutput {
                            run_id: input.run_id,
                            published_pr: false,
                            pr_number: *pr_number_hint,
                            pr_url: None,
                            head_sha: None,
                            base_sha: Some(base_sha.clone()),
                            branch_name: Some(branch_name.clone()),
                            pinned_comment_id: pinned_id,
                            fault_code: Some(FaultCode::SchemaProposalInvalid),
                            fault_detail: Some(detail),
                            observed_remote_head_sha: None,
                            published_repos: Vec::new(),
                            force_human_merge: false,
                        });
                    }

                    struct PublishedWorkingRepo {
                        is_primary: bool,
                        git_host: GitHostId,
                        owner: String,
                        repo: String,
                        mirror_path: PathBuf,
                        remote_url: String,
                        git_auth: GitAuth,
                        push_result: tsf_adapters::git_publish::BundlePublishResult,
                        pr: tsf_adapters::github::PullRequestInfo,
                        url_rewrites: BTreeMap<String, String>,
                    }

                    let staged_ids_set: std::collections::BTreeSet<String> =
                        staged_artifact_ids.iter().cloned().collect();
                    let primary_slug = format!("{}/{}", input.owner, input.repo);

                    // 2b. PREFLIGHT BEFORE ANY REMOTE PUSH (ADR-0006, ADR-0007, ADR-0013):
                    //     Verify `ForbiddenPath`, base-anchored `.tsf.toml` policy floors,
                    //     `VerificationContract` boundaries, and `validate_required_screenshots`
                    //     across ALL modified working repositories before pushing a single branch!
                    let mut force_human_merge = false;
                    let mut all_cumulative_paths: Vec<String> = Vec::new();
                    for target in &mut targets {
                        let target_git_host = &target.git_host;
                        let t_mirror_path = mirrors
                            .repo_mirror_path_for_host(target_git_host, &target.owner, &target.repo)
                            .map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("invalid repo mirror path: {e}"),
                            )))
                        })?;
                        let preflight_paths = match inspect_bundle_changed_paths_with_ci_policy(
                            &t_mirror_path,
                            &target.bundle_path,
                            input.run_id,
                            &target.base_sha,
                            Some(target.base_branch.as_str()),
                            target.expected_remote_tip.as_deref(),
                            &target.immutable_globs,
                            target.ci_workflow_policy.as_ref(),
                        ) {
                            Ok(paths) => paths,
                            Err(
                                err @ (GitPublishError::ForbiddenPath(_)
                                | GitPublishError::InvalidTsfToml(_)
                                | GitPublishError::EmptyDiff { .. }
                                | GitPublishError::BundleNotFound(_)
                                | GitPublishError::NonAppendOnlyRework { .. }
                                | GitPublishError::GitCommandFailed { .. }),
                            ) => {
                                let fault_code = match &err {
                                    GitPublishError::InvalidTsfToml(_) => FaultCode::CiRefused,
                                    GitPublishError::ForbiddenPath(_) => FaultCode::ForbiddenPath,
                                    _ => FaultCode::SchemaProposalInvalid,
                                };
                                let detail = err.to_string();
                                let _ = self
                                    .ticket_add_labels(
                                        &bindings,
                                        &input.owner,
                                        &input.repo,
                                        input.issue_number,
                                        &["needs-human".into(), "tsf:fault".into()],
                                    )
                                    .await;
                                let pinned_id = self
                                    .ticket_upsert_pinned_status(
                                        &bindings,
                                        &input.owner,
                                        &input.repo,
                                        input.issue_number,
                                        &input.workitem_id,
                                        &format!(
                                            "`{task_display}` refused on host validation (`{}`): {detail}\n\nNo branch was pushed.",
                                            fault_code.as_str()
                                        ),
                                    )
                                    .await
                                    .ok();
                                let _ = self
                                    .ticket_create_comment(
                                        &bindings,
                                        &input.owner,
                                        &input.repo,
                                        input.issue_number,
                                        &format!(
                                            "@mikeacjones `{task_display}` failed closed (`{}`): {detail}",
                                            fault_code.as_str()
                                        ),
                                    )
                                    .await;
                                self.record_ledger_run(
                                    &input,
                                    ImplementLedgerEntry {
                                        task_name,
                                        base_sha: Some(base_sha.clone()),
                                        head_sha: None,
                                        fault_code: Some(fault_code),
                                        summary: &detail,
                                        emit_ops_fault_event: false,
                                    },
                                )?;
                                return Ok(PublishImplementEffectsOutput {
                                    run_id: input.run_id,
                                    published_pr: false,
                                    pr_number: *pr_number_hint,
                                    pr_url: None,
                                    head_sha: None,
                                    base_sha: Some(base_sha.clone()),
                                    branch_name: Some(branch_name.clone()),
                                    pinned_comment_id: pinned_id,
                                    fault_code: Some(fault_code),
                                    fault_detail: Some(detail),
                                    observed_remote_head_sha: None,
                                    published_repos: Vec::new(),
                                    force_human_merge: false,
                                });
                            }
                            Err(err) => {
                                return Err(ActivityError::Application(Box::new(
                                    ApplicationFailure::builder(format!(
                                        "inspect_bundle_changed_paths failed (deterministic local error): {err}"
                                    ))
                                    .type_name(FaultCode::SchemaProposalInvalid.as_str().to_string())
                                    .non_retryable(true)
                                    .build(),
                                )));
                            }
                        };

                        target.touches_workflows =
                            preflight_paths.iter().any(|p| is_workflow_path(p));

                        if !is_simplify
                            && let Err(screen_errs) = validate_required_screenshots(
                                &preflight_paths,
                                &target.require_pr_screenshots_on_globs,
                                &effective_proposal,
                                &staged_ids_set,
                            )
                        {
                            let detail = screen_errs.join("; ");
                            let pinned_id = self
                                .ticket_upsert_pinned_status(
                                    &bindings,
                                    &input.owner,
                                    &input.repo,
                                    input.issue_number,
                                    &input.workitem_id,
                                    &format!(
                                        "`{task_display}` refused on screenshot policy (`SchemaProposalInvalid`): {detail}\n\nNo branch was pushed."
                                    ),
                                )
                                .await
                                .ok();
                            self.record_ledger_run(
                                &input,
                                ImplementLedgerEntry {
                                    task_name,
                                    base_sha: Some(base_sha.clone()),
                                    head_sha: None,
                                    fault_code: Some(FaultCode::SchemaProposalInvalid),
                                    summary: &detail,
                                    emit_ops_fault_event: false,
                                },
                            )?;
                            return Ok(PublishImplementEffectsOutput {
                                run_id: input.run_id,
                                published_pr: false,
                                pr_number: *pr_number_hint,
                                pr_url: None,
                                head_sha: None,
                                base_sha: Some(base_sha.clone()),
                                branch_name: Some(branch_name.clone()),
                                pinned_comment_id: pinned_id,
                                fault_code: Some(FaultCode::SchemaProposalInvalid),
                                fault_detail: Some(detail),
                                observed_remote_head_sha: None,
                                published_repos: Vec::new(),
                                force_human_merge: false,
                            });
                        }

                        let base_inspection = match inspect_bundle_against_base(
                            &t_mirror_path,
                            &target.bundle_path,
                            input.run_id,
                            &target.base_sha,
                            Some(target.base_branch.as_str()),
                        ) {
                            Ok(insp) => insp,
                            Err(
                                err @ (GitPublishError::EmptyDiff { .. }
                                | GitPublishError::BundleNotFound(_)
                                | GitPublishError::NonAppendOnlyRework { .. }
                                | GitPublishError::GitCommandFailed { .. }),
                            ) => {
                                let detail = err.to_string();
                                let _ = self
                                    .ticket_add_labels(
                                        &bindings,
                                        &input.owner,
                                        &input.repo,
                                        input.issue_number,
                                        &["needs-human".into(), "tsf:fault".into()],
                                    )
                                    .await;
                                let pinned_id = self
                                    .ticket_upsert_pinned_status(
                                        &bindings,
                                        &input.owner,
                                        &input.repo,
                                        input.issue_number,
                                        &input.workitem_id,
                                        &format!(
                                            "`{task_display}` refused on host bundle inspection (`SchemaProposalInvalid`): {detail}\n\nNo branch was pushed."
                                        ),
                                    )
                                    .await
                                    .ok();
                                let _ = self
                                    .ticket_create_comment(
                                        &bindings,
                                        &input.owner,
                                        &input.repo,
                                        input.issue_number,
                                        &format!(
                                            "@mikeacjones `{task_display}` failed closed (`SchemaProposalInvalid`): {detail}"
                                        ),
                                    )
                                    .await;
                                self.record_ledger_run(
                                    &input,
                                    ImplementLedgerEntry {
                                        task_name,
                                        base_sha: Some(base_sha.clone()),
                                        head_sha: None,
                                        fault_code: Some(FaultCode::SchemaProposalInvalid),
                                        summary: &detail,
                                        emit_ops_fault_event: false,
                                    },
                                )?;
                                return Ok(PublishImplementEffectsOutput {
                                    run_id: input.run_id,
                                    published_pr: false,
                                    pr_number: *pr_number_hint,
                                    pr_url: None,
                                    head_sha: None,
                                    base_sha: Some(base_sha.clone()),
                                    branch_name: Some(branch_name.clone()),
                                    pinned_comment_id: pinned_id,
                                    fault_code: Some(FaultCode::SchemaProposalInvalid),
                                    fault_detail: Some(detail),
                                    observed_remote_head_sha: None,
                                    published_repos: Vec::new(),
                                    force_human_merge: false,
                                });
                            }
                            Err(err) => {
                                return Err(ActivityError::Application(Box::new(
                                    ApplicationFailure::builder(format!(
                                        "inspect_bundle_against_base failed (deterministic local error): {err}"
                                    ))
                                    .type_name(FaultCode::SchemaProposalInvalid.as_str().to_string())
                                    .non_retryable(true)
                                    .build(),
                                )));
                            }
                        };

                        if target.is_primary {
                            all_cumulative_paths
                                .extend(base_inspection.cumulative_changed_paths.iter().cloned());
                        } else {
                            for p in &base_inspection.cumulative_changed_paths {
                                all_cumulative_paths.push(p.clone());
                                all_cumulative_paths.push(format!("{}/{p}", target.repo));
                            }
                        }

                        if base_inspection
                            .cumulative_changed_paths
                            .iter()
                            .any(|p| p == ".tsf.toml")
                        {
                            let base_cfg = mirrors
                                .read_blob_for_host(
                                    &target.git_host,
                                    &target.owner,
                                    &target.repo,
                                    &base_inspection.effective_base_sha,
                                    ".tsf.toml",
                                )
                                .ok()
                                .flatten()
                                .and_then(|b| String::from_utf8(b).ok())
                                .and_then(|s| RepoConfig::from_toml_str(&s).ok());
                            match base_inspection
                                .head_tsf_toml
                                .as_deref()
                                .and_then(|s| RepoConfig::from_toml_str(s).ok())
                            {
                                Some(head_cfg) => {
                                    let floor = evaluate_base_anchored_repo_config(
                                        base_cfg.as_ref(),
                                        &head_cfg,
                                        *autonomy_mode,
                                    );
                                    if floor.rejected_fault == Some(FaultCode::ForbiddenPath) {
                                        let detail = format!(
                                            "ForbiddenPath: .tsf.toml relaxes base_sha policy floor under autonomous_squash: {}",
                                            floor.relaxations.join("; ")
                                        );
                                        let _ = self
                                            .ticket_add_labels(
                                                &bindings,
                                                &input.owner,
                                                &input.repo,
                                                input.issue_number,
                                                &["needs-human".into(), "tsf:fault".into()],
                                            )
                                            .await;
                                        let pinned_id = self
                                            .ticket_upsert_pinned_status(
                                                &bindings,
                                                &input.owner,
                                                &input.repo,
                                                input.issue_number,
                                                &input.workitem_id,
                                                &format!(
                                                    "`{task_display}` refused on base-anchored `.tsf.toml` floor (`ForbiddenPath`): {detail}\n\nNo branch was pushed."
                                                ),
                                            )
                                            .await
                                            .ok();
                                        let _ = self
                                            .ticket_create_comment(
                                                &bindings,
                                                &input.owner,
                                                &input.repo,
                                                input.issue_number,
                                                &format!(
                                                    "@mikeacjones `{task_display}` failed closed (`ForbiddenPath`): {detail}"
                                                ),
                                            )
                                            .await;
                                        self.record_ledger_run(
                                            &input,
                                            ImplementLedgerEntry {
                                                task_name,
                                                base_sha: Some(base_sha.clone()),
                                                head_sha: None,
                                                fault_code: Some(FaultCode::ForbiddenPath),
                                                summary: &detail,
                                                emit_ops_fault_event: false,
                                            },
                                        )?;
                                        return Ok(PublishImplementEffectsOutput {
                                            run_id: input.run_id,
                                            published_pr: false,
                                            pr_number: *pr_number_hint,
                                            pr_url: None,
                                            head_sha: None,
                                            base_sha: Some(base_sha.clone()),
                                            branch_name: Some(branch_name.clone()),
                                            pinned_comment_id: pinned_id,
                                            fault_code: Some(FaultCode::ForbiddenPath),
                                            fault_detail: Some(detail),
                                            observed_remote_head_sha: None,
                                            published_repos: Vec::new(),
                                            force_human_merge: false,
                                        });
                                    }
                                    force_human_merge |= floor.force_human_merge;
                                }
                                None if base_cfg.is_some() => {
                                    if *autonomy_mode == AutonomyMode::AutonomousSquash {
                                        let detail =
                                            "ForbiddenPath: .tsf.toml deleted relative to base_sha under autonomous_squash"
                                                .to_string();
                                        let _ = self
                                            .ticket_add_labels(
                                                &bindings,
                                                &input.owner,
                                                &input.repo,
                                                input.issue_number,
                                                &["needs-human".into(), "tsf:fault".into()],
                                            )
                                            .await;
                                        let pinned_id = self
                                            .ticket_upsert_pinned_status(
                                                &bindings,
                                                &input.owner,
                                                &input.repo,
                                                input.issue_number,
                                                &input.workitem_id,
                                                &format!(
                                                    "`{task_display}` refused (`ForbiddenPath`): {detail}\n\nNo branch was pushed."
                                                ),
                                            )
                                            .await
                                            .ok();
                                        self.record_ledger_run(
                                            &input,
                                            ImplementLedgerEntry {
                                                task_name,
                                                base_sha: Some(base_sha.clone()),
                                                head_sha: None,
                                                fault_code: Some(FaultCode::ForbiddenPath),
                                                summary: &detail,
                                                emit_ops_fault_event: false,
                                            },
                                        )?;
                                        return Ok(PublishImplementEffectsOutput {
                                            run_id: input.run_id,
                                            published_pr: false,
                                            pr_number: *pr_number_hint,
                                            pr_url: None,
                                            head_sha: None,
                                            base_sha: Some(base_sha.clone()),
                                            branch_name: Some(branch_name.clone()),
                                            pinned_comment_id: pinned_id,
                                            fault_code: Some(FaultCode::ForbiddenPath),
                                            fault_detail: Some(detail),
                                            observed_remote_head_sha: None,
                                            published_repos: Vec::new(),
                                            force_human_merge: false,
                                        });
                                    }
                                    force_human_merge = true;
                                }
                                None => {}
                            }
                        }
                    }

                    if !is_simplify
                        && let Some(contract) = verification_contract
                        && let Err(failure) = validate_code_change_against_contract(
                            &effective_proposal,
                            &all_cumulative_paths,
                            contract,
                        )
                    {
                        let fault_code = failure.fault_code;
                        let detail = failure.errors.join("; ");
                        if fault_code == FaultCode::ForbiddenPath {
                            let _ = self
                                .ticket_add_labels(
                                    &bindings,
                                    &input.owner,
                                    &input.repo,
                                    input.issue_number,
                                    &["needs-human".into(), "tsf:fault".into()],
                                )
                                .await;
                            let _ = self
                                .ticket_create_comment(
                                    &bindings,
                                    &input.owner,
                                    &input.repo,
                                    input.issue_number,
                                    &format!(
                                        "@mikeacjones `{task_display}` failed closed (`ForbiddenPath`): {detail}"
                                    ),
                                )
                                .await;
                        }
                        let pinned_id = self
                            .ticket_upsert_pinned_status(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                &input.workitem_id,
                                &format!(
                                    "`{task_display}` refused on `VerificationContract` (`{}`): {detail}\n\nNo branch was pushed.",
                                    fault_code.as_str()
                                ),
                            )
                            .await
                            .ok();
                        self.record_ledger_run(
                            &input,
                            ImplementLedgerEntry {
                                task_name,
                                base_sha: Some(base_sha.clone()),
                                head_sha: None,
                                fault_code: Some(fault_code),
                                summary: &detail,
                                emit_ops_fault_event: false,
                            },
                        )?;
                        return Ok(PublishImplementEffectsOutput {
                            run_id: input.run_id,
                            published_pr: false,
                            pr_number: *pr_number_hint,
                            pr_url: None,
                            head_sha: None,
                            base_sha: Some(base_sha.clone()),
                            branch_name: Some(branch_name.clone()),
                            pinned_comment_id: pinned_id,
                            fault_code: Some(fault_code),
                            fault_detail: Some(detail),
                            observed_remote_head_sha: None,
                            published_repos: Vec::new(),
                            force_human_merge: false,
                        });
                    }

                    let mut published_repos: Vec<PublishedWorkingRepo> =
                        Vec::with_capacity(targets.len());

                    for target in targets {
                        let target_git_host = target.git_host.clone();
                        let (t_remote_url, t_git_auth) = self
                            .resolve_target_remote_and_auth(
                                &target.owner,
                                &target.repo,
                                &target_git_host,
                                target.touches_workflows,
                            )
                            .await?;
                        let t_mirror_path = mirrors
                            .repo_mirror_path_for_host(&target_git_host, &target.owner, &target.repo)
                            .map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("invalid repo mirror path: {e}"),
                            )))
                        })?;

                        // 3. Defense-in-depth validation + in-memory SSH commit signing + parent-tip-guarded push.
                        let pub_req = BundlePublishRequest {
                            mirror_path: t_mirror_path.clone(),
                            bundle_path: target.bundle_path,
                            run_id: input.run_id,
                            base_sha: target.base_sha.clone(),
                            base_branch: Some(target.base_branch.clone()),
                            branch_name: branch_name.clone(),
                            expected_remote_tip: target.expected_remote_tip.clone(),
                            allow_force_with_lease_rebase: *allow_force_with_lease_rebase,
                            remote_url: t_remote_url.clone(),
                            auth: t_git_auth.clone(),
                            committer_name: self.committer_name.clone(),
                            committer_email: self.committer_email.clone(),
                            timestamp_secs: manifest_ts_secs,
                            immutable_globs: target.immutable_globs,
                        };

                        let mut t_push_result =
                            match publish_bundle_signed_and_guarded_with_ci_policy(
                                &pub_req,
                                &signer,
                                target.ci_workflow_policy.as_ref(),
                            ) {
                            Ok(res) => res,
                            Err(
                                err @ (GitPublishError::ForbiddenPath(_)
                                | GitPublishError::InvalidTsfToml(_)
                                | GitPublishError::EmptyDiff { .. }
                                | GitPublishError::BundleNotFound(_)
                                | GitPublishError::NonAppendOnlyRework { .. }),
                            ) => {
                                let fault_code = match &err {
                                    GitPublishError::ForbiddenPath(_) => FaultCode::ForbiddenPath,
                                    GitPublishError::InvalidTsfToml(_) => FaultCode::CiRefused,
                                    GitPublishError::EmptyDiff { .. }
                                    | GitPublishError::BundleNotFound(_)
                                    | GitPublishError::NonAppendOnlyRework { .. } => {
                                        FaultCode::SchemaProposalInvalid
                                    }
                                    _ => FaultCode::ForbiddenPath,
                                };
                                let detail = err.to_string();
                                let _ = self
                                    .ticket_add_labels(
                                        &bindings,
                                        &input.owner,
                                        &input.repo,
                                        input.issue_number,
                                        &["needs-human".into(), "tsf:fault".into()],
                                    )
                                    .await;
                                let pinned_id = self
                                    .ticket_upsert_pinned_status(
                                        &bindings,
                                        &input.owner,
                                        &input.repo,
                                        input.issue_number,
                                        &input.workitem_id,
                                        &format!(
                                            "`{task_display}` refused on host validation (`{}`): {detail}\n\nNo branch was pushed.",
                                            fault_code.as_str()
                                        ),
                                    )
                                    .await
                                    .ok();
                                let _ = self
                                    .ticket_create_comment(
                                        &bindings,
                                        &input.owner,
                                        &input.repo,
                                        input.issue_number,
                                        &format!(
                                            "@mikeacjones `{task_display}` failed closed (`{}`): {detail}",
                                            fault_code.as_str()
                                        ),
                                    )
                                    .await;
                                self.record_ledger_run(
                                    &input,
                                    ImplementLedgerEntry {
                                        task_name,
                                        base_sha: Some(base_sha.clone()),
                                        head_sha: None,
                                        fault_code: Some(fault_code),
                                        summary: &detail,
                                        emit_ops_fault_event: false,
                                    },
                                )?;
                                return Ok(PublishImplementEffectsOutput {
                                    run_id: input.run_id,
                                    published_pr: false,
                                    pr_number: *pr_number_hint,
                                    pr_url: None,
                                    head_sha: None,
                                    base_sha: Some(base_sha.clone()),
                                    branch_name: Some(branch_name.clone()),
                                    pinned_comment_id: pinned_id,
                                    fault_code: Some(fault_code),
                                    fault_detail: Some(detail),
                                    observed_remote_head_sha: None,
                                    published_repos: Vec::new(),
                                    force_human_merge: false,
                                });
                            }
                            Err(err @ GitPublishError::ParentTipMismatch { .. }) => {
                                let detail = err.to_string();
                                let observed_remote = if target_git_host == GitHostId::github()
                                    && let Some(gh) = &self.github
                                {
                                    match gh
                                        .get_branch_sha(&target.owner, &target.repo, branch_name)
                                        .await
                                        .ok()
                                        .flatten()
                                    {
                                        Some(sha) => Some(sha),
                                        None => ls_remote_branch_sha(
                                            &t_mirror_path,
                                            &t_remote_url,
                                            branch_name,
                                            &t_git_auth,
                                        )
                                        .ok()
                                        .flatten(),
                                    }
                                } else {
                                    ls_remote_branch_sha(
                                        &t_mirror_path,
                                        &t_remote_url,
                                        branch_name,
                                        &t_git_auth,
                                    )
                                    .ok()
                                    .flatten()
                                };
                                let status_msg = match &observed_remote {
                                    Some(remote_sha) => format!(
                                        "`{task_display}` push aborted safely by parent-tip guard (`{}` landed on `{branch_name}`); resetting epoch and re-entering at `tsf/check`.",
                                        &remote_sha[..remote_sha.len().min(12)]
                                    ),
                                    None => format!(
                                        "`{task_display}` push aborted by parent-tip guard (`NeedsClarification`): {detail}"
                                    ),
                                };
                                let pinned_id = self
                                    .ticket_upsert_pinned_status(
                                        &bindings,
                                        &input.owner,
                                        &input.repo,
                                        input.issue_number,
                                        &input.workitem_id,
                                        &status_msg,
                                    )
                                    .await
                                    .ok();
                                self.record_ledger_run(
                                    &input,
                                    ImplementLedgerEntry {
                                        task_name,
                                        base_sha: Some(base_sha.clone()),
                                        head_sha: None,
                                        fault_code: Some(FaultCode::NeedsClarification),
                                        summary: &detail,
                                        emit_ops_fault_event: false,
                                    },
                                )?;
                                return Ok(PublishImplementEffectsOutput {
                                    run_id: input.run_id,
                                    published_pr: false,
                                    pr_number: *pr_number_hint,
                                    pr_url: None,
                                    head_sha: None,
                                    base_sha: Some(base_sha.clone()),
                                    branch_name: Some(branch_name.clone()),
                                    pinned_comment_id: pinned_id,
                                    fault_code: Some(FaultCode::NeedsClarification),
                                    fault_detail: Some(detail),
                                    observed_remote_head_sha: observed_remote,
                                    published_repos: Vec::new(),
                                    force_human_merge: false,
                                });
                            }
                            Err(err) => {
                                return Err(ActivityError::Application(Box::new(
                                    ApplicationFailure::builder(format!(
                                        "publish_bundle_signed_and_guarded failed: {err}"
                                    ))
                                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                                    .build(),
                                )));
                            }
                        };

                        // 3b. Refresh `base_sha` via `merge-base(origin/<base_branch>, pushed_head_sha)`
                        //     so if `Rework` merged/rebased a newer base branch, downstream Check/
                        //     Adversarial/Review diffs anchor to the refreshed merge-base (`#85`).
                        t_push_result.base_sha = compute_refreshed_merge_base(
                            &t_mirror_path,
                            &target.base_branch,
                            &t_push_result.head_sha,
                            &t_push_result.base_sha,
                        );

                        // 4. Open silent Draft PR idempotently (`draft: true`, `requested_reviewers: []`).
                        //    P1-7: Emit `Closes #N` ONLY when the ticket tracker provider AND
                        //    repository match the PR's Git host & repository; otherwise link
                        //    `Tracks <tracker_repo>#<N>` so merging never closes unrelated issues!
                        let empty_rewrites = BTreeMap::new();
                        let target_slug = format!("{}/{}", target.owner, target.repo);
                        let same_provider_and_repo = bindings.tracker_id.as_str()
                            == target_git_host.as_str()
                            && bindings
                                .tracker_repo_slug
                                .eq_ignore_ascii_case(&target_slug);
                        let tracker_web_url = self
                            .ticket_trackers
                            .get(&bindings.tracker_id)
                            .map(|t| {
                                t.ticket_web_url(
                                    &bindings.tracker_repo_slug,
                                    &input.issue_number.to_string(),
                                )
                            });
                        let initial_body = if target.is_primary {
                            render_draft_pr_body_for_tracker(
                                input.issue_number,
                                same_provider_and_repo,
                                &bindings.tracker_repo_slug,
                                tracker_web_url.as_deref(),
                                &effective_proposal,
                                &empty_rewrites,
                                &[],
                            )
                        } else {
                            render_coordinated_draft_pr_body(
                                input.issue_number,
                                &primary_slug,
                                &target_slug,
                                &effective_proposal,
                                &empty_rewrites,
                                &[],
                            )
                        };

                        let t_pr = if target_git_host != GitHostId::github() {
                            let host = self.git_hosts.get(&target_git_host).ok_or_else(|| {
                                ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "git host '{target_git_host}' is not configured for open_or_update_pr on {target_slug}"
                                    )),
                                ))
                            })?;
                            let repo_ref = RepositoryRef {
                                git_host: target_git_host.clone(),
                                repository: target_slug.clone(),
                                web_url: Some(host.repository_web_url(&target_slug)),
                            };
                            // P1-6 (Round 9): Standalone Forgejo PR Rework MUST preserve the
                            // existing human-authored PR title, description, and draft/ready state
                            // (never overwriting it with a synthetic ticket title/body/WIP/marker)!
                            let snap = if target.is_primary
                                && is_standalone_pr_workitem
                                && let Some(existing_num) = pr_number_hint
                            {
                                let pr_ref = PullRequestRef {
                                    repository: repo_ref,
                                    pull_request_id: existing_num.to_string(),
                                    display_key: format!("#{existing_num}"),
                                    web_url: Some(host.pull_request_web_url(
                                        &target_slug,
                                        &existing_num.to_string(),
                                    )),
                                };
                                host.get_pull_request(&pr_ref).await.map_err(|err| {
                                    git_host_error_to_activity_error(
                                        "get_pull_request(standalone_rework)",
                                        err,
                                    )
                                })?
                            } else {
                                host.open_or_update_pr(
                                    &PullRequestMutation {
                                        repository: repo_ref,
                                        base_branch: target.base_branch.clone(),
                                        head_branch: branch_name.clone(),
                                        title: effective_proposal.pr_title.clone(),
                                        body: initial_body,
                                        draft: true,
                                        existing_pull_request_id: pr_number_hint
                                            .filter(|_| target.is_primary)
                                            .map(|n| n.to_string()),
                                    },
                                    AuthorityContext::Factory,
                                )
                                .await
                                .map_err(|err| {
                                    git_host_error_to_activity_error("open_or_update_pr", err)
                                })?
                            };
                            let pr_num = snap
                                .pull_request
                                .pull_request_id
                                .parse::<u64>()
                                .unwrap_or(0);
                            PullRequestInfo {
                                number: pr_num,
                                title: snap.title,
                                body: snap.body,
                                draft: snap.is_draft,
                                head_ref: snap.head_branch,
                                head_sha: snap.head_sha,
                                base_ref: snap.base_branch,
                                base_sha: snap.base_sha,
                                html_url: snap.pull_request.web_url,
                            }
                        } else {
                            let gh = self.github.as_ref().ok_or_else(|| {
                                ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(
                                        "GitHub client not configured for pull request publication",
                                    ),
                                ))
                            })?;
                            let existing_pr = gh
                                .find_open_pr_for_branch(&target.owner, &target.repo, branch_name)
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error("find_open_pr_for_branch", err)
                                })?;
                            match existing_pr {
                                Some(found) => found,
                                None => gh
                                    .create_draft_pull_request(
                                        &target.owner,
                                        &target.repo,
                                        &CreatePullRequestRequest {
                                            title: effective_proposal.pr_title.clone(),
                                            head: branch_name.clone(),
                                            base: target.base_branch.clone(),
                                            body: initial_body,
                                            draft: true,
                                        },
                                    )
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error(
                                            "create_draft_pull_request",
                                            err,
                                        )
                                    })?,
                            }
                        };

                        published_repos.push(PublishedWorkingRepo {
                            is_primary: target.is_primary,
                            git_host: target_git_host,
                            owner: target.owner,
                            repo: target.repo,
                            mirror_path: t_mirror_path,
                            remote_url: t_remote_url,
                            git_auth: t_git_auth,
                            push_result: t_push_result,
                            pr: t_pr,
                            url_rewrites: BTreeMap::new(),
                        });
                    }

                    // 5. Upload `_tsf-artifacts/pr-<m>` screenshots per modified working repository
                    //    and rewrite `tsf-artifact://` links + cross-link sibling multi-repo PRs!
                    if !staged_artifact_ids.is_empty() {
                        let artifacts_dir = run_dir.join("artifacts");
                        if artifacts_dir.exists() {
                            for pub_repo in &mut published_repos {
                                let pub_git_host = &pub_repo.git_host;
                                // P2-2: For non-GitHub Git hosts, generate raw artifact URLs from
                                // the provider's web base (`{repo_web_url}/raw/branch`) instead of
                                // defaulting to `https://raw.githubusercontent.com`.
                                let effective_raw_url_base = self.raw_artifact_url_base.clone().or_else(|| {
                                    if *pub_git_host != GitHostId::github() {
                                        let slug = format!("{}/{}", pub_repo.owner, pub_repo.repo);
                                        self.git_hosts.get(pub_git_host).map(|h| {
                                            format!(
                                                "{}/raw/branch",
                                                h.repository_web_url(&slug).trim_end_matches('/')
                                            )
                                        })
                                    } else {
                                        None
                                    }
                                });
                                let art_res = publish_staged_artifacts_branch(
                                    &ArtifactBranchPublishRequest {
                                        mirror_path: pub_repo.mirror_path.clone(),
                                        owner: pub_repo.owner.clone(),
                                        repo: pub_repo.repo.clone(),
                                        pr_number: pub_repo.pr.number,
                                        artifacts_dir: artifacts_dir.clone(),
                                        artifact_ids: staged_artifact_ids.clone(),
                                        remote_url: pub_repo.remote_url.clone(),
                                        auth: pub_repo.git_auth.clone(),
                                        committer_name: self.committer_name.clone(),
                                        committer_email: self.committer_email.clone(),
                                        timestamp_secs: manifest_ts_secs,
                                        raw_url_base: effective_raw_url_base,
                                    },
                                    &signer,
                                )
                                .map_err(|e| {
                                    ActivityError::Application(Box::new(
                                        ApplicationFailure::builder(format!(
                                            "publish_staged_artifacts_branch failed: {e}"
                                        ))
                                        .type_name(FaultCode::NetworkBlip.as_str().to_string())
                                        .build(),
                                    ))
                                })?;
                                pub_repo.url_rewrites = art_res.url_rewrites;
                            }
                        }
                    }

                    let is_coordinated = published_repos.len() > 1;
                    let all_pr_tuples: Vec<(usize, String, u64, String)> = published_repos
                        .iter()
                        .enumerate()
                        .map(|(idx, r)| {
                            let slug = format!("{}/{}", r.owner, r.repo);
                            let url = r.pr.html_url.clone().unwrap_or_else(|| {
                                format!("https://github.com/{slug}/pull/{}", r.pr.number)
                            });
                            (idx, slug, r.pr.number, url)
                        })
                        .collect();

                    let is_standalone_pr_workitem = input.workitem_id.contains("/pr/");
                    for (idx, pub_repo) in published_repos.iter_mut().enumerate() {
                        if is_coordinated || !pub_repo.url_rewrites.is_empty() {
                            let target_slug = format!("{}/{}", pub_repo.owner, pub_repo.repo);
                            let pub_git_host = pub_repo.git_host.clone();
                            let same_provider_and_repo = bindings.tracker_id.as_str()
                                == pub_git_host.as_str()
                                && bindings
                                    .tracker_repo_slug
                                    .eq_ignore_ascii_case(&target_slug);
                            let tracker_web_url =
                                self.ticket_trackers.get(&bindings.tracker_id).map(|t| {
                                    t.ticket_web_url(
                                        &bindings.tracker_repo_slug,
                                        &input.issue_number.to_string(),
                                    )
                                });
                            let sibling_prs: Vec<(String, u64, String)> = all_pr_tuples
                                .iter()
                                .filter(|(i, _, _, _)| *i != idx)
                                .map(|(_, slug, num, url)| (slug.clone(), *num, url.clone()))
                                .collect();
                            let body = if is_standalone_pr_workitem
                                && !is_coordinated
                                && pub_repo.is_primary
                            {
                                append_standalone_pr_screenshots_body(
                                    &pub_repo.pr.body,
                                    &effective_proposal,
                                    &pub_repo.url_rewrites,
                                )
                            } else if is_coordinated && !pub_repo.is_primary {
                                render_coordinated_draft_pr_body(
                                    input.issue_number,
                                    &primary_slug,
                                    &target_slug,
                                    &effective_proposal,
                                    &pub_repo.url_rewrites,
                                    &sibling_prs,
                                )
                            } else {
                                render_draft_pr_body_for_tracker(
                                    input.issue_number,
                                    same_provider_and_repo,
                                    &bindings.tracker_repo_slug,
                                    tracker_web_url.as_deref(),
                                    &effective_proposal,
                                    &pub_repo.url_rewrites,
                                    &sibling_prs,
                                )
                            };
                            if pub_git_host != GitHostId::github() {
                                let host = self.git_hosts.get(&pub_git_host).ok_or_else(|| {
                                    ActivityError::Application(Box::new(
                                        ApplicationFailure::non_retryable(format!(
                                            "git host '{pub_git_host}' not configured for update_pull_request_body"
                                        )),
                                    ))
                                })?;
                                let snap = host
                                    .open_or_update_pr(
                                        &PullRequestMutation {
                                            repository: RepositoryRef {
                                                git_host: pub_git_host.clone(),
                                                repository: target_slug.clone(),
                                                web_url: Some(
                                                    host.repository_web_url(&target_slug),
                                                ),
                                            },
                                            base_branch: pub_repo.pr.base_ref.clone(),
                                            head_branch: pub_repo.pr.head_ref.clone(),
                                            title: pub_repo.pr.title.clone(),
                                            body,
                                            draft: pub_repo.pr.draft,
                                            existing_pull_request_id: Some(
                                                pub_repo.pr.number.to_string(),
                                            ),
                                        },
                                        AuthorityContext::Factory,
                                    )
                                    .await
                                    .map_err(|err| {
                                        git_host_error_to_activity_error("open_or_update_pr", err)
                                    })?;
                                pub_repo.pr.body = snap.body;
                                pub_repo.pr.html_url = snap.pull_request.web_url;
                            } else if let Some(gh) = &self.github {
                                pub_repo.pr = gh
                                    .update_pull_request_body(
                                        &pub_repo.owner,
                                        &pub_repo.repo,
                                        pub_repo.pr.number,
                                        None,
                                        &body,
                                    )
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error(
                                            "update_pull_request_body",
                                            err,
                                        )
                                    })?;
                            }
                        }
                    }

                    let published_repo_effects: Vec<PublishedRepoEffect> = published_repos
                        .iter()
                        .map(|r| PublishedRepoEffect {
                            owner: r.owner.clone(),
                            repo: r.repo.clone(),
                            git_host: Some(r.git_host.as_str().to_string()),
                            is_primary: r.is_primary,
                            pr_number: r.pr.number,
                            pr_url: r.pr.html_url.clone(),
                            head_sha: r.push_result.head_sha.clone(),
                            base_sha: r.push_result.base_sha.clone(),
                            branch_name: r.push_result.branch_name.clone(),
                        })
                        .collect();

                    let primary_repo_opt = published_repos.iter().find(|r| r.is_primary);
                    let display_repo = primary_repo_opt.unwrap_or(&published_repos[0]);

                    // 5b. Post inline review thread replies authored by `Rework` (`#33` AC 1).
                    for reply in &effective_proposal.review_replies {
                        let body = reply.body_md.trim();
                        if body.is_empty() {
                            continue;
                        }
                        if bindings.primary_git_host != GitHostId::github()
                            || self.github.is_none()
                        {
                            let _ = self
                                .ticket_create_comment(
                                    &bindings,
                                    &input.owner,
                                    &input.repo,
                                    input.issue_number,
                                    &format!("Re `{}`: {body}", reply.thread_id),
                                )
                                .await;
                            continue;
                        }
                        let gh = self.github.as_ref().expect("checked is_some above");
                        let raw_tid = reply
                            .thread_id
                            .trim()
                            .trim_start_matches("comment-")
                            .trim_start_matches("thread-");
                        if raw_tid.starts_with("PRRT_") {
                            if gh
                                .reply_pull_request_review_thread(
                                    &display_repo.owner,
                                    &display_repo.repo,
                                    raw_tid,
                                    body,
                                )
                                .await
                                .is_ok()
                            {
                                let _ = gh
                                    .resolve_pull_request_review_thread(
                                        &display_repo.owner,
                                        &display_repo.repo,
                                        raw_tid,
                                    )
                                    .await;
                            } else {
                                let _ = gh
                                    .create_comment(
                                        &display_repo.owner,
                                        &display_repo.repo,
                                        display_repo.pr.number,
                                        &format!("Re `{}`: {body}", reply.thread_id),
                                    )
                                    .await;
                            }
                        } else if let Ok(comment_id) = raw_tid.parse::<u64>() {
                            if gh
                                .reply_to_review_comment(
                                    &display_repo.owner,
                                    &display_repo.repo,
                                    display_repo.pr.number,
                                    comment_id,
                                    body,
                                )
                                .await
                                .is_err()
                            {
                                let _ = gh
                                    .create_comment(
                                        &display_repo.owner,
                                        &display_repo.repo,
                                        display_repo.pr.number,
                                        &format!("Re thread `{}`: {body}", reply.thread_id),
                                    )
                                    .await;
                            }
                        } else {
                            let _ = gh
                                .create_comment(
                                    &display_repo.owner,
                                    &display_repo.repo,
                                    display_repo.pr.number,
                                    &format!("Re `{}`: {body}", reply.thread_id),
                                )
                                .await;
                        }
                    }

                    // 6. Update ONE quiet pinned status comment in place (zero @mention spam).
                    let short = &display_repo.push_result.head_sha
                        [..display_repo.push_result.head_sha.len().min(12)];
                    let pinned_msg = if is_rework || is_simplify {
                        format!(
                            "`{task_display}` pushed {} signed commit(s) to PR #{} (`{}` at `{short}`, epoch {}); starting fresh-Runner `tsf/check`.",
                            display_repo.push_result.signed_commit_count,
                            display_repo.pr.number,
                            branch_name,
                            input.epoch_id
                        )
                    } else {
                        format!(
                            "Draft PR #{} opened on `{}` (`{short}`, {} signed commit(s)); starting fresh-Runner `tsf/check`.",
                            display_repo.pr.number,
                            branch_name,
                            display_repo.push_result.signed_commit_count
                        )
                    };
                    let pinned_id = self
                        .ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            &pinned_msg,
                        )
                        .await?;

                    // 7. Record `runs` and `runs_fts` in `RunsLedger`.
                    let summary = if is_rework || is_simplify {
                        format!(
                            "{task_display} updated PR #{} ({}) to {}",
                            display_repo.pr.number, branch_name, display_repo.push_result.head_sha
                        )
                    } else {
                        format!(
                            "Opened silent Draft PR #{} ({}) at {}",
                            display_repo.pr.number, branch_name, display_repo.push_result.head_sha
                        )
                    };
                    self.record_ledger_run(
                        &input,
                        ImplementLedgerEntry {
                            task_name,
                            base_sha: Some(display_repo.push_result.base_sha.clone()),
                            head_sha: Some(display_repo.push_result.head_sha.clone()),
                            fault_code: None,
                            summary: &summary,
                            emit_ops_fault_event: false,
                        },
                    )?;

                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: true,
                        pr_number: primary_repo_opt.map(|r| r.pr.number),
                        pr_url: primary_repo_opt.and_then(|r| r.pr.html_url.clone()),
                        head_sha: primary_repo_opt.map(|r| r.push_result.head_sha.clone()),
                        base_sha: primary_repo_opt.map(|r| r.push_result.base_sha.clone()),
                        branch_name: Some(branch_name.clone()),
                        pinned_comment_id: Some(pinned_id),
                        fault_code: None,
                        fault_detail: None,
                        observed_remote_head_sha: None,
                        published_repos: published_repo_effects,
                        force_human_merge,
                    })
                }

                ImplementEffectKind::NeedsClarification {
                    prompt_rev,
                    issue_body_sha256,
                    question_md,
                    options,
                    operator_login,
                    pr_number,
                } => {
                    self.ticket_add_labels(
                        &bindings,
                        &input.owner,
                        &input.repo,
                        input.issue_number,
                        &["needs-human".into()],
                    )
                    .await?;

                    let loud_body = render_clarification_comment(
                        operator_login,
                        *prompt_rev,
                        issue_body_sha256,
                        &NeedsClarificationProposal {
                            question_md: question_md.clone(),
                            options: options.clone(),
                        },
                    );
                    self.ticket_create_comment(
                        &bindings,
                        &input.owner,
                        &input.repo,
                        input.issue_number,
                        &loud_body,
                    )
                    .await?;

                    let pinned_id = self
                        .ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            &format!(
                                "Parked on `needs-human` (`NeedsClarification`, `prompt_rev={prompt_rev}`)."
                            ),
                        )
                        .await?;

                    // When `Rework` requests clarification on a Work item that already has an open
                    // PR, mirror a concise pointer on the PR's pinned status comment so viewing the
                    // PR immediately explains why it is parked and where to reply.
                    if let Some(pr_num) = pr_number.filter(|n| *n != input.issue_number) {
                        let _ = self
                            .ticket_upsert_pinned_status(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                pr_num,
                                &input.workitem_id,
                                &format!(
                                    "Parked on `needs-human` (`NeedsClarification`, `prompt_rev={prompt_rev}`): awaiting human clarification on #{}. Reply on #{} to resume.",
                                    input.issue_number, input.issue_number
                                ),
                            )
                            .await;
                    }

                    self.record_ledger_run(
                        &input,
                        ImplementLedgerEntry {
                            task_name: default_task_name,
                            base_sha: None,
                            head_sha: None,
                            fault_code: Some(FaultCode::NeedsClarification),
                            summary: question_md,
                            emit_ops_fault_event: false,
                        },
                    )?;

                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: None,
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: Some(pinned_id),
                        fault_code: Some(FaultCode::NeedsClarification),
                        fault_detail: Some(question_md.clone()),
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    })
                }

                ImplementEffectKind::ClarificationReplyRejected {
                    expected_prompt_rev,
                    observed_prompt_rev,
                    reason,
                } => {
                    let pinned_id = self
                        .ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            &format!(
                                "Ignored stale clarification reply (expected `prompt_rev={expected_prompt_rev}`, observed `{observed_prompt_rev:?}`): {reason}"
                            ),
                        )
                        .await?;
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: None,
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: Some(pinned_id),
                        fault_code: None,
                        fault_detail: None,
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    })
                }

                ImplementEffectKind::ClarificationResumed => {
                    self.ticket_remove_label(
                        &bindings,
                        &input.owner,
                        &input.repo,
                        input.issue_number,
                        "needs-human",
                    )
                    .await?;
                    let pinned_id = self
                        .ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            "Clarification received; resuming `Implement`.",
                        )
                        .await?;
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: None,
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: Some(pinned_id),
                        fault_code: None,
                        fault_detail: None,
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    })
                }

                ImplementEffectKind::QuotaPaused {
                    resets_at_ms,
                    escalate_needs_human,
                    operator_login,
                    reason,
                } => {
                    let mut labels = vec!["tsf:paused-quota".to_string()];
                    if *escalate_needs_human {
                        labels.push("needs-human".to_string());
                    }
                    self.ticket_add_labels(
                        &bindings,
                        &input.owner,
                        &input.repo,
                        input.issue_number,
                        &labels,
                    )
                    .await?;

                    let reset_utc = tsf_policy::workitem::format_quota_reset_utc(*resets_at_ms);
                    let reset_note = if resets_at_ms.is_some() {
                        format!("`{reset_utc}`")
                    } else {
                        "unknown reset time".into()
                    };
                    let pinned_msg = if *escalate_needs_human {
                        format!(
                            "Paused on `QuotaExhausted` (`tsf:paused-quota`, `needs-human`, 0 strikes): {reason} ({reset_note})."
                        )
                    } else {
                        format!(
                            "Paused quietly on `QuotaExhausted` (`tsf:paused-quota`, 0 strikes); sleeping on zero-slot Temporal timer until {reset_note}."
                        )
                    };
                    let pinned_id = self
                        .ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            &pinned_msg,
                        )
                        .await?;

                    if *escalate_needs_human {
                        self.ticket_create_comment(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &format!(
                                "@{operator_login} `QuotaExhausted` exceeds the 24h auto-pause ceiling ({reset_note}): {reason}"
                            ),
                        )
                        .await?;
                    }

                    self.record_ledger_run(
                        &input,
                        ImplementLedgerEntry {
                            task_name: default_task_name,
                            base_sha: None,
                            head_sha: None,
                            fault_code: Some(FaultCode::QuotaExhausted),
                            summary: reason,
                            emit_ops_fault_event: false,
                        },
                    )?;

                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: None,
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: Some(pinned_id),
                        fault_code: Some(FaultCode::QuotaExhausted),
                        fault_detail: Some(reason.clone()),
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    })
                }

                ImplementEffectKind::QuotaResumed => {
                    self.ticket_remove_label(
                        &bindings,
                        &input.owner,
                        &input.repo,
                        input.issue_number,
                        "tsf:paused-quota",
                    )
                    .await?;
                    let pinned_id = self
                        .ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            &format!("Quota reset timer fired; resuming `{default_task_display}` (0 strikes)."),
                        )
                        .await?;
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: None,
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: Some(pinned_id),
                        fault_code: None,
                        fault_detail: None,
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    })
                }

                ImplementEffectKind::StallReminder {
                    pr_number,
                    head_sha,
                    operator_login,
                    stall_secs,
                } => {
                    let target_num = pr_number.unwrap_or(input.issue_number);
                    let reminder = format!(
                        "@{operator_login} Friendly reminder: PR #{target_num} has been awaiting human review for {}s (head `{}`).",
                        stall_secs,
                        head_sha.as_deref().unwrap_or("unknown")
                    );
                    let pinned_id = self
                        .ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            &reminder,
                        )
                        .await?;
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: *pr_number,
                        pr_url: None,
                        head_sha: head_sha.clone(),
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: Some(pinned_id),
                        fault_code: None,
                        fault_detail: None,
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    })
                }

                ImplementEffectKind::Fault {
                    fault_code,
                    message,
                    loud_escalation,
                    operator_login,
                    add_labels,
                    trigger_global_ops,
                } => {
                    if !add_labels.is_empty() {
                        self.ticket_add_labels(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            add_labels,
                        )
                        .await?;
                    }
                    let pinned_msg = if *loud_escalation || !add_labels.is_empty() {
                        format!(
                            "`{default_task_display}` halted (`{}`): {message}",
                            fault_code.as_str()
                        )
                    } else {
                        format!(
                            "`{default_task_display}` retrying (`{}`): {message}",
                            fault_code.as_str()
                        )
                    };
                    let pinned_id = self
                        .ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            &pinned_msg,
                        )
                        .await?;
                    if *loud_escalation {
                        self.ticket_create_comment(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &format!(
                                "@{operator_login} `{default_task_display}` halted (`{}`): {message}",
                                fault_code.as_str()
                            ),
                        )
                        .await?;
                    }
                    if *trigger_global_ops && let Some(sink) = &self.ops_sink {
                        let _ = sink
                            .report_ops_fault(OpsFaultReport {
                                fault_code: *fault_code,
                                summary: format!(
                                    "{default_task_display} halted on {}/{} #{}: {}",
                                    input.owner,
                                    input.repo,
                                    input.issue_number,
                                    fault_code.as_str()
                                ),
                                detail: message.clone(),
                                occurred_at_utc: current_utc_rfc3339(),
                            })
                            .await;
                    }
                    self.record_ledger_run(
                        &input,
                        ImplementLedgerEntry {
                            task_name: default_task_name,
                            base_sha: None,
                            head_sha: None,
                            fault_code: Some(*fault_code),
                            summary: message,
                            emit_ops_fault_event: *trigger_global_ops || *loud_escalation,
                        },
                    )?;
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: None,
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: Some(pinned_id),
                        fault_code: Some(*fault_code),
                        fault_detail: Some(message.clone()),
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    })
                }

                ImplementEffectKind::ReworkCapReached {
                    pr_number,
                    triggering_fault,
                    attempts,
                    max_attempts,
                    operator_login,
                } => {
                    self.ticket_add_labels(
                        &bindings,
                        &input.owner,
                        &input.repo,
                        input.issue_number,
                        &["needs-human".into()],
                    )
                    .await?;
                    let msg = format!(
                        "Halted at `PolicyStop:ReworkCapReached` (`{attempts}/{max_attempts}` automated Rework attempts exhausted in epoch `{}` after `{}`).",
                        input.epoch_id,
                        triggering_fault.as_str()
                    );
                    let pinned_id = self
                        .ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            &msg,
                        )
                        .await?;
                    self.ticket_create_comment(
                        &bindings,
                        &input.owner,
                        &input.repo,
                        input.issue_number,
                        &format!(
                            "@{operator_login} {msg} Push a fix commit, request changes, re-apply `tsf:ready`, or comment `/tsf rework [instructions]` / `/tsf retry` to start a new epoch."
                        ),
                    )
                    .await?;
                    self.record_ledger_run(
                        &input,
                        ImplementLedgerEntry {
                            task_name: "rework",
                            base_sha: None,
                            head_sha: None,
                            fault_code: Some(FaultCode::ReworkCapReached),
                            summary: &msg,
                            emit_ops_fault_event: false,
                        },
                    )?;
                    if let Some(breaker) = &self.circuit_breaker {
                        let now_ms = if input.finished_at_ms > 0 {
                            input.finished_at_ms
                        } else {
                            current_unix_ms()
                        };
                        let _ = breaker
                            .record_workitem_failure_and_trip_if_needed(
                                &input.project_id,
                                &input.workitem_id,
                                input.epoch_id,
                                FaultCode::ReworkCapReached,
                                &msg,
                                now_ms,
                            )
                            .await;
                    }
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: *pr_number,
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: Some(pinned_id),
                        fault_code: Some(FaultCode::ReworkCapReached),
                        fault_detail: Some(msg),
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    })
                }

                ImplementEffectKind::OperatorPaused { pr_number } => {
                    self.ticket_add_labels(
                        &bindings,
                        &input.owner,
                        &input.repo,
                        input.issue_number,
                        &["tsf:paused".into()],
                    )
                    .await?;
                    let pinned_id = self
                        .ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            "Paused by operator (`/tsf pause`). Automated Runs are suppressed until resumed.",
                        )
                        .await?;
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: *pr_number,
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: Some(pinned_id),
                        fault_code: None,
                        fault_detail: None,
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    })
                }

                ImplementEffectKind::ClearLabels {
                    pr_number,
                    labels,
                    status_message,
                } => {
                    for label in labels {
                        let _ = self
                            .ticket_remove_label(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                label,
                            )
                            .await;
                    }
                    if let Some(pr_num) = pr_number
                        && *pr_num != input.issue_number
                    {
                        for label in labels {
                            let _ = self
                                .publish_standalone_pr_discussion(
                                    &bindings,
                                    &input.owner,
                                    &input.repo,
                                    *pr_num,
                                    TicketUpdateKind::RemoveLabel {
                                        label: label.clone(),
                                    },
                                )
                                .await;
                        }
                    }
                    let pinned_id = if let Some(msg) = status_message {
                        self.ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            msg,
                        )
                        .await
                        .ok()
                    } else {
                        None
                    };
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: *pr_number,
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: pinned_id,
                        fault_code: None,
                        fault_detail: None,
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    })
                }

                ImplementEffectKind::BlockerClosedEscalation {
                    blocker_issue_number,
                    reason,
                    operator_login,
                } => {
                    self.ticket_add_labels(
                        &bindings,
                        &input.owner,
                        &input.repo,
                        input.issue_number,
                        &["needs-human".into()],
                    )
                    .await?;
                    let msg = format!(
                        "Halted on dependency closure: blocking issue #{blocker_issue_number} closed as `{reason:?}`."
                    );
                    let pinned_id = self
                        .ticket_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            &msg,
                        )
                        .await?;
                    self.ticket_create_comment(
                        &bindings,
                        &input.owner,
                        &input.repo,
                        input.issue_number,
                        &format!(
                            "@{operator_login} Blocking dependency #{blocker_issue_number} closed as `{reason:?}` instead of `completed`; re-apply `tsf:ready` or `/tsf retry` if work should proceed."
                        ),
                    )
                    .await?;
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: None,
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: Some(pinned_id),
                        fault_code: Some(FaultCode::NeedsClarification),
                        fault_detail: Some(msg),
                        observed_remote_head_sha: None,
                        published_repos: Vec::new(),
                        force_human_merge: false,
                    })
                }
            }
        })
    }
}

/// Compute refreshed `merge-base(origin/<base_branch>, pushed_head_sha)` inside the bare mirror
/// after a signed push succeeds (`#85`, `#90`).
fn compute_refreshed_merge_base(
    mirror_path: &Path,
    base_branch: &str,
    pushed_head_sha: &str,
    fallback_base_sha: &str,
) -> String {
    resolve_effective_base_in_git_dir(
        mirror_path,
        Some(base_branch),
        pushed_head_sha,
        fallback_base_sha,
    )
}

#[cfg(test)]
mod tests {
    use super::compute_refreshed_merge_base;
    use std::fs;
    use std::path::Path;
    use std::process::Command;
    use tempfile::TempDir;

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@e.com")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@e.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn compute_refreshed_merge_base_advances_when_branch_merges_newer_base() {
        let tmp = TempDir::new().unwrap();
        let work = tmp.path().join("work");
        let mirror = tmp.path().join("mirror.git");
        fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "--initial-branch=main"]);
        fs::write(work.join("base.txt"), "v1\n").unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-m", "base v1"]);
        let base_v1 = git(&work, &["rev-parse", "HEAD"]);

        git(&work, &["checkout", "-b", "tsf/issue-85"]);
        fs::write(work.join("feat.txt"), "feat\n").unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-m", "feat"]);
        let feat_before_merge = git(&work, &["rev-parse", "HEAD"]);

        git(&work, &["checkout", "main"]);
        fs::write(work.join("main2.txt"), "v2\n").unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-m", "base v2"]);
        let base_v2 = git(&work, &["rev-parse", "HEAD"]);

        git(&work, &["checkout", "tsf/issue-85"]);
        git(&work, &["merge", "--no-edit", "main"]);
        let feat_after_merge = git(&work, &["rev-parse", "HEAD"]);

        git(
            tmp.path(),
            &[
                "clone",
                "--mirror",
                work.to_str().unwrap(),
                mirror.to_str().unwrap(),
            ],
        );

        assert_eq!(
            compute_refreshed_merge_base(&mirror, "main", &feat_before_merge, &base_v1),
            base_v1,
            "before merging newer main, merge-base stays at base_v1"
        );
        assert_eq!(
            compute_refreshed_merge_base(&mirror, "main", &feat_after_merge, &base_v1),
            base_v2,
            "after merging newer main, merge-base refreshes to base_v2"
        );
    }
}
