//! Live `FetchExploreContext` and retryable `PublishExploreEffects` activity executors
//! on the `orchestrator` Task Queue (`#47`, Spec §1.5, §2.1 #1 & #8, ADR-0012, ADR-0013).
//!
//! Architectural read-only guarantee: [`ExplorePublisherConfig`] carries zero git mirror,
//! zero remote git URL, and zero SSH commit signing keys, so `Explore` physically cannot
//! push branches or close human/public tickets.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use serde_json::json;
use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::git_host::GitHost;
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::github::{HumanSurface, OpsFaultReport};
use tsf_adapters::ledger::{EventInsert, RunFtsEntry, RunRecord, RunsLedger};
use tsf_adapters::ticket_tracker::{TicketTracker, TicketUpdate, TicketUpdateKind};
use tsf_adapters::time::{current_unix_ms, current_utc_rfc3339};
use tsf_policy::config::{AutonomyMode, ProjectsConfig, RepoConfig, ScheduledTicketPolicy};
use tsf_policy::explore::{
    ExploreCommentRenderInput, ExploreDispositionInput, ExplorePromptInput, ExploreTriggerMode,
    build_explore_prompt_packet, build_explore_system_prompt, evaluate_explore_disposition,
    has_explore_run_marker, parse_explore_report_marker, render_explore_comment,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::identity::{GitHostId, RepositoryRef, TicketRef, TicketTrackerId};
use tsf_policy::implement::{
    MAX_DISCOVERIES_COUNT, PromptCommentInput, PromptDiscoveryInput, is_bot_status_comment,
};
use tsf_policy::mcp::ExploreOutcome;
use tsf_policy::trigger::AuthorityContext;
use tsf_policy::wayfinder::WAYFINDER_MAP_LABEL;
use tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN;
use tsf_workflows::activities::{
    BrokerContextItemDto, BrokerContextSnapshot, ExploreEffectKind, FetchExploreContextInput,
    FetchExploreContextOutput, FetchScheduledExploreTargetInput,
    FetchScheduledExploreTargetOutput, PublishExploreEffectsInput, PublishExploreEffectsOutput,
};

use crate::implement::{
    ResolvedProjectProviderBindings, git_host_error_to_activity_error,
    resolve_project_provider_bindings, ticket_tracker_error_to_activity_error,
};
use crate::{OpsAlertSink, github_error_to_activity_error};

/// Injectable execution seam for `OrchestratorActivities::fetch_explore_context`.
pub trait ExploreContextFetcher: Send + Sync {
    fn fetch_explore_context<'a>(
        &'a self,
        input: FetchExploreContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchExploreContextOutput, ActivityError>> + Send + 'a>>;

    fn fetch_scheduled_explore_target<'a>(
        &'a self,
        input: FetchScheduledExploreTargetInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<FetchScheduledExploreTargetOutput, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            Ok(FetchScheduledExploreTargetOutput {
                skip_reason: Some(format!(
                    "scheduled Explore target fetcher not configured for '{}'",
                    input.schedule_name
                )),
                target_issue_number: None,
                explore_auto_ready: false,
                autonomy_mode: AutonomyMode::HumanMerge,
                pool: input.pool,
                timeout_minutes: 25,
                max_project_workitems: 2,
                operator_login: DEFAULT_OPERATOR_LOGIN.to_string(),
                context: None,
            })
        })
    }
}

/// Injectable execution seam for `OrchestratorActivities::publish_explore_effects`.
pub trait ExploreEffectsPublisher: Send + Sync {
    fn publish_explore_effects<'a>(
        &'a self,
        input: PublishExploreEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishExploreEffectsOutput, ActivityError>> + Send + 'a>,
    >;
}

/// Production `FetchExploreContext` executor assembling `<= 32 KiB` read-only `Explore` prompt
/// packets (fencing `<untrusted_public_issue>` prose safely, stripping smuggled contracts and bot
/// status comments, and injecting `<= 8 KiB` active `<project>/discoveries`).
pub struct LiveExploreContextFetcher {
    state_dir: PathBuf,
    ledger: Arc<Mutex<RunsLedger>>,
    github: Option<Arc<dyn HumanSurface>>,
    git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
    ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
}

impl LiveExploreContextFetcher {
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

    /// Multi-provider [`LiveExploreContextFetcher`] supporting GitHub, Forgejo, and hybrid
    /// Projects independently (`P4H` P1-5, ADR-0020).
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
}

impl ExploreContextFetcher for LiveExploreContextFetcher {
    fn fetch_explore_context<'a>(
        &'a self,
        input: FetchExploreContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchExploreContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let operator_login = if input.operator_login.trim().is_empty() {
                DEFAULT_OPERATOR_LOGIN.to_string()
            } else {
                input.operator_login.clone()
            };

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

            let (issue_title, issue_body, issue_labels, prompt_comments): (
                String,
                String,
                Vec<String>,
                Vec<PromptCommentInput>,
            ) = if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
                let ticket_ref = TicketRef {
                    tracker: bindings.tracker_id.clone(),
                    ticket_id: format!("{}#{}", bindings.tracker_repo_slug, input.issue_number),
                    display_key: format!("#{}", input.issue_number),
                    web_url: None,
                };
                let snap = tracker
                    .read(&ticket_ref)
                    .await
                    .map_err(|err| ticket_tracker_error_to_activity_error("read(explore)", err))?;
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
                (snap.title, snap.body, snap.labels, comments)
            } else if bindings.tracker_id == TicketTrackerId::github()
                && let Some(gh) = &self.github
            {
                let issue = gh
                    .get_issue(&input.owner, &input.repo, input.issue_number)
                    .await
                    .map_err(|err| github_error_to_activity_error("get_issue(explore)", err))?;
                let gh_comments = gh
                    .list_issue_comments(&input.owner, &input.repo, input.issue_number)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("list_issue_comments(explore)", err)
                    })?;
                let comments = gh_comments
                    .into_iter()
                    .map(|c| PromptCommentInput {
                        id: c.id,
                        author: c.author,
                        is_bot: c.is_bot,
                        body: c.body,
                    })
                    .collect();
                (issue.title, issue.body, issue.labels, comments)
            } else {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "ticket tracker '{}' is not configured for Explore on project '{}' (refusing cross-provider fallback)",
                        bindings.tracker_id, input.project_id
                    )),
                )));
            };

            let has_tsf_intake_label = issue_labels.iter().any(|l| l == "tsf:intake");
            let has_tsf_ready_label = issue_labels.iter().any(|l| l == "tsf:ready");
            let has_tsf_explore_label = issue_labels.iter().any(|l| l == "tsf:explore");

            let now_ms = current_unix_ms();
            let discoveries: Vec<PromptDiscoveryInput> = {
                let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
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

            let broker_issue_comments: Vec<BrokerContextItemDto> = prompt_comments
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

            let mut is_default_branch_match = true;
            let remote_base_sha: Option<String> =
                if bindings.primary_git_host == GitHostId::github()
                    && let Some(gh) = &self.github
                {
                    gh.get_branch_sha(&input.owner, &input.repo, &input.base_branch)
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("get_branch_sha(explore)", err)
                        })?
                } else if let Some(host) = self.git_hosts.get(&bindings.primary_git_host) {
                    let repo_ref = RepositoryRef {
                        git_host: bindings.primary_git_host.clone(),
                        repository: format!("{}/{}", input.owner, input.repo),
                        web_url: None,
                    };
                    let snap = host
                        .inspect(&repo_ref)
                        .await
                        .map_err(|err| git_host_error_to_activity_error("inspect(explore)", err))?;
                    if snap.default_branch == input.base_branch {
                        snap.default_branch_head_sha
                    } else {
                        is_default_branch_match = false;
                        None
                    }
                } else {
                    None
                };

            let base_sha = match remote_base_sha {
                Some(sha) => sha,
                None => {
                    let mirrors = BareMirrorStore::in_state_dir(&self.state_dir);
                    let exact = mirrors
                        .resolve_commit_sha_for_host(
                            &bindings.primary_git_host,
                            &input.owner,
                            &input.repo,
                            &format!("refs/heads/{}", input.base_branch),
                        )
                        .or_else(|_| {
                            mirrors.resolve_commit_sha_for_host(
                                &bindings.primary_git_host,
                                &input.owner,
                                &input.repo,
                                &format!("refs/remotes/origin/{}", input.base_branch),
                            )
                        });
                    let resolved = if is_default_branch_match {
                        exact.or_else(|_| {
                            mirrors.resolve_commit_sha_for_host(
                                &bindings.primary_git_host,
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

            let packet = build_explore_prompt_packet(&ExplorePromptInput {
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                issue_number: input.issue_number,
                title: issue_title.clone(),
                body: issue_body,
                base_branch: input.base_branch.clone(),
                base_sha: base_sha.clone(),
                mode: input.mode,
                operator_login,
                comments: prompt_comments,
                discoveries,
            });

            let system_prompt = build_explore_system_prompt(
                &input.owner,
                &input.repo,
                input.issue_number,
                &input.base_branch,
                &base_sha,
                input.mode,
            );

            Ok(FetchExploreContextOutput {
                issue_number: input.issue_number,
                issue_title,
                issue_body_sha256: packet.issue_body_sha256,
                has_tsf_intake_label,
                has_tsf_ready_label,
                has_tsf_explore_label,
                has_untrusted_public_content: packet.has_untrusted_public_content,
                base_branch: input.base_branch,
                base_sha,
                system_prompt,
                prompt_packet_md: packet.markdown,
                included_discoveries: packet.included_discoveries,
                stripped_bot_comments: packet.stripped_bot_comments,
                broker_context: BrokerContextSnapshot {
                    issue_comments: broker_issue_comments,
                    ..Default::default()
                },
                existing_contract_sha256: packet.contract_sha256,
                existing_verification_contract: packet.verification_contract,
            })
        })
    }

    fn fetch_scheduled_explore_target<'a>(
        &'a self,
        input: FetchScheduledExploreTargetInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<FetchScheduledExploreTargetOutput, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
            let projects_path = self.state_dir.join("projects.toml");
            if !projects_path.exists() {
                return Ok(FetchScheduledExploreTargetOutput {
                    skip_reason: Some("projects.toml not found".into()),
                    target_issue_number: None,
                    explore_auto_ready: false,
                    autonomy_mode: AutonomyMode::HumanMerge,
                    pool: input.pool,
                    timeout_minutes: 25,
                    max_project_workitems: 2,
                    operator_login: DEFAULT_OPERATOR_LOGIN.into(),
                    context: None,
                });
            }
            let raw_projects = std::fs::read_to_string(&projects_path).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "failed to read '{}': {e}",
                    projects_path.display()
                ))))
            })?;
            let projects_cfg = ProjectsConfig::from_toml_str(&raw_projects).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "invalid projects.toml: {e}"
                ))))
            })?;
            let Some(project) = projects_cfg
                .projects
                .iter()
                .find(|p| p.project_id == input.project_id)
            else {
                return Ok(FetchScheduledExploreTargetOutput {
                    skip_reason: Some(format!(
                        "project '{}' not enrolled in projects.toml",
                        input.project_id
                    )),
                    target_issue_number: None,
                    explore_auto_ready: false,
                    autonomy_mode: AutonomyMode::HumanMerge,
                    pool: input.pool,
                    timeout_minutes: 25,
                    max_project_workitems: 2,
                    operator_login: DEFAULT_OPERATOR_LOGIN.into(),
                    context: None,
                });
            };

            if !project.enabled || (!project.schedules_enabled && !input.manual_trigger) {
                return Ok(FetchScheduledExploreTargetOutput {
                    skip_reason: Some(format!(
                        "schedules disabled for project '{}'",
                        project.project_id
                    )),
                    target_issue_number: None,
                    explore_auto_ready: false,
                    autonomy_mode: project.autonomy_mode,
                    pool: input.pool,
                    timeout_minutes: project.max_timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    operator_login: DEFAULT_OPERATOR_LOGIN.into(),
                    context: None,
                });
            }
            if let Some(reason) = project.protection_floor_admission_error() {
                return Ok(FetchScheduledExploreTargetOutput {
                    skip_reason: Some(reason),
                    target_issue_number: None,
                    explore_auto_ready: false,
                    autonomy_mode: project.autonomy_mode,
                    pool: input.pool,
                    timeout_minutes: project.max_timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    operator_login: DEFAULT_OPERATOR_LOGIN.into(),
                    context: None,
                });
            }

            {
                let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                let runs_today = guard
                    .count_scheduled_runs_since(&project.project_id, input.now_ms - DAY_MS)
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("count_scheduled_runs_since failed: {e}"),
                        )))
                    })?;
                if runs_today >= project.max_scheduled_runs_per_day {
                    return Ok(FetchScheduledExploreTargetOutput {
                        skip_reason: Some(format!(
                            "daily scheduled-run cap reached ({runs_today}/{})",
                            project.max_scheduled_runs_per_day
                        )),
                        target_issue_number: None,
                        explore_auto_ready: false,
                        autonomy_mode: project.autonomy_mode,
                        pool: input.pool,
                        timeout_minutes: project.max_timeout_minutes,
                        max_project_workitems: project.max_concurrent_workitems,
                        operator_login: DEFAULT_OPERATOR_LOGIN.into(),
                        context: None,
                    });
                }
            }

            let primary_git_host = project
                .primary_repo()
                .map(|r| r.effective_git_host_id())
                .unwrap_or_else(GitHostId::github);
            let tracker_id = project.effective_ticket_tracker_id();
            let tracker_repo_slug = project
                .effective_ticket_tracker_repository()
                .unwrap_or_else(|| format!("{}/{}", input.owner, input.repo));

            let mirrors = BareMirrorStore::in_state_dir(&self.state_dir);
            let mut base_branch = "main".to_string();
            let mut pool = input.pool;
            let mut timeout_minutes = project.max_timeout_minutes;
            let mut prompt_addon = String::new();
            if let Ok(Some(bytes)) =
                mirrors.read_blob_for_host(&primary_git_host, &input.owner, &input.repo, "HEAD", ".tsf.toml")
                && let Ok(raw_toml) = String::from_utf8(bytes)
                && let Ok(repo_cfg) = RepoConfig::from_toml_str(&raw_toml)
            {
                base_branch = repo_cfg.git.base_branch.clone();
                timeout_minutes = repo_cfg
                    .runner
                    .timeout_minutes
                    .min(project.max_timeout_minutes);
                if let Some(&override_pool) = repo_cfg.runner.task_pools.get("explore") {
                    pool = override_pool;
                }
            }
            if !input.prompt_file.trim().is_empty()
                && let Ok(Some(p_bytes)) = mirrors.read_blob_for_host(
                    &primary_git_host,
                    &input.owner,
                    &input.repo,
                    "HEAD",
                    input.prompt_file.trim(),
                )
                && let Ok(p_str) = String::from_utf8(p_bytes)
                && !p_str.trim().is_empty()
            {
                prompt_addon = p_str;
            }

            let mut selected_issue: Option<u64> = None;
            if let Some(tracker) = self.ticket_trackers.get(&tracker_id) {
                let repo_ref = RepositoryRef {
                    git_host: GitHostId::new(tracker_id.as_str())
                        .unwrap_or_else(|_| primary_git_host.clone()),
                    repository: tracker_repo_slug.clone(),
                    web_url: None,
                };
                let mut open_tickets = tracker
                    .list_open_tickets(&repo_ref)
                    .await
                    .map_err(|err| {
                        ticket_tracker_error_to_activity_error(
                            "list_open_tickets(scheduled_explore)",
                            err,
                        )
                    })?;
                let parse_num = |t: &tsf_adapters::ticket_tracker::TicketSnapshot| -> Option<u64> {
                    t.ticket
                        .ticket_id
                        .rsplit_once('#')
                        .and_then(|(_, n)| n.parse::<u64>().ok())
                        .or_else(|| {
                            t.ticket
                                .display_key
                                .trim_start_matches('#')
                                .parse::<u64>()
                                .ok()
                        })
                };
                open_tickets.sort_by_key(|t| parse_num(t).unwrap_or(u64::MAX));

                for cand in open_tickets {
                    if !cand.state.eq_ignore_ascii_case("open") {
                        continue;
                    }
                    let Some(num) = parse_num(&cand) else {
                        continue;
                    };
                    let is_intake_or_explore = cand
                        .labels
                        .iter()
                        .any(|l| l == "tsf:intake" || l == "tsf:explore");
                    let is_blocked_or_paused = cand.labels.iter().any(|l| {
                        l == "needs-human" || l == "tsf:ready" || l.starts_with("tsf:paused")
                    });
                    if !is_intake_or_explore || is_blocked_or_paused {
                        continue;
                    }
                    let body_sha = tsf_policy::implement::compute_issue_body_sha256(&cand.body);
                    if cand.comments.iter().any(|c| {
                        parse_explore_report_marker(&c.body)
                            .is_some_and(|m| m.issue_body_sha256 == body_sha)
                    }) {
                        continue;
                    }
                    selected_issue = Some(num);
                    break;
                }
            } else if tracker_id == TicketTrackerId::github()
                && let Some(gh) = &self.github
            {
                let (t_owner, t_repo) = tracker_repo_slug
                    .split_once('/')
                    .unwrap_or((&input.owner, &input.repo));
                let mut open_issues = gh
                    .list_repo_issues_detailed(t_owner, t_repo)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error(
                            "list_repo_issues_detailed(scheduled_explore)",
                            err,
                        )
                    })?;
                open_issues.sort_by_key(|i| i.number);

                for cand in open_issues {
                    if !cand.state.eq_ignore_ascii_case("open") {
                        continue;
                    }
                    let is_intake_or_explore = cand
                        .labels
                        .iter()
                        .any(|l| l == "tsf:intake" || l == "tsf:explore");
                    let is_blocked_or_paused = cand.labels.iter().any(|l| {
                        l == "needs-human" || l == "tsf:ready" || l.starts_with("tsf:paused")
                    });
                    if !is_intake_or_explore || is_blocked_or_paused {
                        continue;
                    }
                    let comments = gh
                        .list_issue_comments(t_owner, t_repo, cand.number)
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error(
                                "list_issue_comments(scheduled_explore)",
                                err,
                            )
                        })?;
                    let body_sha = tsf_policy::implement::compute_issue_body_sha256(&cand.body);
                    if comments.iter().any(|c| {
                        parse_explore_report_marker(&c.body)
                            .is_some_and(|m| m.issue_body_sha256 == body_sha)
                    }) {
                        continue;
                    }
                    selected_issue = Some(cand.number);
                    break;
                }
            } else {
                return Ok(FetchScheduledExploreTargetOutput {
                    skip_reason: Some(format!(
                        "ticket tracker '{}' is not configured for scheduled Explore on project '{}'",
                        tracker_id, project.project_id
                    )),
                    target_issue_number: None,
                    explore_auto_ready: false,
                    autonomy_mode: project.autonomy_mode,
                    pool,
                    timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    operator_login: DEFAULT_OPERATOR_LOGIN.into(),
                    context: None,
                });
            }

            let Some(issue_number) = selected_issue else {
                return Ok(FetchScheduledExploreTargetOutput {
                    skip_reason: Some(
                        "no untriaged tsf:intake or tsf:explore tickets awaiting Explore".into(),
                    ),
                    target_issue_number: None,
                    explore_auto_ready: false,
                    autonomy_mode: project.autonomy_mode,
                    pool,
                    timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    operator_login: DEFAULT_OPERATOR_LOGIN.into(),
                    context: None,
                });
            };

            let mut ctx_out = self
                .fetch_explore_context(FetchExploreContextInput {
                    workitem_id: format!("sched/{}/{}", project.project_id, input.schedule_name),
                    project_id: project.project_id.clone(),
                    owner: input.owner,
                    repo: input.repo,
                    issue_number,
                    base_branch,
                    mode: ExploreTriggerMode::IntakeTriage,
                    operator_login: DEFAULT_OPERATOR_LOGIN.into(),
                })
                .await?;
            if !prompt_addon.trim().is_empty() {
                ctx_out.system_prompt.push_str("\n\n## Schedule Focus\n\n");
                ctx_out.system_prompt.push_str(prompt_addon.trim());
            }

            let effective_policy = RepoConfig::effective_ticket_policy(
                project.scheduled_ticket_policy,
                input.schedule_ticket_policy,
            );
            let explore_auto_ready =
                project.explore_auto_ready || effective_policy == ScheduledTicketPolicy::AutoReady;

            Ok(FetchScheduledExploreTargetOutput {
                skip_reason: None,
                target_issue_number: Some(issue_number),
                explore_auto_ready,
                autonomy_mode: project.autonomy_mode,
                pool,
                timeout_minutes,
                max_project_workitems: project.max_concurrent_workitems,
                operator_login: DEFAULT_OPERATOR_LOGIN.into(),
                context: Some(ctx_out),
            })
        })
    }
}

/// Configuration for [`LiveExploreEffectsPublisher`].
#[derive(Clone)]
pub struct ExplorePublisherConfig {
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub github: Arc<dyn HumanSurface>,
    pub ops_sink: Option<Arc<dyn OpsAlertSink>>,
}

/// Production retryable `PublishExploreEffects` executor on `orchestrator` (`#47`, `P4H` P1-5).
pub struct LiveExploreEffectsPublisher {
    state_dir: Option<PathBuf>,
    ledger: Arc<Mutex<RunsLedger>>,
    github: Option<Arc<dyn HumanSurface>>,
    ops_sink: Option<Arc<dyn OpsAlertSink>>,
    ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
}

impl LiveExploreEffectsPublisher {
    pub fn new(cfg: ExplorePublisherConfig) -> Self {
        Self {
            state_dir: None,
            ledger: cfg.ledger,
            github: Some(cfg.github),
            ops_sink: cfg.ops_sink,
            ticket_trackers: BTreeMap::new(),
        }
    }

    /// Construct a multi-provider [`LiveExploreEffectsPublisher`] serving GitHub, Forgejo, and
    /// hybrid Projects independently (`P4H` P1-5, ADR-0020).
    pub fn new_multi_provider(
        state_dir: PathBuf,
        ledger: Arc<Mutex<RunsLedger>>,
        github: Option<Arc<dyn HumanSurface>>,
        ops_sink: Option<Arc<dyn OpsAlertSink>>,
        ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
    ) -> Self {
        Self {
            state_dir: Some(state_dir),
            ledger,
            github,
            ops_sink,
            ticket_trackers,
        }
    }

    fn resolve_bindings(
        &self,
        input: &PublishExploreEffectsInput,
    ) -> Result<ResolvedProjectProviderBindings, ActivityError> {
        let has_non_github = self
            .ticket_trackers
            .keys()
            .any(|k| *k != TicketTrackerId::github());
        if let Some(sd) = &self.state_dir {
            resolve_project_provider_bindings(
                sd,
                &input.project_id,
                &input.owner,
                &input.repo,
                has_non_github,
                self.github.is_some(),
            )
        } else if !has_non_github && self.github.is_some() {
            Ok(ResolvedProjectProviderBindings {
                tracker_id: TicketTrackerId::github(),
                tracker_repo_slug: format!("{}/{}", input.owner, input.repo),
                primary_git_host: GitHostId::github(),
                standalone_pr_mode: false,
            })
        } else {
            Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "Explore publisher requires state_dir for multi-provider project '{}'",
                    input.project_id
                )),
            )))
        }
    }

    fn ticket_refs(
        bindings: &ResolvedProjectProviderBindings,
        issue_number: u64,
    ) -> (RepositoryRef, TicketRef) {
        let repository = RepositoryRef {
            git_host: GitHostId::new(bindings.tracker_id.as_str())
                .unwrap_or_else(|_| bindings.primary_git_host.clone()),
            repository: bindings.tracker_repo_slug.clone(),
            web_url: None,
        };
        let ticket = TicketRef {
            tracker: bindings.tracker_id.clone(),
            ticket_id: format!("{}#{issue_number}", bindings.tracker_repo_slug),
            display_key: format!("#{issue_number}"),
            web_url: None,
        };
        (repository, ticket)
    }

    async fn find_existing_explore_comment_id(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        issue_number: u64,
        run_id_str: &str,
    ) -> Option<u64> {
        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let (_, ticket) = Self::ticket_refs(bindings, issue_number);
            return tracker.read(&ticket).await.ok().and_then(|snap| {
                snap.comments
                    .into_iter()
                    .find(|c| has_explore_run_marker(&c.body, run_id_str))
                    .and_then(|c| c.comment_id.parse::<u64>().ok())
            });
        }
        if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.github
        {
            return gh
                .list_issue_comments(owner, repo, issue_number)
                .await
                .ok()
                .and_then(|list| {
                    list.into_iter()
                        .find(|c| has_explore_run_marker(&c.body, run_id_str))
                        .map(|c| c.id)
                });
        }
        None
    }

    async fn ticket_create_comment(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        issue_number: u64,
        body: &str,
    ) -> Result<u64, ActivityError> {
        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let (repository, ticket) = Self::ticket_refs(bindings, issue_number);
            let receipt = tracker
                .publish_update(&TicketUpdate {
                    repository,
                    ticket,
                    kind: TicketUpdateKind::Comment {
                        body: body.to_string(),
                    },
                    authority: AuthorityContext::Factory,
                })
                .await
                .map_err(|err| {
                    ticket_tracker_error_to_activity_error("create_comment(explore)", err)
                })?;
            Ok(receipt
                .external_check_id
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0))
        } else if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.github
        {
            gh.create_comment(owner, repo, issue_number, body)
                .await
                .map_err(|err| github_error_to_activity_error("create_comment(explore)", err))
        } else {
            Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "ticket tracker '{}' not configured for Explore create_comment",
                    bindings.tracker_id
                )),
            )))
        }
    }

    async fn ticket_add_labels(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        issue_number: u64,
        labels: &[String],
    ) -> Result<(), ActivityError> {
        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let (repository, ticket) = Self::ticket_refs(bindings, issue_number);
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
                .map_err(|err| ticket_tracker_error_to_activity_error("add_labels(explore)", err))
        } else if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.github
        {
            gh.add_labels(owner, repo, issue_number, labels)
                .await
                .map_err(|err| github_error_to_activity_error("add_labels(explore)", err))
        } else {
            Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "ticket tracker '{}' not configured for Explore add_labels",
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
        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let (repository, ticket) = Self::ticket_refs(bindings, issue_number);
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
                .map_err(|err| ticket_tracker_error_to_activity_error("remove_label(explore)", err))
        } else if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.github
        {
            gh.remove_label(owner, repo, issue_number, label)
                .await
                .map_err(|err| github_error_to_activity_error("remove_label(explore)", err))
        } else {
            Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "ticket tracker '{}' not configured for Explore remove_label",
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
        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let (repository, ticket) = Self::ticket_refs(bindings, issue_number);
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
                    ticket_tracker_error_to_activity_error("upsert_pinned_status(explore)", err)
                })?;
            Ok(receipt
                .external_check_id
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0))
        } else if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.github
        {
            gh.upsert_pinned_status_comment(owner, repo, issue_number, workitem_id, body)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("upsert_pinned_status(explore)", err)
                })
        } else {
            Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "ticket tracker '{}' not configured for Explore pinned status",
                    bindings.tracker_id
                )),
            )))
        }
    }

    fn record_ledger_run_and_event(
        &self,
        input: &PublishExploreEffectsInput,
        base_sha: Option<String>,
        fault_code: Option<FaultCode>,
        summary: &str,
        findings_text: &str,
        event_opt: Option<EventInsert>,
    ) -> Result<Option<i64>, ActivityError> {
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
        let run_id_str = input.run_id.to_string();
        let repo_slug = format!("{}/{}", input.owner, input.repo);
        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");

        let existing_event_id = guard.get_run(&run_id_str).ok().flatten().and_then(|det| {
            det.events
                .iter()
                .find(|e| e.block_schema == "ops-fault@1")
                .map(|e| e.cursor_id)
        });

        let record = RunRecord {
            run_ulid: run_id_str,
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            repo: repo_slug,
            task: "explore".into(),
            tier: "standard".into(),
            runner_pool: input.pool.as_str().into(),
            harness: input.harness.map(|h| h.as_str().to_string()),
            model: input.model.clone(),
            effort: Some(
                if input.harness == Some(tsf_policy::harness::HarnessKind::Codex) {
                    "medium"
                } else {
                    "high"
                }
                .into(),
            ),
            epoch_id: i64::from(input.epoch_id),
            base_sha,
            head_sha: None,
            failure_bucket: fault_code.map(|f| f.bucket().as_str().to_string()),
            fault_code: fault_code.map(|f| f.as_str().to_string()),
            failure_sig_hash: None,
            duration_ms: Some(input.duration_ms as i64),
            turns: (input.num_turns > 0).then_some(i64::from(input.num_turns)),
            input_tokens: Some(input.usage.input_tokens as i64),
            output_tokens: Some(input.usage.output_tokens as i64),
            cache_read_tokens: Some(input.usage.cache_read_tokens as i64),
            thinking_tokens: Some(input.usage.thinking_tokens as i64),
            landed_at_ms: None,
            archive_pruned_stage: 0,
            started_at_ms,
            finished_at_ms: Some(now_ms),
        };
        let fts = RunFtsEntry {
            summary_text: summary.to_string(),
            findings_text: findings_text.to_string(),
            check_excerpt: String::new(),
            tool_signatures: String::new(),
        };
        guard.upsert_run(&record, Some(&fts)).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "RunsLedger::upsert_run(explore) failed: {e}"
            ))))
        })?;

        if let Some(existing_id) = existing_event_id {
            return Ok(Some(existing_id));
        }

        if let Some(mut ev) = event_opt {
            if ev.created_at_ms <= 0 {
                ev.created_at_ms = now_ms;
            }
            let ev_id = guard.append_event(&ev).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "RunsLedger::append_event(explore) failed: {e}"
                ))))
            })?;
            return Ok(Some(ev_id));
        }

        Ok(None)
    }
}

impl ExploreEffectsPublisher for LiveExploreEffectsPublisher {
    fn publish_explore_effects<'a>(
        &'a self,
        input: PublishExploreEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishExploreEffectsOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let bindings = self.resolve_bindings(&input)?;
            let run_id_str = input.run_id.to_string();

            match &input.effect {
                ExploreEffectKind::Proposal {
                    proposal,
                    mode,
                    explore_auto_ready,
                    has_tsf_intake_label,
                    has_tsf_ready_label,
                    prompt_rev,
                    issue_body_sha256,
                    base_sha,
                    operator_login,
                } => {
                    let plan = evaluate_explore_disposition(&ExploreDispositionInput {
                        mode: *mode,
                        explore_auto_ready: *explore_auto_ready,
                        has_tsf_intake_label: *has_tsf_intake_label,
                        has_tsf_ready_label: *has_tsf_ready_label,
                        proposal,
                    });
                    debug_assert!(
                        !plan.auto_close_ticket,
                        "Explore must NEVER auto-close human or public tickets"
                    );

                    // 1. Idempotently post the Explore findings / VerificationContract comment.
                    let existing_comment_id = self
                        .find_existing_explore_comment_id(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &run_id_str,
                        )
                        .await;

                    let comment_id = match existing_comment_id {
                        Some(cid) => Some(cid),
                        None => {
                            let comment_md = render_explore_comment(&ExploreCommentRenderInput {
                                run_id: &run_id_str,
                                issue_body_sha256,
                                prompt_rev: *prompt_rev,
                                operator_login: if operator_login.is_empty() {
                                    DEFAULT_OPERATOR_LOGIN
                                } else {
                                    operator_login.as_str()
                                },
                                proposal,
                                promoted_to_ready: plan.promote_intake_to_ready,
                            });
                            let cid = self
                                .ticket_create_comment(
                                    &bindings,
                                    &input.owner,
                                    &input.repo,
                                    input.issue_number,
                                    &comment_md,
                                )
                                .await?;
                            Some(cid)
                        }
                    };

                    // 2. Apply label mutations (NEVER closing the issue!).
                    if plan.promote_intake_to_ready {
                        self.ticket_add_labels(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &["tsf:ready".into()],
                        )
                        .await?;
                        let _ = self
                            .ticket_remove_label(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                "tsf:intake",
                            )
                            .await;
                    }
                    if plan.route_to_wayfinder {
                        self.ticket_add_labels(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &[WAYFINDER_MAP_LABEL.into()],
                        )
                        .await?;
                        let _ = self
                            .ticket_remove_label(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                "tsf:ready",
                            )
                            .await;
                        let _ = self
                            .ticket_remove_label(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                "tsf:intake",
                            )
                            .await;
                    }
                    if plan.route_to_decompose {
                        self.ticket_add_labels(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &["tsf:decompose".into()],
                        )
                        .await?;
                        let _ = self
                            .ticket_remove_label(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                "tsf:ready",
                            )
                            .await;
                        let _ = self
                            .ticket_remove_label(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                "tsf:intake",
                            )
                            .await;
                    }
                    if plan.apply_needs_human {
                        self.ticket_add_labels(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &["needs-human".into()],
                        )
                        .await?;
                    }

                    // 3. Quietly update the single pinned status comment.
                    let status_msg = match proposal.outcome {
                        ExploreOutcome::ReadyWithFindings => {
                            let c_sha = plan
                                .stamped_contract
                                .as_ref()
                                .map(|c| c.contract_sha256.as_str())
                                .unwrap_or("none");
                            if plan.proceed_to_implement {
                                format!(
                                    "`Explore` (`{run_id_str}`) stamped Verification contract `{c_sha}`; transitioning directly to `Implement`."
                                )
                            } else {
                                format!(
                                    "`Explore` (`{run_id_str}`) stamped Verification contract `{c_sha}`; parked quietly awaiting `tsf:ready`."
                                )
                            }
                        }
                        ExploreOutcome::NeedsWayfinderSpec => format!(
                            "`Explore` (`{run_id_str}`) routed large/design-heavy ticket to `Wayfinder` (`/to-spec`) -> `Decompose` (`/to-tickets`) -> parallel `Implement`."
                        ),
                        ExploreOutcome::NeedsDecompose => format!(
                            "`Explore` (`{run_id_str}`) routed multi-slice ticket to `Decompose` (`/to-tickets`) -> parallel `Implement`."
                        ),
                        ExploreOutcome::NeedsClarification => format!(
                            "`Explore` (`{run_id_str}`) parked at `PolicyStop:NeedsClarification` (`prompt_rev={prompt_rev}`, `0` epoch strikes)."
                        ),
                        ExploreOutcome::RecommendClose => format!(
                            "`Explore` (`{run_id_str}`) recommended close (`needs-human`); awaiting operator decision."
                        ),
                    };
                    let pinned_comment_id = self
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

                    // 4. Persist `runs` + `runs_fts` idempotently (no non-spec `events.block_schema` rows).
                    let stamped_contract_sha256 = plan
                        .stamped_contract
                        .as_ref()
                        .map(|c| c.contract_sha256.clone());
                    let stamped_contract = plan.stamped_contract.map(|c| c.contract);

                    let event_id = self.record_ledger_run_and_event(
                        &input,
                        Some(base_sha.clone()),
                        plan.park_with_fault,
                        &status_msg,
                        &proposal.findings_md,
                        None,
                    )?;

                    Ok(PublishExploreEffectsOutput {
                        run_id: input.run_id,
                        comment_id,
                        pinned_comment_id,
                        stamped_contract,
                        stamped_contract_sha256,
                        promoted_to_ready: plan.promote_intake_to_ready,
                        proceed_to_implement: plan.proceed_to_implement,
                        routed_to_wayfinder: plan.route_to_wayfinder,
                        routed_to_decompose: plan.route_to_decompose,
                        applied_needs_human: plan.apply_needs_human,
                        ledger_recorded: true,
                        event_id,
                    })
                }

                ExploreEffectKind::QuotaPaused {
                    resets_at_ms,
                    escalate_needs_human,
                    operator_login,
                    reason,
                } => {
                    let reset_utc = tsf_policy::workitem::format_quota_reset_utc(*resets_at_ms);
                    let status_msg = format!(
                        "`Explore` (`{run_id_str}`) paused on `QuotaExhausted` (resets at `{reset_utc}`): {reason}"
                    );
                    let pinned_comment_id = self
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
                    let mut comment_id = None;
                    if *escalate_needs_human {
                        let _ = self
                            .ticket_add_labels(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                &["needs-human".into()],
                            )
                            .await;
                        comment_id = self
                            .ticket_create_comment(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                &format!(
                                    "@{operator_login} `Explore` halted on `QuotaExhausted` (> 24h reset window): {reason}"
                                ),
                            )
                            .await
                            .ok();
                    }
                    let _ = self.record_ledger_run_and_event(
                        &input,
                        None,
                        Some(FaultCode::QuotaExhausted),
                        &status_msg,
                        reason,
                        None,
                    )?;
                    Ok(PublishExploreEffectsOutput {
                        run_id: input.run_id,
                        comment_id,
                        pinned_comment_id,
                        stamped_contract: None,
                        stamped_contract_sha256: None,
                        promoted_to_ready: false,
                        proceed_to_implement: false,
                        routed_to_wayfinder: false,
                        routed_to_decompose: false,
                        applied_needs_human: *escalate_needs_human,
                        ledger_recorded: true,
                        event_id: None,
                    })
                }

                ExploreEffectKind::Fault {
                    fault_code,
                    message,
                    loud_escalation,
                    operator_login,
                    add_labels,
                    trigger_global_ops,
                } => {
                    if !add_labels.is_empty() {
                        let _ = self
                            .ticket_add_labels(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                add_labels,
                            )
                            .await;
                    }
                    let status_msg =
                        format!("`Explore` (`{run_id_str}`) halted (`{}`): {message}", fault_code.as_str());
                    let pinned_comment_id = self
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
                    let mut comment_id = None;
                    if *loud_escalation {
                        comment_id = self
                            .ticket_create_comment(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                &format!(
                                    "@{operator_login} `Explore` failed (`{}`): {message}",
                                    fault_code.as_str()
                                ),
                            )
                            .await
                            .ok();
                    }
                    let ops_event = trigger_global_ops.then(|| EventInsert {
                        project_id: input.project_id.clone(),
                        channel_path: "ops/".into(),
                        thread_id: input.workitem_id.clone(),
                        workitem_id: Some(input.workitem_id.clone()),
                        run_ulid: Some(run_id_str),
                        block_schema: "ops-fault@1".into(),
                        actionable: true,
                        prompt_rev: None,
                        issue_body_sha256: None,
                        payload_json: json!({
                            "fault_code": fault_code.as_str(),
                            "summary": message,
                        })
                        .to_string(),
                        created_at_ms: input.finished_at_ms,
                    });
                    let event_id = self.record_ledger_run_and_event(
                        &input,
                        None,
                        Some(*fault_code),
                        &status_msg,
                        message,
                        ops_event,
                    )?;
                    if *trigger_global_ops
                        && let Some(sink) = &self.ops_sink
                    {
                        let _ = sink
                            .report_ops_fault(OpsFaultReport {
                                fault_code: *fault_code,
                                summary: format!(
                                    "Explore fault `{}` on {}/{}#{}",
                                    fault_code.as_str(),
                                    input.owner,
                                    input.repo,
                                    input.issue_number
                                ),
                                detail: message.clone(),
                                occurred_at_utc: current_utc_rfc3339(),
                            })
                            .await;
                    }
                    Ok(PublishExploreEffectsOutput {
                        run_id: input.run_id,
                        comment_id,
                        pinned_comment_id,
                        stamped_contract: None,
                        stamped_contract_sha256: None,
                        promoted_to_ready: false,
                        proceed_to_implement: false,
                        routed_to_wayfinder: false,
                        routed_to_decompose: false,
                        applied_needs_human: add_labels.iter().any(|l| l == "needs-human"),
                        ledger_recorded: true,
                        event_id,
                    })
                }
            }
        })
    }
}
