//! Live `FetchReviewContext` and retryable `PublishReviewEffects` Orchestrator activities
//! for the stateless cross-family cold `Automated review` Brake (`tsf/automated-review`),
//! Draft-to-Ready human review handoff, and standalone `pr-review` Work items (`#32`).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::json;
use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::git_host::{BrakePublicationRequest, GitHost};
use tsf_adapters::git_mirror::{BareMirrorStore, git_commit_exists};
use tsf_adapters::github::{CreateCheckRunRequest, GitHubAppClient, HumanSurface, OpsFaultReport};
use tsf_adapters::github_review::{InlinePullRequestReviewComment, SubmitPullRequestReviewRequest};
use tsf_adapters::ledger::{EventInsert, RunFtsEntry, RunRecord, RunsLedger};
use tsf_adapters::ticket_tracker::{TicketTracker, TicketUpdate, TicketUpdateKind};
use tsf_adapters::time::{current_unix_ms, current_utc_rfc3339};
use tsf_policy::external_ci::{ExternalCiEvaluation, evaluate_external_ci};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::identity::{GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId};
use tsf_policy::implement::{
    CLARIFICATION_MARKER_PREFIX, PromptCommentInput, is_bot_status_comment,
};
use tsf_policy::mcp::{JudgementCallAction, ReviewVerdictProposal};
use tsf_policy::review::{
    AUTOMATED_REVIEW_CHECK_NAME, ColdReviewOrigin, ColdReviewPromptInput, OpenReviewThread,
    PriorArbiterAcceptance, build_cold_review_prompt_packet, contains_review_run_marker,
    evaluate_review_verdict_conclusion, is_bot_blocking_thread, is_bot_judgement_call_thread,
    is_resolved_bot_judgement_call_thread, render_inline_review_comments,
    render_pull_request_review_body,
};
use tsf_policy::trigger::{AuthorityContext, BrakePublicationPolicy};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ApplyJudgementCallDispositionsInput, ApplyJudgementCallDispositionsOutput,
    BrokerContextItemDto, BrokerContextSnapshot, FetchOpenReviewThreadsInput,
    FetchOpenReviewThreadsOutput, FetchReviewContextInput, FetchReviewContextOutput,
    InspectExternalCiInput, InspectExternalCiOutput, PublishReviewEffectsInput,
    PublishReviewEffectsOutput, ReviewEffectKind,
};

use crate::implement::{
    ResolvedProjectProviderBindings, git_host_error_to_activity_error,
    resolve_project_provider_bindings, ticket_tracker_error_to_activity_error,
};
use crate::runner_common::{
    CompanionMirrorState, MirrorRunSyncParams, load_companion_working_repos_excluding_host,
    read_reviewed_companion_shas, resolve_companion_mirror_state_for_host,
    resolve_pr_head_refspecs, resolve_repo_git_host_for_slug, resolve_workitem_repo_git_host,
    sync_bare_mirror_for_run_with_host, write_reviewed_companion_shas_atomic,
};
use crate::{OpsAlertSink, github_error_to_activity_error};

/// Injectable execution seam for `OrchestratorActivities::fetch_review_context` and
/// `OrchestratorActivities::fetch_open_review_threads`.
pub trait ReviewContextFetcher: Send + Sync {
    fn fetch_review_context<'a>(
        &'a self,
        input: FetchReviewContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchReviewContextOutput, ActivityError>> + Send + 'a>>;

    fn fetch_open_review_threads<'a>(
        &'a self,
        _input: FetchOpenReviewThreadsInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchOpenReviewThreadsOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async { Ok(FetchOpenReviewThreadsOutput::default()) })
    }
}

/// Injectable execution seam for `OrchestratorActivities::publish_review_effects` and
/// `OrchestratorActivities::apply_judgement_call_dispositions`.
pub trait ReviewEffectsPublisher: Send + Sync {
    fn publish_review_effects<'a>(
        &'a self,
        input: PublishReviewEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishReviewEffectsOutput, ActivityError>> + Send + 'a>>;

    fn apply_judgement_call_dispositions<'a>(
        &'a self,
        _input: ApplyJudgementCallDispositionsInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ApplyJudgementCallDispositionsOutput, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async { Ok(ApplyJudgementCallDispositionsOutput::default()) })
    }

    fn inspect_external_ci<'a>(
        &'a self,
        _input: InspectExternalCiInput,
    ) -> Pin<Box<dyn Future<Output = Result<InspectExternalCiOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async { Ok(InspectExternalCiOutput::no_external_checks()) })
    }
}

/// Production `FetchReviewContext` executor enforcing the Rust cold read barrier and highlighting
/// `.tsf.toml` diffs from the host bare mirror (`#32` AC 1).
pub struct LiveReviewContextFetcher {
    state_dir: PathBuf,
    github: Option<Arc<dyn HumanSurface>>,
    github_app_client: Option<Arc<GitHubAppClient>>,
    git_remote_base_url: Option<String>,
    git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
    ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
}

impl LiveReviewContextFetcher {
    pub fn new(state_dir: PathBuf, github: Arc<dyn HumanSurface>) -> Self {
        Self {
            state_dir,
            github: Some(github),
            github_app_client: None,
            git_remote_base_url: None,
            git_hosts: BTreeMap::new(),
            ticket_trackers: BTreeMap::new(),
        }
    }

    /// Multi-provider [`LiveReviewContextFetcher`] supporting GitHub, Forgejo, and hybrid
    /// Projects independently (`P4H` P1-6, ADR-0020).
    pub fn new_multi_provider(
        state_dir: PathBuf,
        github: Option<Arc<dyn HumanSurface>>,
        git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
        ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
    ) -> Self {
        Self {
            state_dir,
            github,
            github_app_client: None,
            git_remote_base_url: None,
            git_hosts,
            ticket_trackers,
        }
    }

    pub fn with_github_app_client(mut self, client: Arc<GitHubAppClient>) -> Self {
        self.github_app_client = Some(client);
        self
    }

    pub fn with_git_remote_base_url(mut self, url: impl Into<String>) -> Self {
        self.git_remote_base_url = Some(url.into());
        self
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

impl ReviewContextFetcher for LiveReviewContextFetcher {
    fn fetch_review_context<'a>(
        &'a self,
        input: FetchReviewContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchReviewContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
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
            // P1-2 (Round 9) & P1-3 (Round 11): Resolve the reviewed repository's OWN GitHostId
            // preferring provider-qualified `workitem/v2/pr/<git_host>/...` and failing closed on
            // same-slug ambiguity!
            let reviewed_git_host = if let Some(raw_host) = input
                .git_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                GitHostId::new(raw_host).map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("invalid explicit git_host '{raw_host}' for FetchReviewContext: {e}"),
                    )))
                })?
            } else {
                resolve_workitem_repo_git_host(
                    &self.state_dir,
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                )
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e)))
                })?
            };

            let (
                pr_number,
                pr_node_id,
                pr_title,
                pr_state,
                pr_draft,
                pr_head_ref,
                pr_head_sha,
                pr_base_ref,
                pr_base_sha,
                pr_author_login,
                pr_author_is_bot,
                pr_body,
                pr_labels,
            ) = if reviewed_git_host != GitHostId::github() {
                let host = self.git_hosts.get(&reviewed_git_host).ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "git host '{}' not configured for FetchReviewContext on project '{}'",
                        reviewed_git_host, input.project_id
                    ))))
                })?;
                let repo_slug = format!("{}/{}", input.owner, input.repo);
                let pr_ref = PullRequestRef {
                    repository: RepositoryRef {
                        git_host: reviewed_git_host.clone(),
                        repository: repo_slug.clone(),
                        web_url: Some(host.repository_web_url(&repo_slug)),
                    },
                    pull_request_id: input.pr_number.to_string(),
                    display_key: format!("#{}", input.pr_number),
                    web_url: Some(
                        host.pull_request_web_url(&repo_slug, &input.pr_number.to_string()),
                    ),
                };
                let pr_snap = host
                    .get_pull_request(&pr_ref)
                    .await
                    .map_err(|err| git_host_error_to_activity_error("get_pull_request(review)", err))?;
                (
                    input.pr_number,
                    format!("pr-{}", pr_snap.pull_request.pull_request_id),
                    pr_snap.title,
                    pr_snap.state,
                    pr_snap.is_draft,
                    pr_snap.head_branch,
                    pr_snap.head_sha,
                    pr_snap.base_branch,
                    pr_snap.base_sha,
                    pr_snap.author_login,
                    pr_snap.author_is_bot,
                    pr_snap.body,
                    pr_snap.labels,
                )
            } else {
                let gh = self.github.as_ref().ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        "GitHub client not configured for FetchReviewContext",
                    )))
                })?;
                let pr = gh
                    .get_pull_request(&input.owner, &input.repo, input.pr_number)
                    .await
                    .map_err(|err| github_error_to_activity_error("get_pull_request", err))?;
                (
                    pr.number,
                    pr.node_id,
                    pr.title,
                    pr.state,
                    pr.draft,
                    pr.head_ref,
                    pr.head_sha,
                    pr.base_ref,
                    pr.base_sha,
                    pr.author_login,
                    pr.author_is_bot,
                    pr.body,
                    pr.labels,
                )
            };

            let head_sha = input
                .head_sha_hint
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or(pr_head_sha);
            let base_sha = input
                .base_sha_hint
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or(pr_base_sha);

            // Ensure bare mirror has both `base_sha` and `head_sha` when remote sync is available.
            let mirrors = BareMirrorStore::in_state_dir(&self.state_dir);
            let mirror_dir = mirrors
                .repo_mirror_path_for_host(&reviewed_git_host, &input.owner, &input.repo)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("invalid repository identifier: {e}"),
                    )))
                })?;
            let needs_sync = !mirror_dir.exists()
                || !git_commit_exists(&mirror_dir, &head_sha)
                || !git_commit_exists(&mirror_dir, &base_sha);
            if needs_sync
                && (self.github_app_client.is_some()
                    || self.git_remote_base_url.is_some()
                    || reviewed_git_host != GitHostId::github())
            {
                let extra = resolve_pr_head_refspecs(
                    &input.owner,
                    &input.repo,
                    pr_number,
                    Some(head_sha.clone()),
                    self.git_remote_base_url.as_deref(),
                );
                let _ = sync_bare_mirror_for_run_with_host(
                    MirrorRunSyncParams {
                        state_dir: &self.state_dir,
                        github_client: self.github_app_client.as_ref(),
                        git_remote_base_url: self.git_remote_base_url.as_deref(),
                        owner: &input.owner,
                        repo: &input.repo,
                        target_sha: &head_sha,
                        extra_refspecs: &extra,
                    },
                    Some(&reviewed_git_host),
                )
                .await;
            }

            let (mut changed_paths, tsf_toml_diff) =
                inspect_mirror_diff(&mirror_dir, &base_sha, &head_sha);

            // Include changed file paths across any modified `companion_working` sibling repositories (`#34` AC 3)
            // and persist the exact reviewed companion head SHAs (`P4H` Round-11 P1-1).
            let mut reviewed_companion_shas: BTreeMap<String, String> = BTreeMap::new();
            for comp in load_companion_working_repos_excluding_host(
                &self.state_dir,
                &input.project_id,
                &reviewed_git_host,
                &input.owner,
                &input.repo,
            ) {
                let comp_host = comp.effective_git_host_id();
                if self.github_app_client.is_some()
                    || self.git_remote_base_url.is_some()
                    || comp_host != GitHostId::github()
                {
                    let _ = sync_bare_mirror_for_run_with_host(
                        MirrorRunSyncParams {
                            state_dir: &self.state_dir,
                            github_client: self.github_app_client.as_ref(),
                            git_remote_base_url: self.git_remote_base_url.as_deref(),
                            owner: &comp.owner,
                            repo: &comp.name,
                            target_sha: "HEAD",
                            extra_refspecs: &["+refs/heads/*:refs/heads/*".into()],
                        },
                        Some(&comp_host),
                    )
                    .await;
                }
                if let Ok(CompanionMirrorState {
                    checkout_sha: comp_head,
                    base_sha: comp_base,
                    existing_delivery_tip: Some(_),
                    ..
                }) = resolve_companion_mirror_state_for_host(
                    &mirrors,
                    &comp_host,
                    &comp.owner,
                    &comp.name,
                    Some(&pr_head_ref),
                ) {
                    reviewed_companion_shas.insert(
                        format!("{}/{}/{}", comp_host.as_str(), comp.owner, comp.name),
                        comp_head.clone(),
                    );
                    if comp_head != comp_base
                        && let Ok(comp_mirror) =
                            mirrors.repo_mirror_path_for_host(&comp_host, &comp.owner, &comp.name)
                    {
                        let (comp_paths, _) =
                            inspect_mirror_diff(&comp_mirror, &comp_base, &comp_head);
                        for p in comp_paths {
                            changed_paths.push(format!("{}/{p}", comp.name));
                        }
                    }
                }
            }
            // Always overwrite the persisted review companion snapshot (even when empty) and
            // propagate write errors so repeated runs against an unchanged primary head SHA can
            // never inherit stale companion verification evidence (`P4H` Round-12 P2-1).
            write_reviewed_companion_shas_atomic(
                &self.state_dir,
                "review",
                &input.workitem_id,
                &head_sha,
                &reviewed_companion_shas,
            )
            .map_err(|err| {
                ActivityError::Application(Box::new(ApplicationFailure::new(format!(
                    "failed to persist reviewed companion SHA snapshot: {err}"
                ))))
            })?;

            // Cold barrier: NEVER query RunsLedger discoveries, ci_health, or prior_attempts,
            // NEVER fetch prior PR review threads, and NEVER pass agent-authored PR prose!
            // Route ticket reads strictly to the Project's authoritative TicketTracker (`P4H` P1-6).
            let (origin, broker_issue_comments) = match (input.kind, input.issue_number) {
                (WorkItemKind::Delivery | WorkItemKind::Planning, Some(issue_num)) => {
                    let (issue_title, issue_body, prompt_comments) = if let Some(tracker) =
                        self.ticket_trackers.get(&bindings.tracker_id)
                    {
                        let ticket_ref = TicketRef {
                            tracker: bindings.tracker_id.clone(),
                            ticket_id: format!("{}#{issue_num}", bindings.tracker_repo_slug),
                            display_key: format!("#{issue_num}"),
                            web_url: None,
                        };
                        let snap = tracker.read(&ticket_ref).await.map_err(|err| {
                            ticket_tracker_error_to_activity_error("read(review)", err)
                        })?;
                        let comments = snap
                            .comments
                            .into_iter()
                            .map(|c| PromptCommentInput {
                                id: c.comment_id.parse::<u64>().unwrap_or(0),
                                author: c.author,
                                is_bot: c.is_bot,
                                body: c.body,
                            })
                            .collect::<Vec<_>>();
                        (snap.title, snap.body, comments)
                    } else if bindings.tracker_id == TicketTrackerId::github()
                        && let Some(gh) = &self.github
                    {
                        let issue = gh
                            .get_issue(&input.owner, &input.repo, issue_num)
                            .await
                            .map_err(|err| github_error_to_activity_error("get_issue", err))?;
                        let gh_comments = gh
                            .list_issue_comments(&input.owner, &input.repo, issue_num)
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("list_issue_comments", err)
                            })?;
                        let comments = gh_comments
                            .into_iter()
                            .map(|c| PromptCommentInput {
                                id: c.id,
                                author: c.author,
                                is_bot: c.is_bot,
                                body: c.body,
                            })
                            .collect::<Vec<_>>();
                        (issue.title, issue.body, comments)
                    } else {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "ticket tracker '{}' not configured for FetchReviewContext on project '{}'",
                                bindings.tracker_id, input.project_id
                            )),
                        )));
                    };

                    let human_broker_comments: Vec<BrokerContextItemDto> = prompt_comments
                        .iter()
                        .filter(|c| {
                            !c.is_bot
                                && !c.author.ends_with("[bot]")
                                && !is_bot_status_comment(&c.body)
                                && !c.body.contains(CLARIFICATION_MARKER_PREFIX)
                        })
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

                    (
                        ColdReviewOrigin::Delivery {
                            issue_number: issue_num,
                            issue_title,
                            issue_body,
                            comments: prompt_comments,
                        },
                        human_broker_comments,
                    )
                }
                _ => (
                    ColdReviewOrigin::StandalonePr {
                        pr_number,
                        pr_title: pr_title.clone(),
                        pr_author: pr_author_login,
                        pr_author_is_bot,
                        pr_body,
                    },
                    Vec::new(),
                ),
            };

            let packet = build_cold_review_prompt_packet(&ColdReviewPromptInput {
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                pr_number,
                base_branch: pr_base_ref.clone(),
                base_sha: base_sha.clone(),
                head_branch: pr_head_ref.clone(),
                head_sha: head_sha.clone(),
                origin,
                changed_paths: changed_paths.clone(),
                tsf_toml_diff,
            });

            let has_tsf_review_label = pr_labels.iter().any(|l| l == "tsf:review");

            Ok(FetchReviewContextOutput {
                pr_number,
                pr_node_id,
                pr_title,
                pr_state,
                pr_is_draft: pr_draft,
                has_tsf_review_label,
                head_branch: pr_head_ref,
                head_sha,
                base_branch: pr_base_ref,
                base_sha,
                changed_paths,
                has_tsf_toml_diff: packet.has_tsf_toml_diff,
                prompt_packet_md: packet.markdown,
                broker_context: BrokerContextSnapshot {
                    issue_comments: broker_issue_comments,
                    pr_threads: Vec::new(),
                    commits: Vec::new(),
                    pr_prose: Vec::new(),
                    check_logs: BTreeMap::new(),
                    ..Default::default()
                },
                contract_sha256: packet.contract_sha256,
                verification_contract: packet.verification_contract,
            })
        })
    }

    fn fetch_open_review_threads<'a>(
        &'a self,
        input: FetchOpenReviewThreadsInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchOpenReviewThreadsOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let repo_git_host =
                resolve_repo_git_host_for_slug(&self.state_dir, None, &input.owner, &input.repo)
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e)))
                    })?;
            if repo_git_host != GitHostId::github() {
                return Ok(FetchOpenReviewThreadsOutput::default());
            }
            let Some(gh) = &self.github else {
                return Ok(FetchOpenReviewThreadsOutput::default());
            };
            let raw_threads = gh
                .fetch_pull_request_review_threads(&input.owner, &input.repo, input.pr_number)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("fetch_pull_request_review_threads", err)
                })?;

            let mut judgement_call_threads = Vec::new();
            let mut superseded_blocking_threads = Vec::new();
            let mut prior_accepted_arbiter_decisions = Vec::new();

            for raw in raw_threads {
                let arbiter_accept_reply = raw.arbiter_accept_reply;
                let thread = OpenReviewThread {
                    thread_id: raw.thread_id,
                    path: raw.path,
                    line: raw.line,
                    author_login: raw.author_login,
                    body: raw.body,
                    is_resolved: raw.is_resolved,
                };
                if is_bot_judgement_call_thread(&thread) {
                    judgement_call_threads.push(thread);
                } else if is_bot_blocking_thread(&thread) {
                    superseded_blocking_threads.push(thread);
                } else if is_resolved_bot_judgement_call_thread(&thread)
                    && let Some(arbiter_reply) = arbiter_accept_reply
                {
                    prior_accepted_arbiter_decisions.push(PriorArbiterAcceptance {
                        path: thread.path,
                        line: thread.line,
                        thread_body: thread.body,
                        arbiter_reply,
                    });
                }
            }

            Ok(FetchOpenReviewThreadsOutput {
                judgement_call_threads,
                superseded_blocking_threads,
                prior_accepted_arbiter_decisions,
            })
        })
    }
}

/// Configuration for [`LiveReviewEffectsPublisher`].
pub struct ReviewPublisherConfig {
    pub state_dir: PathBuf,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub github: Arc<dyn HumanSurface>,
    pub ops_sink: Option<Arc<dyn OpsAlertSink>>,
}

/// Production retryable `PublishReviewEffects` executor (`#32` AC 2 & AC 3, `P4H` P1-6).
pub struct LiveReviewEffectsPublisher {
    state_dir: PathBuf,
    ledger: Arc<Mutex<RunsLedger>>,
    github: Option<Arc<dyn HumanSurface>>,
    ops_sink: Option<Arc<dyn OpsAlertSink>>,
    git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
    ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
}

impl LiveReviewEffectsPublisher {
    pub fn new(cfg: ReviewPublisherConfig) -> Self {
        Self {
            state_dir: cfg.state_dir,
            ledger: cfg.ledger,
            github: Some(cfg.github),
            ops_sink: cfg.ops_sink,
            git_hosts: BTreeMap::new(),
            ticket_trackers: BTreeMap::new(),
        }
    }

    /// Construct a multi-provider [`LiveReviewEffectsPublisher`] serving GitHub, Forgejo, and
    /// hybrid Projects independently — publishing `tsf/automated-review` via `GitHost::publish_brake`
    /// on non-GitHub Git hosts (`P4H` P1-6, ADR-0020).
    pub fn new_multi_provider(
        state_dir: PathBuf,
        ledger: Arc<Mutex<RunsLedger>>,
        github: Option<Arc<dyn HumanSurface>>,
        ops_sink: Option<Arc<dyn OpsAlertSink>>,
        git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
        ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
    ) -> Self {
        Self {
            state_dir,
            ledger,
            github,
            ops_sink,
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

    fn resolve_bindings(
        &self,
        input: &PublishReviewEffectsInput,
    ) -> Result<ResolvedProjectProviderBindings, ActivityError> {
        let has_non_github = self.git_hosts.keys().any(|k| *k != GitHostId::github())
            || self
                .ticket_trackers
                .keys()
                .any(|k| *k != TicketTrackerId::github());
        let mut bindings = resolve_project_provider_bindings(
            &self.state_dir,
            &input.project_id,
            &input.owner,
            &input.repo,
            has_non_github,
            self.github.is_some(),
        )?;
        // P1-2 & P1-7 (Round 9): Resolve the reviewed repository's own GitHostId so companion
        // PR reviews target the companion's host, and route standalone PR discussion directly
        // through `GitHost::publish_pr_discussion_update` without fabricating a TicketTrackerId.
        let reviewed_git_host = if let Some(raw_host) = input
            .git_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            GitHostId::new(raw_host).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "invalid explicit git_host '{raw_host}' for PublishReviewEffects: {e}"
                ))))
            })?
        } else {
            resolve_workitem_repo_git_host(
                &self.state_dir,
                &input.workitem_id,
                &input.project_id,
                &input.owner,
                &input.repo,
            )
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e)))
            })?
        };
        bindings.primary_git_host = reviewed_git_host;
        if input.issue_number.is_none() || input.workitem_id.contains("/pr/") {
            bindings.standalone_pr_mode = true;
        }
        Ok(bindings)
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
                    git_host_error_to_activity_error("publish_pr_discussion_update(review)", err)
                })?;
            return Ok(receipt
                .external_check_id
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .or_else(|| receipt.external_id.parse::<u64>().ok())
                .unwrap_or(0));
        }
        if *host_id == GitHostId::github()
            && let Some(gh) = &self.github
        {
            return match kind {
                TicketUpdateKind::PinnedStatusComment { workitem_id, body } => gh
                    .upsert_pinned_status_comment(owner, repo, pr_number, &workitem_id, &body)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("upsert_pinned_status_comment", err)
                    }),
                TicketUpdateKind::Comment { body } => gh
                    .create_comment(owner, repo, pr_number, &body)
                    .await
                    .map_err(|err| github_error_to_activity_error("create_comment", err)),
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
                TicketUpdateKind::Close { .. } => Ok(0),
            };
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(format!(
                "git host '{}' not configured for standalone PR review discussion",
                host_id
            )),
        )))
    }

    async fn resolve_pr_head_branch_for_host(
        &self,
        host_id: &GitHostId,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<Option<String>, ActivityError> {
        if *host_id != GitHostId::github() {
            let host = self.git_hosts.get(host_id).ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "git host '{}' not configured for primary PR head-branch lookup on {owner}/{repo}#{pr_number}",
                    host_id
                ))))
            })?;
            let slug = format!("{owner}/{repo}");
            let pr_ref = PullRequestRef {
                repository: RepositoryRef {
                    git_host: host_id.clone(),
                    repository: slug.clone(),
                    web_url: Some(host.repository_web_url(&slug)),
                },
                pull_request_id: pr_number.to_string(),
                display_key: format!("#{pr_number}"),
                web_url: Some(host.pull_request_web_url(&slug, &pr_number.to_string())),
            };
            let state = host.get_pull_request(&pr_ref).await.map_err(|err| {
                git_host_error_to_activity_error("get_pull_request(resolve_head_branch)", err)
            })?;
            Ok((!state.head_branch.is_empty()).then_some(state.head_branch))
        } else {
            let gh = self.github.as_ref().ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "GitHub client not configured for primary PR head-branch lookup on {owner}/{repo}#{pr_number}"
                ))))
            })?;
            let pr = gh
                .get_pull_request(owner, repo, pr_number)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("get_pull_request(resolve_head_branch)", err)
                })?;
            Ok((!pr.head_ref.is_empty()).then_some(pr.head_ref))
        }
    }

    /// Discover all open coordinated `companion_working` PRs for `input`'s primary branch and
    /// fail-closed validate each companion PR's current head SHA against the persisted `"review"`
    /// snapshot (`P4H` Round-12 P1-2). Shared across both immediate `Verdict` handoff and deferred
    /// `HandoffToHumanReview` so neither path can ever bypass companion validation or undraft the
    /// primary PR before verifying companions.
    async fn discover_verified_companions_for_review(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        input: &PublishReviewEffectsInput,
    ) -> Result<Vec<(GitHostId, String, String, u64, String)>, ActivityError> {
        let companion_entries = load_companion_working_repos_excluding_host(
            &self.state_dir,
            &input.project_id,
            &bindings.primary_git_host,
            &input.owner,
            &input.repo,
        );
        if companion_entries.is_empty() {
            return Ok(Vec::new());
        }
        let primary_head_ref = self
            .resolve_pr_head_branch_for_host(
                &bindings.primary_git_host,
                &input.owner,
                &input.repo,
                input.pr_number,
            )
            .await?
            .ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "primary PR {}/{}#{} returned an empty head branch; refusing to skip companion review verification",
                    input.owner, input.repo, input.pr_number
                ))))
            })?;

        let reviewed_snapshot = read_reviewed_companion_shas(
            &self.state_dir,
            "review",
            &input.workitem_id,
            &input.head_sha,
        );
        let mut verified = Vec::new();
        for comp in companion_entries {
            let comp_host = comp.effective_git_host_id();
            let comp_key = format!("{}/{}/{}", comp_host.as_str(), comp.owner, comp.name);
            let (comp_pr_num, comp_head_sha) = if comp_host != GitHostId::github() {
                let host = self.git_hosts.get(&comp_host).ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!(
                            "git host '{}' not configured for companion review publication on {}/{}",
                            comp_host, comp.owner, comp.name
                        ),
                    )))
                })?;
                let comp_slug = format!("{}/{}", comp.owner, comp.name);
                let comp_repo_ref = RepositoryRef {
                    git_host: comp_host.clone(),
                    repository: comp_slug.clone(),
                    web_url: Some(host.repository_web_url(&comp_slug)),
                };
                let Some(comp_pr) = host
                    .find_open_pr_for_branch(&comp_repo_ref, &primary_head_ref)
                    .await
                    .map_err(|err| {
                        git_host_error_to_activity_error(
                            "find_open_pr_for_branch(companion_review)",
                            err,
                        )
                    })?
                else {
                    continue;
                };
                let pr_num = comp_pr
                    .pull_request
                    .pull_request_id
                    .parse::<u64>()
                    .map_err(|_| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!(
                                "invalid numeric companion PR ID '{}' on {comp_slug}",
                                comp_pr.pull_request.pull_request_id
                            ),
                        )))
                    })?;
                (pr_num, comp_pr.head_sha)
            } else {
                let gh = self.github.as_ref().ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!(
                            "GitHub client not configured for companion review publication on {}/{}",
                            comp.owner, comp.name
                        ),
                    )))
                })?;
                let Some(comp_pr) = gh
                    .find_open_pr_for_branch(&comp.owner, &comp.name, &primary_head_ref)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error(
                            "find_open_pr_for_branch(companion_review)",
                            err,
                        )
                    })?
                else {
                    continue;
                };
                (comp_pr.number, comp_pr.head_sha)
            };

            let reviewed_comp_sha = reviewed_snapshot
                .as_ref()
                .and_then(|m| m.get(&comp_key))
                .ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!(
                            "missing persisted reviewed companion SHA snapshot for {comp_key} (refusing to certify or hand off unverified companion PR #{comp_pr_num})"
                        ),
                    )))
                })?;
            if *reviewed_comp_sha != comp_head_sha {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "companion PR {}/{}#{comp_pr_num} head SHA moved from reviewed '{}' to '{}' before Automated review publication/handoff",
                        comp.owner, comp.name, reviewed_comp_sha, comp_head_sha
                    )),
                )));
            }
            verified.push((comp_host, comp.owner, comp.name, comp_pr_num, comp_head_sha));
        }
        Ok(verified)
    }

    async fn handoff_pr_for_host(
        &self,
        host_id: &GitHostId,
        owner: &str,
        repo: &str,
        pr_number: u64,
        operator_login: &str,
    ) -> Result<(bool, bool, bool), ActivityError> {
        let mut synthetic = ResolvedProjectProviderBindings {
            tracker_id: TicketTrackerId::github(),
            tracker_repo_slug: format!("{owner}/{repo}"),
            primary_git_host: host_id.clone(),
            standalone_pr_mode: true,
        };
        synthetic.primary_git_host = host_id.clone();
        self.handoff_draft_pr_to_human_reviewer(&synthetic, owner, repo, pr_number, operator_login)
            .await
    }

    async fn publish_automated_review_brake(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        input: &PublishReviewEffectsInput,
        conclusion: CheckRunConclusion,
        title: String,
        summary: String,
        details_text: Option<String>,
    ) -> Result<u64, ActivityError> {
        if bindings.primary_git_host != GitHostId::github() {
            let host = self.git_hosts.get(&bindings.primary_git_host).ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "git host '{}' not configured for publish_brake(tsf/automated-review)",
                    bindings.primary_git_host
                ))))
            })?;
            let repo_slug = format!("{}/{}", input.owner, input.repo);
            let receipt = host
                .publish_brake(&BrakePublicationRequest {
                    external_id: format!("tsf-review-{}-{}", input.run_id, input.head_sha),
                    repository: RepositoryRef {
                        git_host: bindings.primary_git_host.clone(),
                        repository: repo_slug.clone(),
                        web_url: Some(host.repository_web_url(&repo_slug)),
                    },
                    head_sha: input.head_sha.clone(),
                    context_name: AUTOMATED_REVIEW_CHECK_NAME.into(),
                    conclusion,
                    summary_title: title,
                    summary_markdown: summary,
                    details_text,
                    policy: BrakePublicationPolicy::PullRequest,
                })
                .await
                .map_err(|err| {
                    git_host_error_to_activity_error("publish_brake(automated-review)", err)
                })?;
            return Ok(receipt
                .external_check_id
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0));
        }
        let gh = self.github.as_ref().ok_or_else(|| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                "GitHub client not configured for create_check_run(automated-review)",
            )))
        })?;
        let check_resp = gh
            .create_check_run(
                &input.owner,
                &input.repo,
                &CreateCheckRunRequest {
                    name: AUTOMATED_REVIEW_CHECK_NAME.into(),
                    head_sha: input.head_sha.clone(),
                    status: "completed".into(),
                    conclusion: Some(conclusion),
                    external_id: Some(input.run_id.to_string()),
                    output_title: title,
                    output_summary: summary,
                    output_text: details_text,
                },
            )
            .await
            .map_err(|err| github_error_to_activity_error("create_check_run", err))?;
        Ok(check_resp.id)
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

    async fn review_upsert_pinned_status(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        target_num: u64,
        workitem_id: &str,
        body: &str,
    ) -> Result<u64, ActivityError> {
        if bindings.standalone_pr_mode {
            return self
                .publish_standalone_pr_discussion(
                    bindings,
                    owner,
                    repo,
                    target_num,
                    TicketUpdateKind::PinnedStatusComment {
                        workitem_id: workitem_id.to_string(),
                        body: body.to_string(),
                    },
                )
                .await;
        }
        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let (repository, ticket) = Self::ticket_refs(bindings, target_num);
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
                    ticket_tracker_error_to_activity_error("upsert_pinned_status(review)", err)
                })?;
            return Ok(receipt
                .external_check_id
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0));
        }
        if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.github
        {
            return gh
                .upsert_pinned_status_comment(owner, repo, target_num, workitem_id, body)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("upsert_pinned_status_comment", err)
                });
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(format!(
                "ticket tracker '{}' not configured for review pinned status",
                bindings.tracker_id
            )),
        )))
    }

    async fn review_create_comment(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        target_num: u64,
        body: &str,
    ) -> Result<u64, ActivityError> {
        if bindings.standalone_pr_mode {
            return self
                .publish_standalone_pr_discussion(
                    bindings,
                    owner,
                    repo,
                    target_num,
                    TicketUpdateKind::Comment {
                        body: body.to_string(),
                    },
                )
                .await;
        }
        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let (repository, ticket) = Self::ticket_refs(bindings, target_num);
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
                    ticket_tracker_error_to_activity_error("create_comment(review)", err)
                })?;
            return Ok(receipt
                .external_check_id
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0));
        }
        if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.github
        {
            return gh
                .create_comment(owner, repo, target_num, body)
                .await
                .map_err(|err| github_error_to_activity_error("create_comment", err));
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(format!(
                "ticket tracker '{}' not configured for review create_comment",
                bindings.tracker_id
            )),
        )))
    }

    async fn review_add_labels(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        target_num: u64,
        labels: &[String],
    ) -> Result<(), ActivityError> {
        if bindings.standalone_pr_mode {
            return self
                .publish_standalone_pr_discussion(
                    bindings,
                    owner,
                    repo,
                    target_num,
                    TicketUpdateKind::AddLabels {
                        labels: labels.to_vec(),
                    },
                )
                .await
                .map(|_| ());
        }
        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let (repository, ticket) = Self::ticket_refs(bindings, target_num);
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
                .map_err(|err| ticket_tracker_error_to_activity_error("add_labels(review)", err))
        } else if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.github
        {
            gh.add_labels(owner, repo, target_num, labels)
                .await
                .map_err(|err| github_error_to_activity_error("add_labels", err))
        } else {
            Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "ticket tracker '{}' not configured for review add_labels",
                    bindings.tracker_id
                )),
            )))
        }
    }

    async fn handoff_draft_pr_to_human_reviewer(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        pr_number: u64,
        operator_login: &str,
    ) -> Result<(bool, bool, bool), ActivityError> {
        if bindings.primary_git_host != GitHostId::github() {
            let host = self.git_hosts.get(&bindings.primary_git_host).ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "git host '{}' not configured for handoff_draft_pr_to_human_reviewer",
                    bindings.primary_git_host
                ))))
            })?;
            let repo_slug = format!("{owner}/{repo}");
            let pr_ref = PullRequestRef {
                repository: RepositoryRef {
                    git_host: bindings.primary_git_host.clone(),
                    repository: repo_slug.clone(),
                    web_url: Some(host.repository_web_url(&repo_slug)),
                },
                pull_request_id: pr_number.to_string(),
                display_key: format!("#{pr_number}"),
                web_url: Some(host.pull_request_web_url(&repo_slug, &pr_number.to_string())),
            };
            let snap = host.get_pull_request(&pr_ref).await.map_err(|err| {
                git_host_error_to_activity_error("get_pull_request(handoff)", err)
            })?;
            if snap.mergeable == Some(false) {
                return Ok((false, false, true));
            }
            let (undrafted, review_requested) = host
                .handoff_pr_to_human_review(&pr_ref, operator_login)
                .await
                .map_err(|err| {
                    git_host_error_to_activity_error("handoff_pr_to_human_review", err)
                })?;
            return Ok((undrafted, review_requested, false));
        }
        let gh = self.github.as_ref().ok_or_else(|| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                "GitHub client not configured for handoff_draft_pr_to_human_reviewer",
            )))
        })?;
        let pr = gh
            .get_pull_request(owner, repo, pr_number)
            .await
            .map_err(|err| github_error_to_activity_error("get_pull_request", err))?;

        // Never undraft or request human review on a conflicting PR: keep it in Draft so
        // `WorkItemWorkflow` can trigger automated base-branch conflict resolution first.
        if pr.mergeable == Some(false) {
            return Ok((false, false, true));
        }

        let mut undrafted = false;
        if pr.draft {
            gh.mark_pull_request_ready_for_review(owner, repo, &pr.node_id)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("mark_pull_request_ready_for_review", err)
                })?;
            undrafted = true;
        }

        let mut review_requested = false;
        let reviewer = operator_login.trim();
        if !reviewer.is_empty()
            && !pr
                .requested_reviewers
                .iter()
                .any(|r| r.eq_ignore_ascii_case(reviewer))
        {
            gh.request_pull_request_reviewers(
                owner,
                repo,
                pr_number,
                std::slice::from_ref(&reviewer.to_string()),
            )
            .await
            .map_err(|err| {
                github_error_to_activity_error("request_pull_request_reviewers", err)
            })?;
            review_requested = true;
        }

        Ok((undrafted, review_requested, false))
    }

    fn record_review_ledger(
        &self,
        input: &PublishReviewEffectsInput,
        fault_code: Option<FaultCode>,
        summary: &str,
        findings_fts: &str,
        finding_events: &[(bool, serde_json::Value)],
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
        let run_id_str = input.run_id.to_string();
        let repo_slug = format!("{}/{}", input.owner, input.repo);

        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
        let already_recorded_findings =
            guard
                .get_run(&run_id_str)
                .ok()
                .flatten()
                .is_some_and(|detail| {
                    detail
                        .events
                        .iter()
                        .any(|e| e.block_schema == "review-finding@1")
                });

        let record = RunRecord {
            run_ulid: run_id_str.clone(),
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            repo: repo_slug,
            task: "automated_review".into(),
            tier: "cross-family-brake".into(),
            runner_pool: input.pool.as_str().into(),
            harness: input.harness.map(|h| h.as_str().to_string()),
            model: input.model.clone(),
            effort: Some(
                tsf_policy::harness::infer_ledger_effort(input.harness, input.model.as_deref())
                    .into(),
            ),
            epoch_id: i64::from(input.epoch_id),
            base_sha: (!input.base_sha.is_empty()).then(|| input.base_sha.clone()),
            head_sha: (!input.head_sha.is_empty()).then(|| input.head_sha.clone()),
            failure_bucket: fault_code.map(|f| f.bucket().as_str().to_string()),
            fault_code: fault_code.map(|f| f.as_str().to_string()),
            failure_sig_hash: None,
            duration_ms: Some(input.duration_ms as i64),
            turns: None,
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
            findings_text: findings_fts.to_string(),
            check_excerpt: String::new(),
            tool_signatures: String::new(),
        };
        guard.upsert_run(&record, Some(&fts)).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "RunsLedger::upsert_run failed: {e}"
            ))))
        })?;

        if !already_recorded_findings {
            let channel_path = format!("{}/prs", input.project_id);
            for (actionable, payload) in finding_events {
                let _ = guard.append_event(&EventInsert {
                    project_id: input.project_id.clone(),
                    channel_path: channel_path.clone(),
                    thread_id: input.workitem_id.clone(),
                    workitem_id: Some(input.workitem_id.clone()),
                    run_ulid: Some(run_id_str.clone()),
                    block_schema: "review-finding@1".into(),
                    actionable: *actionable,
                    prompt_rev: None,
                    issue_body_sha256: None,
                    payload_json: payload.to_string(),
                    created_at_ms: now_ms,
                });
            }
        }
        Ok(())
    }
}

impl ReviewEffectsPublisher for LiveReviewEffectsPublisher {
    fn publish_review_effects<'a>(
        &'a self,
        input: PublishReviewEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishReviewEffectsOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let bindings = self.resolve_bindings(&input)?;
            let comment_target = input.issue_number.unwrap_or(input.pr_number);
            let short_sha = &input.head_sha[..input.head_sha.len().min(12)];

            match &input.effect {
                ReviewEffectKind::Verdict {
                    verdict,
                    handoff_to_human_review,
                    operator_login,
                } => {
                    let conclusion = evaluate_review_verdict_conclusion(verdict);
                    let blocking_count = verdict.blocking.len();
                    let judgement_count = verdict.judgement_calls.len();
                    let fault_code = (conclusion == CheckRunConclusion::Failure)
                        .then_some(FaultCode::ReviewChangesRequested);

                    let title = if blocking_count == 0 {
                        format!(
                            "{AUTOMATED_REVIEW_CHECK_NAME} passed ({judgement_count} judgement call(s))"
                        )
                    } else {
                        format!(
                            "{AUTOMATED_REVIEW_CHECK_NAME} failed ({blocking_count} blocking finding(s))"
                        )
                    };
                    let summary = format!(
                        "Cold cross-family review on PR #{} (`{short_sha}`): **{blocking_count}** blocking, **{judgement_count}** judgement call(s).",
                        input.pr_number
                    );

                    // 1. Record `runs` + `runs_fts` + idempotent `review-finding@1` events in `runs-ledger.db`.
                    let mut findings_fts = String::new();
                    let mut finding_events = Vec::with_capacity(blocking_count + judgement_count);
                    for f in &verdict.blocking {
                        findings_fts.push_str(&f.path);
                        findings_fts.push(' ');
                        findings_fts.push_str(&f.message);
                        findings_fts.push('\n');
                        finding_events.push((
                            true,
                            json!({
                                "severity": "blocking",
                                "pr_number": input.pr_number,
                                "head_sha": input.head_sha,
                                "repo": f.repo,
                                "path": f.path,
                                "start_line": f.start_line,
                                "end_line": f.end_line,
                                "message": f.message,
                                "suggestion": f.suggestion,
                            }),
                        ));
                    }
                    for f in &verdict.judgement_calls {
                        findings_fts.push_str(&f.path);
                        findings_fts.push(' ');
                        findings_fts.push_str(&f.message);
                        findings_fts.push('\n');
                        finding_events.push((
                            false,
                            json!({
                                "severity": "judgement_call",
                                "pr_number": input.pr_number,
                                "head_sha": input.head_sha,
                                "repo": f.repo,
                                "path": f.path,
                                "start_line": f.start_line,
                                "end_line": f.end_line,
                                "message": f.message,
                                "suggestion": f.suggestion,
                            }),
                        ));
                    }
                    self.record_review_ledger(
                        &input,
                        fault_code,
                        &summary,
                        &findings_fts,
                        &finding_events,
                    )?;

                    // 2. Publish `tsf/automated-review` Brake via `GitHost::publish_brake` (Forgejo)
                    //    or GitHub Check Run (`success` iff `blocking.is_empty()`).
                    let check_run_id = self
                        .publish_automated_review_brake(
                            &bindings,
                            &input,
                            conclusion,
                            title.clone(),
                            summary.clone(),
                            (!findings_fts.is_empty()).then_some(findings_fts.clone()),
                        )
                        .await?;

                    // 3. Post anchored PR review comments with `event: "COMMENT"` (deduplicated by `run_id`),
                    //    scoping findings to `(input.owner, input.repo)` when multi-repo findings exist.
                    let primary_slug = format!("{}/{}", input.owner, input.repo);
                    let primary_verdict = ReviewVerdictProposal {
                        blocking: verdict
                            .blocking
                            .iter()
                            .filter(|f| {
                                let r = f.repo.trim();
                                r.is_empty()
                                    || r.eq_ignore_ascii_case(&input.repo)
                                    || r.eq_ignore_ascii_case(&primary_slug)
                            })
                            .cloned()
                            .collect(),
                        judgement_calls: verdict
                            .judgement_calls
                            .iter()
                            .filter(|f| {
                                let r = f.repo.trim();
                                r.is_empty()
                                    || r.eq_ignore_ascii_case(&input.repo)
                                    || r.eq_ignore_ascii_case(&primary_slug)
                            })
                            .cloned()
                            .collect(),
                    };
                    let inline_comments = render_inline_review_comments(&primary_verdict);
                    let mut review_id = None;
                    if !inline_comments.is_empty() {
                        let run_id_str = input.run_id.to_string();
                        if bindings.primary_git_host == GitHostId::github()
                            && let Some(gh) = &self.github
                        {
                            let existing_reviews = gh
                                .list_pull_request_reviews(
                                    &input.owner,
                                    &input.repo,
                                    input.pr_number,
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error("list_pull_request_reviews", err)
                                })?;
                            if let Some(found) = existing_reviews
                                .into_iter()
                                .find(|r| contains_review_run_marker(&r.body, &run_id_str))
                            {
                                review_id = Some(found.id);
                            } else {
                                let body = render_pull_request_review_body(
                                    &run_id_str,
                                    input.pr_number,
                                    &input.head_sha,
                                    &primary_verdict,
                                );
                                let comments = inline_comments
                                    .into_iter()
                                    .map(|c| InlinePullRequestReviewComment {
                                        path: c.path,
                                        start_line: c.start_line,
                                        line: c.line,
                                        body: c.body,
                                    })
                                    .collect();
                                let created_id = gh
                                    .submit_pull_request_review(
                                        &input.owner,
                                        &input.repo,
                                        input.pr_number,
                                        &SubmitPullRequestReviewRequest {
                                            commit_id: input.head_sha.clone(),
                                            body,
                                            comments,
                                        },
                                    )
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error(
                                            "submit_pull_request_review",
                                            err,
                                        )
                                    })?;
                                review_id = Some(created_id);
                            }
                        } else {
                            let body = render_pull_request_review_body(
                                &run_id_str,
                                input.pr_number,
                                &input.head_sha,
                                &primary_verdict,
                            );
                            let cid = self
                                .review_create_comment(
                                    &bindings,
                                    &input.owner,
                                    &input.repo,
                                    comment_target,
                                    &body,
                                )
                                .await?;
                            review_id = Some(cid);
                        }
                    }

                    // 4. Strictly BEFORE any primary or companion human handoff (P1-1 & P1-2 Round 11/12):
                    //    validate ALL coordinated `companion_working` PR head SHAs against the
                    //    exact persisted review snapshot (propagating head-branch/lookup errors!)
                    //    and complete ALL companion `tsf/automated-review` Brake publications.
                    let verified_companions = self
                        .discover_verified_companions_for_review(&bindings, &input)
                        .await?;
                    let mut companions_to_handoff: Vec<(GitHostId, String, String, u64)> =
                        Vec::with_capacity(verified_companions.len());
                    for (comp_host, comp_owner, comp_name, comp_pr_num, comp_head_sha) in
                        verified_companions
                    {
                        if comp_host != GitHostId::github() {
                            let host = self.git_hosts.get(&comp_host).ok_or_else(|| {
                                ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "git host '{}' not configured for companion review publication on {comp_owner}/{comp_name}",
                                        comp_host
                                    )),
                                ))
                            })?;
                            let comp_slug = format!("{comp_owner}/{comp_name}");
                            let comp_repo_ref = RepositoryRef {
                                git_host: comp_host.clone(),
                                repository: comp_slug.clone(),
                                web_url: Some(host.repository_web_url(&comp_slug)),
                            };
                            if !comp_head_sha.is_empty() {
                                host.publish_brake(&BrakePublicationRequest {
                                    external_id: format!(
                                        "tsf-review-{}-{comp_head_sha}",
                                        input.run_id
                                    ),
                                    repository: comp_repo_ref,
                                    head_sha: comp_head_sha.clone(),
                                    context_name: AUTOMATED_REVIEW_CHECK_NAME.into(),
                                    conclusion,
                                    summary_title: title.clone(),
                                    summary_markdown: summary.clone(),
                                    details_text: (!findings_fts.is_empty())
                                        .then_some(findings_fts.clone()),
                                    policy: BrakePublicationPolicy::PullRequest,
                                })
                                .await
                                .map_err(|err| {
                                    git_host_error_to_activity_error(
                                        "publish_brake(companion_automated_review)",
                                        err,
                                    )
                                })?;
                            }
                            companions_to_handoff.push((
                                comp_host,
                                comp_owner,
                                comp_name,
                                comp_pr_num,
                            ));
                            continue;
                        }
                        let gh = self.github.as_ref().ok_or_else(|| {
                            ActivityError::Application(Box::new(
                                ApplicationFailure::non_retryable(format!(
                                    "GitHub client not configured for companion review publication on {comp_owner}/{comp_name}"
                                )),
                            ))
                        })?;
                        if !comp_head_sha.is_empty() {
                            gh.create_check_run(
                                &comp_owner,
                                &comp_name,
                                &CreateCheckRunRequest {
                                    name: AUTOMATED_REVIEW_CHECK_NAME.into(),
                                    head_sha: comp_head_sha.clone(),
                                    status: "completed".into(),
                                    conclusion: Some(conclusion),
                                    external_id: Some(input.run_id.to_string()),
                                    output_title: title.clone(),
                                    output_summary: summary.clone(),
                                    output_text: (!findings_fts.is_empty())
                                        .then_some(findings_fts.clone()),
                                },
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error(
                                    "create_check_run(companion_automated_review)",
                                    err,
                                )
                            })?;

                            let comp_slug = format!("{comp_owner}/{comp_name}");
                            let comp_verdict = ReviewVerdictProposal {
                                blocking: verdict
                                    .blocking
                                    .iter()
                                    .filter(|f| {
                                        let r = f.repo.trim();
                                        r.eq_ignore_ascii_case(&comp_name)
                                            || r.eq_ignore_ascii_case(&comp_slug)
                                    })
                                    .cloned()
                                    .collect(),
                                judgement_calls: verdict
                                    .judgement_calls
                                    .iter()
                                    .filter(|f| {
                                        let r = f.repo.trim();
                                        r.eq_ignore_ascii_case(&comp_name)
                                            || r.eq_ignore_ascii_case(&comp_slug)
                                    })
                                    .cloned()
                                    .collect(),
                            };
                            let comp_inline = render_inline_review_comments(&comp_verdict);
                            if !comp_inline.is_empty() {
                                let run_id_str = input.run_id.to_string();
                                let body = render_pull_request_review_body(
                                    &run_id_str,
                                    comp_pr_num,
                                    &comp_head_sha,
                                    &comp_verdict,
                                );
                                let comments = comp_inline
                                    .into_iter()
                                    .map(|c| InlinePullRequestReviewComment {
                                        path: c.path,
                                        start_line: c.start_line,
                                        line: c.line,
                                        body: c.body,
                                    })
                                    .collect();
                                let _ = gh
                                    .submit_pull_request_review(
                                        &comp_owner,
                                        &comp_name,
                                        comp_pr_num,
                                        &SubmitPullRequestReviewRequest {
                                            commit_id: comp_head_sha,
                                            body,
                                            comments,
                                        },
                                    )
                                    .await;
                            }
                        }
                        companions_to_handoff.push((
                            comp_host,
                            comp_owner,
                            comp_name,
                            comp_pr_num,
                        ));
                    }

                    // 4b. ONLY AFTER primary + ALL companion Brakes are verified & published,
                    //     execute Draft -> Ready human review handoff on primary + companions!
                    //     If the primary PR has a merge conflict (`mergeable == Some(false)`),
                    //     keep primary + companions in Draft for automated conflict resolution.
                    let (undrafted, review_requested, merge_conflict) =
                        if *handoff_to_human_review && blocking_count == 0 {
                            let primary_handoff = self
                                .handoff_draft_pr_to_human_reviewer(
                                    &bindings,
                                    &input.owner,
                                    &input.repo,
                                    input.pr_number,
                                    operator_login,
                                )
                                .await?;
                            if !primary_handoff.2 {
                                for (comp_host, comp_owner, comp_name, comp_pr_num) in
                                    companions_to_handoff
                                {
                                    self.handoff_pr_for_host(
                                        &comp_host,
                                        &comp_owner,
                                        &comp_name,
                                        comp_pr_num,
                                        operator_login,
                                    )
                                    .await?;
                                }
                            }
                            primary_handoff
                        } else {
                            (false, false, false)
                        };

                    // 5. Quietly update the single pinned status comment on the owning issue/PR.
                    let pinned_body = if blocking_count == 0 && *handoff_to_human_review && merge_conflict {
                        format!(
                            "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Brake**: `{AUTOMATED_REVIEW_CHECK_NAME}` passed on `{short_sha}` (`{judgement_count}` judgement call(s))\n- **Status**: Merge conflict detected against base branch — holding Draft for automated conflict resolution",
                            input.workitem_id, input.pr_number
                        )
                    } else if blocking_count == 0 && *handoff_to_human_review {
                        format!(
                            "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Brake**: `{AUTOMATED_REVIEW_CHECK_NAME}` passed on `{short_sha}` (`{judgement_count}` judgement call(s))\n- **Status**: Marked ready for review (`@{operator_login}`)",
                            input.workitem_id, input.pr_number
                        )
                    } else if blocking_count == 0 {
                        format!(
                            "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Brake**: `{AUTOMATED_REVIEW_CHECK_NAME}` passed on `{short_sha}` (`{judgement_count}` judgement call(s))",
                            input.workitem_id, input.pr_number
                        )
                    } else if input.kind == WorkItemKind::PrReview {
                        format!(
                            "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Brake**: `{AUTOMATED_REVIEW_CHECK_NAME}` reported `{blocking_count}` blocking finding(s) on `{short_sha}` (report-only; comment `/tsf rework` to request automated fixes)",
                            input.workitem_id, input.pr_number
                        )
                    } else {
                        format!(
                            "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Brake**: `{AUTOMATED_REVIEW_CHECK_NAME}` found `{blocking_count}` blocking finding(s) on `{short_sha}` (epoch `{}`)",
                            input.workitem_id, input.pr_number, input.epoch_id
                        )
                    };

                    let pinned_id = self
                        .review_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            &input.workitem_id,
                            &pinned_body,
                        )
                        .await?;

                    Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: Some(check_run_id),
                        conclusion: Some(conclusion),
                        review_id,
                        undrafted,
                        review_requested,
                        merge_conflict,
                        pinned_comment_id: Some(pinned_id),
                    })
                }

                ReviewEffectKind::HandoffToHumanReview {
                    operator_login,
                    summary_note,
                } => {
                    // P1-2 (Round 12): Share the EXACT same fail-closed companion snapshot &
                    // head-SHA verification preconditions BEFORE undrafting primary or companions.
                    let verified_companions = self
                        .discover_verified_companions_for_review(&bindings, &input)
                        .await?;

                    let (undrafted, review_requested, merge_conflict) = self
                        .handoff_draft_pr_to_human_reviewer(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.pr_number,
                            operator_login,
                        )
                        .await?;

                    if !merge_conflict {
                        for (comp_host, comp_owner, comp_name, comp_pr_num, _comp_head_sha) in
                            verified_companions
                        {
                            self.handoff_pr_for_host(
                                &comp_host,
                                &comp_owner,
                                &comp_name,
                                comp_pr_num,
                                operator_login,
                            )
                            .await?;
                        }
                    }

                    let note_line = summary_note
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|n| format!("\n- **Arbiter**: {n}"))
                        .unwrap_or_default();
                    let status_line = if merge_conflict {
                        "Merge conflict detected against base branch — holding Draft for automated conflict resolution".to_string()
                    } else {
                        format!("Marked ready for review (`@{operator_login}`)")
                    };
                    let pinned_body = format!(
                        "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Brake**: `{AUTOMATED_REVIEW_CHECK_NAME}` passed on `{short_sha}`{note_line}\n- **Status**: {status_line}",
                        input.workitem_id, input.pr_number
                    );
                    let pinned_id = self
                        .review_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            &input.workitem_id,
                            &pinned_body,
                        )
                        .await?;

                    Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: None,
                        conclusion: None,
                        review_id: None,
                        undrafted,
                        review_requested,
                        merge_conflict,
                        pinned_comment_id: Some(pinned_id),
                    })
                }

                ReviewEffectKind::SkipReviewNeutral {
                    reason,
                    handoff_to_human_review,
                    operator_login,
                } => {
                    let summary = format!(
                        "`{AUTOMATED_REVIEW_CHECK_NAME}` skipped by `@{operator_login}` (`human_merge`): {reason}"
                    );
                    let check_run_id = self
                        .publish_automated_review_brake(
                            &bindings,
                            &input,
                            CheckRunConclusion::Neutral,
                            format!("{AUTOMATED_REVIEW_CHECK_NAME} skipped by operator"),
                            summary.clone(),
                            None,
                        )
                        .await?;

                    let (undrafted, review_requested, merge_conflict) = if *handoff_to_human_review {
                        self.handoff_draft_pr_to_human_reviewer(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            input.pr_number,
                            operator_login,
                        )
                        .await?
                    } else {
                        (false, false, false)
                    };

                    let status_line = if merge_conflict {
                        format!(
                            "{summary} (merge conflict detected against base branch — holding Draft for automated conflict resolution)"
                        )
                    } else {
                        summary
                    };
                    let pinned_id = self
                        .review_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            &input.workitem_id,
                            &format!(
                                "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Status**: {status_line}",
                                input.workitem_id, input.pr_number
                            ),
                        )
                        .await?;

                    Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: Some(check_run_id),
                        conclusion: Some(CheckRunConclusion::Neutral),
                        review_id: None,
                        undrafted,
                        review_requested,
                        merge_conflict,
                        pinned_comment_id: Some(pinned_id),
                    })
                }

                ReviewEffectKind::StallReminder {
                    operator_login,
                    waking_hours,
                } => {
                    let msg = format!(
                        "@{operator_login} PR #{} (`{short_sha}`) has been awaiting human review for `{waking_hours}` waking hour(s).",
                        input.pr_number
                    );
                    let cid = self
                        .review_create_comment(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            &msg,
                        )
                        .await?;

                    Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: None,
                        conclusion: None,
                        review_id: None,
                        undrafted: false,
                        review_requested: false,
                        merge_conflict: false,
                        pinned_comment_id: Some(cid),
                    })
                }

                ReviewEffectKind::QuotaPaused {
                    resets_at_ms,
                    escalate_needs_human,
                    operator_login,
                    reason,
                } => {
                    self.record_review_ledger(
                        &input,
                        Some(FaultCode::QuotaExhausted),
                        reason,
                        "",
                        &[],
                    )?;
                    let labels = if *escalate_needs_human {
                        vec!["needs-human".into()]
                    } else {
                        vec!["tsf:paused-quota".into()]
                    };
                    self.review_add_labels(
                        &bindings,
                        &input.owner,
                        &input.repo,
                        comment_target,
                        &labels,
                    )
                    .await?;

                    if *escalate_needs_human {
                        let _ = self
                            .review_create_comment(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                comment_target,
                                &format!(
                                    "@{operator_login} `{AUTOMATED_REVIEW_CHECK_NAME}` halted on `QuotaExhausted`: {reason}"
                                ),
                            )
                            .await?;
                    }

                    let reset_utc = tsf_policy::workitem::format_quota_reset_utc(*resets_at_ms);
                    let pinned_id = self
                        .review_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            &input.workitem_id,
                            &format!(
                                "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Status**: Paused on quota (resets at `{reset_utc}`): {reason}",
                                input.workitem_id, input.pr_number
                            ),
                        )
                        .await?;

                    Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: None,
                        conclusion: None,
                        review_id: None,
                        undrafted: false,
                        review_requested: false,
                        merge_conflict: false,
                        pinned_comment_id: Some(pinned_id),
                    })
                }

                ReviewEffectKind::Fault {
                    fault_code,
                    message,
                    loud_escalation,
                    operator_login,
                    add_labels,
                    trigger_global_ops,
                } => {
                    self.record_review_ledger(&input, Some(*fault_code), message, "", &[])?;

                    let conclusion = tsf_policy::fault::classify_fault(
                        *fault_code,
                        &tsf_policy::fault::FaultContext {
                            consecutive_runner_faults: 0,
                            persistent_transient_duration_ms: 0,
                            quota_wait_duration_ms: None,
                            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                        },
                    )
                    .check_run_conclusion
                    .unwrap_or(CheckRunConclusion::ActionRequired);

                    let check_run_id = self
                        .publish_automated_review_brake(
                            &bindings,
                            &input,
                            conclusion,
                            format!(
                                "{AUTOMATED_REVIEW_CHECK_NAME} halted ({})",
                                fault_code.as_str()
                            ),
                            message.clone(),
                            None,
                        )
                        .await?;

                    if !add_labels.is_empty() {
                        self.review_add_labels(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            add_labels,
                        )
                        .await?;
                    }
                    if *loud_escalation {
                        let _ = self
                            .review_create_comment(
                                &bindings,
                                &input.owner,
                                &input.repo,
                                comment_target,
                                &format!(
                                    "@{operator_login} `{AUTOMATED_REVIEW_CHECK_NAME}` halted (`{}`): {message}",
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
                                    "{AUTOMATED_REVIEW_CHECK_NAME} fault on {}/{} PR #{}",
                                    input.owner, input.repo, input.pr_number
                                ),
                                detail: message.clone(),
                                occurred_at_utc: current_utc_rfc3339(),
                            })
                            .await;
                    }

                    let pinned_id = self
                        .review_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            &input.workitem_id,
                            &format!(
                                "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Status**: Halted (`{}`): {message}",
                                input.workitem_id,
                                input.pr_number,
                                fault_code.as_str()
                            ),
                        )
                        .await?;

                    Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: Some(check_run_id),
                        conclusion: Some(conclusion),
                        review_id: None,
                        undrafted: false,
                        review_requested: false,
                        merge_conflict: false,
                        pinned_comment_id: Some(pinned_id),
                    })
                }
            }
        })
    }

    fn apply_judgement_call_dispositions<'a>(
        &'a self,
        input: ApplyJudgementCallDispositionsInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ApplyJudgementCallDispositionsOutput, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let short_sha = &input.head_sha[..input.head_sha.len().min(12)];
            let mut out = ApplyJudgementCallDispositionsOutput::default();
            let repo_git_host =
                resolve_repo_git_host_for_slug(&self.state_dir, None, &input.owner, &input.repo)
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e)))
                    })?;
            if repo_git_host != GitHostId::github() {
                return Ok(out);
            }
            let Some(gh) = &self.github else {
                return Ok(out);
            };

            for disp in &input.dispositions {
                let tid = disp.thread_id.trim();
                if tid.is_empty() {
                    continue;
                }
                match disp.action {
                    JudgementCallAction::Accept => {
                        let body = format!(
                            "**[Cross-model arbiter — accepted]** {}",
                            disp.reply.trim()
                        );
                        gh.reply_pull_request_review_thread(&input.owner, &input.repo, tid, &body)
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error(
                                    "reply_pull_request_review_thread",
                                    err,
                                )
                            })?;
                        gh.resolve_pull_request_review_thread(&input.owner, &input.repo, tid)
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error(
                                    "resolve_pull_request_review_thread",
                                    err,
                                )
                            })?;
                        out.accepted_resolved = out.accepted_resolved.saturating_add(1);
                    }
                    JudgementCallAction::Rework => {
                        let body = format!(
                            "**[Cross-model arbiter — triggering rework]** {}",
                            disp.reply.trim()
                        );
                        gh.reply_pull_request_review_thread(&input.owner, &input.repo, tid, &body)
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error(
                                    "reply_pull_request_review_thread",
                                    err,
                                )
                            })?;
                        out.rework_replied = out.rework_replied.saturating_add(1);
                    }
                    JudgementCallAction::EscalateHuman => {
                        let op = input.operator_login.trim();
                        let prefix = if op.is_empty() {
                            String::new()
                        } else {
                            format!("@{op} ")
                        };
                        let body = format!(
                            "{prefix}**[Cross-model arbiter — needs human decision]** {}",
                            disp.reply.trim()
                        );
                        gh.reply_pull_request_review_thread(&input.owner, &input.repo, tid, &body)
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error(
                                    "reply_pull_request_review_thread",
                                    err,
                                )
                            })?;
                        out.escalated_replied = out.escalated_replied.saturating_add(1);
                    }
                }
            }

            for thread_id in &input.superseded_blocking_thread_ids {
                let tid = thread_id.trim();
                if tid.is_empty() {
                    continue;
                }
                let body = format!(
                    "Superseded by clean automated review on `{short_sha}` (`0` blocking defects)."
                );
                gh.reply_pull_request_review_thread(&input.owner, &input.repo, tid, &body)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("reply_pull_request_review_thread", err)
                    })?;
                gh.resolve_pull_request_review_thread(&input.owner, &input.repo, tid)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("resolve_pull_request_review_thread", err)
                    })?;
                out.superseded_blocking_resolved =
                    out.superseded_blocking_resolved.saturating_add(1);
            }

            Ok(out)
        })
    }

    fn inspect_external_ci<'a>(
        &'a self,
        input: InspectExternalCiInput,
    ) -> Pin<Box<dyn Future<Output = Result<InspectExternalCiOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let has_non_github = self.git_hosts.keys().any(|k| *k != GitHostId::github())
                || self
                    .ticket_trackers
                    .keys()
                    .any(|k| *k != TicketTrackerId::github());
            let mut bindings = resolve_project_provider_bindings(
                &self.state_dir,
                &input.project_id,
                &input.owner,
                &input.repo,
                has_non_github,
                self.github.is_some(),
            )?;
            let repo_git_host = if let Some(raw_host) = input
                .git_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                GitHostId::new(raw_host).map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("invalid explicit git_host '{raw_host}' for InspectExternalCi: {e}"),
                    )))
                })?
            } else {
                resolve_workitem_repo_git_host(
                    &self.state_dir,
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                )
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e)))
                })?
            };
            bindings.primary_git_host = repo_git_host.clone();
            if input.issue_number.is_none() || input.workitem_id.contains("/pr/") {
                bindings.standalone_pr_mode = true;
            }

            let checks = if repo_git_host != GitHostId::github() {
                let host = self.git_hosts.get(&repo_git_host).ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!(
                            "git host '{}' not configured for InspectExternalCi",
                            repo_git_host
                        ),
                    )))
                })?;
                let repo_slug = format!("{}/{}", input.owner, input.repo);
                let repo_ref = RepositoryRef {
                    git_host: repo_git_host.clone(),
                    repository: repo_slug.clone(),
                    web_url: Some(host.repository_web_url(&repo_slug)),
                };
                let pr_ref = PullRequestRef {
                    repository: repo_ref.clone(),
                    pull_request_id: input.pr_number.to_string(),
                    display_key: format!("#{}", input.pr_number),
                    web_url: Some(
                        host.pull_request_web_url(&repo_slug, &input.pr_number.to_string()),
                    ),
                };
                let snap = host.get_pull_request(&pr_ref).await.map_err(|err| {
                    git_host_error_to_activity_error("get_pull_request(external_ci)", err)
                })?;
                if !snap.state.eq_ignore_ascii_case("open") {
                    return Ok(InspectExternalCiOutput {
                        evaluation: ExternalCiEvaluation::NoExternalChecks,
                        pr_closed: true,
                        observed_head_sha: Some(snap.head_sha),
                    });
                }
                if !snap.head_sha.is_empty() && snap.head_sha != input.head_sha {
                    return Ok(InspectExternalCiOutput {
                        evaluation: ExternalCiEvaluation::NoExternalChecks,
                        pr_closed: false,
                        observed_head_sha: Some(snap.head_sha),
                    });
                }
                host.list_external_ci_checks(&repo_ref, &input.head_sha)
                    .await
                    .map_err(|err| {
                        git_host_error_to_activity_error("list_external_ci_checks", err)
                    })?
            } else {
                let Some(gh) = &self.github else {
                    return Ok(InspectExternalCiOutput::no_external_checks());
                };
                let pr = gh
                    .get_pull_request(&input.owner, &input.repo, input.pr_number)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("get_pull_request(external_ci)", err)
                    })?;
                if !pr.state.eq_ignore_ascii_case("open") {
                    return Ok(InspectExternalCiOutput {
                        evaluation: ExternalCiEvaluation::NoExternalChecks,
                        pr_closed: true,
                        observed_head_sha: Some(pr.head_sha),
                    });
                }
                if !pr.head_sha.is_empty() && pr.head_sha != input.head_sha {
                    return Ok(InspectExternalCiOutput {
                        evaluation: ExternalCiEvaluation::NoExternalChecks,
                        pr_closed: false,
                        observed_head_sha: Some(pr.head_sha),
                    });
                }
                gh.list_external_ci_checks_for_ref(&input.owner, &input.repo, &input.head_sha)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("list_external_ci_checks_for_ref", err)
                    })?
            };

            let evaluation = evaluate_external_ci(&checks);

            if input.update_pinned_status {
                let short_sha = &input.head_sha[..input.head_sha.len().min(12)];
                let status_line = match &evaluation {
                    ExternalCiEvaluation::Pending {
                        pending_checks,
                        passed_count,
                    } => {
                        let shown: Vec<&str> =
                            pending_checks.iter().take(6).map(String::as_str).collect();
                        let extra = pending_checks.len().saturating_sub(shown.len());
                        let extra_suffix = if extra > 0 {
                            format!(" (+{extra} more)")
                        } else {
                            String::new()
                        };
                        Some(format!(
                            "Waiting for external CI checks on `{short_sha}` before marking ready ({passed_count} passed; pending: `{}`{extra_suffix})",
                            shown.join("`, `")
                        ))
                    }
                    ExternalCiEvaluation::Failed { failed_checks, .. } => {
                        let names: Vec<&str> = failed_checks
                            .iter()
                            .take(6)
                            .map(|f| f.name.as_str())
                            .collect();
                        Some(format!(
                            "External CI failed on `{short_sha}` (`{}`) — holding Draft and routing to automated rework",
                            names.join("`, `")
                        ))
                    }
                    ExternalCiEvaluation::CancelledOrBlocked {
                        cancelled_checks, ..
                    } => {
                        let names: Vec<&str> = cancelled_checks
                            .iter()
                            .take(6)
                            .map(String::as_str)
                            .collect();
                        Some(format!(
                            "External CI cancelled/blocked on `{short_sha}` (`{}`) — holding Draft until checks are re-run green (`@{}`)",
                            names.join("`, `"),
                            input.operator_login
                        ))
                    }
                    ExternalCiEvaluation::NoExternalChecks
                    | ExternalCiEvaluation::AllGreen { .. } => None,
                };
                if let Some(status_line) = status_line {
                    let comment_target = input.issue_number.unwrap_or(input.pr_number);
                    let pinned_body = format!(
                        "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Brakes**: All 3 TSF brakes passed on `{short_sha}`\n- **External CI**: {status_line}",
                        input.workitem_id, input.pr_number
                    );
                    let _ = self
                        .review_upsert_pinned_status(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            &input.workitem_id,
                            &pinned_body,
                        )
                        .await;
                }
            }

            Ok(InspectExternalCiOutput {
                evaluation,
                pr_closed: false,
                observed_head_sha: Some(input.head_sha),
            })
        })
    }
}

fn inspect_mirror_diff(
    mirror_dir: &Path,
    base_sha: &str,
    head_sha: &str,
) -> (Vec<String>, Option<String>) {
    if base_sha.is_empty() || head_sha.is_empty() || !mirror_dir.exists() {
        return (Vec::new(), None);
    }
    let range = format!("{base_sha}...{head_sha}");
    let names_out = Command::new("git")
        .arg(format!("--git-dir={}", mirror_dir.display()))
        .args(["diff", "--name-only", &range])
        .output();

    let changed_paths: Vec<String> = match names_out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(ToString::to_string)
            .collect(),
        _ => Vec::new(),
    };

    let touches_tsf_toml = changed_paths
        .iter()
        .any(|p| p == ".tsf.toml" || p.ends_with("/.tsf.toml"));
    let tsf_toml_diff = if touches_tsf_toml {
        Command::new("git")
            .arg(format!("--git-dir={}", mirror_dir.display()))
            .args(["diff", &range, "--", ".tsf.toml"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .filter(|d| !d.trim().is_empty())
    } else {
        None
    };

    (changed_paths, tsf_toml_diff)
}
