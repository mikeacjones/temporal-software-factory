//! Live `FetchReworkContext` Orchestrator activity assembling strictly the single active
//! failure packet (failing `tsf/check` log, blocking cold review findings, coalesced human
//! `changes_requested` review + inline diff hunks, operator `/tsf rework` directive, or
//! pre-merge base branch conflict) plus `<= 3` prior-attempt rollups and `<= 8 KiB`
//! `<project>/discoveries` (`#33`, Spec §1.5, §2.1 #4, ADR-0009).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::git_host::GitHost;
use tsf_adapters::git_mirror::{BareMirrorStore, git_commit_exists};
use tsf_adapters::github::{GitHubAppClient, HumanSurface};
use tsf_adapters::ledger::{RunListFilter, RunsLedger};
use tsf_adapters::runner::decode_zstd_bytes;
use tsf_adapters::ticket_tracker::TicketTracker;
use tsf_adapters::time::current_unix_ms;
use tsf_policy::identity::{GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId};
use tsf_policy::implement::{
    MAX_DISCOVERIES_COUNT, PromptCommentInput, PromptDiscoveryInput, is_bot_status_comment,
};
use tsf_policy::mcp::RunProposal;
use tsf_policy::rework::{
    AccumulatedInvariantEntry, ActiveFailurePacket, CoalescedReviewComment,
    MAX_ACCUMULATED_INVARIANTS, MAX_PRIOR_ATTEMPT_ROLLUPS, PriorAttemptRollup, ReworkMode,
    ReworkOrigin, ReworkPromptInput, StructuralDriftTelemetry, build_rework_prompt_packet,
    compute_structural_drift, count_type_definitions, detect_subsystem_thrash,
    extract_invariants_from_proposal,
};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    BrokerContextItemDto, BrokerContextSnapshot, FetchReworkContextInput, FetchReworkContextOutput,
    ReworkTriggerSpec,
};

use crate::github_error_to_activity_error;
use crate::implement::{
    git_host_error_to_activity_error, resolve_project_provider_bindings,
    ticket_tracker_error_to_activity_error,
};
use crate::runner_common::{
    MirrorRunSyncParams, resolve_pr_head_refspecs, resolve_workitem_repo_git_host,
    sync_bare_mirror_for_run_with_host,
};

const MAX_REWORK_CHECK_LOG_BYTES: usize = 64 * 1024;

/// Injectable execution seam for `OrchestratorActivities::fetch_rework_context`.
pub trait ReworkContextFetcher: Send + Sync {
    fn fetch_rework_context<'a>(
        &'a self,
        input: FetchReworkContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchReworkContextOutput, ActivityError>> + Send + 'a>>;
}

/// Production `FetchReworkContext` executor enforcing `Rework`'s bounded read grants (`#33` AC 1, `P4H` P1-7).
pub struct LiveReworkContextFetcher {
    state_dir: PathBuf,
    ledger: Arc<Mutex<RunsLedger>>,
    github: Option<Arc<dyn HumanSurface>>,
    github_app_client: Option<Arc<GitHubAppClient>>,
    git_remote_base_url: Option<String>,
    git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
    ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
}

impl LiveReworkContextFetcher {
    pub fn new(
        state_dir: PathBuf,
        ledger: Arc<Mutex<RunsLedger>>,
        github: Arc<dyn HumanSurface>,
    ) -> Self {
        Self {
            state_dir,
            ledger,
            github: Some(github),
            github_app_client: None,
            git_remote_base_url: None,
            git_hosts: BTreeMap::new(),
            ticket_trackers: BTreeMap::new(),
        }
    }

    /// Multi-provider [`LiveReworkContextFetcher`] supporting GitHub, Forgejo, and hybrid
    /// Projects independently (`P4H` P1-7, ADR-0020).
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
}

impl ReworkContextFetcher for LiveReworkContextFetcher {
    fn fetch_rework_context<'a>(
        &'a self,
        input: FetchReworkContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchReworkContextOutput, ActivityError>> + Send + 'a>>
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
            // P1-4 (Round 10) & P1-3 (Round 11): Resolve the reworked repository's OWN GitHostId
            // preferring provider-qualified `workitem/v2/pr/<git_host>/...` and failing closed on
            // same-slug ambiguity!
            let target_git_host = resolve_workitem_repo_git_host(
                &self.state_dir,
                &input.workitem_id,
                &input.project_id,
                &input.owner,
                &input.repo,
            )
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e)))
            })?;

            let (
                pr_number,
                pr_title,
                pr_draft,
                pr_head_ref,
                pr_head_sha,
                pr_base_ref,
                pr_base_sha,
                pr_mergeable,
            ) = if target_git_host != GitHostId::github() {
                    let host = self.git_hosts.get(&target_git_host).ok_or_else(|| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!(
                                "git host '{}' not configured for FetchReworkContext on project '{}'",
                                target_git_host, input.project_id
                            ),
                        )))
                    })?;
                    let repo_slug = format!("{}/{}", input.owner, input.repo);
                    let pr_ref = PullRequestRef {
                        repository: RepositoryRef {
                            git_host: target_git_host.clone(),
                            repository: repo_slug.clone(),
                            web_url: Some(host.repository_web_url(&repo_slug)),
                        },
                        pull_request_id: input.pr_number.to_string(),
                        display_key: format!("#{}", input.pr_number),
                        web_url: Some(
                            host.pull_request_web_url(&repo_slug, &input.pr_number.to_string()),
                        ),
                    };
                    let snap = host.get_pull_request(&pr_ref).await.map_err(|err| {
                        git_host_error_to_activity_error("get_pull_request(rework)", err)
                    })?;
                    (
                        input.pr_number,
                        snap.title,
                        snap.is_draft,
                        snap.head_branch,
                        snap.head_sha,
                        snap.base_branch,
                        snap.base_sha,
                        snap.mergeable,
                    )
                } else {
                    let gh = self.github.as_ref().ok_or_else(|| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            "GitHub client not configured for FetchReworkContext",
                        )))
                    })?;
                    let pr = gh
                        .get_pull_request(&input.owner, &input.repo, input.pr_number)
                        .await
                        .map_err(|err| github_error_to_activity_error("get_pull_request", err))?;
                    (
                        pr.number,
                        pr.title,
                        pr.draft,
                        pr.head_ref,
                        pr.head_sha,
                        pr.base_ref,
                        pr.base_sha,
                        pr.mergeable,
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
                .unwrap_or_else(|| pr_base_sha.clone());
            let head_branch = if !pr_head_ref.is_empty() {
                pr_head_ref
            } else {
                input.branch_name_hint.clone().unwrap_or_default()
            };
            let base_branch = if !pr_base_ref.is_empty() {
                pr_base_ref
            } else {
                "main".into()
            };
            let is_conflict_rework =
                matches!(input.trigger, ReworkTriggerSpec::BaseMergeConflict { .. })
                    || pr_mergeable == Some(false);

            // 1. Sync provider-qualified bare mirror so `base_sha`, `head_sha`, and the live
            //    `refs/heads/<base_branch>` tip are up-to-date. GitHub's `pulls.get` API caches
            //    a stale `pr.base.sha` on conflicting PRs even after `<base_branch>` advances, so
            //    always force a mirror sync when a base-branch conflict is reported or triggered
            //    and fetch `<base_branch>` explicitly.
            let mirrors = BareMirrorStore::in_state_dir(&self.state_dir);
            let mirror_dir = mirrors
                .repo_mirror_path_for_host(&target_git_host, &input.owner, &input.repo)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("invalid repository identifier: {e}"),
                    )))
                })?;
            let needs_sync = should_sync_rework_mirror(
                &mirror_dir,
                &base_branch,
                &head_sha,
                &base_sha,
                &pr_base_sha,
                is_conflict_rework,
            );
            if needs_sync
                && (self.github_app_client.is_some()
                    || self.git_remote_base_url.is_some()
                    || target_git_host != GitHostId::github())
            {
                let mut extra = resolve_pr_head_refspecs(
                    &input.owner,
                    &input.repo,
                    pr_number,
                    Some(head_sha.clone()),
                    self.git_remote_base_url.as_deref(),
                );
                if !head_branch.is_empty() {
                    extra.push(format!(
                        "+refs/heads/{head_branch}:refs/heads/{head_branch}"
                    ));
                }
                if !base_branch.is_empty() {
                    extra.push(format!(
                        "+refs/heads/{base_branch}:refs/heads/{base_branch}"
                    ));
                    extra.push(format!(
                        "+refs/heads/{base_branch}:refs/remotes/origin/{base_branch}"
                    ));
                }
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
                    Some(&target_git_host),
                )
                .await;
            }
            // Resolve live `<base_branch>` tip AFTER syncing the bare mirror so stale
            // `pr.base.sha` values from GitHub's PR API do not hide conflicts or report an
            // outdated base SHA in conflict failure packets.
            let live_base_sha =
                resolve_live_base_sha(&mirror_dir, &base_branch, &pr_base_sha, &base_sha);

            // 2. Load `<= 8 KiB` active `<project>/discoveries`, `<= 3` prior-attempt rollups,
            //    accumulated Stage-2 invariants from persisted `proposal.json` artifacts (ADR-0027),
            //    and hydrate `check.log.zst` for `HostMcpBroker::get_check_log`.
            let now_ms = current_unix_ms();
            let (
                discoveries,
                prior_attempts,
                accumulated_invariants,
                prior_structural_pivots,
                prior_step_back_notes,
                mut check_logs,
            ) = {
                let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                let disc_rows = guard
                    .list_active_discoveries(&input.project_id, now_ms, MAX_DISCOVERIES_COUNT)
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("list_active_discoveries failed: {e}"),
                        )))
                    })?;
                let discoveries: Vec<PromptDiscoveryInput> = disc_rows
                    .into_iter()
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
                    .collect();

                let recent_runs = guard
                    .list_runs(&RunListFilter {
                        project_id: Some(input.project_id.clone()),
                        workitem_id: Some(input.workitem_id.clone()),
                        limit: Some(40),
                        ..Default::default()
                    })
                    .unwrap_or_default();

                let mut rollups = Vec::new();
                let mut invariants: Vec<AccumulatedInvariantEntry> = Vec::new();
                let mut seen_invariant_keys: BTreeSet<(String, String)> = BTreeSet::new();
                let mut prior_pivots = 0u32;
                let mut step_back_notes: Vec<String> = Vec::new();
                let mut logs = BTreeMap::new();
                for r in &recent_runs {
                    let epoch_u32 = u32::try_from(r.epoch_id.max(1)).unwrap_or(1);
                    let mut extracted_summary: Option<String> = None;

                    if r.task == "design_step_back"
                        && let Some(RunProposal::DesignStepBackVerdict(verdict)) =
                            read_run_proposal_json(&self.state_dir, &r.run_ulid)
                    {
                        if verdict.action == tsf_policy::rework::DesignStepBackAction::StructuralPivot
                        {
                            prior_pivots = prior_pivots.saturating_add(1);
                        }
                        let sha_short = r
                            .head_sha
                            .as_deref()
                            .map(|s| &s[..s.len().min(8)])
                            .unwrap_or("unknown");
                        let rationale_preview: String =
                            verdict.rationale.trim().chars().take(200).collect();
                        step_back_notes.push(format!(
                            "[epoch {epoch_u32} | `{sha_short}`] `{}` (rip_outs={}): {rationale_preview}",
                            verdict.action.as_str(),
                            verdict.rip_out_targets.len()
                        ));
                    }

                    if matches!(
                        r.task.as_str(),
                        "adversarial_verify" | "automated_review"
                    ) && let Some(prop) = read_run_proposal_json(&self.state_dir, &r.run_ulid)
                    {
                        let entries = extract_invariants_from_proposal(
                            &r.run_ulid,
                            epoch_u32,
                            r.head_sha.as_deref(),
                            &prop,
                        );
                        if let Some(first) = entries.first() {
                            extracted_summary =
                                Some(format!("{}: {}", first.title, first.invariant));
                        }
                        for entry in entries {
                            if invariants.len() >= MAX_ACCUMULATED_INVARIANTS {
                                break;
                            }
                            let dedup_key = (
                                entry.source.clone(),
                                entry.title.to_ascii_lowercase(),
                            );
                            if seen_invariant_keys.insert(dedup_key) {
                                invariants.push(entry);
                            }
                        }
                    }

                    if rollups.len() < MAX_PRIOR_ATTEMPT_ROLLUPS {
                        let summary = extracted_summary.unwrap_or_else(|| {
                            format!(
                                "task={} epoch={} fault={} head={}",
                                r.task,
                                r.epoch_id,
                                r.fault_code.as_deref().unwrap_or("none"),
                                r.head_sha.as_deref().unwrap_or("none")
                            )
                        });
                        rollups.push(PriorAttemptRollup {
                            run_ulid: r.run_ulid.clone(),
                            task: r.task.clone(),
                            epoch_id: epoch_u32,
                            fault_code: r.fault_code.clone(),
                            head_sha: r.head_sha.clone(),
                            summary,
                        });
                    }
                    if r.task == "check"
                        && logs.len() < 4
                        && let Some(decoded) = read_check_log_zst(&self.state_dir, &r.run_ulid)
                    {
                        logs.insert(format!("check-{}", r.run_ulid), decoded.clone());
                        let short = &r.run_ulid[..r.run_ulid.len().min(12)];
                        logs.insert(format!("check-{short}"), decoded);
                    }
                }
                (
                    discoveries,
                    rollups,
                    invariants,
                    prior_pivots,
                    step_back_notes,
                    logs,
                )
            };

            // 3. Build STRICTLY the single active failure packet + active PR thread items.
            let mut broker_pr_threads = Vec::new();
            let active_failure = match input.trigger {
                ReworkTriggerSpec::CheckFailed {
                    check_run_id,
                    failing_step,
                    exit_code,
                    excerpt,
                } => {
                    if let Some(ulid) = check_run_id.strip_prefix("check-")
                        && let Some(decoded) = read_check_log_zst(&self.state_dir, ulid)
                    {
                        check_logs.insert(check_run_id.clone(), decoded);
                    } else if !check_logs.contains_key(&check_run_id) && !excerpt.is_empty() {
                        check_logs.insert(check_run_id.clone(), excerpt.clone());
                    }
                    ActiveFailurePacket::CheckFailed {
                        check_run_id,
                        failing_step,
                        exit_code,
                        excerpt,
                    }
                }

                ReworkTriggerSpec::AutomatedReviewBlocking { findings } => {
                    for (idx, f) in findings.iter().enumerate() {
                        broker_pr_threads.push(BrokerContextItemDto {
                            id: format!("finding-{}", idx + 1),
                            summary: format!(
                                "{}:{}-{}: {}",
                                f.path, f.start_line, f.end_line, f.message
                            ),
                            unresolved: true,
                        });
                    }
                    ActiveFailurePacket::AutomatedReviewBlocking { findings }
                }

                ReworkTriggerSpec::AdversarialFailed {
                    stage,
                    summary,
                    failure_reasons,
                    excerpt,
                    concurrent_review_findings,
                } => {
                    for (idx, f) in concurrent_review_findings.iter().enumerate() {
                        broker_pr_threads.push(BrokerContextItemDto {
                            id: format!("finding-{}", idx + 1),
                            summary: format!(
                                "{}:{}-{}: {}",
                                f.path, f.start_line, f.end_line, f.message
                            ),
                            unresolved: true,
                        });
                    }
                    ActiveFailurePacket::AdversarialFailed {
                        stage,
                        summary,
                        failure_reasons,
                        excerpt,
                        concurrent_review_findings,
                    }
                }

                ReworkTriggerSpec::HumanChangesRequested {
                    review_id,
                    reviewer,
                    summary_body_hint,
                } => {
                    let (resolved_reviewer, summary_body) = if review_id > 0
                        && target_git_host == GitHostId::github()
                        && let Some(gh) = &self.github
                    {
                        match gh
                            .get_pull_request_review(
                                &input.owner,
                                &input.repo,
                                pr_number,
                                review_id,
                            )
                            .await
                        {
                            Ok(rev) => (
                                if rev.author_login.is_empty() {
                                    reviewer.clone()
                                } else {
                                    rev.author_login
                                },
                                if rev.body.is_empty() {
                                    summary_body_hint.unwrap_or_default()
                                } else {
                                    rev.body
                                },
                            ),
                            Err(_) => (reviewer.clone(), summary_body_hint.unwrap_or_default()),
                        }
                    } else {
                        (reviewer.clone(), summary_body_hint.unwrap_or_default())
                    };

                    let raw_inline = if review_id > 0
                        && target_git_host == GitHostId::github()
                        && let Some(gh) = &self.github
                    {
                        gh.list_pull_request_review_comments(
                            &input.owner,
                            &input.repo,
                            pr_number,
                            review_id,
                        )
                        .await
                        .unwrap_or_default()
                    } else {
                        Vec::new()
                    };

                    let mut inline_comments = Vec::with_capacity(raw_inline.len());
                    for c in raw_inline {
                        let author = if c.author_login.is_empty() {
                            resolved_reviewer.clone()
                        } else {
                            c.author_login
                        };
                        broker_pr_threads.push(BrokerContextItemDto {
                            id: c.id.to_string(),
                            summary: format!("@{author} on {}:{:?}: {}", c.path, c.line, c.body),
                            unresolved: true,
                        });
                        inline_comments.push(CoalescedReviewComment {
                            comment_id: c.id,
                            path: c.path,
                            line: c.line,
                            diff_hunk: c.diff_hunk,
                            body: c.body,
                            author,
                        });
                    }

                    ActiveFailurePacket::HumanChangesRequested {
                        review_id,
                        reviewer: resolved_reviewer,
                        summary_body,
                        inline_comments,
                    }
                }

                ReworkTriggerSpec::OperatorSlashRework {
                    instructions,
                    active_blocking_findings,
                } => {
                    for (idx, f) in active_blocking_findings.iter().enumerate() {
                        broker_pr_threads.push(BrokerContextItemDto {
                            id: format!("finding-{}", idx + 1),
                            summary: format!(
                                "{}:{}-{}: {}",
                                f.path, f.start_line, f.end_line, f.message
                            ),
                            unresolved: true,
                        });
                    }
                    ActiveFailurePacket::OperatorSlashRework {
                        instructions,
                        active_blocking_findings,
                    }
                }

                ReworkTriggerSpec::BaseMergeConflict { rebase_allowed } => {
                    let conflicted_files =
                        detect_conflicted_files(&mirror_dir, &live_base_sha, &head_sha);
                    ActiveFailurePacket::BaseMergeConflict {
                        base_branch: base_branch.clone(),
                        base_sha: live_base_sha.clone(),
                        head_branch: head_branch.clone(),
                        head_sha: head_sha.clone(),
                        conflicted_files,
                        rebase_allowed,
                    }
                }

                ReworkTriggerSpec::ExternalCiFailed {
                    head_sha: failed_sha,
                    failed_checks,
                } => ActiveFailurePacket::ExternalCiFailed {
                    head_sha: if failed_sha.is_empty() {
                        head_sha.clone()
                    } else {
                        failed_sha
                    },
                    failed_checks,
                },
            };

            // 4. Fetch originating ticket spec + human comments (bot status stripped) for Delivery Work items.
            let (origin, broker_issue_comments) = match (input.kind, input.issue_number) {
                (WorkItemKind::Delivery | WorkItemKind::Planning, Some(issue_num)) => {
                    let (issue_title, issue_body, prompt_comments) =
                        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
                            let ticket_ref = TicketRef {
                                tracker: bindings.tracker_id.clone(),
                                ticket_id: format!("{}#{issue_num}", bindings.tracker_repo_slug),
                                display_key: format!("#{issue_num}"),
                                web_url: None,
                            };
                            let snap = tracker.read(&ticket_ref).await.map_err(|err| {
                                ticket_tracker_error_to_activity_error("read(rework)", err)
                            })?;
                            let comments: Vec<PromptCommentInput> = snap
                                .comments
                                .into_iter()
                                .map(|c| PromptCommentInput {
                                    id: c.comment_id.parse::<u64>().unwrap_or(0),
                                    author: c.author,
                                    is_bot: c.is_bot,
                                    body: c.body,
                                })
                                .collect();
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
                            let comments: Vec<PromptCommentInput> = gh_comments
                                .into_iter()
                                .map(|c| PromptCommentInput {
                                    id: c.id,
                                    author: c.author,
                                    is_bot: c.is_bot,
                                    body: c.body,
                                })
                                .collect();
                            (issue.title, issue.body, comments)
                        } else {
                            return Err(ActivityError::Application(Box::new(
                                ApplicationFailure::non_retryable(format!(
                                    "ticket tracker '{}' is not configured for FetchReworkContext on project '{}'",
                                    bindings.tracker_id, input.project_id
                                )),
                            )));
                        };

                    let broker_comments: Vec<BrokerContextItemDto> = prompt_comments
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

                    (
                        ReworkOrigin::Delivery {
                            issue_number: issue_num,
                            issue_title,
                            issue_body,
                            comments: prompt_comments,
                        },
                        broker_comments,
                    )
                }
                _ => (
                    ReworkOrigin::StandalonePr {
                        pr_number,
                        pr_title: pr_title.clone(),
                    },
                    Vec::new(),
                ),
            };

            let is_explicit_conflict = matches!(
                active_failure,
                ActiveFailurePacket::BaseMergeConflict { .. }
            );
            let mut structural_drift =
                compute_git_structural_drift(&mirror_dir, &base_sha, &head_sha);
            if let Some(ref mut d) = structural_drift {
                d.prior_structural_pivots = prior_structural_pivots;
                d.prior_step_back_notes = prior_step_back_notes;
            } else if prior_structural_pivots > 0 || !prior_step_back_notes.is_empty() {
                structural_drift = Some(StructuralDriftTelemetry {
                    prior_structural_pivots,
                    prior_step_back_notes,
                    ..Default::default()
                });
            }
            let thrash_detected = detect_subsystem_thrash(&accumulated_invariants).is_some()
                || structural_drift.as_ref().is_some_and(|d| d.drift_warning);
            let effective_rework_mode = match input.rework_mode {
                ReworkMode::FinalArbiter => ReworkMode::FinalArbiter,
                ReworkMode::ArchitecturalEscalation => ReworkMode::ArchitecturalEscalation,
                ReworkMode::Incremental => {
                    if input.max_attempts_in_epoch > 0
                        && input.attempt_in_epoch >= input.max_attempts_in_epoch
                    {
                        ReworkMode::FinalArbiter
                    } else if thrash_detected {
                        ReworkMode::ArchitecturalEscalation
                    } else {
                        ReworkMode::Incremental
                    }
                }
            };
            let mut packet = build_rework_prompt_packet(&ReworkPromptInput {
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                pr_number,
                head_branch: head_branch.clone(),
                head_sha: head_sha.clone(),
                base_branch: base_branch.clone(),
                base_sha: base_sha.clone(),
                epoch_id: input.epoch_id,
                attempt_in_epoch: input.attempt_in_epoch,
                max_attempts_in_epoch: input.max_attempts_in_epoch,
                origin,
                active_failure,
                rework_mode: effective_rework_mode,
                accumulated_invariants,
                structural_drift: structural_drift.clone(),
                prior_attempts,
                discoveries,
            });
            if !is_explicit_conflict {
                let incidental_conflicts =
                    detect_conflicted_files(&mirror_dir, &live_base_sha, &head_sha);
                if !incidental_conflicts.is_empty() || pr_mergeable == Some(false) {
                    append_incidental_merge_conflict_notice(
                        &mut packet.markdown,
                        &base_branch,
                        &live_base_sha,
                        &incidental_conflicts,
                    );
                }
            }

            let mut broker_commits = Vec::new();
            if !head_sha.is_empty() {
                broker_commits.push(BrokerContextItemDto {
                    id: head_sha.clone(),
                    summary: format!(
                        "PR #{} branch '{head_branch}' on base '{base_sha}'",
                        pr_number
                    ),
                    unresolved: false,
                });
            }

            Ok(FetchReworkContextOutput {
                pr_number,
                issue_number: input.issue_number,
                pr_title,
                pr_is_draft: pr_draft,
                head_branch,
                head_sha,
                base_branch,
                base_sha,
                issue_body_sha256: packet.issue_body_sha256,
                prompt_packet_md: packet.markdown,
                included_prior_attempts: packet.included_prior_attempts,
                included_discoveries: packet.included_discoveries,
                broker_context: BrokerContextSnapshot {
                    issue_comments: broker_issue_comments,
                    pr_threads: broker_pr_threads,
                    commits: broker_commits,
                    pr_prose: Vec::new(),
                    check_logs,
                    ..Default::default()
                },
                contract_sha256: packet.contract_sha256,
                verification_contract: packet.verification_contract,
                thrash_detected: thrash_detected || packet.thrash_detected,
                included_invariants: packet.included_invariants,
                structural_drift,
            })
        })
    }
}

/// Compute git-derived structural drift telemetry comparing the branch's initial `Implement`
/// commit against `head_sha` across all rework commits in `mirror_dir` (0 LLM tokens, ADR-0029).
fn compute_git_structural_drift(
    mirror_dir: &Path,
    base_sha: &str,
    head_sha: &str,
) -> Option<StructuralDriftTelemetry> {
    if !mirror_dir.exists() || base_sha.trim().is_empty() || head_sha.trim().is_empty() {
        return None;
    }
    let rev_range = format!("{base_sha}..{head_sha}");
    let rev_out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_dir)
        .args(["rev-list", "--reverse", &rev_range])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .ok()?;
    if !rev_out.status.success() {
        return None;
    }
    let commits: Vec<String> = String::from_utf8_lossy(&rev_out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(ToString::to_string)
        .collect();
    if commits.len() < 2 {
        return None;
    }
    let initial_sha = &commits[0];

    let diff_out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_dir)
        .args(["diff", "--name-only", base_sha, head_sha])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .ok()?;
    if !diff_out.status.success() {
        return None;
    }
    let changed_paths: Vec<String> = String::from_utf8_lossy(&diff_out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .take(30)
        .map(ToString::to_string)
        .collect();
    if changed_paths.is_empty() {
        return None;
    }

    let read_metrics = |sha: &str, path: &str| -> (u32, u32) {
        let spec = format!("{sha}:{path}");
        let Ok(out) = Command::new("git")
            .arg("--git-dir")
            .arg(mirror_dir)
            .args(["show", &spec])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
        else {
            return (0, 0);
        };
        if !out.status.success() || out.stdout.len() > 2 * 1024 * 1024 {
            return (0, 0);
        }
        let Ok(text) = std::str::from_utf8(&out.stdout) else {
            return (0, 0);
        };
        let lines = u32::try_from(text.lines().count()).unwrap_or(u32::MAX);
        let types = count_type_definitions(text);
        (lines, types)
    };

    let mut initial_files = BTreeMap::new();
    let mut current_files = BTreeMap::new();
    for path in &changed_paths {
        let init = read_metrics(initial_sha, path);
        let curr = read_metrics(head_sha, path);
        if init.0 > 0 || curr.0 > 0 {
            initial_files.insert(path.clone(), init);
            current_files.insert(path.clone(), curr);
        }
    }

    let rework_range = format!("{initial_sha}..{head_sha}");
    let mut rework_churn: BTreeMap<String, u32> = BTreeMap::new();
    if let Ok(numstat_out) = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_dir)
        .args(["log", "--numstat", "--format=", &rework_range])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        && numstat_out.status.success()
    {
        for line in String::from_utf8_lossy(&numstat_out.stdout).lines() {
            let mut cols = line.split('\t');
            let Some(add_s) = cols.next() else { continue };
            let Some(del_s) = cols.next() else { continue };
            let Some(path) = cols.next() else { continue };
            let add = add_s.trim().parse::<u32>().unwrap_or(0);
            let del = del_s.trim().parse::<u32>().unwrap_or(0);
            let entry = rework_churn.entry(path.trim().to_string()).or_insert(0);
            *entry = entry.saturating_add(add.saturating_add(del));
        }
    }

    Some(compute_structural_drift(
        u32::try_from(commits.len()).unwrap_or(u32::MAX),
        &initial_files,
        &current_files,
        &rework_churn,
    ))
}

fn read_run_proposal_json(state_dir: &Path, run_ulid: &str) -> Option<RunProposal> {
    let path = state_dir.join("runs").join(run_ulid).join("proposal.json");
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<RunProposal>(&raw).ok()
}

fn read_check_log_zst(state_dir: &Path, run_ulid: &str) -> Option<String> {
    let path = state_dir.join("runs").join(run_ulid).join("check.log.zst");
    let compressed = std::fs::read(path).ok()?;
    let raw = decode_zstd_bytes(&compressed).ok()?;
    let slice = if raw.len() > MAX_REWORK_CHECK_LOG_BYTES {
        &raw[raw.len() - MAX_REWORK_CHECK_LOG_BYTES..]
    } else {
        &raw[..]
    };
    Some(String::from_utf8_lossy(slice).into_owned())
}

fn detect_conflicted_files(mirror_dir: &Path, base_sha: &str, head_sha: &str) -> Vec<String> {
    if !mirror_dir.exists() || base_sha.is_empty() || head_sha.is_empty() {
        return Vec::new();
    }
    let Ok(out) = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_dir)
        .args([
            "merge-tree",
            "--write-tree",
            "--name-only",
            base_sha,
            head_sha,
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
    else {
        return Vec::new();
    };
    if out.status.success() {
        return Vec::new();
    }
    // `git merge-tree --write-tree --name-only` outputs tree OID on line 1, followed by conflicted paths,
    // followed by a blank line and informational messages.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut files = BTreeSet::new();
    for (idx, line) in stdout.lines().enumerate() {
        if idx == 0 {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        files.insert(trimmed.to_string());
    }
    files.into_iter().collect()
}

fn should_sync_rework_mirror(
    mirror_dir: &Path,
    base_branch: &str,
    head_sha: &str,
    base_sha: &str,
    pr_base_sha: &str,
    is_conflict_rework: bool,
) -> bool {
    let mirror_base_ref_stale = !pr_base_sha.is_empty()
        && !base_branch.is_empty()
        && mirror_ref_sha(mirror_dir, &format!("refs/heads/{base_branch}")).as_deref()
            != Some(pr_base_sha);
    is_conflict_rework
        || !mirror_dir.exists()
        || (!head_sha.is_empty() && !git_commit_exists(mirror_dir, head_sha))
        || (!base_sha.is_empty() && !git_commit_exists(mirror_dir, base_sha))
        || (!pr_base_sha.is_empty() && !git_commit_exists(mirror_dir, pr_base_sha))
        || mirror_base_ref_stale
}

fn git_is_ancestor(mirror_dir: &Path, ancestor: &str, descendant: &str) -> bool {
    if !mirror_dir.exists() || ancestor.is_empty() || descendant.is_empty() {
        return false;
    }
    Command::new("git")
        .arg("--git-dir")
        .arg(mirror_dir)
        .args(["merge-base", "--is-ancestor", ancestor, descendant])
        .env("GIT_TERMINAL_PROMPT", "0")
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Resolve the live tip of `<base_branch>` after syncing the bare mirror.
///
/// GitHub's `GET /repos/{owner}/{repo}/pulls/{pr}` endpoint frequently returns a stale
/// `pr.base.sha` (pinned to the PR's older merge-base) even after `<base_branch>` has advanced
/// and `pr.mergeable` flips to `false`. Prefer the freshly synced mirror's `refs/heads/<base_branch>`
/// (or `refs/remotes/origin/<base_branch>`) unless the mirror ref is strictly behind `pr_base_sha`
/// (e.g., an offline test mirror that was not synced).
fn resolve_live_base_sha(
    mirror_dir: &Path,
    base_branch: &str,
    pr_base_sha: &str,
    base_sha: &str,
) -> String {
    let mirror_base = (!base_branch.is_empty())
        .then(|| {
            mirror_ref_sha(mirror_dir, &format!("refs/heads/{base_branch}"))
                .or_else(|| mirror_ref_sha(mirror_dir, &format!("refs/remotes/origin/{base_branch}")))
        })
        .flatten();
    if let Some(mirror_sha) = mirror_base {
        if pr_base_sha.is_empty() || mirror_sha == pr_base_sha {
            return mirror_sha;
        }
        if git_is_ancestor(mirror_dir, &mirror_sha, pr_base_sha) {
            return pr_base_sha.to_string();
        }
        return mirror_sha;
    }
    if !pr_base_sha.is_empty() {
        pr_base_sha.to_string()
    } else {
        base_sha.to_string()
    }
}

fn mirror_ref_sha(mirror_dir: &Path, refname: &str) -> Option<String> {
    if !mirror_dir.exists() || refname.is_empty() {
        return None;
    }
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_dir)
        .args(["rev-parse", "--verify", "--quiet", refname])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!sha.is_empty()).then_some(sha)
}

fn append_incidental_merge_conflict_notice(
    markdown: &mut String,
    base_branch: &str,
    live_base_sha: &str,
    conflicted_files: &[String],
) {
    markdown.push_str("\n\n## Incidental Base-Branch Merge Conflict\n\n");
    markdown.push_str(&format!(
        "This PR branch currently has a merge conflict against the live `{base_branch}` tip (`{live_base_sha}`). \
In addition to addressing the active failure above, merge `origin/{base_branch}` (`git merge origin/{base_branch}`) \
and resolve all conflict markers cleanly before committing and calling `submit_proposal`, so this rework pass produces \
a directly mergeable PR without requiring a separate conflict-resolution cycle.\n"
    ));
    if !conflicted_files.is_empty() {
        markdown.push_str("\nConflicted files detected against live base:\n");
        for path in conflicted_files {
            markdown.push_str(&format!("- `{path}`\n"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "TSF Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "TSF Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[test]
    fn detect_conflicted_files_uses_live_base_sha_and_formats_incidental_conflict_notice() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "--initial-branch=main"]);
        fs::write(repo.join("shared.zig"), "const x = 1;\n").unwrap();
        git(&repo, &["add", "shared.zig"]);
        git(&repo, &["commit", "-m", "base"]);
        let stale_base_sha = git(&repo, &["rev-parse", "HEAD"]);

        git(&repo, &["checkout", "-b", "feature"]);
        fs::write(repo.join("shared.zig"), "const x = 2;\n").unwrap();
        git(&repo, &["add", "shared.zig"]);
        git(&repo, &["commit", "-m", "feature edit"]);
        let head_sha = git(&repo, &["rev-parse", "HEAD"]);

        git(&repo, &["checkout", "main"]);
        fs::write(repo.join("shared.zig"), "const x = 3;\n").unwrap();
        git(&repo, &["add", "shared.zig"]);
        git(&repo, &["commit", "-m", "main edit"]);
        let live_base_sha = git(&repo, &["rev-parse", "HEAD"]);

        let git_dir = repo.join(".git");
        assert!(
            detect_conflicted_files(&git_dir, &stale_base_sha, &head_sha).is_empty(),
            "stale ancestor base_sha hides conflict"
        );
        let conflicts = detect_conflicted_files(&git_dir, &live_base_sha, &head_sha);
        assert_eq!(conflicts, vec!["shared.zig".to_string()]);
        assert_eq!(
            mirror_ref_sha(&git_dir, "refs/heads/main").as_deref(),
            Some(live_base_sha.as_str())
        );

        let mut md = "# Rework".to_string();
        append_incidental_merge_conflict_notice(&mut md, "main", &live_base_sha, &conflicts);
        assert!(md.contains("Incidental Base-Branch Merge Conflict"), "{md}");
        assert!(md.contains("git merge origin/main"), "{md}");
        assert!(md.contains("`shared.zig`"), "{md}");
        assert!(md.contains(&live_base_sha), "{md}");
    }

    #[test]
    fn resolve_live_base_sha_prefers_synced_mirror_over_stale_github_pr_base_sha() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "--initial-branch=main"]);
        fs::write(repo.join("memory.zig"), "const a = 1;\n").unwrap();
        git(&repo, &["add", "memory.zig"]);
        git(&repo, &["commit", "-m", "old main"]);
        let stale_pr_base_sha = git(&repo, &["rev-parse", "HEAD"]);

        git(&repo, &["checkout", "-b", "pr-branch"]);
        fs::write(repo.join("memory.zig"), "const a = 2;\n").unwrap();
        git(&repo, &["add", "memory.zig"]);
        git(&repo, &["commit", "-m", "pr edit"]);
        let head_sha = git(&repo, &["rev-parse", "HEAD"]);

        git(&repo, &["checkout", "main"]);
        fs::write(repo.join("memory.zig"), "const a = 3;\n").unwrap();
        git(&repo, &["add", "memory.zig"]);
        git(&repo, &["commit", "-m", "new main"]);
        let actual_main_tip = git(&repo, &["rev-parse", "HEAD"]);

        let git_dir = repo.join(".git");

        // When GitHub reports a stale `pr.base.sha` (`stale_pr_base_sha`) alongside
        // `mergeable == false`, `resolve_live_base_sha` must pick the live mirror tip
        // (`actual_main_tip`), enabling `detect_conflicted_files` to surface `memory.zig`.
        let resolved = resolve_live_base_sha(&git_dir, "main", &stale_pr_base_sha, &stale_pr_base_sha);
        assert_eq!(resolved, actual_main_tip);
        assert_eq!(
            detect_conflicted_files(&git_dir, &resolved, &head_sha),
            vec!["memory.zig".to_string()]
        );

        // Even if the mirror's `refs/heads/main` still matched `stale_pr_base_sha`, an
        // explicit/reported conflict (`is_conflict_rework == true`) must force a mirror sync.
        git(&repo, &["update-ref", "refs/heads/main", &stale_pr_base_sha]);
        assert!(
            !should_sync_rework_mirror(
                &git_dir,
                "main",
                &head_sha,
                &stale_pr_base_sha,
                &stale_pr_base_sha,
                false
            ),
            "non-conflict rework skips redundant sync when all refs match"
        );
        assert!(
            should_sync_rework_mirror(
                &git_dir,
                "main",
                &head_sha,
                &stale_pr_base_sha,
                &stale_pr_base_sha,
                true
            ),
            "conflict rework must force mirror sync even when stale pr.base.sha matches mirror ref"
        );

        // If an offline mirror's ref is strictly behind `pr_base_sha`, prefer newer `pr_base_sha`.
        assert_eq!(
            resolve_live_base_sha(&git_dir, "main", &actual_main_tip, &stale_pr_base_sha),
            actual_main_tip
        );
    }

    #[test]
    fn read_run_proposal_json_extracts_stage2_invariants_from_disk() {
        let tmp = TempDir::new().unwrap();
        let run_dir = tmp.path().join("runs").join("01MB0TEST1");
        fs::create_dir_all(&run_dir).unwrap();
        fs::write(
            run_dir.join("proposal.json"),
            r#"{
              "kind": "adversarial_probe_result",
              "outcome": "counterexample_found",
              "test_diff": "diff --git a/pkg/temporal/runtime_tests.blood b/pkg/temporal/runtime_tests.blood\n+++ b/pkg/temporal/runtime_tests.blood\n+priv layer CancelJoinProbeApp: App needs { Workflow } {\n",
              "failing_step": "test-vm",
              "failure_excerpt": "deadlock on pre-polled cancel join"
            }"#,
        )
        .unwrap();

        let prop = read_run_proposal_json(tmp.path(), "01MB0TEST1")
            .expect("must parse persisted Stage-2 proposal.json");
        let entries = extract_invariants_from_proposal("01MB0TEST1", 6, Some("cc2c0c8b"), &prop);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].source, "adversarial_probe");
        assert!(entries[0].title.contains("CancelJoinProbeApp"));
        assert!(entries[0].invariant.contains("deadlock on pre-polled cancel join"));
        assert_eq!(entries[0].paths, vec!["pkg/temporal/runtime_tests.blood".to_string()]);
    }
}
