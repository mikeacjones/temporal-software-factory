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
use tsf_adapters::git_mirror::{BareMirrorStore, git_commit_exists};
use tsf_adapters::github::{CreateCheckRunRequest, GitHubAppClient, HumanSurface, OpsFaultReport};
use tsf_adapters::github_review::{InlinePullRequestReviewComment, SubmitPullRequestReviewRequest};
use tsf_adapters::ledger::{EventInsert, RunFtsEntry, RunRecord, RunsLedger};
use tsf_adapters::time::{current_unix_ms, current_utc_rfc3339};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::implement::{
    CLARIFICATION_MARKER_PREFIX, PromptCommentInput, is_bot_status_comment,
};
use tsf_policy::mcp::{JudgementCallAction, ReviewVerdictProposal};
use tsf_policy::review::{
    AUTOMATED_REVIEW_CHECK_NAME, ColdReviewOrigin, ColdReviewPromptInput, OpenReviewThread,
    build_cold_review_prompt_packet, contains_review_run_marker,
    evaluate_review_verdict_conclusion, is_bot_blocking_thread, is_bot_judgement_call_thread,
    render_inline_review_comments, render_pull_request_review_body,
};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ApplyJudgementCallDispositionsInput, ApplyJudgementCallDispositionsOutput,
    BrokerContextItemDto, BrokerContextSnapshot, FetchOpenReviewThreadsInput,
    FetchOpenReviewThreadsOutput, FetchReviewContextInput, FetchReviewContextOutput,
    PublishReviewEffectsInput, PublishReviewEffectsOutput, ReviewEffectKind,
};

use crate::runner_common::{
    CompanionMirrorState, MirrorRunSyncParams, load_companion_working_repos,
    resolve_companion_mirror_state, resolve_pr_head_refspecs, sync_bare_mirror_for_run,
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
}

/// Production `FetchReviewContext` executor enforcing the Rust cold read barrier and highlighting
/// `.tsf.toml` diffs from the host bare mirror (`#32` AC 1).
pub struct LiveReviewContextFetcher {
    state_dir: PathBuf,
    github: Arc<dyn HumanSurface>,
    github_app_client: Option<Arc<GitHubAppClient>>,
    git_remote_base_url: Option<String>,
}

impl LiveReviewContextFetcher {
    pub fn new(state_dir: PathBuf, github: Arc<dyn HumanSurface>) -> Self {
        Self {
            state_dir,
            github,
            github_app_client: None,
            git_remote_base_url: None,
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

impl ReviewContextFetcher for LiveReviewContextFetcher {
    fn fetch_review_context<'a>(
        &'a self,
        input: FetchReviewContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchReviewContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let pr = self
                .github
                .get_pull_request(&input.owner, &input.repo, input.pr_number)
                .await
                .map_err(|err| github_error_to_activity_error("get_pull_request", err))?;

            let head_sha = input
                .head_sha_hint
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| pr.head_sha.clone());
            let base_sha = input
                .base_sha_hint
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| pr.base_sha.clone());

            // Ensure bare mirror has both `base_sha` and `head_sha` when remote sync is available.
            let mirrors = BareMirrorStore::in_state_dir(&self.state_dir);
            let mirror_dir = mirrors
                .repo_mirror_path(&input.owner, &input.repo)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("invalid repository identifier: {e}"),
                    )))
                })?;
            let needs_sync = !mirror_dir.exists()
                || !git_commit_exists(&mirror_dir, &head_sha)
                || !git_commit_exists(&mirror_dir, &base_sha);
            if needs_sync
                && (self.github_app_client.is_some() || self.git_remote_base_url.is_some())
            {
                let extra = resolve_pr_head_refspecs(
                    &input.owner,
                    &input.repo,
                    pr.number,
                    Some(head_sha.clone()),
                    self.git_remote_base_url.as_deref(),
                );
                let _ = sync_bare_mirror_for_run(MirrorRunSyncParams {
                    state_dir: &self.state_dir,
                    github_client: self.github_app_client.as_ref(),
                    git_remote_base_url: self.git_remote_base_url.as_deref(),
                    owner: &input.owner,
                    repo: &input.repo,
                    target_sha: &head_sha,
                    extra_refspecs: &extra,
                })
                .await;
            }

            let (mut changed_paths, tsf_toml_diff) =
                inspect_mirror_diff(&mirror_dir, &base_sha, &head_sha);

            // Include changed file paths across any modified `companion_working` sibling repositories (`#34` AC 3).
            for comp in load_companion_working_repos(
                &self.state_dir,
                &input.project_id,
                &input.owner,
                &input.repo,
            ) {
                if self.github_app_client.is_some() || self.git_remote_base_url.is_some() {
                    let _ = sync_bare_mirror_for_run(MirrorRunSyncParams {
                        state_dir: &self.state_dir,
                        github_client: self.github_app_client.as_ref(),
                        git_remote_base_url: self.git_remote_base_url.as_deref(),
                        owner: &comp.owner,
                        repo: &comp.name,
                        target_sha: "HEAD",
                        extra_refspecs: &["+refs/heads/*:refs/heads/*".into()],
                    })
                    .await;
                }
                if let Ok(CompanionMirrorState {
                    checkout_sha: comp_head,
                    base_sha: comp_base,
                    existing_delivery_tip: Some(_),
                    ..
                }) = resolve_companion_mirror_state(
                    &mirrors,
                    &comp.owner,
                    &comp.name,
                    Some(&pr.head_ref),
                ) && comp_head != comp_base
                    && let Ok(comp_mirror) = mirrors.repo_mirror_path(&comp.owner, &comp.name)
                {
                    let (comp_paths, _) = inspect_mirror_diff(&comp_mirror, &comp_base, &comp_head);
                    for p in comp_paths {
                        changed_paths.push(format!("{}/{p}", comp.name));
                    }
                }
            }

            // Cold barrier: NEVER query RunsLedger discoveries, ci_health, or prior_attempts,
            // NEVER fetch prior PR review threads, and NEVER pass agent-authored PR prose!
            let (origin, broker_issue_comments) = match (input.kind, input.issue_number) {
                (WorkItemKind::Delivery | WorkItemKind::Planning, Some(issue_num)) => {
                    let issue = self
                        .github
                        .get_issue(&input.owner, &input.repo, issue_num)
                        .await
                        .map_err(|err| github_error_to_activity_error("get_issue", err))?;
                    let gh_comments = self
                        .github
                        .list_issue_comments(&input.owner, &input.repo, issue_num)
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("list_issue_comments", err)
                        })?;

                    let human_broker_comments: Vec<BrokerContextItemDto> = gh_comments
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

                    let prompt_comments: Vec<PromptCommentInput> = gh_comments
                        .into_iter()
                        .map(|c| PromptCommentInput {
                            id: c.id,
                            author: c.author,
                            is_bot: c.is_bot,
                            body: c.body,
                        })
                        .collect();

                    (
                        ColdReviewOrigin::Delivery {
                            issue_number: issue_num,
                            issue_title: issue.title,
                            issue_body: issue.body,
                            comments: prompt_comments,
                        },
                        human_broker_comments,
                    )
                }
                _ => (
                    ColdReviewOrigin::StandalonePr {
                        pr_number: pr.number,
                        pr_title: pr.title.clone(),
                        pr_author: pr.author_login.clone(),
                        pr_author_is_bot: pr.author_is_bot,
                        pr_body: pr.body.clone(),
                    },
                    Vec::new(),
                ),
            };

            let packet = build_cold_review_prompt_packet(&ColdReviewPromptInput {
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                pr_number: pr.number,
                base_branch: pr.base_ref.clone(),
                base_sha: base_sha.clone(),
                head_branch: pr.head_ref.clone(),
                head_sha: head_sha.clone(),
                origin,
                changed_paths: changed_paths.clone(),
                tsf_toml_diff,
            });

            let has_tsf_review_label = pr.labels.iter().any(|l| l == "tsf:review");

            Ok(FetchReviewContextOutput {
                pr_number: pr.number,
                pr_node_id: pr.node_id,
                pr_title: pr.title,
                pr_state: pr.state,
                pr_is_draft: pr.draft,
                has_tsf_review_label,
                head_branch: pr.head_ref,
                head_sha,
                base_branch: pr.base_ref,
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
            let raw_threads = self
                .github
                .fetch_pull_request_review_threads(&input.owner, &input.repo, input.pr_number)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("fetch_pull_request_review_threads", err)
                })?;

            let mut judgement_call_threads = Vec::new();
            let mut superseded_blocking_threads = Vec::new();

            for raw in raw_threads {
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
                }
            }

            Ok(FetchOpenReviewThreadsOutput {
                judgement_call_threads,
                superseded_blocking_threads,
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

/// Production retryable `PublishReviewEffects` executor (`#32` AC 2 & AC 3).
pub struct LiveReviewEffectsPublisher {
    cfg: ReviewPublisherConfig,
}

impl LiveReviewEffectsPublisher {
    pub fn new(cfg: ReviewPublisherConfig) -> Self {
        Self { cfg }
    }

    async fn handoff_draft_pr_to_human_reviewer(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
        operator_login: &str,
    ) -> Result<(bool, bool), ActivityError> {
        let pr = self
            .cfg
            .github
            .get_pull_request(owner, repo, pr_number)
            .await
            .map_err(|err| github_error_to_activity_error("get_pull_request", err))?;

        let mut undrafted = false;
        if pr.draft {
            // CRITICAL ORDERING INVARIANT (Spec §2.1 #3, ADR-0009, #32 AC 3):
            // GraphQL `markPullRequestReadyForReview` MUST complete strictly BEFORE
            // REST `POST .../requested_reviewers` so GitHub sends exactly 1 notification!
            self.cfg
                .github
                .mark_pull_request_ready_for_review(owner, repo, &pr.node_id)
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
            self.cfg
                .github
                .request_pull_request_reviewers(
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

        Ok((undrafted, review_requested))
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

        let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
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
                if input.harness == Some(tsf_policy::harness::HarnessKind::Codex) {
                    "medium"
                } else {
                    "high"
                }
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

                    // 2. Publish `tsf/automated-review` GitHub Check Run (`success` iff `blocking.is_empty()`).
                    let check_resp = self
                        .cfg
                        .github
                        .create_check_run(
                            &input.owner,
                            &input.repo,
                            &CreateCheckRunRequest {
                                name: AUTOMATED_REVIEW_CHECK_NAME.into(),
                                head_sha: input.head_sha.clone(),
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
                        .map_err(|err| github_error_to_activity_error("create_check_run", err))?;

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
                        let existing_reviews = self
                            .cfg
                            .github
                            .list_pull_request_reviews(&input.owner, &input.repo, input.pr_number)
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
                            let created_id = self
                                .cfg
                                .github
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
                    }

                    // 4. When all required automated Brakes pass on a Draft Delivery PR in `human_merge` mode,
                    //    execute GraphQL `markPullRequestReadyForReview` strictly BEFORE REST `requested_reviewers`.
                    let (undrafted, review_requested) =
                        if *handoff_to_human_review && blocking_count == 0 {
                            self.handoff_draft_pr_to_human_reviewer(
                                &input.owner,
                                &input.repo,
                                input.pr_number,
                                operator_login,
                            )
                            .await?
                        } else {
                            (false, false)
                        };

                    // 4b. Propagate `tsf/automated-review`, companion-scoped inline comments, and
                    //     undraft-before-request-review across coordinated `companion_working` PRs (`#34` AC 3).
                    let companion_entries = load_companion_working_repos(
                        &self.cfg.state_dir,
                        &input.project_id,
                        &input.owner,
                        &input.repo,
                    );
                    if !companion_entries.is_empty()
                        && let Ok(primary_pr) = self
                            .cfg
                            .github
                            .get_pull_request(&input.owner, &input.repo, input.pr_number)
                            .await
                    {
                        for comp in companion_entries {
                            let Ok(Some(comp_pr)) = self
                                .cfg
                                .github
                                .find_open_pr_for_branch(
                                    &comp.owner,
                                    &comp.name,
                                    &primary_pr.head_ref,
                                )
                                .await
                            else {
                                continue;
                            };
                            if !comp_pr.head_sha.is_empty() {
                                let _ = self
                                    .cfg
                                    .github
                                    .create_check_run(
                                        &comp.owner,
                                        &comp.name,
                                        &CreateCheckRunRequest {
                                            name: AUTOMATED_REVIEW_CHECK_NAME.into(),
                                            head_sha: comp_pr.head_sha.clone(),
                                            status: "completed".into(),
                                            conclusion: Some(conclusion),
                                            external_id: Some(input.run_id.to_string()),
                                            output_title: title.clone(),
                                            output_summary: summary.clone(),
                                            output_text: (!findings_fts.is_empty())
                                                .then_some(findings_fts.clone()),
                                        },
                                    )
                                    .await;

                                let comp_slug = format!("{}/{}", comp.owner, comp.name);
                                let comp_verdict = ReviewVerdictProposal {
                                    blocking: verdict
                                        .blocking
                                        .iter()
                                        .filter(|f| {
                                            let r = f.repo.trim();
                                            r.eq_ignore_ascii_case(&comp.name)
                                                || r.eq_ignore_ascii_case(&comp_slug)
                                        })
                                        .cloned()
                                        .collect(),
                                    judgement_calls: verdict
                                        .judgement_calls
                                        .iter()
                                        .filter(|f| {
                                            let r = f.repo.trim();
                                            r.eq_ignore_ascii_case(&comp.name)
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
                                        comp_pr.number,
                                        &comp_pr.head_sha,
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
                                    let _ = self
                                        .cfg
                                        .github
                                        .submit_pull_request_review(
                                            &comp.owner,
                                            &comp.name,
                                            comp_pr.number,
                                            &SubmitPullRequestReviewRequest {
                                                commit_id: comp_pr.head_sha,
                                                body,
                                                comments,
                                            },
                                        )
                                        .await;
                                }
                            }
                            if *handoff_to_human_review && blocking_count == 0 {
                                let _ = self
                                    .handoff_draft_pr_to_human_reviewer(
                                        &comp.owner,
                                        &comp.name,
                                        comp_pr.number,
                                        operator_login,
                                    )
                                    .await;
                            }
                        }
                    }

                    // 5. Quietly update the single pinned status comment on the owning issue/PR.
                    let pinned_body = if blocking_count == 0 && *handoff_to_human_review {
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
                        .cfg
                        .github
                        .upsert_pinned_status_comment(
                            &input.owner,
                            &input.repo,
                            comment_target,
                            &input.workitem_id,
                            &pinned_body,
                        )
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("upsert_pinned_status_comment", err)
                        })?;

                    Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: Some(check_resp.id),
                        conclusion: Some(conclusion),
                        review_id,
                        undrafted,
                        review_requested,
                        pinned_comment_id: Some(pinned_id),
                    })
                }

                ReviewEffectKind::HandoffToHumanReview {
                    operator_login,
                    summary_note,
                } => {
                    let (undrafted, review_requested) = self
                        .handoff_draft_pr_to_human_reviewer(
                            &input.owner,
                            &input.repo,
                            input.pr_number,
                            operator_login,
                        )
                        .await?;

                    let companion_entries = load_companion_working_repos(
                        &self.cfg.state_dir,
                        &input.project_id,
                        &input.owner,
                        &input.repo,
                    );
                    if !companion_entries.is_empty()
                        && let Ok(primary_pr) = self
                            .cfg
                            .github
                            .get_pull_request(&input.owner, &input.repo, input.pr_number)
                            .await
                    {
                        for comp in companion_entries {
                            if let Ok(Some(comp_pr)) = self
                                .cfg
                                .github
                                .find_open_pr_for_branch(
                                    &comp.owner,
                                    &comp.name,
                                    &primary_pr.head_ref,
                                )
                                .await
                            {
                                let _ = self
                                    .handoff_draft_pr_to_human_reviewer(
                                        &comp.owner,
                                        &comp.name,
                                        comp_pr.number,
                                        operator_login,
                                    )
                                    .await;
                            }
                        }
                    }

                    let note_line = summary_note
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(|n| format!("\n- **Arbiter**: {n}"))
                        .unwrap_or_default();
                    let pinned_body = format!(
                        "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Brake**: `{AUTOMATED_REVIEW_CHECK_NAME}` passed on `{short_sha}`{note_line}\n- **Status**: Marked ready for review (`@{operator_login}`)",
                        input.workitem_id, input.pr_number
                    );
                    let pinned_id = self
                        .cfg
                        .github
                        .upsert_pinned_status_comment(
                            &input.owner,
                            &input.repo,
                            comment_target,
                            &input.workitem_id,
                            &pinned_body,
                        )
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("upsert_pinned_status_comment", err)
                        })?;

                    Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: None,
                        conclusion: None,
                        review_id: None,
                        undrafted,
                        review_requested,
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
                    let check_resp = self
                        .cfg
                        .github
                        .create_check_run(
                            &input.owner,
                            &input.repo,
                            &CreateCheckRunRequest {
                                name: AUTOMATED_REVIEW_CHECK_NAME.into(),
                                head_sha: input.head_sha.clone(),
                                status: "completed".into(),
                                conclusion: Some(CheckRunConclusion::Neutral),
                                external_id: Some(input.run_id.to_string()),
                                output_title: format!(
                                    "{AUTOMATED_REVIEW_CHECK_NAME} skipped by operator"
                                ),
                                output_summary: summary.clone(),
                                output_text: None,
                            },
                        )
                        .await
                        .map_err(|err| github_error_to_activity_error("create_check_run", err))?;

                    let (undrafted, review_requested) = if *handoff_to_human_review {
                        self.handoff_draft_pr_to_human_reviewer(
                            &input.owner,
                            &input.repo,
                            input.pr_number,
                            operator_login,
                        )
                        .await?
                    } else {
                        (false, false)
                    };

                    let pinned_id = self
                        .cfg
                        .github
                        .upsert_pinned_status_comment(
                            &input.owner,
                            &input.repo,
                            comment_target,
                            &input.workitem_id,
                            &format!(
                                "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Status**: {summary}",
                                input.workitem_id, input.pr_number
                            ),
                        )
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("upsert_pinned_status_comment", err)
                        })?;

                    Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: Some(check_resp.id),
                        conclusion: Some(CheckRunConclusion::Neutral),
                        review_id: None,
                        undrafted,
                        review_requested,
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
                        .cfg
                        .github
                        .create_comment(&input.owner, &input.repo, comment_target, &msg)
                        .await
                        .map_err(|err| github_error_to_activity_error("create_comment", err))?;

                    Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: None,
                        conclusion: None,
                        review_id: None,
                        undrafted: false,
                        review_requested: false,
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
                    self.cfg
                        .github
                        .add_labels(&input.owner, &input.repo, comment_target, &labels)
                        .await
                        .map_err(|err| github_error_to_activity_error("add_labels", err))?;

                    if *escalate_needs_human {
                        let _ = self
                            .cfg
                            .github
                            .create_comment(
                                &input.owner,
                                &input.repo,
                                comment_target,
                                &format!(
                                    "@{operator_login} `{AUTOMATED_REVIEW_CHECK_NAME}` halted on `QuotaExhausted`: {reason}"
                                ),
                            )
                            .await
                            .map_err(|err| github_error_to_activity_error("create_comment", err))?;
                    }

                    let reset_utc = tsf_policy::workitem::format_quota_reset_utc(*resets_at_ms);
                    let pinned_id = self
                        .cfg
                        .github
                        .upsert_pinned_status_comment(
                            &input.owner,
                            &input.repo,
                            comment_target,
                            &input.workitem_id,
                            &format!(
                                "### TSF Factory Status\n\n- **Work item**: `{}`\n- **PR**: #{}\n- **Status**: Paused on quota (resets at `{reset_utc}`): {reason}",
                                input.workitem_id, input.pr_number
                            ),
                        )
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("upsert_pinned_status_comment", err)
                        })?;

                    Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: None,
                        conclusion: None,
                        review_id: None,
                        undrafted: false,
                        review_requested: false,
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

                    let check_resp = self
                        .cfg
                        .github
                        .create_check_run(
                            &input.owner,
                            &input.repo,
                            &CreateCheckRunRequest {
                                name: AUTOMATED_REVIEW_CHECK_NAME.into(),
                                head_sha: input.head_sha.clone(),
                                status: "completed".into(),
                                conclusion: Some(conclusion),
                                external_id: Some(input.run_id.to_string()),
                                output_title: format!(
                                    "{AUTOMATED_REVIEW_CHECK_NAME} halted ({})",
                                    fault_code.as_str()
                                ),
                                output_summary: message.clone(),
                                output_text: None,
                            },
                        )
                        .await
                        .map_err(|err| github_error_to_activity_error("create_check_run", err))?;

                    if !add_labels.is_empty() {
                        self.cfg
                            .github
                            .add_labels(&input.owner, &input.repo, comment_target, add_labels)
                            .await
                            .map_err(|err| github_error_to_activity_error("add_labels", err))?;
                    }
                    if *loud_escalation {
                        let _ = self
                            .cfg
                            .github
                            .create_comment(
                                &input.owner,
                                &input.repo,
                                comment_target,
                                &format!(
                                    "@{operator_login} `{AUTOMATED_REVIEW_CHECK_NAME}` halted (`{}`): {message}",
                                    fault_code.as_str()
                                ),
                            )
                            .await
                            .map_err(|err| github_error_to_activity_error("create_comment", err))?;
                    }
                    if *trigger_global_ops && let Some(sink) = &self.cfg.ops_sink {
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
                        .cfg
                        .github
                        .upsert_pinned_status_comment(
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
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("upsert_pinned_status_comment", err)
                        })?;

                    Ok(PublishReviewEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: Some(check_resp.id),
                        conclusion: Some(conclusion),
                        review_id: None,
                        undrafted: false,
                        review_requested: false,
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
                        self.cfg
                            .github
                            .reply_pull_request_review_thread(&input.owner, &input.repo, tid, &body)
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error(
                                    "reply_pull_request_review_thread",
                                    err,
                                )
                            })?;
                        self.cfg
                            .github
                            .resolve_pull_request_review_thread(&input.owner, &input.repo, tid)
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
                        self.cfg
                            .github
                            .reply_pull_request_review_thread(&input.owner, &input.repo, tid, &body)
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
                        self.cfg
                            .github
                            .reply_pull_request_review_thread(&input.owner, &input.repo, tid, &body)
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
                self.cfg
                    .github
                    .reply_pull_request_review_thread(&input.owner, &input.repo, tid, &body)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("reply_pull_request_review_thread", err)
                    })?;
                self.cfg
                    .github
                    .resolve_pull_request_review_thread(&input.owner, &input.repo, tid)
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
