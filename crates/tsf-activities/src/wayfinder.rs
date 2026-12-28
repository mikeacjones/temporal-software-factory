//! Live `FetchWayfinderContext` and retryable `PublishWayfinderEffects` executors on the
//! `orchestrator` Task Queue (`#48`, Spec §1.5, §2.1 #5 & #13, §3.4 `P2B`, ADR-0012, ADR-0013).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::git_publish::{
    BundlePublishRequest, GitPublishError, SignedFileCommitRequest, inspect_bundle_changed_paths,
    ls_remote_branch_sha, publish_bundle_signed_and_guarded, publish_signed_file_commit_on_base,
};
use tsf_adapters::github::{CreatePullRequestRequest, HumanSurface, OpsFaultReport};
use tsf_adapters::github_subissues::SubIssueSummary;
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::{EventInsert, RunFtsEntry, RunRecord, RunsLedger};
use tsf_adapters::signing::SshCommitSigner;
use tsf_adapters::time::{current_unix_ms, current_unix_secs, current_utc_rfc3339};
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::contract::compute_contract_sha256;
use tsf_policy::decompose::parse_decompose_marker;
use tsf_policy::fault::FaultCode;
use tsf_policy::implement::{
    MAX_DISCOVERIES_COUNT, PromptCommentInput, PromptDiscoveryInput, compute_issue_body_sha256,
    is_bot_status_comment,
};
use tsf_policy::mcp::WayfinderAction;
use tsf_policy::wayfinder::{
    OrderedWayfinderChild, ReconciledWayfinderChildSummary, WAYFINDER_DECISION_MARKER_PREFIX,
    WAYFINDER_GRILLING_LABEL, WAYFINDER_RESEARCH_LABEL, WAYFINDER_RESEARCH_REPORT_MARKER_PREFIX,
    WayfinderChildKind, WayfinderExistingSubIssue, WayfinderPinnedSummaryInput,
    WayfinderPromptPacketInput, WayfinderTicketMode, build_research_branch_name,
    build_wayfinder_docs_branch_name, build_wayfinder_prompt_packet, classify_wayfinder_issue_labels,
    extract_wayfinder_parent_issue_number, parse_wayfinder_child_marker,
    render_wayfinder_ask_round_comment, render_wayfinder_child_issue_body,
    render_wayfinder_destination_spec_body, render_wayfinder_grilling_decision_comment,
    render_wayfinder_pinned_summary, render_wayfinder_research_completion_comment,
    validate_wayfinder_committed_paths, validate_wayfinder_turn_for_mode,
};
use tsf_policy::webhook::workitem_issue_workflow_id;
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::WorkflowTimingConfig;
use tsf_workflows::activities::{
    BrokerContextItemDto, BrokerContextSnapshot, FetchWayfinderContextInput,
    FetchWayfinderContextOutput, PublishWayfinderEffectsInput, PublishWayfinderEffectsOutput,
    WayfinderEffectKind,
};
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflowInput};

use crate::decompose::{DEFAULT_GITHUB_MUTATION_PACING, MutationPacer, TokioSleepMutationPacer};
use crate::webhook::WebhookTriggerClient;
use crate::{OpsAlertSink, github_error_to_activity_error};

/// Injectable execution seam for `Wayfinder` activities on `orchestrator` (`#48`).
pub trait WayfinderExecutor: Send + Sync {
    fn fetch_wayfinder_context<'a>(
        &'a self,
        input: FetchWayfinderContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchWayfinderContextOutput, ActivityError>> + Send + 'a>>;

    fn publish_wayfinder_effects<'a>(
        &'a self,
        input: PublishWayfinderEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishWayfinderEffectsOutput, ActivityError>> + Send + 'a>,
    >;
}

/// Configuration for [`LiveWayfinderExecutor`].
pub struct LiveWayfinderConfig {
    pub state_dir: PathBuf,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub github: Arc<dyn HumanSurface>,
    pub secret_store: Arc<dyn SecretStore>,
    /// Keychain account holding the OpenSSH Ed25519 signing private key (`github-ssh-signing-ed25519`).
    pub signing_key_account: String,
    pub committer_name: String,
    pub committer_email: String,
    /// Optional local/test git remote base directory or URL (defaults to `https://github.com`).
    pub git_remote_base_url: Option<String>,
    pub trigger_client: Option<Arc<dyn WebhookTriggerClient>>,
    pub ops_sink: Option<Arc<dyn OpsAlertSink>>,
}

/// Production `Wayfinder` executor (`wayfinder:map`, `wayfinder:grilling`, and parallel AFK
/// `wayfinder:research`).
pub struct LiveWayfinderExecutor {
    cfg: LiveWayfinderConfig,
    mutation_pacing: Duration,
    pacer: Arc<dyn MutationPacer>,
}

impl LiveWayfinderExecutor {
    pub fn new(cfg: LiveWayfinderConfig) -> Self {
        Self {
            cfg,
            mutation_pacing: DEFAULT_GITHUB_MUTATION_PACING,
            pacer: Arc::new(TokioSleepMutationPacer),
        }
    }

    pub fn with_mutation_pacing(
        mut self,
        delay: Duration,
        pacer: Arc<dyn MutationPacer>,
    ) -> Self {
        self.mutation_pacing = delay;
        self.pacer = pacer;
        self
    }

    async fn pace_before_next_mutation(&self, did_first_mutation: &mut bool) {
        if *did_first_mutation {
            self.pacer.pace(self.mutation_pacing).await;
        } else {
            *did_first_mutation = true;
        }
    }

    fn resolve_remote_url(&self, owner: &str, repo: &str) -> (String, bool) {
        match &self.cfg.git_remote_base_url {
            Some(base) => {
                let url = format!("{}/{owner}/{repo}.git", base.trim_end_matches('/'));
                let is_local = url.starts_with('/')
                    || url.starts_with("./")
                    || url.starts_with("../")
                    || url.starts_with("file://");
                (url, is_local)
            }
            None => (format!("https://github.com/{owner}/{repo}.git"), false),
        }
    }

    async fn resolve_git_auth(
        &self,
        owner: &str,
        repo: &str,
        is_local: bool,
    ) -> Result<GitAuth, ActivityError> {
        if is_local {
            Ok(GitAuth::None)
        } else {
            let tok = self
                .cfg
                .github
                .mint_contents_write_token(owner, repo)
                .await
                .map_err(|err| github_error_to_activity_error("mint_contents_write_token", err))?;
            Ok(GitAuth::HttpsBearerToken(tok))
        }
    }

    fn load_signer(&self) -> Result<SshCommitSigner, ActivityError> {
        let pem_bytes = self
            .cfg
            .secret_store
            .read_secret(&self.cfg.signing_key_account)
            .map_err(|e| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!(
                        "failed to read SSH signing key '{}' from keychain: {e}",
                        self.cfg.signing_key_account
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

    async fn ensure_mirror_has_rev(
        &self,
        owner: &str,
        repo: &str,
        target_rev: &str,
    ) -> Result<PathBuf, ActivityError> {
        let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
        let mirror_path = mirrors.repo_mirror_path(owner, repo).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "invalid repo mirror path: {e}"
            ))))
        })?;

        if mirrors.resolve_commit_sha(owner, repo, target_rev).is_ok() {
            return Ok(mirror_path);
        }

        let (remote_url, is_local) = self.resolve_remote_url(owner, repo);
        let auth = self.resolve_git_auth(owner, repo, is_local).await?;
        let state_dir = self.cfg.state_dir.clone();
        let owner_owned = owner.to_string();
        let repo_owned = repo.to_string();
        let rev_owned = target_rev.to_string();

        tokio::task::spawn_blocking(move || {
            BareMirrorStore::in_state_dir(&state_dir).sync_repo(&MirrorSyncRequest {
                owner: owner_owned,
                repo: repo_owned,
                remote_url,
                auth,
                extra_refspecs: Vec::new(),
                target_rev: Some(rev_owned),
            })
        })
        .await
        .map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "bare mirror sync panicked: {e}"
            ))))
        })?
        .map_err(|e| {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!("bare mirror sync failed: {e}"))
                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                    .build(),
            ))
        })?;

        Ok(mirror_path)
    }

    fn build_adr_summary(&self, owner: &str, repo: &str, base_sha: &str) -> Option<String> {
        let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
        let paths = mirrors
            .list_tree_paths(owner, repo, base_sha, "docs/adr")
            .ok()?;
        let mut out = String::new();
        for path in paths {
            if !path.ends_with(".md") {
                continue;
            }
            let Ok(Some(bytes)) = mirrors.read_blob(owner, repo, base_sha, &path) else {
                continue;
            };
            let Ok(text) = String::from_utf8(bytes) else {
                continue;
            };
            let excerpt: String = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .take(4)
                .collect::<Vec<_>>()
                .join(" | ");
            if excerpt.is_empty() {
                continue;
            }
            let entry = format!("- `{path}`: {excerpt}\n");
            if out.len() + entry.len() > 2048 {
                break;
            }
            out.push_str(&entry);
        }
        (!out.is_empty()).then_some(out)
    }

    async fn collect_wayfinder_sub_issues(
        &self,
        owner: &str,
        repo: &str,
        parent_issue_number: u64,
    ) -> Result<(Vec<SubIssueSummary>, BTreeSet<u64>), ActivityError> {
        let linked = self
            .cfg
            .github
            .list_sub_issues(owner, repo, parent_issue_number)
            .await
            .map_err(|err| github_error_to_activity_error("list_sub_issues(wayfinder)", err))?;

        let linked_ids: BTreeSet<u64> = linked.iter().map(|i| i.id).collect();
        let mut combined_by_number: BTreeMap<u64, SubIssueSummary> =
            linked.into_iter().map(|i| (i.number, i)).collect();

        // Crash-recovery scan: pick up any child issue already created under this parent
        // carrying `<!-- tsf-wayfinder-child: ... -->` or `<!-- tsf-decompose: ... -->`.
        let all_repo_issues = self
            .cfg
            .github
            .list_repo_issues_detailed(owner, repo)
            .await
            .map_err(|err| {
                github_error_to_activity_error("list_repo_issues_detailed(wayfinder)", err)
            })?;
        for iss in all_repo_issues {
            if combined_by_number.contains_key(&iss.number) {
                continue;
            }
            let matches_wf = parse_wayfinder_child_marker(&iss.body)
                .is_some_and(|m| m.parent_issue_number == parent_issue_number);
            let matches_dec = parse_decompose_marker(&iss.body)
                .is_some_and(|m| m.parent_issue_number == parent_issue_number);
            if matches_wf || matches_dec {
                combined_by_number.insert(iss.number, iss);
            }
        }

        Ok((combined_by_number.into_values().collect(), linked_ids))
    }

    #[allow(clippy::too_many_arguments)]
    fn record_wayfinder_run(
        &self,
        input: &PublishWayfinderEffectsInput,
        _mode: WayfinderTicketMode,
        fault_code: Option<FaultCode>,
        base_sha: Option<String>,
        head_sha: Option<String>,
        summary: &str,
        emit_ops_fault_event: bool,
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
        let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
        let record = RunRecord {
            run_ulid: input.run_id.to_string(),
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            repo: repo_slug,
            task: "wayfinder".into(),
            tier: "heavy".into(),
            runner_pool: input.pool.as_str().into(),
            harness: input.harness.map(|h| h.as_str().to_string()),
            model: input.model.clone(),
            effort: Some(
                tsf_policy::harness::infer_ledger_effort(input.harness, input.model.as_deref())
                    .into(),
            ),
            epoch_id: i64::from(input.epoch_id),
            base_sha,
            head_sha,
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
            findings_text: fault_code.map(|f| f.as_str().to_string()).unwrap_or_default(),
            check_excerpt: String::new(),
            tool_signatures: String::new(),
        };
        guard.upsert_run(&record, Some(&fts)).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "RunsLedger::upsert_run(wayfinder) failed: {e}"
            ))))
        })?;

        if emit_ops_fault_event
            && let Some(fc) = fault_code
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
                    "summary": summary,
                })
                .to_string(),
                created_at_ms: now_ms,
            });
        }
        Ok(())
    }

    async fn fail_turn_closed(
        &self,
        input: &PublishWayfinderEffectsInput,
        mode: WayfinderTicketMode,
        fault_code: FaultCode,
        detail: String,
        operator_login: &str,
        base_sha: Option<String>,
    ) -> Result<PublishWayfinderEffectsOutput, ActivityError> {
        self.record_wayfinder_run(input, mode, Some(fault_code), base_sha, None, &detail, false)?;
        let _ = self
            .cfg
            .github
            .add_labels(
                &input.owner,
                &input.repo,
                input.issue_number,
                &["needs-human".into(), "tsf:fault".into()],
            )
            .await;
        let pinned_id = self
            .cfg
            .github
            .upsert_pinned_status_comment(
                &input.owner,
                &input.repo,
                input.issue_number,
                &input.workitem_id,
                &format!(
                    "`Wayfinder` ({}) halted (`{}`): {detail}",
                    mode.label_name(),
                    fault_code.as_str()
                ),
            )
            .await
            .ok();
        let _ = self
            .cfg
            .github
            .create_issue_comment(
                &input.owner,
                &input.repo,
                input.issue_number,
                &format!(
                    "@{operator_login} Wayfinder (`{}`) failed closed (`{}`): {detail}",
                    mode.label_name(),
                    fault_code.as_str()
                ),
            )
            .await;

        Ok(PublishWayfinderEffectsOutput {
            run_id: input.run_id,
            committed_branch: None,
            committed_head_sha: None,
            docs_pr_number: None,
            reconciled_children: Vec::new(),
            started_child_issues: Vec::new(),
            ticket_closed: false,
            ready_for_decompose: false,
            updated_issue_body_sha256: None,
            pinned_comment_id: pinned_id,
            fault_code: Some(fault_code),
            fault_detail: Some(detail),
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn kickoff_unblocked_child(
        &self,
        input: &PublishWayfinderEffectsInput,
        child_summary: &SubIssueSummary,
        kind: WayfinderChildKind,
        autonomy_mode: AutonomyMode,
        default_pool: RunnerPool,
        max_project_workitems: u32,
        operator_login: &str,
        base_branch: &str,
        branch_prefix: &str,
    ) -> Result<(), ActivityError> {
        let Some(trigger) = &self.cfg.trigger_client else {
            return Ok(());
        };

        let child_wf_id = workitem_issue_workflow_id(&input.owner, &input.repo, child_summary.number);
        let child_input = WorkItemWorkflowInput {
            workitem_id: child_wf_id.clone(),
            project_id: input.project_id.clone(),
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            kind: WorkItemKind::Planning,
            timing: WorkflowTimingConfig::default(),
            coordinator_workflow_id: None,
            enable_check_execution: true,
            enable_implement_execution: true,
            enable_rework_execution: true,
            autonomy_mode,
            default_pool,
            max_project_workitems,
            operator_login: operator_login.to_string(),
            base_branch: base_branch.to_string(),
            branch_prefix: branch_prefix.to_string(),
            continue_as_new_event_threshold: None,
            carried_state: None,
            inception: None,
            enable_explore_execution: true,
            explore_auto_ready: false,
        };

        let body_sha = compute_issue_body_sha256(&child_summary.body);
        let (label, has_tsf_ready_label, wayfinder_mode) = match kind {
            WayfinderChildKind::Research => (
                WAYFINDER_RESEARCH_LABEL.to_string(),
                None,
                Some(WayfinderTicketMode::Research),
            ),
            WayfinderChildKind::Grilling => (
                WAYFINDER_GRILLING_LABEL.to_string(),
                None,
                Some(WayfinderTicketMode::Grilling),
            ),
            WayfinderChildKind::Implementation => ("tsf:ready".to_string(), Some(true), None),
        };

        let child_sig = WorkItemSignal {
            delivery_id: format!(
                "wayfinder-{}-{}-child-{}",
                input.run_id, input.issue_number, child_summary.number
            ),
            event_type: "issues".into(),
            action: Some("labeled".into()),
            sender: Some("tsf-factory[bot]".into()),
            payload_summary: format!(
                "wayfinder spawned {} child #{}",
                kind.as_str(),
                child_summary.number
            ),
            issue_number: Some(child_summary.number),
            by_human: Some(false),
            label: Some(label),
            has_tsf_ready_label,
            wayfinder_mode,
            issue_body_sha256: Some(body_sha),
            ..Default::default()
        };

        trigger
            .signal_with_start_workitem(child_input, child_sig)
            .await
            .map_err(|msg| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!(
                        "failed to dispatch Wayfinder child WorkItemWorkflow '{child_wf_id}': {msg}"
                    ))
                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                    .build(),
                ))
            })?;

        Ok(())
    }

    async fn post_comment_if_marker_absent(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        marker_prefix: &str,
        body: &str,
    ) -> Result<(), ActivityError> {
        let existing = self
            .cfg
            .github
            .list_issue_comments(owner, repo, issue_number)
            .await
            .map_err(|err| github_error_to_activity_error("list_issue_comments(idempotent)", err))?;
        if existing.iter().any(|c| c.body.contains(marker_prefix)) {
            return Ok(());
        }
        self.cfg
            .github
            .create_issue_comment(owner, repo, issue_number, body)
            .await
            .map_err(|err| github_error_to_activity_error("create_issue_comment", err))?;
        Ok(())
    }
}

impl WayfinderExecutor for LiveWayfinderExecutor {
    fn fetch_wayfinder_context<'a>(
        &'a self,
        input: FetchWayfinderContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchWayfinderContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let issue = self
                .cfg
                .github
                .get_issue(&input.owner, &input.repo, input.issue_number)
                .await
                .map_err(|err| github_error_to_activity_error("get_issue(wayfinder)", err))?;

            let gh_comments = self
                .cfg
                .github
                .list_issue_comments(&input.owner, &input.repo, input.issue_number)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("list_issue_comments(wayfinder)", err)
                })?;

            let mode = classify_wayfinder_issue_labels(&issue.labels)
                .or(input.mode_hint)
                .unwrap_or(WayfinderTicketMode::Map);
            let parent_issue_number = if mode == WayfinderTicketMode::Map {
                None
            } else {
                extract_wayfinder_parent_issue_number(&issue.body)
            };

            let (existing_subs, _) = self
                .collect_wayfinder_sub_issues(&input.owner, &input.repo, input.issue_number)
                .await?;
            let mut existing_sub_issues = Vec::with_capacity(existing_subs.len());
            for sub in &existing_subs {
                let open_blockers = if sub.state.eq_ignore_ascii_case("open") {
                    self.cfg
                        .github
                        .count_open_blockers(&input.owner, &input.repo, sub.number)
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("count_open_blockers(wayfinder)", err)
                        })?
                } else {
                    0
                };
                let wf_marker = parse_wayfinder_child_marker(&sub.body)
                    .filter(|m| m.parent_issue_number == input.issue_number);
                let dec_marker = parse_decompose_marker(&sub.body)
                    .filter(|m| m.parent_issue_number == input.issue_number);
                let node_slug = wf_marker
                    .as_ref()
                    .map(|m| m.node_slug.clone())
                    .or_else(|| dec_marker.map(|m| m.node_slug));
                let kind = wf_marker.map(|m| m.kind).or_else(|| {
                    classify_wayfinder_issue_labels(&sub.labels).map(|m| match m {
                        WayfinderTicketMode::Grilling => WayfinderChildKind::Grilling,
                        WayfinderTicketMode::Research => WayfinderChildKind::Research,
                        WayfinderTicketMode::Map => WayfinderChildKind::Implementation,
                    })
                });
                existing_sub_issues.push(WayfinderExistingSubIssue {
                    issue_number: sub.number,
                    node_slug,
                    kind,
                    title: sub.title.clone(),
                    state: sub.state.clone(),
                    labels: sub.labels.clone(),
                    open_blockers,
                });
            }

            let now_ms = current_unix_ms();
            let discoveries: Vec<PromptDiscoveryInput> = {
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                let rows = guard
                    .list_active_discoveries(&input.project_id, now_ms, MAX_DISCOVERIES_COUNT)
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("list_active_discoveries failed: {e}"),
                        )))
                    })?;
                rows.into_iter()
                    .map(|r| PromptDiscoveryInput {
                        kind: r.kind,
                        repo: r.repo,
                        paths: serde_json::from_str(&r.paths_json).unwrap_or_default(),
                        symbol: r.symbol,
                        summary: r.summary,
                    })
                    .collect()
            };

            let base_sha = match self
                .cfg
                .github
                .get_branch_sha(&input.owner, &input.repo, &input.base_branch)
                .await
                .map_err(|err| github_error_to_activity_error("get_branch_sha(wayfinder)", err))?
            {
                Some(sha) => sha,
                None => {
                    let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
                    mirrors
                        .resolve_commit_sha(&input.owner, &input.repo, &input.base_branch)
                        .or_else(|_| mirrors.resolve_commit_sha(&input.owner, &input.repo, "HEAD"))
                        .map_err(|e| {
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

            let _ = self
                .ensure_mirror_has_rev(&input.owner, &input.repo, &base_sha)
                .await?;
            let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
            let glossary_excerpt = mirrors
                .read_blob(&input.owner, &input.repo, &base_sha, "GLOSSARY.md")
                .ok()
                .flatten()
                .and_then(|bytes| String::from_utf8(bytes).ok());
            let adr_summary = self.build_adr_summary(&input.owner, &input.repo, &base_sha);

            let broker_issue_comments: Vec<BrokerContextItemDto> = gh_comments
                .iter()
                .filter(|c| !is_bot_status_comment(&c.body) && !c.body.trim().is_empty())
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

            let existing_sub_issues_count = existing_sub_issues.len();
            let packet = build_wayfinder_prompt_packet(&WayfinderPromptPacketInput {
                owner: input.owner,
                repo: input.repo,
                issue_number: input.issue_number,
                mode,
                parent_issue_number,
                title: issue.title.clone(),
                body: issue.body,
                prompt_rev: input.prompt_rev,
                comments: gh_comments
                    .into_iter()
                    .map(|c| PromptCommentInput {
                        id: c.id,
                        author: c.author,
                        is_bot: c.is_bot,
                        body: c.body,
                    })
                    .collect(),
                discoveries,
                existing_sub_issues,
                glossary_excerpt,
                adr_summary,
            });

            Ok(FetchWayfinderContextOutput {
                issue_number: input.issue_number,
                issue_title: issue.title,
                mode,
                parent_issue_number,
                issue_body_sha256: packet.issue_body_sha256,
                base_branch: input.base_branch,
                base_sha: base_sha.clone(),
                prompt_packet_md: packet.markdown,
                existing_sub_issues_count,
                included_discoveries: packet.included_discoveries,
                broker_context: BrokerContextSnapshot {
                    issue_comments: broker_issue_comments,
                    commits: vec![BrokerContextItemDto {
                        id: base_sha,
                        summary: "base branch head".into(),
                        unresolved: false,
                    }],
                    ..Default::default()
                },
            })
        })
    }

    fn publish_wayfinder_effects<'a>(
        &'a self,
        input: PublishWayfinderEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishWayfinderEffectsOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            match &input.effect {
                WayfinderEffectKind::Turn {
                    mode,
                    parent_issue_number,
                    issue_title,
                    turn,
                    base_branch,
                    base_sha,
                    bundle_path,
                    autonomy_mode,
                    max_project_workitems,
                    default_pool,
                    branch_prefix,
                    operator_login,
                    prompt_rev,
                    issue_body_sha256,
                    auto_decompose_after_wayfinder,
                } => {
                    let ordered: Vec<OrderedWayfinderChild> =
                        match validate_wayfinder_turn_for_mode(*mode, turn) {
                            Ok(ord) => ord,
                            Err(errs) => {
                                let detail = format!(
                                    "WayfinderTurn policy validation failed: {}",
                                    errs.join("; ")
                                );
                                return self
                                    .fail_turn_closed(
                                        &input,
                                        *mode,
                                        FaultCode::SchemaProposalInvalid,
                                        detail,
                                        operator_login,
                                        Some(base_sha.clone()),
                                    )
                                    .await;
                            }
                        };

                    let has_bundle = bundle_path
                        .as_deref()
                        .is_some_and(|p| Path::new(p).exists());
                    if turn.action == WayfinderAction::AskRound && has_bundle {
                        return self
                            .fail_turn_closed(
                                &input,
                                *mode,
                                FaultCode::SchemaProposalInvalid,
                                "WayfinderTurn with action=ask_round must not commit git changes"
                                    .into(),
                                operator_login,
                                Some(base_sha.clone()),
                            )
                            .await;
                    }

                    let ts_secs = if input.started_at_ms > 0 {
                        (input.started_at_ms / 1000).max(1)
                    } else {
                        current_unix_secs() as i64
                    };

                    // 1. If `ResolveTicket` committed docs/ADR/research (or `wayfinder:research`
                    //    needs a synthesized `research/<slug>` Markdown report commit), sign & push
                    //    commits via host bare mirror with zero worktrees.
                    let mut committed_branch: Option<String> = None;
                    let mut committed_head_sha: Option<String> = None;
                    let mut docs_pr_number: Option<u64> = None;

                    if turn.action == WayfinderAction::ResolveTicket {
                        if let Some(bp) = bundle_path.as_deref().filter(|p| Path::new(p).exists())
                        {
                            let mirror_path = self
                                .ensure_mirror_has_rev(&input.owner, &input.repo, base_sha)
                                .await?;
                            let bp_path = PathBuf::from(bp);

                            let changed_paths = match tokio::task::spawn_blocking({
                                let mp = mirror_path.clone();
                                let b = bp_path.clone();
                                let run_id = input.run_id;
                                let base = base_sha.clone();
                                move || {
                                    inspect_bundle_changed_paths(
                                        &mp, &b, run_id, &base, None, None, &[],
                                    )
                                }
                            })
                            .await
                            .map_err(|e| {
                                ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "inspect_bundle_changed_paths panicked: {e}"
                                    )),
                                ))
                            })? {
                                Ok(paths) => paths,
                                Err(
                                    err @ (GitPublishError::ForbiddenPath(_)
                                    | GitPublishError::InvalidTsfToml(_)),
                                ) => {
                                    let fc = match &err {
                                        GitPublishError::InvalidTsfToml(_) => FaultCode::CiRefused,
                                        _ => FaultCode::ForbiddenPath,
                                    };
                                    return self
                                        .fail_turn_closed(
                                            &input,
                                            *mode,
                                            fc,
                                            err.to_string(),
                                            operator_login,
                                            Some(base_sha.clone()),
                                        )
                                        .await;
                                }
                                Err(err) => {
                                    return Err(ActivityError::Application(Box::new(
                                        ApplicationFailure::builder(format!(
                                            "inspect_bundle_changed_paths failed: {err}"
                                        ))
                                        .type_name(FaultCode::NetworkBlip.as_str().to_string())
                                        .build(),
                                    )));
                                }
                            };

                            if let Err(errs) =
                                validate_wayfinder_committed_paths(*mode, &changed_paths, &[])
                            {
                                return self
                                    .fail_turn_closed(
                                        &input,
                                        *mode,
                                        FaultCode::ForbiddenPath,
                                        errs.join("; "),
                                        operator_login,
                                        Some(base_sha.clone()),
                                    )
                                    .await;
                            }

                            let branch_name = match mode {
                                WayfinderTicketMode::Research => {
                                    build_research_branch_name(issue_title, Some(input.issue_number))
                                }
                                WayfinderTicketMode::Map | WayfinderTicketMode::Grilling => {
                                    build_wayfinder_docs_branch_name(
                                        input.issue_number,
                                        issue_title,
                                    )
                                }
                            };
                            let (remote_url, is_local) =
                                self.resolve_remote_url(&input.owner, &input.repo);
                            let git_auth = self
                                .resolve_git_auth(&input.owner, &input.repo, is_local)
                                .await?;
                            let expected_remote_tip = ls_remote_branch_sha(
                                &mirror_path,
                                &remote_url,
                                &branch_name,
                                &git_auth,
                            )
                            .ok()
                            .flatten();
                            let signer = self.load_signer()?;

                            let pub_req = BundlePublishRequest {
                                mirror_path,
                                bundle_path: bp_path,
                                run_id: input.run_id,
                                base_sha: base_sha.clone(),
                                base_branch: None,
                                branch_name: branch_name.clone(),
                                expected_remote_tip,
                                allow_force_with_lease_rebase: true,
                                remote_url,
                                auth: git_auth,
                                committer_name: self.cfg.committer_name.clone(),
                                committer_email: self.cfg.committer_email.clone(),
                                timestamp_secs: ts_secs,
                                immutable_globs: Vec::new(),
                            };
                            let push_res = tokio::task::spawn_blocking(move || {
                                publish_bundle_signed_and_guarded(&pub_req, &signer)
                            })
                            .await
                            .map_err(|e| {
                                ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "publish_bundle_signed_and_guarded panicked: {e}"
                                    )),
                                ))
                            })?
                            .map_err(|e| match e {
                                GitPublishError::ForbiddenPath(_) => {
                                    ActivityError::Application(Box::new(
                                        ApplicationFailure::builder(e.to_string())
                                            .type_name(FaultCode::ForbiddenPath.as_str().to_string())
                                            .non_retryable(true)
                                            .build(),
                                    ))
                                }
                                other => ActivityError::Application(Box::new(
                                    ApplicationFailure::builder(format!(
                                        "publish_bundle_signed_and_guarded(wayfinder) failed: {other}"
                                    ))
                                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                                    .build(),
                                )),
                            })?;

                            committed_branch = Some(branch_name);
                            committed_head_sha = Some(push_res.head_sha);
                        } else if *mode == WayfinderTicketMode::Research {
                            let mirror_path = self
                                .ensure_mirror_has_rev(&input.owner, &input.repo, base_sha)
                                .await?;
                            let branch_name =
                                build_research_branch_name(issue_title, Some(input.issue_number));
                            let slug_part =
                                branch_name.strip_prefix("research/").unwrap_or(&branch_name);
                            let file_path = format!("docs/research/{slug_part}.md");
                            let content = format!(
                                "# {issue_title}\n\n- **Issue**: #{}\n- **Base**: `{base_sha}`\n\n{}\n",
                                input.issue_number,
                                turn.markdown_body.trim()
                            )
                            .into_bytes();
                            let (remote_url, is_local) =
                                self.resolve_remote_url(&input.owner, &input.repo);
                            let git_auth = self
                                .resolve_git_auth(&input.owner, &input.repo, is_local)
                                .await?;
                            let signer = self.load_signer()?;

                            let req = SignedFileCommitRequest {
                                mirror_path,
                                base_sha: base_sha.clone(),
                                branch_name: branch_name.clone(),
                                file_path,
                                content,
                                commit_message: format!(
                                    "docs(research): record findings for #{} ({branch_name})\n",
                                    input.issue_number
                                ),
                                committer_name: self.cfg.committer_name.clone(),
                                committer_email: self.cfg.committer_email.clone(),
                                timestamp_secs: ts_secs,
                                remote_url,
                                auth: git_auth,
                            };
                            let commit_res = tokio::task::spawn_blocking(move || {
                                publish_signed_file_commit_on_base(&req, &signer)
                            })
                            .await
                            .map_err(|e| {
                                ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "publish_signed_file_commit_on_base panicked: {e}"
                                    )),
                                ))
                            })?
                            .map_err(|e| {
                                ActivityError::Application(Box::new(
                                    ApplicationFailure::builder(format!(
                                        "publish_signed_file_commit_on_base failed: {e}"
                                    ))
                                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                                    .build(),
                                ))
                            })?;

                            committed_branch = Some(branch_name);
                            committed_head_sha = Some(commit_res.commit_sha);
                        }

                        // `wayfinder:research` opens ZERO PRs (`#48` AC 3); `Map` / `Grilling`
                        // domain-doc commits open one Draft PR idempotently (`#48` AC 2).
                        if let Some(ref branch) = committed_branch
                            && *mode != WayfinderTicketMode::Research
                        {
                            let existing_pr = self
                                .cfg
                                .github
                                .find_open_pr_for_branch(&input.owner, &input.repo, branch)
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error(
                                        "find_open_pr_for_branch(wayfinder)",
                                        err,
                                    )
                                })?;
                            let pr = match existing_pr {
                                Some(found) => found,
                                None => self
                                    .cfg
                                    .github
                                    .create_draft_pull_request(
                                        &input.owner,
                                        &input.repo,
                                        &CreatePullRequestRequest {
                                            title: format!(
                                                "docs(wayfinder): {} (#{})",
                                                issue_title, input.issue_number
                                            ),
                                            head: branch.clone(),
                                            base: base_branch.clone(),
                                            body: format!(
                                                "Part of #{}\n\n{}\n",
                                                input.issue_number,
                                                turn.markdown_body.trim()
                                            ),
                                            // Fix #62c: Under `autonomous_squash`, open Wayfinder
                                            // docs PRs ready so they flow cleanly through the 3
                                            // automated Brakes and Fix #61 host-signed squash merge.
                                            draft: *autonomy_mode != AutonomyMode::AutonomousSquash,
                                        },
                                    )
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error(
                                            "create_draft_pull_request(wayfinder)",
                                            err,
                                        )
                                    })?,
                            };
                            docs_pr_number = Some(pr.number);
                        }
                    }

                    // 2. Reconcile `turn.new_tickets` idempotently via `<!-- tsf-wayfinder-child -->`
                    //    markers, native GitHub Sub-issues (`issue.id`), `blocked_by` edges, and
                    //    concurrent kickoff of parallel AFK `wayfinder:research` / `wayfinder:grilling`.
                    let mut did_first_mutation = false;
                    let mut reconciled_children = Vec::with_capacity(ordered.len());
                    let mut started_child_issues = Vec::new();

                    if !ordered.is_empty() {
                        let (existing_subs, linked_sub_issue_ids) = self
                            .collect_wayfinder_sub_issues(
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                            )
                            .await?;
                        let mut existing_by_slug: BTreeMap<String, SubIssueSummary> =
                            BTreeMap::new();
                        for sub in existing_subs {
                            if let Some(m) = parse_wayfinder_child_marker(&sub.body)
                                && m.parent_issue_number == input.issue_number
                            {
                                existing_by_slug.entry(m.node_slug).or_insert(sub);
                            } else if let Some(m) = parse_decompose_marker(&sub.body)
                                && m.parent_issue_number == input.issue_number
                            {
                                existing_by_slug.entry(m.node_slug).or_insert(sub);
                            }
                        }

                        let mut resolved_by_slug: BTreeMap<
                            String,
                            (SubIssueSummary, WayfinderChildKind, String),
                        > = BTreeMap::new();

                        // Pass 1: Topologically create/reconcile sub-issues and link via `issue.id`.
                        for item in &ordered {
                            let child = &turn.new_tickets[item.child_index];
                            let kind = item.kind;
                            let target_label = kind.initial_label(*autonomy_mode);
                            let contract_sha256 =
                                child.contract.as_ref().map(compute_contract_sha256);
                            let mut blocker_issue_numbers: Vec<u64> = child
                                .depends_on
                                .iter()
                                .filter_map(|dep| {
                                    resolved_by_slug.get(dep).map(|(s, _, _)| s.number)
                                })
                                .collect();
                            for &ext_num in &child.external_blocked_by {
                                if let Ok(n) = u64::try_from(ext_num)
                                    && n > 0
                                    && n != input.issue_number
                                    && !blocker_issue_numbers.contains(&n)
                                {
                                    blocker_issue_numbers.push(n);
                                }
                            }
                            let stamped_body = render_wayfinder_child_issue_body(
                                input.issue_number,
                                child,
                                kind,
                                child.contract.as_ref(),
                                &blocker_issue_numbers,
                            );

                            let (mut summary, created) =
                                if let Some(existing) = existing_by_slug.get(&child.id) {
                                    let updated = if existing.title != child.title
                                        || existing.body != stamped_body
                                    {
                                        self.pace_before_next_mutation(&mut did_first_mutation)
                                            .await;
                                        self.cfg
                                            .github
                                            .update_issue_ticket(
                                                &input.owner,
                                                &input.repo,
                                                existing.number,
                                                &child.title,
                                                &stamped_body,
                                            )
                                            .await
                                            .map_err(|err| {
                                                github_error_to_activity_error(
                                                    "update_issue_ticket(wayfinder)",
                                                    err,
                                                )
                                            })?
                                    } else {
                                        existing.clone()
                                    };
                                    if updated.state.eq_ignore_ascii_case("open")
                                        && !updated.labels.iter().any(|l| l == target_label)
                                        && (kind != WayfinderChildKind::Implementation
                                            || (*autonomy_mode == AutonomyMode::HumanMerge
                                                && !updated.labels.iter().any(|l| l == "tsf:ready")))
                                    {
                                        self.pace_before_next_mutation(&mut did_first_mutation)
                                            .await;
                                        self.cfg
                                            .github
                                            .add_labels(
                                                &input.owner,
                                                &input.repo,
                                                updated.number,
                                                &[target_label.to_string()],
                                            )
                                            .await
                                            .map_err(|err| {
                                                github_error_to_activity_error(
                                                    "add_labels(wayfinder_child)",
                                                    err,
                                                )
                                            })?;
                                    }
                                    (updated, false)
                                } else {
                                    let create_labels = if kind == WayfinderChildKind::Implementation
                                        && *autonomy_mode == AutonomyMode::AutonomousSquash
                                    {
                                        // Defer `tsf:ready` until Pass 3 AFTER `blocked_by` edges are wired!
                                        Vec::new()
                                    } else {
                                        vec![target_label.to_string()]
                                    };
                                    self.pace_before_next_mutation(&mut did_first_mutation)
                                        .await;
                                    let created_issue = self
                                        .cfg
                                        .github
                                        .create_sub_issue_ticket(
                                            &input.owner,
                                            &input.repo,
                                            &child.title,
                                            &stamped_body,
                                            &create_labels,
                                        )
                                        .await
                                        .map_err(|err| {
                                            github_error_to_activity_error(
                                                "create_sub_issue_ticket(wayfinder)",
                                                err,
                                            )
                                        })?;
                                    (created_issue, true)
                                };

                            if !linked_sub_issue_ids.contains(&summary.id) {
                                self.pace_before_next_mutation(&mut did_first_mutation)
                                    .await;
                                self.cfg
                                    .github
                                    .add_sub_issue_link(
                                        &input.owner,
                                        &input.repo,
                                        input.issue_number,
                                        summary.id,
                                    )
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error(
                                            "add_sub_issue_link(wayfinder)",
                                            err,
                                        )
                                    })?;
                            }

                            summary.body = stamped_body;
                            resolved_by_slug.insert(
                                child.id.clone(),
                                (summary.clone(), kind, target_label.to_string()),
                            );
                            reconciled_children.push(ReconciledWayfinderChildSummary {
                                node_slug: child.id.clone(),
                                kind,
                                issue_number: summary.number,
                                issue_database_id: summary.id,
                                title: child.title.clone(),
                                created,
                                blocked_by_issue_numbers: blocker_issue_numbers,
                                initial_label: target_label.to_string(),
                                contract_sha256,
                            });
                        }

                        // Pass 2: Wire native `blocked_by` edges using numeric database `issue.id`.
                        let mut external_issue_db_ids: BTreeMap<u64, Option<u64>> = BTreeMap::new();
                        for item in &ordered {
                            let child = &turn.new_tickets[item.child_index];
                            if child.depends_on.is_empty() && child.external_blocked_by.is_empty() {
                                continue;
                            }
                            let (child_summary, _, _) = &resolved_by_slug[&child.id];
                            let existing_blockers = self
                                .cfg
                                .github
                                .list_blocked_by_dependencies(
                                    &input.owner,
                                    &input.repo,
                                    child_summary.number,
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error(
                                        "list_blocked_by_dependencies(wayfinder)",
                                        err,
                                    )
                                })?;
                            let mut existing_ids: BTreeSet<u64> =
                                existing_blockers.iter().map(|b| b.id).collect();
                            for dep_slug in &child.depends_on {
                                let (blocker, _, _) = &resolved_by_slug[dep_slug];
                                if existing_ids.insert(blocker.id) {
                                    self.pace_before_next_mutation(&mut did_first_mutation)
                                        .await;
                                    self.cfg
                                        .github
                                        .add_blocked_by_dependency(
                                            &input.owner,
                                            &input.repo,
                                            child_summary.number,
                                            blocker.id,
                                        )
                                        .await
                                        .map_err(|err| {
                                            github_error_to_activity_error(
                                                "add_blocked_by_dependency(wayfinder)",
                                                err,
                                            )
                                        })?;
                                }
                            }
                            for &ext_num_i64 in &child.external_blocked_by {
                                let Ok(ext_num) = u64::try_from(ext_num_i64) else {
                                    continue;
                                };
                                if ext_num == 0
                                    || ext_num == child_summary.number
                                    || ext_num == input.issue_number
                                {
                                    continue;
                                }
                                let cached_id = if let Some(&entry) =
                                    external_issue_db_ids.get(&ext_num)
                                {
                                    entry
                                } else {
                                    let fetched = self
                                        .cfg
                                        .github
                                        .get_issue_database_id(&input.owner, &input.repo, ext_num)
                                        .await
                                        .map_err(|err| {
                                            github_error_to_activity_error(
                                                "get_issue_database_id(wayfinder)",
                                                err,
                                            )
                                        })?;
                                    external_issue_db_ids.insert(ext_num, fetched);
                                    fetched
                                };
                                if let Some(ext_db_id) = cached_id
                                    && existing_ids.insert(ext_db_id)
                                {
                                    self.pace_before_next_mutation(&mut did_first_mutation)
                                        .await;
                                    self.cfg
                                        .github
                                        .add_blocked_by_dependency(
                                            &input.owner,
                                            &input.repo,
                                            child_summary.number,
                                            ext_db_id,
                                        )
                                        .await
                                        .map_err(|err| {
                                            github_error_to_activity_error(
                                                "add_blocked_by_dependency(wayfinder_external)",
                                                err,
                                            )
                                        })?;
                                }
                            }
                        }

                        // Pass 3: Kick off unblocked `wayfinder:research`, `wayfinder:grilling`,
                        // and (under `autonomous_squash`) `Implementation` children concurrently.
                        for item in &ordered {
                            let child = &turn.new_tickets[item.child_index];
                            let (summary, kind, target_label) = &resolved_by_slug[&child.id];
                            if !summary.state.eq_ignore_ascii_case("open") {
                                continue;
                            }
                            let open_blockers = self
                                .cfg
                                .github
                                .count_open_blockers(&input.owner, &input.repo, summary.number)
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error(
                                        "count_open_blockers(wayfinder_kickoff)",
                                        err,
                                    )
                                })?;
                            if open_blockers > 0 {
                                continue;
                            }

                            if *kind == WayfinderChildKind::Implementation
                                && *autonomy_mode == AutonomyMode::AutonomousSquash
                                && !summary.labels.iter().any(|l| l == "tsf:ready")
                            {
                                self.pace_before_next_mutation(&mut did_first_mutation)
                                    .await;
                                self.cfg
                                    .github
                                    .add_labels(
                                        &input.owner,
                                        &input.repo,
                                        summary.number,
                                        &["tsf:ready".to_string()],
                                    )
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error(
                                            "add_labels(wayfinder_ready)",
                                            err,
                                        )
                                    })?;
                            }

                            if *kind != WayfinderChildKind::Implementation
                                || target_label == "tsf:ready"
                            {
                                self.kickoff_unblocked_child(
                                    &input,
                                    summary,
                                    *kind,
                                    *autonomy_mode,
                                    *default_pool,
                                    *max_project_workitems,
                                    operator_login,
                                    base_branch,
                                    branch_prefix,
                                )
                                .await?;
                                started_child_issues.push(summary.number);
                            }
                        }
                    }

                    // 3. Apply `AskRound` vs `ResolveTicket` issue/comment/close effects.
                    let mut ticket_closed = false;
                    let mut ready_for_decompose = false;
                    let mut updated_issue_body_sha256: Option<String> = None;

                    match turn.action {
                        WayfinderAction::AskRound => {
                            let ask_comment = render_wayfinder_ask_round_comment(
                                operator_login,
                                *prompt_rev,
                                issue_body_sha256,
                                &turn.markdown_body,
                            );
                            let marker = format!(
                                "<!-- tsf-wayfinder-turn: action=ask_round prompt_rev={prompt_rev} issue_body_sha256={issue_body_sha256} -->"
                            );
                            self.post_comment_if_marker_absent(
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                &marker,
                                &ask_comment,
                            )
                            .await?;
                        }
                        WayfinderAction::ResolveTicket => match mode {
                            WayfinderTicketMode::Map => {
                                if turn.map_ready_for_decompose {
                                    let current_issue = self
                                        .cfg
                                        .github
                                        .get_issue(&input.owner, &input.repo, input.issue_number)
                                        .await
                                        .map_err(|err| {
                                            github_error_to_activity_error(
                                                "get_issue(wayfinder_resolve_map)",
                                                err,
                                            )
                                        })?;
                                    let new_body = render_wayfinder_destination_spec_body(
                                        &current_issue.body,
                                        &turn.markdown_body,
                                    );
                                    let updated = self
                                        .cfg
                                        .github
                                        .update_issue_ticket(
                                            &input.owner,
                                            &input.repo,
                                            input.issue_number,
                                            &current_issue.title,
                                            &new_body,
                                        )
                                        .await
                                        .map_err(|err| {
                                            github_error_to_activity_error(
                                                "update_issue_ticket(wayfinder_resolve_map)",
                                                err,
                                            )
                                        })?;
                                    updated_issue_body_sha256 =
                                        Some(compute_issue_body_sha256(&updated.body));
                                    ready_for_decompose = true;
                                    if *auto_decompose_after_wayfinder {
                                        self.cfg
                                            .github
                                            .add_labels(
                                                &input.owner,
                                                &input.repo,
                                                input.issue_number,
                                                &["tsf:decompose".into()],
                                            )
                                            .await
                                            .map_err(|err| {
                                                github_error_to_activity_error(
                                                    "add_labels(wayfinder_auto_decompose)",
                                                    err,
                                                )
                                            })?;
                                    }
                                }
                            }
                            WayfinderTicketMode::Grilling => {
                                self.cfg
                                    .github
                                    .close_issue(&input.owner, &input.repo, input.issue_number)
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error(
                                            "close_issue(wayfinder_grilling)",
                                            err,
                                        )
                                    })?;
                                ticket_closed = true;

                                if let Some(parent_num) =
                                    parent_issue_number.filter(|&p| p != input.issue_number)
                                {
                                    let decision_comment =
                                        render_wayfinder_grilling_decision_comment(
                                            input.issue_number,
                                            committed_branch
                                                .as_deref()
                                                .map(|b| (b, docs_pr_number)),
                                            &turn.markdown_body,
                                        );
                                    let marker = format!(
                                        "{WAYFINDER_DECISION_MARKER_PREFIX} issue={} -->",
                                        input.issue_number
                                    );
                                    self.post_comment_if_marker_absent(
                                        &input.owner,
                                        &input.repo,
                                        parent_num,
                                        &marker,
                                        &decision_comment,
                                    )
                                    .await?;
                                }
                            }
                            WayfinderTicketMode::Research => {
                                let branch = committed_branch
                                    .as_deref()
                                    .unwrap_or("research/completed");
                                let sha = committed_head_sha.as_deref().unwrap_or(base_sha);
                                let report_comment = render_wayfinder_research_completion_comment(
                                    input.issue_number,
                                    branch,
                                    sha,
                                    &turn.markdown_body,
                                );
                                let marker = format!(
                                    "{WAYFINDER_RESEARCH_REPORT_MARKER_PREFIX} issue={} ",
                                    input.issue_number
                                );
                                self.post_comment_if_marker_absent(
                                    &input.owner,
                                    &input.repo,
                                    input.issue_number,
                                    &marker,
                                    &report_comment,
                                )
                                .await?;

                                self.cfg
                                    .github
                                    .close_issue(&input.owner, &input.repo, input.issue_number)
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error(
                                            "close_issue(wayfinder_research)",
                                            err,
                                        )
                                    })?;
                                ticket_closed = true;

                                if let Some(parent_num) =
                                    parent_issue_number.filter(|&p| p != input.issue_number)
                                {
                                    self.post_comment_if_marker_absent(
                                        &input.owner,
                                        &input.repo,
                                        parent_num,
                                        &marker,
                                        &report_comment,
                                    )
                                    .await?;
                                }
                            }
                        },
                    }

                    let pinned_md = render_wayfinder_pinned_summary(&WayfinderPinnedSummaryInput {
                        issue_number: input.issue_number,
                        mode: *mode,
                        action: turn.action,
                        prompt_rev: *prompt_rev,
                        committed_branch: committed_branch.as_deref(),
                        docs_pr_number,
                        spawned: &reconciled_children,
                        ready_for_decompose,
                        auto_chaining_to_decompose: ready_for_decompose
                            && *auto_decompose_after_wayfinder,
                    });
                    self.record_wayfinder_run(
                        &input,
                        *mode,
                        None,
                        Some(base_sha.clone()),
                        committed_head_sha.clone(),
                        &pinned_md,
                        false,
                    )?;
                    let pinned_comment_id = self
                        .cfg
                        .github
                        .upsert_pinned_status_comment(
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            &pinned_md,
                        )
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error(
                                "upsert_pinned_status_comment(wayfinder)",
                                err,
                            )
                        })?;

                    Ok(PublishWayfinderEffectsOutput {
                        run_id: input.run_id,
                        committed_branch,
                        committed_head_sha,
                        docs_pr_number,
                        reconciled_children,
                        started_child_issues,
                        ticket_closed,
                        ready_for_decompose,
                        updated_issue_body_sha256,
                        pinned_comment_id: Some(pinned_comment_id),
                        fault_code: None,
                        fault_detail: None,
                    })
                }

                WayfinderEffectKind::QuotaPaused {
                    mode,
                    resets_at_ms,
                    escalate_needs_human,
                    operator_login,
                    reason,
                } => {
                    self.record_wayfinder_run(
                        &input,
                        *mode,
                        Some(FaultCode::QuotaExhausted),
                        None,
                        None,
                        reason,
                        false,
                    )?;
                    let pinned_comment_id = if *escalate_needs_human {
                        self.cfg
                            .github
                            .add_labels(
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                &["needs-human".into(), "tsf:paused-ops".into()],
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("add_labels(wayfinder_quota)", err)
                            })?;
                        let reset_utc = tsf_policy::workitem::format_quota_reset_utc(*resets_at_ms);
                        self.cfg
                            .github
                            .create_issue_comment(
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                &format!(
                                    "@{operator_login} Wayfinder paused on quota exhaustion: {reason} (resets at `{reset_utc}`)"
                                ),
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error(
                                    "create_issue_comment(wayfinder_quota)",
                                    err,
                                )
                            })?;
                        None
                    } else {
                        let reset_utc = tsf_policy::workitem::format_quota_reset_utc(*resets_at_ms);
                        Some(
                            self.cfg
                                .github
                                .upsert_pinned_status_comment(
                                    &input.owner,
                                    &input.repo,
                                    input.issue_number,
                                    &input.workitem_id,
                                    &format!(
                                        "Wayfinder sleeping until quota reset (`{reset_utc}`): {reason}"
                                    ),
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error(
                                        "upsert_pinned_status_comment(wayfinder_quota)",
                                        err,
                                    )
                                })?,
                        )
                    };

                    Ok(PublishWayfinderEffectsOutput {
                        run_id: input.run_id,
                        committed_branch: None,
                        committed_head_sha: None,
                        docs_pr_number: None,
                        reconciled_children: Vec::new(),
                        started_child_issues: Vec::new(),
                        ticket_closed: false,
                        ready_for_decompose: false,
                        updated_issue_body_sha256: None,
                        pinned_comment_id,
                        fault_code: None,
                        fault_detail: None,
                    })
                }

                WayfinderEffectKind::Fault {
                    mode,
                    fault_code,
                    message,
                    loud_escalation,
                    operator_login,
                    add_labels,
                    trigger_global_ops,
                } => {
                    self.record_wayfinder_run(
                        &input,
                        *mode,
                        Some(*fault_code),
                        None,
                        None,
                        message,
                        *trigger_global_ops,
                    )?;
                    if !add_labels.is_empty() {
                        self.cfg
                            .github
                            .add_labels(&input.owner, &input.repo, input.issue_number, add_labels)
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("add_labels(wayfinder_fault)", err)
                            })?;
                    }
                    let pinned_comment_id = if *loud_escalation {
                        self.cfg
                            .github
                            .create_issue_comment(
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                &format!(
                                    "@{operator_login} Wayfinder (`{}`) halted (`{}`): {message}",
                                    mode.label_name(),
                                    fault_code.as_str()
                                ),
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error(
                                    "create_issue_comment(wayfinder_fault)",
                                    err,
                                )
                            })?;
                        None
                    } else {
                        Some(
                            self.cfg
                                .github
                                .upsert_pinned_status_comment(
                                    &input.owner,
                                    &input.repo,
                                    input.issue_number,
                                    &input.workitem_id,
                                    &format!(
                                        "Wayfinder (`{}`) halted (`{}`): {message}",
                                        mode.label_name(),
                                        fault_code.as_str()
                                    ),
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error(
                                        "upsert_pinned_status_comment(wayfinder_fault)",
                                        err,
                                    )
                                })?,
                        )
                    };

                    if *trigger_global_ops
                        && let Some(sink) = &self.cfg.ops_sink
                    {
                        let _ = sink
                            .report_ops_fault(OpsFaultReport {
                                fault_code: *fault_code,
                                summary: format!(
                                    "Wayfinder fault on {}/{} #{}",
                                    input.owner, input.repo, input.issue_number
                                ),
                                detail: message.clone(),
                                occurred_at_utc: current_utc_rfc3339(),
                            })
                            .await;
                    }

                    Ok(PublishWayfinderEffectsOutput {
                        run_id: input.run_id,
                        committed_branch: None,
                        committed_head_sha: None,
                        docs_pr_number: None,
                        reconciled_children: Vec::new(),
                        started_child_issues: Vec::new(),
                        ticket_closed: false,
                        ready_for_decompose: false,
                        updated_issue_body_sha256: None,
                        pinned_comment_id,
                        fault_code: Some(*fault_code),
                        fault_detail: Some(message.clone()),
                    })
                }
            }
        })
    }
}
