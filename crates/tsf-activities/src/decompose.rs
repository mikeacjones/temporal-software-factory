//! Live `FetchDecomposeContext`, retryable `PublishDecomposeEffects`, and `/tsf approve-plan`
//! `ApproveDecomposePlan` executors on the `orchestrator` Task Queue (`#49`, Spec §2.1 #9,
//! §2.2 #4, §2.3, ADR-0012, ADR-0013).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::github::{HumanSurface, OpsFaultReport};
use tsf_adapters::github_subissues::SubIssueSummary;
use tsf_adapters::ledger::{EventInsert, RunFtsEntry, RunRecord, RunsLedger};
use tsf_adapters::time::{current_unix_ms, current_utc_rfc3339};
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::contract::compute_contract_sha256;
use tsf_policy::decompose::{
    DecomposeExistingSubIssue, DecomposePromptPacketInput, DecomposeSubIssuePromotionCandidate,
    PromotedFrontierChild, ReconciledDecomposeNodeSummary, build_decompose_prompt_packet,
    initial_decompose_child_label, parse_decompose_marker, plan_frontier_promotion,
    render_decompose_pinned_summary, render_decomposed_child_issue_body,
    topological_order_children,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::implement::{
    MAX_DISCOVERIES_COUNT, PromptCommentInput, PromptDiscoveryInput, compute_issue_body_sha256,
    is_bot_status_comment,
};
use tsf_policy::webhook::workitem_issue_workflow_id;
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::WorkflowTimingConfig;
use tsf_workflows::activities::{
    ApproveDecomposePlanInput, ApproveDecomposePlanOutput, BrokerContextItemDto,
    BrokerContextSnapshot, DecomposeEffectKind, FetchDecomposeContextInput,
    FetchDecomposeContextOutput, PublishDecomposeEffectsInput, PublishDecomposeEffectsOutput,
};
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflowInput};

use crate::webhook::WebhookTriggerClient;
use crate::{OpsAlertSink, github_error_to_activity_error};

/// Default inter-mutation pacing delay (`1_000ms` = `1s`) recommended by GitHub's secondary
/// rate-limit guidelines between consecutive content-creating REST mutations (`#49` AC 2).
pub const DEFAULT_GITHUB_MUTATION_PACING: Duration = Duration::from_millis(1_000);

/// Injectable pacing seam between consecutive GitHub write mutations (`#49` AC 2).
pub trait MutationPacer: Send + Sync {
    fn pace<'a>(&'a self, delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// Production `tokio::time::sleep` mutation pacer.
pub struct TokioSleepMutationPacer;

impl MutationPacer for TokioSleepMutationPacer {
    fn pace<'a>(&'a self, delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        })
    }
}

/// Injectable execution seam for `Decompose` and `/tsf approve-plan` activities on `orchestrator`.
pub trait DecomposeExecutor: Send + Sync {
    fn fetch_decompose_context<'a>(
        &'a self,
        input: FetchDecomposeContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchDecomposeContextOutput, ActivityError>> + Send + 'a>>;

    fn publish_decompose_effects<'a>(
        &'a self,
        input: PublishDecomposeEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishDecomposeEffectsOutput, ActivityError>> + Send + 'a>,
    >;

    fn approve_decompose_plan<'a>(
        &'a self,
        input: ApproveDecomposePlanInput,
    ) -> Pin<Box<dyn Future<Output = Result<ApproveDecomposePlanOutput, ActivityError>> + Send + 'a>>;
}

/// Configuration for [`LiveDecomposeExecutor`].
pub struct LiveDecomposeConfig {
    pub state_dir: PathBuf,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub github: Arc<dyn HumanSurface>,
    pub trigger_client: Option<Arc<dyn WebhookTriggerClient>>,
    pub ops_sink: Option<Arc<dyn OpsAlertSink>>,
}

/// Production `Decompose` & `/tsf approve-plan` executor implementing `<!-- tsf-decompose -->`
/// marker reconciliation, native GitHub Sub-issues (`issue.id`), native `blocked_by` edges
/// (`issue.id`), secondary rate-limit pacing, and unblocked frontier kickoff.
pub struct LiveDecomposeExecutor {
    cfg: LiveDecomposeConfig,
    mutation_pacing: Duration,
    pacer: Arc<dyn MutationPacer>,
}

impl LiveDecomposeExecutor {
    pub fn new(cfg: LiveDecomposeConfig) -> Self {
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

    fn record_decompose_run(
        &self,
        input: &PublishDecomposeEffectsInput,
        fault_code: Option<FaultCode>,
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
            task: "decompose".into(),
            tier: "heavy".into(),
            runner_pool: input.pool.as_str().into(),
            harness: input.harness.map(|h| h.as_str().to_string()),
            model: input.model.clone(),
            effort: Some("high".into()),
            epoch_id: i64::from(input.epoch_id),
            base_sha: None,
            head_sha: None,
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
                "RunsLedger::upsert_run(decompose) failed: {e}"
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

    #[allow(clippy::too_many_arguments)]
    async fn kickoff_frontier_children(
        &self,
        delivery_prefix: &str,
        project_id: &str,
        owner: &str,
        repo: &str,
        autonomy_mode: AutonomyMode,
        default_pool: RunnerPool,
        max_project_workitems: u32,
        operator_login: &str,
        base_branch: &str,
        branch_prefix: &str,
        frontier: &[PromotedFrontierChild],
    ) -> Result<Vec<u64>, ActivityError> {
        let Some(trigger) = &self.cfg.trigger_client else {
            return Ok(frontier.iter().map(|c| c.issue_number).collect());
        };

        let mut started = Vec::with_capacity(frontier.len());
        for child in frontier {
            let child_wf_id = workitem_issue_workflow_id(owner, repo, child.issue_number);
            let child_input = WorkItemWorkflowInput {
                workitem_id: child_wf_id.clone(),
                project_id: project_id.to_string(),
                owner: owner.to_string(),
                repo: repo.to_string(),
                kind: WorkItemKind::Delivery,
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
            let child_sig = WorkItemSignal {
                delivery_id: format!("{delivery_prefix}:child-{}", child.issue_number),
                event_type: "issues".into(),
                action: Some("labeled".into()),
                sender: Some("tsf-factory[bot]".into()),
                payload_summary: format!(
                    "decompose frontier kickoff for #{} ({})",
                    child.issue_number,
                    child.node_slug.as_deref().unwrap_or("child")
                ),
                issue_number: Some(child.issue_number),
                by_human: Some(false),
                label: Some("tsf:ready".into()),
                has_tsf_ready_label: Some(true),
                issue_body_sha256: Some(child.issue_body_sha256.clone()),
                ..Default::default()
            };
            trigger
                .signal_with_start_workitem(child_input, child_sig)
                .await
                .map_err(|msg| {
                    ActivityError::Application(Box::new(
                        ApplicationFailure::builder(format!(
                            "failed to dispatch frontier WorkItemWorkflow '{child_wf_id}': {msg}"
                        ))
                        .type_name(FaultCode::NetworkBlip.as_str().to_string())
                        .build(),
                    ))
                })?;
            started.push(child.issue_number);
        }

        Ok(started)
    }

    async fn collect_parent_sub_issues(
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
            .map_err(|err| github_error_to_activity_error("list_sub_issues", err))?;

        let linked_ids: BTreeSet<u64> = linked.iter().map(|i| i.id).collect();
        let mut combined_by_number: BTreeMap<u64, SubIssueSummary> = linked
            .into_iter()
            .map(|i| (i.number, i))
            .collect();

        // Crash-recovery scan: also pick up any already-created repository issue carrying
        // `<!-- tsf-decompose: parent=<parent_issue_number> node=<slug> -->` that crashed
        // before `POST /sub_issues` ran on an earlier retry attempt!
        let all_repo_issues = self
            .cfg
            .github
            .list_repo_issues_detailed(owner, repo)
            .await
            .map_err(|err| github_error_to_activity_error("list_repo_issues_detailed", err))?;
        for iss in all_repo_issues {
            if combined_by_number.contains_key(&iss.number) {
                continue;
            }
            if let Some(marker) = parse_decompose_marker(&iss.body)
                && marker.parent_issue_number == parent_issue_number
            {
                combined_by_number.insert(iss.number, iss);
            }
        }

        Ok((combined_by_number.into_values().collect(), linked_ids))
    }
}

impl DecomposeExecutor for LiveDecomposeExecutor {
    fn fetch_decompose_context<'a>(
        &'a self,
        input: FetchDecomposeContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchDecomposeContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let issue = self
                .cfg
                .github
                .get_issue(&input.owner, &input.repo, input.parent_issue_number)
                .await
                .map_err(|err| github_error_to_activity_error("get_issue(decompose)", err))?;

            let gh_comments = self
                .cfg
                .github
                .list_issue_comments(&input.owner, &input.repo, input.parent_issue_number)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("list_issue_comments(decompose)", err)
                })?;

            let (existing_subs, _) = self
                .collect_parent_sub_issues(&input.owner, &input.repo, input.parent_issue_number)
                .await?;

            let existing_sub_issues: Vec<DecomposeExistingSubIssue> = existing_subs
                .iter()
                .map(|sub| DecomposeExistingSubIssue {
                    issue_number: sub.number,
                    node_slug: parse_decompose_marker(&sub.body).map(|m| m.node_slug),
                    title: sub.title.clone(),
                    state: sub.state.clone(),
                })
                .collect();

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
                .map_err(|err| github_error_to_activity_error("get_branch_sha(decompose)", err))?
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

            let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
            let glossary_excerpt = mirrors
                .read_blob(&input.owner, &input.repo, &base_sha, "GLOSSARY.md")
                .ok()
                .flatten()
                .and_then(|bytes| String::from_utf8(bytes).ok());

            let broker_issue_comments: Vec<BrokerContextItemDto> = gh_comments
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

            let existing_sub_issues_count = existing_sub_issues.len();
            let packet = build_decompose_prompt_packet(&DecomposePromptPacketInput {
                owner: input.owner,
                repo: input.repo,
                parent_issue_number: input.parent_issue_number,
                title: issue.title.clone(),
                body: issue.body,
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
                adr_summary: None,
            });

            Ok(FetchDecomposeContextOutput {
                parent_issue_number: input.parent_issue_number,
                parent_issue_title: issue.title,
                issue_body_sha256: packet.issue_body_sha256,
                base_branch: input.base_branch,
                base_sha,
                prompt_packet_md: packet.markdown,
                existing_sub_issues_count,
                included_discoveries: packet.included_discoveries,
                broker_context: BrokerContextSnapshot {
                    issue_comments: broker_issue_comments,
                    pr_threads: Vec::new(),
                    commits: Vec::new(),
                    pr_prose: Vec::new(),
                    check_logs: BTreeMap::new(),
                },
            })
        })
    }

    fn publish_decompose_effects<'a>(
        &'a self,
        input: PublishDecomposeEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishDecomposeEffectsOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            match &input.effect {
                DecomposeEffectKind::Plan {
                    plan,
                    autonomy_mode,
                    max_project_workitems,
                    default_pool,
                    base_branch,
                    branch_prefix,
                    operator_login,
                    prompt_rev,
                    issue_body_sha256,
                } => {
                    let order = match topological_order_children(plan) {
                        Ok(ord) => ord,
                        Err(errs) => {
                            let detail = format!(
                                "DecomposePlan policy validation failed: {}",
                                errs.join("; ")
                            );
                            self.record_decompose_run(
                                &input,
                                Some(FaultCode::SchemaProposalInvalid),
                                &detail,
                                false,
                            )?;
                            let _ = self
                                .cfg
                                .github
                                .add_labels(
                                    &input.owner,
                                    &input.repo,
                                    input.parent_issue_number,
                                    &["needs-human".into(), "tsf:fault".into()],
                                )
                                .await;
                            let _ = self
                                .cfg
                                .github
                                .create_issue_comment(
                                    &input.owner,
                                    &input.repo,
                                    input.parent_issue_number,
                                    &format!("@{operator_login} {detail}"),
                                )
                                .await;
                            return Ok(PublishDecomposeEffectsOutput {
                                run_id: input.run_id,
                                reconciled_nodes: Vec::new(),
                                frontier_started: Vec::new(),
                                pinned_comment_id: None,
                                fault_code: Some(FaultCode::SchemaProposalInvalid),
                                fault_detail: Some(detail),
                            });
                        }
                    };

                    let (existing_subs, linked_sub_issue_ids) = self
                        .collect_parent_sub_issues(
                            &input.owner,
                            &input.repo,
                            input.parent_issue_number,
                        )
                        .await?;

                    let mut existing_by_slug: BTreeMap<String, SubIssueSummary> = BTreeMap::new();
                    for sub in existing_subs {
                        if let Some(marker) = parse_decompose_marker(&sub.body)
                            && marker.parent_issue_number == input.parent_issue_number
                        {
                            existing_by_slug.entry(marker.node_slug).or_insert(sub);
                        }
                    }

                    let mut did_first_mutation = false;
                    let mut resolved_by_slug: BTreeMap<String, SubIssueSummary> = BTreeMap::new();
                    let mut reconciled_nodes: Vec<ReconciledDecomposeNodeSummary> =
                        Vec::with_capacity(order.len());
                    let target_label = initial_decompose_child_label(*autonomy_mode);

                    // Pass 1: Topologically create/reconcile sub-issues and link them via `issue.id`.
                    // Under `autonomous_squash`, defer `tsf:ready` until Pass 3 AFTER `blocked_by` edges
                    // are wired so GitHub webhooks never observe an unblocked `tsf:ready` child early!
                    for &child_idx in &order {
                        let child = &plan.children[child_idx];
                        let contract = child
                            .contract
                            .as_ref()
                            .expect("topological_order_children verified contract presence");
                        let contract_sha256 = compute_contract_sha256(contract);

                        let blocker_issue_numbers: Vec<u64> = child
                            .depends_on
                            .iter()
                            .filter_map(|dep_slug| {
                                resolved_by_slug.get(dep_slug).map(|s| s.number)
                            })
                            .collect();

                        let stamped_body = render_decomposed_child_issue_body(
                            input.parent_issue_number,
                            child,
                            contract,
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
                                                "update_issue_ticket",
                                                err,
                                            )
                                        })?
                                } else {
                                    existing.clone()
                                };

                                if *autonomy_mode == AutonomyMode::HumanMerge
                                    && updated.state.eq_ignore_ascii_case("open")
                                    && !updated.labels.iter().any(|l| l == "tsf:intake")
                                    && !updated.labels.iter().any(|l| l == "tsf:ready")
                                {
                                    self.pace_before_next_mutation(&mut did_first_mutation)
                                        .await;
                                    self.cfg
                                        .github
                                        .add_labels(
                                            &input.owner,
                                            &input.repo,
                                            updated.number,
                                            &["tsf:intake".to_string()],
                                        )
                                        .await
                                        .map_err(|err| {
                                            github_error_to_activity_error(
                                                "add_labels(tsf:intake)",
                                                err,
                                            )
                                        })?;
                                }
                                (updated, false)
                            } else {
                                let create_labels: Vec<String> = match autonomy_mode {
                                    AutonomyMode::HumanMerge => vec!["tsf:intake".into()],
                                    AutonomyMode::AutonomousSquash => Vec::new(),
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
                                            "create_sub_issue_ticket",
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
                                    input.parent_issue_number,
                                    summary.id,
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error("add_sub_issue_link", err)
                                })?;
                        }

                        // Ensure local summary reflects `stamped_body` for SHA-256 computation.
                        summary.body = stamped_body;
                        resolved_by_slug.insert(child.id.clone(), summary.clone());
                        reconciled_nodes.push(ReconciledDecomposeNodeSummary {
                            node_slug: child.id.clone(),
                            issue_number: summary.number,
                            issue_database_id: summary.id,
                            title: child.title.clone(),
                            created,
                            blocked_by_issue_numbers: blocker_issue_numbers,
                            initial_label: target_label.into(),
                            contract_sha256,
                        });
                    }

                    // Pass 2: Wire native `blocked_by` dependency edges using numeric database `issue.id`!
                    for &child_idx in &order {
                        let child = &plan.children[child_idx];
                        if child.depends_on.is_empty() {
                            continue;
                        }
                        let child_summary = &resolved_by_slug[&child.id];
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
                                github_error_to_activity_error("list_blocked_by_dependencies", err)
                            })?;
                        let existing_blocker_ids: BTreeSet<u64> =
                            existing_blockers.iter().map(|b| b.id).collect();

                        for dep_slug in &child.depends_on {
                            let blocker = &resolved_by_slug[dep_slug];
                            if !existing_blocker_ids.contains(&blocker.id) {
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
                                            "add_blocked_by_dependency",
                                            err,
                                        )
                                    })?;
                            }
                        }
                    }

                    // Pass 3: Under `autonomous_squash`, apply `tsf:ready` (strictly AFTER `blocked_by` edges
                    // are live!) and kick off unblocked frontier items (`open_blockers == 0`).
                    let mut frontier_started = Vec::new();
                    if *autonomy_mode == AutonomyMode::AutonomousSquash {
                        let mut candidates = Vec::with_capacity(order.len());
                        for &child_idx in &order {
                            let child = &plan.children[child_idx];
                            let summary = &resolved_by_slug[&child.id];
                            let is_open = summary.state.eq_ignore_ascii_case("open");
                            let open_blockers = if is_open {
                                self.cfg
                                    .github
                                    .count_open_blockers(&input.owner, &input.repo, summary.number)
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error(
                                            "count_open_blockers(autonomous_decompose)",
                                            err,
                                        )
                                    })?
                            } else {
                                0
                            };
                            candidates.push(DecomposeSubIssuePromotionCandidate {
                                issue_number: summary.number,
                                node_slug: Some(child.id.clone()),
                                is_open,
                                labels: summary.labels.clone(),
                                open_blockers,
                                issue_body_sha256: compute_issue_body_sha256(&summary.body),
                            });
                        }

                        let promotion = plan_frontier_promotion(&candidates);
                        for num in &promotion.remove_intake_issue_numbers {
                            self.pace_before_next_mutation(&mut did_first_mutation)
                                .await;
                            self.cfg
                                .github
                                .remove_label(&input.owner, &input.repo, *num, "tsf:intake")
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error("remove_label(tsf:intake)", err)
                                })?;
                        }
                        for num in &promotion.add_ready_issue_numbers {
                            self.pace_before_next_mutation(&mut did_first_mutation)
                                .await;
                            self.cfg
                                .github
                                .add_labels(
                                    &input.owner,
                                    &input.repo,
                                    *num,
                                    &["tsf:ready".to_string()],
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error("add_labels(tsf:ready)", err)
                                })?;
                        }

                        frontier_started = self
                            .kickoff_frontier_children(
                                &format!("decompose-auto-{}", input.run_id),
                                &input.project_id,
                                &input.owner,
                                &input.repo,
                                *autonomy_mode,
                                *default_pool,
                                *max_project_workitems,
                                operator_login,
                                base_branch,
                                branch_prefix,
                                &promotion.unblocked_frontier,
                            )
                            .await?;
                    }

                    let pinned_md = render_decompose_pinned_summary(
                        input.parent_issue_number,
                        *autonomy_mode,
                        &reconciled_nodes,
                        &frontier_started,
                    );
                    self.record_decompose_run(&input, None, &pinned_md, false)?;

                    {
                        let now_ms = current_unix_ms();
                        let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                        let _ = guard.append_event(&EventInsert {
                            project_id: input.project_id.clone(),
                            channel_path: format!("{}/tickets", input.project_id),
                            thread_id: input.workitem_id.clone(),
                            workitem_id: Some(input.workitem_id.clone()),
                            run_ulid: Some(input.run_id.to_string()),
                            block_schema: "decompose-plan@1".into(),
                            actionable: *autonomy_mode == AutonomyMode::HumanMerge,
                            prompt_rev: Some(i64::from(*prompt_rev)),
                            issue_body_sha256: (!issue_body_sha256.is_empty())
                                .then(|| issue_body_sha256.clone()),
                            payload_json: serde_json::json!({
                                "parent_issue_number": input.parent_issue_number,
                                "autonomy_mode": autonomy_mode,
                                "rationale_md": plan.rationale_md,
                                "nodes": reconciled_nodes,
                                "frontier_started": frontier_started,
                            })
                            .to_string(),
                            created_at_ms: now_ms,
                        });
                    }

                    let pinned_comment_id = self
                        .cfg
                        .github
                        .upsert_pinned_status_comment(
                            &input.owner,
                            &input.repo,
                            input.parent_issue_number,
                            &input.workitem_id,
                            &pinned_md,
                        )
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error(
                                "upsert_pinned_status_comment(decompose)",
                                err,
                            )
                        })?;

                    Ok(PublishDecomposeEffectsOutput {
                        run_id: input.run_id,
                        reconciled_nodes,
                        frontier_started,
                        pinned_comment_id: Some(pinned_comment_id),
                        fault_code: None,
                        fault_detail: None,
                    })
                }

                DecomposeEffectKind::QuotaPaused {
                    resets_at_ms,
                    escalate_needs_human,
                    operator_login,
                    reason,
                } => {
                    self.record_decompose_run(
                        &input,
                        Some(FaultCode::QuotaExhausted),
                        reason,
                        false,
                    )?;
                    let pinned_comment_id = if *escalate_needs_human {
                        self.cfg
                            .github
                            .add_labels(
                                &input.owner,
                                &input.repo,
                                input.parent_issue_number,
                                &["needs-human".into(), "tsf:paused-ops".into()],
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("add_labels(quota)", err)
                            })?;
                        self.cfg
                            .github
                            .create_issue_comment(
                                &input.owner,
                                &input.repo,
                                input.parent_issue_number,
                                &format!(
                                    "@{operator_login} Decompose paused on quota exhaustion: {reason} (resets_at_ms={resets_at_ms:?})"
                                ),
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("create_issue_comment(quota)", err)
                            })?;
                        None
                    } else {
                        Some(
                            self.cfg
                                .github
                                .upsert_pinned_status_comment(
                                    &input.owner,
                                    &input.repo,
                                    input.parent_issue_number,
                                    &input.workitem_id,
                                    &format!(
                                        "Decompose sleeping until quota reset (`resets_at_ms={resets_at_ms:?}`): {reason}"
                                    ),
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error(
                                        "upsert_pinned_status_comment(quota)",
                                        err,
                                    )
                                })?,
                        )
                    };

                    Ok(PublishDecomposeEffectsOutput {
                        run_id: input.run_id,
                        reconciled_nodes: Vec::new(),
                        frontier_started: Vec::new(),
                        pinned_comment_id,
                        fault_code: None,
                        fault_detail: None,
                    })
                }

                DecomposeEffectKind::Fault {
                    fault_code,
                    message,
                    loud_escalation,
                    operator_login,
                    add_labels,
                    trigger_global_ops,
                } => {
                    self.record_decompose_run(
                        &input,
                        Some(*fault_code),
                        message,
                        *trigger_global_ops,
                    )?;
                    if !add_labels.is_empty() {
                        self.cfg
                            .github
                            .add_labels(
                                &input.owner,
                                &input.repo,
                                input.parent_issue_number,
                                add_labels,
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("add_labels(fault)", err)
                            })?;
                    }
                    let pinned_comment_id = if *loud_escalation {
                        self.cfg
                            .github
                            .create_issue_comment(
                                &input.owner,
                                &input.repo,
                                input.parent_issue_number,
                                &format!(
                                    "@{operator_login} Decompose halted (`{}`): {message}",
                                    fault_code.as_str()
                                ),
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("create_issue_comment(fault)", err)
                            })?;
                        None
                    } else {
                        Some(
                            self.cfg
                                .github
                                .upsert_pinned_status_comment(
                                    &input.owner,
                                    &input.repo,
                                    input.parent_issue_number,
                                    &input.workitem_id,
                                    &format!(
                                        "Decompose halted (`{}`): {message}",
                                        fault_code.as_str()
                                    ),
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error(
                                        "upsert_pinned_status_comment(fault)",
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
                                    "Decompose fault on {}/{} #{}",
                                    input.owner, input.repo, input.parent_issue_number
                                ),
                                detail: message.clone(),
                                occurred_at_utc: current_utc_rfc3339(),
                            })
                            .await;
                    }

                    Ok(PublishDecomposeEffectsOutput {
                        run_id: input.run_id,
                        reconciled_nodes: Vec::new(),
                        frontier_started: Vec::new(),
                        pinned_comment_id,
                        fault_code: Some(*fault_code),
                        fault_detail: Some(message.clone()),
                    })
                }
            }
        })
    }

    fn approve_decompose_plan<'a>(
        &'a self,
        input: ApproveDecomposePlanInput,
    ) -> Pin<Box<dyn Future<Output = Result<ApproveDecomposePlanOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let (subs, _) = self
                .collect_parent_sub_issues(&input.owner, &input.repo, input.parent_issue_number)
                .await?;

            let mut candidates = Vec::with_capacity(subs.len());
            for sub in &subs {
                let is_open = sub.state.eq_ignore_ascii_case("open");
                let open_blockers = if is_open {
                    self.cfg
                        .github
                        .count_open_blockers(&input.owner, &input.repo, sub.number)
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error(
                                "count_open_blockers(approve_plan)",
                                err,
                            )
                        })?
                } else {
                    0
                };
                candidates.push(DecomposeSubIssuePromotionCandidate {
                    issue_number: sub.number,
                    node_slug: parse_decompose_marker(&sub.body).map(|m| m.node_slug),
                    is_open,
                    labels: sub.labels.clone(),
                    open_blockers,
                    issue_body_sha256: compute_issue_body_sha256(&sub.body),
                });
            }

            let promotion = plan_frontier_promotion(&candidates);
            let mut did_first_mutation = false;

            for num in &promotion.remove_intake_issue_numbers {
                self.pace_before_next_mutation(&mut did_first_mutation)
                    .await;
                self.cfg
                    .github
                    .remove_label(&input.owner, &input.repo, *num, "tsf:intake")
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("remove_label(approve_plan)", err)
                    })?;
            }

            for num in &promotion.add_ready_issue_numbers {
                self.pace_before_next_mutation(&mut did_first_mutation)
                    .await;
                self.cfg
                    .github
                    .add_labels(&input.owner, &input.repo, *num, &["tsf:ready".to_string()])
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("add_labels(approve_plan)", err)
                    })?;
            }

            let started_frontier_issue_numbers = self
                .kickoff_frontier_children(
                    &format!("approve-plan-{}", input.run_id),
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    input.autonomy_mode,
                    input.default_pool,
                    input.max_project_workitems,
                    &input.operator_login,
                    &input.base_branch,
                    &input.branch_prefix,
                    &promotion.unblocked_frontier,
                )
                .await?;

            let promoted_refs: Vec<String> = promotion
                .promoted_issue_numbers
                .iter()
                .map(|n| format!("#{n}"))
                .collect();
            let frontier_refs: Vec<String> = started_frontier_issue_numbers
                .iter()
                .map(|n| format!("#{n}"))
                .collect();
            let summary_md = format!(
                "**Decompose Plan Approved** (`/tsf approve-plan` by @{})\n\n- Promoted to `tsf:ready`: {}\n- Unblocked frontier started: {}\n- Queued on `blocked_by`: {} sub-issue(s)",
                input.operator_login,
                if promoted_refs.is_empty() {
                    "none".into()
                } else {
                    promoted_refs.join(", ")
                },
                if frontier_refs.is_empty() {
                    "none".into()
                } else {
                    frontier_refs.join(", ")
                },
                promotion.blocked_issue_numbers.len()
            );

            {
                let now_ms = current_unix_ms();
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                let _ = guard.append_event(&EventInsert {
                    project_id: input.project_id.clone(),
                    channel_path: format!("{}/tickets", input.project_id),
                    thread_id: input.workitem_id.clone(),
                    workitem_id: Some(input.workitem_id.clone()),
                    run_ulid: Some(input.run_id.to_string()),
                    block_schema: "decompose-plan@1".into(),
                    actionable: false,
                    prompt_rev: None,
                    issue_body_sha256: None,
                    payload_json: serde_json::json!({
                        "parent_issue_number": input.parent_issue_number,
                        "approved": true,
                        "promoted_issue_numbers": promotion.promoted_issue_numbers,
                        "started_frontier_issue_numbers": started_frontier_issue_numbers,
                        "blocked_issue_numbers": promotion.blocked_issue_numbers,
                    })
                    .to_string(),
                    created_at_ms: now_ms,
                });
            }

            let pinned_comment_id = self
                .cfg
                .github
                .upsert_pinned_status_comment(
                    &input.owner,
                    &input.repo,
                    input.parent_issue_number,
                    &input.workitem_id,
                    &summary_md,
                )
                .await
                .map_err(|err| {
                    github_error_to_activity_error(
                        "upsert_pinned_status_comment(approve_plan)",
                        err,
                    )
                })?;

            Ok(ApproveDecomposePlanOutput {
                parent_issue_number: input.parent_issue_number,
                promoted_issue_numbers: promotion.promoted_issue_numbers,
                started_frontier_issue_numbers,
                blocked_issue_numbers: promotion.blocked_issue_numbers,
                pinned_comment_id: Some(pinned_comment_id),
            })
        })
    }
}
