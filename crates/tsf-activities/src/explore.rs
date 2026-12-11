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
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::github::{HumanSurface, OpsFaultReport};
use tsf_adapters::ledger::{EventInsert, RunFtsEntry, RunRecord, RunsLedger};
use tsf_adapters::time::{current_unix_ms, current_utc_rfc3339};
use tsf_policy::explore::{
    EXPLORE_REPORT_BLOCK_SCHEMA, ExploreCommentRenderInput, ExploreDispositionInput,
    ExplorePromptInput, build_explore_prompt_packet, build_explore_system_prompt,
    evaluate_explore_disposition, has_explore_run_marker, render_explore_comment,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::implement::{
    MAX_DISCOVERIES_COUNT, PromptCommentInput, PromptDiscoveryInput, is_bot_status_comment,
};
use tsf_policy::mcp::ExploreOutcome;
use tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN;
use tsf_workflows::activities::{
    BrokerContextItemDto, BrokerContextSnapshot, ExploreEffectKind, FetchExploreContextInput,
    FetchExploreContextOutput, PublishExploreEffectsInput, PublishExploreEffectsOutput,
};

use crate::{OpsAlertSink, github_error_to_activity_error};

/// Injectable execution seam for `OrchestratorActivities::fetch_explore_context`.
pub trait ExploreContextFetcher: Send + Sync {
    fn fetch_explore_context<'a>(
        &'a self,
        input: FetchExploreContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchExploreContextOutput, ActivityError>> + Send + 'a>>;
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
    github: Arc<dyn HumanSurface>,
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
            github,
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

            let issue = self
                .github
                .get_issue(&input.owner, &input.repo, input.issue_number)
                .await
                .map_err(|err| github_error_to_activity_error("get_issue(explore)", err))?;

            let gh_comments = self
                .github
                .list_issue_comments(&input.owner, &input.repo, input.issue_number)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("list_issue_comments(explore)", err)
                })?;

            let has_tsf_intake_label = issue.labels.iter().any(|l| l == "tsf:intake");
            let has_tsf_ready_label = issue.labels.iter().any(|l| l == "tsf:ready");
            let has_tsf_explore_label = issue.labels.iter().any(|l| l == "tsf:explore");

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

            let base_sha = match self
                .github
                .get_branch_sha(&input.owner, &input.repo, &input.base_branch)
                .await
                .map_err(|err| github_error_to_activity_error("get_branch_sha(explore)", err))?
            {
                Some(sha) => sha,
                None => {
                    let mirrors = BareMirrorStore::in_state_dir(&self.state_dir);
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

            let packet = build_explore_prompt_packet(&ExplorePromptInput {
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                issue_number: input.issue_number,
                title: issue.title.clone(),
                body: issue.body,
                base_branch: input.base_branch.clone(),
                base_sha: base_sha.clone(),
                mode: input.mode,
                operator_login,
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
                issue_title: issue.title,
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
                    pr_threads: Vec::new(),
                    commits: Vec::new(),
                    pr_prose: Vec::new(),
                    check_logs: BTreeMap::new(),
                    stage2_ui_grant: Default::default(),
                },
                existing_contract_sha256: packet.contract_sha256,
                existing_verification_contract: packet.verification_contract,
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

/// Production retryable `PublishExploreEffects` executor on `orchestrator` (`#47`).
pub struct LiveExploreEffectsPublisher {
    cfg: ExplorePublisherConfig,
}

impl LiveExploreEffectsPublisher {
    pub fn new(cfg: ExplorePublisherConfig) -> Self {
        Self { cfg }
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
        let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");

        let existing_event_id = guard.get_run(&run_id_str).ok().flatten().and_then(|det| {
            det.events
                .iter()
                .find(|e| {
                    e.block_schema == EXPLORE_REPORT_BLOCK_SCHEMA || e.block_schema == "ops-fault@1"
                })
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
            effort: Some("high".into()),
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
                        .cfg
                        .github
                        .list_issue_comments(&input.owner, &input.repo, input.issue_number)
                        .await
                        .ok()
                        .and_then(|list| {
                            list.into_iter()
                                .find(|c| has_explore_run_marker(&c.body, &run_id_str))
                                .map(|c| c.id)
                        });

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
                                .cfg
                                .github
                                .create_comment(
                                    &input.owner,
                                    &input.repo,
                                    input.issue_number,
                                    &comment_md,
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error("create_comment(explore)", err)
                                })?;
                            Some(cid)
                        }
                    };

                    // 2. Apply label mutations (NEVER closing the issue!).
                    if plan.promote_intake_to_ready {
                        self.cfg
                            .github
                            .add_labels(
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                &["tsf:ready".into()],
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error(
                                    "add_labels(explore tsf:ready)",
                                    err,
                                )
                            })?;
                        let _ = self
                            .cfg
                            .github
                            .remove_label(
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                "tsf:intake",
                            )
                            .await;
                    }
                    if plan.apply_needs_human {
                        self.cfg
                            .github
                            .add_labels(
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                &["needs-human".into()],
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error(
                                    "add_labels(explore needs-human)",
                                    err,
                                )
                            })?;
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
                        ExploreOutcome::NeedsClarification => format!(
                            "`Explore` (`{run_id_str}`) parked at `PolicyStop:NeedsClarification` (`prompt_rev={prompt_rev}`, `0` epoch strikes)."
                        ),
                        ExploreOutcome::RecommendClose => format!(
                            "`Explore` (`{run_id_str}`) recommended close (`needs-human`); awaiting operator decision."
                        ),
                    };
                    let pinned_comment_id = self
                        .cfg
                        .github
                        .upsert_pinned_status_comment(
                            &input.owner,
                            &input.repo,
                            input.issue_number,
                            &input.workitem_id,
                            &status_msg,
                        )
                        .await
                        .ok();

                    // 4. Persist `runs` + `runs_fts` + `explore-report@1` event idempotently.
                    let stamped_contract_sha256 = plan
                        .stamped_contract
                        .as_ref()
                        .map(|c| c.contract_sha256.clone());
                    let stamped_contract = plan.stamped_contract.map(|c| c.contract);

                    let outcome_str = match proposal.outcome {
                        ExploreOutcome::ReadyWithFindings => "ready_with_findings",
                        ExploreOutcome::NeedsClarification => "needs_clarification",
                        ExploreOutcome::RecommendClose => "recommend_close",
                    };
                    let event = EventInsert {
                        project_id: input.project_id.clone(),
                        channel_path: format!("{}/tickets", input.project_id),
                        thread_id: input.workitem_id.clone(),
                        workitem_id: Some(input.workitem_id.clone()),
                        run_ulid: Some(run_id_str),
                        block_schema: EXPLORE_REPORT_BLOCK_SCHEMA.into(),
                        actionable: plan.event_actionable,
                        prompt_rev: plan.apply_needs_human.then_some(i64::from(*prompt_rev)),
                        issue_body_sha256: Some(issue_body_sha256.clone()),
                        payload_json: json!({
                            "issue_number": input.issue_number,
                            "mode": mode.as_str(),
                            "outcome": outcome_str,
                            "close_reason": proposal.close_reason,
                            "repro_cmd": proposal.repro_cmd,
                            "contract_sha256": stamped_contract_sha256,
                            "promoted_to_ready": plan.promote_intake_to_ready,
                            "proceed_to_implement": plan.proceed_to_implement,
                            "discoveries_recorded": input.discoveries_recorded,
                            "findings_md": proposal.findings_md,
                        })
                        .to_string(),
                        created_at_ms: input.finished_at_ms,
                    };
                    let event_id = self.record_ledger_run_and_event(
                        &input,
                        Some(base_sha.clone()),
                        plan.park_with_fault,
                        &status_msg,
                        &proposal.findings_md,
                        Some(event),
                    )?;

                    Ok(PublishExploreEffectsOutput {
                        run_id: input.run_id,
                        comment_id,
                        pinned_comment_id,
                        stamped_contract,
                        stamped_contract_sha256,
                        promoted_to_ready: plan.promote_intake_to_ready,
                        proceed_to_implement: plan.proceed_to_implement,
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
                    let status_msg = format!(
                        "`Explore` (`{run_id_str}`) paused on `QuotaExhausted` (`resets_at_ms={resets_at_ms:?}`): {reason}"
                    );
                    let pinned_comment_id = self
                        .cfg
                        .github
                        .upsert_pinned_status_comment(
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
                            .cfg
                            .github
                            .add_labels(
                                &input.owner,
                                &input.repo,
                                input.issue_number,
                                &["needs-human".into()],
                            )
                            .await;
                        comment_id = self
                            .cfg
                            .github
                            .create_comment(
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
                            .cfg
                            .github
                            .add_labels(&input.owner, &input.repo, input.issue_number, add_labels)
                            .await;
                    }
                    let status_msg =
                        format!("`Explore` (`{run_id_str}`) halted (`{}`): {message}", fault_code.as_str());
                    let pinned_comment_id = self
                        .cfg
                        .github
                        .upsert_pinned_status_comment(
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
                            .cfg
                            .github
                            .create_comment(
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
                        && let Some(sink) = &self.cfg.ops_sink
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
                        applied_needs_human: add_labels.iter().any(|l| l == "needs-human"),
                        ledger_recorded: true,
                        event_id,
                    })
                }
            }
        })
    }
}
