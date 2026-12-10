//! Shared webhook ingestion, `webhook_deliveries` deduplication (`7d` TTL),
//! Temporal `signal_with_start` dispatching, and `GET /app/hook/deliveries`
//! missed-delivery replay pipeline (Spec §1.2, §1.6, §2.1, ADR-0004).

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use temporalio_client::{Client, WorkflowStartOptions};
use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use thiserror::Error;
use tsf_adapters::github::{
    GitHubError, OpsFaultReport, WebhookDeliverySource, parse_rfc3339_utc_secs,
};
use tsf_adapters::ledger::{LedgerError, RunsLedger, WebhookDeliveryRow};
use tsf_adapters::time::{current_unix_secs, current_utc_rfc3339};
use tsf_policy::config::{AutonomyMode, ProjectsConfig, RunnerPool};
use tsf_policy::fault::FaultCode;
use tsf_policy::webhook::{
    RoutedWebhookDetail, WebhookDropReason, WebhookRouteDecision, WebhookRouteError,
    route_github_webhook,
};
use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};
use tsf_workflows::activities::{ReplayMissedWebhooksInput, ReplayMissedWebhooksOutput};
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput};
use tsf_workflows::{ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

use crate::{OpsAlertSink, WebhookReplayExecutor};

/// Deduplication retention window for `webhook_deliveries` (`7 days` in milliseconds, Spec §1.6).
pub const WEBHOOK_DELIVERY_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// Default page size when polling `GET /app/hook/deliveries`.
pub const DEFAULT_REPLAY_PER_PAGE: u32 = 100;

/// Trait seam for loading the current enrolled `ProjectsConfig` (`projects.toml`).
pub trait ProjectsProvider: Send + Sync {
    fn load_projects(&self) -> Result<ProjectsConfig, String>;
}

/// Static in-memory `ProjectsProvider` for deterministic tests.
#[derive(Debug, Clone)]
pub struct StaticProjectsProvider {
    config: ProjectsConfig,
}

impl StaticProjectsProvider {
    pub fn new(config: ProjectsConfig) -> Self {
        Self { config }
    }
}

impl ProjectsProvider for StaticProjectsProvider {
    fn load_projects(&self) -> Result<ProjectsConfig, String> {
        Ok(self.config.clone())
    }
}

/// Reloads `projects.toml` from disk on demand (returning an empty `ProjectsConfig` if absent).
#[derive(Debug, Clone)]
pub struct FileProjectsProvider {
    path: PathBuf,
}

impl FileProjectsProvider {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl ProjectsProvider for FileProjectsProvider {
    fn load_projects(&self) -> Result<ProjectsConfig, String> {
        if !self.path.exists() {
            return Ok(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            });
        }
        let raw = std::fs::read_to_string(&self.path)
            .map_err(|e| format!("failed to read '{}': {e}", self.path.display()))?;
        ProjectsConfig::from_toml_str(&raw)
            .map_err(|e| format!("invalid projects.toml '{}': {e}", self.path.display()))
    }
}

/// Trait seam for delivering routed Triggers into Temporal `WorkItemWorkflow` via `signal_with_start`.
pub trait WebhookTriggerClient: Send + Sync {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

/// Live Temporal `signal_with_start_workflow` Trigger client targeting `WorkItemWorkflow` on `orchestrator`.
#[derive(Clone)]
pub struct TemporalTriggerClient {
    client: Client,
    timing: WorkflowTimingConfig,
    coordinator_workflow_id: Option<String>,
}

impl TemporalTriggerClient {
    pub fn new(client: Client) -> Self {
        Self {
            client,
            timing: WorkflowTimingConfig::production(),
            coordinator_workflow_id: None,
        }
    }

    pub fn with_timing(mut self, timing: WorkflowTimingConfig) -> Self {
        self.timing = timing;
        self
    }

    /// Attach the singleton `CapacityCoordinatorWorkflow` ID (`coordinator/mac-studio`) so
    /// dispatched `WorkItemWorkflow`s actively run live `Check` Brake child `RunWorkflow`s.
    pub fn with_coordinator(mut self, coordinator_workflow_id: impl Into<String>) -> Self {
        self.coordinator_workflow_id = Some(coordinator_workflow_id.into());
        self
    }
}

impl WebhookTriggerClient for TemporalTriggerClient {
    fn signal_with_start_workitem<'a>(
        &'a self,
        mut input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            input.timing = self.timing;
            if let Some(coord) = &self.coordinator_workflow_id {
                input.coordinator_workflow_id = Some(coord.clone());
                input.enable_check_execution = true;
                input.enable_implement_execution = true;
            }
            let workflow_id = input.workitem_id.clone();
            self.client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    input,
                    WorkItemWorkflow::on_trigger,
                    signal,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, workflow_id).build(),
                )
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }
}

/// Verified webhook delivery ready for deduplication, routing, and dispatch.
#[derive(Debug, Clone)]
pub struct IncomingWebhookDelivery {
    pub delivery_guid: String,
    pub owner_app: String,
    pub event_type: String,
    pub payload: Value,
    pub received_at_ms: i64,
}

/// Result of processing one verified webhook delivery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookProcessOutcome {
    Duplicate,
    AcknowledgePing,
    Dropped {
        reason: WebhookDropReason,
    },
    Dispatched {
        workflow_id: String,
        workitem_kind: WorkItemKind,
    },
}

/// Errors encountered while processing a webhook delivery.
#[derive(Debug, Error)]
pub enum WebhookProcessError {
    #[error("projects registry load failed: {0}")]
    Projects(String),

    #[error("webhook routing error: {0}")]
    Route(#[from] WebhookRouteError),

    #[error("runs ledger error: {0}")]
    Ledger(#[from] LedgerError),

    #[error("Temporal signal_with_start dispatch failed for '{workflow_id}': {message}")]
    Dispatch {
        workflow_id: String,
        message: String,
    },
}

/// Shared deduplication + routing + Temporal dispatch pipeline used by both
/// `:7335` live webhook ingress and 3-minute `GET /app/hook/deliveries` replay.
pub struct WebhookProcessor {
    ledger: Arc<Mutex<RunsLedger>>,
    projects: Arc<dyn ProjectsProvider>,
    trigger_client: Arc<dyn WebhookTriggerClient>,
    operator_login: String,
}

impl WebhookProcessor {
    pub fn new(
        ledger: Arc<Mutex<RunsLedger>>,
        projects: Arc<dyn ProjectsProvider>,
        trigger_client: Arc<dyn WebhookTriggerClient>,
    ) -> Self {
        Self {
            ledger,
            projects,
            trigger_client,
            operator_login: DEFAULT_OPERATOR_LOGIN.to_string(),
        }
    }

    pub fn with_operator_login(mut self, login: impl Into<String>) -> Self {
        self.operator_login = login.into();
        self
    }

    /// Check whether `delivery_guid` has already been recorded in `webhook_deliveries`.
    pub fn has_delivery(&self, delivery_guid: &str) -> Result<bool, LedgerError> {
        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
        guard.has_webhook_delivery(delivery_guid)
    }

    /// Deduplicate, route, prune expired (`> 7d`) rows, and dispatch one verified webhook delivery.
    pub async fn process_delivery(
        &self,
        delivery: IncomingWebhookDelivery,
    ) -> Result<WebhookProcessOutcome, WebhookProcessError> {
        let projects = self
            .projects
            .load_projects()
            .map_err(WebhookProcessError::Projects)?;

        let decision = route_github_webhook(
            &delivery.event_type,
            &delivery.payload,
            &projects,
            &self.operator_login,
        )?;

        let (repo_label, dispatched_workflow_id) = match &decision {
            WebhookRouteDecision::AcknowledgePing { .. } => ("_app".to_string(), None),
            WebhookRouteDecision::Drop { .. } => {
                (extract_repo_slug(&delivery.payload), None)
            }
            WebhookRouteDecision::Dispatch(routed) => (
                routed.source_repo.clone(),
                Some(routed.workflow_id.clone()),
            ),
        };

        // Atomically claim the delivery GUID and prune rows older than the 7d TTL.
        let claimed = {
            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
            let cutoff_ms = delivery.received_at_ms.saturating_sub(WEBHOOK_DELIVERY_TTL_MS);
            let _ = guard.prune_webhook_deliveries(cutoff_ms);
            guard.record_webhook_delivery(&WebhookDeliveryRow {
                delivery_guid: delivery.delivery_guid.clone(),
                owner_app: delivery.owner_app.clone(),
                event_type: delivery.event_type.clone(),
                repo: repo_label,
                received_at_ms: delivery.received_at_ms,
                dispatched_workflow_id,
            })?
        };

        if !claimed {
            return Ok(WebhookProcessOutcome::Duplicate);
        }

        match decision {
            WebhookRouteDecision::AcknowledgePing { .. } => {
                Ok(WebhookProcessOutcome::AcknowledgePing)
            }
            WebhookRouteDecision::Drop { reason } => Ok(WebhookProcessOutcome::Dropped { reason }),
            WebhookRouteDecision::Dispatch(routed) => {
                let workflow_id = routed.workflow_id.clone();
                let workitem_kind = routed.workitem_kind;
                let project_entry = projects
                    .projects
                    .iter()
                    .find(|p| p.project_id == routed.project_id);
                let autonomy_mode = project_entry
                    .map(|p| p.autonomy_mode)
                    .unwrap_or(AutonomyMode::HumanMerge);
                let max_project_workitems = project_entry
                    .map(|p| p.max_concurrent_workitems)
                    .unwrap_or(2);

                let (
                    pr_number,
                    issue_number,
                    head_sha,
                    base_sha,
                    head_branch,
                    is_draft,
                    check_name,
                    label,
                    has_tsf_ready_label,
                    issue_body_sha256,
                    comment_body,
                ) = match &routed.detail {
                    RoutedWebhookDetail::Issue {
                        issue_number,
                        label,
                        has_tsf_ready_label,
                        issue_body_sha256,
                    } => (
                        None,
                        Some(*issue_number),
                        None,
                        None,
                        None,
                        None,
                        None,
                        label.clone(),
                        Some(*has_tsf_ready_label),
                        issue_body_sha256.clone(),
                        None,
                    ),
                    RoutedWebhookDetail::PullRequest {
                        pr_number,
                        linked_issue,
                        head_branch,
                        head_sha,
                        base_sha,
                        is_draft,
                        label,
                        has_tsf_review_label,
                    } => (
                        Some(*pr_number),
                        *linked_issue,
                        head_sha.clone(),
                        base_sha.clone(),
                        head_branch.clone(),
                        Some(*is_draft),
                        None,
                        label
                            .clone()
                            .or_else(|| has_tsf_review_label.then(|| "tsf:review".to_string())),
                        None,
                        None,
                        None,
                    ),
                    RoutedWebhookDetail::PullRequestReview {
                        pr_number,
                        linked_issue,
                        ..
                    } => (
                        Some(*pr_number),
                        *linked_issue,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    ),
                    RoutedWebhookDetail::IssueComment {
                        issue_number,
                        is_pr_comment,
                        linked_issue,
                        issue_body_sha256,
                        comment_body,
                        ..
                    } => (
                        is_pr_comment.then_some(*issue_number),
                        linked_issue.or((!is_pr_comment).then_some(*issue_number)),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        issue_body_sha256.clone(),
                        comment_body.clone(),
                    ),
                    RoutedWebhookDetail::CheckRerequested {
                        check_name,
                        head_branch,
                        head_sha,
                        base_sha,
                        pr_number,
                        linked_issue,
                    } => (
                        *pr_number,
                        *linked_issue,
                        head_sha.clone(),
                        base_sha.clone(),
                        head_branch.clone(),
                        None,
                        check_name.clone(),
                        None,
                        None,
                        None,
                        None,
                    ),
                };

                let by_human = routed
                    .sender
                    .as_deref()
                    .map(|s| !s.ends_with("[bot]"));

                let input = WorkItemWorkflowInput {
                    workitem_id: workflow_id.clone(),
                    project_id: routed.project_id,
                    owner: routed.owner,
                    repo: routed.repo,
                    kind: workitem_kind,
                    timing: WorkflowTimingConfig::default(),
                    coordinator_workflow_id: None,
                    enable_check_execution: false,
                    enable_implement_execution: false,
                    autonomy_mode,
                    default_pool: RunnerPool::LinuxStandard,
                    max_project_workitems,
                    operator_login: self.operator_login.clone(),
                    base_branch: "main".into(),
                    branch_prefix: "tsf/".into(),
                    continue_as_new_event_threshold: None,
                    carried_state: None,
                    inception: None,
                };
                let signal = WorkItemSignal {
                    delivery_id: delivery.delivery_guid.clone(),
                    event_type: routed.event_type,
                    action: routed.action,
                    sender: routed.sender,
                    payload_summary: routed.payload_summary,
                    pr_number,
                    issue_number,
                    head_sha,
                    base_sha,
                    head_branch,
                    is_draft,
                    check_name,
                    by_human,
                    label,
                    has_tsf_ready_label,
                    issue_body_sha256,
                    comment_body,
                };

                if let Err(message) = self
                    .trigger_client
                    .signal_with_start_workitem(input, signal)
                    .await
                {
                    // Release deduplication claim on dispatch failure so retry or 3-minute replay recovers it.
                    let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                    let _ = guard.delete_webhook_delivery(&delivery.delivery_guid);
                    return Err(WebhookProcessError::Dispatch {
                        workflow_id,
                        message,
                    });
                }

                Ok(WebhookProcessOutcome::Dispatched {
                    workflow_id,
                    workitem_kind,
                })
            }
        }
    }
}

/// Polls `GET /app/hook/deliveries` across configured owner GitHub Apps and replays
/// unseen recent deliveries through [`WebhookProcessor`], surfacing `IngressReplayFailed`
/// via [`OpsAlertSink`] on persistent error.
pub struct GitHubWebhookReplayer {
    delivery_source: Arc<dyn WebhookDeliverySource>,
    processor: Arc<WebhookProcessor>,
    ops_sink: Option<Arc<dyn OpsAlertSink>>,
    per_page: u32,
}

impl GitHubWebhookReplayer {
    pub fn new(
        delivery_source: Arc<dyn WebhookDeliverySource>,
        processor: Arc<WebhookProcessor>,
    ) -> Self {
        Self {
            delivery_source,
            processor,
            ops_sink: None,
            per_page: DEFAULT_REPLAY_PER_PAGE,
        }
    }

    pub fn with_ops_sink(mut self, ops_sink: Arc<dyn OpsAlertSink>) -> Self {
        self.ops_sink = Some(ops_sink);
        self
    }

    pub fn with_per_page(mut self, per_page: u32) -> Self {
        self.per_page = per_page.clamp(1, 100);
        self
    }

    /// Execute one bounded missed-delivery replay pass anchored at `now_secs`.
    pub async fn replay_at(
        &self,
        input: ReplayMissedWebhooksInput,
        now_secs: u64,
    ) -> Result<ReplayMissedWebhooksOutput, ActivityError> {
        let owners: Vec<String> = match input.owner_filter {
            Some(owner) => vec![owner],
            None => self.delivery_source.configured_owners(),
        };

        let lookback_secs = u64::from(input.lookback_minutes).saturating_mul(60);
        let cutoff_secs = now_secs.saturating_sub(lookback_secs);

        let mut scanned = 0u64;
        let mut replayed = 0u64;
        let mut deduplicated = 0u64;
        let mut errors = Vec::new();
        let mut max_retry_after: Option<Duration> = None;
        let mut has_non_rate_limit_error = false;

        for owner in owners {
            let summaries = match self
                .delivery_source
                .list_hook_deliveries(&owner, self.per_page, now_secs)
                .await
            {
                Ok(list) => list,
                Err(err) => {
                    if let GitHubError::RateLimited { retry_after, .. } = &err {
                        max_retry_after = Some(
                            max_retry_after.map_or(*retry_after, |prev| prev.max(*retry_after)),
                        );
                    } else {
                        has_non_rate_limit_error = true;
                    }
                    errors.push(format!("owner '{owner}' list_hook_deliveries failed: {err}"));
                    continue;
                }
            };

            let mut recent: Vec<(u64, _)> = summaries
                .into_iter()
                .filter_map(|summary| {
                    let ts = parse_rfc3339_utc_secs(&summary.delivered_at).ok()?;
                    (ts >= cutoff_secs).then_some((ts, summary))
                })
                .collect();

            // Replay chronologically oldest-first so state transitions preserve ordering.
            recent.sort_by_key(|(ts, summary)| (*ts, summary.id));

            for (delivered_ts_secs, summary) in recent {
                scanned = scanned.saturating_add(1);

                match self.processor.has_delivery(&summary.guid) {
                    Ok(true) => {
                        deduplicated = deduplicated.saturating_add(1);
                        continue;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        has_non_rate_limit_error = true;
                        errors.push(format!(
                            "owner '{owner}' ledger check for '{}' failed: {err}",
                            summary.guid
                        ));
                        continue;
                    }
                }

                let detail = match self
                    .delivery_source
                    .get_hook_delivery(&owner, summary.id, now_secs)
                    .await
                {
                    Ok(d) => d,
                    Err(err) => {
                        if let GitHubError::RateLimited { retry_after, .. } = &err {
                            max_retry_after = Some(
                                max_retry_after
                                    .map_or(*retry_after, |prev| prev.max(*retry_after)),
                            );
                        } else {
                            has_non_rate_limit_error = true;
                        }
                        errors.push(format!(
                            "owner '{owner}' get_hook_delivery({}) failed: {err}",
                            summary.id
                        ));
                        continue;
                    }
                };

                let outcome = self
                    .processor
                    .process_delivery(IncomingWebhookDelivery {
                        delivery_guid: detail.guid,
                        owner_app: owner.clone(),
                        event_type: detail.event,
                        payload: detail.request.payload,
                        received_at_ms: (delivered_ts_secs as i64).saturating_mul(1_000),
                    })
                    .await;

                match outcome {
                    Ok(WebhookProcessOutcome::Dispatched { .. }) => {
                        replayed = replayed.saturating_add(1);
                    }
                    Ok(WebhookProcessOutcome::Duplicate) => {
                        deduplicated = deduplicated.saturating_add(1);
                    }
                    Ok(
                        WebhookProcessOutcome::AcknowledgePing
                        | WebhookProcessOutcome::Dropped { .. },
                    ) => {}
                    Err(err) => {
                        has_non_rate_limit_error = true;
                        errors.push(format!(
                            "owner '{owner}' replay dispatch for '{}' failed: {err}",
                            summary.guid
                        ));
                    }
                }
            }
        }

        if !errors.is_empty() {
            let detail = errors.join("\n");
            if has_non_rate_limit_error {
                tracing::error!(errors = %detail, "missed webhook replay encountered errors");
                if let Some(sink) = &self.ops_sink {
                    let report = OpsFaultReport {
                        fault_code: FaultCode::IngressReplayFailed,
                        summary: format!(
                            "Missed-webhook replay failed with {} error(s)",
                            errors.len()
                        ),
                        detail: detail.clone(),
                        occurred_at_utc: current_utc_rfc3339(),
                    };
                    if let Err(report_err) = sink.report_ops_fault(report).await {
                        tracing::warn!(
                            error = %report_err,
                            "failed to deliver IngressReplayFailed tsf:ops alert"
                        );
                    }
                }
            } else {
                tracing::warn!(
                    retry_after = ?max_retry_after,
                    errors = %detail,
                    "missed webhook replay rate limited by GitHub; deferring retry via next_retry_delay"
                );
            }

            let failure = if let Some(retry_after) = max_retry_after {
                ApplicationFailure::builder(format!("IngressReplayFailed: {detail}"))
                    .type_name(FaultCode::UpstreamOverloaded.as_str().to_string())
                    .next_retry_delay(retry_after)
                    .build()
            } else {
                ApplicationFailure::builder(format!("IngressReplayFailed: {detail}"))
                    .type_name(FaultCode::IngressReplayFailed.as_str().to_string())
                    .build()
            };
            return Err(ActivityError::Application(Box::new(failure)));
        }

        Ok(ReplayMissedWebhooksOutput {
            scanned,
            replayed,
            deduplicated,
        })
    }
}

impl WebhookReplayExecutor for GitHubWebhookReplayer {
    fn replay<'a>(
        &'a self,
        input: ReplayMissedWebhooksInput,
    ) -> Pin<Box<dyn Future<Output = Result<ReplayMissedWebhooksOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.replay_at(input, current_unix_secs()).await
        })
    }
}

fn extract_repo_slug(payload: &Value) -> String {
    let owner = payload
        .get("repository")
        .and_then(|r| r.get("owner"))
        .and_then(|o| o.get("login"))
        .and_then(Value::as_str);
    let name = payload
        .get("repository")
        .and_then(|r| r.get("name"))
        .and_then(Value::as_str);
    match (owner, name) {
        (Some(o), Some(n)) => format!("{o}/{n}"),
        _ => "_unknown".to_string(),
    }
}
