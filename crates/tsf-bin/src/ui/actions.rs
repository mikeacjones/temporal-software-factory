//! Interactive Attention Inbox triage (`/api/v1/inbox`) and host-`gh` (`mikeacjones`)
//! HITL write-through endpoints (`/api/v1/actions/*`) for the headless `:7334`
//! Operator console API (`#56`, Spec §1.1, §1.2, §1.6, §2.1, §2.3, ADR-0004, ADR-0014).
//!
//! All state-changing endpoints enforce:
//! 1. `ConnectInfo` subnet allowlisting (`127.0.0.0/8`, WireGuard `192.168.3.0/24`, LAN `192.168.1.0/24`),
//! 2. Anti-browser (`Origin` / `Sec-Fetch-*` -> `403`) + DNS-rebinding `Host` verification,
//! 3. Constant-time Keychain `Authorization: Bearer <secret>` verification (`enforce_console_api_auth`),
//! 4. `(prompt_rev, issue_body_sha256)` optimistic concurrency checks (`409 Conflict` on drift),
//! 5. Execution strictly as `mikeacjones` via host `gh` CLI (never `tsf-factory[bot]`), and
//! 6. Atomic `webhook_deliveries` echo deduplication (`ui-echo:*`) via [`WebhookProcessor`] without
//!    blocking on `tsf worker` during `40m` phased deploy drains.

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::fill as random_fill;
use axum::Json;
use axum::extract::{Extension, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use temporalio_client::{Client, WorkflowSignalOptions, WorkflowStartOptions};
use tsf_activities::webhook::IncomingWebhookDelivery;
use tsf_adapters::gh_operator::{
    GhOperatorError, OperatorGitHubClient, OperatorPrMergeMethod, OperatorPrMergeRequest,
    OperatorPrReviewDecision, OperatorPrReviewRequest,
};
use tsf_adapters::ledger::LedgerError;
use tsf_adapters::ledger_ui::DEFAULT_UI_INBOX_LIMIT;
use tsf_policy::config::{AutonomyMode, ProjectsConfig, RepoRole, RunnerPool};
use tsf_policy::console_contracts::{
    CallerAuthority, ConsoleOperation, check_operation_authority,
};
use tsf_policy::id::RunId;
use tsf_policy::implement::clarification_marker;
use tsf_policy::inception::{
    InceptionOwner, InceptionVisibility, resolve_inception_slug_choice,
    workitem_inception_workflow_id,
};
use tsf_policy::mcp::SlugOption;
use tsf_policy::ui::{
    INCEPTION_OPTIONS_BLOCK_SCHEMA, PromptConcurrencyToken, normalize_ui_slash_command,
    ui_echo_delivery_key_for_comment, ui_echo_delivery_key_for_issue_label,
    ui_echo_delivery_key_for_pr_merge, ui_echo_delivery_key_for_pr_review,
    verify_prompt_concurrency,
};
use tsf_policy::webhook::{workitem_issue_workflow_id, workitem_pr_workflow_id};
use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};
use tsf_workflows::workitem::{
    ApproveFeaturePlanSignal, ApproveFeatureStageSignal, InceptionWorkflowSpec,
    NotifyChildMergedSignal, PickInceptionSlugSignal, RequestFeaturePlanChangesSignal,
    ResolveHumanBlockerSignal, StartFeaturePlanningSignal, WorkItemWorkflow, WorkItemWorkflowInput,
};
use tsf_workflows::{ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

use crate::temporal::connect_temporal_client;
use crate::ui::UiConsoleState;
use crate::ui::auth::{AuthenticatedCaller, current_unix_ms};

/// Orchestrator signal/start boundary for greenfield `Inception` write-through actions on `:7334`.
///
/// Operations return as soon as Temporal Server durably records the workflow start or signal
/// (`< 5ms`), never blocking on `tsf worker` activity execution during `40m` deploy drains.
pub trait UiOrchestratorClient: Send + Sync {
    fn start_inception_workflow<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>>;

    fn pick_inception_slug<'a>(
        &'a self,
        workflow_id: String,
        choice: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    /// Start (or idempotently signal-with-start) a parent Feature Request `WorkItemWorkflow`
    /// on the factory orchestrator task queue (`#10`, Spec §8.1–§8.3).
    fn start_feature_workitem<'a>(
        &'a self,
        _input: WorkItemWorkflowInput,
        _signal: StartFeaturePlanningSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Signal `approve_feature_stage` on a `hands_on` parent Feature Request `WorkItemWorkflow`.
    fn signal_approve_feature_stage<'a>(
        &'a self,
        _workflow_id: String,
        _signal: ApproveFeatureStageSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Signal `approve_feature_plan` on a parent Feature Request `WorkItemWorkflow`.
    fn signal_approve_feature_plan<'a>(
        &'a self,
        _workflow_id: String,
        _signal: ApproveFeaturePlanSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Signal `request_feature_plan_changes` on a parent Feature Request `WorkItemWorkflow`.
    fn signal_request_feature_plan_changes<'a>(
        &'a self,
        _workflow_id: String,
        _signal: RequestFeaturePlanChangesSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Signal `resolve_human_blocker` on a parent Feature Request `WorkItemWorkflow`.
    fn signal_resolve_human_blocker<'a>(
        &'a self,
        _workflow_id: String,
        _signal: ResolveHumanBlockerSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Signal `notify_child_merged` on a parent Feature Request `WorkItemWorkflow`.
    fn signal_notify_child_merged<'a>(
        &'a self,
        _workflow_id: String,
        _signal: NotifyChildMergedSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

/// Live Temporal gRPC implementation of [`UiOrchestratorClient`].
#[derive(Clone)]
pub struct TemporalUiOrchestratorClient {
    client: Client,
    timing: WorkflowTimingConfig,
    coordinator_workflow_id: Option<String>,
}

impl TemporalUiOrchestratorClient {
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

    pub fn with_coordinator(mut self, coordinator_workflow_id: impl Into<String>) -> Self {
        self.coordinator_workflow_id = Some(coordinator_workflow_id.into());
        self
    }
}

impl UiOrchestratorClient for TemporalUiOrchestratorClient {
    fn start_inception_workflow<'a>(
        &'a self,
        mut input: WorkItemWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async move {
            input.timing = self.timing;
            if let Some(coord) = &self.coordinator_workflow_id {
                input.coordinator_workflow_id = Some(coord.clone());
            }
            let wf_id = input.workitem_id.clone();
            self.client
                .start_workflow(
                    WorkItemWorkflow::run,
                    input,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id.clone()).build(),
                )
                .await
                .map(|_| wf_id)
                .map_err(|e| e.to_string())
        })
    }

    fn pick_inception_slug<'a>(
        &'a self,
        workflow_id: String,
        choice: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let handle = self
                .client
                .get_workflow_handle::<WorkItemWorkflow>(&workflow_id);
            handle
                .signal(
                    WorkItemWorkflow::pick_inception_slug,
                    PickInceptionSlugSignal { choice },
                    WorkflowSignalOptions::default(),
                )
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn start_feature_workitem<'a>(
        &'a self,
        mut input: WorkItemWorkflowInput,
        signal: StartFeaturePlanningSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            input.timing = self.timing;
            if let Some(coord) = &self.coordinator_workflow_id {
                input.coordinator_workflow_id = Some(coord.clone());
                input.enable_check_execution = true;
                input.enable_implement_execution = true;
                input.enable_rework_execution = true;
                input.enable_explore_execution = true;
            }
            let wf_id = input.workitem_id.clone();
            self.client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    input,
                    WorkItemWorkflow::start_feature_planning,
                    signal,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }

    fn signal_approve_feature_stage<'a>(
        &'a self,
        workflow_id: String,
        signal: ApproveFeatureStageSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let handle = self
                .client
                .get_workflow_handle::<WorkItemWorkflow>(&workflow_id);
            handle
                .signal(
                    WorkItemWorkflow::approve_feature_stage,
                    signal,
                    WorkflowSignalOptions::default(),
                )
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn signal_approve_feature_plan<'a>(
        &'a self,
        workflow_id: String,
        signal: ApproveFeaturePlanSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let handle = self
                .client
                .get_workflow_handle::<WorkItemWorkflow>(&workflow_id);
            handle
                .signal(
                    WorkItemWorkflow::approve_feature_plan,
                    signal,
                    WorkflowSignalOptions::default(),
                )
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn signal_request_feature_plan_changes<'a>(
        &'a self,
        workflow_id: String,
        signal: RequestFeaturePlanChangesSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let handle = self
                .client
                .get_workflow_handle::<WorkItemWorkflow>(&workflow_id);
            handle
                .signal(
                    WorkItemWorkflow::request_feature_plan_changes,
                    signal,
                    WorkflowSignalOptions::default(),
                )
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn signal_resolve_human_blocker<'a>(
        &'a self,
        workflow_id: String,
        signal: ResolveHumanBlockerSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let handle = self
                .client
                .get_workflow_handle::<WorkItemWorkflow>(&workflow_id);
            handle
                .signal(
                    WorkItemWorkflow::resolve_human_blocker,
                    signal,
                    WorkflowSignalOptions::default(),
                )
                .await
                .map_err(|e| e.to_string())
        })
    }

    fn signal_notify_child_merged<'a>(
        &'a self,
        workflow_id: String,
        signal: NotifyChildMergedSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let handle = self
                .client
                .get_workflow_handle::<WorkItemWorkflow>(&workflow_id);
            handle
                .signal(
                    WorkItemWorkflow::notify_child_merged,
                    signal,
                    WorkflowSignalOptions::default(),
                )
                .await
                .map_err(|e| e.to_string())
        })
    }
}

/// Lazily reconnecting Temporal gRPC implementation of [`UiOrchestratorClient`].
///
/// Holds `(temporal_address, namespace, state_dir)` plus a `tokio::sync::Mutex<Option<TemporalUiOrchestratorClient>>`
/// so a long-lived `tsf console helper` started before B5 automatically connects to Temporal
/// once `:7333` comes up (and reconnects after transient transport failures), NEVER silently
/// bypassing Temporal after B5 (#12).
pub struct LazyTemporalUiOrchestratorClient {
    temporal_address: Option<String>,
    namespace: String,
    profile: String,
    state_dir: PathBuf,
    timing: WorkflowTimingConfig,
    coordinator_workflow_id: Option<String>,
    client: tokio::sync::Mutex<Option<TemporalUiOrchestratorClient>>,
}

impl LazyTemporalUiOrchestratorClient {
    const LAZY_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

    pub fn new(
        temporal_address: Option<String>,
        namespace: impl Into<String>,
        state_dir: PathBuf,
    ) -> Self {
        Self {
            temporal_address,
            namespace: namespace.into(),
            profile: "factory".to_string(),
            state_dir,
            timing: WorkflowTimingConfig::production(),
            coordinator_workflow_id: None,
            client: tokio::sync::Mutex::new(None),
        }
    }

    pub fn with_profile(mut self, profile: impl Into<String>) -> Self {
        self.profile = profile.into();
        self
    }

    pub fn with_timing(mut self, timing: WorkflowTimingConfig) -> Self {
        self.timing = timing;
        self
    }

    pub fn with_coordinator(mut self, coordinator_workflow_id: impl Into<String>) -> Self {
        self.coordinator_workflow_id = Some(coordinator_workflow_id.into());
        self
    }

    pub fn with_initial_client(self, client: Client) -> Self {
        let mut wrapped = TemporalUiOrchestratorClient::new(client).with_timing(self.timing);
        if let Some(ref coord) = self.coordinator_workflow_id {
            wrapped = wrapped.with_coordinator(coord.clone());
        }
        Self {
            client: tokio::sync::Mutex::new(Some(wrapped)),
            ..self
        }
    }

    async fn resolve_client(&self) -> Result<TemporalUiOrchestratorClient, String> {
        {
            let guard = self.client.lock().await;
            if let Some(existing) = guard.as_ref() {
                return Ok(existing.clone());
            }
        }

        let connected = if let Some(ref addr) = self.temporal_address {
            match tokio::time::timeout(
                Self::LAZY_CONNECT_TIMEOUT,
                connect_temporal_client(Some(addr.as_str()), Some(self.namespace.as_str()), &self.profile),
            )
            .await
            {
                Ok(Ok(client)) => client,
                Ok(Err(err)) => {
                    return Err(format!(
                        "Temporal orchestrator unreachable at '{addr}' (namespace='{}', state_dir='{}'): {err}",
                        self.namespace,
                        self.state_dir.display()
                    ));
                }
                Err(_) => {
                    return Err(format!(
                        "Temporal orchestrator connection timed out at '{addr}' (namespace='{}', state_dir='{}')",
                        self.namespace,
                        self.state_dir.display()
                    ));
                }
            }
        } else {
            let first = tokio::time::timeout(
                Self::LAZY_CONNECT_TIMEOUT,
                connect_temporal_client(None, Some(self.namespace.as_str()), &self.profile),
            )
            .await;
            match first {
                Ok(Ok(client)) => client,
                first_err => {
                    let fallback = tokio::time::timeout(
                        Self::LAZY_CONNECT_TIMEOUT,
                        connect_temporal_client(
                            Some("127.0.0.1:7333"),
                            Some(self.namespace.as_str()),
                            &self.profile,
                        ),
                    )
                    .await;
                    match fallback {
                        Ok(Ok(client)) => client,
                        Ok(Err(err)) => {
                            let first_detail = match first_err {
                                Ok(Err(e)) => e.to_string(),
                                Err(_) => "timed out".to_string(),
                                Ok(Ok(_)) => unreachable!(),
                            };
                            return Err(format!(
                                "Temporal orchestrator unreachable (profile='{}': {first_detail}; fallback '127.0.0.1:7333': {err}; namespace='{}', state_dir='{}')",
                                self.profile,
                                self.namespace,
                                self.state_dir.display()
                            ));
                        }
                        Err(_) => {
                            return Err(format!(
                                "Temporal orchestrator connection timed out (profile='{}', fallback='127.0.0.1:7333', namespace='{}', state_dir='{}')",
                                self.profile,
                                self.namespace,
                                self.state_dir.display()
                            ));
                        }
                    }
                }
            }
        };

        let mut wrapped = TemporalUiOrchestratorClient::new(connected).with_timing(self.timing);
        if let Some(ref coord) = self.coordinator_workflow_id {
            wrapped = wrapped.with_coordinator(coord.clone());
        }
        let mut guard = self.client.lock().await;
        *guard = Some(wrapped.clone());
        Ok(wrapped)
    }

    async fn clear_cached_client(&self) {
        *self.client.lock().await = None;
    }
}

impl UiOrchestratorClient for LazyTemporalUiOrchestratorClient {
    fn start_inception_workflow<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.resolve_client().await?;
            let res = client.start_inception_workflow(input).await;
            if res.is_err() {
                self.clear_cached_client().await;
            }
            res
        })
    }

    fn pick_inception_slug<'a>(
        &'a self,
        workflow_id: String,
        choice: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.resolve_client().await?;
            let res = client.pick_inception_slug(workflow_id, choice).await;
            if res.is_err() {
                self.clear_cached_client().await;
            }
            res
        })
    }

    fn start_feature_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: StartFeaturePlanningSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.resolve_client().await?;
            let res = client.start_feature_workitem(input, signal).await;
            if res.is_err() {
                self.clear_cached_client().await;
            }
            res
        })
    }

    fn signal_approve_feature_stage<'a>(
        &'a self,
        workflow_id: String,
        signal: ApproveFeatureStageSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.resolve_client().await?;
            let res = client.signal_approve_feature_stage(workflow_id, signal).await;
            if res.is_err() {
                self.clear_cached_client().await;
            }
            res
        })
    }

    fn signal_approve_feature_plan<'a>(
        &'a self,
        workflow_id: String,
        signal: ApproveFeaturePlanSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.resolve_client().await?;
            let res = client.signal_approve_feature_plan(workflow_id, signal).await;
            if res.is_err() {
                self.clear_cached_client().await;
            }
            res
        })
    }

    fn signal_request_feature_plan_changes<'a>(
        &'a self,
        workflow_id: String,
        signal: RequestFeaturePlanChangesSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.resolve_client().await?;
            let res = client
                .signal_request_feature_plan_changes(workflow_id, signal)
                .await;
            if res.is_err() {
                self.clear_cached_client().await;
            }
            res
        })
    }

    fn signal_resolve_human_blocker<'a>(
        &'a self,
        workflow_id: String,
        signal: ResolveHumanBlockerSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.resolve_client().await?;
            let res = client
                .signal_resolve_human_blocker(workflow_id, signal)
                .await;
            if res.is_err() {
                self.clear_cached_client().await;
            }
            res
        })
    }

    fn signal_notify_child_merged<'a>(
        &'a self,
        workflow_id: String,
        signal: NotifyChildMergedSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.resolve_client().await?;
            let res = client.signal_notify_child_merged(workflow_id, signal).await;
            if res.is_err() {
                self.clear_cached_client().await;
            }
            res
        })
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct InboxListQuery {
    pub include_all: Option<bool>,
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum UiInboxTriageRequest {
    MarkRead {
        thread_id: String,
        #[serde(default)]
        cursor_id: Option<i64>,
    },
    MarkUnread {
        thread_id: String,
        #[serde(default)]
        unread_from_cursor: Option<i64>,
    },
    Snooze {
        thread_id: String,
        #[serde(default)]
        snoozed_until_ms: Option<i64>,
        #[serde(default)]
        duration_ms: Option<i64>,
        #[serde(default)]
        cursor_id: Option<i64>,
    },
    Unsnooze {
        thread_id: String,
    },
}

#[derive(Debug, Deserialize)]
pub struct ClarificationReplyRequest {
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    pub issue_number: u64,
    pub answer: String,
    pub concurrency: PromptConcurrencyToken,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct PromoteIntakeRequest {
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    pub issue_number: u64,
    #[serde(default)]
    pub concurrency: Option<PromptConcurrencyToken>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct SlashCommandActionRequest {
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    pub target_number: u64,
    #[serde(default)]
    pub is_pr: bool,
    pub command: String,
    #[serde(default)]
    pub concurrency: Option<PromptConcurrencyToken>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct PrReviewActionRequest {
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    pub pr_number: u64,
    pub decision: OperatorPrReviewDecision,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub expected_head_sha: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct PrMergeActionRequest {
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
    #[serde(default)]
    pub repo: Option<String>,
    pub pr_number: u64,
    #[serde(default)]
    pub merge_method: OperatorPrMergeMethod,
    #[serde(default)]
    pub expected_head_sha: Option<String>,
    #[serde(default)]
    pub commit_title: Option<String>,
    #[serde(default)]
    pub commit_message: Option<String>,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

#[derive(Debug, Deserialize)]
pub struct NewProjectComposerRequest {
    pub idea: String,
    #[serde(default)]
    pub owner: InceptionOwner,
    #[serde(default)]
    pub visibility: InceptionVisibility,
    #[serde(default)]
    pub auto_accept_first: bool,
    #[serde(default)]
    pub pool: RunnerPool,
    #[serde(default)]
    pub inception_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PickInceptionSlugActionRequest {
    pub workflow_id: String,
    pub choice: String,
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub cursor_id: Option<i64>,
}

/// `GET /api/v1/inbox[?include_all=true&limit=<n>]` — fetches Attention Inbox items.
pub async fn handle_get_inbox(
    State(state): State<Arc<UiConsoleState>>,
    Query(query): Query<InboxListQuery>,
) -> Response {
    let now_ms = current_unix_ms();
    let include_all = query.include_all.unwrap_or(false);
    let limit = query.limit.unwrap_or(DEFAULT_UI_INBOX_LIMIT).clamp(1, 200);

    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard
            .latest_event_cursor()
            .and_then(|cur| {
                guard
                    .list_attention_inbox_items_filtered(now_ms, include_all, limit)
                    .map(|items| (cur, items))
            })
    };

    match res {
        Ok((cursor, items)) => json_response(
            StatusCode::OK,
            &json!({
                "cursor": cursor,
                "server_time_ms": now_ms,
                "attention_inbox": items,
            }),
        ),
        Err(err) => ledger_err_response(err),
    }
}

/// `POST /api/v1/inbox` — mutates `ui_inbox_state` (`mark_read`, `mark_unread`, `snooze`, `unsnooze`)
/// and immediately wakes all desktop and mobile long-poll clients.
pub async fn handle_triage_inbox(
    State(state): State<Arc<UiConsoleState>>,
    Json(req): Json<UiInboxTriageRequest>,
) -> Response {
    let now_ms = current_unix_ms();

    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let updated = match req {
            UiInboxTriageRequest::MarkRead {
                thread_id,
                cursor_id,
            } => {
                if thread_id.trim().is_empty() {
                    return bad_request("thread_id must not be empty");
                }
                guard.mark_ui_inbox_thread_read(thread_id.trim(), cursor_id, now_ms)
            }
            UiInboxTriageRequest::MarkUnread {
                thread_id,
                unread_from_cursor,
            } => {
                if thread_id.trim().is_empty() {
                    return bad_request("thread_id must not be empty");
                }
                guard.mark_ui_inbox_thread_unread(thread_id.trim(), unread_from_cursor, now_ms)
            }
            UiInboxTriageRequest::Snooze {
                thread_id,
                snoozed_until_ms,
                duration_ms,
                cursor_id,
            } => {
                if thread_id.trim().is_empty() {
                    return bad_request("thread_id must not be empty");
                }
                let target_until = match (snoozed_until_ms, duration_ms) {
                    (Some(explicit), _) if explicit > now_ms => explicit,
                    (_, Some(dur)) if dur > 0 => now_ms.saturating_add(dur),
                    _ => {
                        return bad_request(
                            "snooze requires snoozed_until_ms in the future or positive duration_ms",
                        );
                    }
                };
                guard.snooze_ui_inbox_thread(thread_id.trim(), target_until, cursor_id, now_ms)
            }
            UiInboxTriageRequest::Unsnooze { thread_id } => {
                if thread_id.trim().is_empty() {
                    return bad_request("thread_id must not be empty");
                }
                guard.unsnooze_ui_inbox_thread(thread_id.trim(), now_ms)
            }
        };

        updated.and_then(|st| {
            let cursor = guard.latest_event_cursor()?;
            let inbox = guard.list_attention_inbox_items(now_ms, DEFAULT_UI_INBOX_LIMIT)?;
            Ok((cursor, st, inbox))
        })
    };

    match res {
        Ok((cursor, inbox_state, attention_inbox)) => json_response(
            StatusCode::OK,
            &json!({
                "cursor": cursor,
                "inbox_state": inbox_state,
                "attention_inbox": attention_inbox,
            }),
        ),
        Err(err) => ledger_err_response(err),
    }
}

/// `POST /api/v1/actions/clarification` — answers a `NeedsClarification` prompt as `mikeacjones`
/// via host `gh` CLI after verifying `(prompt_rev, issue_body_sha256)` optimistic concurrency.
pub async fn handle_answer_clarification(
    State(state): State<Arc<UiConsoleState>>,
    Json(req): Json<ClarificationReplyRequest>,
) -> Response {
    let now_ms = current_unix_ms();

    let answer = req.answer.trim().to_string();
    if answer.is_empty() {
        return bad_request("clarification answer must not be empty");
    }
    if req.concurrency.prompt_rev < 0 {
        return bad_request("prompt_rev must be non-negative");
    }

    let gh = match require_gh_operator(&state) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let (owner, repo, _project_id) =
        match resolve_target_repo(&state, req.project_id.as_deref(), req.owner.as_deref(), req.repo.as_deref()) {
            Ok(t) => t,
            Err(resp) => return resp,
        };

    let workitem_id = workitem_issue_workflow_id(&owner, &repo, req.issue_number);
    let thread_id = req
        .thread_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| workitem_id.clone());

    let live_issue = match verify_issue_concurrency(
        &state,
        &gh,
        IssueConcurrencyCheck {
            owner: &owner,
            repo: &repo,
            issue_number: req.issue_number,
            workitem_id: &workitem_id,
            thread_id: &thread_id,
        },
        Some(&req.concurrency),
    )
    .await
    {
        Ok(iss) => iss,
        Err(resp) => return resp,
    };

    let marker = clarification_marker(req.concurrency.prompt_rev as u32, &live_issue.body_sha256);
    let stamped_comment = format!("{marker}\n\n{answer}");

    let owner_cl = owner.clone();
    let repo_cl = repo.clone();
    let issue_num = req.issue_number;
    let body_cl = stamped_comment.clone();
    let gh_cl = Arc::clone(&gh);
    let comment_res = tokio::task::spawn_blocking(move || {
        gh_cl.post_issue_comment(&owner_cl, &repo_cl, issue_num, &body_cl)
    })
    .await;

    let receipt = match comment_res {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => return gh_operator_err_response(err),
        Err(join_err) => return internal_error(format!("gh task join error: {join_err}")),
    };

    record_reply_in_inbox(&state, &thread_id, req.cursor_id, now_ms);

    let echo_guid = ui_echo_delivery_key_for_comment(&owner, &repo, receipt.comment_id);
    let payload = json!({
        "action": "created",
        "repository": {
            "name": repo,
            "owner": { "login": owner },
        },
        "issue": {
            "number": req.issue_number,
            "body": live_issue.body,
        },
        "comment": {
            "id": receipt.comment_id,
            "body": stamped_comment,
            "user": { "login": receipt.author },
        },
        "sender": { "login": receipt.author },
    });

    if let Err(resp) =
        dispatch_write_through_webhook(&state, echo_guid, &owner, "issue_comment", payload, now_ms)
            .await
    {
        return resp;
    }

    json_response(
        StatusCode::OK,
        &json!({
            "status": "answered",
            "workitem_id": workitem_id,
            "issue_number": req.issue_number,
            "comment_id": receipt.comment_id,
            "comment_url": receipt.html_url,
            "actor": receipt.author,
        }),
    )
}

/// `POST /api/v1/actions/promote-intake` — promotes an issue from `tsf:intake` to `tsf:ready`
/// strictly as `mikeacjones` via host `gh` CLI.
pub async fn handle_promote_intake(
    State(state): State<Arc<UiConsoleState>>,
    Json(req): Json<PromoteIntakeRequest>,
) -> Response {
    let now_ms = current_unix_ms();

    let gh = match require_gh_operator(&state) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let (owner, repo, _project_id) =
        match resolve_target_repo(&state, req.project_id.as_deref(), req.owner.as_deref(), req.repo.as_deref()) {
            Ok(t) => t,
            Err(resp) => return resp,
        };

    let workitem_id = workitem_issue_workflow_id(&owner, &repo, req.issue_number);
    let thread_id = req
        .thread_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| workitem_id.clone());

    let live_issue = match verify_issue_concurrency(
        &state,
        &gh,
        IssueConcurrencyCheck {
            owner: &owner,
            repo: &repo,
            issue_number: req.issue_number,
            workitem_id: &workitem_id,
            thread_id: &thread_id,
        },
        req.concurrency.as_ref(),
    )
    .await
    {
        Ok(iss) => iss,
        Err(resp) => return resp,
    };

    let owner_cl = owner.clone();
    let repo_cl = repo.clone();
    let issue_num = req.issue_number;
    let gh_cl = Arc::clone(&gh);
    let promo_res = tokio::task::spawn_blocking(move || {
        gh_cl.promote_intake_to_ready(&owner_cl, &repo_cl, issue_num)
    })
    .await;

    let receipt = match promo_res {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => return gh_operator_err_response(err),
        Err(join_err) => return internal_error(format!("gh task join error: {join_err}")),
    };

    record_reply_in_inbox(&state, &thread_id, req.cursor_id, now_ms);

    let echo_guid = ui_echo_delivery_key_for_issue_label(&owner, &repo, req.issue_number, "tsf:ready");
    let payload = json!({
        "action": "labeled",
        "repository": {
            "name": repo,
            "owner": { "login": owner },
        },
        "issue": {
            "number": req.issue_number,
            "body": live_issue.body,
            "labels": [{ "name": "tsf:ready" }],
        },
        "label": { "name": "tsf:ready" },
        "sender": { "login": receipt.actor },
    });

    if let Err(resp) =
        dispatch_write_through_webhook(&state, echo_guid, &owner, "issues", payload, now_ms).await
    {
        return resp;
    }

    json_response(
        StatusCode::OK,
        &json!({
            "status": "promoted",
            "workitem_id": workitem_id,
            "issue_number": req.issue_number,
            "added_label": receipt.added_label,
            "removed_intake": receipt.removed_intake,
            "actor": receipt.actor,
        }),
    )
}

/// `POST /api/v1/actions/slash-command` — validates and posts `/tsf {retry,rework,review,verify,pause,...}`
/// strictly as `mikeacjones` via host `gh` CLI.
pub async fn handle_post_slash_command(
    State(state): State<Arc<UiConsoleState>>,
    Json(req): Json<SlashCommandActionRequest>,
) -> Response {
    let now_ms = current_unix_ms();

    let (_parsed_cmd, rendered_cmd) = match normalize_ui_slash_command(&req.command) {
        Ok(pair) => pair,
        Err(err) => return bad_request(format!("invalid /tsf command: {err}")),
    };

    let gh = match require_gh_operator(&state) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let (owner, repo, _project_id) =
        match resolve_target_repo(&state, req.project_id.as_deref(), req.owner.as_deref(), req.repo.as_deref()) {
            Ok(t) => t,
            Err(resp) => return resp,
        };

    let (workitem_id, issue_json_obj) = if req.is_pr {
        let owner_cl = owner.clone();
        let repo_cl = repo.clone();
        let pr_num = req.target_number;
        let gh_cl = Arc::clone(&gh);
        let pr_snap = match tokio::task::spawn_blocking(move || {
            gh_cl.fetch_pull_request_state(&owner_cl, &repo_cl, pr_num)
        })
        .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(err)) => return gh_operator_err_response(err),
            Err(join_err) => return internal_error(format!("gh task join error: {join_err}")),
        };
        let wf_id = match pr_snap.linked_issue {
            Some(iss_num) => workitem_issue_workflow_id(&owner, &repo, iss_num),
            None => workitem_pr_workflow_id(&owner, &repo, req.target_number),
        };
        let obj = json!({
            "number": req.target_number,
            "body": pr_snap.body,
            "pull_request": {
                "head": { "ref": pr_snap.head_branch },
            },
        });
        (wf_id, obj)
    } else {
        let wf_id = workitem_issue_workflow_id(&owner, &repo, req.target_number);
        let thread_ref = req.thread_id.as_deref().unwrap_or(&wf_id);
        let live_issue = match verify_issue_concurrency(
            &state,
            &gh,
            IssueConcurrencyCheck {
                owner: &owner,
                repo: &repo,
                issue_number: req.target_number,
                workitem_id: &wf_id,
                thread_id: thread_ref,
            },
            req.concurrency.as_ref(),
        )
        .await
        {
            Ok(iss) => iss,
            Err(resp) => return resp,
        };
        let obj = json!({
            "number": req.target_number,
            "body": live_issue.body,
        });
        (wf_id, obj)
    };

    let thread_id = req
        .thread_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| workitem_id.clone());

    let owner_cl = owner.clone();
    let repo_cl = repo.clone();
    let target_num = req.target_number;
    let cmd_cl = rendered_cmd.clone();
    let gh_cl = Arc::clone(&gh);
    let comment_res = tokio::task::spawn_blocking(move || {
        gh_cl.post_issue_comment(&owner_cl, &repo_cl, target_num, &cmd_cl)
    })
    .await;

    let receipt = match comment_res {
        Ok(Ok(r)) => r,
        Ok(Err(err)) => return gh_operator_err_response(err),
        Err(join_err) => return internal_error(format!("gh task join error: {join_err}")),
    };

    record_reply_in_inbox(&state, &thread_id, req.cursor_id, now_ms);

    let echo_guid = ui_echo_delivery_key_for_comment(&owner, &repo, receipt.comment_id);
    let payload = json!({
        "action": "created",
        "repository": {
            "name": repo,
            "owner": { "login": owner },
        },
        "issue": issue_json_obj,
        "comment": {
            "id": receipt.comment_id,
            "body": rendered_cmd,
            "user": { "login": receipt.author },
        },
        "sender": { "login": receipt.author },
    });

    if let Err(resp) =
        dispatch_write_through_webhook(&state, echo_guid, &owner, "issue_comment", payload, now_ms)
            .await
    {
        return resp;
    }

    json_response(
        StatusCode::OK,
        &json!({
            "status": "command_posted",
            "workitem_id": workitem_id,
            "command": rendered_cmd,
            "comment_id": receipt.comment_id,
            "comment_url": receipt.html_url,
            "actor": receipt.author,
        }),
    )
}

/// `POST /api/v1/actions/pr/review` — approves, requests changes on, or comments on a PR
/// strictly as `mikeacjones` via host `gh` CLI.
pub async fn handle_submit_pr_review(
    State(state): State<Arc<UiConsoleState>>,
    Json(req): Json<PrReviewActionRequest>,
) -> Response {
    let now_ms = current_unix_ms();

    let gh = match require_gh_operator(&state) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let (owner, repo, _project_id) =
        match resolve_target_repo(&state, req.project_id.as_deref(), req.owner.as_deref(), req.repo.as_deref()) {
            Ok(t) => t,
            Err(resp) => return resp,
        };

    let owner_cl = owner.clone();
    let repo_cl = repo.clone();
    let pr_num = req.pr_number;
    let expected_sha = req.expected_head_sha.clone();
    let review_req = OperatorPrReviewRequest {
        owner: owner.clone(),
        repo: repo.clone(),
        pr_number: req.pr_number,
        decision: req.decision,
        body: req.body.clone(),
        expected_head_sha: req.expected_head_sha.clone(),
    };
    let gh_cl = Arc::clone(&gh);

    let outcome = tokio::task::spawn_blocking(move || {
        let pr_snap = gh_cl.fetch_pull_request_state(&owner_cl, &repo_cl, pr_num)?;
        if let Some(exp) = expected_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && pr_snap.head_sha != exp
        {
            return Err(GhOperatorError::Conflict(format!(
                "PR #{pr_num} head_sha advanced from '{exp}' to '{}'",
                pr_snap.head_sha
            )));
        }
        let receipt = gh_cl.submit_pull_request_review(&review_req)?;
        Ok((pr_snap, receipt))
    })
    .await;

    let (pr_snap, receipt) = match outcome {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => return gh_operator_err_response(err),
        Err(join_err) => return internal_error(format!("gh task join error: {join_err}")),
    };

    let workitem_id = match pr_snap.linked_issue {
        Some(iss) => workitem_issue_workflow_id(&owner, &repo, iss),
        None => workitem_pr_workflow_id(&owner, &repo, req.pr_number),
    };
    let thread_id = req
        .thread_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| workitem_id.clone());

    record_reply_in_inbox(&state, &thread_id, req.cursor_id, now_ms);

    let echo_guid = ui_echo_delivery_key_for_pr_review(&owner, &repo, receipt.review_id);
    let payload = json!({
        "action": "submitted",
        "repository": {
            "name": repo,
            "owner": { "login": owner },
        },
        "pull_request": {
            "number": req.pr_number,
            "body": pr_snap.body,
            "draft": pr_snap.is_draft,
            "head": { "ref": pr_snap.head_branch, "sha": pr_snap.head_sha },
            "base": { "sha": pr_snap.base_sha },
        },
        "review": {
            "id": receipt.review_id,
            "state": req.decision.webhook_state(),
            "body": req.body.unwrap_or_default(),
            "user": { "login": receipt.author },
        },
        "sender": { "login": receipt.author },
    });

    if let Err(resp) = dispatch_write_through_webhook(
        &state,
        echo_guid,
        &owner,
        "pull_request_review",
        payload,
        now_ms,
    )
    .await
    {
        return resp;
    }

    json_response(
        StatusCode::OK,
        &json!({
            "status": "reviewed",
            "workitem_id": workitem_id,
            "pr_number": req.pr_number,
            "review_id": receipt.review_id,
            "review_state": req.decision.webhook_state(),
            "review_url": receipt.html_url,
            "actor": receipt.author,
        }),
    )
}

/// `POST /api/v1/actions/pr/merge` — merges a PR strictly as `mikeacjones` via host `gh` CLI,
/// enforcing `expected_head_sha` optimistic concurrency.
pub async fn handle_merge_pr(
    State(state): State<Arc<UiConsoleState>>,
    Json(req): Json<PrMergeActionRequest>,
) -> Response {
    let now_ms = current_unix_ms();

    let gh = match require_gh_operator(&state) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    let (owner, repo, _project_id) =
        match resolve_target_repo(&state, req.project_id.as_deref(), req.owner.as_deref(), req.repo.as_deref()) {
            Ok(t) => t,
            Err(resp) => return resp,
        };

    let owner_cl = owner.clone();
    let repo_cl = repo.clone();
    let pr_num = req.pr_number;
    let merge_req = OperatorPrMergeRequest {
        owner: owner.clone(),
        repo: repo.clone(),
        pr_number: req.pr_number,
        merge_method: req.merge_method,
        expected_head_sha: req.expected_head_sha.clone(),
        commit_title: req.commit_title.clone(),
        commit_message: req.commit_message.clone(),
    };
    let gh_cl = Arc::clone(&gh);

    let outcome = tokio::task::spawn_blocking(move || {
        let pr_snap = gh_cl.fetch_pull_request_state(&owner_cl, &repo_cl, pr_num)?;
        if let Some(exp) = merge_req
            .expected_head_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && pr_snap.head_sha != exp
        {
            return Err(GhOperatorError::Conflict(format!(
                "PR #{pr_num} head_sha advanced from '{exp}' to '{}'",
                pr_snap.head_sha
            )));
        }
        let receipt = gh_cl.merge_pull_request(&merge_req)?;
        Ok((pr_snap, receipt))
    })
    .await;

    let (pr_snap, receipt) = match outcome {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => return gh_operator_err_response(err),
        Err(join_err) => return internal_error(format!("gh task join error: {join_err}")),
    };

    let workitem_id = match pr_snap.linked_issue {
        Some(iss) => workitem_issue_workflow_id(&owner, &repo, iss),
        None => workitem_pr_workflow_id(&owner, &repo, req.pr_number),
    };
    let thread_id = req
        .thread_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| workitem_id.clone());

    record_reply_in_inbox(&state, &thread_id, req.cursor_id, now_ms);

    let echo_guid = ui_echo_delivery_key_for_pr_merge(&owner, &repo, req.pr_number);
    let payload = json!({
        "action": "closed",
        "repository": {
            "name": repo,
            "owner": { "login": owner },
        },
        "pull_request": {
            "number": req.pr_number,
            "merged": true,
            "merge_commit_sha": receipt.merge_commit_sha,
            "body": pr_snap.body,
            "draft": pr_snap.is_draft,
            "user": { "login": receipt.actor },
            "head": {
                "ref": pr_snap.head_branch,
                "sha": pr_snap.head_sha,
                "repo": {
                    "full_name": format!("{owner}/{repo}"),
                    "name": repo,
                    "owner": { "login": owner },
                },
            },
            "base": { "sha": pr_snap.base_sha },
        },
        "sender": { "login": receipt.actor },
    });

    if let Err(resp) =
        dispatch_write_through_webhook(&state, echo_guid, &owner, "pull_request", payload, now_ms)
            .await
    {
        return resp;
    }

    json_response(
        StatusCode::OK,
        &json!({
            "status": "merged",
            "workitem_id": workitem_id,
            "pr_number": req.pr_number,
            "merge_commit_sha": receipt.merge_commit_sha,
            "merge_method": req.merge_method.as_str(),
            "actor": receipt.actor,
        }),
    )
}

/// `POST /api/v1/actions/inception/new` — launches a zero-repo greenfield `Project` inception
/// (`workitem/inception/<ulid>`) from the Operator console `New Project` composer without blocking on
/// `tsf worker`.
pub async fn handle_start_inception(
    State(state): State<Arc<UiConsoleState>>,
    caller: Option<Extension<AuthenticatedCaller>>,
    Json(req): Json<NewProjectComposerRequest>,
) -> Response {
    let now_ms = current_unix_ms();

    // Spec §3.1: remote paired clients may propose/inspect inception, but `auto_accept_first`
    // writes `projects.toml` automatically and requires Local Mac UDS authority.
    let authority = caller
        .map(|Extension(c)| c.authority)
        .unwrap_or(CallerAuthority::RemotePairedDevice);
    if req.auto_accept_first
        && let Err(err) =
            check_operation_authority(authority, ConsoleOperation::InceptionEnrollProjectsToml)
    {
        return json_response(
            StatusCode::FORBIDDEN,
            &json!({
                "error": err.to_string(),
                "code": err.error_code(),
            }),
        );
    }

    let idea = req.idea.trim().to_string();
    if idea.is_empty() {
        return bad_request("project idea must not be empty");
    }

    let actor = match verify_operator_actor(&state).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let orchestrator = match &state.orchestrator {
        Some(o) => Arc::clone(o),
        None => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "orchestrator client not configured on UI console" })),
            )
                .into_response();
        }
    };

    let inception_id = match req
        .inception_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => explicit.to_string(),
        None => match mint_inception_ulid(now_ms.max(0) as u64) {
            Ok(id) => id,
            Err(msg) => return internal_error(msg),
        },
    };
    let workflow_id = workitem_inception_workflow_id(&inception_id);

    let wf_input = WorkItemWorkflowInput {
        workitem_id: workflow_id.clone(),
        project_id: "_inception".into(),
        owner: req.owner.as_str().to_string(),
        repo: "_inception".into(),
        kind: WorkItemKind::Inception,
        timing: WorkflowTimingConfig::default(),
        coordinator_workflow_id: None,
        enable_check_execution: false,
        enable_implement_execution: false,
        enable_rework_execution: false,
        autonomy_mode: AutonomyMode::HumanMerge,
        default_pool: req.pool,
        max_project_workitems: 2,
        operator_login: actor.clone(),
        base_branch: "main".into(),
        branch_prefix: "tsf/".into(),
        continue_as_new_event_threshold: None,
        carried_state: None,
        inception: Some(InceptionWorkflowSpec {
            inception_id: inception_id.clone(),
            idea,
            owner: req.owner,
            visibility: req.visibility,
            auto_accept_first: req.auto_accept_first,
            pool: req.pool,
        }),
        enable_explore_execution: false,
        explore_auto_ready: false,
    };

    match orchestrator.start_inception_workflow(wf_input).await {
        Ok(started_wf_id) => json_response(
            StatusCode::ACCEPTED,
            &json!({
                "status": "started",
                "inception_id": inception_id,
                "workflow_id": started_wf_id,
                "owner": req.owner,
                "visibility": req.visibility,
                "auto_accept_first": req.auto_accept_first,
                "pool": req.pool,
                "actor": actor,
            }),
        ),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": format!("failed to start inception workflow: {err}") })),
        )
            .into_response(),
    }
}

/// `POST /api/v1/actions/inception/pick` — selects one of the 3 Stage-1 greenfield inception
/// repository slugs (`"1"`, `"2"`, `"3"`, or exact slug) and signals `WorkItemWorkflow::pick_inception_slug`
/// immediately without blocking on `tsf worker`.
pub async fn handle_pick_inception_slug(
    State(state): State<Arc<UiConsoleState>>,
    caller: Option<Extension<AuthenticatedCaller>>,
    Json(req): Json<PickInceptionSlugActionRequest>,
) -> Response {
    let now_ms = current_unix_ms();

    // Spec §3.1: `inception/pick` triggers `projects.toml` enrollment and requires Local Mac UDS
    // authority (`POST /local/v1/inception/{id}/authorize-enroll`).
    let authority = caller
        .map(|Extension(c)| c.authority)
        .unwrap_or(CallerAuthority::RemotePairedDevice);
    if let Err(err) =
        check_operation_authority(authority, ConsoleOperation::InceptionEnrollProjectsToml)
    {
        return json_response(
            StatusCode::FORBIDDEN,
            &json!({
                "error": err.to_string(),
                "code": err.error_code(),
            }),
        );
    }

    let workflow_id = req.workflow_id.trim().to_string();
    let raw_choice = req.choice.trim().to_string();
    if workflow_id.is_empty() || raw_choice.is_empty() {
        return bad_request("workflow_id and choice must not be empty");
    }

    let actor = match verify_operator_actor(&state).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let orchestrator = match &state.orchestrator {
        Some(o) => Arc::clone(o),
        None => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "orchestrator client not configured on UI console" })),
            )
                .into_response();
        }
    };

    let thread_id = req
        .thread_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| workflow_id.clone());

    // Validate against any recorded `inception-options@1` candidates and guard against duplicate picks.
    let (candidates_opt, already_answered) = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let events = match guard.list_ui_thread_events(&thread_id, 50) {
            Ok(evts) => evts,
            Err(err) => return ledger_err_response(err),
        };
        let inbox_st = match guard.get_ui_inbox_state(&thread_id) {
            Ok(st) => st,
            Err(err) => return ledger_err_response(err),
        };
        let latest_opts = events
            .iter()
            .rev()
            .find(|e| e.block_schema == INCEPTION_OPTIONS_BLOCK_SCHEMA);
        let already = match (latest_opts, inbox_st.and_then(|s| s.last_reply_cursor)) {
            (Some(evt), Some(replied_cur)) => replied_cur >= evt.cursor_id,
            _ => false,
        };
        let cands = latest_opts
            .and_then(|e| e.payload.get("candidates"))
            .and_then(|v| serde_json::from_value::<Vec<SlugOption>>(v.clone()).ok());
        (cands, already)
    };

    if already_answered {
        return (
            StatusCode::CONFLICT,
            Json(json!({
                "error": format!("inception slug already selected for '{workflow_id}'"),
                "code": "inception_already_selected",
            })),
        )
            .into_response();
    }

    let selected_slug = if let Some(candidates) = candidates_opt {
        match resolve_inception_slug_choice(&raw_choice, &candidates) {
            Ok(picked) => picked.slug,
            Err(msg) => return bad_request(msg),
        }
    } else {
        raw_choice
    };

    if let Err(err) = orchestrator
        .pick_inception_slug(workflow_id.clone(), selected_slug.clone())
        .await
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": format!("failed to signal inception slug choice: {err}") })),
        )
            .into_response();
    }

    record_reply_in_inbox(&state, &thread_id, req.cursor_id, now_ms);

    json_response(
        StatusCode::OK,
        &json!({
            "status": "slug_selected",
            "workflow_id": workflow_id,
            "selected_slug": selected_slug,
            "actor": actor,
        }),
    )
}

fn require_gh_operator(
    state: &UiConsoleState,
) -> Result<Arc<dyn OperatorGitHubClient>, Response> {
    state.gh_operator.clone().ok_or_else(|| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "host gh operator client is not configured on UI console" })),
        )
            .into_response()
    })
}

async fn verify_operator_actor(state: &UiConsoleState) -> Result<String, Response> {
    if let Some(gh) = &state.gh_operator {
        let gh_cl = Arc::clone(gh);
        match tokio::task::spawn_blocking(move || gh_cl.verify_operator_identity()).await {
            Ok(Ok(login)) => Ok(login),
            Ok(Err(err)) => Err(gh_operator_err_response(err)),
            Err(join_err) => Err(internal_error(format!("gh task join error: {join_err}"))),
        }
    } else {
        Ok(DEFAULT_OPERATOR_LOGIN.to_string())
    }
}

fn resolve_target_repo(
    state: &UiConsoleState,
    project_id: Option<&str>,
    owner: Option<&str>,
    repo: Option<&str>,
) -> Result<(String, String, String), Response> {
    let projects: ProjectsConfig = state.projects.load_projects().map_err(|e| {
        internal_error(format!("failed to load projects.toml: {e}"))
    })?;

    if let (Some(o), Some(r)) = (
        owner.map(str::trim).filter(|s| !s.is_empty()),
        repo.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        if let Some((proj, enrolled)) = projects.find_enrolled_repo(o, r) {
            return Ok((
                enrolled.owner.clone(),
                enrolled.name.clone(),
                proj.project_id.clone(),
            ));
        }
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("repository '{o}/{r}' is not enrolled in projects.toml") })),
        )
            .into_response());
    }

    let Some(pid) = project_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(bad_request(
            "either project_id or explicit (owner, repo) must be provided",
        ));
    };

    let Some(proj) = projects.projects.iter().find(|p| p.project_id == pid) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("project '{pid}' not found in projects.toml") })),
        )
            .into_response());
    };

    if let Some(target_repo_name) = repo.map(str::trim).filter(|s| !s.is_empty())
        && let Some(matched) = proj
            .repos
            .iter()
            .find(|r| r.name.eq_ignore_ascii_case(target_repo_name))
    {
        return Ok((
            matched.owner.clone(),
            matched.name.clone(),
            proj.project_id.clone(),
        ));
    }

    let Some(primary) = proj.repos.iter().find(|r| r.role == RepoRole::Primary) else {
        return Err(internal_error(format!(
            "project '{pid}' has no primary repository"
        )));
    };
    Ok((
        primary.owner.clone(),
        primary.name.clone(),
        proj.project_id.clone(),
    ))
}

struct IssueConcurrencyCheck<'a> {
    owner: &'a str,
    repo: &'a str,
    issue_number: u64,
    workitem_id: &'a str,
    thread_id: &'a str,
}

async fn verify_issue_concurrency(
    state: &UiConsoleState,
    gh: &Arc<dyn OperatorGitHubClient>,
    target: IssueConcurrencyCheck<'_>,
    submitted: Option<&PromptConcurrencyToken>,
) -> Result<tsf_adapters::gh_operator::OperatorIssueSnapshot, Response> {
    let owner_cl = target.owner.to_string();
    let repo_cl = target.repo.to_string();
    let issue_number = target.issue_number;
    let gh_cl = Arc::clone(gh);
    let live_issue = match tokio::task::spawn_blocking(move || {
        gh_cl.fetch_issue_state(&owner_cl, &repo_cl, issue_number)
    })
    .await
    {
        Ok(Ok(snap)) => snap,
        Ok(Err(err)) => return Err(gh_operator_err_response(err)),
        Err(join_err) => return Err(internal_error(format!("gh task join error: {join_err}"))),
    };

    if let Some(submitted_tok) = submitted {
        let ledger_tok = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            guard
                .latest_ui_prompt_concurrency_token(target.workitem_id)
                .ok()
                .flatten()
                .or_else(|| {
                    guard
                        .latest_ui_prompt_concurrency_token(target.thread_id)
                        .ok()
                        .flatten()
                })
        };

        let ledger_rev = ledger_tok.as_ref().map(|t| t.prompt_rev);
        let gh_marker_rev = live_issue
            .latest_clarification_marker
            .as_ref()
            .map(|(r, _)| i64::from(*r));
        let actual_rev = match (ledger_rev, gh_marker_rev) {
            (Some(a), Some(b)) => a.max(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => submitted_tok.prompt_rev,
        };

        let current_tok = PromptConcurrencyToken {
            prompt_rev: actual_rev,
            issue_body_sha256: live_issue.body_sha256.clone(),
        };

        if let Err(conflict) = verify_prompt_concurrency(submitted_tok, &current_tok) {
            return Err((
                StatusCode::CONFLICT,
                Json(json!({
                    "error": conflict.to_string(),
                    "code": "prompt_concurrency_conflict",
                    "conflict": conflict,
                })),
            )
                .into_response());
        }
    }

    Ok(live_issue)
}

fn record_reply_in_inbox(
    state: &UiConsoleState,
    thread_id: &str,
    cursor_id: Option<i64>,
    now_ms: i64,
) {
    let guard = state.ledger.lock().expect("runs-ledger mutex");
    let _ = guard.record_ui_inbox_thread_reply(thread_id, cursor_id, now_ms);
}

async fn dispatch_write_through_webhook(
    state: &UiConsoleState,
    echo_guid: String,
    owner_app: &str,
    event_type: &str,
    payload: Value,
    now_ms: i64,
) -> Result<(), Response> {
    let Some(processor) = &state.webhook_processor else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "webhook processor not configured on UI console" })),
        )
            .into_response());
    };

    match processor
        .process_delivery(IncomingWebhookDelivery {
            delivery_guid: echo_guid,
            owner_app: owner_app.to_string(),
            event_type: event_type.to_string(),
            payload,
            received_at_ms: now_ms,
        })
        .await
    {
        Ok(_) => Ok(()),
        Err(err) => {
            tracing::error!(error = %err, "tsf ui write-through orchestrator dispatch failed");
            Err((
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "error": format!("GitHub mutation succeeded, Temporal signal will reconcile via webhook replay: {err}"),
                })),
            )
                .into_response())
        }
    }
}

fn mint_inception_ulid(now_ms: u64) -> Result<String, String> {
    let mut rand_bytes = [0u8; 10];
    random_fill(&mut rand_bytes).map_err(|_| "CSPRNG failure minting inception ULID".to_string())?;
    let mut random_80: u128 = 0;
    for b in rand_bytes {
        random_80 = (random_80 << 8) | u128::from(b);
    }
    Ok(RunId::from_parts(now_ms, random_80).to_string())
}

fn gh_operator_err_response(err: GhOperatorError) -> Response {
    match err {
        GhOperatorError::Validation(msg) => bad_request(msg),
        GhOperatorError::Conflict(msg) => (
            StatusCode::CONFLICT,
            Json(json!({
                "error": msg,
                "code": "github_conflict",
            })),
        )
            .into_response(),
        GhOperatorError::UnauthorizedIdentity { expected, actual } => (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": format!("unauthorized host gh identity '{actual}' (expected '{expected}')"),
                "code": "unauthorized_gh_identity",
            })),
        )
            .into_response(),
        other => {
            tracing::error!(error = %other, "host gh operator command failed");
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({ "error": other.to_string() })),
            )
                .into_response()
        }
    }
}

fn bad_request(msg: impl Into<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": msg.into() })),
    )
        .into_response()
}

fn internal_error(msg: impl Into<String>) -> Response {
    let message = msg.into();
    tracing::error!(error = %message, "tsf ui action internal error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": message })),
    )
        .into_response()
}

fn ledger_err_response(err: LedgerError) -> Response {
    tracing::error!(error = %err, "tsf ui ledger operation failed");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({ "error": "runs-ledger error" })),
    )
        .into_response()
}

fn json_response<T: Serialize>(status: StatusCode, payload: &T) -> Response {
    let mut resp = (status, Json(payload)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}
