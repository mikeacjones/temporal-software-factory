//! Shared webhook ingestion, `webhook_deliveries` deduplication (`7d` TTL),
//! Temporal `signal_with_start` dispatching, and `GET /app/hook/deliveries`
//! missed-delivery replay pipeline (Spec §1.2, §1.6, §2.1, ADR-0004).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::HeaderMap;
use serde_json::Value;
use temporalio_client::{Client, WorkflowSignalOptions, WorkflowStartOptions};
use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use thiserror::Error;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::forgejo_client::ForgejoClient;
use tsf_adapters::forgejo_webhook::{
    FORGEJO_DELIVERY_HEADER, FORGEJO_EVENT_HEADER, ForgejoTrackerProjectBinding,
    decode_and_route_forgejo_webhook_with_label_history, extract_forgejo_delivery_id,
    extract_forgejo_event_type, extract_forgejo_signature, verify_forgejo_webhook_signature,
};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{
    GitHubError, HumanSurface, OpsFaultReport, WebhookDeliverySource, parse_rfc3339_utc_secs,
};
use tsf_adapters::github_webhook::decode_and_route_github_webhook;
use tsf_adapters::ledger::{LedgerError, RunsLedger, WebhookDeliveryRow};
use tsf_adapters::ticket_tracker::{TicketTracker, TicketUpdate, TicketUpdateKind};
use tsf_adapters::time::{current_unix_secs, current_utc_rfc3339};
use tsf_policy::climb::{extract_climb_name_from_pr, is_climb_branch_or_pr, parse_climb_pr_marker};
use tsf_policy::config::{AutonomyMode, ProjectsConfig, RepoConfig, RunnerPool};
use tsf_policy::fault::FaultCode;
use tsf_policy::identity::{
    GitHostId, RepositoryRef, TicketRef, TicketTrackerId, WorkItemIdentity,
    format_workitem_workflow_id,
};
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::public_release::SemverReleaseTag;
use tsf_policy::readiness::{
    is_human_revert_commit_or_pr, is_retro_branch_or_pr, should_trigger_watermark_retro,
};
use tsf_policy::release_staging::{release_staging_workflow_id, resolve_target_release_version};
use tsf_policy::trigger::AuthorityContext;
use tsf_policy::ui::{UiWebhookEchoKey, extract_ui_echo_key_from_webhook};
use tsf_policy::webhook::{
    RoutedWebhookDetail, RoutedWebhookDispatch, WebhookDropReason, WebhookRouteDecision,
    WebhookRouteError, extract_factory_issue_number, workitem_issue_workflow_id,
};
use tsf_policy::workitem::{
    BlockerCloseReason, DEFAULT_OPERATOR_LOGIN, SlashCommand, WorkItemKind, parse_slash_command,
};
use tsf_workflows::activities::{ReplayMissedWebhooksInput, ReplayMissedWebhooksOutput};
use tsf_workflows::release_staging::{ReleaseStagingWorkflow, ReleaseStagingWorkflowInput};
use tsf_workflows::scheduled::{
    ScheduledPostMergeBaseCheckInput, ScheduledRetroInput, ScheduledTaskKind,
    ScheduledTriggerInput, ScheduledTriggerWorkflow,
};
use tsf_workflows::workitem::{
    NotifyChildMergedSignal, WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput,
};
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

/// Trait seam for delivering routed Triggers into Temporal `WorkItemWorkflow` via
/// `signal_with_start` (enrolling triggers) or signal-only (non-enrolling / terminal triggers).
pub trait WebhookTriggerClient: Send + Sync {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    /// Send a signal to an already-running `WorkItemWorkflow` **without** starting a new execution.
    ///
    /// Returns `Ok(true)` if the signal was delivered to a running workflow, `Ok(false)` if no
    /// running workflow exists (`NotFound` / `WorkflowExecutionAlreadyCompleted`), or `Err(msg)` on
    /// transient Temporal transport failure (`#70`, `#73`).
    fn signal_existing_workitem<'a>(
        &'a self,
        _workflow_id: String,
        _signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async { Ok(false) })
    }

    /// Start a `1-in-10` watermark `Retro` workflow (`sched/<project>/retro-watermark-<count>`)
    /// idempotently (`#50` AC 4). Default no-op on lightweight unit-test stubs.
    fn start_watermark_retro<'a>(
        &'a self,
        _workflow_id: String,
        _input: ScheduledTriggerInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Start a post-merge `base_branch` `Check` workflow (`sched/<project>/post-merge-base-check-<sha>`)
    /// under `autonomous_squash` so post-merge `base_branch` breaks trip Circuit-Breaker #1 (`#52` AC 4).
    fn start_post_merge_base_check<'a>(
        &'a self,
        _workflow_id: String,
        _input: ScheduledTriggerInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Start an operator-triggered pre-tag `ReleaseStagingWorkflow`
    /// (`release-stage/<owner>/<primary>/<version>`, Spec §4.2, ADR-0015).
    fn start_release_staging<'a>(
        &'a self,
        _workflow_id: String,
        _input: ReleaseStagingWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    /// Notify a parent Feature Request `WorkItemWorkflow` that a linked child ticket PR merged
    /// onto the repository's default branch (`#10`, Spec §8.3), triggering verified merge
    /// verification and frontier reconciliation.
    ///
    /// Returns `Ok(true)` if delivered to a running parent workflow, `Ok(false)` if no running
    /// parent workflow exists (`NotFound` / `WorkflowExecutionAlreadyCompleted`), or `Err(msg)` on
    /// transient Temporal transport failure.
    fn signal_notify_child_merged<'a>(
        &'a self,
        _workflow_id: String,
        _signal: NotifyChildMergedSignal,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async { Ok(false) })
    }
}

/// Live Temporal `signal_with_start_workflow` Trigger client targeting `WorkItemWorkflow` on `orchestrator`.
#[derive(Clone)]
pub struct TemporalTriggerClient {
    client: Client,
    timing: WorkflowTimingConfig,
    coordinator_workflow_id: Option<String>,
    enable_explore_execution: bool,
}

impl TemporalTriggerClient {
    pub fn new(client: Client) -> Self {
        Self {
            client,
            timing: WorkflowTimingConfig::production(),
            coordinator_workflow_id: None,
            enable_explore_execution: true,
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

    /// Override whether `Explore` execution (`#47`) is enabled when a coordinator is attached.
    /// Defaults to `true` for production `tsf ingress`; legacy pre-`#47` E2E harnesses that test
    /// `Implement`/`Rework` directly on prose issues without Explore fetchers can pass `false`.
    pub fn with_explore_execution(mut self, enabled: bool) -> Self {
        self.enable_explore_execution = enabled;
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
                input.enable_rework_execution = true;
                input.enable_explore_execution = self.enable_explore_execution;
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

    fn signal_existing_workitem<'a>(
        &'a self,
        workflow_id: String,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async move {
            let handle = self
                .client
                .get_workflow_handle::<WorkItemWorkflow>(workflow_id);
            match handle
                .signal(
                    WorkItemWorkflow::on_trigger,
                    signal,
                    WorkflowSignalOptions::default(),
                )
                .await
            {
                Ok(()) => Ok(true),
                Err(err) => {
                    let msg = err.to_string();
                    if is_temporal_workflow_not_running_error(&msg) {
                        Ok(false)
                    } else {
                        Err(msg)
                    }
                }
            }
        })
    }

    fn start_watermark_retro<'a>(
        &'a self,
        workflow_id: String,
        mut input: ScheduledTriggerInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            input.timing = self.timing;
            match self
                .client
                .start_workflow(
                    ScheduledTriggerWorkflow::run,
                    input,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, workflow_id).build(),
                )
                .await
            {
                Ok(_) => Ok(()),
                Err(err) => {
                    let msg = err.to_string();
                    if msg.contains("AlreadyExists") || msg.contains("already started") {
                        Ok(())
                    } else {
                        Err(msg)
                    }
                }
            }
        })
    }

    fn start_post_merge_base_check<'a>(
        &'a self,
        workflow_id: String,
        input: ScheduledTriggerInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        self.start_watermark_retro(workflow_id, input)
    }

    fn start_release_staging<'a>(
        &'a self,
        workflow_id: String,
        mut input: ReleaseStagingWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            input.timing = self.timing;
            match self
                .client
                .start_workflow(
                    ReleaseStagingWorkflow::run,
                    input,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &workflow_id).build(),
                )
                .await
            {
                Ok(_) => Ok(()),
                Err(err) => {
                    let msg = err.to_string();
                    if msg.contains("AlreadyExists") || msg.contains("already started") {
                        Err(format!(
                            "release staging workflow '{workflow_id}' is already running: {msg}"
                        ))
                    } else {
                        Err(msg)
                    }
                }
            }
        })
    }

    fn signal_notify_child_merged<'a>(
        &'a self,
        workflow_id: String,
        signal: NotifyChildMergedSignal,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        Box::pin(async move {
            let handle = self
                .client
                .get_workflow_handle::<WorkItemWorkflow>(workflow_id);
            match handle
                .signal(
                    WorkItemWorkflow::notify_child_merged,
                    signal,
                    WorkflowSignalOptions::default(),
                )
                .await
            {
                Ok(()) => Ok(true),
                Err(err) => {
                    let msg = err.to_string();
                    if is_temporal_workflow_not_running_error(&msg) {
                        Ok(false)
                    } else {
                        Err(msg)
                    }
                }
            }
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

/// Configured Forgejo webhook ingress endpoint registered on [`WebhookProcessor`] (`P4H`, ADR-0020).
#[derive(Clone)]
pub struct ForgejoWebhookEndpoint {
    pub git_host: GitHostId,
    pub web_base_url: String,
    pub webhook_secret: Vec<u8>,
    pub tracker_bindings: Vec<ForgejoTrackerProjectBinding>,
}

/// Verified Forgejo webhook delivery ready for routing, deduplication, and Temporal dispatch
/// (`P4H`, ADR-0020).
#[derive(Debug, Clone)]
pub struct IncomingForgejoWebhookDelivery {
    pub git_host: GitHostId,
    pub web_base_url: String,
    pub delivery_id: String,
    pub event_type: String,
    pub payload: Value,
    pub received_at_ms: i64,
    pub tracker_bindings: Vec<ForgejoTrackerProjectBinding>,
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
    /// Signal-only delivery (terminal `*.closed` or non-enrolling event) found no running
    /// `WorkItemWorkflow` and was safely ignored without spawning a zombie workflow (`#70`, `#73`).
    IgnoredNoRunningWorkflow {
        workflow_id: String,
    },
    BaseBranchSwept {
        project_id: String,
        repo: String,
        stale_discoveries: Vec<String>,
    },
}

/// Errors encountered while processing a webhook delivery.
#[derive(Debug, Error)]
pub enum WebhookProcessError {
    #[error("invalid webhook HMAC signature")]
    InvalidSignature,

    #[error("missing required webhook header '{header}'")]
    MissingHeader { header: &'static str },

    #[error("invalid webhook JSON payload: {0}")]
    InvalidJson(String),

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

/// One open `tsf:ready` dependent issue discovered when a blocking issue `#B` closes (`#33` AC 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBlockedDependent {
    pub issue_number: u64,
    pub issue_body_sha256: String,
    pub remaining_open_blockers: u32,
}

/// Injectable seam for `GET /repos/{owner}/{repo}/issues/{B}/dependencies/blocking` +
/// remaining open `blocked_by` checks on `issues.closed` (`#33` AC 3).
pub trait BlockerDependencyResolver: Send + Sync {
    fn resolve_ready_dependents<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        blocker_issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ResolvedBlockedDependent>, String>> + Send + 'a>>;

    /// If `closed_issue_number` is a decomposed child (`<!-- tsf-decompose: parent=P ... -->`)
    /// whose parent `#P` is still open with `tsf:decompose` and every sub-issue of `#P` is now
    /// closed, post a summary comment and close `#P` as completed (Fix #63a).
    fn maybe_close_completed_decompose_parent<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _closed_issue_number: u64,
        _closed_issue_body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<u64>, String>> + Send + 'a>> {
        Box::pin(async { Ok(None) })
    }
}

/// Live GitHub-backed reverse-dependency resolver querying `/dependencies/blocking` and
/// `/dependencies/blocked_by` (`#33` AC 3).
pub struct LiveBlockerDependencyResolver {
    github: Arc<dyn HumanSurface>,
}

impl LiveBlockerDependencyResolver {
    pub fn new(github: Arc<dyn HumanSurface>) -> Self {
        Self { github }
    }
}

impl BlockerDependencyResolver for LiveBlockerDependencyResolver {
    fn resolve_ready_dependents<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        blocker_issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ResolvedBlockedDependent>, String>> + Send + 'a>>
    {
        Box::pin(async move {
            let dependents = self
                .github
                .list_issues_blocked_by(owner, repo, blocker_issue_number)
                .await
                .map_err(|e| format!("list_issues_blocked_by(#{blocker_issue_number}): {e}"))?;

            let mut out = Vec::new();
            for dep in dependents {
                if !dep.state.eq_ignore_ascii_case("open") {
                    continue;
                }
                if !dep.labels.iter().any(|l| l == "tsf:ready") {
                    continue;
                }
                let remaining_open_blockers = self
                    .github
                    .count_open_blockers(owner, repo, dep.number)
                    .await
                    .map_err(|e| format!("count_open_blockers(#{}): {e}", dep.number))?;
                out.push(ResolvedBlockedDependent {
                    issue_number: dep.number,
                    issue_body_sha256: compute_issue_body_sha256(&dep.body),
                    remaining_open_blockers,
                });
            }
            Ok(out)
        })
    }

    fn maybe_close_completed_decompose_parent<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        closed_issue_number: u64,
        closed_issue_body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<u64>, String>> + Send + 'a>> {
        Box::pin(async move {
            let owned_body;
            let body_ref = if closed_issue_body.trim().is_empty() {
                owned_body = self
                    .github
                    .get_issue(owner, repo, closed_issue_number)
                    .await
                    .map(|d| d.body)
                    .unwrap_or_default();
                owned_body.as_str()
            } else {
                closed_issue_body
            };
            let Some(marker) = tsf_policy::decompose::parse_decompose_marker(body_ref) else {
                return Ok(None);
            };
            let parent_num = marker.parent_issue_number;
            if parent_num == 0 || parent_num == closed_issue_number {
                return Ok(None);
            }

            let parent = self
                .github
                .get_issue(owner, repo, parent_num)
                .await
                .map_err(|e| format!("get_issue(#{parent_num}): {e}"))?;
            if !parent.state.eq_ignore_ascii_case("open")
                || !parent.labels.iter().any(|l| l == "tsf:decompose")
            {
                return Ok(None);
            }

            let subs = self
                .github
                .list_sub_issues(owner, repo, parent_num)
                .await
                .map_err(|e| format!("list_sub_issues(#{parent_num}): {e}"))?;
            if subs.is_empty()
                || !subs
                    .iter()
                    .all(|s| s.state.eq_ignore_ascii_case("closed") || s.number == closed_issue_number)
            {
                return Ok(None);
            }

            let _ = self
                .github
                .create_issue_comment(
                    owner,
                    repo,
                    parent_num,
                    &format!(
                        "All {} decomposed sub-issue(s) have closed (final child #{closed_issue_number}); closing parent epic #{parent_num} automatically.",
                        subs.len()
                    ),
                )
                .await;
            self.github
                .close_issue(owner, repo, parent_num)
                .await
                .map_err(|e| format!("close_issue(#{parent_num}): {e}"))?;
            Ok(Some(parent_num))
        })
    }
}

/// Live Forgejo-backed reverse-dependency resolver querying `/issues/{B}/blocks` and
/// `/issues/{dep}/dependencies` (`P4H`, ADR-0020).
pub struct ForgejoBlockerDependencyResolver {
    client: Arc<ForgejoClient>,
}

impl ForgejoBlockerDependencyResolver {
    pub fn new(client: Arc<ForgejoClient>) -> Self {
        Self { client }
    }
}

impl BlockerDependencyResolver for ForgejoBlockerDependencyResolver {
    fn resolve_ready_dependents<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        blocker_issue_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ResolvedBlockedDependent>, String>> + Send + 'a>>
    {
        Box::pin(async move {
            let dependents = self
                .client
                .list_issue_blocks(owner, repo, blocker_issue_number, AuthorityContext::Factory)
                .await
                .map_err(|e| format!("forgejo list_issue_blocks failed: {e}"))?;

            let mut out = Vec::new();
            for dep in dependents {
                if !dep.state.eq_ignore_ascii_case("open") {
                    continue;
                }
                if !dep
                    .labels
                    .iter()
                    .any(|l| l.name.eq_ignore_ascii_case("tsf:ready"))
                {
                    continue;
                }
                let blockers = self
                    .client
                    .list_issue_dependencies(owner, repo, dep.number, AuthorityContext::Factory)
                    .await
                    .map_err(|e| {
                        format!(
                            "forgejo list_issue_dependencies failed for #{}: {e}",
                            dep.number
                        )
                    })?;
                let remaining_open_blockers = blockers
                    .iter()
                    .filter(|b| b.state.eq_ignore_ascii_case("open"))
                    .count() as u32;
                out.push(ResolvedBlockedDependent {
                    issue_number: dep.number,
                    issue_body_sha256: compute_issue_body_sha256(&dep.body),
                    remaining_open_blockers,
                });
            }
            Ok(out)
        })
    }
}

/// Injectable seam for reconciling Project `.tsf.toml` `[[schedules]]` into Temporal Schedules
/// whenever a `base_branch` push modifies `.tsf.toml` (Spec §1.4).
pub trait ProjectScheduleReconciler: Send + Sync {
    fn reconcile_for_base_push<'a>(
        &'a self,
        project_id: &'a str,
        owner: &'a str,
        repo: &'a str,
        after_sha: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

/// Shared deduplication + routing + Temporal dispatch pipeline used by both
/// `:7335` live webhook ingress and 3-minute `GET /app/hook/deliveries` replay.
pub struct WebhookProcessor {
    ledger: Arc<Mutex<RunsLedger>>,
    projects: Arc<dyn ProjectsProvider>,
    trigger_client: Arc<dyn WebhookTriggerClient>,
    dependency_resolver: Option<Arc<dyn BlockerDependencyResolver>>,
    provider_dependency_resolvers: BTreeMap<String, Arc<dyn BlockerDependencyResolver>>,
    ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
    forgejo_endpoints: BTreeMap<String, ForgejoWebhookEndpoint>,
    forgejo_issue_dispatch_lock: tokio::sync::Mutex<()>,
    schedule_reconciler: Option<Arc<dyn ProjectScheduleReconciler>>,
    github: Option<Arc<dyn HumanSurface>>,
    operator_login: String,
    state_dir: Option<PathBuf>,
    circuit_breaker: Option<Arc<crate::automerge::AutonomyCircuitBreakerController>>,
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
            dependency_resolver: None,
            provider_dependency_resolvers: BTreeMap::new(),
            ticket_trackers: BTreeMap::new(),
            forgejo_endpoints: BTreeMap::new(),
            forgejo_issue_dispatch_lock: tokio::sync::Mutex::new(()),
            schedule_reconciler: None,
            github: None,
            operator_login: DEFAULT_OPERATOR_LOGIN.to_string(),
            state_dir: None,
            circuit_breaker: None,
        }
    }

    /// Register an authoritative [`TicketTracker`] adapter so hybrid PR merges reconcile and
    /// close the external authoritative ticket (`P4H` P1-7, ADR-0020).
    pub fn with_ticket_tracker(mut self, tracker: Arc<dyn TicketTracker>) -> Self {
        self.ticket_trackers
            .insert(tracker.tracker_id().clone(), tracker);
        self
    }

    pub fn with_github_surface(mut self, github: Arc<dyn HumanSurface>) -> Self {
        self.github = Some(github);
        self
    }

    pub fn with_schedule_reconciler(
        mut self,
        reconciler: Arc<dyn ProjectScheduleReconciler>,
    ) -> Self {
        self.schedule_reconciler = Some(reconciler);
        self
    }

    pub fn with_circuit_breaker(
        mut self,
        breaker: Arc<crate::automerge::AutonomyCircuitBreakerController>,
    ) -> Self {
        self.circuit_breaker = Some(breaker);
        self
    }

    pub fn with_operator_login(mut self, login: impl Into<String>) -> Self {
        self.operator_login = login.into();
        self
    }

    pub fn with_dependency_resolver(
        mut self,
        resolver: Arc<dyn BlockerDependencyResolver>,
    ) -> Self {
        self.dependency_resolver = Some(resolver);
        self
    }

    /// Attach a provider-scoped reverse-dependency resolver (e.g. for a specific Forgejo
    /// `git_host` / `ticket_tracker` ID) so a single production [`WebhookProcessor`] serves
    /// GitHub and Forgejo blocker wakeups concurrently (`P4H`, ADR-0020).
    pub fn with_provider_dependency_resolver(
        mut self,
        provider_id: impl Into<String>,
        resolver: Arc<dyn BlockerDependencyResolver>,
    ) -> Self {
        self.provider_dependency_resolvers
            .insert(provider_id.into(), resolver);
        self
    }

    /// Register a configured Forgejo webhook endpoint for `:7335` `POST /webhooks/forgejo/{id}`
    /// (`P4H`, ADR-0020).
    pub fn with_forgejo_webhook_endpoint(
        mut self,
        endpoint: ForgejoWebhookEndpoint,
    ) -> Self {
        self.forgejo_endpoints
            .insert(endpoint.git_host.as_str().to_string(), endpoint);
        self
    }

    /// Look up a configured Forgejo webhook endpoint by provider ID.
    pub fn forgejo_webhook_endpoint(&self, provider_id: &str) -> Option<&ForgejoWebhookEndpoint> {
        self.forgejo_endpoints.get(provider_id)
    }

    /// Attach the host state directory so `WorkItemWorkflowInput` auto-detects `default_pool`
    /// (`RunnerPool::MacosXcode`), `base_branch`, and `branch_prefix` from the primary bare mirror's
    /// `HEAD:.tsf.toml` (`#34` AC 1).
    pub fn with_state_dir(mut self, state_dir: PathBuf) -> Self {
        self.state_dir = Some(state_dir);
        self
    }

    fn resolve_repo_workflow_defaults(
        &self,
        git_host: &GitHostId,
        owner: &str,
        repo: &str,
    ) -> (RunnerPool, String, String) {
        if let Some(sd) = &self.state_dir {
            let mirrors = BareMirrorStore::in_state_dir(sd);
            if let Ok(Some(bytes)) =
                mirrors.read_blob_for_host(git_host, owner, repo, "HEAD", ".tsf.toml")
                && let Ok(raw) = String::from_utf8(bytes)
                && let Ok(cfg) = RepoConfig::from_toml_str(&raw)
            {
                return (cfg.runner.pool, cfg.git.base_branch, cfg.git.branch_prefix);
            }
        }
        (RunnerPool::LinuxStandard, "main".into(), String::new())
    }

    fn lookup_mirror_base_branch(&self, git_host: &GitHostId, payload: &Value) -> Option<String> {
        let sd = self.state_dir.as_ref()?;
        let owner = payload
            .get("repository")
            .and_then(|r| r.get("owner"))
            .and_then(|o| o.get("login").or_else(|| o.get("username")))
            .and_then(Value::as_str)?;
        let repo = payload
            .get("repository")
            .and_then(|r| r.get("name"))
            .and_then(Value::as_str)?;
        let mirrors = BareMirrorStore::in_state_dir(sd);
        let bytes = mirrors
            .read_blob_for_host(git_host, owner, repo, "HEAD", ".tsf.toml")
            .ok()??;
        let raw = String::from_utf8(bytes).ok()?;
        let cfg = RepoConfig::from_toml_str(&raw).ok()?;
        Some(cfg.git.base_branch)
    }

    /// Check whether `delivery_guid` has already been recorded in `webhook_deliveries`.
    pub fn has_delivery(&self, delivery_guid: &str) -> Result<bool, LedgerError> {
        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
        guard.has_webhook_delivery(delivery_guid)
    }

    /// Deduplicate, route, prune expired (`> 7d`) rows, and dispatch one verified GitHub webhook delivery.
    pub async fn process_delivery(
        &self,
        delivery: IncomingWebhookDelivery,
    ) -> Result<WebhookProcessOutcome, WebhookProcessError> {
        let projects = self
            .projects
            .load_projects()
            .map_err(WebhookProcessError::Projects)?;

        let base_branch_override =
            self.lookup_mirror_base_branch(&GitHostId::github(), &delivery.payload);
        let decision = decode_and_route_github_webhook(
            &delivery.event_type,
            &delivery.delivery_guid,
            delivery.received_at_ms,
            &delivery.payload,
            &projects,
            &self.operator_login,
            base_branch_override.as_deref(),
        )?;

        self.process_routed_delivery(delivery, projects, decision, true, None)
            .await
    }

    /// Verify Forgejo HMAC-SHA256 headers (`X-Forgejo-Signature` / `X-Gitea-Signature`), extract
    /// `X-Forgejo-Delivery` & `X-Forgejo-Event`, decode via `decode_and_route_forgejo_webhook_with_bindings`,
    /// and dispatch through the exact same shared deduplication + Temporal `WorkItemWorkflow` pipeline
    /// (`P4H`, ADR-0020).
    #[allow(clippy::too_many_arguments)]
    pub async fn process_verified_forgejo_http_delivery(
        &self,
        webhook_secret: &[u8],
        headers: &HeaderMap,
        raw_body: &[u8],
        git_host: GitHostId,
        web_base_url: String,
        received_at_ms: i64,
        tracker_bindings: Vec<ForgejoTrackerProjectBinding>,
    ) -> Result<WebhookProcessOutcome, WebhookProcessError> {
        let Some(signature) = extract_forgejo_signature(headers) else {
            return Err(WebhookProcessError::InvalidSignature);
        };
        if !verify_forgejo_webhook_signature(webhook_secret, raw_body, &signature) {
            return Err(WebhookProcessError::InvalidSignature);
        }
        let Some(delivery_id) = extract_forgejo_delivery_id(headers) else {
            return Err(WebhookProcessError::MissingHeader {
                header: FORGEJO_DELIVERY_HEADER,
            });
        };
        let Some(event_type) = extract_forgejo_event_type(headers) else {
            return Err(WebhookProcessError::MissingHeader {
                header: FORGEJO_EVENT_HEADER,
            });
        };
        let payload: Value = serde_json::from_slice(raw_body)
            .map_err(|e| WebhookProcessError::InvalidJson(e.to_string()))?;

        self.process_forgejo_delivery(IncomingForgejoWebhookDelivery {
            git_host,
            web_base_url,
            delivery_id,
            event_type,
            payload,
            received_at_ms,
            tracker_bindings,
        })
        .await
    }

    /// Route, deduplicate, and dispatch one pre-authenticated Forgejo webhook delivery through the
    /// shared provider-agnostic [`WebhookProcessor`] pipeline (`P4H`, ADR-0020).
    pub async fn process_forgejo_delivery(
        &self,
        delivery: IncomingForgejoWebhookDelivery,
    ) -> Result<WebhookProcessOutcome, WebhookProcessError> {
        let projects = self
            .projects
            .load_projects()
            .map_err(WebhookProcessError::Projects)?;

        // Derive hybrid Ticket tracker bindings dynamically from `projects.toml` using the shared
        // `effective_ticket_tracker_repository()` resolver strictly scoped to `delivery.git_host`
        // so both explicit and default-slug hybrid Projects bind without cross-provider leakage
        // (`P4H` P1-1 & P1-4).
        let mut effective_bindings: Vec<ForgejoTrackerProjectBinding> = delivery
            .tracker_bindings
            .iter()
            .filter(|b| b.tracker_id.as_str() == delivery.git_host.as_str())
            .cloned()
            .collect();
        for proj in &projects.projects {
            if !proj.enabled {
                continue;
            }
            let tracker_id = proj.effective_ticket_tracker_id();
            if tracker_id.as_str() != delivery.git_host.as_str() {
                continue;
            }
            let primary_is_same_host_and_repo = proj.primary_repo().is_some_and(|r| {
                r.effective_git_host_id().as_str() == tracker_id.as_str()
                    && proj
                        .effective_ticket_tracker_repository()
                        .is_some_and(|tr| tr.eq_ignore_ascii_case(&r.canonical_repository()))
            });
            if primary_is_same_host_and_repo {
                continue;
            }
            if let Some(tracker_repo) = proj.effective_ticket_tracker_repository() {
                let already_present = effective_bindings.iter().any(|b| {
                    b.project_id == proj.project_id
                        && b.tracker_id == tracker_id
                        && b.tracker_repository.eq_ignore_ascii_case(&tracker_repo)
                });
                if !already_present {
                    effective_bindings.push(ForgejoTrackerProjectBinding {
                        tracker_id,
                        tracker_repository: tracker_repo,
                        project_id: proj.project_id.clone(),
                    });
                }
            }
        }

        let provider_id = delivery.git_host.as_str().to_string();
        let delivery_guid = format!("{provider_id}:{}", delivery.delivery_id);
        let issue_label_tracking = if delivery.event_type == "issues" {
            extract_repo_owner_and_name(&delivery.payload).and_then(|(o, n)| {
                let num = delivery
                    .payload
                    .get("issue")
                    .and_then(|i| i.get("number"))
                    .and_then(Value::as_u64)?;
                let mut current = std::collections::BTreeSet::new();
                if let Some(arr) = delivery
                    .payload
                    .get("issue")
                    .and_then(|i| i.get("labels"))
                    .and_then(Value::as_array)
                {
                    for item in arr {
                        if let Some(name) = item
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            current.insert(name.to_string());
                        }
                    }
                }
                Some((format!("{o}/{n}"), num, current))
            })
        } else {
            None
        };

        let base_branch_override =
            self.lookup_mirror_base_branch(&delivery.git_host, &delivery.payload);

        // Serialize Forgejo `issues` deliveries across read -> route -> Temporal dispatch ->
        // label-history commit (P1-1 & P2-2):
        // - Concurrent deliveries cannot race and double-synthesize `tsf:ready`.
        // - Transient Temporal dispatch failure NEVER advances `forgejo_issue_labels`, so
        //   redelivery computes the exact same trigger-label transition!
        let _forgejo_issue_guard = if issue_label_tracking.is_some() {
            Some(self.forgejo_issue_dispatch_lock.lock().await)
        } else {
            None
        };

        let (claimed, decision) = {
            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
            let cutoff_ms = delivery
                .received_at_ms
                .saturating_sub(WEBHOOK_DELIVERY_TTL_MS);
            let _ = guard.prune_webhook_deliveries(cutoff_ms);
            if guard.has_webhook_delivery(&delivery_guid)? {
                (false, None)
            } else {
                let previous_labels = if let Some((ref repo_slug, issue_num, _)) =
                    issue_label_tracking
                {
                    guard.get_forgejo_issue_labels(&provider_id, repo_slug, issue_num)?
                } else {
                    None
                };
                let decision = decode_and_route_forgejo_webhook_with_label_history(
                    &delivery.git_host,
                    &delivery.web_base_url,
                    &delivery.event_type,
                    &delivery.delivery_id,
                    delivery.received_at_ms,
                    &delivery.payload,
                    &projects,
                    &effective_bindings,
                    &self.operator_login,
                    base_branch_override.as_deref(),
                    previous_labels.as_ref(),
                )?;
                let (repo_label, dispatched_workflow_id) = match &decision {
                    WebhookRouteDecision::AcknowledgePing { .. } => ("_app".to_string(), None),
                    WebhookRouteDecision::Drop { .. } => {
                        (extract_repo_slug(&delivery.payload), None)
                    }
                    WebhookRouteDecision::Dispatch(routed) => {
                        (routed.source_repo.clone(), Some(routed.workflow_id.clone()))
                    }
                    WebhookRouteDecision::BaseBranchPush(push) => (push.source_repo.clone(), None),
                };
                let inserted = guard.record_webhook_delivery(&WebhookDeliveryRow {
                    delivery_guid: delivery_guid.clone(),
                    owner_app: provider_id.clone(),
                    event_type: delivery.event_type.clone(),
                    repo: repo_label,
                    received_at_ms: delivery.received_at_ms,
                    dispatched_workflow_id,
                })?;
                (inserted, Some(decision))
            }
        };

        if !claimed {
            return Ok(WebhookProcessOutcome::Duplicate);
        }
        let decision = decision.expect("claimed delivery must carry a routing decision");

        let shared_delivery = IncomingWebhookDelivery {
            delivery_guid,
            owner_app: provider_id.clone(),
            event_type: delivery.event_type,
            payload: delivery.payload,
            received_at_ms: delivery.received_at_ms,
        };

        // Do NOT run GitHub-only UI echo deduplication against Forgejo deliveries (prevents
        // cross-provider suppression when repositories/numbers overlap across providers).
        let outcome = self
            .process_claimed_routed_delivery(
                shared_delivery,
                projects,
                decision,
                None,
                Some(&provider_id),
            )
            .await?;

        // Commit the observed Forgejo issue label set ONLY AFTER Temporal dispatch succeeds (P1-1).
        if outcome != WebhookProcessOutcome::Duplicate
            && let Some((repo_slug, issue_num, current_labels)) = issue_label_tracking
        {
            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
            let _ = guard.upsert_forgejo_issue_labels(
                &provider_id,
                &repo_slug,
                issue_num,
                &current_labels,
                delivery.received_at_ms,
            );
        }

        Ok(outcome)
    }

    async fn process_routed_delivery(
        &self,
        delivery: IncomingWebhookDelivery,
        projects: ProjectsConfig,
        decision: WebhookRouteDecision,
        apply_github_ui_echo: bool,
        provider_resolver_id: Option<&str>,
    ) -> Result<WebhookProcessOutcome, WebhookProcessError> {

        let (repo_label, dispatched_workflow_id) = match &decision {
            WebhookRouteDecision::AcknowledgePing { .. } => ("_app".to_string(), None),
            WebhookRouteDecision::Drop { .. } => (extract_repo_slug(&delivery.payload), None),
            WebhookRouteDecision::Dispatch(routed) => {
                (routed.source_repo.clone(), Some(routed.workflow_id.clone()))
            }
            WebhookRouteDecision::BaseBranchPush(push) => (push.source_repo.clone(), None),
        };

        // Atomically claim the delivery GUID, reconcile against `:7334` `tsf ui` write-through
        // echo keys (`#44`, Spec §1.6) for GitHub deliveries only, and prune rows older than the 7d TTL.
        let ui_echo_key = if apply_github_ui_echo && matches!(decision, WebhookRouteDecision::Dispatch(_)) {
            extract_ui_echo_key_from_webhook(&delivery.event_type, &delivery.payload)
        } else {
            None
        };

        let (claimed, matched_ui_echo, newly_claimed_immutable_echo) = {
            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
            let cutoff_ms = delivery
                .received_at_ms
                .saturating_sub(WEBHOOK_DELIVERY_TTL_MS);
            let _ = guard.prune_webhook_deliveries(cutoff_ms);
            let claimed = guard.record_webhook_delivery(&WebhookDeliveryRow {
                delivery_guid: delivery.delivery_guid.clone(),
                owner_app: delivery.owner_app.clone(),
                event_type: delivery.event_type.clone(),
                repo: repo_label.clone(),
                received_at_ms: delivery.received_at_ms,
                dispatched_workflow_id: dispatched_workflow_id.clone(),
            })?;
            if !claimed {
                (false, false, None)
            } else {
                match ui_echo_key {
                    Some(UiWebhookEchoKey::Immutable(echo_guid)) => {
                        if delivery.delivery_guid == echo_guid {
                            (true, false, None)
                        } else {
                            let echo_inserted =
                                guard.record_webhook_delivery(&WebhookDeliveryRow {
                                    delivery_guid: echo_guid.clone(),
                                    owner_app: delivery.owner_app.clone(),
                                    event_type: delivery.event_type.clone(),
                                    repo: repo_label,
                                    received_at_ms: delivery.received_at_ms,
                                    dispatched_workflow_id,
                                })?;
                            if echo_inserted {
                                (true, false, Some(echo_guid))
                            } else {
                                (true, true, None)
                            }
                        }
                    }
                    Some(UiWebhookEchoKey::Consumable(echo_guid)) => {
                        if delivery.delivery_guid == echo_guid {
                            (true, false, None)
                        } else if guard.has_webhook_delivery(&echo_guid)? {
                            let _ = guard.delete_webhook_delivery(&echo_guid);
                            (true, true, None)
                        } else {
                            (true, false, None)
                        }
                    }
                    None => (true, false, None),
                }
            }
        };

        if !claimed || matched_ui_echo {
            return Ok(WebhookProcessOutcome::Duplicate);
        }

        self.process_claimed_routed_delivery(
            delivery,
            projects,
            decision,
            newly_claimed_immutable_echo,
            provider_resolver_id,
        )
        .await
    }

    async fn process_claimed_routed_delivery(
        &self,
        delivery: IncomingWebhookDelivery,
        projects: ProjectsConfig,
        decision: WebhookRouteDecision,
        newly_claimed_immutable_echo: Option<String>,
        provider_resolver_id: Option<&str>,
    ) -> Result<WebhookProcessOutcome, WebhookProcessError> {

        match decision {
            WebhookRouteDecision::AcknowledgePing { .. } => {
                Ok(WebhookProcessOutcome::AcknowledgePing)
            }
            WebhookRouteDecision::Drop { reason } => Ok(WebhookProcessOutcome::Dropped { reason }),
            WebhookRouteDecision::BaseBranchPush(push) => {
                if let Some(project) = projects
                    .projects
                    .iter()
                    .find(|p| p.project_id == push.project_id)
                    && let Some(reason) = project.protection_floor_admission_error()
                {
                    tracing::warn!(
                        project_id = %push.project_id,
                        reason = %reason,
                        "refusing BaseBranchPush dispatch fail-closed"
                    );
                    return Ok(WebhookProcessOutcome::Dropped {
                        reason: WebhookDropReason::UnenrolledOrPausedRepo,
                    });
                }
                let is_rerun = push
                    .rerun_id
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty());
                let is_human_revert = !is_rerun
                    && is_human_revert_base_push(&delivery.payload, push.sender.as_deref());
                let stale_discoveries = if is_rerun {
                    Vec::new()
                } else {
                    let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                    if is_human_revert {
                        let _ = guard.record_human_revert(
                            &push.project_id,
                            push.after_sha.as_deref(),
                            delivery.received_at_ms,
                        );
                    }
                    guard.sweep_stale_discoveries_for_push(
                        &push.project_id,
                        &push.source_owner,
                        &push.source_repo_name,
                        &push.modified_paths,
                    )?
                };
                if is_human_revert {
                    if let Some(breaker) = &self.circuit_breaker {
                        let _ = breaker
                            .evaluate_and_trip_if_needed(
                                &push.project_id,
                                None,
                                Some(
                                    push.after_sha
                                        .clone()
                                        .unwrap_or_else(|| "base_branch".to_string()),
                                ),
                                None,
                            )
                            .await;
                    }
                } else if let Some(project) = projects
                    .projects
                    .iter()
                    .find(|p| p.project_id == push.project_id && p.enabled)
                    && let Some(after_sha) = push
                        .after_sha
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty() && !s.chars().all(|c| c == '0'))
                {
                    let incoming_git_host_raw = provider_resolver_id.unwrap_or("github");
                    let resolved_push_host = GitHostId::new(incoming_git_host_raw)
                        .ok()
                        .and_then(|incoming_host| {
                            project
                                .resolve_repo_for_host(
                                    Some(&incoming_host),
                                    &push.source_owner,
                                    &push.source_repo_name,
                                )
                                .ok()
                                .flatten()
                                .map(|r| r.effective_git_host_id())
                        });
                    if let Some(push_git_host) = resolved_push_host {
                        let (default_pool, _, _) = self.resolve_repo_workflow_defaults(
                            &push_git_host,
                            &push.source_owner,
                            &push.source_repo_name,
                        );
                        let short_sha = &after_sha[..after_sha.len().min(12)];
                        let wf_id = match push.rerun_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                            Some(rid) => format!(
                                "sched/{}/post-merge-base-check-{}/{}/{}/{short_sha}/rerun-{rid}",
                                push.project_id,
                                push_git_host.as_str(),
                                push.source_owner.to_ascii_lowercase(),
                                push.source_repo_name.to_ascii_lowercase(),
                            ),
                            None => format!(
                                "sched/{}/post-merge-base-check-{}/{}/{}/{short_sha}",
                                push.project_id,
                                push_git_host.as_str(),
                                push.source_owner.to_ascii_lowercase(),
                                push.source_repo_name.to_ascii_lowercase(),
                            ),
                        };
                        let chk_input = ScheduledTriggerInput {
                            schedule_name: format!("post-merge-base-check-{short_sha}"),
                            project_id: push.project_id.clone(),
                            task_kind: ScheduledTaskKind::PostMergeBaseCheck(
                                ScheduledPostMergeBaseCheckInput {
                                    owner: push.source_owner.clone(),
                                    repo: push.source_repo_name.clone(),
                                    git_host: Some(push_git_host.as_str().to_string()),
                                    base_sha: after_sha.to_string(),
                                    pool: default_pool,
                                    autonomy_mode: project.autonomy_mode,
                                    publish_base_checks: Some(project.ci.publish_base_checks),
                                },
                            ),
                            timing: WorkflowTimingConfig::default(),
                        };
                        if let Err(message) = self
                            .trigger_client
                            .start_post_merge_base_check(wf_id.clone(), chk_input)
                            .await
                        {
                            if is_rerun {
                                // Round 10 P1-4: Release delivery GUID claim on Temporal dispatch
                                // failure for `check_run.rerequested` base reruns so GitHub
                                // redelivery with the same GUID can retry cleanly instead of
                                // being silently dropped as a duplicate!
                                let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                                let _ = guard.delete_webhook_delivery(&delivery.delivery_guid);
                                if let Some(echo_guid) = &newly_claimed_immutable_echo {
                                    let _ = guard.delete_webhook_delivery(echo_guid);
                                }
                                return Err(WebhookProcessError::Dispatch {
                                    workflow_id: wf_id,
                                    message,
                                });
                            }
                            tracing::warn!(
                                workflow_id = %wf_id,
                                error = %message,
                                "failed starting post-merge base check workflow"
                            );
                        }
                    } else {
                        tracing::warn!(
                            project_id = %push.project_id,
                            incoming_git_host = %incoming_git_host_raw,
                            owner = %push.source_owner,
                            repo = %push.source_repo_name,
                            "refusing BaseBranchPush post-merge Check dispatch fail-closed: repository binding unresolved for incoming Git host"
                        );
                        if is_rerun {
                            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                            let _ = guard.delete_webhook_delivery(&delivery.delivery_guid);
                            if let Some(echo_guid) = &newly_claimed_immutable_echo {
                                let _ = guard.delete_webhook_delivery(echo_guid);
                            }
                            return Err(WebhookProcessError::Dispatch {
                                workflow_id: format!("sched/{}/post-merge-base-check", push.project_id),
                                message: format!(
                                    "repository binding unresolved for incoming Git host '{incoming_git_host_raw}'"
                                ),
                            });
                        }
                    }
                }

                let touches_tsf_toml = push.modified_paths.is_empty()
                    || push
                        .modified_paths
                        .iter()
                        .any(|p| p.trim_start_matches("./") == ".tsf.toml");
                if touches_tsf_toml
                    && let Some(reconciler) = &self.schedule_reconciler
                    && let Err(err) = reconciler
                        .reconcile_for_base_push(
                            &push.project_id,
                            &push.source_owner,
                            &push.source_repo_name,
                            push.after_sha.as_deref(),
                        )
                        .await
                {
                    tracing::warn!(
                        project_id = %push.project_id,
                        repo = %push.source_repo,
                        error = %err,
                        "failed to reconcile Temporal schedules after base_branch .tsf.toml push"
                    );
                }
                Ok(WebhookProcessOutcome::BaseBranchSwept {
                    project_id: push.project_id,
                    repo: push.source_repo,
                    stale_discoveries,
                })
            }
            WebhookRouteDecision::Dispatch(mut routed) => {
                let project_entry = projects
                    .projects
                    .iter()
                    .find(|p| p.project_id == routed.project_id);
                if let Some(proj) = project_entry
                    && let Some(reason) = proj.protection_floor_admission_error()
                {
                    tracing::warn!(
                        project_id = %proj.project_id,
                        reason = %reason,
                        "refusing Dispatch (including /tsf stage-release) fail-closed"
                    );
                    return Ok(WebhookProcessOutcome::Dropped {
                        reason: WebhookDropReason::UnenrolledOrPausedRepo,
                    });
                }

                // GitHub `check_run` / `check_suite` `rerequested` webhook payloads do not carry
                // `pull_request.body`. When the branch name has no `tsf/issue-<n>-` prefix (the
                // default for strictly descriptive branches), resolve the linked delivery ticket
                // from the PR description (`<!-- tsf-workitem: issue/<n> -->`) or `RunsLedger`.
                if let RoutedWebhookDetail::CheckRerequested {
                    pr_number: Some(pr_num),
                    linked_issue: None,
                    ..
                } = &routed.detail
                {
                    let pr_num = *pr_num;
                    let routed_git_host = project_entry
                        .and_then(|p| p.primary_repo())
                        .map(|r| r.effective_git_host_id())
                        .unwrap_or_else(GitHostId::github);
                    let mut resolved_issue: Option<u64> = None;
                    let mut resolved_retro_or_climb = false;

                    if routed_git_host == GitHostId::github()
                        && let Some(gh) = &self.github
                        && let Ok(pr_info) = gh
                            .get_pull_request(&routed.source_owner, &routed.source_repo_name, pr_num)
                            .await
                    {
                        resolved_issue = extract_factory_issue_number(
                            Some(&pr_info.head_ref),
                            Some(&pr_info.body),
                        );
                        if resolved_issue.is_none()
                            && (is_retro_branch_or_pr(
                                Some(&pr_info.head_ref),
                                Some(&pr_info.body),
                            ) || is_climb_branch_or_pr(
                                Some(&pr_info.head_ref),
                                Some(&pr_info.body),
                            ))
                        {
                            resolved_retro_or_climb = true;
                        }
                    }

                    if resolved_issue.is_none()
                        && !resolved_retro_or_climb
                        && let Ok(Some((_, issue_num))) = self
                            .ledger
                            .lock()
                            .expect("poisoned RunsLedger mutex")
                            .find_latest_delivery_workitem_for_pr(
                                &routed.project_id,
                                &routed.source_repo,
                                pr_num,
                            )
                    {
                        resolved_issue = Some(issue_num);
                    }

                    if let Some(issue_num) = resolved_issue {
                        if let Some(proj) = project_entry
                            && let Some(primary_entry) = proj.primary_repo()
                            && let Ok(primary_ref) = primary_entry.to_repository_ref(None)
                        {
                            let identity = WorkItemIdentity::Ticket {
                                repository: primary_ref,
                                ticket: TicketRef {
                                    tracker: proj.effective_ticket_tracker_id(),
                                    ticket_id: issue_num.to_string(),
                                    display_key: format!("#{issue_num}"),
                                    web_url: None,
                                },
                            };
                            if let Ok(wf_id) = format_workitem_workflow_id(&identity) {
                                routed.workflow_id = wf_id;
                            }
                            if let Some((po, pr)) = primary_entry.effective_owner_and_name() {
                                routed.owner = po.to_string();
                                routed.repo = pr.to_string();
                            }
                        } else {
                            routed.workflow_id = workitem_issue_workflow_id(
                                &routed.owner,
                                &routed.repo,
                                issue_num,
                            );
                        }
                        routed.workitem_kind = WorkItemKind::Delivery;
                        if let RoutedWebhookDetail::CheckRerequested {
                            linked_issue: ref mut d_linked,
                            ..
                        } = routed.detail
                        {
                            *d_linked = Some(issue_num);
                        }
                        routed.payload_summary =
                            serde_json::to_string(&routed.detail).unwrap_or_default();
                    } else if resolved_retro_or_climb {
                        routed.workitem_kind = WorkItemKind::Delivery;
                    }
                }
                if let RoutedWebhookDetail::IssueComment {
                    issue_number,
                    slash_command: Some(SlashCommand::StageRelease { version_spec }),
                    ..
                } = &routed.detail
                {
                    return self
                        .handle_stage_release_slash_command(
                            &delivery,
                            &projects,
                            &routed,
                            *issue_number,
                            version_spec.as_deref(),
                            newly_claimed_immutable_echo.as_deref(),
                        )
                        .await;
                }

                let enroll_via_signal_with_start = should_signal_with_start(&routed);
                let workflow_id = routed.workflow_id.clone();
                let workitem_kind = routed.workitem_kind;
                let autonomy_mode = project_entry
                    .map(|p| p.autonomy_mode)
                    .unwrap_or(AutonomyMode::HumanMerge);
                let max_project_workitems = project_entry
                    .map(|p| p.max_concurrent_workitems)
                    .unwrap_or(2);
                let explore_auto_ready = project_entry.is_some_and(|p| p.explore_auto_ready);

                let mut close_reason_opt: Option<BlockerCloseReason> = None;
                let mut has_tsf_decompose_opt: Option<bool> = None;
                let mut climb_name_opt: Option<String> = None;
                let mut wayfinder_mode_opt = None;
                let mut mergeable_opt: Option<bool> = None;
                let mut review_id_opt: Option<u64> = None;
                let mut review_state_opt: Option<String> = None;
                let mut review_body_opt: Option<String> = None;
                let mut has_tsf_explore_label_opt: Option<bool> = None;
                let mut has_tsf_intake_label_opt: Option<bool> = None;
                let mut contract_sha256_opt: Option<String> = None;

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
                        has_tsf_explore_label,
                        has_tsf_intake_label,
                        has_tsf_decompose_label,
                        climb_name,
                        wayfinder_mode,
                        issue_body_sha256,
                        contract_sha256,
                        close_reason,
                    } => {
                        close_reason_opt = *close_reason;
                        has_tsf_explore_label_opt = Some(*has_tsf_explore_label);
                        has_tsf_intake_label_opt = Some(*has_tsf_intake_label);
                        contract_sha256_opt = contract_sha256.clone();
                        has_tsf_decompose_opt = Some(*has_tsf_decompose_label);
                        climb_name_opt = climb_name.clone();
                        wayfinder_mode_opt = *wayfinder_mode;
                        (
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
                        )
                    }
                    RoutedWebhookDetail::PullRequest {
                        pr_number,
                        linked_issue,
                        head_branch,
                        head_sha,
                        base_sha,
                        is_draft,
                        mergeable,
                        label,
                        has_tsf_review_label,
                    } => {
                        mergeable_opt = *mergeable;
                        (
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
                        )
                    }
                    RoutedWebhookDetail::PullRequestReview {
                        pr_number,
                        linked_issue,
                        review_id,
                        state,
                        body,
                    } => {
                        review_id_opt = Some(*review_id);
                        review_state_opt = state.clone();
                        review_body_opt = body.clone();
                        (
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
                        )
                    }
                    RoutedWebhookDetail::IssueComment {
                        issue_number,
                        is_pr_comment,
                        linked_issue,
                        wayfinder_mode,
                        issue_body_sha256,
                        contract_sha256,
                        has_tsf_ready_label,
                        has_tsf_explore_label,
                        has_tsf_intake_label,
                        comment_body,
                        ..
                    } => {
                        has_tsf_explore_label_opt = Some(*has_tsf_explore_label);
                        has_tsf_intake_label_opt = Some(*has_tsf_intake_label);
                        contract_sha256_opt = contract_sha256.clone();
                        wayfinder_mode_opt = *wayfinder_mode;
                        (
                            is_pr_comment.then_some(*issue_number),
                            linked_issue.or((!is_pr_comment).then_some(*issue_number)),
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            Some(*has_tsf_ready_label),
                            issue_body_sha256.clone(),
                            comment_body.clone(),
                        )
                    }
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
                    RoutedWebhookDetail::PublicIssueIntake {
                        public_issue_number,
                        latest_comment,
                        ..
                    } => (
                        None,
                        Some(*public_issue_number),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        latest_comment.clone(),
                    ),
                    RoutedWebhookDetail::PublicReleaseTag { target_sha, .. } => (
                        None,
                        None,
                        target_sha.clone(),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    ),
                    RoutedWebhookDetail::PublicReleasePrClosed {
                        pr_number,
                        merge_commit_sha,
                        ..
                    } => (
                        Some(*pr_number),
                        None,
                        merge_commit_sha.clone(),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    ),
                };

                let by_human = routed.sender.as_deref().map(|s| !s.ends_with("[bot]"));
                let is_issue_closed = matches!(routed.detail, RoutedWebhookDetail::Issue { .. })
                    && routed.action.as_deref() == Some("closed");
                let is_issue_detail = matches!(routed.detail, RoutedWebhookDetail::Issue { .. });
                let is_non_pr_issue_comment = matches!(
                    routed.detail,
                    RoutedWebhookDetail::IssueComment {
                        is_pr_comment: false,
                        ..
                    }
                );
                let is_pr_detail = matches!(routed.detail, RoutedWebhookDetail::PullRequest { .. });
                // P1-3 (Round 13): Authoritative ticket events (`issues` and non-PR
                // `issue_comment`) arriving from a separate configured `ticket_tracker_repository`
                // (e.g. `org/tickets` for primary `org/code`) are authoritative primary ticket
                // lifecycle signals (`tsf:ready`, ticket closure, `/tsf approve-plan`), NOT
                // companion-repo signals! Original `routed.source_*` stays intact for audit &
                // `/tsf stage-release` refusal (handled earlier before signal construction).
                let is_authoritative_ticket_tracker_source = (is_issue_detail
                    || is_non_pr_issue_comment)
                    && project_entry
                        .and_then(|p| p.effective_ticket_tracker_repository())
                        .is_some_and(|tr| tr.eq_ignore_ascii_case(&routed.source_repo));
                let routed_git_host = project_entry
                    .and_then(|p| p.primary_repo())
                    .map(|r| r.effective_git_host_id())
                    .unwrap_or_else(GitHostId::github);
                let incoming_git_host = provider_resolver_id.unwrap_or("github");
                let is_companion_source_effective = routed.is_companion_source()
                    || incoming_git_host != routed_git_host.as_str();
                let is_primary_source =
                    !is_companion_source_effective || is_authoritative_ticket_tracker_source;
                let owner_clone = routed.owner.clone();
                let repo_clone = routed.repo.clone();
                let source_owner_clone = routed.source_owner.clone();
                let source_repo_clone = routed.source_repo_name.clone();
                let project_id_clone = routed.project_id.clone();
                let sender_clone = routed.sender.clone();

                let (default_pool, base_branch, branch_prefix) = self
                    .resolve_repo_workflow_defaults(&routed_git_host, &routed.owner, &routed.repo);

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
                    enable_rework_execution: false,
                    autonomy_mode,
                    default_pool,
                    max_project_workitems,
                    operator_login: self.operator_login.clone(),
                    base_branch: base_branch.clone(),
                    branch_prefix: branch_prefix.clone(),
                    continue_as_new_event_threshold: None,
                    carried_state: None,
                    inception: None,
                    enable_explore_execution: false,
                    explore_auto_ready,
                };
                let raw_pr_body = delivery
                    .payload
                    .get("pull_request")
                    .and_then(|p| p.get("body"))
                    .and_then(Value::as_str);
                let climb_marker = raw_pr_body.and_then(parse_climb_pr_marker);
                let climb_name = climb_name_opt
                    .or_else(|| climb_marker.as_ref().map(|m| m.climb_name.clone()))
                    .or_else(|| extract_climb_name_from_pr(head_branch.as_deref(), raw_pr_body));
                let climb_hypothesis = climb_marker.as_ref().map(|m| m.hypothesis.clone());
                let climb_changed_paths = climb_marker
                    .map(|m| m.changed_paths)
                    .unwrap_or_default();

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
                    close_reason: close_reason_opt,
                    blocker_issue_number: None,
                    remaining_open_blockers: None,
                    mergeable: mergeable_opt,
                    review_id: review_id_opt,
                    review_state: review_state_opt,
                    review_body: review_body_opt,
                    source_owner: Some(if is_authoritative_ticket_tracker_source {
                        owner_clone.clone()
                    } else {
                        routed.source_owner
                    }),
                    source_repo: Some(if is_authoritative_ticket_tracker_source {
                        repo_clone.clone()
                    } else {
                        routed.source_repo_name
                    }),
                    source_git_host: (!is_primary_source).then(|| incoming_git_host.to_string()),
                    received_at_ms: Some(delivery.received_at_ms),
                    has_tsf_explore_label: has_tsf_explore_label_opt,
                    has_tsf_intake_label: has_tsf_intake_label_opt,
                    contract_sha256: contract_sha256_opt,
                    has_tsf_decompose_label: has_tsf_decompose_opt,
                    climb_name,
                    climb_hypothesis,
                    climb_changed_paths,
                    wayfinder_mode: wayfinder_mode_opt,
                };

                if is_issue_closed
                    && is_primary_source
                    && let Some(closed_num) = issue_number
                {
                    let dedupe_state = match close_reason_opt {
                        Some(BlockerCloseReason::NotPlanned) => "not_planned",
                        Some(BlockerCloseReason::Duplicate) => "duplicate",
                        _ => "completed",
                    };
                    let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                    let _ = guard.update_ticket_dedupe_issue_state_by_number(
                        &project_id_clone,
                        closed_num as i64,
                        dedupe_state,
                    );
                }

                // Mark scheduled / intake ticket as triaged (`open` -> `ready`) when promoted to `tsf:ready`.
                if is_primary_source
                    && is_issue_detail
                    && (signal.label.as_deref() == Some("tsf:ready")
                        || (signal.label.is_none() && signal.has_tsf_ready_label == Some(true)))
                    && signal.action.as_deref() != Some("unlabeled")
                    && let Some(promoted_num) = issue_number
                {
                    let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                    let _ = guard
                        .mark_ticket_dedupe_triaged_ready(&project_id_clone, promoted_num as i64);
                }

                // Track human PR interventions (`changes_requested` reviews, `/tsf rework`, manual fixup commits)
                // so Rung 3's `clean_human_merge` rate is computed honestly (`Spec §3.4`).
                if is_primary_source
                    && workitem_kind == WorkItemKind::Delivery
                    && by_human == Some(true)
                {
                    if signal.event_type == "pull_request_review"
                        && signal.action.as_deref() == Some("submitted")
                        && signal
                            .review_state
                            .as_deref()
                            .is_some_and(|s| s.eq_ignore_ascii_case("changes_requested"))
                    {
                        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                        let _ = guard.record_human_pr_intervention(
                            &project_id_clone,
                            &workflow_id,
                            "human_changes_requested",
                            delivery.received_at_ms,
                        );
                    } else if signal.event_type == "issue_comment"
                        && signal.action.as_deref() == Some("created")
                        && signal.comment_body.as_deref().is_some_and(|b| {
                            matches!(parse_slash_command(b), Ok(SlashCommand::Rework { .. }))
                        })
                    {
                        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                        let _ = guard.record_human_pr_intervention(
                            &project_id_clone,
                            &workflow_id,
                            "operator_slash_rework",
                            delivery.received_at_ms,
                        );
                    } else if signal.event_type == "pull_request"
                        && signal.action.as_deref() == Some("synchronize")
                        && let Some(sync_sha) = signal.head_sha.as_deref()
                    {
                        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                        if guard
                            .has_factory_coding_runs(&project_id_clone, &workflow_id)
                            .unwrap_or(false)
                            && !guard
                                .is_known_factory_coding_sha(
                                    &project_id_clone,
                                    &workflow_id,
                                    sync_sha,
                                )
                                .unwrap_or(false)
                        {
                            let _ = guard.record_human_pr_intervention(
                                &project_id_clone,
                                &workflow_id,
                                "manual_fixup_commit",
                                delivery.received_at_ms,
                            );
                        }
                    }
                }

                // Record merged primary `Delivery` PRs (excluding `tsf/retro-*` PRs) and check `1-in-10` Retro watermark.
                let pr_merged = is_pr_detail
                    && signal.action.as_deref() == Some("closed")
                    && delivery
                        .payload
                        .get("pull_request")
                        .and_then(|p| p.get("merged"))
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                let raw_pr_title = delivery
                    .payload
                    .get("pull_request")
                    .and_then(|p| p.get("title"))
                    .and_then(Value::as_str);
                let is_human_revert_pr = pr_merged
                    && is_human_revert_commit_or_pr(
                        sender_clone.as_deref(),
                        &[raw_pr_title.unwrap_or(""), raw_pr_body.unwrap_or("")],
                        signal.head_branch.as_deref(),
                    );
                if is_human_revert_pr {
                    let merge_sha = delivery
                        .payload
                        .get("pull_request")
                        .and_then(|p| p.get("merge_commit_sha"))
                        .and_then(Value::as_str)
                        .map(str::to_string);
                    {
                        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                        let _ = guard.record_human_revert(
                            &project_id_clone,
                            merge_sha.as_deref(),
                            delivery.received_at_ms,
                        );
                    }
                    if let Some(breaker) = &self.circuit_breaker {
                        let _ = breaker
                            .evaluate_and_trip_if_needed(
                                &project_id_clone,
                                None,
                                Some(merge_sha.unwrap_or_else(|| "revert-pr".into())),
                                Some(workflow_id.clone()),
                            )
                            .await;
                    }
                }
                let is_retro_pr =
                    is_retro_branch_or_pr(signal.head_branch.as_deref(), raw_pr_body);
                let mut retro_watermark_to_dispatch: Option<i64> = None;
                if pr_merged
                    && !is_human_revert_pr
                    && is_primary_source
                    && workitem_kind == WorkItemKind::Delivery
                    && !is_retro_pr
                    && let Some(merged_pr_num) = pr_number
                {
                    let mut clean_human_merge = {
                        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                        !guard
                            .has_unclean_human_merge_signals(
                                &project_id_clone,
                                &workflow_id,
                                signal.head_sha.as_deref(),
                            )
                            .unwrap_or(false)
                    };
                    if clean_human_merge
                        && let Some(gh) = &self.github
                        && let Ok(reviews) = gh
                            .list_pull_request_reviews(&owner_clone, &repo_clone, merged_pr_num)
                            .await
                        && reviews
                            .iter()
                            .any(|r| r.state.eq_ignore_ascii_case("CHANGES_REQUESTED"))
                    {
                        clean_human_merge = false;
                    }
                    let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                    if let Ok(rollup) = guard.record_merged_delivery_pr(
                        &project_id_clone,
                        &workflow_id,
                        merged_pr_num,
                        clean_human_merge,
                        delivery.received_at_ms,
                    ) && should_trigger_watermark_retro(
                        rollup.merged_delivery_prs,
                        rollup.retro_watermark_pr_count,
                        false,
                    ) {
                        retro_watermark_to_dispatch = Some(rollup.merged_delivery_prs);
                    }
                }

                let pr_head_branch = signal.head_branch.clone();
                let delivered_to_workflow = if enroll_via_signal_with_start {
                    if let Err(message) = self
                        .trigger_client
                        .signal_with_start_workitem(input, signal)
                        .await
                    {
                        // Release deduplication claim on dispatch failure so retry or 3-minute replay recovers it.
                        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                        let _ = guard.delete_webhook_delivery(&delivery.delivery_guid);
                        if let Some(echo_guid) = &newly_claimed_immutable_echo {
                            let _ = guard.delete_webhook_delivery(echo_guid);
                        }
                        return Err(WebhookProcessError::Dispatch {
                            workflow_id,
                            message,
                        });
                    }
                    true
                } else {
                    match self
                        .trigger_client
                        .signal_existing_workitem(workflow_id.clone(), signal)
                        .await
                    {
                        Ok(delivered) => delivered,
                        Err(message) => {
                            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                            let _ = guard.delete_webhook_delivery(&delivery.delivery_guid);
                            if let Some(echo_guid) = &newly_claimed_immutable_echo {
                                let _ = guard.delete_webhook_delivery(echo_guid);
                            }
                            return Err(WebhookProcessError::Dispatch {
                                workflow_id,
                                message,
                            });
                        }
                    }
                };

                let pr_base_ref = delivery
                    .payload
                    .get("pull_request")
                    .and_then(|p| p.get("base"))
                    .and_then(|b| b.get("ref"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                let repo_default_branch = delivery
                    .payload
                    .get("repository")
                    .and_then(|r| r.get("default_branch"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(base_branch.as_str());

                let source_git_host = provider_resolver_id
                    .and_then(|id| GitHostId::new(id).ok())
                    .unwrap_or_else(GitHostId::github);
                let is_primary_repo_source = is_primary_source
                    && project_entry
                        .and_then(|p| p.primary_repo())
                        .is_some_and(|pr| pr.effective_git_host_id() == source_git_host);

                // P1-3 (Round 8) & P1-1 (Round 10): When a primary PR (matching BOTH provider
                // and repository slug) merges onto the repository's default branch on a hybrid or
                // separate-ticket-repo Project, the PR intentionally omits local `Closes #N`;
                // reconcile and close the authoritative Ticket tracker item here, failing closed
                // and releasing `delivery_guid` if the tracker is missing or closure fails so
                // webhook redelivery retries durably.
                if pr_merged
                    && is_primary_repo_source
                    && !is_human_revert_pr
                    && !is_retro_pr
                    && pr_base_ref == Some(repo_default_branch)
                    && let Some(merged_issue_num) = issue_number
                    && let Some(proj) = project_entry
                {
                    let tracker_id = proj.effective_ticket_tracker_id();
                    let primary_host = proj
                        .primary_repo()
                        .map(|r| r.effective_git_host_id())
                        .unwrap_or_else(GitHostId::github);
                    let tracker_repo = proj
                        .effective_ticket_tracker_repository()
                        .unwrap_or_else(|| format!("{owner_clone}/{repo_clone}"));
                    let same_provider_and_repo = tracker_id.as_str() == primary_host.as_str()
                        && tracker_repo.eq_ignore_ascii_case(&format!("{owner_clone}/{repo_clone}"));
                    if !same_provider_and_repo {
                        let Some(tracker) = self.ticket_trackers.get(&tracker_id) else {
                            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                            let _ = guard.delete_webhook_delivery(&delivery.delivery_guid);
                            if let Some(echo_guid) = &newly_claimed_immutable_echo {
                                let _ = guard.delete_webhook_delivery(echo_guid);
                            }
                            return Err(WebhookProcessError::Dispatch {
                                workflow_id,
                                message: format!(
                                    "ticket tracker '{}' is not configured on WebhookProcessor to close external ticket '{}#{}' after hybrid PR merge",
                                    tracker_id, tracker_repo, merged_issue_num
                                ),
                            });
                        };
                        let repo_ref = RepositoryRef {
                            git_host: GitHostId::new(tracker_id.as_str())
                                .unwrap_or_else(|_| primary_host.clone()),
                            repository: tracker_repo.clone(),
                            web_url: None,
                        };
                        let ticket_ref = TicketRef {
                            tracker: tracker_id.clone(),
                            ticket_id: format!("{tracker_repo}#{merged_issue_num}"),
                            display_key: format!("#{merged_issue_num}"),
                            web_url: None,
                        };
                        if let Err(err) = tracker
                            .publish_update(&TicketUpdate {
                                repository: repo_ref,
                                ticket: ticket_ref,
                                kind: TicketUpdateKind::Close {
                                    reason: Some(format!(
                                        "merged PR #{} in {owner_clone}/{repo_clone}",
                                        pr_number.unwrap_or(0)
                                    )),
                                },
                                authority: AuthorityContext::Factory,
                            })
                            .await
                        {
                            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                            let _ = guard.delete_webhook_delivery(&delivery.delivery_guid);
                            if let Some(echo_guid) = &newly_claimed_immutable_echo {
                                let _ = guard.delete_webhook_delivery(echo_guid);
                            }
                            return Err(WebhookProcessError::Dispatch {
                                workflow_id,
                                message: format!(
                                    "failed to close external authoritative ticket '{tracker_repo}#{merged_issue_num}' on tracker '{tracker_id}' after hybrid PR merge: {err}"
                                ),
                            });
                        }
                    }
                }

                // Notify active parent Feature Request `WorkItemWorkflow`(s) when a linked child
                // PR merges onto the repository's default branch with a valid `merge_commit_sha`
                // (`#10`, Spec §8.3).
                let mut notified_feature_parent = false;
                if pr_merged
                    && !is_human_revert_pr
                    && !is_retro_pr
                    && let Some(merged_pr_num) = pr_number
                {
                    let merge_commit_sha = delivery
                        .payload
                        .get("pull_request")
                        .and_then(|p| p.get("merge_commit_sha"))
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| s.len() >= 7 && s.bytes().all(|b| b.is_ascii_hexdigit()));
                    let linked_child_issues = extract_linked_child_issue_numbers(
                        pr_head_branch.as_deref(),
                        raw_pr_body,
                    );

                    if pr_base_ref == Some(repo_default_branch)
                        && let Some(merge_sha) = merge_commit_sha
                        && !linked_child_issues.is_empty()
                    {
                        let target_repo_slug = format!("{owner_clone}/{repo_clone}");
                        let parent_feature_wfs: Vec<String> = {
                            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                            let mut seen = std::collections::BTreeSet::new();
                            let mut wfs = Vec::new();
                            if let Ok(features) =
                                guard.list_feature_requests(Some(&project_id_clone), 200)
                            {
                                for feat in features {
                                    if feat.repo.eq_ignore_ascii_case(&target_repo_slug)
                                        && !feat.workitem_id.trim().is_empty()
                                        && seen.insert(feat.workitem_id.clone())
                                    {
                                        wfs.push(feat.workitem_id);
                                    }
                                }
                            }
                            wfs
                        };

                        for parent_wf_id in parent_feature_wfs {
                            for &child_issue_number in &linked_child_issues {
                                match self
                                    .trigger_client
                                    .signal_notify_child_merged(
                                        parent_wf_id.clone(),
                                        NotifyChildMergedSignal {
                                            child_issue_number,
                                            pr_number: merged_pr_num,
                                            merged_commit_sha: Some(merge_sha.to_string()),
                                            target_branch: Some(repo_default_branch.to_string()),
                                        },
                                    )
                                    .await
                                {
                                    Ok(true) => {
                                        notified_feature_parent = true;
                                    }
                                    Ok(false) => {}
                                    Err(message) => {
                                        let guard = self
                                            .ledger
                                            .lock()
                                            .expect("poisoned RunsLedger mutex");
                                        let _ =
                                            guard.delete_webhook_delivery(&delivery.delivery_guid);
                                        if let Some(echo_guid) = &newly_claimed_immutable_echo {
                                            let _ = guard.delete_webhook_delivery(echo_guid);
                                        }
                                        return Err(WebhookProcessError::Dispatch {
                                            workflow_id: parent_wf_id,
                                            message,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }

                if let Some(merged_count) = retro_watermark_to_dispatch {
                    let retro_wf_id =
                        format!("sched/{project_id_clone}/retro-watermark-{merged_count}");
                    let retro_input = ScheduledTriggerInput {
                        schedule_name: format!("retro-watermark-{merged_count}"),
                        project_id: project_id_clone.clone(),
                        task_kind: ScheduledTaskKind::Retro(ScheduledRetroInput {
                            owner: owner_clone.clone(),
                            repo: repo_clone.clone(),
                            trigger_label: format!("watermark-{merged_count}"),
                            prompt_file: None,
                            pool: None,
                            is_scheduled_tick: false,
                            manual_trigger: false,
                        }),
                        timing: WorkflowTimingConfig::default(),
                    };
                    if let Err(err) = self
                        .trigger_client
                        .start_watermark_retro(retro_wf_id.clone(), retro_input)
                        .await
                    {
                        tracing::warn!(
                            workflow_id = %retro_wf_id,
                            error = %err,
                            "failed to dispatch 1-in-10 watermark Retro workflow"
                        );
                    }
                }

                // Reverse-dependency wakeup on `issues.closed` (`#33` AC 3):
                // Query `GET /repos/{owner}/{repo}/issues/{B}/dependencies/blocking`, auto-starting
                // open `tsf:ready` dependents whose remaining open blockers reach `0` when `B`
                // closed as `completed`, and escalating `needs-human` when `B` closed as
                // `not_planned` or `duplicate`.
                // Fail closed on missing provider-specific dependency resolver for non-GitHub
                // deliveries (P1-3): NEVER fall back to GitHub's default resolver for Forgejo!
                let active_dep_resolver: Option<&Arc<dyn BlockerDependencyResolver>> =
                    if let Some(pid) = provider_resolver_id {
                        match self.provider_dependency_resolvers.get(pid) {
                            Some(resolver) => Some(resolver),
                            None => {
                                if is_issue_closed && issue_number.is_some() {
                                    let guard =
                                        self.ledger.lock().expect("poisoned RunsLedger mutex");
                                    let _ = guard.delete_webhook_delivery(&delivery.delivery_guid);
                                    return Err(WebhookProcessError::Dispatch {
                                        workflow_id,
                                        message: format!(
                                            "reverse-dependency resolver not configured for provider '{pid}'"
                                        ),
                                    });
                                }
                                None
                            }
                        }
                    } else {
                        self.dependency_resolver.as_ref()
                    };
                if is_issue_closed
                    && let Some(resolver) = active_dep_resolver
                    && let Some(blocker_num) = issue_number
                {
                    let reason = close_reason_opt.unwrap_or(BlockerCloseReason::Completed);
                    let (dep_owner, dep_repo) =
                        extract_repo_owner_and_name(&delivery.payload).unwrap_or_else(|| {
                            (source_owner_clone.clone(), source_repo_clone.clone())
                        });
                    match resolver
                        .resolve_ready_dependents(&dep_owner, &dep_repo, blocker_num)
                        .await
                    {
                        Ok(dependents) => {
                            for dep in dependents {
                                let dep_wf_id = project_entry
                                    .and_then(|proj| {
                                        let primary = proj.primary_repo()?;
                                        let primary_ref = primary.to_repository_ref(None).ok()?;
                                        let tracker_id = proj.effective_ticket_tracker_id();
                                        format_workitem_workflow_id(&WorkItemIdentity::Ticket {
                                            repository: primary_ref,
                                            ticket: TicketRef {
                                                tracker: tracker_id,
                                                ticket_id: dep.issue_number.to_string(),
                                                display_key: format!("#{}", dep.issue_number),
                                                web_url: None,
                                            },
                                        })
                                        .ok()
                                    })
                                    .unwrap_or_else(|| {
                                        workitem_issue_workflow_id(
                                            &owner_clone,
                                            &repo_clone,
                                            dep.issue_number,
                                        )
                                    });
                                let dep_input = WorkItemWorkflowInput {
                                    workitem_id: dep_wf_id.clone(),
                                    project_id: project_id_clone.clone(),
                                    owner: owner_clone.clone(),
                                    repo: repo_clone.clone(),
                                    kind: WorkItemKind::Delivery,
                                    timing: WorkflowTimingConfig::default(),
                                    coordinator_workflow_id: None,
                                    enable_check_execution: false,
                                    enable_implement_execution: false,
                                    enable_rework_execution: false,
                                    autonomy_mode,
                                    default_pool,
                                    max_project_workitems,
                                    operator_login: self.operator_login.clone(),
                                    base_branch: base_branch.clone(),
                                    branch_prefix: branch_prefix.clone(),
                                    continue_as_new_event_threshold: None,
                                    carried_state: None,
                                    inception: None,
                                    enable_explore_execution: false,
                                    explore_auto_ready,
                                };
                                let dep_signal = WorkItemSignal {
                                    delivery_id: format!(
                                        "{}:unblock-{}",
                                        delivery.delivery_guid, dep.issue_number
                                    ),
                                    event_type: "blocker_closed".into(),
                                    action: Some("closed".into()),
                                    sender: sender_clone.clone(),
                                    payload_summary: format!(
                                        "blocker #{blocker_num} closed as {reason:?} (remaining={})",
                                        dep.remaining_open_blockers
                                    ),
                                    issue_number: Some(dep.issue_number),
                                    by_human,
                                    has_tsf_ready_label: Some(true),
                                    issue_body_sha256: Some(dep.issue_body_sha256),
                                    close_reason: Some(reason),
                                    blocker_issue_number: Some(blocker_num),
                                    remaining_open_blockers: Some(dep.remaining_open_blockers),
                                    ..Default::default()
                                };
                                if let Err(message) = self
                                    .trigger_client
                                    .signal_with_start_workitem(dep_input, dep_signal)
                                    .await
                                {
                                    let guard =
                                        self.ledger.lock().expect("poisoned RunsLedger mutex");
                                    let _ = guard.delete_webhook_delivery(&delivery.delivery_guid);
                                    return Err(WebhookProcessError::Dispatch {
                                        workflow_id: dep_wf_id,
                                        message,
                                    });
                                }
                            }
                        }
                        Err(err_msg) => {
                            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                            let _ = guard.delete_webhook_delivery(&delivery.delivery_guid);
                            return Err(WebhookProcessError::Dispatch {
                                workflow_id,
                                message: format!("reverse-dependency lookup failed: {err_msg}"),
                            });
                        }
                    }

                    // Fix #63a: When the last decomposed sub-issue of an open `tsf:decompose`
                    // parent epic closes as `completed`, automatically close the parent epic so
                    // GitHub's resulting `issues.closed` webhook wakes downstream blocked epics
                    // and cross-epic dependents without manual intervention.
                    if reason == BlockerCloseReason::Completed {
                        let closed_body = delivery
                            .payload
                            .get("issue")
                            .and_then(|i| i.get("body"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        match resolver
                            .maybe_close_completed_decompose_parent(
                                &dep_owner,
                                &dep_repo,
                                blocker_num,
                                closed_body,
                            )
                            .await
                        {
                            Ok(Some(parent_num)) => {
                                tracing::info!(
                                    owner = %dep_owner,
                                    repo = %dep_repo,
                                    child_issue = blocker_num,
                                    parent_epic = parent_num,
                                    "auto-closed completed tsf:decompose parent epic"
                                );
                            }
                            Ok(None) => {}
                            Err(err) => {
                                tracing::warn!(
                                    owner = %dep_owner,
                                    repo = %dep_repo,
                                    child_issue = blocker_num,
                                    error = %err,
                                    "failed checking/closing completed tsf:decompose parent epic"
                                );
                            }
                        }
                    }
                }

                // ADR-0025 (Fix #66): When a `tsf:self-heal` repair ticket closes as
                // `completed`, resolve the active project quarantine and wake every
                // still-running parked WorkItem via signal-only (`signal_existing_workitem`),
                // NEVER via `signal_with_start_workitem` so already-closed/completed workitems
                // are not respawned as zombies (Bug F).
                if is_issue_closed
                    && let Some(blocker_num) = issue_number
                    && close_reason_opt.unwrap_or(BlockerCloseReason::Completed)
                        == BlockerCloseReason::Completed
                {
                    let resolved_quarantine = {
                        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                        guard
                            .resolve_and_take_quarantine_wakeups_by_repair_issue(
                                &project_id_clone,
                                blocker_num,
                                tsf_adapters::time::current_unix_ms(),
                                &format!(
                                    "self-heal repair ticket #{blocker_num} closed as completed"
                                ),
                            )
                            .ok()
                            .flatten()
                    };
                    if let Some(q) = resolved_quarantine {
                        tracing::info!(
                            project_id = %project_id_clone,
                            cluster_key = %q.cluster_key,
                            repair_issue = blocker_num,
                            parked_count = q.affected_workitems.len(),
                            "resolved project failure-cluster quarantine; signaling running parked WorkItems"
                        );
                        for parked_wf_id in q.affected_workitems {
                            let Some(parked_issue_num) = parked_wf_id
                                .rsplit("/issue/")
                                .next()
                                .and_then(|s| s.parse::<u64>().ok())
                            else {
                                continue;
                            };
                            if parked_issue_num == blocker_num {
                                continue;
                            }
                            let wake_signal = WorkItemSignal {
                                delivery_id: format!(
                                    "{}:quarantine-wake-{parked_issue_num}",
                                    delivery.delivery_guid
                                ),
                                event_type: "blocker_closed".into(),
                                action: Some("closed".into()),
                                sender: sender_clone.clone(),
                                payload_summary: format!(
                                    "self-heal repair #{blocker_num} completed; project quarantine '{}' resolved",
                                    q.cluster_key
                                ),
                                issue_number: Some(parked_issue_num),
                                by_human,
                                has_tsf_ready_label: Some(true),
                                close_reason: Some(BlockerCloseReason::Completed),
                                blocker_issue_number: Some(blocker_num),
                                remaining_open_blockers: Some(0),
                                ..Default::default()
                            };
                            match self
                                .trigger_client
                                .signal_existing_workitem(parked_wf_id.clone(), wake_signal)
                                .await
                            {
                                Ok(true) => {
                                    tracing::info!(
                                        project_id = %project_id_clone,
                                        workflow_id = %parked_wf_id,
                                        repair_issue = blocker_num,
                                        "signaled running parked WorkItem after project quarantine resolution"
                                    );
                                }
                                Ok(false) => {
                                    tracing::debug!(
                                        project_id = %project_id_clone,
                                        workflow_id = %parked_wf_id,
                                        repair_issue = blocker_num,
                                        "skipped quarantine-wake for non-running/completed WorkItem"
                                    );
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        project_id = %project_id_clone,
                                        workflow_id = %parked_wf_id,
                                        repair_issue = blocker_num,
                                        error = %err,
                                        "failed signaling parked WorkItem after project quarantine resolution"
                                    );
                                }
                            }
                        }
                    }
                }

                if delivered_to_workflow || notified_feature_parent {
                    Ok(WebhookProcessOutcome::Dispatched {
                        workflow_id,
                        workitem_kind,
                    })
                } else {
                    Ok(WebhookProcessOutcome::IgnoredNoRunningWorkflow { workflow_id })
                }
            }
        }
    }

    async fn post_stage_release_comment(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        body: &str,
    ) {
        if let Some(gh) = &self.github
            && let Err(err) = gh.create_issue_comment(owner, repo, issue_number, body).await
        {
            tracing::warn!(
                owner,
                repo,
                issue_number,
                error = %err,
                "failed to post /tsf stage-release GitHub acknowledgement comment"
            );
        }
    }

    async fn handle_stage_release_slash_command(
        &self,
        delivery: &IncomingWebhookDelivery,
        projects: &ProjectsConfig,
        routed: &RoutedWebhookDispatch,
        issue_number: u64,
        version_spec: Option<&str>,
        newly_claimed_immutable_echo: Option<&str>,
    ) -> Result<WebhookProcessOutcome, WebhookProcessError> {
        if routed.is_companion_source() {
            let msg =
                "/tsf stage-release can only be triggered from the primary repository".to_string();
            self.post_stage_release_comment(
                &routed.source_owner,
                &routed.source_repo_name,
                issue_number,
                &format!("Refused `/tsf stage-release`: {msg}."),
            )
            .await;
            return Ok(WebhookProcessOutcome::Dropped {
                reason: WebhookDropReason::InvalidSlashCommand { message: msg },
            });
        }

        let actor = routed.sender.as_deref().unwrap_or("");
        if self.operator_login.is_empty() || !actor.eq_ignore_ascii_case(&self.operator_login) {
            return Ok(WebhookProcessOutcome::Dropped {
                reason: WebhookDropReason::UnauthorizedSlashCommand {
                    author: actor.to_string(),
                },
            });
        }

        let Some(project) = projects
            .projects
            .iter()
            .find(|p| p.project_id == routed.project_id && p.enabled)
        else {
            let msg = format!(
                "project '{}' is not enrolled or is disabled in projects.toml",
                routed.project_id
            );
            self.post_stage_release_comment(
                &routed.owner,
                &routed.repo,
                issue_number,
                &format!("Refused `/tsf stage-release`: {msg}."),
            )
            .await;
            return Ok(WebhookProcessOutcome::Dropped {
                reason: WebhookDropReason::InvalidSlashCommand { message: msg },
            });
        };

        let Some(primary) = project.primary_repo() else {
            let msg = format!(
                "project '{}' has no primary repository configured",
                project.project_id
            );
            self.post_stage_release_comment(
                &routed.owner,
                &routed.repo,
                issue_number,
                &format!("Refused `/tsf stage-release`: {msg}."),
            )
            .await;
            return Ok(WebhookProcessOutcome::Dropped {
                reason: WebhookDropReason::InvalidSlashCommand { message: msg },
            });
        };

        // Match `ctl_release.rs` (`validate_testflight_precondition`): fail closed when
        // `[projects.testflight]` is absent or `enabled = false` (Spec §4.2).
        if !project.testflight.as_ref().is_some_and(|tf| tf.enabled) {
            let msg = format!(
                "project '{}' does not have [projects.testflight].enabled = true",
                project.project_id
            );
            self.post_stage_release_comment(
                &primary.owner,
                &primary.name,
                issue_number,
                &format!(
                    "Refused `/tsf stage-release`: {msg}.\n\nRun `scripts/setup-ios-release-staging.sh` to configure TestFlight signing & App Store Connect credentials, or run `tsf ctl release stage {} --skip-testflight` to stage Draft PRs only.",
                    project.project_id
                ),
            )
            .await;
            return Ok(WebhookProcessOutcome::Dropped {
                reason: WebhookDropReason::InvalidSlashCommand { message: msg },
            });
        }

        let Some(state_dir) = self.state_dir.as_deref() else {
            let msg = "host state_dir is not configured; primary bare mirror unavailable".into();
            self.post_stage_release_comment(
                &primary.owner,
                &primary.name,
                issue_number,
                "Refused `/tsf stage-release`: host bare mirror is unavailable (`state_dir` not configured).",
            )
            .await;
            return Ok(WebhookProcessOutcome::Dropped {
                reason: WebhookDropReason::InvalidSlashCommand { message: msg },
            });
        };

        let mirrors = BareMirrorStore::in_state_dir(state_dir);
        let mirror_path = match self
            .sync_release_mirror_fresh(state_dir, &primary.owner, &primary.name)
            .await
        {
            Ok(p) => p,
            Err(msg) => {
                self.post_stage_release_comment(
                    &primary.owner,
                    &primary.name,
                    issue_number,
                    &format!("Refused `/tsf stage-release`: {msg}."),
                )
                .await;
                return Ok(WebhookProcessOutcome::Dropped {
                    reason: WebhookDropReason::InvalidSlashCommand { message: msg },
                });
            }
        };

        let primary_host = primary.effective_git_host_id();
        let (_, base_branch, _) =
            self.resolve_repo_workflow_defaults(&primary_host, &primary.owner, &primary.name);
        let source_sha = match mirrors
            .resolve_commit_sha_for_host(
                &primary_host,
                &primary.owner,
                &primary.name,
                &format!("refs/heads/{base_branch}"),
            )
            .or_else(|_| {
                mirrors.resolve_commit_sha_for_host(
                    &primary_host,
                    &primary.owner,
                    &primary.name,
                    "refs/heads/main",
                )
            })
            .or_else(|_| {
                mirrors.resolve_commit_sha_for_host(
                    &primary_host,
                    &primary.owner,
                    &primary.name,
                    "HEAD",
                )
            })
        {
            Ok(sha) => sha,
            Err(e) => {
                let msg = format!(
                    "failed to resolve primary '{base_branch}' HEAD SHA for '{}/{}': {e}",
                    primary.owner, primary.name
                );
                self.post_stage_release_comment(
                    &primary.owner,
                    &primary.name,
                    issue_number,
                    &format!("Refused `/tsf stage-release`: {msg}."),
                )
                .await;
                return Ok(WebhookProcessOutcome::Dropped {
                    reason: WebhookDropReason::InvalidSlashCommand { message: msg },
                });
            }
        };

        // When a live GitHub surface exposes `get_branch_sha`, confirm the synced mirror matches
        // the authoritative remote `base_branch` HEAD (failing closed on drift or API failure).
        if let Some(github) = &self.github {
            match github
                .get_branch_sha(&primary.owner, &primary.name, &base_branch)
                .await
            {
                Ok(Some(remote_sha)) if !remote_sha.eq_ignore_ascii_case(&source_sha) => {
                    let msg = format!(
                        "primary mirror '{base_branch}' HEAD ({}) is stale relative to authoritative remote HEAD ({})",
                        &source_sha[..source_sha.len().min(12)],
                        &remote_sha[..remote_sha.len().min(12)]
                    );
                    self.post_stage_release_comment(
                        &primary.owner,
                        &primary.name,
                        issue_number,
                        &format!("Refused `/tsf stage-release`: {msg}."),
                    )
                    .await;
                    return Ok(WebhookProcessOutcome::Dropped {
                        reason: WebhookDropReason::InvalidSlashCommand { message: msg },
                    });
                }
                Ok(_) => {}
                Err(GitHubError::Api { status: 501, .. }) => {}
                Err(e) => {
                    let msg = format!(
                        "failed to verify authoritative '{base_branch}' HEAD on '{}/{}': {e}",
                        primary.owner, primary.name
                    );
                    self.post_stage_release_comment(
                        &primary.owner,
                        &primary.name,
                        issue_number,
                        &format!("Refused `/tsf stage-release`: {msg}."),
                    )
                    .await;
                    return Ok(WebhookProcessOutcome::Dropped {
                        reason: WebhookDropReason::InvalidSlashCommand { message: msg },
                    });
                }
            }
        }

        // Fail closed if `runs-ledger.db` records a failing base Check for `source_sha`.
        if let Ok(Some(tsf_toml_bytes)) =
            mirrors.read_blob(&primary.owner, &primary.name, &source_sha, ".tsf.toml")
        {
            let cfg_sha = sha256_hex(&tsf_toml_bytes);
            let repo_slug = format!("{}/{}", primary.owner, primary.name);
            let cached_base = {
                let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                guard.get_base_check_cache(&repo_slug, &source_sha, &cfg_sha)?
            };
            if let Some(row) = cached_base
                && !row.passed
            {
                let step = row.failing_step.as_deref().unwrap_or("unknown");
                let msg = format!(
                    "base branch '{base_branch}' HEAD {} has a failing cached base Check (step '{step}'); fix base branch before staging a release",
                    &source_sha[..source_sha.len().min(12)]
                );
                self.post_stage_release_comment(
                    &primary.owner,
                    &primary.name,
                    issue_number,
                    &format!("Refused `/tsf stage-release`: {msg}."),
                )
                .await;
                return Ok(WebhookProcessOutcome::Dropped {
                    reason: WebhookDropReason::InvalidSlashCommand { message: msg },
                });
            }
        }

        let existing_tags = match list_semver_tags_in_mirror(&mirror_path) {
            Ok(tags) => tags,
            Err(msg) => {
                self.post_stage_release_comment(
                    &primary.owner,
                    &primary.name,
                    issue_number,
                    &format!("Refused `/tsf stage-release`: {msg}."),
                )
                .await;
                return Ok(WebhookProcessOutcome::Dropped {
                    reason: WebhookDropReason::InvalidSlashCommand { message: msg },
                });
            }
        };
        let latest_tag = existing_tags.iter().max().cloned();
        let target_tag = match resolve_target_release_version(latest_tag.as_ref(), version_spec) {
            Ok(tag) => tag,
            Err(msg) => {
                self.post_stage_release_comment(
                    &primary.owner,
                    &primary.name,
                    issue_number,
                    &format!("Refused `/tsf stage-release`: {msg}."),
                )
                .await;
                return Ok(WebhookProcessOutcome::Dropped {
                    reason: WebhookDropReason::InvalidSlashCommand { message: msg },
                });
            }
        };

        if existing_tags.iter().any(|t| t == &target_tag) {
            let msg = format!(
                "tag '{}' already exists on primary repository '{}/{}'",
                target_tag.tag(),
                primary.owner,
                primary.name
            );
            self.post_stage_release_comment(
                &primary.owner,
                &primary.name,
                issue_number,
                &format!("Refused `/tsf stage-release`: {msg}."),
            )
            .await;
            return Ok(WebhookProcessOutcome::Dropped {
                reason: WebhookDropReason::InvalidSlashCommand { message: msg },
            });
        }
        if let Some(pub_repo) = project.public_release_repo() {
            let pub_path = match self
                .sync_release_mirror_fresh(state_dir, &pub_repo.owner, &pub_repo.name)
                .await
            {
                Ok(p) => p,
                Err(msg) => {
                    let full_msg = format!(
                        "failed to verify public_release mirror '{}/{}': {msg}",
                        pub_repo.owner, pub_repo.name
                    );
                    self.post_stage_release_comment(
                        &primary.owner,
                        &primary.name,
                        issue_number,
                        &format!("Refused `/tsf stage-release`: {full_msg}."),
                    )
                    .await;
                    return Ok(WebhookProcessOutcome::Dropped {
                        reason: WebhookDropReason::InvalidSlashCommand { message: full_msg },
                    });
                }
            };
            let pub_tags = match list_semver_tags_in_mirror(&pub_path) {
                Ok(tags) => tags,
                Err(msg) => {
                    let full_msg = format!(
                        "failed to list tags on public_release mirror '{}/{}': {msg}",
                        pub_repo.owner, pub_repo.name
                    );
                    self.post_stage_release_comment(
                        &primary.owner,
                        &primary.name,
                        issue_number,
                        &format!("Refused `/tsf stage-release`: {full_msg}."),
                    )
                    .await;
                    return Ok(WebhookProcessOutcome::Dropped {
                        reason: WebhookDropReason::InvalidSlashCommand { message: full_msg },
                    });
                }
            };
            if pub_tags.iter().any(|t| t == &target_tag) {
                let msg = format!(
                    "tag '{}' already exists on public_release repository '{}/{}'",
                    target_tag.tag(),
                    pub_repo.owner,
                    pub_repo.name
                );
                self.post_stage_release_comment(
                    &primary.owner,
                    &primary.name,
                    issue_number,
                    &format!("Refused `/tsf stage-release`: {msg}."),
                )
                .await;
                return Ok(WebhookProcessOutcome::Dropped {
                    reason: WebhookDropReason::InvalidSlashCommand { message: msg },
                });
            }
        }

        let generation = {
            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
            guard
                .latest_release_staging_record(&project.project_id, target_tag.version())?
                .map(|r| (r.generation.max(0) as u32).saturating_add(1))
                .unwrap_or(1)
        };

        let workflow_id =
            release_staging_workflow_id(&primary.owner, &primary.name, target_tag.version());
        let skip_public_pr = project.public_release_repo().is_none();
        let wf_input = ReleaseStagingWorkflowInput {
            project_id: project.project_id.clone(),
            owner: primary.owner.clone(),
            repo: primary.name.clone(),
            version: target_tag.version().to_string(),
            source_sha: source_sha.clone(),
            base_branch,
            operator_login: actor.to_string(),
            generation,
            skip_testflight: false,
            skip_public_pr,
            timing: WorkflowTimingConfig::default(),
        };

        if let Err(message) = self
            .trigger_client
            .start_release_staging(workflow_id.clone(), wf_input)
            .await
        {
            if message.contains("already running")
                || message.contains("AlreadyExists")
                || message.contains("already started")
            {
                self.post_stage_release_comment(
                    &primary.owner,
                    &primary.name,
                    issue_number,
                    &format!(
                        "Release staging workflow `{workflow_id}` is already running for **{}**.",
                        target_tag.tag()
                    ),
                )
                .await;
                return Ok(WebhookProcessOutcome::Dropped {
                    reason: WebhookDropReason::InvalidSlashCommand { message },
                });
            }
            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
            let _ = guard.delete_webhook_delivery(&delivery.delivery_guid);
            if let Some(echo_guid) = newly_claimed_immutable_echo {
                let _ = guard.delete_webhook_delivery(echo_guid);
            }
            return Err(WebhookProcessError::Dispatch {
                workflow_id,
                message,
            });
        }

        let short_sha = &source_sha[..source_sha.len().min(12)];
        self.post_stage_release_comment(
            &primary.owner,
            &primary.name,
            issue_number,
            &format!(
                "Started pre-tag release staging for **{}** (gen `{generation}`, sha `{short_sha}`) via workflow `{workflow_id}`.\n\n- TestFlight upload: enabled\n- Public Draft PR: {}\n- Neither Draft PR will be auto-merged and no git tag will be created.",
                target_tag.tag(),
                if skip_public_pr {
                    "skipped (no `public_release` repo configured)"
                } else {
                    "enabled"
                }
            ),
        )
        .await;

        Ok(WebhookProcessOutcome::Dispatched {
            workflow_id,
            workitem_kind: WorkItemKind::PublicRelease,
        })
    }

    async fn sync_release_mirror_fresh(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
    ) -> Result<PathBuf, String> {
        let mirrors = BareMirrorStore::in_state_dir(state_dir);
        let mirror_path = mirrors
            .repo_mirror_path(owner, repo)
            .map_err(|e| format!("invalid bare mirror path for '{owner}/{repo}': {e}"))?;

        let remote_url = if mirror_path.exists() {
            read_mirror_origin_url(&mirror_path)
        } else if self.github.is_some() {
            Some(format!("https://github.com/{owner}/{repo}.git"))
        } else {
            return Err(format!(
                "bare mirror for '{owner}/{repo}' not found at '{}'; sync mirror first",
                mirror_path.display()
            ));
        };

        let Some(remote_url) = remote_url else {
            // Local offline bare mirror without a configured `remote.origin.url` (hermetic tests).
            return Ok(mirror_path);
        };

        let is_local = is_local_git_remote(&remote_url);
        let auth = if is_local {
            GitAuth::None
        } else if let Some(github) = &self.github {
            match github.mint_git_write_token(owner, repo).await {
                Ok(tok) => GitAuth::HttpsBearerToken(tok),
                Err(GitHubError::Api { status: 501, .. }) => {
                    if !mirror_path.exists() {
                        return Err(format!(
                            "bare mirror for '{owner}/{repo}' not found at '{}'; sync mirror first",
                            mirror_path.display()
                        ));
                    }
                    GitAuth::None
                }
                Err(e) => {
                    return Err(format!(
                        "failed to mint GitHub git credential to sync '{owner}/{repo}': {e}"
                    ));
                }
            }
        } else {
            GitAuth::None
        };

        let state_dir_owned = state_dir.to_path_buf();
        let owner_owned = owner.to_string();
        let repo_owned = repo.to_string();
        let remote_owned = remote_url.clone();
        let sync_res = tokio::task::spawn_blocking(move || {
            let store = BareMirrorStore::in_state_dir(&state_dir_owned);
            store.sync_repo(&MirrorSyncRequest {
                owner: owner_owned,
                repo: repo_owned,
                remote_url: remote_owned,
                auth,
                extra_refspecs: vec![
                    "+refs/heads/*:refs/heads/*".into(),
                    "+refs/tags/*:refs/tags/*".into(),
                ],
                target_rev: None,
            })
        })
        .await
        .map_err(|e| format!("mirror sync task join failed for '{owner}/{repo}': {e}"))?;

        sync_res
            .map(|r| r.mirror_path)
            .map_err(|e| format!("failed to sync bare mirror '{owner}/{repo}': {e}"))
    }
}

fn is_local_git_remote(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with('/')
        || trimmed.starts_with("./")
        || trimmed.starts_with("../")
        || trimmed.starts_with("file://")
}

fn read_mirror_origin_url(mirror_path: &Path) -> Option<String> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["config", "--get", "remote.origin.url"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!url.is_empty()).then_some(url)
}

fn list_semver_tags_in_mirror(mirror_path: &Path) -> Result<Vec<SemverReleaseTag>, String> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["for-each-ref", "--format=%(refname:short)", "refs/tags"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| {
            format!(
                "failed to execute git for-each-ref in '{}': {e}",
                mirror_path.display()
            )
        })?;
    if !out.status.success() {
        return Err(format!(
            "git for-each-ref refs/tags failed in '{}': {}",
            mirror_path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(SemverReleaseTag::parse)
        .collect())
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
                    errors.push(format!(
                        "owner '{owner}' list_hook_deliveries failed: {err}"
                    ));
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
                                max_retry_after.map_or(*retry_after, |prev| prev.max(*retry_after)),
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
                    Ok(
                        WebhookProcessOutcome::Dispatched { .. }
                        | WebhookProcessOutcome::BaseBranchSwept { .. },
                    ) => {
                        replayed = replayed.saturating_add(1);
                    }
                    Ok(WebhookProcessOutcome::Duplicate) => {
                        deduplicated = deduplicated.saturating_add(1);
                    }
                    Ok(
                        WebhookProcessOutcome::AcknowledgePing
                        | WebhookProcessOutcome::Dropped { .. }
                        | WebhookProcessOutcome::IgnoredNoRunningWorkflow { .. },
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
        Box::pin(async move { self.replay_at(input, current_unix_secs()).await })
    }
}

fn extract_repo_owner_and_name(payload: &Value) -> Option<(String, String)> {
    let owner = payload
        .get("repository")
        .and_then(|r| r.get("owner"))
        .and_then(|o| o.get("login").or_else(|| o.get("username")))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let name = payload
        .get("repository")
        .and_then(|r| r.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    Some((owner.to_string(), name.to_string()))
}

fn extract_repo_slug(payload: &Value) -> String {
    match extract_repo_owner_and_name(payload) {
        Some((o, n)) => format!("{o}/{n}"),
        None => "_unknown".to_string(),
    }
}

fn is_human_revert_base_push(payload: &Value, sender: Option<&str>) -> bool {
    let mut messages = Vec::new();
    if let Some(head_msg) = payload
        .get("head_commit")
        .and_then(|c| c.get("message"))
        .and_then(Value::as_str)
    {
        messages.push(head_msg);
    }
    if let Some(commits) = payload.get("commits").and_then(Value::as_array) {
        for c in commits {
            if let Some(m) = c.get("message").and_then(Value::as_str) {
                messages.push(m);
            }
        }
    }
    is_human_revert_commit_or_pr(sender, &messages, None)
}

fn is_enrolling_issue_label(label: &str) -> bool {
    let trimmed = label.trim();
    trimmed.starts_with("tsf:") || trimmed.starts_with("wayfinder:")
}

/// Determine whether a routed GitHub webhook is an **enrolling** trigger that should call
/// Temporal `signal_with_start_workflow`, or a **signal-only** update (`#70`, `#73`).
///
/// - Terminal close/delete events (`issues.closed`, `issues.deleted`, `pull_request.closed`,
///   `PublicReleasePrClosed`) NEVER call `signal_with_start` so late-arriving close events cannot
///   respawn an idle zombie `WorkItemWorkflow` (`#70`).
/// - Non-enrolling issue events (plain `issue_comment.created` without a `/tsf` slash command,
///   `issue_comment.edited`, `issues.edited`, `issues.unlabeled`, non-`tsf:*` `issues.labeled`,
///   and unlabeled `issues.opened`) NEVER call `signal_with_start` so human conversations on
///   unlabeled issues do not spawn permanent `idle` workflows (`#73`).
pub fn should_signal_with_start(routed: &RoutedWebhookDispatch) -> bool {
    let action = routed.action.as_deref().unwrap_or("");
    match &routed.detail {
        RoutedWebhookDetail::Issue {
            label,
            has_tsf_ready_label,
            has_tsf_explore_label,
            has_tsf_intake_label,
            has_tsf_decompose_label,
            wayfinder_mode,
            climb_name,
            ..
        } => {
            if matches!(action, "closed" | "deleted" | "unlabeled" | "edited") {
                return false;
            }
            if action == "labeled" {
                return match label.as_deref() {
                    Some(lbl) => is_enrolling_issue_label(lbl),
                    None => {
                        *has_tsf_ready_label
                            || *has_tsf_explore_label
                            || *has_tsf_intake_label
                            || *has_tsf_decompose_label
                            || wayfinder_mode.is_some()
                            || climb_name.is_some()
                    }
                };
            }
            // `opened` / `reopened`: enroll only when the issue already carries a factory trigger label.
            *has_tsf_ready_label
                || *has_tsf_explore_label
                || *has_tsf_intake_label
                || *has_tsf_decompose_label
                || wayfinder_mode.is_some()
                || climb_name.is_some()
        }
        RoutedWebhookDetail::PullRequest {
            label,
            has_tsf_review_label,
            ..
        } => {
            if matches!(action, "closed" | "unlabeled" | "edited" | "converted_to_draft") {
                return false;
            }
            if action == "labeled" {
                return *has_tsf_review_label
                    || label.as_deref().is_some_and(|l| l.trim().starts_with("tsf:"));
            }
            matches!(action, "opened" | "reopened" | "synchronize" | "ready_for_review")
        }
        RoutedWebhookDetail::PullRequestReview { .. } => true,
        RoutedWebhookDetail::IssueComment { slash_command, .. } => slash_command.is_some(),
        RoutedWebhookDetail::CheckRerequested { .. } => action == "rerequested",
        RoutedWebhookDetail::PublicIssueIntake { .. } => true,
        RoutedWebhookDetail::PublicReleaseTag { .. } => true,
        RoutedWebhookDetail::PublicReleasePrClosed { .. } => false,
    }
}

pub fn is_temporal_workflow_not_running_error(err_msg: &str) -> bool {
    let lower = err_msg.to_ascii_lowercase();
    lower.contains("not found")
        || lower.contains("notfound")
        || lower.contains("not_found")
        || lower.contains("already completed")
        || lower.contains("already_completed")
        || lower.contains("workflowexecutionalreadycompleted")
        || lower.contains("workflow execution already completed")
}

/// Extract linked child issue numbers from a merged PR's head branch and body via
/// [`extract_factory_issue_number`] (`tsf/issue-<n>`, `<!-- tsf-workitem: ... -->`) as well as
/// `Fixes #<n>` / `Closes #<n>` / `Resolves #<n>` references with strict numeric boundaries.
pub fn extract_linked_child_issue_numbers(
    head_ref: Option<&str>,
    pr_body: Option<&str>,
) -> Vec<u64> {
    let mut issues = std::collections::BTreeSet::new();
    if let Some(num) = extract_factory_issue_number(head_ref, pr_body)
        && num > 0
    {
        issues.insert(num);
    }
    if let Some(body) = pr_body {
        let lower = body.to_ascii_lowercase();
        for kw in ["fixes", "closes", "resolves"] {
            let mut cursor = lower.as_str();
            while let Some(pos) = cursor.find(kw) {
                let before_ok =
                    pos == 0 || !cursor.as_bytes()[pos - 1].is_ascii_alphanumeric();
                let rest = &cursor[pos + kw.len()..];
                if before_ok {
                    let trimmed = rest.trim_start_matches([' ', '\t', ':']);
                    if let Some(after_hash) = trimmed.strip_prefix('#') {
                        let digits_len = after_hash
                            .bytes()
                            .take_while(|b| b.is_ascii_digit())
                            .count();
                        if digits_len > 0
                            && let Ok(num) = after_hash[..digits_len].parse::<u64>()
                            && num > 0
                        {
                            issues.insert(num);
                        }
                    }
                }
                cursor = rest;
            }
        }
    }
    issues.into_iter().collect()
}
