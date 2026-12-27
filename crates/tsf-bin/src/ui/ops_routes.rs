//! Operational `/api/v1/*` routes for the headless `:7334` **Operator console** (`#57`):
//!
//! - `GET /api/v1/runs`, `GET /api/v1/runs/{ulid}`, `GET /api/v1/runs/{ulid}/log`,
//!   `GET /api/v1/runs/{ulid}/transcript` (`FTS5` search + bounded `zstd` slices),
//! - `GET /api/v1/prs/{owner}/{repo}/{number}`,
//!   `GET /api/v1/artifacts/run/{ulid}/{filename}`,
//!   `GET /api/v1/artifacts/repo/{owner}/{repo}/pr/{number}/{filename}`
//!   (enrolled-repository-gated PR detail & authenticated image proxy),
//! - `GET /api/v1/projects`, `POST /api/v1/projects/{project_id}/pause`,
//!   `POST /api/v1/projects/{project_id}/resume`,
//!   `POST /api/v1/projects/{project_id}/demote-autonomy`
//!   (Rung 1–3 SQL readiness + atomic `projects.toml` controls + emergency `human_merge` demotion),
//! - `GET /api/v1/schedules`, `POST /api/v1/schedules/{project_id}/{name}/{trigger,pause,resume}`.

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde_json::json;
use temporalio_client::Client;
use temporalio_client::schedules::ScheduleOverlapPolicy;
use tsf_adapters::archive_inspect::{
    ArchiveInspectError, CheckLogSliceQuery, DEFAULT_CHECK_LOG_MAX_LINES, DEFAULT_TRANSCRIPT_LIMIT,
    inspect_check_log_zst, inspect_run_archive_summary, inspect_transcript_zst, validate_run_ulid,
};
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::gh_rulesets::ReconcileRepoProtectionsRequest;
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::github::GitHubError;
use tsf_adapters::github_inception::{RegistryFlockGuard, write_projects_toml_unlocked};
use tsf_adapters::host_checks::HostConfigFlockGuard;
use tsf_adapters::github_review::ReviewPullRequestDetail;
use tsf_adapters::ledger::{LedgerError, RunListFilter, RunRecord, RunSearchFilter};
use tsf_adapters::pr_inspect::{
    BoxGitHubFuture, LoadedArtifactImage, PrCheckRunSummary, PrDiffFileEntry, PrInspectError,
    PrInspectionGitHubSource, PrReviewCommentSummary, PrReviewSummary, inspect_pull_request,
    load_pr_artifact_image, load_run_artifact_image, validate_artifact_filename,
};
use tsf_policy::config::{AutonomyMode, ProjectEntry, ProjectsConfig};
use tsf_policy::readiness::{apply_autonomy_demotion_to_project, parse_project_schedule_id};

use crate::project_readiness::{
    evaluate_project_readiness_with_flags, inspect_project_repo_readiness_flags,
};
use crate::schedule::{
    ListedScheduleEntry, ScheduleCliError, ScheduleMutationReport, UpstreamWatchOneshotMode,
    build_upstream_watch_oneshot_input_with_policy, list_schedules_entries,
    map_schedule_rpc_error, resolve_schedule_target, start_oneshot_scheduled_workflow,
    verify_project_allows_schedule_resume,
};
use crate::ui::UiConsoleState;
use crate::ui::console_routes::resolve_live_app_ids_by_owner;

const DEFAULT_RUNS_LIST_LIMIT: usize = 50;
const MAX_RUNS_LIST_LIMIT: usize = 200;

/// Boxed object-safe future returned by [`UiScheduleClient`].
pub type BoxScheduleFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Injectable Temporal Schedule control boundary for the `:7334` **Operator console**.
pub trait UiScheduleClient: Send + Sync {
    fn list_schedules<'a>(
        &'a self,
        project_filter: Option<String>,
    ) -> BoxScheduleFuture<'a, Result<Vec<ListedScheduleEntry>, ScheduleCliError>>;

    fn trigger_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
    ) -> BoxScheduleFuture<'a, Result<ScheduleMutationReport, ScheduleCliError>>;

    fn pause_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
    ) -> BoxScheduleFuture<'a, Result<ScheduleMutationReport, ScheduleCliError>>;

    fn resume_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
    ) -> BoxScheduleFuture<'a, Result<ScheduleMutationReport, ScheduleCliError>>;

    fn reassess_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
        target_version: Option<String>,
    ) -> BoxScheduleFuture<'a, Result<ScheduleMutationReport, ScheduleCliError>>;

    fn retry_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
    ) -> BoxScheduleFuture<'a, Result<ScheduleMutationReport, ScheduleCliError>>;

    fn sync_project_schedules(
        &self,
        project_id: String,
        enabled: bool,
    ) -> BoxScheduleFuture<'_, Result<(), ScheduleCliError>>;
}

/// Live Temporal gRPC implementation of [`UiScheduleClient`].
#[derive(Clone)]
pub struct TemporalUiScheduleClient {
    client: Client,
    state_dir: PathBuf,
}

impl TemporalUiScheduleClient {
    pub fn new(client: Client, state_dir: PathBuf) -> Self {
        Self { client, state_dir }
    }
}

impl UiScheduleClient for TemporalUiScheduleClient {
    fn list_schedules<'a>(
        &'a self,
        project_filter: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ListedScheduleEntry>, ScheduleCliError>> + Send + 'a>>
    {
        Box::pin(async move { list_schedules_entries(&self.client, project_filter.as_deref()).await })
    }

    fn trigger_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
    ) -> Pin<Box<dyn Future<Output = Result<ScheduleMutationReport, ScheduleCliError>> + Send + 'a>>
    {
        Box::pin(async move {
            let schedule_id =
                resolve_schedule_target(&self.client, &self.state_dir, &[project_id, name]).await?;
            self.client
                .get_schedule_handle(&schedule_id)
                .trigger(ScheduleOverlapPolicy::Skip, Default::default())
                .await
                .map_err(|e| map_schedule_rpc_error(&schedule_id, e))?;
            Ok(ScheduleMutationReport {
                schedule_id,
                action: "triggered".into(),
                paused: None,
            })
        })
    }

    fn pause_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
    ) -> Pin<Box<dyn Future<Output = Result<ScheduleMutationReport, ScheduleCliError>> + Send + 'a>>
    {
        Box::pin(async move {
            let schedule_id =
                resolve_schedule_target(&self.client, &self.state_dir, &[project_id, name]).await?;
            self.client
                .get_schedule_handle(&schedule_id)
                .pause(
                    Some("Paused by operator via Operator console"),
                    Default::default(),
                )
                .await
                .map_err(|e| map_schedule_rpc_error(&schedule_id, e))?;
            Ok(ScheduleMutationReport {
                schedule_id,
                action: "paused".into(),
                paused: Some(true),
            })
        })
    }

    fn resume_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
    ) -> Pin<Box<dyn Future<Output = Result<ScheduleMutationReport, ScheduleCliError>> + Send + 'a>>
    {
        Box::pin(async move {
            let schedule_id = resolve_schedule_target(
                &self.client,
                &self.state_dir,
                &[project_id.clone(), name],
            )
            .await?;
            if let Some(parsed) = parse_project_schedule_id(&schedule_id) {
                verify_project_allows_schedule_resume(
                    &self.state_dir,
                    &parsed.project_id,
                    &schedule_id,
                )?;
            } else if project_id != "_factory" {
                verify_project_allows_schedule_resume(&self.state_dir, &project_id, &schedule_id)?;
            }
            self.client
                .get_schedule_handle(&schedule_id)
                .unpause(
                    Some("Resumed by operator via Operator console"),
                    Default::default(),
                )
                .await
                .map_err(|e| map_schedule_rpc_error(&schedule_id, e))?;
            Ok(ScheduleMutationReport {
                schedule_id,
                action: "resumed".into(),
                paused: Some(false),
            })
        })
    }

    fn reassess_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
        target_version: Option<String>,
    ) -> Pin<Box<dyn Future<Output = Result<ScheduleMutationReport, ScheduleCliError>> + Send + 'a>>
    {
        Box::pin(async move {
            let schedule_id = resolve_schedule_target(
                &self.client,
                &self.state_dir,
                &[project_id.clone(), name],
            )
            .await?;
            if let Some(parsed) = parse_project_schedule_id(&schedule_id) {
                verify_project_allows_schedule_resume(
                    &self.state_dir,
                    &parsed.project_id,
                    &schedule_id,
                )?;
            } else if project_id != "_factory" {
                verify_project_allows_schedule_resume(&self.state_dir, &project_id, &schedule_id)?;
            }
            // Spec §3.4: HTTP reassess respects backoff & policy (`manual_trigger = false`).
            let (item, trigger_input) = build_upstream_watch_oneshot_input_with_policy(
                &self.state_dir,
                &schedule_id,
                UpstreamWatchOneshotMode::Reassess { target_version },
                false,
            )?;
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            let workflow_id = format!("{}-reassess-{now_ms}", item.workflow_id_prefix);
            start_oneshot_scheduled_workflow(
                &self.client,
                &schedule_id,
                &workflow_id,
                trigger_input,
            )
            .await?;
            Ok(ScheduleMutationReport {
                schedule_id,
                action: format!("reassess_started (workflow_id={workflow_id})"),
                paused: None,
            })
        })
    }

    fn retry_schedule<'a>(
        &'a self,
        project_id: String,
        name: String,
    ) -> Pin<Box<dyn Future<Output = Result<ScheduleMutationReport, ScheduleCliError>> + Send + 'a>>
    {
        Box::pin(async move {
            let schedule_id = resolve_schedule_target(
                &self.client,
                &self.state_dir,
                &[project_id.clone(), name],
            )
            .await?;
            if let Some(parsed) = parse_project_schedule_id(&schedule_id) {
                verify_project_allows_schedule_resume(
                    &self.state_dir,
                    &parsed.project_id,
                    &schedule_id,
                )?;
            } else if project_id != "_factory" {
                verify_project_allows_schedule_resume(&self.state_dir, &project_id, &schedule_id)?;
            }
            // Spec §3.4: HTTP retry respects backoff & policy (`manual_trigger = false`).
            let (item, trigger_input) = build_upstream_watch_oneshot_input_with_policy(
                &self.state_dir,
                &schedule_id,
                UpstreamWatchOneshotMode::RetryOnly,
                false,
            )?;
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis();
            let workflow_id = format!("{}-retry-{now_ms}", item.workflow_id_prefix);
            start_oneshot_scheduled_workflow(
                &self.client,
                &schedule_id,
                &workflow_id,
                trigger_input,
            )
            .await?;
            Ok(ScheduleMutationReport {
                schedule_id,
                action: format!("retry_started (workflow_id={workflow_id})"),
                paused: None,
            })
        })
    }

    fn sync_project_schedules(
        &self,
        project_id: String,
        enabled: bool,
    ) -> BoxScheduleFuture<'_, Result<(), ScheduleCliError>> {
        Box::pin(async move {
            if let Err(err) = crate::project::sync_project_coordinator_pause_state(
                &self.client,
                &project_id,
                enabled,
            )
            .await
            {
                tracing::warn!(
                    project_id = %project_id,
                    enabled,
                    error = %err,
                    "failed signaling CapacityCoordinatorWorkflow set_project_paused during Operator console project toggle"
                );
            }
            crate::schedule::reconcile_project_schedules(
                &self.client,
                &self.state_dir,
                Some(&project_id),
            )
            .await?;
            if !enabled {
                let entries = list_schedules_entries(&self.client, Some(&project_id)).await?;
                for entry in entries {
                    if !entry.paused {
                        self.client
                            .get_schedule_handle(&entry.schedule_id)
                            .pause(
                                Some("Paused via Operator console project pause"),
                                Default::default(),
                            )
                            .await
                            .map_err(|e| map_schedule_rpc_error(&entry.schedule_id, e))?;
                    }
                }
            }
            if let Ok(raw) = std::fs::read_to_string(self.state_dir.join("projects.toml"))
                && let Ok(cfg) = ProjectsConfig::from_toml_str(&raw)
                && let Some(project) = cfg.projects.iter().find(|p| p.project_id == project_id)
                && let Err(err) = crate::project::sync_project_workitems_pause_state(
                    &self.client,
                    project,
                    enabled,
                )
                .await
            {
                tracing::warn!(
                    project_id = %project_id,
                    enabled,
                    error = %err,
                    "failed signaling running WorkItemWorkflows during Operator console project toggle"
                );
            }
            Ok(())
        })
    }
}

pub use tsf_policy::console_contracts_v2::{
    DemoteAutonomyRequest, ReassessScheduleRequest, RunLogQuery, RunTranscriptQuery,
    RunsListQuery, SchedulesListQuery, UiProjectStatusEntry, UiProjectsListResponse,
    UiRunDetailResponse, UiRunsListResponse, UiSchedulesListResponse,
};

/// `GET /api/v1/runs` (`?project=<id>&task=<task>&q=<fts5>&limit=<n>`).
pub async fn handle_list_runs(
    State(state): State<Arc<UiConsoleState>>,
    Query(query): Query<RunsListQuery>,
) -> Response {
    let limit = query
        .limit
        .unwrap_or(DEFAULT_RUNS_LIST_LIMIT)
        .clamp(1, MAX_RUNS_LIST_LIMIT);
    let project = trim_non_empty(query.project);
    let task = trim_non_empty(query.task);
    let workitem_id = trim_non_empty(query.workitem_id);
    let failure_bucket = trim_non_empty(query.failure_bucket);
    let fault_code = trim_non_empty(query.fault_code);
    let fts_query = trim_non_empty(query.q);

    if let Some(q) = fts_query {
        let has_post_filters = task.is_some()
            || workitem_id.is_some()
            || failure_bucket.is_some()
            || fault_code.is_some();
        let search_limit = if has_post_filters {
            limit.saturating_mul(10).max(MAX_RUNS_LIST_LIMIT)
        } else {
            limit
        };
        let filter = RunSearchFilter {
            project_id: project,
            repo: None,
            limit: Some(search_limit),
        };
        let hits_res = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            guard.search_runs(&q, &filter)
        };
        match hits_res {
            Ok(mut hits) => {
                if let Some(task_filter) = task.as_deref() {
                    hits.retain(|hit| hit.run.task == task_filter);
                }
                if let Some(wi_filter) = workitem_id.as_deref() {
                    hits.retain(|hit| hit.run.workitem_id == wi_filter);
                }
                if let Some(fb_filter) = failure_bucket.as_deref() {
                    hits.retain(|hit| hit.run.failure_bucket.as_deref() == Some(fb_filter));
                }
                if let Some(fc_filter) = fault_code.as_deref() {
                    hits.retain(|hit| hit.run.fault_code.as_deref() == Some(fc_filter));
                }
                hits.truncate(limit);
                let runs: Vec<RunRecord> = hits.iter().map(|hit| hit.run.clone()).collect();
                json_no_store(
                    StatusCode::OK,
                    &UiRunsListResponse {
                        query: Some(q),
                        runs,
                        hits,
                    },
                )
            }
            Err(LedgerError::Sqlite(err))
                if {
                    let lower = err.to_string().to_ascii_lowercase();
                    lower.contains("fts5") || lower.contains("no such column")
                } =>
            {
                json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": format!("invalid FTS5 query: {err}") }),
                )
            }
            Err(err) => ledger_err_response(err),
        }
    } else {
        let filter = RunListFilter {
            project_id: project,
            repo: None,
            task,
            workitem_id,
            failure_bucket,
            fault_code,
            limit: Some(limit),
        };
        let runs_res = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            guard.list_runs(&filter)
        };
        match runs_res {
            Ok(runs) => json_no_store(
                StatusCode::OK,
                &UiRunsListResponse {
                    query: None,
                    runs,
                    hits: Vec::new(),
                },
            ),
            Err(err) => ledger_err_response(err),
        }
    }
}

/// `GET /api/v1/runs/{ulid}` — returns ledger `RunDetail` plus optional archive summary.
pub async fn handle_get_run(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(ulid): AxumPath<String>,
) -> Response {
    if let Err(err) = validate_run_ulid(&ulid) {
        return archive_err_response(err);
    }

    let run = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.get_run(&ulid)
    };
    let run = match run {
        Ok(r) => r,
        Err(err) => return ledger_err_response(err),
    };

    let archive = if let Some(state_dir) = state.state_dir.clone() {
        let ulid_cl = ulid.clone();
        match tokio::task::spawn_blocking(move || inspect_run_archive_summary(&state_dir, &ulid_cl))
            .await
        {
            Ok(Ok(summary)) => Some(summary),
            Ok(Err(err)) => return archive_err_response(err),
            Err(err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": format!("archive inspection task failed: {err}") }),
                );
            }
        }
    } else {
        None
    };

    let dir_exists = archive.as_ref().is_some_and(|a| a.run_dir_exists);
    if run.is_none() && !dir_exists {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("run '{ulid}' not found") }),
        );
    }

    json_no_store(StatusCode::OK, &UiRunDetailResponse { run, archive })
}

/// `GET /api/v1/runs/{ulid}/log` — bounded `zstd`-decompressed slice of `check.log.zst`.
pub async fn handle_get_run_log(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(ulid): AxumPath<String>,
    Query(query): Query<RunLogQuery>,
) -> Response {
    if let Err(err) = validate_run_ulid(&ulid) {
        return archive_err_response(err);
    }
    let Some(state_dir) = state.state_dir.clone() else {
        return state_dir_unconfigured_response();
    };

    let pattern = trim_non_empty(query.regex).or_else(|| trim_non_empty(query.pattern));
    let slice_query = CheckLogSliceQuery {
        pattern,
        start_line: query.start_line.unwrap_or(1),
        max_lines: query.max_lines.unwrap_or(DEFAULT_CHECK_LOG_MAX_LINES),
    };

    match tokio::task::spawn_blocking(move || inspect_check_log_zst(&state_dir, &ulid, &slice_query))
        .await
    {
        Ok(Ok(slice)) => json_no_store(StatusCode::OK, &slice),
        Ok(Err(err)) => archive_err_response(err),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("log slice task failed: {err}") }),
        ),
    }
}

/// `GET /api/v1/runs/{ulid}/transcript` — bounded pre-parsed card slice of `transcript.ndjson.zst`.
pub async fn handle_get_run_transcript(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(ulid): AxumPath<String>,
    Query(query): Query<RunTranscriptQuery>,
) -> Response {
    if let Err(err) = validate_run_ulid(&ulid) {
        return archive_err_response(err);
    }
    let Some(state_dir) = state.state_dir.clone() else {
        return state_dir_unconfigured_response();
    };

    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(DEFAULT_TRANSCRIPT_LIMIT);

    match tokio::task::spawn_blocking(move || {
        inspect_transcript_zst(&state_dir, &ulid, offset, limit)
    })
    .await
    {
        Ok(Ok(slice)) => json_no_store(StatusCode::OK, &slice),
        Ok(Err(err)) => archive_err_response(err),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("transcript slice task failed: {err}") }),
        ),
    }
}

/// `GET /api/v1/prs/{owner}/{repo}/{number}` — self-contained PR detail for enrolled repos.
pub async fn handle_get_pr_detail(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath((owner, repo, number)): AxumPath<(String, String, u64)>,
) -> Response {
    let (owner, repo) = match ensure_enrolled_repo(&state, &owner, &repo) {
        Ok(canonical) => canonical,
        Err(resp) => return resp,
    };
    let Some(pr_github) = state.pr_github.as_ref() else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": "GitHub PR inspection client not configured on Operator console" }),
        );
    };

    let mirror_store = state.state_dir.as_deref().map(BareMirrorStore::in_state_dir);
    match inspect_pull_request(
        pr_github.as_ref(),
        mirror_store.as_ref(),
        &owner,
        &repo,
        number,
    )
    .await
    {
        Ok(detail) => json_no_store(StatusCode::OK, &detail),
        Err(err) => pr_inspect_err_response(err),
    }
}

/// `GET /api/v1/artifacts/run/{ulid}/{filename}` — authenticated Run artifact image proxy.
pub async fn handle_get_run_artifact(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath((ulid, filename)): AxumPath<(String, String)>,
) -> Response {
    if let Err(err) = validate_run_ulid(&ulid) {
        return archive_err_response(err);
    }
    if let Err(err) = validate_artifact_filename(&filename) {
        return pr_inspect_err_response(err);
    }
    let Some(state_dir) = state.state_dir.clone() else {
        return state_dir_unconfigured_response();
    };

    match tokio::task::spawn_blocking(move || load_run_artifact_image(&state_dir, &ulid, &filename))
        .await
    {
        Ok(Ok(image)) => artifact_image_response(image),
        Ok(Err(err)) => pr_inspect_err_response(err),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("artifact load task failed: {err}") }),
        ),
    }
}

/// `GET /api/v1/artifacts/repo/{owner}/{repo}/pr/{number}/{filename}` — authenticated PR artifact
/// image proxy (local `BareMirrorStore` `_tsf-artifacts/pr-<n>` first, falling back to GitHub).
pub async fn handle_get_pr_artifact(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath((owner, repo, number, filename)): AxumPath<(String, String, u64, String)>,
) -> Response {
    let (owner, repo) = match ensure_enrolled_repo(&state, &owner, &repo) {
        Ok(canonical) => canonical,
        Err(resp) => return resp,
    };
    if let Err(err) = validate_artifact_filename(&filename) {
        return pr_inspect_err_response(err);
    }

    let mirror_store = state.state_dir.as_deref().map(BareMirrorStore::in_state_dir);
    let result = match state.pr_github.as_ref() {
        Some(gh) => {
            load_pr_artifact_image(
                mirror_store.as_ref(),
                gh.as_ref(),
                &owner,
                &repo,
                number,
                &filename,
            )
            .await
        }
        None => {
            load_pr_artifact_image(
                mirror_store.as_ref(),
                &UnavailablePrGitHubSource,
                &owner,
                &repo,
                number,
                &filename,
            )
            .await
        }
    };

    match result {
        Ok(image) => artifact_image_response(image),
        Err(err) => pr_inspect_err_response(err),
    }
}

/// `GET /api/v1/projects` — returns all enrolled Projects with Rung 1–3 SQL readiness and rollups.
pub async fn handle_list_projects(State(state): State<Arc<UiConsoleState>>) -> Response {
    let projects_cfg = match state.projects.load_projects() {
        Ok(cfg) => cfg,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("failed to load projects registry: {err}") }),
            );
        }
    };

    let state_dir = state.state_dir.clone();
    let projects = projects_cfg.projects;
    let flagged_projects = match tokio::task::spawn_blocking(move || {
        let mirror_store = state_dir.as_deref().map(BareMirrorStore::in_state_dir);
        projects
            .into_iter()
            .map(|project| {
                let flags = match inspect_project_repo_readiness_flags(
                    mirror_store.as_ref(),
                    &project,
                ) {
                    Ok(flags) => flags,
                    Err(err) => {
                        tracing::warn!(
                            project_id = %project.project_id,
                            error = %err,
                            "failed to inspect .tsf.toml readiness flags for project; treating as unconfigured"
                        );
                        (false, false, false)
                    }
                };
                (project, flags)
            })
            .collect::<Vec<_>>()
    })
    .await
    {
        Ok(list) => list,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("project readiness mirror inspection failed: {err}") }),
            );
        }
    };

    let entries_res: Result<Vec<UiProjectStatusEntry>, Response> = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let mut out = Vec::with_capacity(flagged_projects.len());
        for (project, (has_checks, adv_s1, adv_s2)) in flagged_projects {
            let readiness = match evaluate_project_readiness_with_flags(
                &guard,
                &project.project_id,
                has_checks,
                adv_s1,
                adv_s2,
            ) {
                Ok(r) => r,
                Err(err) => {
                    return json_no_store(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({ "error": err.to_string() }),
                    );
                }
            };
            let rollup = match guard.get_project_rollup(&project.project_id) {
                Ok(r) => r,
                Err(err) => return ledger_err_response(err),
            };
            out.push(UiProjectStatusEntry {
                project,
                readiness,
                rollup,
            });
        }
        Ok(out)
    };

    match entries_res {
        Ok(projects) => json_no_store(StatusCode::OK, &UiProjectsListResponse { projects }),
        Err(resp) => resp,
    }
}

/// `GET /api/v1/projects/{project_id}` — returns the live [`UiProjectStatusEntry`] for a single
/// enrolled Project (`404 Not Found` if unknown, Spec §3.4).
pub async fn handle_get_project(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(project_id): AxumPath<String>,
) -> Response {
    let target_id = project_id.trim();
    if target_id.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "project_id must be non-empty" }),
        );
    }
    let projects_cfg = match state.projects.load_projects() {
        Ok(cfg) => cfg,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("failed to load projects registry: {err}") }),
            );
        }
    };
    let Some(project) = projects_cfg
        .projects
        .into_iter()
        .find(|p| p.project_id == target_id)
    else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("project '{target_id}' not found") }),
        );
    };

    let state_dir = state.state_dir.clone();
    let flagged = match tokio::task::spawn_blocking(move || {
        let mirror_store = state_dir.as_deref().map(BareMirrorStore::in_state_dir);
        let flags = match inspect_project_repo_readiness_flags(mirror_store.as_ref(), &project) {
            Ok(flags) => flags,
            Err(err) => {
                tracing::warn!(
                    project_id = %project.project_id,
                    error = %err,
                    "failed to inspect .tsf.toml readiness flags for project; treating as unconfigured"
                );
                (false, false, false)
            }
        };
        (project, flags)
    })
    .await
    {
        Ok(pair) => pair,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("project readiness mirror inspection failed: {err}") }),
            );
        }
    };

    let (project, (has_checks, adv_s1, adv_s2)) = flagged;
    let entry_res: Result<UiProjectStatusEntry, Response> = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let readiness = match evaluate_project_readiness_with_flags(
            &guard,
            &project.project_id,
            has_checks,
            adv_s1,
            adv_s2,
        ) {
            Ok(r) => r,
            Err(err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": err.to_string() }),
                );
            }
        };
        let rollup = match guard.get_project_rollup(&project.project_id) {
            Ok(r) => r,
            Err(err) => return ledger_err_response(err),
        };
        Ok(UiProjectStatusEntry {
            project,
            readiness,
            rollup,
        })
    };

    match entry_res {
        Ok(entry) => json_no_store(StatusCode::OK, &entry),
        Err(resp) => resp,
    }
}

/// `POST /api/v1/projects/{project_id}/pause` — atomically sets `enabled = false` in `projects.toml`.
pub async fn handle_pause_project(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(project_id): AxumPath<String>,
) -> Response {
    toggle_project_enabled_http(&state, &project_id, false).await
}

/// `POST /api/v1/projects/{project_id}/resume` — atomically sets `enabled = true` in `projects.toml`.
pub async fn handle_resume_project(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(project_id): AxumPath<String>,
) -> Response {
    toggle_project_enabled_http(&state, &project_id, true).await
}

async fn toggle_project_enabled_http(
    state: &UiConsoleState,
    project_id: &str,
    enabled: bool,
) -> Response {
    let Some(state_dir) = state.state_dir.clone() else {
        return state_dir_unconfigured_response();
    };
    let project_id_owned = project_id.trim().to_string();
    if project_id_owned.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "project_id must be non-empty" }),
        );
    }

    let res = tokio::task::spawn_blocking(move || -> Result<ProjectEntry, Response> {
        let lock = RegistryFlockGuard::acquire(&state_dir).map_err(|e| {
            json_no_store(StatusCode::INTERNAL_SERVER_ERROR, &json!({ "error": e }))
        })?;
        let mut cfg = load_projects_toml_from_state_dir(&state_dir)?;
        let Some(project) = cfg
            .projects
            .iter_mut()
            .find(|p| p.project_id == project_id_owned)
        else {
            return Err(json_no_store(
                StatusCode::NOT_FOUND,
                &json!({ "error": format!("project '{project_id_owned}' is not enrolled in projects.toml") }),
            ));
        };
        project.enabled = enabled;
        let updated = project.clone();
        write_projects_toml_unlocked(&state_dir, &cfg, &lock).map_err(|e| {
            json_no_store(StatusCode::INTERNAL_SERVER_ERROR, &json!({ "error": e }))
        })?;
        Ok(updated)
    })
    .await;

    let project = match res {
        Ok(Ok(project)) => project,
        Ok(Err(resp)) => return resp,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("project toggle task failed: {err}") }),
            );
        }
    };

    state
        .ledger
        .lock()
        .expect("runs-ledger mutex")
        .notify_ui_state_changed();

    if let Some(schedules) = &state.schedules
        && let Err(err) = schedules
            .sync_project_schedules(project.project_id.clone(), enabled)
            .await
    {
        return schedule_err_response(err);
    }

    json_no_store(
        StatusCode::OK,
        &json!({
            "project_id": project.project_id,
            "enabled": enabled,
            "project": project,
        }),
    )
}

/// `POST /api/v1/projects/{project_id}/demote-autonomy` — emergency one-way demotion to
/// `human_merge` (graduation to `autonomous_squash` is strictly CLI-only and returns `403 Forbidden`).
pub async fn handle_demote_project_autonomy(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(project_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    handle_demote_project_autonomy_impl(state, project_id, body, false).await
}

/// Console API v2 provider-aware emergency autonomy demotion:
/// - Acquires `HostConfigFlockGuard` FIRST and reloads live `host.toml` UNDER THE LOCK before
///   validating effective `github.com` bindings (eliminating pre-lock TOCTOU windows).
/// - Skips GitHub Rulesets reconciliation for non-GitHub (e.g. Forgejo) repos so a Forgejo
///   `owner/repo` is NEVER sent to GitHub.
/// - For GitHub-bound repos, enforces effective `github.com` host binding under the lock
///   and dispatches via the `github.com`-pinned `RulesetProtectionReconciler` using canonical
///   `effective_owner_and_name()`.
pub(crate) async fn handle_demote_project_autonomy_v2_provider_aware(
    state: Arc<UiConsoleState>,
    project_id: String,
    body: Bytes,
) -> Response {
    handle_demote_project_autonomy_impl(state, project_id, body, true).await
}

async fn handle_demote_project_autonomy_impl(
    state: Arc<UiConsoleState>,
    project_id: String,
    body: Bytes,
    v2_provider_aware: bool,
) -> Response {
    let req: DemoteAutonomyRequest = if body.iter().all(|b| b.is_ascii_whitespace()) {
        DemoteAutonomyRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": format!("invalid JSON request body: {err}") }),
                );
            }
        }
    };

    if let Some(target_mode) = trim_non_empty(req.target_mode)
        && target_mode != "human_merge"
    {
        return json_no_store(
            StatusCode::FORBIDDEN,
            &json!({
                "error": "graduation to `autonomous_squash` is CLI-only (`tsf ctl project set-autonomy`); the Operator console only permits emergency demotion to `human_merge`",
                "code": "autonomy_graduation_cli_only",
            }),
        );
    }

    let Some(state_dir) = state.state_dir.clone() else {
        return state_dir_unconfigured_response();
    };
    let reconciler_opt = state.ruleset_reconciler.clone();
    if !v2_provider_aware && reconciler_opt.is_none() {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": "ruleset protection reconciler not configured on Operator console" }),
        );
    }

    let project_id = project_id.trim().to_string();
    if project_id.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "project_id must be non-empty" }),
        );
    }

    let cached_app_ids_by_owner = state.app_ids_by_owner.clone();
    let state_for_lock = Arc::clone(&state);
    let project_id_cl = project_id.clone();
    let reason = trim_non_empty(req.reason);
    // Strict global lock order (P1 #1, P1 #6, P2 #10, Round 14 P1-4):
    // 1. Acquire `HostConfigFlockGuard` FIRST and reload authoritative `app_ids_by_owner` AND
    //    effective `github.com` host bindings from live `host.toml` UNDER THE LOCK (falling back
    //    to startup `state.host_config` only when `host.toml` is absent).
    // 2. Acquire `RegistryFlockGuard` SECOND, capture the initial raw bytes + SHA-256 digest of
    //    `projects.toml`, and hold BOTH locks continuously across GitHub Rulesets reconciliation
    //    and final `projects.toml` commit.
    // 3. Immediately before writing `projects.toml`, re-read raw bytes FIRST and verify
    //    `sha256_hex(&live_bytes) == initial_digest` BEFORE parsing TOML or writing, failing
    //    closed with HTTP `409 Conflict` (`code = "registry_conflict"`) on any intervening edit.
    let demote_res =
        tokio::task::spawn_blocking(move || -> Result<(usize, AutonomyMode, bool), Response> {
            let _host_lock = HostConfigFlockGuard::acquire(&state_dir).map_err(|e| {
                json_no_store(StatusCode::INTERNAL_SERVER_ERROR, &json!({ "error": e }))
            })?;
            let locked_github_binding_check = if v2_provider_aware {
                crate::ui::console_v2_routes::ensure_github_com_host_binding_locked(
                    &state_for_lock,
                    false,
                    &_host_lock,
                )
            } else {
                Ok(())
            };
            let app_ids_by_owner =
                resolve_live_app_ids_by_owner(Some(&state_dir), &cached_app_ids_by_owner).map_err(
                    |e| json_no_store(StatusCode::INTERNAL_SERVER_ERROR, &json!({ "error": e })),
                )?;
            let lock = RegistryFlockGuard::acquire(&state_dir).map_err(|e| {
                json_no_store(StatusCode::INTERNAL_SERVER_ERROR, &json!({ "error": e }))
            })?;
            let projects_path = state_dir.join("projects.toml");
            let initial_bytes = match fs::read(&projects_path) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(json_no_store(
                        StatusCode::NOT_FOUND,
                        &json!({ "error": "projects.toml not found in state_dir" }),
                    ));
                }
                Err(e) => {
                    return Err(json_no_store(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({ "error": format!("failed to read projects.toml: {e}") }),
                    ));
                }
            };
            let initial_digest = sha256_hex(&initial_bytes);
            let initial_raw = String::from_utf8(initial_bytes).map_err(|e| {
                json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": format!("invalid UTF-8 in projects.toml: {e}") }),
                )
            })?;
            let mut cfg = ProjectsConfig::from_toml_str(&initial_raw).map_err(|e| {
                json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": format!("invalid projects.toml: {e}") }),
                )
            })?;
            let Some(proj_idx) = cfg.projects.iter().position(|p| p.project_id == project_id_cl)
            else {
                return Err(json_no_store(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": format!("project '{project_id_cl}' is not enrolled in projects.toml") }),
                ));
            };
            let repos_snapshot = cfg.projects[proj_idx].repos.clone();
            let mut reconciled = 0usize;
            let mut binding_check_opt = Some(locked_github_binding_check);
            for repo_entry in &repos_snapshot {
                if v2_provider_aware
                    && repo_entry.effective_git_host_id()
                        != tsf_policy::identity::GitHostId::github()
                {
                    // Never send a non-GitHub (e.g. Forgejo) repository to GitHub rulesets!
                    continue;
                }
                if v2_provider_aware
                    && let Some(res) = binding_check_opt.take()
                {
                    res?;
                }
                let Some(reconciler) = reconciler_opt.as_ref() else {
                    return Err(json_no_store(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &json!({ "error": "ruleset protection reconciler not configured on Operator console" }),
                    ));
                };
                let (owner, repo) = if v2_provider_aware {
                    repo_entry
                        .effective_owner_and_name()
                        .map(|(o, r)| (o.to_string(), r.to_string()))
                        .unwrap_or_else(|| (repo_entry.owner.clone(), repo_entry.name.clone()))
                } else {
                    (repo_entry.owner.clone(), repo_entry.name.clone())
                };
                let app_integration_id = app_ids_by_owner
                    .get(&owner.to_ascii_lowercase())
                    .copied();
                let merge_method = tsf_adapters::git_mirror::BareMirrorStore::in_state_dir(
                    &state_dir,
                )
                .read_repo_merge_method(&owner, &repo, None)
                .unwrap_or_default();
                reconciler
                    .reconcile_protections(&ReconcileRepoProtectionsRequest {
                        owner,
                        repo,
                        role: repo_entry.role,
                        autonomy_mode: AutonomyMode::HumanMerge,
                        app_integration_id,
                        merge_method,
                        dry_run: false,
                    })
                    .map_err(|err| {
                        json_no_store(
                            StatusCode::BAD_GATEWAY,
                            &json!({
                                "error": format!(
                                    "failed to reconcile GitHub protections for '{}': {err}",
                                    repo_entry.full_name()
                                )
                            }),
                        )
                    })?;
                reconciled += 1;
            }
            // P1 #6: Re-read raw bytes of `projects.toml` FIRST (before parsing or writing) and
            // fail closed with HTTP 409 (`registry_conflict`) if any intervening edit occurred.
            let live_bytes = match fs::read(&projects_path) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(json_no_store(
                        StatusCode::CONFLICT,
                        &json!({
                            "error": format!(
                                "projects.toml was removed during emergency autonomy demotion (expected sha256:{initial_digest}); refusing to recreate"
                            ),
                            "code": "registry_conflict",
                        }),
                    ));
                }
                Err(e) => {
                    return Err(json_no_store(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({ "error": format!("failed to re-read projects.toml before demotion write: {e}") }),
                    ));
                }
            };
            let live_digest = sha256_hex(&live_bytes);
            if live_digest != initial_digest {
                return Err(json_no_store(
                    StatusCode::CONFLICT,
                    &json!({
                        "error": format!(
                            "projects.toml changed concurrently during emergency autonomy demotion (expected sha256:{initial_digest}, observed sha256:{live_digest}); refusing to overwrite concurrent edits"
                        ),
                        "code": "registry_conflict",
                    }),
                ));
            }
            let project = &mut cfg.projects[proj_idx];
            let previous = project.autonomy_mode;
            let _diff = apply_autonomy_demotion_to_project(project);
            let project_enabled = project.enabled;
            write_projects_toml_unlocked(&state_dir, &cfg, &lock).map_err(|e| {
                json_no_store(StatusCode::INTERNAL_SERVER_ERROR, &json!({ "error": e }))
            })?;
            Ok((reconciled, previous, project_enabled))
        })
        .await;

    let (repos_reconciled, previous_autonomy_mode, project_enabled) = match demote_res {
        Ok(Ok(res)) => res,
        Ok(Err(resp)) => return resp,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("autonomy demotion task failed: {err}") }),
            );
        }
    };

    state
        .ledger
        .lock()
        .expect("runs-ledger mutex")
        .notify_ui_state_changed();

    if let Some(schedules) = &state.schedules
        && let Err(err) = schedules
            .sync_project_schedules(project_id.clone(), project_enabled)
            .await
    {
        return schedule_err_response(err);
    }

    if let Some(reason_text) = reason {
        tracing::info!(
            project_id = %project_id,
            previous_autonomy_mode = ?previous_autonomy_mode,
            reason = %reason_text,
            repos_reconciled,
            "operator console demoted project autonomy_mode to human_merge"
        );
    }
    json_no_store(
        StatusCode::OK,
        &json!({
            "project_id": project_id,
            "previous_autonomy_mode": previous_autonomy_mode,
            "autonomy_mode": AutonomyMode::HumanMerge,
            "repos_reconciled": repos_reconciled,
        }),
    )
}

/// `GET /api/v1/schedules` (`?project=<id>`).
pub async fn handle_list_schedules(
    State(state): State<Arc<UiConsoleState>>,
    Query(query): Query<SchedulesListQuery>,
) -> Response {
    let Some(schedules) = state.schedules.as_ref() else {
        return schedules_unconfigured_response();
    };
    let project_filter = trim_non_empty(query.project);
    match schedules.list_schedules(project_filter).await {
        Ok(schedules) => json_no_store(StatusCode::OK, &UiSchedulesListResponse { schedules }),
        Err(err) => schedule_err_response(err),
    }
}

/// `POST /api/v1/schedules/{project_id}/{name}/trigger` — initiates an eligible scheduled run
/// while strictly enforcing Rung-1 readiness, `enabled`, `schedules_enabled`, daily budgets,
/// and backoff (Spec §3.4: never sets `manual_trigger: true` policy bypass over HTTP).
pub async fn handle_trigger_schedule(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath((project_id, name)): AxumPath<(String, String)>,
) -> Response {
    let (project_id, name) = match validate_schedule_path_parts(&project_id, &name) {
        Ok(parts) => parts,
        Err(resp) => return resp,
    };
    if project_id != "_factory"
        && let Some(state_dir) = &state.state_dir
    {
        let display_id = format!("{project_id}/{name}");
        if let Err(err) = verify_project_allows_schedule_resume(state_dir, &project_id, &display_id)
        {
            return schedule_err_response(err);
        }
    }
    let Some(schedules) = state.schedules.as_ref() else {
        return schedules_unconfigured_response();
    };
    match schedules.trigger_schedule(project_id, name).await {
        Ok(report) => json_no_store(StatusCode::OK, &report),
        Err(err) => schedule_err_response(err),
    }
}

/// `POST /api/v1/schedules/{project_id}/{name}/pause`.
pub async fn handle_pause_schedule(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath((project_id, name)): AxumPath<(String, String)>,
) -> Response {
    let (project_id, name) = match validate_schedule_path_parts(&project_id, &name) {
        Ok(parts) => parts,
        Err(resp) => return resp,
    };
    let Some(schedules) = state.schedules.as_ref() else {
        return schedules_unconfigured_response();
    };
    match schedules.pause_schedule(project_id, name).await {
        Ok(report) => json_no_store(StatusCode::OK, &report),
        Err(err) => schedule_err_response(err),
    }
}

/// `POST /api/v1/schedules/{project_id}/{name}/resume` — enforces
/// `verify_project_allows_schedule_resume` (`409 Conflict` when Rung 1 / `schedules_enabled` /
/// `enabled` fails; never bypassed over HTTP).
pub async fn handle_resume_schedule(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath((project_id, name)): AxumPath<(String, String)>,
) -> Response {
    let (project_id, name) = match validate_schedule_path_parts(&project_id, &name) {
        Ok(parts) => parts,
        Err(resp) => return resp,
    };
    if project_id != "_factory"
        && let Some(state_dir) = &state.state_dir
    {
        let display_id = format!("{project_id}/{name}");
        if let Err(err) = verify_project_allows_schedule_resume(state_dir, &project_id, &display_id)
        {
            return schedule_err_response(err);
        }
    }
    let Some(schedules) = state.schedules.as_ref() else {
        return schedules_unconfigured_response();
    };
    match schedules.resume_schedule(project_id, name).await {
        Ok(report) => json_no_store(StatusCode::OK, &report),
        Err(err) => schedule_err_response(err),
    }
}

/// `POST /api/v1/schedules/{project_id}/{name}/reassess` (Spec §3.4) — mirrors
/// `tsf ctl schedule reassess` while strictly enforcing Rung-1 readiness and backoff policy.
pub async fn handle_reassess_schedule(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath((project_id, name)): AxumPath<(String, String)>,
    body: Bytes,
) -> Response {
    let (project_id, name) = match validate_schedule_path_parts(&project_id, &name) {
        Ok(parts) => parts,
        Err(resp) => return resp,
    };
    let target_version = if body.is_empty() {
        None
    } else {
        match serde_json::from_slice::<ReassessScheduleRequest>(&body) {
            Ok(req) => trim_non_empty(req.version),
            Err(err) => {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": format!("invalid reassess request JSON: {err}") }),
                );
            }
        }
    };
    if project_id != "_factory"
        && let Some(state_dir) = &state.state_dir
    {
        let display_id = format!("{project_id}/{name}");
        if let Err(err) = verify_project_allows_schedule_resume(state_dir, &project_id, &display_id)
        {
            return schedule_err_response(err);
        }
    }
    let Some(schedules) = state.schedules.as_ref() else {
        return schedules_unconfigured_response();
    };
    match schedules
        .reassess_schedule(project_id, name, target_version)
        .await
    {
        Ok(report) => json_no_store(StatusCode::OK, &report),
        Err(err) => schedule_err_response(err),
    }
}

/// `POST /api/v1/schedules/{project_id}/{name}/retry` (Spec §3.4) — mirrors
/// `tsf ctl schedule retry` while strictly enforcing Rung-1 readiness and backoff policy.
pub async fn handle_retry_schedule(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath((project_id, name)): AxumPath<(String, String)>,
) -> Response {
    let (project_id, name) = match validate_schedule_path_parts(&project_id, &name) {
        Ok(parts) => parts,
        Err(resp) => return resp,
    };
    if project_id != "_factory"
        && let Some(state_dir) = &state.state_dir
    {
        let display_id = format!("{project_id}/{name}");
        if let Err(err) = verify_project_allows_schedule_resume(state_dir, &project_id, &display_id)
        {
            return schedule_err_response(err);
        }
    }
    let Some(schedules) = state.schedules.as_ref() else {
        return schedules_unconfigured_response();
    };
    match schedules.retry_schedule(project_id, name).await {
        Ok(report) => json_no_store(StatusCode::OK, &report),
        Err(err) => schedule_err_response(err),
    }
}

fn validate_schedule_path_parts(
    project_id: &str,
    name: &str,
) -> Result<(String, String), Response> {
    let project_id = project_id.trim().to_string();
    let name = name.trim().to_string();
    if project_id.is_empty() || name.is_empty() {
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "schedule project_id and name must be non-empty" }),
        ));
    }
    Ok((project_id, name))
}

fn ensure_enrolled_repo(
    state: &UiConsoleState,
    owner: &str,
    repo: &str,
) -> Result<(String, String), Response> {
    let cfg = state.projects.load_projects().map_err(|err| {
        json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("failed to load projects registry: {err}") }),
        )
    })?;
    let enrolled = cfg.projects.iter().find_map(|project| {
        project.repos.iter().find_map(|r| {
            // Standards P2-1: Legacy GitHub PR inspection/artifact lookup must ONLY match
            // GitHub repository bindings, never a Forgejo-only canonical repository entry.
            if r.effective_git_host_id() != tsf_policy::identity::GitHostId::github() {
                return None;
            }
            let (eo, er) = r.effective_owner_and_name()?;
            (eo.eq_ignore_ascii_case(owner) && er.eq_ignore_ascii_case(repo))
                .then(|| (eo.to_string(), er.to_string()))
        })
    });
    let Some(canonical) = enrolled else {
        return Err(json_no_store(
            StatusCode::FORBIDDEN,
            &json!({
                "error": format!("repository '{owner}/{repo}' is not enrolled in projects.toml"),
                "code": "repo_not_enrolled",
            }),
        ));
    };
    Ok(canonical)
}

fn load_projects_toml_from_state_dir(state_dir: &Path) -> Result<ProjectsConfig, Response> {
    let path = state_dir.join("projects.toml");
    if !path.exists() {
        return Err(json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": "projects.toml not found in state_dir" }),
        ));
    }
    let raw = fs::read_to_string(&path).map_err(|e| {
        json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("failed to read projects.toml: {e}") }),
        )
    })?;
    ProjectsConfig::from_toml_str(&raw).map_err(|e| {
        json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("invalid projects.toml: {e}") }),
        )
    })
}

fn trim_non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn artifact_image_response(image: LoadedArtifactImage) -> Response {
    let mut resp = (StatusCode::OK, Bytes::from(image.bytes)).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(image.content_type),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, max-age=3600"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; sandbox"),
    );
    resp
}

fn json_no_store<T: Serialize>(status: StatusCode, payload: &T) -> Response {
    let mut resp = (status, Json(payload)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn state_dir_unconfigured_response() -> Response {
    json_no_store(
        StatusCode::SERVICE_UNAVAILABLE,
        &json!({ "error": "state_dir not configured on Operator console" }),
    )
}

fn schedules_unconfigured_response() -> Response {
    json_no_store(
        StatusCode::SERVICE_UNAVAILABLE,
        &json!({ "error": "Temporal schedule client not configured on Operator console" }),
    )
}

fn ledger_err_response(err: LedgerError) -> Response {
    tracing::error!(error = %err, "operator console ledger query failed");
    json_no_store(
        StatusCode::INTERNAL_SERVER_ERROR,
        &json!({ "error": "runs-ledger query error" }),
    )
}

fn archive_err_response(err: ArchiveInspectError) -> Response {
    let status = match &err {
        ArchiveInspectError::InvalidRunUlid(_) => StatusCode::BAD_REQUEST,
        ArchiveInspectError::NotFound(_) => StatusCode::NOT_FOUND,
        ArchiveInspectError::ExceedsMaxSize { .. } => StatusCode::PAYLOAD_TOO_LARGE,
        ArchiveInspectError::Io(_) | ArchiveInspectError::Json { .. } => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    json_no_store(status, &json!({ "error": err.to_string() }))
}

fn pr_inspect_err_response(err: PrInspectError) -> Response {
    let status = match &err {
        PrInspectError::InvalidArtifactFilename(_) | PrInspectError::InvalidRunUlid(_) => {
            StatusCode::BAD_REQUEST
        }
        PrInspectError::ArtifactNotFound(_) => StatusCode::NOT_FOUND,
        PrInspectError::ArtifactTooLarge { .. } => StatusCode::PAYLOAD_TOO_LARGE,
        PrInspectError::UnsupportedImageFormat { .. } => StatusCode::UNSUPPORTED_MEDIA_TYPE,
        PrInspectError::GitHub(GitHubError::Api { status: 404, .. }) => StatusCode::NOT_FOUND,
        PrInspectError::GitHub(GitHubError::Api { status: 413, .. }) => {
            StatusCode::PAYLOAD_TOO_LARGE
        }
        PrInspectError::GitHub(GitHubError::Api { status: 503, .. })
        | PrInspectError::GitHub(GitHubError::RateLimited { .. }) => {
            StatusCode::SERVICE_UNAVAILABLE
        }
        PrInspectError::GitHub(_) => StatusCode::BAD_GATEWAY,
        PrInspectError::GitMirror(_) | PrInspectError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_no_store(status, &json!({ "error": err.to_string() }))
}

fn schedule_err_response(err: ScheduleCliError) -> Response {
    let status = match &err {
        ScheduleCliError::NotFound(_) => StatusCode::NOT_FOUND,
        ScheduleCliError::PolicyRefused(_) | ScheduleCliError::AmbiguousTarget { .. } => {
            StatusCode::CONFLICT
        }
        ScheduleCliError::TemporalRpc { .. } | ScheduleCliError::TemporalConnect(_) => {
            StatusCode::BAD_GATEWAY
        }
        ScheduleCliError::Config(_)
        | ScheduleCliError::StateDir(_)
        | ScheduleCliError::Serialize(_)
        | ScheduleCliError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_no_store(status, &json!({ "error": err.to_string() }))
}

/// Fallback [`PrInspectionGitHubSource`] used when `pr_github` is unconfigured so local
/// `BareMirrorStore` `_tsf-artifacts/pr-<n>` images still succeed while remote fallbacks return `503`.
struct UnavailablePrGitHubSource;

impl PrInspectionGitHubSource for UnavailablePrGitHubSource {
    fn get_pull_request<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, ReviewPullRequestDetail> {
        Box::pin(async { Err(github_unconfigured_err()) })
    }

    fn list_check_runs_for_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _git_ref: &'a str,
    ) -> BoxGitHubFuture<'a, Vec<PrCheckRunSummary>> {
        Box::pin(async { Err(github_unconfigured_err()) })
    }

    fn list_pull_request_reviews<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrReviewSummary>> {
        Box::pin(async { Err(github_unconfigured_err()) })
    }

    fn list_pull_request_review_comments<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrReviewCommentSummary>> {
        Box::pin(async { Err(github_unconfigured_err()) })
    }

    fn list_pull_request_files<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _pr_number: u64,
    ) -> BoxGitHubFuture<'a, Vec<PrDiffFileEntry>> {
        Box::pin(async { Err(github_unconfigured_err()) })
    }

    fn fetch_repo_file_bytes_at_ref<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _path: &'a str,
        _git_ref: &'a str,
    ) -> BoxGitHubFuture<'a, Option<Vec<u8>>> {
        Box::pin(async { Err(github_unconfigured_err()) })
    }
}

fn github_unconfigured_err() -> GitHubError {
    GitHubError::Api {
        status: 503,
        message: "GitHub PR inspection client not configured on Operator console".to_string(),
    }
}
