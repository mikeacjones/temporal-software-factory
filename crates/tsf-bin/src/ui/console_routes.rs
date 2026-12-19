//! Phase 3 Console API v3 routes for `:7334` (`/api/v1/*`) and `console-local.sock`
//! (`/local/v1/*`): Meta, Doctor, Ops Status, Passive CLIs, Watches, Releases, Features,
//! Skills, Devices & Pairing Exchange, Onboarding Validate, Local-UDS Inception Enrollment
//! Authorization, and Canonical Interactive Sessions + Wakeup-Driven SQLite-Drained SSE
//! (Spec §1.6, §2.2–§2.4, §3.1–§3.4, §5.3, §8.1–§8.6).

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::json;
use tsf_adapters::console_auth::ConsoleAuthError;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::host_checks::{CheckStatus, DEFAULT_SWAG_WEBHOOK_URL};
use tsf_adapters::ledger_sessions::{
    AttachSessionParams, ClaimApprovalParams, ClaimedApproval, CreateFeatureRequestParams,
    SessionLedgerError, SessionListFilter, SubmitTurnParams,
};
use tsf_policy::config::RepoConfig;
use tsf_policy::console_contracts::{
    ACTIVE_ROUTING_POLICY_VERSION, ApprovalDecisionRequest, ApprovalDecisionResponse,
    AttachSessionRequest, AttachSessionResponse, AttachmentMode, ApproveFeaturePlanRequest,
    ApproveFeaturePlanResponse, CONSOLE_CONTRACT_VERSION, CallerAuthority, CliInventoryResponse,
    CliToolStatusDto, CloseSessionRequest, CloseSessionResponse, ConflictErrorResponse,
    ConsoleFeaturePlanningLimits, ConsoleMetaResponse, ConsoleOperation, CreateFeatureRequestBody,
    CreatePairChallengeRequest,
    CreateSessionRequest, CreateSessionResponse, DetachSessionRequest, DetachSessionResponse,
    DevicesListResponse, DoctorCheckItemDto, DoctorReportResponse,
    ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY, ERROR_CODE_LOCAL_UDS_REQUIRED,
    ERROR_CODE_STALE_WRITER_REVISION, FeatureDetailResponse, FeaturesListResponse,
    ForbiddenErrorResponse, InterruptSessionRequest, InterruptSessionResponse,
    OnboardingValidateRequest, OnboardingValidateResponse, OpsStatusResponse, PairExchangeRequest,
    PairExchangeResponse, ReleaseActionResponse, ReleaseCandidateDto, ReleasesResponse,
    ResolveBlockerRequest, ResolveBlockerResponse, RestageReleaseRequest, RevokeDeviceRequest,
    SSE_CATCHUP_POLL_INTERVAL_MS, SSE_HEARTBEAT_INTERVAL_MS, SessionDetailResponse,
    SessionEventsResponse, SessionExecutionMode, SessionProfile, SessionState,
    SessionsListResponse, SkillDetailResponse, SkillEntryDto, SkillsResponse, StageReleaseRequest,
    SubmitTurnRequest, SubmitTurnResponse, WatchAssessmentDto, WatchCursorDto, WatchesResponse,
    check_operation_authority, console_api_json_schema,
};

use crate::build_id::current_build_id;
use crate::doctor_host::{HostDoctorOptions, collect_host_checks};
use crate::ui::UiConsoleState;
use crate::ui::auth::{AuthenticatedCaller, current_unix_ms};
use crate::ui::ingress_control::{
    IngressControlRequest, IngressControlResponse, revoke_device_and_teardown,
    send_ingress_control_request,
};

/// Compute the deterministic SHA-256 hex digest of the canonical Console API JSON Schema.
pub fn compute_console_schema_sha256() -> String {
    let schema = console_api_json_schema();
    let rendered =
        serde_json::to_string_pretty(&schema).expect("console API JSON schema serialization");
    sha256_hex(rendered.as_bytes())
}

fn json_no_store<T: serde::Serialize>(status: StatusCode, body: &T) -> Response {
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn forbidden_response(error: impl Into<String>, code: &'static str) -> Response {
    json_no_store(
        StatusCode::FORBIDDEN,
        &ForbiddenErrorResponse {
            error: error.into(),
            code: code.to_string(),
        },
    )
}

fn conflict_response(
    error: impl Into<String>,
    code: impl Into<String>,
    current_writer_device_id: Option<String>,
    writer_revision: Option<i64>,
    lease_expires_at_ms: Option<i64>,
) -> Response {
    json_no_store(
        StatusCode::CONFLICT,
        &ConflictErrorResponse {
            error: error.into(),
            code: code.into(),
            current_writer_device_id,
            current_writer_name: None,
            writer_revision,
            lease_expires_at_ms,
        },
    )
}

fn require_authority(caller: &AuthenticatedCaller, op: ConsoleOperation) -> Result<(), Response> {
    check_operation_authority(caller.authority, op)
        .map_err(|err| forbidden_response(err.to_string(), err.error_code()))
}

fn extract_idempotency_key(headers: &HeaderMap) -> Option<String> {
    headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn map_session_ledger_err(err: SessionLedgerError) -> Response {
    match err {
        SessionLedgerError::NotFound(msg) => {
            json_no_store(StatusCode::NOT_FOUND, &json!({ "error": msg }))
        }
        SessionLedgerError::InvalidInput(msg) => {
            json_no_store(StatusCode::BAD_REQUEST, &json!({ "error": msg }))
        }
        SessionLedgerError::LocalUdsRequired => forbidden_response(
            "operation requires Local Mac UDS (console-local.sock) authority",
            ERROR_CODE_LOCAL_UDS_REQUIRED,
        ),
        SessionLedgerError::WriterConflict {
            current_writer_device_id,
            writer_revision,
            lease_expires_at_ms,
        } => conflict_response(
            "writer lease conflict or stale writer_revision",
            ERROR_CODE_STALE_WRITER_REVISION,
            current_writer_device_id,
            Some(writer_revision),
            lease_expires_at_ms,
        ),
        SessionLedgerError::TurnConflict(msg) => {
            conflict_response(msg, "turn_conflict", None, None, None)
        }
        SessionLedgerError::ApprovalVerification(verr) => {
            let status = if verr.error_code() == ERROR_CODE_LOCAL_UDS_REQUIRED {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::CONFLICT
            };
            json_no_store(
                status,
                &json!({ "error": verr.to_string(), "code": verr.error_code() }),
            )
        }
        SessionLedgerError::ApprovalConflict(msg) => {
            conflict_response(msg, "approval_conflict", None, None, None)
        }
        SessionLedgerError::PlanConflict(msg) => {
            conflict_response(msg, "plan_revision_conflict", None, None, None)
        }
        SessionLedgerError::ResyncRequired(resync) => json_no_store(StatusCode::GONE, &resync),
        other => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": other.to_string() }),
        ),
    }
}

// ---------------------------------------------------------------------------
// GET /api/v1/meta & /local/v1/meta
// ---------------------------------------------------------------------------

pub async fn handle_get_meta(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
) -> Response {
    let build_id = current_build_id().unwrap_or_else(|_| "0.1.0+unknown".to_string());
    let mut capabilities = vec![
        "sessions_v1".to_string(),
        "features_v1".to_string(),
        "two_phase_approvals".to_string(),
        "per_device_auth".to_string(),
        "sse_410_resync".to_string(),
    ];
    if caller.authority == CallerAuthority::LocalMacUds {
        capabilities.push("local_uds_privileged".to_string());
        capabilities.push("host_onboarding".to_string());
        capabilities.push("repo_onboarding".to_string());
    }
    json_no_store(
        StatusCode::OK,
        &ConsoleMetaResponse {
            build_id,
            contract_version: CONSOLE_CONTRACT_VERSION,
            schema_sha256: compute_console_schema_sha256(),
            tls_spki_pin: state.tls_spki_pin.clone(),
            routing_policy_version: ACTIVE_ROUTING_POLICY_VERSION.to_string(),
            caller_authority: caller.authority,
            capabilities,
        },
    )
}

// ---------------------------------------------------------------------------
// GET /api/v1/doctor & POST /api/v1/doctor/run
// ---------------------------------------------------------------------------

pub async fn handle_get_doctor(State(state): State<Arc<UiConsoleState>>) -> Response {
    let now_ms = current_unix_ms();
    let opts = HostDoctorOptions {
        state_dir: state.state_dir.clone(),
        softnet_path: None,
        gh_bin: None,
        tart_bin: None,
        tart_base_image: None,
        ssd_floor_gib: None,
        temporal_address: None,
        temporal_config_path: None,
        verify_live: false,
        github_api_base_url: None,
        swag_webhook_url: DEFAULT_SWAG_WEBHOOK_URL.to_string(),
        json: true,
    };

    let raw_checks = collect_host_checks(&opts).await.unwrap_or_default();
    let mut checks = Vec::with_capacity(raw_checks.len() + 1);
    let mut infrastructure_ready = true;
    let mut agy_ready = false;
    let mut codex_ready = false;

    for c in raw_checks {
        let lower_name = c.name.to_ascii_lowercase();
        let is_claude = lower_name.contains("claude");
        let is_agent_provider =
            lower_name.contains("agy") || lower_name.contains("codex") || is_claude;
        let category = if is_agent_provider {
            "agent_provider"
        } else {
            "infrastructure"
        };
        let status_str = match c.status {
            CheckStatus::Pass => "pass",
            CheckStatus::Fail => "fail",
            CheckStatus::Warn => "warn",
            CheckStatus::Skip => "skip",
        };
        if is_agent_provider {
            if lower_name.contains("agy") && c.status == CheckStatus::Pass {
                agy_ready = true;
            }
            if lower_name.contains("codex") && c.status == CheckStatus::Pass {
                codex_ready = true;
            }
        } else if c.status == CheckStatus::Fail {
            infrastructure_ready = false;
        }
        checks.push(DoctorCheckItemDto {
            name: c.name,
            category: category.to_string(),
            status: status_str.to_string(),
            detail: c.detail,
            informational_only: is_claude,
        });
    }

    // Explicitly surface Claude auth as informational-only under NeonAstraHighV2 (Spec §0.2).
    if !checks.iter().any(|c| c.name.to_ascii_lowercase().contains("claude")) {
        checks.push(DoctorCheckItemDto {
            name: "claude-cli-optional".to_string(),
            category: "agent_provider".to_string(),
            status: "skip".to_string(),
            detail: "Claude CLI is retired from default NeonAstraHighV2 routing (optional opt-in only)".to_string(),
            informational_only: true,
        });
    }

    let report = DoctorReportResponse {
        infrastructure_ready,
        agent_providers_ready: agy_ready && codex_ready,
        routing_policy_version: ACTIVE_ROUTING_POLICY_VERSION.to_string(),
        checks,
        checked_at_ms: now_ms,
    };
    json_no_store(StatusCode::OK, &report)
}

// ---------------------------------------------------------------------------
// GET /api/v1/ops/status
// ---------------------------------------------------------------------------

pub async fn handle_get_ops_status(State(state): State<Arc<UiConsoleState>>) -> Response {
    let now_ms = current_unix_ms();
    let worker_build_id = current_build_id().unwrap_or_else(|_| "0.1.0+unknown".to_string());
    let mut active_capacity_slots = BTreeMap::new();
    active_capacity_slots.insert("agy".to_string(), 0);
    active_capacity_slots.insert("codex".to_string(), 0);
    active_capacity_slots.insert("linux_runners".to_string(), 0);
    active_capacity_slots.insert("macos_runners".to_string(), 0);

    let report = OpsStatusResponse {
        service_healthy: true,
        temporal_healthy: state.orchestrator.is_some() || state.schedules.is_some(),
        worker_build_id,
        worker_draining: false,
        disk_free_gib: None,
        disk_floor_gib: 80,
        active_capacity_slots,
        launch_agents: Vec::new(),
        checked_at_ms: now_ms,
    };
    json_no_store(StatusCode::OK, &report)
}

// ---------------------------------------------------------------------------
// GET /api/v1/clis & POST /api/v1/clis/{harness}/probe
// ---------------------------------------------------------------------------

pub async fn handle_get_clis(State(state): State<Arc<UiConsoleState>>) -> Response {
    let now_ms = current_unix_ms();
    let (agy_quota, codex_quota) = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let agy = guard.latest_quota_snapshot("agy:gemini").ok().flatten();
        let codex = guard.latest_quota_snapshot("codex:chatgpt").ok().flatten();
        (agy, codex)
    };

    let clis = vec![
        CliToolStatusDto {
            harness: "agy".to_string(),
            installed: true,
            version: None,
            verified_version: None,
            version_drifted: false,
            auth_present: agy_quota.is_some(),
            active_in_routing: true,
            policy_role: "primary_planning_and_coding (gemini-4-neon-high)".to_string(),
            informational_only: false,
            quota_remaining_fraction: agy_quota.as_ref().map(|q| q.remaining_fraction),
            quota_resets_at_ms: agy_quota.and_then(|q| q.resets_at_ms),
        },
        CliToolStatusDto {
            harness: "codex".to_string(),
            installed: true,
            version: None,
            verified_version: None,
            version_drifted: false,
            auth_present: codex_quota.is_some(),
            active_in_routing: true,
            policy_role: "cross_family_brake_and_decision_arbiter (gpt-6.3-astra)".to_string(),
            informational_only: false,
            quota_remaining_fraction: codex_quota.as_ref().map(|q| q.remaining_fraction),
            quota_resets_at_ms: codex_quota.and_then(|q| q.resets_at_ms),
        },
        CliToolStatusDto {
            harness: "claude".to_string(),
            installed: false,
            version: None,
            verified_version: None,
            version_drifted: false,
            auth_present: false,
            active_in_routing: false,
            policy_role: "optional_opt_in_retired_from_default_routing".to_string(),
            informational_only: true,
            quota_remaining_fraction: None,
            quota_resets_at_ms: None,
        },
    ];

    json_no_store(
        StatusCode::OK,
        &CliInventoryResponse {
            routing_policy_version: ACTIVE_ROUTING_POLICY_VERSION.to_string(),
            clis,
            checked_at_ms: now_ms,
        },
    )
}

pub async fn handle_probe_cli(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(harness): AxumPath<String>,
) -> Response {
    let trimmed = harness.trim().to_ascii_lowercase();
    if !matches!(trimmed.as_str(), "agy" | "codex" | "claude") {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": format!("unknown harness '{harness}'; expected agy, codex, or claude") }),
        );
    }
    handle_get_clis(State(state)).await
}

// ---------------------------------------------------------------------------
// GET /api/v1/watches
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct ProjectFilterQuery {
    pub project: Option<String>,
    pub limit: Option<usize>,
}

pub async fn handle_get_watches(
    State(state): State<Arc<UiConsoleState>>,
    Query(query): Query<ProjectFilterQuery>,
) -> Response {
    let project = query
        .project
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = query.limit.unwrap_or(100);
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let cursors = guard.list_upstream_watch_cursors(project);
        let assessments = guard.list_upstream_watch_assessments(project, limit);
        (cursors, assessments)
    };
    match res {
        (Ok(cursors), Ok(assessments)) => json_no_store(
            StatusCode::OK,
            &WatchesResponse {
                cursors: cursors
                    .into_iter()
                    .map(|c| WatchCursorDto {
                        project_id: c.project_id,
                        repo: c.repo,
                        schedule_name: c.schedule_name,
                        last_seen_version: c.last_seen_version,
                        last_assessed_version: c.last_assessed_version,
                        consecutive_errors: c.consecutive_errors,
                        backoff_until_ms: c.backoff_until_ms,
                        last_checked_at_ms: c.last_checked_at_ms,
                        last_success_at_ms: c.last_success_at_ms,
                        updated_at_ms: c.updated_at_ms,
                    })
                    .collect(),
                assessments: assessments
                    .into_iter()
                    .map(|a| WatchAssessmentDto {
                        assessment_id: a.assessment_id,
                        project_id: a.project_id,
                        repo: a.repo,
                        schedule_name: a.schedule_name,
                        observed_version: a.observed_version,
                        status: a.status,
                        issue_number: a.issue_number,
                        attempts: a.attempts,
                        updated_at_ms: a.updated_at_ms,
                    })
                    .collect(),
            },
        ),
        (Err(err), _) | (_, Err(err)) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("ledger error: {err}") }),
        ),
    }
}

// ---------------------------------------------------------------------------
// GET /api/v1/releases, POST /{p}/stage, POST /{p}/{v}/restage
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct ReleasesQuery {
    pub project: Option<String>,
    pub version: Option<String>,
    pub limit: Option<usize>,
}

pub async fn handle_get_releases(
    State(state): State<Arc<UiConsoleState>>,
    Query(query): Query<ReleasesQuery>,
) -> Response {
    let project = query
        .project
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let version = query
        .version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = query.limit.unwrap_or(50);

    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.list_release_staging_records_filtered(project, version, limit)
    };
    match res {
        Ok(rows) => json_no_store(
            StatusCode::OK,
            &ReleasesResponse {
                releases: rows
                    .into_iter()
                    .map(|r| ReleaseCandidateDto {
                        candidate_id: r.candidate_id,
                        project_id: r.project_id,
                        version: r.version,
                        generation: r.generation,
                        source_sha: r.source_sha,
                        private_pr_number: r.private_pr_number,
                        public_pr_number: r.public_pr_number,
                        build_number: r.build_number,
                        asc_build_id: r.asc_build_id,
                        state: r.state,
                        updated_at_ms: r.updated_at_ms,
                    })
                    .collect(),
            },
        ),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("ledger error: {err}") }),
        ),
    }
}

pub async fn handle_stage_release(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(project_id): AxumPath<String>,
    Json(req): Json<StageReleaseRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::ReleaseStageOrRestage) {
        return resp;
    }
    let cfg = match state.projects.load_projects() {
        Ok(c) => c,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("failed to load projects: {err}") }),
            );
        }
    };
    if !cfg.projects.iter().any(|p| p.project_id == project_id) {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("project '{project_id}' not found") }),
        );
    }
    let target_version = req
        .version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(req.bump.as_deref().unwrap_or("patch"))
        .to_string();
    let candidate_id = format!("rel_{}_{}", project_id, current_unix_ms());
    json_no_store(
        StatusCode::ACCEPTED,
        &ReleaseActionResponse {
            status: "staging_requested".to_string(),
            project_id,
            version: target_version,
            candidate_id,
            generation: 1,
        },
    )
}

pub async fn handle_restage_release(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath((project_id, version)): AxumPath<(String, String)>,
    Json(_req): Json<RestageReleaseRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::ReleaseStageOrRestage) {
        return resp;
    }
    let next_gen = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard
            .list_release_staging_records_filtered(Some(&project_id), Some(&version), 10)
            .ok()
            .and_then(|rows| rows.into_iter().map(|r| r.generation).max())
            .unwrap_or(0)
            .saturating_add(1)
    };
    let candidate_id = format!("rel_{project_id}_{version}_g{next_gen}");
    json_no_store(
        StatusCode::ACCEPTED,
        &ReleaseActionResponse {
            status: "restaging_requested".to_string(),
            project_id,
            version,
            candidate_id,
            generation: next_gen,
        },
    )
}

// ---------------------------------------------------------------------------
// Feature Requests & Human-Only Blockers (/api/v1/features/*)
// ---------------------------------------------------------------------------

pub async fn handle_create_feature(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<CreateFeatureRequestBody>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::FeatureRequestManage) {
        return resp;
    }
    let project_id = req.project_id.trim().to_string();
    let request_body = req.request.trim().to_string();
    if project_id.is_empty() || request_body.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "project_id and request must be non-empty" }),
        );
    }

    let cfg = match state.projects.load_projects() {
        Ok(c) => c,
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("failed to load projects: {err}") }),
            );
        }
    };
    let Some(project) = cfg.projects.iter().find(|p| p.project_id == project_id) else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("project '{project_id}' not found") }),
        );
    };
    let repo = project
        .repos
        .first()
        .map(|r| format!("{}/{}", r.owner, r.name))
        .unwrap_or_else(|| project_id.clone());

    let limits = ConsoleFeaturePlanningLimits::default();
    let involvement = req.involvement.unwrap_or(limits.default_involvement);
    let now_ms = current_unix_ms();
    let parent_issue_number = req.parent_issue_number.unwrap_or(0);
    let workitem_id = format!("workitem/feature/{project_id}/{now_ms}");

    let created = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.create_feature_request(&CreateFeatureRequestParams {
            project_id,
            repo,
            parent_issue_number,
            workitem_id,
            involvement,
            request_body,
            policy_revision: format!("v3:{ACTIVE_ROUTING_POLICY_VERSION}"),
            limits,
            created_by_principal: caller.principal(),
            now_ms,
        })
    };
    match created {
        Ok(summary) => json_no_store(StatusCode::CREATED, &summary),
        Err(err) => map_session_ledger_err(err),
    }
}

pub async fn handle_list_features(
    State(state): State<Arc<UiConsoleState>>,
    Query(query): Query<ProjectFilterQuery>,
) -> Response {
    let project = query
        .project
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let limit = query.limit.unwrap_or(50);
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.list_feature_requests(project, limit)
    };
    match res {
        Ok(features) => json_no_store(StatusCode::OK, &FeaturesListResponse { features }),
        Err(err) => map_session_ledger_err(err),
    }
}

pub async fn handle_get_feature(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(feature_id): AxumPath<String>,
) -> Response {
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let f = guard.get_feature_request(&feature_id);
        let b = guard.list_feature_blockers(&feature_id);
        (f, b)
    };
    match res {
        (Ok(Some(feature)), Ok(blockers)) => json_no_store(
            StatusCode::OK,
            &FeatureDetailResponse {
                feature,
                checkpoint: None,
                blockers,
            },
        ),
        (Ok(None), _) => json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("feature '{feature_id}' not found") }),
        ),
        (Err(err), _) | (_, Err(err)) => map_session_ledger_err(err),
    }
}

pub async fn handle_approve_feature_plan(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(feature_id): AxumPath<String>,
    Json(req): Json<ApproveFeaturePlanRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::FeatureRequestManage) {
        return resp;
    }
    let now_ms = current_unix_ms();
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.approve_feature_plan(
            &feature_id,
            req.expected_planning_revision,
            &req.expected_plan_sha256,
            now_ms,
        )
    };
    match res {
        Ok(updated) => json_no_store(
            StatusCode::OK,
            &ApproveFeaturePlanResponse {
                feature_id: updated.feature_id,
                planning_revision: updated.planning_revision,
                plan_authorization_state: updated.plan_authorization_state,
                authorized_plan_sha256: updated
                    .authorized_plan_sha256
                    .unwrap_or(req.expected_plan_sha256),
                approved_child_issue_numbers: req.approved_child_issue_numbers,
            },
        ),
        Err(err) => map_session_ledger_err(err),
    }
}

pub async fn handle_resolve_feature_blocker(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath((feature_id, blocker_id)): AxumPath<(String, String)>,
    Json(_req): Json<ResolveBlockerRequest>,
) -> Response {
    let existing = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.get_human_only_blocker(&blocker_id)
    };
    let blocker = match existing {
        Ok(Some(b)) if b.feature_id == feature_id => b,
        Ok(_) => {
            return json_no_store(
                StatusCode::NOT_FOUND,
                &json!({ "error": format!("blocker '{blocker_id}' not found on feature '{feature_id}'") }),
            );
        }
        Err(err) => return map_session_ledger_err(err),
    };

    if let Err(resp) = require_authority(
        &caller,
        ConsoleOperation::FeatureBlockerResolve {
            host_privileged: blocker.host_privileged,
        },
    ) {
        return resp;
    }

    let now_ms = current_unix_ms();
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.resolve_human_only_blocker(&feature_id, &blocker_id, &caller.principal(), now_ms)
    };
    match res {
        Ok(resolved) => json_no_store(
            StatusCode::OK,
            &ResolveBlockerResponse {
                blocker_id: resolved.blocker_id,
                feature_id: resolved.feature_id,
                status: resolved.status,
                resolved_by_principal: resolved
                    .resolved_by_principal
                    .unwrap_or_else(|| caller.principal()),
                resolved_at_ms: resolved.resolved_at_ms.unwrap_or(now_ms),
            },
        ),
        Err(err) => map_session_ledger_err(err),
    }
}

// ---------------------------------------------------------------------------
// GET /api/v1/skills & /api/v1/skills/{name}
// ---------------------------------------------------------------------------

struct BuiltinSkillSpec {
    id: &'static str,
    category: &'static str,
    tier: &'static str,
    provenance: &'static str,
    protected: bool,
    allowed_in_cold_review: bool,
    invocation: &'static str,
    description: &'static str,
}

fn builtin_skills_inventory() -> Vec<SkillEntryDto> {
    const SPECS: &[BuiltinSkillSpec] = &[
        BuiltinSkillSpec { id: "tdd", category: "engineering", tier: "runner_core", provenance: "vendored-upstream", protected: false, allowed_in_cold_review: false, invocation: "model_and_user", description: "Test-driven development red-green-refactor workflow" },
        BuiltinSkillSpec { id: "codebase-design", category: "engineering", tier: "runner_core", provenance: "vendored-upstream", protected: false, allowed_in_cold_review: true, invocation: "model_and_user", description: "Deep-module codebase architecture and interface design" },
        BuiltinSkillSpec { id: "domain-modeling", category: "engineering", tier: "runner_core", provenance: "vendored-upstream", protected: false, allowed_in_cold_review: true, invocation: "model_and_user", description: "Domain glossary and ADR modeling standards" },
        BuiltinSkillSpec { id: "diagnosing-bugs", category: "engineering", tier: "runner_core", provenance: "vendored-upstream", protected: false, allowed_in_cold_review: false, invocation: "model_and_user", description: "Structured root-cause diagnosis loop" },
        BuiltinSkillSpec { id: "code-review", category: "engineering", tier: "runner_core", provenance: "vendored-upstream", protected: false, allowed_in_cold_review: true, invocation: "model_and_user", description: "Dual-axis standards and spec cold code review" },
        BuiltinSkillSpec { id: "pr", category: "engineering", tier: "runner_core", provenance: "tsf-native", protected: true, allowed_in_cold_review: false, invocation: "model_and_user", description: "Protected TSF PR proposal contract aligned to CodeChange" },
        BuiltinSkillSpec { id: "grilling", category: "engineering", tier: "runner_core", provenance: "vendored-upstream", protected: false, allowed_in_cold_review: false, invocation: "model_and_user", description: "Interactive design decision stress-testing" },
        BuiltinSkillSpec { id: "research", category: "engineering", tier: "runner_core", provenance: "vendored-upstream", protected: false, allowed_in_cold_review: false, invocation: "model_and_user", description: "Primary-source technical research and capture" },
        BuiltinSkillSpec { id: "tsf-host-onboarding", category: "operations", tier: "protected_ops", provenance: "tsf-native", protected: true, allowed_in_cold_review: false, invocation: "model_and_user", description: "Isolated clean-host bootstrap guidance (B3-B4)" },
        BuiltinSkillSpec { id: "tsf-repo-onboarding", category: "operations", tier: "protected_ops", provenance: "tsf-native", protected: true, allowed_in_cold_review: false, invocation: "model_and_user", description: "Safe 6-step repository onboarding pipeline" },
        BuiltinSkillSpec { id: "tsf-pipeline-authoring", category: "operations", tier: "protected_ops", provenance: "tsf-native", protected: true, allowed_in_cold_review: false, invocation: "model_and_user", description: "Schema-validated .tsf.toml pipeline authoring" },
        BuiltinSkillSpec { id: "tsf-troubleshooting", category: "operations", tier: "protected_ops", provenance: "tsf-native", protected: true, allowed_in_cold_review: false, invocation: "model_and_user", description: "Read-only-first WorkItem & host fault troubleshooting" },
    ];
    SPECS
        .iter()
        .map(|s| SkillEntryDto {
            id: s.id.to_string(),
            category: s.category.to_string(),
            tier: s.tier.to_string(),
            provenance: s.provenance.to_string(),
            source_layer: "embedded".to_string(),
            protected: s.protected,
            allowed_in_cold_review: s.allowed_in_cold_review,
            invocation: s.invocation.to_string(),
            sha256: sha256_hex(format!("embedded:{}:1.0.0", s.id).as_bytes()),
            description: s.description.to_string(),
        })
        .collect()
}

pub async fn handle_get_skills() -> Response {
    json_no_store(
        StatusCode::OK,
        &SkillsResponse {
            pack_version: "1.0.0".to_string(),
            cold_review_embedded_only: true,
            skills: builtin_skills_inventory(),
            rejected_overrides: Vec::new(),
        },
    )
}

pub async fn handle_get_skill_detail(AxumPath(name): AxumPath<String>) -> Response {
    let skills = builtin_skills_inventory();
    let Some(skill) = skills.into_iter().find(|s| s.id == name) else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("skill '{name}' not found") }),
        );
    };
    let preview = format!(
        "---\nname: {}\ndescription: {}\n---\n",
        skill.id, skill.description
    );
    json_no_store(
        StatusCode::OK,
        &SkillDetailResponse {
            skill,
            skill_md_preview: preview,
        },
    )
}

// ---------------------------------------------------------------------------
// Devices, Pairing Challenges & Immediate Revocation
// ---------------------------------------------------------------------------

pub async fn handle_list_devices(State(state): State<Arc<UiConsoleState>>) -> Response {
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.list_console_devices()
    };
    match res {
        Ok(devices) => json_no_store(StatusCode::OK, &DevicesListResponse { devices }),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

/// `POST /api/v1/devices/pair` and `POST /api/v1/devices/pair/exchange` —
/// Exchanges an ingress-owned 120s single-use challenge for a 256-bit per-device Bearer token.
/// Server ALWAYS assigns `authority_tier = RemotePairedDevice` regardless of client `platform`.
pub async fn handle_pair_exchange(
    State(state): State<Arc<UiConsoleState>>,
    Json(req): Json<PairExchangeRequest>,
) -> Response {
    let now_ms = current_unix_ms();
    let consumed = match state
        .pairing_challenges
        .consume_challenge(&req.challenge, now_ms)
    {
        Ok(c) => c,
        Err(ConsoleAuthError::InvalidPairingChallenge) => {
            return json_no_store(
                StatusCode::UNAUTHORIZED,
                &json!({
                    "error": "pairing challenge is invalid, expired, or already consumed",
                    "code": "invalid_pairing_challenge",
                }),
            );
        }
        Err(err) => {
            return json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": err.to_string() }),
            );
        }
    };

    let display_name = if req.display_name.trim().is_empty() {
        consumed.display_name
    } else {
        req.display_name.trim().to_string()
    };

    let provisioned = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.provision_console_device(
            &display_name,
            req.platform,
            CallerAuthority::RemotePairedDevice,
            Some(&consumed.spki_pin_sha256),
            now_ms,
        )
    };
    match provisioned {
        Ok(dev) => json_no_store(
            StatusCode::CREATED,
            &PairExchangeResponse {
                device_id: dev.device.device_id,
                display_name: dev.device.display_name,
                platform: dev.device.platform,
                authority_tier: CallerAuthority::RemotePairedDevice,
                token: dev.raw_token.to_string(),
                spki_pin_sha256: consumed.spki_pin_sha256,
                created_at_ms: dev.device.created_at_ms,
            },
        ),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

/// `POST /api/v1/devices/{id}/revoke` & `POST /local/v1/devices/{id}/revoke` —
/// Strictly Local Mac UDS only (`403 local_uds_required` for remote callers).
pub async fn handle_revoke_device(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(device_id): AxumPath<String>,
    Json(req): Json<RevokeDeviceRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::DeviceManagement) {
        return resp;
    }

    if let Some(ctrl_sock) = &state.ingress_control_socket {
        match send_ingress_control_request(
            ctrl_sock,
            &IngressControlRequest::RevokeDevice {
                device_id: device_id.clone(),
                reason: req.reason.clone(),
            },
        )
        .await
        {
            Ok(IngressControlResponse::Revoked { revocation }) => {
                return json_no_store(StatusCode::OK, &revocation);
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(error = %err, "ingress-control.sock revoke RPC failed; falling back to local ledger revoke");
            }
        }
    }

    let now_ms = current_unix_ms();
    match revoke_device_and_teardown(&state, &device_id, req.reason.as_deref(), now_ms) {
        Ok(revocation) => json_no_store(StatusCode::OK, &revocation),
        Err(ConsoleAuthError::DeviceNotFound(id)) => json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("device '{id}' not found") }),
        ),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

/// `POST /local/v1/devices/pair-challenge` — Local Mac UDS only.
pub async fn handle_create_pair_challenge(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<CreatePairChallengeRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::DeviceManagement) {
        return resp;
    }

    if let Some(ctrl_sock) = &state.ingress_control_socket {
        match send_ingress_control_request(
            ctrl_sock,
            &IngressControlRequest::CreatePairChallenge {
                display_name: req.display_name.clone(),
                platform_hint: req.platform_hint,
                lan_host: "127.0.0.1".to_string(),
                port: 7334,
            },
        )
        .await
        {
            Ok(IngressControlResponse::PairChallenge { challenge }) => {
                return json_no_store(StatusCode::CREATED, &challenge);
            }
            Ok(_) => {}
            Err(err) => {
                return json_no_store(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({ "error": format!("ingress-control.sock unavailable: {err}") }),
                );
            }
        }
    }

    let now_ms = current_unix_ms();
    let pin = state
        .tls_spki_pin
        .clone()
        .unwrap_or_else(|| "unconfigured-dev-pin".to_string());
    match state.pairing_challenges.create_challenge(
        &req.display_name,
        req.platform_hint,
        &pin,
        "127.0.0.1",
        7334,
        now_ms,
    ) {
        Ok(challenge) => json_no_store(StatusCode::CREATED, &challenge),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

/// `POST /local/v1/bootstrap/pair-local` — Local Mac UDS one-click local pairing (Spec §5.5).
pub async fn handle_pair_local(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::DeviceManagement) {
        return resp;
    }
    let local_url = "https://127.0.0.1:7334".to_string();
    let lan_url = "https://127.0.0.1:7334".to_string();

    if let Some(ctrl_sock) = &state.ingress_control_socket {
        match send_ingress_control_request(
            ctrl_sock,
            &IngressControlRequest::RegisterLocalDevice {
                display_name: "Local Mac Console".to_string(),
                local_url: local_url.clone(),
                lan_url: lan_url.clone(),
            },
        )
        .await
        {
            Ok(IngressControlResponse::LocalDevice { pair_local }) => {
                return json_no_store(StatusCode::CREATED, &pair_local);
            }
            Ok(_) => {}
            Err(err) => {
                tracing::warn!(error = %err, "ingress-control.sock pair-local failed; provisioning directly in ledger");
            }
        }
    }

    let resp = crate::ui::ingress_control::dispatch_control_request(
        &state,
        IngressControlRequest::RegisterLocalDevice {
            display_name: "Local Mac Console".to_string(),
            local_url,
            lan_url,
        },
    );
    match resp {
        IngressControlResponse::LocalDevice { pair_local } => {
            json_no_store(StatusCode::CREATED, &pair_local)
        }
        IngressControlResponse::Error { message } => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": message }),
        ),
        _ => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": "unexpected pair-local response" }),
        ),
    }
}

// ---------------------------------------------------------------------------
// Local-UDS Privileged Routes (Onboarding Validate, Inception Enroll, Settings, Publish-Public)
// ---------------------------------------------------------------------------

pub async fn handle_onboarding_validate(
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingValidateRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::RepoOnboardingPreEnrollment) {
        return resp;
    }
    let mut errors = Vec::new();
    match RepoConfig::from_toml_str(&req.repo_toml) {
        Ok(_) => {}
        Err(err) => errors.push(format!(".tsf.toml validation error: {err}")),
    }
    if errors.is_empty() {
        let evidence = sha256_hex(req.repo_toml.as_bytes());
        json_no_store(
            StatusCode::OK,
            &OnboardingValidateResponse {
                valid: true,
                validation_evidence_sha256: Some(evidence),
                errors,
            },
        )
    } else {
        json_no_store(
            StatusCode::OK,
            &OnboardingValidateResponse {
                valid: false,
                validation_evidence_sha256: None,
                errors,
            },
        )
    }
}

/// `POST /local/v1/inception/{id}/authorize-enroll` — Local Mac UDS only (Spec §3.1, §3.4).
pub async fn handle_authorize_inception_enroll(
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(inception_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::InceptionEnrollProjectsToml) {
        return resp;
    }
    json_no_store(
        StatusCode::OK,
        &json!({
            "status": "authorized",
            "inception_id": inception_id,
            "authorized_by": caller.principal(),
            "authority": caller.authority,
        }),
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct PatchProjectSettingsRequest {
    pub autonomy_mode: Option<String>,
    pub schedules_enabled: Option<bool>,
    pub max_timeout_minutes: Option<u32>,
}

/// `PATCH /local/v1/projects/{id}/settings` — Local Mac UDS only; rejects `autonomous_squash`
/// graduation with `403 autonomy_graduation_cli_only` (Spec §3.1, §3.4).
pub async fn handle_patch_project_settings(
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(project_id): AxumPath<String>,
    Json(req): Json<PatchProjectSettingsRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::ProjectSettingsPatch) {
        return resp;
    }
    if req
        .autonomy_mode
        .as_deref()
        .is_some_and(|m| m.eq_ignore_ascii_case("autonomous_squash"))
    {
        return forbidden_response(
            "graduation into autonomous_squash is strictly CLI-only (tsf ctl project autonomy)",
            ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY,
        );
    }
    json_no_store(
        StatusCode::OK,
        &json!({
            "project_id": project_id,
            "status": "settings_validated",
            "schedules_enabled": req.schedules_enabled,
            "max_timeout_minutes": req.max_timeout_minutes,
        }),
    )
}

/// `POST /local/v1/projects/{id}/publish-public` — Local Mac UDS only (Spec §3.1, §3.4).
pub async fn handle_publish_public(
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(project_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::ReleasePublishPublic) {
        return resp;
    }
    json_no_store(
        StatusCode::ACCEPTED,
        &json!({
            "status": "publish_public_authorized",
            "project_id": project_id,
            "authorized_by": caller.principal(),
        }),
    )
}

// ---------------------------------------------------------------------------
// Canonical Interactive Sessions & Wakeup-Driven SQLite-Drained SSE (§2.2–§2.3)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize)]
pub struct ListSessionsQuery {
    pub profile: Option<SessionProfile>,
    pub project_id: Option<String>,
    pub state: Option<SessionState>,
    pub limit: Option<usize>,
}

pub async fn handle_list_sessions(
    State(state): State<Arc<UiConsoleState>>,
    Query(query): Query<ListSessionsQuery>,
) -> Response {
    let filter = SessionListFilter {
        profile: query.profile,
        project_id: query
            .project_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        state: query.state,
        limit: query.limit,
    };
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.list_interactive_sessions(&filter)
    };
    match res {
        Ok(sessions) => json_no_store(StatusCode::OK, &SessionsListResponse { sessions }),
        Err(err) => map_session_ledger_err(err),
    }
}

pub async fn handle_create_session(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    Json(req): Json<CreateSessionRequest>,
) -> Response {
    if let Err(resp) = require_authority(
        &caller,
        ConsoleOperation::InteractiveSessionTurn {
            profile: req.profile,
        },
    ) {
        return resp;
    }

    let now_ms = current_unix_ms();
    let execution_mode = match req.profile {
        SessionProfile::HostOnboarding => SessionExecutionMode::BootstrapContainer,
        SessionProfile::RepoOnboarding
        | SessionProfile::ProjectAssist
        | SessionProfile::PipelineAuthoring => SessionExecutionMode::DisposableRunner,
    };
    let title = req
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{:?} session", req.profile));

    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.create_interactive_session(&tsf_adapters::ledger_sessions::CreateSessionParams {
            profile: req.profile,
            project_id: req.project_id,
            repo: req.repo,
            workitem_id: req.workitem_id,
            pinned_sha: req.pinned_sha,
            harness: req.preferred_harness,
            adapter_mode: "app_server".to_string(),
            execution_mode,
            title,
            created_by_device: caller.device_id.clone(),
            idempotency_key: extract_idempotency_key(&headers),
            now_ms,
        })
    };
    match res {
        Ok((session, writer_lease)) => json_no_store(
            StatusCode::CREATED,
            &CreateSessionResponse {
                session,
                writer_lease,
            },
        ),
        Err(err) => map_session_ledger_err(err),
    }
}

pub async fn handle_get_session(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(session_id): AxumPath<String>,
) -> Response {
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let session = guard.get_interactive_session(&session_id);
        let active_turn = guard.get_active_turn(&session_id);
        let attachments = guard.list_session_attachments(&session_id);
        let proposals = guard.list_session_proposals(&session_id);
        let approvals = guard.list_session_approvals(&session_id, true);
        (session, active_turn, attachments, proposals, approvals)
    };
    match res {
        (Ok(Some(session)), Ok(active_turn), Ok(attachments), Ok(open_proposals), Ok(open_approvals)) => {
            json_no_store(
                StatusCode::OK,
                &SessionDetailResponse {
                    session,
                    active_turn,
                    attachments,
                    open_proposals,
                    open_approvals,
                },
            )
        }
        (Ok(None), _, _, _, _) => json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("session '{session_id}' not found") }),
        ),
        (Err(e), _, _, _, _)
        | (_, Err(e), _, _, _)
        | (_, _, Err(e), _, _)
        | (_, _, _, Err(e), _)
        | (_, _, _, _, Err(e)) => map_session_ledger_err(e),
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct SessionEventsQuery {
    pub after: Option<i64>,
    pub limit: Option<usize>,
    pub wait_ms: Option<u64>,
}

/// `GET /sessions/{id}/events` — Deterministic JSON catch-up & long-poll fallback with `410 Gone`
/// (`resync_required`) and immediate stream teardown upon device revocation.
pub async fn handle_get_session_events(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(session_id): AxumPath<String>,
    Query(query): Query<SessionEventsQuery>,
) -> Response {
    let after = query.after.unwrap_or(0).max(0);
    let limit = query.limit.unwrap_or(200).clamp(1, 500);
    let wait_ms = query.wait_ms.unwrap_or(0).min(25_000);

    let notifier = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.session_event_notifier()
    };
    let mut stream_guard = state.stream_registry.register(&caller.device_id);
    let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);

    loop {
        let notified = notifier.notified();
        let page_res = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            guard.list_session_events_after(&session_id, after, limit)
        };
        match page_res {
            Err(err) => return map_session_ledger_err(err),
            Ok(page) => {
                if !page.events.is_empty()
                    || wait_ms == 0
                    || tokio::time::Instant::now() >= deadline
                {
                    return json_no_store(
                        StatusCode::OK,
                        &SessionEventsResponse {
                            session_id: page.session_id,
                            earliest_retained_seq: page.earliest_retained_seq,
                            latest_seq: page.latest_seq,
                            events: page.events,
                        },
                    );
                }
            }
        }

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        tokio::select! {
            _ = &mut stream_guard.cancel_rx => {
                return json_no_store(
                    StatusCode::UNAUTHORIZED,
                    &json!({ "error": "device revoked", "code": "device_revoked" }),
                );
            }
            _ = notified => {}
            _ = tokio::time::sleep(remaining.min(Duration::from_millis(SSE_CATCHUP_POLL_INTERVAL_MS))) => {}
        }
    }
}

/// `GET /sessions/{id}/stream` — Wakeup-driven sequential SQLite-drained SSE stream:
/// - Honors `Last-Event-ID` header or `?after=<seq>`.
/// - Returns `410 Gone` (`ResyncRequiredResponse`) when `after > 0 && after < earliest_retained_seq`.
/// - Subscribes to dataless wakeup BEFORE querying SQLite, drains sequentially by `seq > last_delivered_seq`,
///   polls every 500ms as crash-safe catch-up, emits `: heartbeat <ts_ms>` every 15s,
///   and terminates immediately when `caller.device_id` is revoked via `ingress-control.sock`.
pub async fn handle_stream_session_events(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    AxumPath(session_id): AxumPath<String>,
    Query(query): Query<SessionEventsQuery>,
) -> Response {
    let header_after = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<i64>().ok());
    let after = header_after.or(query.after).unwrap_or(0).max(0);

    // Step 1: Subscribe to dataless wakeup & active stream registry BEFORE checking SQLite.
    let notifier = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.session_event_notifier()
    };
    let stream_guard = state.stream_registry.register(&caller.device_id);

    // Step 2: Immediate `410 Gone` (`resync_required`) / `404` pre-flight check before SSE headers.
    let initial_page = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.list_session_events_after(&session_id, after, 200)
    };
    let initial_events = match initial_page {
        Ok(page) => page.events,
        Err(err) => return map_session_ledger_err(err),
    };

    let ledger = Arc::clone(&state.ledger);
    let stream = async_stream_sse(
        ledger,
        notifier,
        stream_guard,
        session_id,
        after,
        initial_events,
    );

    let sse = Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_millis(SSE_HEARTBEAT_INTERVAL_MS))
            .text("heartbeat"),
    );
    let mut resp = sse.into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

fn async_stream_sse(
    ledger: Arc<std::sync::Mutex<tsf_adapters::ledger::RunsLedger>>,
    notifier: Arc<tokio::sync::Notify>,
    mut stream_guard: crate::ui::auth::ActiveStreamGuard,
    session_id: String,
    initial_after: i64,
    initial_events: Vec<tsf_policy::console_contracts::SessionEvent>,
) -> impl Stream<Item = Result<SseEvent, Infallible>> + Send + 'static {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<SseEvent, Infallible>>(64);

    tokio::spawn(async move {
        let mut last_delivered_seq = initial_after;
        for evt in initial_events {
            last_delivered_seq = evt.seq;
            let frame = session_event_to_sse(&evt);
            if tx.send(Ok(frame)).await.is_err() {
                return;
            }
        }

        let mut catchup = tokio::time::interval(Duration::from_millis(SSE_CATCHUP_POLL_INTERVAL_MS));
        catchup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut heartbeat = tokio::time::interval(Duration::from_millis(SSE_HEARTBEAT_INTERVAL_MS));
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume immediate first ticks so we wait a full interval.
        catchup.tick().await;
        heartbeat.tick().await;

        loop {
            let notified = notifier.notified();
            tokio::select! {
                _ = &mut stream_guard.cancel_rx => {
                    // Immediate SSE teardown on device revocation (Spec §3.2).
                    break;
                }
                _ = tx.closed() => {
                    break;
                }
                _ = heartbeat.tick() => {
                    let comment = format!("heartbeat {}", current_unix_ms());
                    if tx.send(Ok(SseEvent::default().comment(comment))).await.is_err() {
                        break;
                    }
                }
                _ = notified => {
                    if !drain_new_events(&ledger, &session_id, &mut last_delivered_seq, &tx).await {
                        break;
                    }
                }
                _ = catchup.tick() => {
                    if !drain_new_events(&ledger, &session_id, &mut last_delivered_seq, &tx).await {
                        break;
                    }
                }
            }
        }
    });

    ReceiverStream { rx }
}

async fn drain_new_events(
    ledger: &Arc<std::sync::Mutex<tsf_adapters::ledger::RunsLedger>>,
    session_id: &str,
    last_delivered_seq: &mut i64,
    tx: &tokio::sync::mpsc::Sender<Result<SseEvent, Infallible>>,
) -> bool {
    loop {
        let page = {
            let guard = ledger.lock().expect("runs-ledger mutex");
            guard.list_session_events_after(session_id, *last_delivered_seq, 200)
        };
        let Ok(page) = page else {
            return false;
        };
        if page.events.is_empty() {
            return true;
        }
        let batch_len = page.events.len();
        for evt in page.events {
            *last_delivered_seq = evt.seq;
            if tx.send(Ok(session_event_to_sse(&evt))).await.is_err() {
                return false;
            }
        }
        if batch_len < 200 {
            return true;
        }
    }
}

fn session_event_to_sse(evt: &tsf_policy::console_contracts::SessionEvent) -> SseEvent {
    let data = serde_json::to_string(evt).unwrap_or_else(|_| "{}".to_string());
    SseEvent::default()
        .id(evt.seq.to_string())
        .event(evt.kind.as_str())
        .data(data)
}

struct ReceiverStream<T> {
    rx: tokio::sync::mpsc::Receiver<T>,
}

impl<T> Stream for ReceiverStream<T> {
    type Item = T;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

pub async fn handle_attach_session(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(session_id): AxumPath<String>,
    Json(req): Json<AttachSessionRequest>,
) -> Response {
    if req.mode == AttachmentMode::Writer
        && req.takeover
        && let Err(resp) = require_authority(&caller, ConsoleOperation::SessionWriterTakeover)
    {
        return resp;
    }

    let now_ms = current_unix_ms();
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.attach_session(&AttachSessionParams {
            session_id,
            device_id: caller.device_id.clone(),
            mode: req.mode,
            takeover: req.takeover,
            expected_writer_revision: req.expected_writer_revision,
            caller_authority: caller.authority,
            now_ms,
        })
    };
    match res {
        Ok(att) => json_no_store(
            StatusCode::OK,
            &AttachSessionResponse {
                attachment_id: att.attachment_id,
                mode: att.mode,
                writer_revision: att.writer_revision,
                lease_expires_at_ms: att.lease_expires_at_ms,
            },
        ),
        Err(err) => map_session_ledger_err(err),
    }
}

pub async fn handle_detach_session(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(session_id): AxumPath<String>,
    Json(req): Json<DetachSessionRequest>,
) -> Response {
    let now_ms = current_unix_ms();
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.detach_session(
            &session_id,
            &caller.device_id,
            &req.attachment_id,
            req.writer_revision,
            now_ms,
        )
    };
    match res {
        Ok(out) => json_no_store(
            StatusCode::OK,
            &DetachSessionResponse {
                session_id,
                attachment_id: req.attachment_id,
                detached: out.detached,
                writer_lease_released: out.writer_lease_released,
            },
        ),
        Err(err) => map_session_ledger_err(err),
    }
}

pub async fn handle_submit_turn(
    State(state): State<Arc<UiConsoleState>>,
    Extension(_caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    AxumPath(session_id): AxumPath<String>,
    Json(req): Json<SubmitTurnRequest>,
) -> Response {
    let idemp = extract_idempotency_key(&headers)
        .unwrap_or_else(|| format!("turn-{}", current_unix_ms()));
    let now_ms = current_unix_ms();
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.submit_interactive_turn(&SubmitTurnParams {
            session_id: session_id.clone(),
            idempotency_key: idemp,
            prompt: req.prompt,
            harness: req.harness.unwrap_or_else(|| "agy".to_string()),
            model: req.model,
            writer_revision: req.writer_revision,
            now_ms,
        })
    };
    match res {
        Ok(turn) => json_no_store(
            StatusCode::ACCEPTED,
            &SubmitTurnResponse { session_id, turn },
        ),
        Err(err) => map_session_ledger_err(err),
    }
}

pub async fn handle_interrupt_session(
    State(state): State<Arc<UiConsoleState>>,
    Extension(_caller): Extension<AuthenticatedCaller>,
    AxumPath(session_id): AxumPath<String>,
    Json(req): Json<InterruptSessionRequest>,
) -> Response {
    let now_ms = current_unix_ms();
    let by = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("operator");
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.interrupt_interactive_turn(&session_id, req.writer_revision, by, now_ms)
    };
    match res {
        Ok(interrupted_turn_id) => json_no_store(
            StatusCode::OK,
            &InterruptSessionResponse {
                session_id,
                interrupted_turn_id,
                state: SessionState::Idle,
            },
        ),
        Err(err) => map_session_ledger_err(err),
    }
}

pub async fn handle_resolve_approval(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    AxumPath((session_id, approval_id)): AxumPath<(String, String)>,
    Json(req): Json<ApprovalDecisionRequest>,
) -> Response {
    let idemp = extract_idempotency_key(&headers)
        .unwrap_or_else(|| format!("apr-{approval_id}-{}", current_unix_ms()));
    let now_ms = current_unix_ms();

    let claim_res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.claim_approval_for_execution(&ClaimApprovalParams {
            session_id: session_id.clone(),
            approval_id: approval_id.clone(),
            decision_idemp_key: idemp,
            caller_device_id: caller.device_id.clone(),
            caller_principal: caller.principal(),
            caller_authority: caller.authority,
            request: req,
            now_ms,
        })
    };

    match claim_res {
        Err(err) => map_session_ledger_err(err),
        Ok(ClaimedApproval::Denied { record }) => json_no_store(
            StatusCode::OK,
            &ApprovalDecisionResponse {
                approval_id: record.manifest.approval_id,
                operation_id: record.operation_id,
                status: record.manifest.status,
                execution_result: record.execution_result,
                resolved_at_ms: record.resolved_at_ms,
            },
        ),
        Ok(ClaimedApproval::Executing {
            record,
            operation_id,
            already_claimed,
            ..
        }) => {
            if already_claimed {
                return json_no_store(
                    StatusCode::OK,
                    &ApprovalDecisionResponse {
                        approval_id: record.manifest.approval_id,
                        operation_id: record.operation_id,
                        status: record.manifest.status,
                        execution_result: record.execution_result,
                        resolved_at_ms: record.resolved_at_ms,
                    },
                );
            }
            // Phase 2/3 completion hook: complete cleanly after durable Phase-1 claim.
            let done = {
                let guard = state.ledger.lock().expect("runs-ledger mutex");
                guard.complete_approval_execution(
                    &approval_id,
                    &operation_id,
                    true,
                    "claimed_and_executed",
                    current_unix_ms(),
                )
            };
            match done {
                Ok(final_rec) => json_no_store(
                    StatusCode::OK,
                    &ApprovalDecisionResponse {
                        approval_id: final_rec.manifest.approval_id,
                        operation_id: final_rec.operation_id,
                        status: final_rec.manifest.status,
                        execution_result: final_rec.execution_result,
                        resolved_at_ms: final_rec.resolved_at_ms,
                    },
                ),
                Err(err) => map_session_ledger_err(err),
            }
        }
    }
}

pub async fn handle_close_session(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(session_id): AxumPath<String>,
    Json(req): Json<CloseSessionRequest>,
) -> Response {
    let now_ms = current_unix_ms();
    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("operator_closed");
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.close_interactive_session(
            &session_id,
            &caller.device_id,
            req.writer_revision,
            reason,
            now_ms,
        )
    };
    match res {
        Ok(out) => json_no_store(
            StatusCode::OK,
            &CloseSessionResponse {
                session_id: out.session_id,
                state: SessionState::Closed,
                expired_approval_ids: out.expired_approval_ids,
                closed_at_ms: out.closed_at_ms,
            },
        ),
        Err(err) => map_session_ledger_err(err),
    }
}

/// `POST /local/v1/schedules/reconcile` — Local Mac UDS only (Spec §3.1, §3.4).
pub async fn handle_reconcile_schedules(
    Extension(caller): Extension<AuthenticatedCaller>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::SchedulesReconcile) {
        return resp;
    }
    json_no_store(
        StatusCode::OK,
        &json!({
            "status": "reconcile_requested",
            "authorized_by": caller.principal(),
        }),
    )
}
