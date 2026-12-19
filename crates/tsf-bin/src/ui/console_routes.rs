//! Phase 3 Console API v3 routes for `:7334` (`/api/v1/*`) and `console-local.sock`
//! (`/local/v1/*`): Meta, Doctor, Ops Status, Passive CLIs, Watches, Releases, Features,
//! Skills, Devices & Pairing Exchange, Onboarding Validate, Local-UDS Inception Enrollment
//! Authorization, and Canonical Interactive Sessions + Wakeup-Driven SQLite-Drained SSE
//! (Spec §1.6, §2.2–§2.4, §3.1–§3.4, §5.3, §8.1–§8.6).

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::oneshot;
use tsf_adapters::console_auth::ConsoleAuthError;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::github_inception::{RegistryFlockGuard, write_projects_toml_unlocked};
use tsf_adapters::host_checks::{CheckStatus, DEFAULT_SWAG_WEBHOOK_URL};
use tsf_adapters::ledger_sessions::{
    AttachSessionParams, ClaimApprovalParams, ClaimedApproval, CreateFeatureRequestParams,
    SessionLedgerError, SessionListFilter, SubmitTurnParams,
};
use tsf_adapters::skills_pack::{embedded_skills_pack, load_override_skills_from_dir};
use tsf_policy::config::{
    AutonomyMode, ProjectEntry, ProjectsConfig, RepoConfig, ScheduledTicketPolicy,
};
use tsf_policy::console_contracts::{
    ACTIVE_ROUTING_POLICY_VERSION, ApprovalDecisionRequest, ApprovalDecisionResponse,
    ApprovalManifest, ApproveFeaturePlanRequest, ApproveFeaturePlanResponse,
    AttachSessionRequest, AttachSessionResponse, AttachmentMode, CONSOLE_CONTRACT_VERSION,
    CallerAuthority, CliInventoryResponse, CliToolStatusDto, CloseSessionRequest,
    CloseSessionResponse, ConflictErrorResponse, ConsoleFeatureInvolvement,
    ConsoleFeaturePlanningLimits, ConsoleMetaResponse, ConsoleOperation, CreateFeatureRequestBody,
    CreatePairChallengeRequest, CreateSessionRequest, CreateSessionResponse, DetachSessionRequest,
    DetachSessionResponse, DevicesListResponse, DoctorCheckItemDto, DoctorReportResponse,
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
use tsf_policy::feature::{
    DEFAULT_MAX_DECISION_ROUNDS, FeatureInvolvement, FeaturePlanningLimits,
    VerificationRequirement,
};
use tsf_policy::skills::{
    SkillBundle, SkillSourceLayer, SkillTier, validate_skill_bundle, validate_skill_frontmatter,
};

use crate::build_id::current_build_id;
use crate::ctl_release::{ReleaseCliError, ReleaseRestageArgs, ReleaseStageArgs};
use crate::doctor_host::{HostDoctorOptions, collect_host_checks};
use crate::ui::UiConsoleState;
use crate::ui::auth::{AuthenticatedCaller, current_unix_ms};
use crate::ui::cli::{is_loopback_host, resolve_reachable_console_lan_host_and_port};
use crate::ui::ingress_control::{
    IngressControlRequest, IngressControlResponse, dispatch_control_request,
    revoke_device_and_teardown, send_ingress_control_request,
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
        SessionLedgerError::BlockerVerificationFailed(msg) => {
            conflict_response(msg, "blocker_verification_failed", None, None, None)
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

    let mut checks = Vec::new();
    let mut infrastructure_ready = true;
    let mut agy_ready = false;
    let mut codex_ready = false;

    match collect_host_checks(&opts).await {
        Ok(raw_checks) => {
            if raw_checks.is_empty() {
                infrastructure_ready = false;
                checks.push(DoctorCheckItemDto {
                    name: "host-checks-empty".to_string(),
                    category: "infrastructure".to_string(),
                    status: "fail".to_string(),
                    detail: "host doctor returned no infrastructure checks".to_string(),
                    informational_only: false,
                });
            }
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
        }
        Err(err) => {
            infrastructure_ready = false;
            checks.push(DoctorCheckItemDto {
                name: "host-checks-collection".to_string(),
                category: "infrastructure".to_string(),
                status: "fail".to_string(),
                detail: format!("failed to collect host doctor checks: {err}"),
                informational_only: false,
            });
        }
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

fn map_release_cli_error(err: ReleaseCliError) -> Response {
    match err {
        ReleaseCliError::InvalidArgument(msg) => {
            json_no_store(StatusCode::BAD_REQUEST, &json!({ "error": msg }))
        }
        ReleaseCliError::PolicyRefused(msg) => {
            json_no_store(StatusCode::CONFLICT, &json!({ "error": msg }))
        }
        ReleaseCliError::TemporalConnect(e) => json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": format!("Temporal unavailable: {e}") }),
        ),
        ReleaseCliError::TemporalRpc {
            workflow_id,
            message,
        } => json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": format!("Temporal RPC failed for '{workflow_id}': {message}") }),
        ),
        other => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": other.to_string() }),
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
    let Some(release_client) = &state.release_client else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": "release staging dispatcher is unavailable (no active Temporal client)" }),
        );
    };
    let args = ReleaseStageArgs {
        project: project_id,
        bump: req.bump,
        version: req.version,
        skip_testflight: req.skip_testflight,
        skip_public_pr: req.skip_public_release,
        json: true,
    };
    match release_client.stage_release(args).await {
        Ok(report) => json_no_store(
            StatusCode::ACCEPTED,
            &ReleaseActionResponse {
                status: report.action,
                project_id: report.project_id,
                version: report.version,
                candidate_id: report.workflow_id,
                generation: i64::from(report.generation),
            },
        ),
        Err(err) => map_release_cli_error(err),
    }
}

pub async fn handle_restage_release(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath((project_id, version)): AxumPath<(String, String)>,
    Json(req): Json<RestageReleaseRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::ReleaseStageOrRestage) {
        return resp;
    }
    let Some(release_client) = &state.release_client else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": "release restaging dispatcher is unavailable (no active Temporal client)" }),
        );
    };
    let args = ReleaseRestageArgs {
        project: project_id,
        version,
        skip_testflight: req.skip_testflight,
        skip_public_pr: req.skip_public_release,
        json: true,
    };
    match release_client.restage_release(args).await {
        Ok(report) => json_no_store(
            StatusCode::ACCEPTED,
            &ReleaseActionResponse {
                status: report.action,
                project_id: report.project_id,
                version: report.version,
                candidate_id: report.workflow_id,
                generation: i64::from(report.generation),
            },
        ),
        Err(err) => map_release_cli_error(err),
    }
}

// ---------------------------------------------------------------------------
// Feature Requests & Human-Only Blockers (/api/v1/features/*)
// ---------------------------------------------------------------------------

fn policy_to_console_involvement(inv: FeatureInvolvement) -> ConsoleFeatureInvolvement {
    match inv {
        FeatureInvolvement::HandsOn => ConsoleFeatureInvolvement::HandsOn,
        FeatureInvolvement::Checkpoint => ConsoleFeatureInvolvement::Checkpoint,
        FeatureInvolvement::Autonomous => ConsoleFeatureInvolvement::Autonomous,
    }
}

fn console_to_policy_involvement(inv: ConsoleFeatureInvolvement) -> FeatureInvolvement {
    match inv {
        ConsoleFeatureInvolvement::HandsOn => FeatureInvolvement::HandsOn,
        ConsoleFeatureInvolvement::Checkpoint => FeatureInvolvement::Checkpoint,
        ConsoleFeatureInvolvement::Autonomous => FeatureInvolvement::Autonomous,
    }
}

fn resolve_project_feature_limits(
    project_limits: Option<&FeaturePlanningLimits>,
    requested: Option<ConsoleFeatureInvolvement>,
) -> (ConsoleFeatureInvolvement, ConsoleFeaturePlanningLimits) {
    let mut host = project_limits.cloned().unwrap_or_default();
    host.max_decision_rounds = host.max_decision_rounds.clamp(1, DEFAULT_MAX_DECISION_ROUNDS);
    if host.default_involvement > host.max_involvement {
        host.default_involvement = host.max_involvement;
    }
    let effective = host.effective_involvement(requested.map(console_to_policy_involvement));
    let console_limits = ConsoleFeaturePlanningLimits {
        default_involvement: policy_to_console_involvement(host.default_involvement),
        max_involvement: policy_to_console_involvement(host.max_involvement),
        max_decision_rounds: host.max_decision_rounds,
        max_planning_turns: host.max_planning_turns,
        max_delivery_tickets: host.max_delivery_tickets,
        max_replans: host.max_replans,
    };
    (policy_to_console_involvement(effective), console_limits)
}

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

    let (involvement, limits) =
        resolve_project_feature_limits(project.feature_planning.as_ref(), req.involvement);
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
        let cp = guard.get_pending_feature_checkpoint(&feature_id);
        let b = guard.list_feature_blockers(&feature_id);
        (f, cp, b)
    };
    match res {
        (Ok(Some(feature)), Ok(checkpoint), Ok(blockers)) => json_no_store(
            StatusCode::OK,
            &FeatureDetailResponse {
                feature,
                checkpoint,
                blockers,
            },
        ),
        (Ok(None), _, _) => json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("feature '{feature_id}' not found") }),
        ),
        (Err(err), _, _) | (_, Err(err), _) | (_, _, Err(err)) => map_session_ledger_err(err),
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
            &req.approved_child_issue_numbers,
            now_ms,
        )
    };
    match res {
        Ok((updated, approved_children)) => json_no_store(
            StatusCode::OK,
            &ApproveFeaturePlanResponse {
                feature_id: updated.feature_id,
                planning_revision: updated.planning_revision,
                plan_authorization_state: updated.plan_authorization_state,
                authorized_plan_sha256: updated
                    .authorized_plan_sha256
                    .unwrap_or(req.expected_plan_sha256),
                approved_child_issue_numbers: approved_children,
            },
        ),
        Err(err) => map_session_ledger_err(err),
    }
}

async fn verify_human_only_blocker_requirement(
    state: &UiConsoleState,
    requirement: &VerificationRequirement,
    verification_note: Option<&str>,
) -> Result<String, String> {
    requirement.validate()?;
    match requirement {
        VerificationRequirement::CredentialPresent { account } => {
            let secret = state
                .secret_store
                .read_secret(account)
                .map_err(|err| format!("credential '{account}' unavailable in secret store: {err}"))?;
            if secret.iter().all(|b| b.is_ascii_whitespace()) {
                return Err(format!("credential '{account}' is empty in secret store"));
            }
            Ok(format!("verified credential_present:{account}"))
        }
        VerificationRequirement::DoctorCheckPass { check_name } => {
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
            let checks = collect_host_checks(&opts)
                .await
                .map_err(|err| format!("host doctor check collection failed: {err}"))?;
            let Some(found) = checks
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case(check_name.trim()))
            else {
                return Err(format!(
                    "required doctor check '{check_name}' was not found in host doctor output"
                ));
            };
            if found.status != CheckStatus::Pass {
                return Err(format!(
                    "required doctor check '{check_name}' is not passing (status={:?}: {})",
                    found.status, found.detail
                ));
            }
            Ok(format!("verified doctor_check_pass:{check_name}"))
        }
        VerificationRequirement::OperatorConfirmation { confirmation_key } => {
            let expected = confirmation_key.trim();
            let provided = verification_note.map(str::trim).unwrap_or("");
            if provided.is_empty() || provided != expected {
                return Err(format!(
                    "operator confirmation required: supply verification_note matching '{expected}'"
                ));
            }
            Ok(format!("verified operator_confirmation:{expected}"))
        }
        VerificationRequirement::CommandProbe { probe_id, .. } => match probe_id.trim() {
            "state_dir_exists" => {
                if state.state_dir.as_ref().is_some_and(|d| d.is_dir()) {
                    Ok("verified command_probe:state_dir_exists".into())
                } else {
                    Err("command_probe 'state_dir_exists' failed: state_dir is not present".into())
                }
            }
            "projects_toml_valid" => {
                state
                    .projects
                    .load_projects()
                    .map_err(|e| format!("command_probe 'projects_toml_valid' failed: {e}"))?;
                Ok("verified command_probe:projects_toml_valid".into())
            }
            other => Err(format!(
                "command_probe '{other}' has no registered deterministic verifier"
            )),
        },
    }
}

pub async fn handle_resolve_feature_blocker(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath((feature_id, blocker_id)): AxumPath<(String, String)>,
    Json(req): Json<ResolveBlockerRequest>,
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

    let requirement: VerificationRequirement = match serde_json::from_value(blocker.verification.clone()) {
        Ok(r) => r,
        Err(err) => {
            return conflict_response(
                format!("stored blocker verification requirement is invalid: {err}"),
                "blocker_verification_failed",
                None,
                None,
                None,
            );
        }
    };
    let evidence = match verify_human_only_blocker_requirement(
        &state,
        &requirement,
        req.verification_note.as_deref(),
    )
    .await
    {
        Ok(ev) => ev,
        Err(reason) => {
            return conflict_response(reason, "blocker_verification_failed", None, None, None);
        }
    };

    let now_ms = current_unix_ms();
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.resolve_human_only_blocker(
            &feature_id,
            &blocker_id,
            &caller.principal(),
            &evidence,
            now_ms,
        )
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

struct EffectiveSkillCatalog {
    pack_version: String,
    entries: Vec<(SkillEntryDto, String)>,
    rejected_overrides: Vec<String>,
}

fn load_effective_skills_catalog(state_dir: Option<&Path>) -> EffectiveSkillCatalog {
    let pack = embedded_skills_pack();
    let mut by_id: BTreeMap<String, (SkillBundle, SkillSourceLayer)> = BTreeMap::new();
    for bundle in pack.bundles {
        by_id.insert(bundle.entry.id.clone(), (bundle, SkillSourceLayer::Embedded));
    }

    let mut rejected_overrides = Vec::new();
    if let Some(dir) = state_dir {
        let overrides_dir = dir.join("skills").join("overrides");
        let (host_overrides, warnings) =
            load_override_skills_from_dir(&overrides_dir, SkillSourceLayer::HostOverride);
        for w in warnings {
            rejected_overrides.push(format!("{}: {}", w.skill_id, w.reason));
        }
        for ov in host_overrides {
            if let Err(err) = validate_skill_bundle(&ov, false) {
                rejected_overrides.push(format!("{}: {}", ov.entry.id, err));
                continue;
            }
            if let Some((existing, _)) = by_id.get(&ov.entry.id) {
                if existing.entry.protected {
                    rejected_overrides.push(format!(
                        "{}: cannot override protected embedded skill",
                        ov.entry.id
                    ));
                    continue;
                }
                let mut merged = ov;
                merged.entry.tier = existing.entry.tier;
                merged.entry.allowed_in_cold_review = false;
                by_id.insert(
                    merged.entry.id.clone(),
                    (merged, SkillSourceLayer::HostOverride),
                );
            } else {
                let mut added = ov;
                added.entry.allowed_in_cold_review = false;
                by_id.insert(
                    added.entry.id.clone(),
                    (added, SkillSourceLayer::HostOverride),
                );
            }
        }
    }

    let mut entries = Vec::with_capacity(by_id.len());
    for (_id, (bundle, layer)) in by_id {
        let skill_md = bundle
            .files
            .iter()
            .find(|f| f.rel_path == "SKILL.md")
            .map(|f| String::from_utf8_lossy(&f.contents).into_owned())
            .unwrap_or_default();
        let description = validate_skill_frontmatter(&bundle.entry.id, &skill_md, None)
            .map(|fm| fm.description)
            .unwrap_or_else(|_| {
                skill_md
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty() && *l != "---")
                    .unwrap_or("")
                    .to_string()
            });
        let category = match bundle.entry.tier {
            SkillTier::ProtectedOps => "operations",
            SkillTier::RunnerCore | SkillTier::InteractiveEngineering => "engineering",
        };
        let invocation = if bundle.entry.model_invocable {
            "model_and_user"
        } else {
            "user_only"
        };
        let preview = if skill_md.len() > 8_192 {
            let mut end = 8_192;
            while !skill_md.is_char_boundary(end) {
                end -= 1;
            }
            skill_md[..end].to_string()
        } else {
            skill_md
        };
        let dto = SkillEntryDto {
            id: bundle.entry.id,
            category: category.to_string(),
            tier: bundle.entry.tier.as_str().to_string(),
            provenance: bundle.entry.origin.as_str().to_string(),
            source_layer: layer.as_str().to_string(),
            protected: bundle.entry.protected,
            allowed_in_cold_review: layer == SkillSourceLayer::Embedded
                && bundle.entry.allowed_in_cold_review,
            invocation: invocation.to_string(),
            sha256: bundle.entry.content_sha256,
            description,
        };
        entries.push((dto, preview));
    }

    EffectiveSkillCatalog {
        pack_version: pack.pack_version,
        entries,
        rejected_overrides,
    }
}

pub async fn handle_get_skills(State(state): State<Arc<UiConsoleState>>) -> Response {
    let catalog = load_effective_skills_catalog(state.state_dir.as_deref());
    let skills = catalog.entries.into_iter().map(|(dto, _)| dto).collect();
    json_no_store(
        StatusCode::OK,
        &SkillsResponse {
            pack_version: catalog.pack_version,
            cold_review_embedded_only: true,
            skills,
            rejected_overrides: catalog.rejected_overrides,
        },
    )
}

pub async fn handle_get_skill_detail(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(name): AxumPath<String>,
) -> Response {
    let catalog = load_effective_skills_catalog(state.state_dir.as_deref());
    let Some((skill, skill_md_preview)) = catalog
        .entries
        .into_iter()
        .find(|(dto, _)| dto.id == name)
    else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("skill '{name}' not found") }),
        );
    };
    json_no_store(
        StatusCode::OK,
        &SkillDetailResponse {
            skill,
            skill_md_preview,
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
///
/// When running inside `tsf console helper` (`ingress_control_socket` configured), revocation
/// MUST be acknowledged by live `tsf ingress` over `ingress-control.sock` so active `:7334` SSE
/// streams are torn down before returning `200 OK` (returns `503` if ingress is unreachable —
/// NEVER silently falls back to the helper's local stream registry).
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
        return match send_ingress_control_request(
            ctrl_sock,
            &IngressControlRequest::RevokeDevice {
                device_id: device_id.clone(),
                reason: req.reason.clone(),
            },
        )
        .await
        {
            Ok(IngressControlResponse::Revoked { revocation }) => {
                json_no_store(StatusCode::OK, &revocation)
            }
            Ok(other) => json_no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": format!("unexpected ingress-control.sock revoke response: {other:?}"),
                    "code": "ingress_control_unavailable",
                }),
            ),
            Err(err) => json_no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": format!(
                        "ingress-control.sock unavailable; cannot guarantee live SSE stream teardown: {err}"
                    ),
                    "code": "ingress_control_unavailable",
                }),
            ),
        };
    }

    let now_ms = current_unix_ms();
    match revoke_device_and_teardown(&state, &device_id, req.reason.as_deref(), now_ms).await {
        Ok(revocation) => json_no_store(StatusCode::OK, &revocation),
        Err(ConsoleAuthError::DeviceNotFound(id)) => json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("device '{id}' not found") }),
        ),
        Err(err) => json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": err.to_string() }),
        ),
    }
}

fn resolve_helper_lan_host_and_port(state: &UiConsoleState) -> Option<(String, u16)> {
    if let Some((ref host, port)) = state.lan_host_override
        && !host.trim().is_empty()
        && !is_loopback_host(host)
    {
        return Some((host.trim().to_string(), port));
    }
    resolve_reachable_console_lan_host_and_port(state.state_dir.as_deref())
}

/// `POST /local/v1/devices/pair-challenge` — Local Mac UDS only.
/// Always mints an ingress-owned challenge over `ingress-control.sock` when running in helper mode
/// and populates `lan=` with a real detected/configured reachable LAN IP (never loopback `127.0.0.1`).
pub async fn handle_create_pair_challenge(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<CreatePairChallengeRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::DeviceManagement) {
        return resp;
    }

    let Some((lan_host, port)) = resolve_helper_lan_host_and_port(&state) else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "no reachable LAN/WireGuard IPv4 address detected or configured for pairing URI; configure [ingress].ui_bind or ensure a non-loopback network interface is active",
                "code": "lan_host_unavailable",
            }),
        );
    };

    if let Some(ctrl_sock) = &state.ingress_control_socket {
        return match send_ingress_control_request(
            ctrl_sock,
            &IngressControlRequest::CreatePairChallenge {
                display_name: req.display_name.clone(),
                platform_hint: req.platform_hint,
                lan_host,
                port,
            },
        )
        .await
        {
            Ok(IngressControlResponse::PairChallenge { challenge }) => {
                json_no_store(StatusCode::CREATED, &challenge)
            }
            Ok(other) => json_no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": format!("unexpected ingress-control.sock response: {other:?}"),
                    "code": "ingress_control_unavailable",
                }),
            ),
            Err(err) => json_no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": format!("ingress-control.sock unavailable: {err}"),
                    "code": "ingress_control_unavailable",
                }),
            ),
        };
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
        &lan_host,
        port,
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
    let (lan_host, port) = resolve_helper_lan_host_and_port(&state)
        .unwrap_or_else(|| ("127.0.0.1".to_string(), 7334));
    let formatted_lan = if lan_host.contains(':') && !lan_host.starts_with('[') {
        format!("[{lan_host}]")
    } else {
        lan_host
    };
    let local_url = format!("https://127.0.0.1:{port}");
    let lan_url = format!("https://{formatted_lan}:{port}");

    if let Some(ctrl_sock) = &state.ingress_control_socket {
        return match send_ingress_control_request(
            ctrl_sock,
            &IngressControlRequest::RegisterLocalDevice {
                display_name: "Local Mac Console".to_string(),
                local_url,
                lan_url,
            },
        )
        .await
        {
            Ok(IngressControlResponse::LocalDevice { pair_local }) => {
                json_no_store(StatusCode::CREATED, &pair_local)
            }
            Ok(other) => json_no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": format!("unexpected ingress-control.sock pair-local response: {other:?}"),
                    "code": "ingress_control_unavailable",
                }),
            ),
            Err(err) => json_no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": format!("ingress-control.sock unavailable: {err}"),
                    "code": "ingress_control_unavailable",
                }),
            ),
        };
    }

    let resp = dispatch_control_request(
        &state,
        IngressControlRequest::RegisterLocalDevice {
            display_name: "Local Mac Console".to_string(),
            local_url,
            lan_url,
        },
    )
    .await;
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
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(inception_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::InceptionEnrollProjectsToml) {
        return resp;
    }
    if state.orchestrator.is_none() {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": format!("Temporal orchestrator unavailable to authorize inception '{inception_id}'"),
                "code": "orchestrator_unavailable",
            }),
        );
    }
    json_no_store(
        StatusCode::NOT_IMPLEMENTED,
        &json!({
            "error": format!(
                "direct inception authorize-enroll endpoint for '{inception_id}' is not implemented; use /local/v1/actions/inception/pick or an interactive approval card"
            ),
            "code": "not_implemented",
        }),
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct PatchProjectSettingsRequest {
    pub autonomy_mode: Option<String>,
    pub schedules_enabled: Option<bool>,
    pub max_timeout_minutes: Option<u32>,
    pub max_concurrent_workitems: Option<u32>,
    pub explore_auto_ready: Option<bool>,
    pub max_scheduled_runs_per_day: Option<u32>,
    pub scheduled_ticket_policy: Option<ScheduledTicketPolicy>,
    pub feature_planning: Option<FeaturePlanningLimits>,
    pub expected_registry_revision: Option<String>,
}

fn read_projects_toml_with_rev(state_dir: &Path) -> Result<(ProjectsConfig, String), (StatusCode, String)> {
    let path = state_dir.join("projects.toml");
    let raw = fs::read_to_string(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            (
                StatusCode::NOT_FOUND,
                format!("projects.toml not found in '{}'", state_dir.display()),
            )
        } else {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to read '{}': {e}", path.display()),
            )
        }
    })?;
    let rev = format!("sha256:{}", sha256_hex(raw.as_bytes()));
    let cfg = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("invalid projects.toml: {e}"),
        )
    })?;
    Ok((cfg, rev))
}

fn apply_project_settings_patch(
    state_dir: &Path,
    project_id: &str,
    req: &PatchProjectSettingsRequest,
) -> Result<(ProjectEntry, String), (StatusCode, String)> {
    if let Some(ref mode_str) = req.autonomy_mode {
        if mode_str.eq_ignore_ascii_case("autonomous_squash") {
            return Err((
                StatusCode::FORBIDDEN,
                "graduation into autonomous_squash is strictly CLI-only (tsf ctl project autonomy)"
                    .into(),
            ));
        }
        if !mode_str.eq_ignore_ascii_case("human_merge") {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("unsupported autonomy_mode '{mode_str}'; only 'human_merge' is permitted via Console API"),
            ));
        }
    }
    if let Some(ref fp) = req.feature_planning {
        fp.validate()
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid feature_planning: {e}")))?;
    }

    let lock = RegistryFlockGuard::acquire(state_dir)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let (mut cfg, current_rev) = read_projects_toml_with_rev(state_dir)?;
    if let Some(expected_rev) = req
        .expected_registry_revision
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && expected_rev != current_rev
    {
        return Err((
            StatusCode::CONFLICT,
            format!("projects.toml registry_revision mismatch: expected '{expected_rev}', current '{current_rev}'"),
        ));
    }

    let Some(project) = cfg
        .projects
        .iter_mut()
        .find(|p| p.project_id == project_id)
    else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("project '{project_id}' is not enrolled in projects.toml"),
        ));
    };

    if req.autonomy_mode.is_some() {
        project.autonomy_mode = AutonomyMode::HumanMerge;
    }
    if let Some(v) = req.schedules_enabled {
        project.schedules_enabled = v;
    }
    if let Some(v) = req.max_timeout_minutes {
        project.max_timeout_minutes = v;
    }
    if let Some(v) = req.max_concurrent_workitems {
        project.max_concurrent_workitems = v;
    }
    if let Some(v) = req.explore_auto_ready {
        project.explore_auto_ready = v;
    }
    if let Some(v) = req.max_scheduled_runs_per_day {
        project.max_scheduled_runs_per_day = v;
    }
    if let Some(v) = req.scheduled_ticket_policy {
        project.scheduled_ticket_policy = v;
    }
    if let Some(ref fp) = req.feature_planning {
        project.feature_planning = Some(fp.clone());
    }

    let updated_entry = project.clone();
    cfg.validate()
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid project settings: {e}")))?;
    write_projects_toml_unlocked(state_dir, &cfg, &lock)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let new_raw = fs::read_to_string(state_dir.join("projects.toml"))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let new_rev = format!("sha256:{}", sha256_hex(new_raw.as_bytes()));
    Ok((updated_entry, new_rev))
}

/// `PATCH /local/v1/projects/{id}/settings` — Local Mac UDS only; rejects `autonomous_squash`
/// graduation with `403 autonomy_graduation_cli_only` and atomically persists non-graduation
/// settings under `.projects.toml.lock` (`RegistryFlockGuard`) CAS (Spec §3.1, §3.4).
pub async fn handle_patch_project_settings(
    State(state): State<Arc<UiConsoleState>>,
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
    let Some(state_dir) = state.state_dir.clone() else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": "host state_dir is not configured; cannot persist projects.toml settings" }),
        );
    };

    let project_id_owned = project_id.trim().to_string();
    let res = tokio::task::spawn_blocking(move || {
        apply_project_settings_patch(&state_dir, &project_id_owned, &req)
    })
    .await;

    match res {
        Ok(Ok((updated, registry_revision))) => {
            state
                .ledger
                .lock()
                .expect("runs-ledger mutex")
                .notify_ui_state_changed();
            json_no_store(
                StatusCode::OK,
                &json!({
                    "project_id": updated.project_id,
                    "status": "updated",
                    "registry_revision": registry_revision,
                    "schedules_enabled": updated.schedules_enabled,
                    "max_timeout_minutes": updated.max_timeout_minutes,
                    "project": updated,
                }),
            )
        }
        Ok(Err((status, msg))) => json_no_store(status, &json!({ "error": msg })),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("project settings task failed: {err}") }),
        ),
    }
}

/// `POST /local/v1/projects/{id}/publish-public` — Local Mac UDS only (Spec §3.1, §3.4).
pub async fn handle_publish_public(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(project_id): AxumPath<String>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::ReleasePublishPublic) {
        return resp;
    }
    if state.release_client.is_none() {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": format!("release dispatcher unavailable for publish-public on '{project_id}'"),
                "code": "release_dispatcher_unavailable",
            }),
        );
    }
    json_no_store(
        StatusCode::NOT_IMPLEMENTED,
        &json!({
            "error": format!(
                "direct publish-public endpoint for '{project_id}' is not yet wired to a post-tag publisher"
            ),
            "code": "not_implemented",
        }),
    )
}

// ---------------------------------------------------------------------------
// ApprovalOperationExecutor (Spec §1.6: real execution keyed by operation_id)
// ---------------------------------------------------------------------------

/// Context supplied to [`ApprovalOperationExecutor`] after durable Phase-1 claim (`approved_executing`).
pub struct ApprovalExecutionContext<'a> {
    pub operation_id: &'a str,
    pub manifest: &'a ApprovalManifest,
    pub canonical_payload: &'a str,
    pub caller: &'a AuthenticatedCaller,
    pub state: &'a UiConsoleState,
}

/// Outcome of attempting to execute a durably claimed approval operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalExecutionOutcome {
    Executed { summary: String },
    Failed { reason: String },
    Unsupported { operation: String },
}

/// Explicit approval execution dispatcher keyed by `operation_id` and `manifest.operation`.
pub trait ApprovalOperationExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        ctx: ApprovalExecutionContext<'a>,
    ) -> Pin<Box<dyn Future<Output = ApprovalExecutionOutcome> + Send + 'a>>;
}

/// Default production approval executor supporting real host-side `projects.toml` CAS mutations
/// and returning [`ApprovalExecutionOutcome::Unsupported`] (`501 Not Implemented`) for operations
/// whose executor is not wired yet rather than fabricating `executed`.
#[derive(Debug, Default)]
pub struct DefaultApprovalOperationExecutor;

impl ApprovalOperationExecutor for DefaultApprovalOperationExecutor {
    fn execute<'a>(
        &'a self,
        ctx: ApprovalExecutionContext<'a>,
    ) -> Pin<Box<dyn Future<Output = ApprovalExecutionOutcome> + Send + 'a>> {
        Box::pin(async move {
            match ctx.manifest.operation.as_str() {
                "projects.settings.patch" | "project.settings.patch" => {
                    let Some(state_dir) = ctx.state.state_dir.clone() else {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: host state_dir not configured",
                                ctx.operation_id
                            ),
                        };
                    };
                    #[derive(Deserialize)]
                    struct ApprovedSettingsPayload {
                        project_id: String,
                        #[serde(flatten)]
                        patch: PatchProjectSettingsRequest,
                    }
                    let mut parsed: ApprovedSettingsPayload =
                        match serde_json::from_str(ctx.canonical_payload) {
                            Ok(p) => p,
                            Err(err) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: invalid projects.settings.patch payload: {err}",
                                        ctx.operation_id
                                    ),
                                };
                            }
                        };
                    if parsed.patch.expected_registry_revision.is_none() {
                        parsed.patch.expected_registry_revision =
                            ctx.manifest.registry_revision.clone();
                    }
                    let op_id = ctx.operation_id.to_string();
                    let run = tokio::task::spawn_blocking(move || {
                        apply_project_settings_patch(&state_dir, &parsed.project_id, &parsed.patch)
                    })
                    .await;
                    match run {
                        Ok(Ok((updated, new_rev))) => ApprovalExecutionOutcome::Executed {
                            summary: format!(
                                "op={op_id} updated projects.toml for '{}' ({new_rev})",
                                updated.project_id
                            ),
                        },
                        Ok(Err((_status, reason))) => ApprovalExecutionOutcome::Failed {
                            reason: format!("op={op_id}: {reason}"),
                        },
                        Err(err) => ApprovalExecutionOutcome::Failed {
                            reason: format!("op={op_id}: executor task failed: {err}"),
                        },
                    }
                }
                "onboarding.enroll" | "projects.enroll" => {
                    let Some(state_dir) = ctx.state.state_dir.clone() else {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: host state_dir not configured",
                                ctx.operation_id
                            ),
                        };
                    };
                    let entry: ProjectEntry = match serde_json::from_str(ctx.canonical_payload) {
                        Ok(e) => e,
                        Err(err) => {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: invalid onboarding.enroll ProjectEntry payload: {err}",
                                    ctx.operation_id
                                ),
                            };
                        }
                    };
                    if entry.autonomy_mode == AutonomyMode::AutonomousSquash {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: graduation into autonomous_squash is CLI-only",
                                ctx.operation_id
                            ),
                        };
                    }
                    let expected_rev = ctx.manifest.registry_revision.clone();
                    let op_id = ctx.operation_id.to_string();
                    let run = tokio::task::spawn_blocking(move || -> Result<String, String> {
                        let lock = RegistryFlockGuard::acquire(&state_dir)?;
                        let projects_path = state_dir.join("projects.toml");
                        let (mut cfg, current_rev) = if projects_path.exists() {
                            read_projects_toml_with_rev(&state_dir).map_err(|(_, m)| m)?
                        } else {
                            (
                                ProjectsConfig {
                                    version: 1,
                                    projects: Vec::new(),
                                },
                                format!("sha256:{}", sha256_hex(b"")),
                            )
                        };
                        if let Some(exp) = expected_rev
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            && exp != current_rev
                        {
                            return Err(format!(
                                "projects.toml registry_revision mismatch: expected '{exp}', current '{current_rev}'"
                            ));
                        }
                        if cfg
                            .projects
                            .iter()
                            .any(|p| p.project_id == entry.project_id)
                        {
                            return Err(format!(
                                "project '{}' is already enrolled in projects.toml",
                                entry.project_id
                            ));
                        }
                        let enrolled_id = entry.project_id.clone();
                        cfg.projects.push(entry);
                        cfg.validate().map_err(|e| format!("invalid projects.toml: {e}"))?;
                        write_projects_toml_unlocked(&state_dir, &cfg, &lock)?;
                        let new_raw = fs::read_to_string(&projects_path)
                            .map_err(|e| format!("read back projects.toml: {e}"))?;
                        let new_rev = format!("sha256:{}", sha256_hex(new_raw.as_bytes()));
                        Ok(format!(
                            "op={op_id} enrolled '{enrolled_id}' into projects.toml ({new_rev})"
                        ))
                    })
                    .await;
                    match run {
                        Ok(Ok(summary)) => ApprovalExecutionOutcome::Executed { summary },
                        Ok(Err(reason)) => ApprovalExecutionOutcome::Failed {
                            reason: format!("op={}: {reason}", ctx.operation_id),
                        },
                        Err(err) => ApprovalExecutionOutcome::Failed {
                            reason: format!("op={}: executor task failed: {err}", ctx.operation_id),
                        },
                    }
                }
                other => ApprovalExecutionOutcome::Unsupported {
                    operation: other.to_string(),
                },
            }
        })
    }
}

// ---------------------------------------------------------------------------
// Canonical Interactive Sessions & Wakeup-Driven SQLite-Drained SSE (§2.2–§2.3)
// ---------------------------------------------------------------------------

fn require_session_profile_access(
    state: &UiConsoleState,
    caller: &AuthenticatedCaller,
    session_id: &str,
) -> Result<tsf_policy::console_contracts::SessionSummaryDto, Response> {
    let loaded = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.get_interactive_session(session_id)
    };
    let session = match loaded {
        Ok(Some(s)) => s,
        Ok(None) => {
            return Err(json_no_store(
                StatusCode::NOT_FOUND,
                &json!({ "error": format!("session '{session_id}' not found") }),
            ));
        }
        Err(err) => return Err(map_session_ledger_err(err)),
    };
    require_authority(
        caller,
        ConsoleOperation::InteractiveSessionTurn {
            profile: session.profile,
        },
    )?;
    Ok(session)
}

#[derive(Debug, Default, Deserialize)]
pub struct ListSessionsQuery {
    pub profile: Option<SessionProfile>,
    pub project_id: Option<String>,
    pub state: Option<SessionState>,
    pub limit: Option<usize>,
}

pub async fn handle_list_sessions(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Query(query): Query<ListSessionsQuery>,
) -> Response {
    if let Some(profile) = query.profile
        && let Err(resp) = require_authority(
            &caller,
            ConsoleOperation::InteractiveSessionTurn { profile },
        )
    {
        return resp;
    }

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
        exclude_local_only_profiles: caller.authority == CallerAuthority::RemotePairedDevice,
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
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(session_id): AxumPath<String>,
) -> Response {
    let session = match require_session_profile_access(&state, &caller, &session_id) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let active_turn = guard.get_active_turn(&session_id);
        let attachments = guard.list_session_attachments(&session_id);
        let proposals = guard.list_session_proposals(&session_id);
        let approvals = guard.list_session_approvals(&session_id, true);
        (active_turn, attachments, proposals, approvals)
    };
    match res {
        (Ok(active_turn), Ok(attachments), Ok(open_proposals), Ok(open_approvals)) => {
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
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
            map_session_ledger_err(e)
        }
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
    if let Err(resp) = require_session_profile_access(&state, &caller, &session_id) {
        return resp;
    }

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
            biased;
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
/// - Enforces local-only profile access (`403 local_uds_required` for remote callers).
/// - Returns `410 Gone` (`ResyncRequiredResponse`) when `after > 0 && after < earliest_retained_seq`.
/// - Subscribes to dataless wakeup BEFORE querying SQLite, drains sequentially by `seq > last_delivered_seq`,
///   polls every 500ms as crash-safe catch-up, emits `: heartbeat <ts_ms>` every 15s,
///   makes EVERY `tx.send` cancellation-aware, and confirms teardown completion upon revocation.
pub async fn handle_stream_session_events(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    AxumPath(session_id): AxumPath<String>,
    Query(query): Query<SessionEventsQuery>,
) -> Response {
    if let Err(resp) = require_session_profile_access(&state, &caller, &session_id) {
        return resp;
    }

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

async fn send_sse_cancellable(
    tx: &tokio::sync::mpsc::Sender<Result<SseEvent, Infallible>>,
    frame: SseEvent,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> bool {
    tokio::select! {
        biased;
        _ = cancel_rx => false,
        res = tx.send(Ok(frame)) => res.is_ok(),
    }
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
    let revoked_flag = Arc::clone(&stream_guard.revoked);

    tokio::spawn(async move {
        let mut last_delivered_seq = initial_after;
        for evt in initial_events {
            last_delivered_seq = evt.seq;
            let frame = session_event_to_sse(&evt);
            if !send_sse_cancellable(&tx, frame, &mut stream_guard.cancel_rx).await {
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
                biased;
                _ = &mut stream_guard.cancel_rx => {
                    // Immediate SSE teardown on device revocation (Spec §3.2).
                    break;
                }
                _ = tx.closed() => {
                    break;
                }
                _ = heartbeat.tick() => {
                    let comment = format!("heartbeat {}", current_unix_ms());
                    if !send_sse_cancellable(
                        &tx,
                        SseEvent::default().comment(comment),
                        &mut stream_guard.cancel_rx,
                    )
                    .await
                    {
                        break;
                    }
                }
                _ = notified => {
                    if !drain_new_events(
                        &ledger,
                        &session_id,
                        &mut last_delivered_seq,
                        &tx,
                        &mut stream_guard.cancel_rx,
                    )
                    .await
                    {
                        break;
                    }
                }
                _ = catchup.tick() => {
                    if !drain_new_events(
                        &ledger,
                        &session_id,
                        &mut last_delivered_seq,
                        &tx,
                        &mut stream_guard.cancel_rx,
                    )
                    .await
                    {
                        break;
                    }
                }
            }
        }
        // Explicitly drop `tx` before `stream_guard` so the stream closes BEFORE `done_tx` signals!
        drop(tx);
        drop(stream_guard);
    });

    ReceiverStream {
        rx,
        revoked: revoked_flag,
    }
}

async fn drain_new_events(
    ledger: &Arc<std::sync::Mutex<tsf_adapters::ledger::RunsLedger>>,
    session_id: &str,
    last_delivered_seq: &mut i64,
    tx: &tokio::sync::mpsc::Sender<Result<SseEvent, Infallible>>,
    cancel_rx: &mut oneshot::Receiver<()>,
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
            if !send_sse_cancellable(tx, session_event_to_sse(&evt), cancel_rx).await {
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
    revoked: Arc<AtomicBool>,
}

impl<T> Stream for ReceiverStream<T> {
    type Item = T;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        if self.revoked.load(Ordering::Acquire) {
            return std::task::Poll::Ready(None);
        }
        self.rx.poll_recv(cx)
    }
}

pub async fn handle_attach_session(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(session_id): AxumPath<String>,
    Json(req): Json<AttachSessionRequest>,
) -> Response {
    if let Err(resp) = require_session_profile_access(&state, &caller, &session_id) {
        return resp;
    }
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
    if let Err(resp) = require_session_profile_access(&state, &caller, &session_id) {
        return resp;
    }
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
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    AxumPath(session_id): AxumPath<String>,
    Json(req): Json<SubmitTurnRequest>,
) -> Response {
    if let Err(resp) = require_session_profile_access(&state, &caller, &session_id) {
        return resp;
    }
    let idemp = extract_idempotency_key(&headers)
        .unwrap_or_else(|| format!("turn-{}", current_unix_ms()));
    let now_ms = current_unix_ms();
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.submit_interactive_turn(&SubmitTurnParams {
            session_id: session_id.clone(),
            caller_device_id: caller.device_id.clone(),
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
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(session_id): AxumPath<String>,
    Json(req): Json<InterruptSessionRequest>,
) -> Response {
    if let Err(resp) = require_session_profile_access(&state, &caller, &session_id) {
        return resp;
    }
    let now_ms = current_unix_ms();
    let by = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("operator");
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.interrupt_interactive_turn(
            &session_id,
            &caller.device_id,
            req.writer_revision,
            by,
            now_ms,
        )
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
    if let Err(resp) = require_session_profile_access(&state, &caller, &session_id) {
        return resp;
    }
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
            canonical_payload,
            already_claimed,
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

            // Phase 2: Dispatch real execution keyed by `operation_id` and `manifest.operation`.
            let outcome = state
                .approval_executor
                .execute(ApprovalExecutionContext {
                    operation_id: &operation_id,
                    manifest: &record.manifest,
                    canonical_payload: &canonical_payload,
                    caller: &caller,
                    state: &state,
                })
                .await;

            // Phase 3: Finalize `approved_executing -> executed | failed` truthfully.
            let (succeeded, result_text, http_status) = match outcome {
                ApprovalExecutionOutcome::Executed { summary } => {
                    (true, summary, StatusCode::OK)
                }
                ApprovalExecutionOutcome::Failed { reason } => {
                    (false, reason, StatusCode::CONFLICT)
                }
                ApprovalExecutionOutcome::Unsupported { operation } => (
                    false,
                    format!(
                        "approval operation '{operation}' has no wired executor (refusing to fabricate executed)"
                    ),
                    StatusCode::NOT_IMPLEMENTED,
                ),
            };
            let done = {
                let guard = state.ledger.lock().expect("runs-ledger mutex");
                guard.complete_approval_execution(
                    &approval_id,
                    &operation_id,
                    succeeded,
                    &result_text,
                    current_unix_ms(),
                )
            };
            match done {
                Ok(final_rec) => json_no_store(
                    http_status,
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
    if let Err(resp) = require_session_profile_access(&state, &caller, &session_id) {
        return resp;
    }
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

#[derive(Debug, Default, Deserialize)]
pub struct ReconcileSchedulesRequest {
    pub project_id: Option<String>,
}

/// `POST /local/v1/schedules/reconcile` — Local Mac UDS only (Spec §3.1, §3.4).
/// Dispatches real Temporal schedule reconciliation via `UiScheduleReconciler` (`503` if unconfigured).
pub async fn handle_reconcile_schedules(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    body: Option<Json<ReconcileSchedulesRequest>>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::SchedulesReconcile) {
        return resp;
    }
    let Some(reconciler) = &state.schedule_reconciler else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "Temporal schedule reconciler is unavailable",
                "code": "schedule_reconciler_unavailable",
            }),
        );
    };
    let project_filter = body
        .and_then(|Json(r)| r.project_id)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    match reconciler.reconcile_schedules(project_filter).await {
        Ok(report) => json_no_store(
            StatusCode::OK,
            &json!({
                "status": "reconciled",
                "authorized_by": caller.principal(),
                "report": report,
            }),
        ),
        Err(err) => json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": format!("schedule reconciliation failed: {err}") }),
        ),
    }
}
