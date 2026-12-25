//! Phase 3 Console API v3 routes for `:7334` (`/api/v1/*`) and `console-local.sock`
//! (`/local/v1/*`): Meta, Doctor, Ops Status, Passive CLIs, Watches, Releases, Features,
//! Skills, Devices & Pairing Exchange, Onboarding Validate, Local-UDS Inception Enrollment
//! Authorization, and Canonical Interactive Sessions + Wakeup-Driven SQLite-Drained SSE
//! (Spec §1.6, §2.2–§2.4, §3.1–§3.4, §5.3, §8.1–§8.6).

use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::fs;
use std::future::Future;
use std::io::Write as _;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use axum::Json;
use axum::extract::{Extension, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures::stream::Stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use temporalio_client::{Client, WorkflowSignalOptions, WorkflowStartOptions};
use tokio::sync::oneshot;
use tsf_adapters::ci_workflow_parser::{
    inspect_host_platforms_for_onboarding_blocking, inspect_host_platforms_from_registry_blocking,
};
use tsf_adapters::console_auth::ConsoleAuthError;
use tsf_adapters::crypto::{projects_registry_revision, sha256_hex};
use tsf_adapters::gh_operator::GhCliOperatorClient;
use tsf_adapters::gh_rulesets::{ReconcileRepoProtectionsRequest, RepoProtectionReport};
use tsf_adapters::github_inception::{
    ProjectsRegistryReadError, ProjectsRegistryWriteError, RegistryFlockGuard,
    read_projects_registry_raw_and_revision, write_projects_toml_rendered_cas_unlocked,
    write_projects_toml_rendered_unlocked,
};
use tsf_adapters::host_checks::{
    CheckStatus, DEFAULT_SWAG_WEBHOOK_URL, HostCheckResult, HostConfigFlockGuard,
    compute_enrollment_validation_evidence as compute_shared_enrollment_validation_evidence,
    compute_enrollment_validation_evidence_with_companions as compute_shared_enrollment_validation_evidence_with_companions,
    evaluate_host_readiness_summary, is_agent_provider_check_name,
    validate_onboarding_configs_evidence, validate_project_entry_testflight,
};
use tsf_adapters::mcp_session::{
    extract_exact_github_default_branch, github_git_ref_head_endpoint,
    parse_and_verify_github_git_ref_head,
};
pub use tsf_adapters::onboarding_receipt::{
    DryRunReceiptFlockGuard, OnboardingDryRunCheckReceipt, PersistedOnboardingCiPlanArtifact,
    VerifiedOnboardingDryRunReceipt, VerifyOnboardingDryRunReceiptParams,
    begin_onboarding_dry_run_attempt, compute_canonical_config_pr_validation_evidence,
    compute_onboarding_extra_files_sha256, compute_v2_dry_run_evidence_commitment,
    empty_onboarding_extra_files_sha256, invalidate_onboarding_dry_run_check_receipt,
    invalidate_onboarding_dry_run_check_receipt_if_current, LiveHostPlatformsAndBudgets,
    publish_onboarding_dry_run_check_receipt_if_current,
    publish_onboarding_dry_run_receipts_atomic_if_current,
    read_onboarding_dry_run_check_receipt_v2, read_onboarding_dry_run_plan_v2,
    resolve_project_primary_git_host, validate_project_repos_github_only,
    verify_onboarding_dry_run_receipt_shared, write_onboarding_dry_run_check_receipt,
};
use tsf_adapters::ledger_sessions::{
    AttachSessionParams, ClaimApprovalParams, ClaimedApproval, CreateFeatureRequestParams,
    CreateProposalAndApprovalParams, SessionLedgerError, SessionListFilter, SubmitTurnParams,
};
use tsf_adapters::session_runtime::{
    InteractiveSessionRuntime, RunInteractiveTurnRequest, SessionRuntimeError,
    default_harness_for_profile, validate_session_harness,
};
use tsf_adapters::runner_backend::RunnerBackendRegistry;
use tsf_adapters::skills_pack::{embedded_skills_pack, load_override_skills_from_dir};
use tsf_policy::capacity::{CapacityGroupBudget, CliSlotKind};
use tsf_policy::ci_migration::{CiMigrationPlan, OnboardingDryRunCheckReceiptV2};
use tsf_policy::execution_plan::RunnerPlatformDescriptor;
use tsf_policy::identity::GitHostId;
use tsf_policy::config::{
    AutonomyMode, ProjectEntry, ProjectsConfig, RepoConfig, RepoRole, RunnerPool,
};
use tsf_policy::console_contracts::{
    ACTIVE_ROUTING_POLICY_VERSION, ApprovalDecisionRequest, ApprovalDecisionResponse,
    ApprovalManifest, ApproveFeaturePlanRequest, ApproveFeaturePlanResponse,
    AttachSessionRequest, AttachSessionResponse, AttachmentMode, CONSOLE_CONTRACT_VERSION,
    CallerAuthority, CliInventoryResponse, CliToolStatusDto, CloseSessionRequest,
    CloseSessionResponse, ConflictErrorResponse, ConsoleFeatureInvolvement,
    ConsoleFeaturePlanningLimits, ConsoleHumanOnlyBlockerStatus,
    ConsoleMetaResponse,
    ConsoleOperation, CreateFeatureRequestBody, CreatePairChallengeRequest, CreateSessionRequest,
    CreateSessionResponse, DetachSessionRequest, DetachSessionResponse, DevicesListResponse,
    DoctorCheckItemDto, DoctorReportResponse, ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY,
    ERROR_CODE_LOCAL_UDS_REQUIRED, ERROR_CODE_STALE_WRITER_REVISION, FeaturesListResponse,
    ForbiddenErrorResponse, InterruptSessionRequest,
    InterruptSessionResponse, OnboardingValidateRequest, OnboardingValidateResponse,
    OpsStatusResponse, PairExchangeRequest, PairExchangeResponse,
    ReleaseActionResponse,
    ReleaseCandidateDto, ReleasesResponse, RequestFeaturePlanChangesRequest,
    RequestFeaturePlanChangesResponse, RequiredAuthority, ResolveBlockerRequest,
    ResolveBlockerResponse,
    RestageReleaseRequest, RevokeDeviceRequest, SSE_CATCHUP_POLL_INTERVAL_MS,
    SSE_HEARTBEAT_INTERVAL_MS, SessionDetailResponse, SessionEventsResponse, SessionExecutionMode,
    SessionProfile, SessionState, SessionsListResponse, SkillDetailResponse, SkillEntryDto,
    SkillsResponse, StageReleaseRequest, SubmitTurnRequest, SubmitTurnResponse,
    WatchAssessmentDto, WatchCursorDto, WatchesResponse, check_operation_authority,
    console_api_json_schema,
};
use tsf_policy::feature::{
    DEFAULT_MAX_DECISION_ROUNDS, FeatureInvolvement, FeaturePlanningLimits, FeaturePlanningStage,
    FeatureRequest, VerificationRequirement,
};
use tsf_policy::id::RunId;
use tsf_policy::inception::{resolve_inception_slug_choice, workitem_inception_workflow_id};
use tsf_policy::mcp::SlugOption;
use tsf_policy::skills::{
    SkillBundle, SkillSourceLayer, SkillTier, validate_skill_bundle, validate_skill_frontmatter,
};
use tsf_policy::ui::INCEPTION_OPTIONS_BLOCK_SCHEMA;
use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, WorkItemKind};
use tsf_workflows::{ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};
use tsf_workflows::session_turn::{
    InteractiveTurnWorkflow, InteractiveTurnWorkflowInput, session_turn_workflow_id,
};
use tsf_workflows::workitem::{
    ApproveFeaturePlanSignal, ApproveFeatureStageSignal, RequestFeaturePlanChangesSignal,
    ResolveHumanBlockerSignal, StartFeaturePlanningSignal, WorkItemWorkflowInput,
};

use crate::build_id::current_build_id;
use crate::ctl_release::{ReleaseCliError, ReleaseRestageArgs, ReleaseStageArgs};
use crate::doctor_host::{HostDoctorOptions, collect_host_checks_unprivileged};
use crate::project::ProjectCliError;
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

pub(crate) fn json_no_store<T: serde::Serialize>(status: StatusCode, body: &T) -> Response {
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

pub(crate) fn require_authority(
    caller: &AuthenticatedCaller,
    op: ConsoleOperation,
) -> Result<(), Response> {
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

pub(crate) fn map_session_ledger_err(err: SessionLedgerError) -> Response {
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
        SessionLedgerError::DeviceRevoked(_) => json_no_store(
            StatusCode::UNAUTHORIZED,
            &json!({ "error": "device revoked", "code": "device_revoked" }),
        ),
        SessionLedgerError::Conflict(msg) => {
            conflict_response(msg, "idempotency_conflict", None, None, None)
        }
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
        SessionLedgerError::CheckpointDecisionInFlight(msg) => {
            conflict_response(msg, "checkpoint_decision_in_flight", None, None, None)
        }
        SessionLedgerError::CheckpointDecisionUncertain(msg) => {
            conflict_response(msg, "checkpoint_decision_uncertain", None, None, None)
        }
        SessionLedgerError::ReplanCapExceeded(msg) => {
            conflict_response(msg, "replan_cap_exceeded", None, None, None)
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

/// Build a [`DoctorReportResponse`] using the single shared host readiness evaluator
/// (`tsf_adapters::host_checks::evaluate_host_readiness_summary`, P2 #12) so Console `/api/v1/doctor`
/// matches `tsf doctor` and Clean-Host Bootstrap identically:
/// - `infrastructure_ready` requires positive `temporal_grpc_endpoint` (`temporal_endpoint`) and
///   `keychain_read` pass checks PLUS zero failing non-provider infrastructure checks.
/// - `agent_providers_ready` is true when at least one active provider (`agy` or `codex`) passes.
pub fn build_doctor_report_from_checks(
    raw_checks: Result<Vec<HostCheckResult>, String>,
    checked_at_ms: i64,
) -> DoctorReportResponse {
    let mut checks = Vec::new();
    let (infrastructure_ready, agent_providers_ready) = match raw_checks {
        Ok(raw_checks) => {
            let summary = evaluate_host_readiness_summary(&raw_checks);
            if raw_checks.is_empty() {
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
                let category = if is_agent_provider_check_name(&c.name) {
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
                checks.push(DoctorCheckItemDto {
                    name: c.name,
                    category: category.to_string(),
                    status: status_str.to_string(),
                    detail: c.detail,
                    informational_only: is_claude,
                });
            }
            (summary.infrastructure_ready, summary.agent_providers_ready)
        }
        Err(err) => {
            checks.push(DoctorCheckItemDto {
                name: "host-checks-collection".to_string(),
                category: "infrastructure".to_string(),
                status: "fail".to_string(),
                detail: format!("failed to collect host doctor checks: {err}"),
                informational_only: false,
            });
            (false, false)
        }
    };

    // Explicitly surface Claude auth as informational-only under NeonAstraHighV2 (Spec §0.2).
    if !checks
        .iter()
        .any(|c| c.name.to_ascii_lowercase().contains("claude"))
    {
        checks.push(DoctorCheckItemDto {
            name: "claude-cli-optional".to_string(),
            category: "agent_provider".to_string(),
            status: "skip".to_string(),
            detail: "Claude CLI is retired from default NeonAstraHighV2 routing (optional opt-in only)"
                .to_string(),
            informational_only: true,
        });
    }

    DoctorReportResponse {
        infrastructure_ready,
        agent_providers_ready,
        routing_policy_version: ACTIVE_ROUTING_POLICY_VERSION.to_string(),
        checks,
        checked_at_ms,
    }
}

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

    let raw_checks = collect_host_checks_unprivileged(&opts)
        .await
        .map_err(|e| e.to_string());
    let report = build_doctor_report_from_checks(raw_checks, now_ms);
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

pub use tsf_policy::console_contracts_v2::{
    ListSessionsQuery, ProjectFilterQuery, ReleasesQuery, SessionEventsQuery,
};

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

async fn resolve_primary_default_branch(
    state: &UiConsoleState,
    owner: &str,
    repo: &str,
    pin_github_com: bool,
) -> String {
    if !owner.is_empty()
        && !repo.is_empty()
        && let Some(state_dir) = state.state_dir.clone()
    {
        let owner_cl = owner.to_string();
        let repo_cl = repo.to_string();
        if let Ok(Some(branch)) = tokio::task::spawn_blocking(move || {
            let mirror = tsf_adapters::git_mirror::BareMirrorStore::in_state_dir(&state_dir)
                .repo_mirror_path(&owner_cl, &repo_cl)
                .ok()?;
            if !mirror.exists() {
                return None;
            }
            let out = Command::new("git")
                .arg("--git-dir")
                .arg(&mirror)
                .args(["symbolic-ref", "--short", "HEAD"])
                .output()
                .ok()?;
            if !out.status.success() {
                return None;
            }
            let branch = String::from_utf8(out.stdout).ok()?.trim().to_string();
            (!branch.is_empty()).then_some(branch)
        })
        .await
        {
            return branch;
        }
    }

    if state.gh_operator.is_some() && !owner.is_empty() && !repo.is_empty() {
        let owner_cl = owner.to_string();
        let repo_cl = repo.to_string();
        if let Ok(Some(branch)) = tokio::task::spawn_blocking(move || {
            let cli = if pin_github_com {
                GhCliOperatorClient::resolve_default_for_github_com()
            } else {
                GhCliOperatorClient::resolve_default()
            };
            let meta = cli.fetch_repo_metadata_json(&owner_cl, &repo_cl).ok()?;
            let branch = meta
                .get("default_branch")
                .and_then(serde_json::Value::as_str)?
                .trim()
                .to_string();
            (!branch.is_empty() && branch != "null").then_some(branch)
        })
        .await
        {
            return branch;
        }
    }

    "main".to_string()
}

async fn create_github_feature_parent_issue(
    gh_operator: Arc<dyn tsf_adapters::gh_operator::OperatorGitHubClient>,
    owner: String,
    repo: String,
    feature_id: String,
    workitem_id: String,
    request_body: String,
    pin_github_com: bool,
) -> Result<u64, String> {
    tokio::task::spawn_blocking(move || -> Result<u64, String> {
        let gh_to_verify = if pin_github_com {
            gh_operator
                .pinned_to_hostname("github.com")
                .unwrap_or(gh_operator)
        } else {
            gh_operator
        };
        gh_to_verify
            .verify_operator_identity()
            .map_err(|e| format!("operator GitHub identity verification failed: {e}"))?;
        let operator_cli = if pin_github_com {
            GhCliOperatorClient::resolve_default_for_github_com()
        } else {
            GhCliOperatorClient::resolve_default()
        };
        let id_marker = format!("<!-- tsf-feature-request: id={feature_id} ");
        // Paginated scan of all `tsf:feature` issues (open + closed) before creating so retries
        // never produce duplicate parent issues; fail closed if lookup fails (#2).
        let all_items = operator_cli
            .api_get_paginated_json_array(&format!(
                "repos/{owner}/{repo}/issues?labels=tsf:feature&state=all&per_page=100"
            ))
            .map_err(|e| format!("gh api list existing feature issues failed: {e}"))?;
        if let Some(existing_num) = all_items.into_iter().find_map(|item| {
            let body = item.get("body").and_then(serde_json::Value::as_str)?;
            if body.contains(&id_marker) {
                item.get("number")
                    .and_then(serde_json::Value::as_u64)
                    .filter(|&n| n > 0)
            } else {
                None
            }
        }) {
            return Ok(existing_num);
        }
        let first_line = request_body
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("Feature Request");
        let truncated = if first_line.len() > 80 {
            format!("{}...", &first_line[..first_line.floor_char_boundary(80)])
        } else {
            first_line.to_string()
        };
        let issue_title = format!("Feature: {truncated}");
        let issue_body = format!(
            "<!-- tsf-feature-request: id={feature_id} workitem={workitem_id} -->\n\n{request_body}"
        );
        let created_num = operator_cli
            .create_issue(
                &owner,
                &repo,
                &issue_title,
                &issue_body,
                &["tsf:feature".to_string()],
            )
            .map_err(|e| format!("gh api create parent issue failed: {e}"))?;
        if created_num == 0 {
            return Err("gh api create parent issue response missing positive 'number'".into());
        }
        Ok(created_num)
    })
    .await
    .map_err(|e| format!("parent issue creation task join failed: {e}"))?
}

pub async fn handle_create_feature(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    Json(req): Json<CreateFeatureRequestBody>,
) -> Response {
    execute_create_feature_with_options(state, caller, headers, req, false).await
}

pub(crate) async fn execute_create_feature_with_options(
    state: Arc<UiConsoleState>,
    caller: AuthenticatedCaller,
    headers: HeaderMap,
    req: CreateFeatureRequestBody,
    pin_github_com: bool,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::FeatureRequestManage) {
        return resp;
    }
    let idemp = extract_idempotency_key(&headers);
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
    let (primary_owner, primary_repo) = project
        .repos
        .iter()
        .find(|r| r.role == RepoRole::Primary)
        .or_else(|| project.repos.first())
        .and_then(|r| r.effective_owner_and_name())
        .map(|(o, n)| (o.to_string(), n.to_string()))
        .unwrap_or_else(|| (String::new(), project_id.clone()));
    let repo = if primary_owner.is_empty() {
        primary_repo.clone()
    } else {
        format!("{primary_owner}/{primary_repo}")
    };

    let (involvement, limits) =
        resolve_project_feature_limits(project.feature_planning.as_ref(), req.involvement);
    let now_ms = current_unix_ms();

    // Atomically claim the idempotent feature row (`BEGIN IMMEDIATE` in SQLite) FIRST with
    // `parent_issue_number = 0` when omitted (#15). If an earlier or concurrent caller already
    // claimed this key (`already_existed == true`), return immediately with ZERO GitHub API calls!
    // Only the single winning creator provisions a GitHub parent issue and updates SQLite
    // (falling back cleanly to `EnsureFeatureParentIssue` in the Temporal workflow if GitHub fails).
    let requested_parent_issue_number = req.parent_issue_number.unwrap_or(0);
    let initial_workitem_id = if requested_parent_issue_number > 0 && !primary_owner.is_empty() {
        tsf_policy::webhook::workitem_issue_workflow_id(
            &primary_owner,
            &primary_repo,
            requested_parent_issue_number,
        )
    } else if requested_parent_issue_number > 0 {
        format!("workitem/{project_id}/issue/{requested_parent_issue_number}")
    } else if let Some(ref key) = idemp {
        // Scope deterministic workflow ID by principal + idempotency key so two devices
        // using the same Idempotency-Key in one project never collide on `workitem_id` (#4).
        let scoped = format!("{}|{key}", caller.principal());
        let key_hash = sha256_hex(scoped.as_bytes());
        format!("workitem/feature/{project_id}/{}", &key_hash[..16])
    } else {
        format!("workitem/feature/{project_id}/{now_ms}")
    };

    let claimed = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.create_feature_request_idempotent_claim(
            &CreateFeatureRequestParams {
                project_id,
                repo,
                parent_issue_number: requested_parent_issue_number,
                workitem_id: initial_workitem_id,
                involvement,
                request_body: request_body.clone(),
                policy_revision: format!("v3:{ACTIVE_ROUTING_POLICY_VERSION}"),
                limits,
                created_by_principal: caller.principal(),
                now_ms,
            },
            idemp.as_deref(),
        )
    };
    let (mut summary, already_existed) = match claimed {
        Ok(pair) => pair,
        Err(err) => return map_session_ledger_err(err),
    };

    // Durable dispatch claim (#3): preserves the original `feature_id` and deterministic
    // `workitem_id` across retries without ever deleting an ambiguous claim!
    // - `ActiveProvisioning` (<30s) or `AlreadyDispatched`: return `201 Created` immediately
    //   without launching a racing workflow or duplicate GitHub issue.
    // - `Claimed` (first creator OR retry after `retry_needed` / stale provisioning): proceed
    //   with idempotent `signal_with_start_workflow` using the exact original `workitem_id`.
    let dispatch_claim = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.claim_feature_dispatch(&summary.feature_id, current_unix_ms())
    };
    let claim_generation = match dispatch_claim {
        Ok(tsf_adapters::ledger_sessions::FeatureDispatchClaimState::Claimed {
            claim_generation,
        }) => claim_generation,
        Ok(
            tsf_adapters::ledger_sessions::FeatureDispatchClaimState::ActiveProvisioning
            | tsf_adapters::ledger_sessions::FeatureDispatchClaimState::AlreadyDispatched,
        ) => {
            return json_no_store(StatusCode::CREATED, &summary);
        }
        Err(err) => return map_session_ledger_err(err),
    };

    // Single-owner parent-issue provisioning (#2):
    // When Temporal (`state.orchestrator`) is configured, the single deterministic workflow
    // (`EnsureFeatureParentIssue` on `summary.workitem_id`) is the SOLE creator of omitted
    // GitHub parent issues — eliminating any race between an eager HTTP POST and a reclaimed
    // workflow! Only perform eager HTTP parent creation when running without Temporal.
    if state.orchestrator.is_none()
        && !already_existed
        && summary.parent_issue_number == 0
        && !primary_owner.is_empty()
        && let Some(gh) = &state.gh_operator
    {
        match create_github_feature_parent_issue(
            Arc::clone(gh),
            primary_owner.clone(),
            primary_repo.clone(),
            summary.feature_id.clone(),
            summary.workitem_id.clone(),
            request_body.clone(),
            pin_github_com,
        )
        .await
        {
            Ok(created_num) if created_num > 0 => {
                let guard = state.ledger.lock().expect("runs-ledger mutex");
                match guard.record_feature_parent_issue_number(
                    &summary.feature_id,
                    created_num,
                    current_unix_ms(),
                ) {
                    Ok(true) => {
                        summary.parent_issue_number = created_num;
                    }
                    Ok(false) => {
                        if let Ok(Some(persisted)) =
                            guard.get_feature_request(&summary.feature_id)
                            && persisted.parent_issue_number > 0
                        {
                            summary = persisted;
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            feature_id = %summary.feature_id,
                            parent_issue_number = created_num,
                            error = %err,
                            "failed to persist GitHub parent issue number in RunsLedger; falling back to EnsureFeatureParentIssue"
                        );
                    }
                }
            }
            Ok(_) => {
                tracing::warn!(
                    feature_id = %summary.feature_id,
                    "create_github_feature_parent_issue returned 0; falling back to EnsureFeatureParentIssue"
                );
            }
            Err(err) => {
                tracing::warn!(
                    feature_id = %summary.feature_id,
                    error = %err,
                    "failed to eagerly create GitHub feature parent issue; falling back to EnsureFeatureParentIssue"
                );
            }
        }
    }

    if let Some(orch) = &state.orchestrator {
        let base_branch =
            resolve_primary_default_branch(&state, &primary_owner, &primary_repo, pin_github_com)
                .await;
        let policy_limits = FeaturePlanningLimits {
            default_involvement: console_to_policy_involvement(summary.limits.default_involvement),
            max_involvement: console_to_policy_involvement(summary.limits.max_involvement),
            max_decision_rounds: summary.limits.max_decision_rounds,
            max_planning_turns: summary.limits.max_planning_turns,
            max_delivery_tickets: summary.limits.max_delivery_tickets,
            max_replans: summary.limits.max_replans,
        };
        let wf_input = WorkItemWorkflowInput {
            workitem_id: summary.workitem_id.clone(),
            project_id: summary.project_id.clone(),
            owner: primary_owner,
            repo: primary_repo,
            kind: WorkItemKind::Planning,
            timing: WorkflowTimingConfig::default(),
            coordinator_workflow_id: None,
            enable_check_execution: false,
            enable_implement_execution: false,
            enable_rework_execution: false,
            autonomy_mode: project.autonomy_mode,
            default_pool: RunnerPool::LinuxStandard,
            max_project_workitems: project.max_concurrent_workitems,
            operator_login: DEFAULT_OPERATOR_LOGIN.to_string(),
            base_branch,
            branch_prefix: "tsf/".to_string(),
            continue_as_new_event_threshold: None,
            carried_state: None,
            inception: None,
            enable_explore_execution: false,
            explore_auto_ready: project.explore_auto_ready,
        };
        let start_signal = StartFeaturePlanningSignal {
            feature_request: FeatureRequest {
                feature_id: summary.feature_id.clone(),
                project_id: summary.project_id.clone(),
                repo: summary.repo.clone(),
                parent_issue_number: summary.parent_issue_number,
                involvement: console_to_policy_involvement(summary.involvement),
                request_body_sha256: summary.request_body_sha256.clone(),
                planning_revision: summary.planning_revision,
                policy_revision: summary.policy_revision.clone(),
                limits: policy_limits,
            },
            request_prompt: request_body,
            decision_topics: Vec::new(),
            max_parallel_tickets: None,
        };
        if let Err(err) = orch.start_feature_workitem(wf_input, start_signal).await {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            if let Err(db_err) = guard.set_feature_dispatch_state(
                &summary.feature_id,
                claim_generation,
                "retry_needed",
                current_unix_ms(),
            ) {
                tracing::warn!(
                    feature_id = %summary.feature_id,
                    claim_generation,
                    error = %db_err,
                    "failed to persist retry_needed dispatch state"
                );
            }
            return json_no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": format!(
                        "failed to start feature workflow '{}': {err}",
                        summary.workitem_id
                    ),
                    "code": "orchestrator_dispatch_failed",
                }),
            );
        }
    }
    {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        if let Err(db_err) = guard.set_feature_dispatch_state(
            &summary.feature_id,
            claim_generation,
            "dispatched",
            current_unix_ms(),
        ) {
            tracing::warn!(
                feature_id = %summary.feature_id,
                claim_generation,
                error = %db_err,
                "failed to persist dispatched state"
            );
        }
    }

    json_no_store(StatusCode::CREATED, &summary)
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
        let cp = guard.get_pending_feature_checkpoint_json(&feature_id);
        let b = guard.list_feature_blockers(&feature_id);
        let ps = guard.get_feature_planning_stage(&feature_id);
        (f, cp, b, ps)
    };
    match res {
        (Ok(Some(feature)), Ok(checkpoint), Ok(blockers), planning_stage_res) => {
            let planning_stage = planning_stage_res.ok().flatten().map(|(_, stage)| stage);
            let mut body = json!({
                "feature": feature,
                "checkpoint": checkpoint,
                "blockers": blockers,
            });
            if let Some(stage) = planning_stage {
                body["planning_stage"] = json!(stage);
            }
            json_no_store(StatusCode::OK, &body)
        }
        (Ok(None), _, _, _) => json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("feature '{feature_id}' not found") }),
        ),
        (Err(err), _, _, _) | (_, Err(err), _, _) | (_, _, Err(err), _) => {
            map_session_ledger_err(err)
        }
    }
}

pub use tsf_policy::console_contracts_v2::{
    ApproveFeatureStageRequest, AuthorizeInceptionEnrollRequest, PatchProjectSettingsRequest,
    PublishPublicRequest, ReconcileSchedulesRequest,
};

/// `POST /api/v1/features/{id}/approve-stage`: operator approval for `hands_on` planning stages
/// (`wayfinder` or `spec`), signaling `WorkItemWorkflow::approve_feature_stage`.
pub async fn handle_approve_feature_stage(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(feature_id): AxumPath<String>,
    Json(req): Json<ApproveFeatureStageRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::FeatureRequestManage) {
        return resp;
    }
    let stage = match req.stage.trim().to_ascii_lowercase().as_str() {
        "wayfinder" | "awaiting_wayfinder_approval" => FeaturePlanningStage::Wayfinder,
        "spec" | "spec_authoring" | "awaiting_spec_approval" => FeaturePlanningStage::SpecAuthoring,
        other => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!("unsupported stage '{other}'; expected 'wayfinder' or 'spec'"),
                    "code": "invalid_stage",
                }),
            );
        }
    };

    let existing = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.get_feature_request(&feature_id)
    };
    let feature = match existing {
        Ok(Some(f)) => f,
        Ok(None) => {
            return json_no_store(
                StatusCode::NOT_FOUND,
                &json!({ "error": format!("feature '{feature_id}' not found") }),
            );
        }
        Err(err) => return map_session_ledger_err(err),
    };
    if feature.involvement != ConsoleFeatureInvolvement::HandsOn {
        return conflict_response(
            format!(
                "stage approval is only valid for hands_on features (feature '{}' is {:?})",
                feature.feature_id, feature.involvement
            ),
            "plan_conflict",
            None,
            None,
            None,
        );
    }
    if feature.plan_authorization_state
        != tsf_policy::console_contracts::ConsolePlanAuthorizationState::AwaitingOperator
    {
        return conflict_response(
            format!(
                "stage approval rejected: feature '{}' plan is already authorized ({:?})",
                feature.feature_id, feature.plan_authorization_state
            ),
            "plan_conflict",
            None,
            None,
            None,
        );
    }
    if feature.planning_revision != req.planning_revision {
        return conflict_response(
            format!(
                "planning_revision mismatch: expected {}, current {}",
                req.planning_revision, feature.planning_revision
            ),
            "plan_conflict",
            None,
            None,
            None,
        );
    }
    let (pending_checkpoint_exists, recorded_stage) = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let cp_exists = guard
            .get_pending_feature_checkpoint(&feature_id)
            .ok()
            .flatten()
            .is_some_and(|cp| cp.planning_revision == req.planning_revision);
        let stage_row = match guard.get_feature_planning_stage(&feature_id) {
            Ok(st) => st,
            Err(err) => return map_session_ledger_err(err),
        };
        (cp_exists, stage_row)
    };
    if pending_checkpoint_exists {
        return conflict_response(
            format!(
                "stage approval rejected: feature '{}' rev {} has already compiled a pending checkpoint awaiting plan approval",
                feature.feature_id, req.planning_revision
            ),
            "plan_conflict",
            None,
            None,
            None,
        );
    }
    let (expected_awaiting_stage, next_stage_after_approval) = match stage {
        FeaturePlanningStage::Wayfinder => ("awaiting_wayfinder_approval", "spec_authoring"),
        FeaturePlanningStage::SpecAuthoring => ("awaiting_spec_approval", "decompose"),
        _ => ("", ""),
    };
    let stage_ready = matches!(
        recorded_stage.as_ref(),
        Some((rev, current)) if *rev == req.planning_revision && current == expected_awaiting_stage
    );
    if !stage_ready {
        let observed = recorded_stage
            .as_ref()
            .map(|(rev, st)| format!("rev {rev} stage '{st}'"))
            .unwrap_or_else(|| "no awaiting stage recorded".to_string());
        return conflict_response(
            format!(
                "stage '{}' is not ready for approval on feature '{}' rev {} (expected '{}', observed {})",
                stage.as_str(),
                feature.feature_id,
                req.planning_revision,
                expected_awaiting_stage,
                observed
            ),
            "stage_not_ready",
            None,
            None,
            None,
        );
    }

    if let Some(orch) = &state.orchestrator {
        let sig = ApproveFeatureStageSignal {
            stage,
            planning_revision: req.planning_revision,
            note: req.note.clone(),
        };
        if let Err(err) = orch
            .signal_approve_feature_stage(feature.workitem_id.clone(), sig)
            .await
        {
            return json_no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": format!(
                        "failed to signal approve_feature_stage on '{}': {err}",
                        feature.workitem_id
                    ),
                    "code": "orchestrator_dispatch_failed",
                }),
            );
        }
    }

    {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let _ = guard.record_feature_planning_stage(
            &feature.feature_id,
            req.planning_revision,
            next_stage_after_approval,
            current_unix_ms(),
        );
    }

    json_no_store(
        StatusCode::OK,
        &json!({
            "feature_id": feature.feature_id,
            "workitem_id": feature.workitem_id,
            "stage": stage.as_str(),
            "planning_revision": req.planning_revision,
            "approved_by_principal": caller.principal(),
        }),
    )
}

fn mint_checkpoint_claim_id(prefix: &str) -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    match tsf_adapters::keychain::random_hex(8) {
        Ok(hex) => format!("{prefix}_{seq}_{}", hex.as_str()),
        Err(_) => format!("{prefix}_{seq}_{}", current_unix_ms()),
    }
}

fn map_checkpoint_claim_err(err: SessionLedgerError) -> Response {
    match err {
        SessionLedgerError::CheckpointDecisionInFlight(msg) => {
            conflict_response(msg, "checkpoint_decision_in_flight", None, None, None)
        }
        SessionLedgerError::CheckpointDecisionUncertain(msg) => {
            conflict_response(msg, "checkpoint_decision_uncertain", None, None, None)
        }
        SessionLedgerError::ReplanCapExceeded(msg) => {
            conflict_response(msg, "replan_cap_exceeded", None, None, None)
        }
        SessionLedgerError::PlanConflict(msg) => {
            let code = if msg.contains("no pending server-generated checkpoint") {
                "checkpoint_missing"
            } else {
                "plan_conflict"
            };
            conflict_response(msg, code, None, None, None)
        }
        other => map_session_ledger_err(other),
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

    // Phase 1: Atomically validate and claim the pending checkpoint (`pending -> dispatching_approve`)
    // WITHOUT prematurely committing `plan_authorization_state = 'operator_approved'`.
    // Mutual exclusion guarantees a concurrent `request-changes` immediately gets 409 Conflict.
    let claim_id = mint_checkpoint_claim_id("cpapp");
    let claimed = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        match guard.claim_feature_checkpoint_approval(
            &feature_id,
            req.expected_planning_revision,
            &req.expected_plan_sha256,
            &req.approved_child_issue_numbers,
            &claim_id,
            current_unix_ms(),
        ) {
            Ok(c) => c,
            Err(err) => return map_checkpoint_claim_err(err),
        }
    };

    // Phase 2: Dispatch Temporal signal while holding the exclusive `dispatching_approve` claim.
    // On ambiguous Temporal error (503), transition to intent-locked `uncertain_approve` (NEVER
    // back to `pending`) so opposite decisions fail closed while exact same-intent retries succeed!
    if let Some(orch) = &state.orchestrator {
        let sig = ApproveFeaturePlanSignal {
            planning_revision: claimed.feature.planning_revision,
            plan_sha256: claimed.canonical_plan_sha256.clone(),
            approved_child_issue_numbers: claimed.approved_child_issue_numbers.clone(),
            operator_login: Some(caller.principal()),
        };
        if let Err(err) = orch
            .signal_approve_feature_plan(claimed.feature.workitem_id.clone(), sig)
            .await
        {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            let _ = guard.mark_feature_checkpoint_claim_uncertain(
                &feature_id,
                req.expected_planning_revision,
                &claimed.claim_id,
                current_unix_ms(),
            );
            return json_no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": format!(
                        "failed to signal approve_feature_plan on '{}': {err}",
                        claimed.feature.workitem_id
                    ),
                    "code": "orchestrator_dispatch_failed",
                }),
            );
        }
    }

    // Phase 3: Finalize durable approval (`dispatching_approve -> approved` + `operator_approved`)
    // ONLY AFTER Temporal confirms signal delivery (or in ledger-only mode).
    let (updated, approved_children) = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        match guard.finalize_feature_checkpoint_approval(
            &feature_id,
            req.expected_planning_revision,
            &claimed.canonical_plan_sha256,
            &claimed.approved_child_issue_numbers,
            &claimed.claim_id,
            current_unix_ms(),
        ) {
            Ok(pair) => pair,
            Err(err) => return map_checkpoint_claim_err(err),
        }
    };
    let authorized_plan_sha256 = updated
        .authorized_plan_sha256
        .clone()
        .unwrap_or(claimed.canonical_plan_sha256);

    json_no_store(
        StatusCode::OK,
        &ApproveFeaturePlanResponse {
            feature_id: updated.feature_id,
            planning_revision: updated.planning_revision,
            plan_authorization_state: updated.plan_authorization_state,
            authorized_plan_sha256,
            approved_child_issue_numbers: approved_children,
        },
    )
}

/// `POST /api/v1/features/{id}/checkpoint/request-changes` and `/request-changes`:
/// revision+SHA-bound operator feedback requesting re-planning from the Consolidated Checkpoint
/// Review Package (`WorkItemWorkflow::request_feature_plan_changes`, Spec §8.1, §8.6, P3H `#126`).
pub async fn handle_request_feature_plan_changes(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(feature_id): AxumPath<String>,
    Json(req): Json<RequestFeaturePlanChangesRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::FeatureRequestManage) {
        return resp;
    }

    let trimmed_feedback = req.feedback.trim();
    if trimmed_feedback.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": "feedback must be non-empty",
                "code": "invalid_feedback",
            }),
        );
    }
    let trimmed_sha = req.expected_plan_sha256.trim();
    if trimmed_sha.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": "expected_plan_sha256 must be non-empty",
                "code": "invalid_plan_sha256",
            }),
        );
    }

    // Phase 1: Atomically validate and claim the pending checkpoint (`pending -> dispatching_revision`)
    // via the shared `RunsLedger` claim state machine. Any concurrent `approve` or duplicate
    // `request-changes` immediately gets 409 Conflict (`checkpoint_decision_in_flight`).
    let claim_id = mint_checkpoint_claim_id("cprev");
    let claimed = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        match guard.claim_feature_checkpoint_revision(
            &feature_id,
            req.expected_planning_revision,
            trimmed_sha,
            trimmed_feedback,
            &claim_id,
            current_unix_ms(),
        ) {
            Ok(c) => c,
            Err(err) => return map_checkpoint_claim_err(err),
        }
    };

    // Phase 2: Dispatch Temporal signal while holding the exclusive `dispatching_revision` claim.
    // On ambiguous Temporal error (503), transition to intent-locked `uncertain_revision` (NEVER
    // back to `pending`) so opposite decisions fail closed while exact same-intent retries succeed!
    if let Some(orch) = &state.orchestrator {
        let sig = RequestFeaturePlanChangesSignal {
            planning_revision: req.expected_planning_revision,
            feedback: trimmed_feedback.to_string(),
            decision_id: Some(claimed.decision_id.clone()),
        };
        if let Err(err) = orch
            .signal_request_feature_plan_changes(claimed.feature.workitem_id.clone(), sig)
            .await
        {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            let _ = guard.mark_feature_checkpoint_claim_uncertain(
                &feature_id,
                req.expected_planning_revision,
                &claimed.claim_id,
                current_unix_ms(),
            );
            return json_no_store(
                StatusCode::SERVICE_UNAVAILABLE,
                &json!({
                    "error": format!(
                        "failed to signal request_feature_plan_changes on '{}': {err}",
                        claimed.feature.workitem_id
                    ),
                    "code": "orchestrator_dispatch_failed",
                }),
            );
        }
    }

    // Phase 3: Finalize `dispatching_revision -> revision_requested` without clobbering rev N+1.
    let finalize_res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.finalize_feature_checkpoint_revision(
            &claimed.feature.feature_id,
            req.expected_planning_revision,
            &claimed.canonical_plan_sha256,
            &claimed.scrubbed_feedback,
            &claimed.claim_id,
            current_unix_ms(),
        )
    };
    if let Err(err) = finalize_res {
        return map_checkpoint_claim_err(err);
    }

    json_no_store(
        StatusCode::OK,
        &RequestFeaturePlanChangesResponse {
            feature_id: claimed.feature.feature_id,
            workitem_id: claimed.feature.workitem_id,
            planning_revision: req.expected_planning_revision,
            status: "revision_requested".to_string(),
        },
    )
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
            let checks = collect_host_checks_unprivileged(&opts)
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
        VerificationRequirement::CommandProbe {
            description,
            probe_id,
        } => {
            let probe_id_cl = probe_id.clone();
            let desc_cl = description.clone();
            let state_dir = state.state_dir.clone();
            let projects = Arc::clone(&state.projects);
            let res = tokio::task::spawn_blocking(move || {
                tsf_activities::decompose::verify_host_command_probe(
                    &probe_id_cl,
                    &desc_cl,
                    state_dir.as_deref(),
                    Some(projects.as_ref()),
                )
            })
            .await
            .map_err(|err| format!("command_probe '{probe_id}' task join failed: {err}"))?;
            if res.status == CheckStatus::Pass {
                Ok(format!("verified command_probe:{}: {}", res.name, res.detail))
            } else {
                Err(format!(
                    "command_probe '{}' failed ({:?}): {}",
                    res.name, res.status, res.detail
                ))
            }
        }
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

    // Reject terminal states (`Resolved` / `Cancelled`) upfront, while allowing `Verifying`
    // blockers through to `mark_human_only_blocker_verifying` so its 60-second stale-crash
    // reclamation logic is reachable over HTTP (still rejecting active <60s claims with 409) (#4).
    if blocker.status != ConsoleHumanOnlyBlockerStatus::Open
        && blocker.status != ConsoleHumanOnlyBlockerStatus::Verifying
    {
        return conflict_response(
            format!("blocker '{blocker_id}' is already {:?}", blocker.status),
            "blocker_verification_failed",
            None,
            None,
            None,
        );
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

    if let Some(orch) = &state.orchestrator {
        // #16: Transition SQLite `open -> verifying` FIRST BEFORE signaling Temporal so fast
        // worker verification (`verifying -> resolved` or `verifying -> open`) can NEVER race
        // ahead of HTTP and get clobbered or cause a spurious 409! If the Temporal signal fails,
        // roll back SQLite `verifying -> open` and return 503.
        let now_ms = current_unix_ms();
        let (target_workflow_id, verifying) = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            let wf_id = guard
                .get_feature_request(&feature_id)
                .ok()
                .flatten()
                .map(|f| f.workitem_id)
                .filter(|w| !w.trim().is_empty())
                .unwrap_or_else(|| blocker.workitem_id.clone());
            let verifying = match guard.mark_human_only_blocker_verifying(
                &feature_id,
                &blocker_id,
                &caller.principal(),
                &evidence,
            ) {
                Ok(v) => v,
                Err(err) => return map_session_ledger_err(err),
            };
            (wf_id, verifying)
        };

        if !target_workflow_id.trim().is_empty() {
            let resolution_note = req
                .verification_note
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| evidence.clone());
            let sig = ResolveHumanBlockerSignal {
                blocker_id: blocker.blocker_id.clone(),
                resolution_note,
                resolved_by_principal: Some(caller.principal()),
                verification_passed: true,
            };
            if let Err(err) = orch
                .signal_resolve_human_blocker(target_workflow_id.clone(), sig)
                .await
            {
                let guard = state.ledger.lock().expect("runs-ledger mutex");
                let _ = guard.reopen_human_only_blocker_after_failed_verification(
                    &feature_id,
                    &blocker_id,
                );
                return json_no_store(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({
                        "error": format!(
                            "failed to signal resolve_human_blocker on '{target_workflow_id}': {err}"
                        ),
                        "code": "orchestrator_dispatch_failed",
                    }),
                );
            }
        }

        // In live Temporal mode (`state.orchestrator.is_some()`), HTTP only marks the blocker
        // `verifying` and signals the workflow; checkpoint restoration for `ReplanCapExceeded`
        // MUST wait for authoritative worker-side `resolve_human_only_blocker` (`status = 'resolved'`).
        return json_no_store(
            StatusCode::OK,
            &ResolveBlockerResponse {
                blocker_id: verifying.blocker_id,
                feature_id: verifying.feature_id,
                status: verifying.status,
                resolved_by_principal: verifying
                    .resolved_by_principal
                    .unwrap_or_else(|| caller.principal()),
                resolved_at_ms: verifying.resolved_at_ms.unwrap_or(now_ms),
            },
        );
    }

    // #17: Post-bootstrap B5+ hosts (`host.toml` or `ingress-control.sock` present) MUST NEVER
    // mark a human-only blocker resolved in SQLite without Temporal worker verification!
    let post_bootstrap_b5 = state
        .ingress_control_socket
        .as_deref()
        .is_some_and(std::path::Path::exists)
        || state.state_dir.as_deref().is_some_and(|sd| {
            sd.join("host.toml").is_file()
                || crate::ui::ingress_control::default_ingress_control_socket_path(sd).exists()
        });
    if post_bootstrap_b5 {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "host is post-bootstrap (host.toml or ingress-control.sock detected); Temporal is required to verify and resolve human-only blockers",
                "code": "temporal_required",
            }),
        );
    }

    let now_ms = current_unix_ms();
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.resolve_human_only_blocker_for_console_http(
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

fn parse_project_entry_toml(raw: &str) -> Result<ProjectEntry, String> {
    if let Ok(entry) = toml::from_str::<ProjectEntry>(raw) {
        let wrapper = ProjectsConfig {
            version: 1,
            projects: vec![entry.clone()],
        };
        wrapper
            .validate()
            .map_err(|e| format!("project_entry_toml validation error: {e}"))?;
        return Ok(entry);
    }
    match ProjectsConfig::from_toml_str(raw) {
        Ok(cfg) if cfg.projects.len() == 1 => Ok(cfg
            .projects
            .into_iter()
            .next()
            .expect("single project entry")),
        Ok(cfg) => Err(format!(
            "project_entry_toml must define exactly one project entry (found {})",
            cfg.projects.len()
        )),
        Err(err) => Err(format!("project_entry_toml validation error: {err}")),
    }
}

/// Fail-closed v2 enrollment gate delegating to the single shared verifier
/// [`verify_onboarding_dry_run_receipt_shared`] and enforcing
/// [`OnboardingDryRunCheckReceiptV2::validate_for_enrollment`] against `expected_plan` PLUS
/// Fail-closed v2 enrollment verification against live host Execution platforms and authoritative
/// repository `default_branch` (P1-7, P2-1, Round-7 P2-2, Round-22 Standards P2-3).
#[allow(clippy::too_many_arguments)]
pub fn verify_onboarding_dry_run_check_receipt_v2_for_enrollment(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    expected_base_sha: &str,
    expected_tsf_toml_sha256: &str,
    repo_cfg: &RepoConfig,
    expected_extra_files_sha256: Option<&str>,
    expected_publish_base_checks: Option<bool>,
    expected_plan: &CiMigrationPlan,
    expected_git_host: Option<&GitHostId>,
    expected_repo_default_branch: Option<&str>,
) -> Result<OnboardingDryRunCheckReceiptV2, String> {
    let live_ctx = inspect_host_platforms_for_onboarding_blocking(Some(state_dir), None, None, None)?;
    verify_onboarding_dry_run_check_receipt_v2_for_enrollment_with_platforms(
        state_dir,
        owner,
        repo,
        expected_base_sha,
        expected_tsf_toml_sha256,
        repo_cfg,
        expected_extra_files_sha256,
        expected_publish_base_checks,
        expected_plan,
        &live_ctx.platforms,
        Some(&live_ctx.capacity_groups),
        expected_git_host,
        expected_repo_default_branch,
    )
}

/// Path for committed CI workflows persisted during a disposable onboarding dry-run at an exact
/// verified `base_sha` (Round-32 Standards P2-2). Stored separately from
/// `onboarding_pinned_workspace_dir` so dry-run never masquerades as a full `/inspect` workspace
/// snapshot for MCP while guaranteeing Console enrollment / config-PR verification always has an
/// authoritative committed workflow source on first-time onboarding.
pub(crate) fn onboarding_dry_run_workflows_dir(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    pinned_sha: &str,
) -> Option<PathBuf> {
    tsf_adapters::mcp_session::onboarding_dry_run_workflows_dir(state_dir, owner, repo, pinned_sha)
}

pub(crate) fn git_commit_exists_in_repo(repo_dir: &Path, commit_sha: &str) -> bool {
    let sha = commit_sha.trim();
    if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    std::process::Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["cat-file", "-e", &format!("{sha}^{{commit}}")])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Resolve the authoritative pinned workspace or Git repository used to re-inspect committed CI
/// workflows during Console/wizard V2 dry-run receipt verification (Round-31 Standards P2-1,
/// Round-32 Standards P2-2, Round-33 Standards P2-1, Round-38 Standards P2-1).
///
/// Delegates to the single shared [`tsf_adapters::mcp_session::resolve_shared_pinned_onboarding_workspace`]
/// resolver so MCP, Console, and Wizard ALWAYS observe identical precedence:
/// 1. `explicit_workspace` (if Git checkout / bare mirror containing `expected_base_sha`).
/// 2. Host bare Git mirror (`BareMirrorStore`) containing `expected_base_sha`.
/// 3. Persisted SHA-specific `/inspect` snapshot under `<state_dir>/onboarding-workspaces/...`.
/// 4. Persisted SHA-specific dry-run workflow cache under `<state_dir>/onboarding-dry-run-workflows/...`.
pub(crate) fn resolve_console_pinned_workspace(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    expected_base_sha: &str,
    explicit_workspace: Option<&Path>,
) -> Option<PathBuf> {
    tsf_adapters::mcp_session::resolve_shared_pinned_onboarding_workspace(
        explicit_workspace,
        Some(state_dir),
        owner,
        repo,
        expected_base_sha,
        true,
    )
}

/// Fail-closed v2 enrollment verification against explicit live-probed host
/// [`RunnerPlatformDescriptor`]s, live capacity group budgets, provider-qualified
/// [`GitHostId`], and authoritative repository `default_branch` (Round-7 P2-2, Round-8 P2-4/P2-5,
/// Round-21 Standards P2-3).
#[allow(clippy::too_many_arguments)]
pub fn verify_onboarding_dry_run_check_receipt_v2_for_enrollment_with_platforms(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    expected_base_sha: &str,
    expected_tsf_toml_sha256: &str,
    repo_cfg: &RepoConfig,
    expected_extra_files_sha256: Option<&str>,
    expected_publish_base_checks: Option<bool>,
    expected_plan: &CiMigrationPlan,
    live_host_platforms: &[RunnerPlatformDescriptor],
    live_capacity_groups: Option<&BTreeMap<String, CapacityGroupBudget>>,
    expected_git_host: Option<&GitHostId>,
    expected_repo_default_branch: Option<&str>,
) -> Result<OnboardingDryRunCheckReceiptV2, String> {
    verify_onboarding_dry_run_check_receipt_v2_for_enrollment_with_platforms_and_workspace(
        state_dir,
        owner,
        repo,
        expected_base_sha,
        expected_tsf_toml_sha256,
        repo_cfg,
        expected_extra_files_sha256,
        expected_publish_base_checks,
        expected_plan,
        live_host_platforms,
        live_capacity_groups,
        expected_git_host,
        expected_repo_default_branch,
        None,
    )
}

/// Workspace-aware variant of
/// [`verify_onboarding_dry_run_check_receipt_v2_for_enrollment_with_platforms`] (Round-31 Standards
/// P2-1), forwarding an explicit checked-out Git workspace or snapshot when available so wizard
/// verification never fails solely because the optional snapshot cache directory is absent.
#[allow(clippy::too_many_arguments)]
pub fn verify_onboarding_dry_run_check_receipt_v2_for_enrollment_with_platforms_and_workspace(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    expected_base_sha: &str,
    expected_tsf_toml_sha256: &str,
    repo_cfg: &RepoConfig,
    expected_extra_files_sha256: Option<&str>,
    expected_publish_base_checks: Option<bool>,
    expected_plan: &CiMigrationPlan,
    live_host_platforms: &[RunnerPlatformDescriptor],
    live_capacity_groups: Option<&BTreeMap<String, CapacityGroupBudget>>,
    expected_git_host: Option<&GitHostId>,
    expected_repo_default_branch: Option<&str>,
    pinned_workspace_override: Option<&Path>,
) -> Result<OnboardingDryRunCheckReceiptV2, String> {
    let pinned_ws = resolve_console_pinned_workspace(
        state_dir,
        owner,
        repo,
        expected_base_sha,
        pinned_workspace_override,
    );
    let verified = verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir,
        owner,
        repo,
        expected_base_sha,
        expected_tsf_toml_sha256,
        repo_cfg,
        expected_extra_files_sha256,
        expected_publish_base_checks,
        expected_plan: Some(expected_plan),
        pinned_workspace_root: pinned_ws.as_deref(),
        live_host_platforms: Some(live_host_platforms),
        live_capacity_groups,
        live_host_probe: None,
        expected_git_host,
        expected_repo_default_branch,
        live_default_branch_probe: None,
    })?;
    verified.v2_receipt.ok_or_else(|| {
        format!(
            "missing disposable Runner dry-run v2 receipt for '{owner}/{repo}@{expected_base_sha}'"
        )
    })
}

/// Injectable verifier confirming isolated disposable Runner `[preflight]` + `[[checks]]` passed
/// on the exact pinned commit SHA and `.tsf.toml` before `onboarding.enroll` touches GitHub or
/// `projects.toml` (Spec §6.2, §4.2).
pub trait OnboardingDryRunCheckVerifier: Send + Sync {
    fn verify_dry_run_checks(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
        expected_base_sha: &str,
        expected_repo_toml_sha256: &str,
        repo_cfg: &RepoConfig,
    ) -> Result<String, String>;

    /// Context-aware dry-run verification enforcing `expected_extra_files_sha256` (P1-1) and
    /// reviewed Project `publish_base_checks` policy (P1-3), returning the canonical versioned
    /// evidence commitment (P1-2). Defaults to [`Self::verify_dry_run_checks`] for legacy mocks.
    #[allow(clippy::too_many_arguments)]
    fn verify_dry_run_checks_with_context(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
        expected_base_sha: &str,
        expected_repo_toml_sha256: &str,
        repo_cfg: &RepoConfig,
        expected_extra_files_sha256: Option<&str>,
        expected_publish_base_checks: Option<bool>,
    ) -> Result<String, String> {
        let _ = (expected_extra_files_sha256, expected_publish_base_checks);
        self.verify_dry_run_checks(
            state_dir,
            owner,
            repo,
            expected_base_sha,
            expected_repo_toml_sha256,
            repo_cfg,
        )
    }
    /// Full-context dry-run verification additionally binding the reviewed primary [`GitHostId`]
    /// (Round-8 P2-5). Defaults to [`Self::verify_dry_run_checks_with_context`] for legacy mocks.
    #[allow(clippy::too_many_arguments)]
    fn verify_dry_run_checks_with_git_host(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
        expected_base_sha: &str,
        expected_repo_toml_sha256: &str,
        repo_cfg: &RepoConfig,
        expected_extra_files_sha256: Option<&str>,
        expected_publish_base_checks: Option<bool>,
        expected_git_host: Option<&GitHostId>,
    ) -> Result<String, String> {
        let _ = expected_git_host;
        self.verify_dry_run_checks_with_context(
            state_dir,
            owner,
            repo,
            expected_base_sha,
            expected_repo_toml_sha256,
            repo_cfg,
            expected_extra_files_sha256,
            expected_publish_base_checks,
        )
    }

    /// Full-context dry-run verification additionally binding the freshly verified live remote
    /// repository `default_branch` (Round-20 Standards P1-1). Defaults to
    /// [`Self::verify_dry_run_checks_with_git_host`] for legacy mocks.
    #[allow(clippy::too_many_arguments)]
    fn verify_dry_run_checks_with_repo_context(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
        expected_base_sha: &str,
        expected_repo_toml_sha256: &str,
        repo_cfg: &RepoConfig,
        expected_extra_files_sha256: Option<&str>,
        expected_publish_base_checks: Option<bool>,
        expected_git_host: Option<&GitHostId>,
        expected_repo_default_branch: Option<&str>,
    ) -> Result<String, String> {
        let _ = expected_repo_default_branch;
        self.verify_dry_run_checks_with_git_host(
            state_dir,
            owner,
            repo,
            expected_base_sha,
            expected_repo_toml_sha256,
            repo_cfg,
            expected_extra_files_sha256,
            expected_publish_base_checks,
            expected_git_host,
        )
    }
}

/// Production fail-closed verifier delegating to the single shared receipt verifier
/// [`verify_onboarding_dry_run_receipt_shared`] AND revalidating live host Execution platform
/// descriptors + capacity budgets whenever a Phase 4 v2 receipt is required/present (P1-1, P1-2,
/// P1-3, P1-7, P2-1, Round-7 P2-2, Round-8 P2-4/P2-5).
#[derive(Debug, Default, Clone, Copy)]
pub struct HostOnboardingDryRunCheckVerifier;

impl HostOnboardingDryRunCheckVerifier {
    /// Build a configured verifier overriding the `docker` executable used for live host platform
    /// inspection (e.g. integration tests with a fake docker binary, Round-7 P2-2).
    pub fn with_docker_bin_override(
        docker_bin: PathBuf,
    ) -> ConfiguredHostOnboardingDryRunCheckVerifier {
        ConfiguredHostOnboardingDryRunCheckVerifier {
            docker_bin_override: Some(docker_bin),
            runner_registry: None,
            static_platforms: None,
            static_capacity_groups: None,
        }
    }

    /// Build a configured verifier inspecting live host platforms from an explicit
    /// [`RunnerBackendRegistry`] (Round-7 P2-2).
    pub fn with_runner_registry(
        registry: Arc<RunnerBackendRegistry>,
        capacity_groups: BTreeMap<String, CapacityGroupBudget>,
    ) -> ConfiguredHostOnboardingDryRunCheckVerifier {
        ConfiguredHostOnboardingDryRunCheckVerifier {
            docker_bin_override: None,
            runner_registry: Some((registry, capacity_groups)),
            static_platforms: None,
            static_capacity_groups: None,
        }
    }

    /// Build a configured verifier validating v2 receipts against explicit inspected platform
    /// descriptors (Round-7 P2-2).
    pub fn with_static_platforms(
        platforms: Vec<RunnerPlatformDescriptor>,
    ) -> ConfiguredHostOnboardingDryRunCheckVerifier {
        ConfiguredHostOnboardingDryRunCheckVerifier {
            docker_bin_override: None,
            runner_registry: None,
            static_platforms: Some(platforms),
            static_capacity_groups: None,
        }
    }
}

/// Configured variant of [`HostOnboardingDryRunCheckVerifier`] allowing explicit live platform
/// probing sources (`RunnerBackendRegistry`, `docker_bin_override`, or pre-inspected descriptors).
pub struct ConfiguredHostOnboardingDryRunCheckVerifier {
    docker_bin_override: Option<PathBuf>,
    runner_registry: Option<(Arc<RunnerBackendRegistry>, BTreeMap<String, CapacityGroupBudget>)>,
    static_platforms: Option<Vec<RunnerPlatformDescriptor>>,
    static_capacity_groups: Option<BTreeMap<String, CapacityGroupBudget>>,
}

#[allow(clippy::too_many_arguments)]
fn verify_host_dry_run_checks_impl(
    docker_bin_override: Option<&Path>,
    runner_registry: Option<&(Arc<RunnerBackendRegistry>, BTreeMap<String, CapacityGroupBudget>)>,
    static_platforms: Option<&[RunnerPlatformDescriptor]>,
    static_capacity_groups: Option<&BTreeMap<String, CapacityGroupBudget>>,
    state_dir: &Path,
    owner: &str,
    repo: &str,
    expected_base_sha: &str,
    expected_repo_toml_sha256: &str,
    repo_cfg: &RepoConfig,
    expected_extra_files_sha256: Option<&str>,
    expected_publish_base_checks: Option<bool>,
    expected_git_host: Option<&GitHostId>,
    expected_repo_default_branch: Option<&str>,
) -> Result<String, String> {
    let pinned_ws =
        resolve_console_pinned_workspace(state_dir, owner, repo, expected_base_sha, None);
    // Round-9 P2-3: Probe live host Execution platforms lazily AFTER the receipt lock is held
    // inside `verify_onboarding_dry_run_receipt_shared` so concurrent v2 bundle publication can
    // never race past live platform & capacity revalidation!
    let probe_live_host = || -> Result<LiveHostPlatformsAndBudgets, String> {
        if let Some(static_p) = static_platforms {
            Ok((static_p.to_vec(), static_capacity_groups.cloned()))
        } else if let Some((registry, capacity_groups)) = runner_registry {
            let ctx =
                inspect_host_platforms_from_registry_blocking(registry, capacity_groups.clone())?;
            Ok((ctx.platforms, Some(ctx.capacity_groups)))
        } else {
            let ctx = inspect_host_platforms_for_onboarding_blocking(
                Some(state_dir),
                docker_bin_override.map(Path::to_path_buf),
                None,
                None,
            )?;
            Ok((ctx.platforms, Some(ctx.capacity_groups)))
        }
    };
    let verified = verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
        state_dir,
        owner,
        repo,
        expected_base_sha,
        expected_tsf_toml_sha256: expected_repo_toml_sha256,
        repo_cfg,
        expected_extra_files_sha256,
        expected_publish_base_checks,
        expected_plan: None,
        pinned_workspace_root: pinned_ws.as_deref(),
        live_host_platforms: None,
        live_capacity_groups: None,
        live_host_probe: Some(&probe_live_host),
        expected_git_host,
        expected_repo_default_branch,
        live_default_branch_probe: None,
    })?;
    Ok(verified.evidence_commitment_sha256)
}

impl OnboardingDryRunCheckVerifier for HostOnboardingDryRunCheckVerifier {
    fn verify_dry_run_checks(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
        expected_base_sha: &str,
        expected_repo_toml_sha256: &str,
        repo_cfg: &RepoConfig,
    ) -> Result<String, String> {
        self.verify_dry_run_checks_with_git_host(
            state_dir,
            owner,
            repo,
            expected_base_sha,
            expected_repo_toml_sha256,
            repo_cfg,
            None,
            None,
            None,
        )
    }

    fn verify_dry_run_checks_with_context(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
        expected_base_sha: &str,
        expected_repo_toml_sha256: &str,
        repo_cfg: &RepoConfig,
        expected_extra_files_sha256: Option<&str>,
        expected_publish_base_checks: Option<bool>,
    ) -> Result<String, String> {
        self.verify_dry_run_checks_with_git_host(
            state_dir,
            owner,
            repo,
            expected_base_sha,
            expected_repo_toml_sha256,
            repo_cfg,
            expected_extra_files_sha256,
            expected_publish_base_checks,
            None,
        )
    }

    fn verify_dry_run_checks_with_git_host(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
        expected_base_sha: &str,
        expected_repo_toml_sha256: &str,
        repo_cfg: &RepoConfig,
        expected_extra_files_sha256: Option<&str>,
        expected_publish_base_checks: Option<bool>,
        expected_git_host: Option<&GitHostId>,
    ) -> Result<String, String> {
        self.verify_dry_run_checks_with_repo_context(
            state_dir,
            owner,
            repo,
            expected_base_sha,
            expected_repo_toml_sha256,
            repo_cfg,
            expected_extra_files_sha256,
            expected_publish_base_checks,
            expected_git_host,
            None,
        )
    }

    fn verify_dry_run_checks_with_repo_context(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
        expected_base_sha: &str,
        expected_repo_toml_sha256: &str,
        repo_cfg: &RepoConfig,
        expected_extra_files_sha256: Option<&str>,
        expected_publish_base_checks: Option<bool>,
        expected_git_host: Option<&GitHostId>,
        expected_repo_default_branch: Option<&str>,
    ) -> Result<String, String> {
        verify_host_dry_run_checks_impl(
            None,
            None,
            None,
            None,
            state_dir,
            owner,
            repo,
            expected_base_sha,
            expected_repo_toml_sha256,
            repo_cfg,
            expected_extra_files_sha256,
            expected_publish_base_checks,
            expected_git_host,
            expected_repo_default_branch,
        )
    }
}

impl OnboardingDryRunCheckVerifier for ConfiguredHostOnboardingDryRunCheckVerifier {
    fn verify_dry_run_checks(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
        expected_base_sha: &str,
        expected_repo_toml_sha256: &str,
        repo_cfg: &RepoConfig,
    ) -> Result<String, String> {
        self.verify_dry_run_checks_with_git_host(
            state_dir,
            owner,
            repo,
            expected_base_sha,
            expected_repo_toml_sha256,
            repo_cfg,
            None,
            None,
            None,
        )
    }

    fn verify_dry_run_checks_with_context(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
        expected_base_sha: &str,
        expected_repo_toml_sha256: &str,
        repo_cfg: &RepoConfig,
        expected_extra_files_sha256: Option<&str>,
        expected_publish_base_checks: Option<bool>,
    ) -> Result<String, String> {
        self.verify_dry_run_checks_with_git_host(
            state_dir,
            owner,
            repo,
            expected_base_sha,
            expected_repo_toml_sha256,
            repo_cfg,
            expected_extra_files_sha256,
            expected_publish_base_checks,
            None,
        )
    }

    fn verify_dry_run_checks_with_git_host(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
        expected_base_sha: &str,
        expected_repo_toml_sha256: &str,
        repo_cfg: &RepoConfig,
        expected_extra_files_sha256: Option<&str>,
        expected_publish_base_checks: Option<bool>,
        expected_git_host: Option<&GitHostId>,
    ) -> Result<String, String> {
        self.verify_dry_run_checks_with_repo_context(
            state_dir,
            owner,
            repo,
            expected_base_sha,
            expected_repo_toml_sha256,
            repo_cfg,
            expected_extra_files_sha256,
            expected_publish_base_checks,
            expected_git_host,
            None,
        )
    }

    fn verify_dry_run_checks_with_repo_context(
        &self,
        state_dir: &Path,
        owner: &str,
        repo: &str,
        expected_base_sha: &str,
        expected_repo_toml_sha256: &str,
        repo_cfg: &RepoConfig,
        expected_extra_files_sha256: Option<&str>,
        expected_publish_base_checks: Option<bool>,
        expected_git_host: Option<&GitHostId>,
        expected_repo_default_branch: Option<&str>,
    ) -> Result<String, String> {
        verify_host_dry_run_checks_impl(
            self.docker_bin_override.as_deref(),
            self.runner_registry.as_ref(),
            self.static_platforms.as_deref(),
            self.static_capacity_groups.as_ref(),
            state_dir,
            owner,
            repo,
            expected_base_sha,
            expected_repo_toml_sha256,
            repo_cfg,
            expected_extra_files_sha256,
            expected_publish_base_checks,
            expected_git_host,
            expected_repo_default_branch,
        )
    }
}

/// Compute the final `onboarding.enroll` `validation_evidence_sha256` binding:
/// 1. `.tsf.toml` + `ProjectEntry` cross-config validation (`RepoConfig::validate_against_project`)
/// 2. Disposable dry-run `projects.toml` merge validation
/// 3. Live `dry_run: true` GitHub Rulesets & Immutable Releases preview
/// 4. Verified isolated disposable Runner `[preflight]` + `[[checks]]` pass receipt at pinned `base_sha`
/// 5. Sorted `(slug, head_sha, tsf_toml_sha256)` tuples for every `CompanionWorking` repo (P1 #5)
pub fn compute_enrollment_validation_evidence_with_companions(
    repo_toml: &str,
    project_entry: &ProjectEntry,
    rulesets_preview: &[RepoProtectionReport],
    dry_run_registry_sha256: &str,
    dry_run_checks_sha256: &str,
    companion_evidence: &[(String, String, String)],
) -> Result<String, Vec<String>> {
    compute_shared_enrollment_validation_evidence_with_companions(
        repo_toml,
        project_entry,
        rulesets_preview,
        dry_run_registry_sha256,
        dry_run_checks_sha256,
        companion_evidence,
    )
}

/// Convenience wrapper for single-repo (no `CompanionWorking` repos) enrollment validation evidence.
pub fn compute_enrollment_validation_evidence(
    repo_toml: &str,
    project_entry: &ProjectEntry,
    rulesets_preview: &[RepoProtectionReport],
    dry_run_registry_sha256: &str,
    dry_run_checks_sha256: &str,
) -> Result<String, Vec<String>> {
    compute_shared_enrollment_validation_evidence(
        repo_toml,
        project_entry,
        rulesets_preview,
        dry_run_registry_sha256,
        dry_run_checks_sha256,
    )
}

/// Load authoritative `app_ids_by_owner` live from `<state_dir>/host.toml` when present
/// (failing closed if `host.toml` exists on disk but cannot be read/parsed), otherwise falling
/// back to `cached`. Prevents stale in-memory App IDs from bypassing `policy_revision` drift checks
/// after `host.toml` rotation in a long-running `tsf ingress` or `tsf console helper` process.
pub(crate) fn resolve_live_app_ids_by_owner(
    state_dir: Option<&Path>,
    cached: &BTreeMap<String, u64>,
) -> Result<BTreeMap<String, u64>, String> {
    if let Some(dir) = state_dir {
        let host_path = dir.join("host.toml");
        match fs::symlink_metadata(&host_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "failed to stat {}: {e}",
                    host_path.display()
                ));
            }
            Ok(_) => {
                let raw = fs::read_to_string(&host_path).map_err(|e| {
                    format!("failed to read {}: {e}", host_path.display())
                })?;
                let host_cfg = tsf_policy::config::HostConfig::from_toml_str(&raw).map_err(|e| {
                    format!("failed to parse {}: {e}", host_path.display())
                })?;
                return Ok(host_cfg.github.app_ids_by_owner());
            }
        }
    }
    Ok(cached.clone())
}

/// Deterministic effective protection policy revision for `onboarding.enroll` (Spec §6.2):
/// binds `autonomy_mode` and each repository's `(full_name, role, app_integration_id)` so any
/// host policy or GitHub App ID change between Approval Card #2 creation and execution is rejected
/// fail-closed before mutating GitHub Rulesets or `projects.toml`.
pub fn compute_enrollment_policy_revision(
    entry: &ProjectEntry,
    app_ids_by_owner: &BTreeMap<String, u64>,
) -> String {
    let mut repo_bindings: Vec<serde_json::Value> = entry
        .repos
        .iter()
        .map(|r| {
            let app_id = r
                .effective_owner_and_name()
                .and_then(|(owner, _)| app_ids_by_owner.get(&owner.to_ascii_lowercase()).copied());
            json!({
                "repo": r.full_name().to_ascii_lowercase(),
                "role": r.role,
                "app_integration_id": app_id,
            })
        })
        .collect();
    repo_bindings.sort_by(|a, b| a["repo"].as_str().cmp(&b["repo"].as_str()));
    let material = json!({
        "version": "tsf-enrollment-policy-v1",
        "autonomy_mode": entry.autonomy_mode,
        "repos": repo_bindings,
    });
    let bytes = serde_json::to_vec(&material).expect("policy revision JSON");
    format!("sha256:{}", sha256_hex(&bytes))
}

/// Parameters for constructing canonical Approval Card #2 (`onboarding.enroll`, Spec §6.2).
pub struct OnboardingEnrollProposalRequest<'a> {
    pub session_id: &'a str,
    pub turn_id: Option<String>,
    pub origin: tsf_policy::console_contracts::ProposalOrigin,
    pub entry: &'a ProjectEntry,
    pub expected_base_sha: &'a str,
    pub authorized_principal: &'a str,
    pub now_ms: i64,
}

/// Construct canonical Approval Card #2 (`onboarding.enroll`) proposal + manifest parameters
/// from verified live HEAD, pinned `.tsf.toml`, disposable Runner `[preflight]`+`[[checks]]`
/// receipt, live `dry_run: true` GitHub Rulesets preview, and live `projects.toml` CAS diff
/// (Spec §6.2).
pub async fn build_onboarding_enroll_approval_params(
    state: &UiConsoleState,
    req: OnboardingEnrollProposalRequest<'_>,
) -> Result<CreateProposalAndApprovalParams, String> {
    let OnboardingEnrollProposalRequest {
        session_id,
        turn_id,
        origin,
        entry,
        expected_base_sha,
        authorized_principal,
        now_ms,
    } = req;
        let base_sha = expected_base_sha.trim();
        if !is_valid_40_hex_sha(base_sha) {
            return Err(format!(
                "onboarding.enroll requires a valid 40-hex base_sha (got '{base_sha}')"
            ));
        }
        let Some(state_dir) = state.state_dir.clone() else {
            return Err("host state_dir not configured".into());
        };
        let Some(ruleset_reconciler) = state.ruleset_reconciler.clone() else {
            return Err(
                "GitHub ruleset/branch-protection reconciler is not configured".into(),
            );
        };
        let Some(primary_repo) = entry.repos.iter().find(|r| r.role == RepoRole::Primary) else {
            return Err("onboarding.enroll requires a primary repository".into());
        };
        let Some((primary_owner_str, primary_name_str)) = primary_repo.effective_owner_and_name()
        else {
            return Err(format!(
                "onboarding.enroll primary repository '{}' is missing valid owner/name",
                primary_repo.full_name()
            ));
        };
        if entry.autonomy_mode == AutonomyMode::AutonomousSquash {
            return Err("graduation into autonomous_squash is CLI-only".into());
        }
        // P1 #5 & Round-11 P1-1: Enforce ADR-0015 TestFlight validation AND validate every
        // repository's `git_host` (primary + all companions) BEFORE calling GitHub HEAD/companion
        // verifiers or GitHub rulesets preview APIs!
        validate_project_entry_testflight(entry)?;
        validate_project_repos_github_only(entry)?;

        let verified_head = state
            .repo_head_verifier
            .verify_live_head_and_tsf_toml(primary_owner_str, primary_name_str, base_sha)
            .await?;
        if !verified_head.head_sha.eq_ignore_ascii_case(base_sha) {
            return Err(format!(
                "live default-branch '{}' HEAD '{}' does not match base_sha '{base_sha}'",
                verified_head.default_branch, verified_head.head_sha
            ));
        }
        let parsed_repo_cfg = RepoConfig::from_toml_str(&verified_head.tsf_toml_raw)
            .map_err(|e| format!("pinned .tsf.toml parse/validation failed: {e}"))?;
        parsed_repo_cfg
            .validate_against_project(entry)
            .map_err(|e| format!("cross-config validation failed: {e}"))?;

        // P1 #5: Validate EVERY `CompanionWorking` repository's `.tsf.toml` against `entry`
        // AND collect sorted `(slug, head_sha, tsf_toml_sha256)` tuples to bind cryptographically
        // into `manifest.validation_evidence_sha256`!
        let mut companion_evidence: Vec<(String, String, String)> = Vec::new();
        for companion_repo in entry
            .repos
            .iter()
            .filter(|r| r.role == RepoRole::CompanionWorking)
        {
            let companion_slug = companion_repo.full_name();
            let Some((comp_owner, comp_name)) = companion_repo.effective_owner_and_name() else {
                return Err(format!(
                    "companion_working repository '{companion_slug}' is missing valid owner/name"
                ));
            };
            let companion_head = state
                .repo_head_verifier
                .verify_companion_repo_tsf_toml(comp_owner, comp_name)
                .await
                .map_err(|reason| {
                    format!(
                        "companion_working repository '{companion_slug}' .tsf.toml verification failed: {reason}"
                    )
                })?;
            let companion_head_sha = companion_head.head_sha.trim().to_ascii_lowercase();
            if !is_valid_40_hex_sha(&companion_head_sha) {
                return Err(format!(
                    "companion_working repository '{companion_slug}' returned invalid 40-hex head_sha '{}'",
                    companion_head.head_sha
                ));
            }
            let companion_sha = sha256_hex(companion_head.tsf_toml_raw.as_bytes());
            if companion_sha != companion_head.tsf_toml_sha256 {
                return Err(format!(
                    "companion_working repository '{companion_slug}' .tsf.toml digest mismatch"
                ));
            }
            let companion_cfg = RepoConfig::from_toml_str(&companion_head.tsf_toml_raw)
                .map_err(|e| {
                    format!(
                        "companion_working repository '{companion_slug}' .tsf.toml parse/validation failed: {e}"
                    )
                })?;
            companion_cfg.validate_against_project(entry).map_err(|e| {
                format!(
                    "companion_working repository '{companion_slug}' cross-config validation failed: {e}"
                )
            })?;
            companion_evidence.push((
                companion_slug.to_ascii_lowercase(),
                companion_head_sha,
                companion_sha,
            ));
        }
        companion_evidence.sort();

        let dry_run_check_verifier = Arc::clone(&state.dry_run_check_verifier);
        let app_ids_by_owner =
            resolve_live_app_ids_by_owner(Some(&state_dir), &state.app_ids_by_owner)?;
        let app_ids_for_policy = app_ids_by_owner.clone();
        let entry_clone = entry.clone();
        let owner_clone = primary_owner_str.to_string();
        let repo_clone = primary_name_str.to_string();
        let base_sha_owned = base_sha.to_string();
        let tsf_toml_raw = verified_head.tsf_toml_raw.clone();
        let tsf_toml_sha = verified_head.tsf_toml_sha256.clone();
        let live_default_branch_owned = verified_head.default_branch.clone();

        let (current_rev, canonical_diff, validation_evidence_sha) = tokio::task::spawn_blocking(
            move || -> Result<(String, String, String), String> {
                // P1-1: Post-merge enrollment MUST enforce the canonical empty extra-file overlay
                // digest so an unmerged draft overlay (e.g. draft `AGENTS.md`) cannot authorize
                // enrollment of a HEAD missing that file!
                let empty_extra_sha = empty_onboarding_extra_files_sha256();
                let expected_git_host = resolve_project_primary_git_host(&entry_clone)?;
                let dry_run_checks_sha = dry_run_check_verifier.verify_dry_run_checks_with_repo_context(
                    &state_dir,
                    &owner_clone,
                    &repo_clone,
                    &base_sha_owned,
                    &tsf_toml_sha,
                    &parsed_repo_cfg,
                    Some(&empty_extra_sha),
                    Some(entry_clone.ci.publish_base_checks),
                    Some(&expected_git_host),
                    Some(&live_default_branch_owned),
                )?;
                let preview_reports = preview_onboarding_rulesets(
                    &entry_clone,
                    ruleset_reconciler.as_ref(),
                    &app_ids_by_owner,
                )
                .map_err(|errs| errs.join("; "))?;

                let (mut cfg, current_raw, current_rev) =
                    match read_projects_toml_raw_and_rev(&state_dir) {
                        Ok(v) => v,
                        Err((StatusCode::NOT_FOUND, _)) => (
                            ProjectsConfig {
                                version: 1,
                                projects: Vec::new(),
                            },
                            String::new(),
                            projects_registry_revision(None),
                        ),
                        Err((_, m)) => return Err(m),
                    };
                if cfg
                    .projects
                    .iter()
                    .any(|p| p.project_id == entry_clone.project_id)
                {
                    return Err(format!(
                        "project '{}' is already enrolled in projects.toml",
                        entry_clone.project_id
                    ));
                }
                cfg.projects.push(entry_clone.clone());
                let after_toml = cfg
                    .to_toml_string()
                    .map_err(|e| format!("invalid projects.toml: {e}"))?;
                let canonical_diff =
                    render_projects_toml_canonical_diff(&current_raw, &after_toml);
                if canonical_diff.is_empty() {
                    return Err("onboarding.enroll produced an empty canonical diff".into());
                }
                let dry_run_registry_sha = sha256_hex(after_toml.as_bytes());
                let evidence = compute_enrollment_validation_evidence_with_companions(
                    &tsf_toml_raw,
                    &entry_clone,
                    &preview_reports,
                    &dry_run_registry_sha,
                    &dry_run_checks_sha,
                    &companion_evidence,
                )
                .map_err(|errs| errs.join("; "))?;
                Ok((current_rev, canonical_diff, evidence))
            },
        )
        .await
        .map_err(|e| format!("failed to build onboarding enrollment proposal: {e}"))??;

        let canonical_payload = serde_json::to_string(entry)
            .map_err(|e| format!("failed to serialize ProjectEntry payload: {e}"))?;
        let target = format!("{}:{primary_owner_str}/{primary_name_str}", entry.project_id);
        let policy_revision = compute_enrollment_policy_revision(entry, &app_ids_for_policy);
        Ok(CreateProposalAndApprovalParams {
            session_id: session_id.into(),
            turn_id,
            origin,
            proposal_kind: tsf_policy::console_contracts::ProposalKind::ConfigChange,
            operation: "onboarding.enroll".into(),
            target,
            base_sha: Some(base_sha.to_string()),
            diff_text: Some(canonical_diff),
            canonical_payload,
            validation_evidence_sha256: Some(validation_evidence_sha),
            registry_revision: Some(current_rev),
            policy_revision: Some(policy_revision),
            summary: format!(
                "Enroll project '{}' ({primary_owner_str}/{primary_name_str}) at pinned commit {}",
                entry.project_id, base_sha
            ),
            authorized_principal: authorized_principal.into(),
            required_authority: tsf_policy::console_contracts::RequiredAuthority::LocalUds,
            now_ms,
        })
    }

/// Run live `dry_run: true` GitHub Rulesets & Immutable Releases previews for every repository in
/// `entry.repos`, returning reports in deterministic canonical order (Spec §6.2).
pub fn preview_onboarding_rulesets(
    entry: &ProjectEntry,
    reconciler: &dyn tsf_activities::automerge::RulesetProtectionReconciler,
    app_ids_by_owner: &BTreeMap<String, u64>,
) -> Result<Vec<RepoProtectionReport>, Vec<String>> {
    // Round-11 P1-1: Validate every repository's `git_host` (primary + all companions) BEFORE
    // routing any repository through GitHub-specific rulesets preview APIs!
    validate_project_repos_github_only(entry).map_err(|e| vec![e])?;
    let mut reports = Vec::with_capacity(entry.repos.len());
    let mut errors = Vec::new();
    for repo_entry in &entry.repos {
        let Some((owner, name)) = repo_entry.effective_owner_and_name() else {
            errors.push(format!(
                "repository '{}' is missing valid owner/name for rulesets preview",
                repo_entry.full_name()
            ));
            continue;
        };
        let app_integration_id = app_ids_by_owner
            .get(&owner.to_ascii_lowercase())
            .copied();
        match reconciler.reconcile_protections(&ReconcileRepoProtectionsRequest {
            owner: owner.to_string(),
            repo: name.to_string(),
            role: repo_entry.role,
            autonomy_mode: entry.autonomy_mode,
            app_integration_id,
            merge_method: tsf_policy::config::MergeMethod::default(),
            dry_run: true,
        }) {
            Ok(report) => reports.push(report),
            Err(err) => errors.push(format!(
                "dry-run GitHub rulesets/immutable-releases preview failed for '{}': {err}",
                repo_entry.full_name()
            )),
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    reports.sort_by(|a, b| a.repo.cmp(&b.repo));
    Ok(reports)
}

/// Disposable dry-run merge validation of `entry` against the current `projects.toml` in
/// `state_dir` (without mutating disk), returning the SHA-256 of the candidate `projects.toml`.
pub fn dry_run_onboarding_registry_merge(
    state_dir: &Path,
    entry: &ProjectEntry,
) -> Result<String, Vec<String>> {
    let mut cfg = match read_projects_toml_raw_and_rev(state_dir) {
        Ok((cfg, _, _)) => cfg,
        Err((StatusCode::NOT_FOUND, _)) => ProjectsConfig {
            version: 1,
            projects: Vec::new(),
        },
        Err((_, msg)) => return Err(vec![msg]),
    };
    if cfg.projects.iter().any(|p| p.project_id == entry.project_id) {
        return Err(vec![format!(
            "dry-run registry check failed: project '{}' is already enrolled in projects.toml",
            entry.project_id
        )]);
    }
    cfg.projects.push(entry.clone());
    let rendered = cfg
        .to_toml_string()
        .map_err(|e| vec![format!("dry-run projects.toml merge validation error: {e}")])?;
    Ok(sha256_hex(rendered.as_bytes()))
}

/// Shared onboarding validation helper used by BOTH `POST /local/v1/onboarding/validate` and
/// `onboarding.enroll` / `projects.enroll` (Spec §6.2):
/// - Parses and validates `.tsf.toml` (`RepoConfig::from_toml_str`).
/// - When `project_entry` is supplied (ALWAYS required for `onboarding.enroll`), validates the
///   `ProjectEntry` via `ProjectsConfig::to_toml_string()`, runs
///   `RepoConfig::validate_against_project(entry)`, binds disposable dry-run registry merge
///   evidence (`dry_run_registry_sha256`), and binds the live `dry_run: true` GitHub Rulesets &
///   Immutable Releases preview (`rulesets_preview`).
/// - Computes a canonical SHA-256 evidence digest binding all four artifacts fail-closed.
pub fn validate_onboarding_configs(
    repo_toml: &str,
    project_entry: Option<&ProjectEntry>,
    rulesets_preview: Option<&[RepoProtectionReport]>,
    dry_run_registry_sha256: Option<&str>,
) -> Result<String, Vec<String>> {
    validate_onboarding_configs_evidence(
        repo_toml,
        project_entry,
        rulesets_preview,
        dry_run_registry_sha256,
    )
}

pub async fn handle_onboarding_validate(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingValidateRequest>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::RepoOnboardingPreEnrollment) {
        return resp;
    }

    let parsed_entry = match req
        .project_entry_toml
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw_entry) => match parse_project_entry_toml(raw_entry) {
            Ok(entry) => Ok(Some(entry)),
            Err(err) => Err(err),
        },
        None => Ok(None),
    };

    let res = match parsed_entry {
        Ok(None) => validate_onboarding_configs(&req.repo_toml, None, None, None),
        Ok(Some(entry)) => {
            // Round-22 Standards P2-2: Validate ALL repository providers (`git_host`) BEFORE
            // making ANY GitHub rulesets preview, GitHub HEAD check, or companion lookup!
            if let Err(host_err) = validate_project_repos_github_only(&entry) {
                return json_no_store(
                    StatusCode::OK,
                    &OnboardingValidateResponse {
                        valid: false,
                        errors: vec![host_err],
                        validation_evidence_sha256: None,
                    },
                );
            }
            let mut errors = Vec::new();
            let preview_reports = match state.ruleset_reconciler.clone() {
                Some(reconciler) => {
                    let cached_app_ids = state.app_ids_by_owner.clone();
                    let state_dir_for_ids = state.state_dir.clone();
                    let entry_clone = entry.clone();
                    match tokio::task::spawn_blocking(move || {
                        let live_ids = resolve_live_app_ids_by_owner(
                            state_dir_for_ids.as_deref(),
                            &cached_app_ids,
                        )
                        .map_err(|e| vec![e])?;
                        preview_onboarding_rulesets(&entry_clone, reconciler.as_ref(), &live_ids)
                    })
                    .await
                    {
                        Ok(Ok(reports)) => Some(reports),
                        Ok(Err(errs)) => {
                            errors.extend(errs);
                            None
                        }
                        Err(err) => {
                            errors.push(format!("rulesets preview task failed: {err}"));
                            None
                        }
                    }
                }
                None => {
                    errors.push(
                        "GitHub ruleset/branch-protection reconciler is not configured for onboarding validation"
                            .into(),
                    );
                    None
                }
            };
            let dry_run_sha = match state.state_dir.clone() {
                Some(state_dir) => {
                    let entry_clone = entry.clone();
                    match tokio::task::spawn_blocking(move || {
                        dry_run_onboarding_registry_merge(&state_dir, &entry_clone)
                    })
                    .await
                    {
                        Ok(Ok(sha)) => Some(sha),
                        Ok(Err(errs)) => {
                            errors.extend(errs);
                            None
                        }
                        Err(err) => {
                            errors.push(format!("dry-run registry validation task failed: {err}"));
                            None
                        }
                    }
                }
                None => {
                    errors.push(
                        "host state_dir is not configured for disposable dry-run projects.toml validation"
                            .into(),
                    );
                    None
                }
            };
            let base_sha_opt = req
                .base_sha
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let dry_run_checks_sha = if let Some(ref base_sha) = base_sha_opt {
                if !is_valid_40_hex_sha(base_sha) {
                    errors.push(format!(
                        "base_sha must be a 40-hex commit SHA (got '{base_sha}')"
                    ));
                    None
                } else {
                    match (
                        state.state_dir.clone(),
                        entry.repos.iter().find(|r| r.role == RepoRole::Primary),
                        RepoConfig::from_toml_str(&req.repo_toml),
                    ) {
                        (Some(state_dir), Some(primary), Ok(repo_cfg)) => {
                            if let Some((p_owner, p_name)) = primary.effective_owner_and_name() {
                                let verifier = Arc::clone(&state.dry_run_check_verifier);
                                let owner = p_owner.to_string();
                                let repo = p_name.to_string();
                                let sha_owned = base_sha.clone();
                                let repo_toml_sha = sha256_hex(req.repo_toml.as_bytes());
                                let publish_base_checks = entry.ci.publish_base_checks;
                                let entry_for_git_host = entry.clone();
                                // Round-21 Standards P2-3 & Round-22 Standards P2-1: Verify live
                                // default-branch HEAD AND committed `.tsf.toml` digest at `base_sha`
                                // BEFORE certifying enrollment readiness on `/onboarding/validate`,
                                // propagating HEAD verification errors and rejecting unmerged
                                // `.tsf.toml` overlays that `onboarding.enroll` would reject!
                                let live_default_branch = match state
                                    .repo_head_verifier
                                    .verify_live_head_and_tsf_toml(&owner, &repo, &sha_owned)
                                    .await
                                {
                                    Ok(head) => {
                                        if !head.head_sha.eq_ignore_ascii_case(&sha_owned) {
                                            errors.push(format!(
                                                "live default-branch '{}' HEAD '{}' does not match base_sha '{sha_owned}'",
                                                head.default_branch, head.head_sha
                                            ));
                                        }
                                        let committed_toml_sha =
                                            sha256_hex(head.tsf_toml_raw.as_bytes());
                                        if committed_toml_sha != repo_toml_sha
                                            || !head
                                                .tsf_toml_sha256
                                                .eq_ignore_ascii_case(&repo_toml_sha)
                                        {
                                            errors.push(format!(
                                                "candidate repo_toml digest '{repo_toml_sha}' does not match committed '.tsf.toml' at '{owner}/{repo}@{sha_owned}' ('{committed_toml_sha}'); merge the config PR before enrollment validation"
                                            ));
                                        }
                                        Some(head.default_branch)
                                    }
                                    Err(reason) => {
                                        errors.push(format!(
                                            "live repo HEAD / .tsf.toml verification failed for '{owner}/{repo}@{sha_owned}': {reason}"
                                        ));
                                        None
                                    }
                                };
                                match tokio::task::spawn_blocking(move || {
                                    let empty_extra_sha = empty_onboarding_extra_files_sha256();
                                    let expected_git_host =
                                        resolve_project_primary_git_host(&entry_for_git_host)?;
                                    verifier.verify_dry_run_checks_with_repo_context(
                                        &state_dir,
                                        &owner,
                                        &repo,
                                        &sha_owned,
                                        &repo_toml_sha,
                                        &repo_cfg,
                                        Some(&empty_extra_sha),
                                        Some(publish_base_checks),
                                        Some(&expected_git_host),
                                        live_default_branch.as_deref(),
                                    )
                                })
                                .await
                                {
                                    Ok(Ok(digest)) => Some(digest),
                                    Ok(Err(reason)) => {
                                        errors.push(reason);
                                        None
                                    }
                                    Err(err) => {
                                        errors.push(format!(
                                            "disposable Runner dry-run receipt check failed: {err}"
                                        ));
                                        None
                                    }
                                }
                            } else {
                                errors.push(format!(
                                    "primary repository '{}' is missing valid owner/name",
                                    primary.full_name()
                                ));
                                None
                            }
                        }
                        (None, _, _) => {
                            errors.push(
                                "host state_dir is not configured for disposable Runner receipt verification"
                                    .into(),
                            );
                            None
                        }
                        (_, None, _) => {
                            errors.push(
                                "project_entry_toml must include a primary repository".into(),
                            );
                            None
                        }
                        (_, _, Err(_)) => None,
                    }
                }
            } else {
                None
            };

            let companion_evidence_opt = if base_sha_opt.is_some() {
                let mut collected: Vec<(String, String, String)> = Vec::new();
                let mut comp_ok = true;
                for companion_repo in entry
                    .repos
                    .iter()
                    .filter(|r| r.role == RepoRole::CompanionWorking)
                {
                    let companion_slug = companion_repo.full_name();
                    if let Err(host_err) = validate_project_repos_github_only(&entry) {
                        errors.push(host_err);
                        comp_ok = false;
                        break;
                    }
                    let Some((comp_owner, comp_name)) = companion_repo.effective_owner_and_name()
                    else {
                        errors.push(format!(
                            "companion_working repository '{companion_slug}' is missing valid owner/name"
                        ));
                        comp_ok = false;
                        continue;
                    };
                    match state
                        .repo_head_verifier
                        .verify_companion_repo_tsf_toml(comp_owner, comp_name)
                        .await
                    {
                        Ok(head) => {
                            let head_sha = head.head_sha.trim().to_ascii_lowercase();
                            let toml_sha = sha256_hex(head.tsf_toml_raw.as_bytes());
                            if !is_valid_40_hex_sha(&head_sha) {
                                errors.push(format!(
                                    "companion_working repository '{companion_slug}' returned invalid 40-hex head_sha '{}'",
                                    head.head_sha
                                ));
                                comp_ok = false;
                            } else if toml_sha != head.tsf_toml_sha256 {
                                errors.push(format!(
                                    "companion_working repository '{companion_slug}' .tsf.toml digest mismatch"
                                ));
                                comp_ok = false;
                            } else {
                                match RepoConfig::from_toml_str(&head.tsf_toml_raw) {
                                    Ok(cfg) => {
                                        if let Err(err) = cfg.validate_against_project(&entry) {
                                            errors.push(format!(
                                                "companion_working repository '{companion_slug}' cross-config validation failed: {err}"
                                            ));
                                            comp_ok = false;
                                        } else {
                                            collected.push((
                                                companion_slug.to_ascii_lowercase(),
                                                head_sha,
                                                toml_sha,
                                            ));
                                        }
                                    }
                                    Err(err) => {
                                        errors.push(format!(
                                            "companion_working repository '{companion_slug}' .tsf.toml parse/validation failed: {err}"
                                        ));
                                        comp_ok = false;
                                    }
                                }
                            }
                        }
                        Err(reason) => {
                            errors.push(format!(
                                "companion_working repository '{companion_slug}' .tsf.toml verification failed: {reason}"
                            ));
                            comp_ok = false;
                        }
                    }
                }
                collected.sort();
                comp_ok.then_some(collected)
            } else {
                None
            };

            let combined = if base_sha_opt.is_some() {
                match (
                    preview_reports.as_deref(),
                    dry_run_sha.as_deref(),
                    dry_run_checks_sha.as_deref(),
                    companion_evidence_opt.as_deref(),
                ) {
                    (Some(previews), Some(reg_sha), Some(checks_sha), Some(companions)) => {
                        compute_enrollment_validation_evidence_with_companions(
                            &req.repo_toml,
                            &entry,
                            previews,
                            reg_sha,
                            checks_sha,
                            companions,
                        )
                    }
                    _ => match validate_onboarding_configs(
                        &req.repo_toml,
                        Some(&entry),
                        preview_reports.as_deref(),
                        dry_run_sha.as_deref(),
                    ) {
                        Ok(_) => Err(Vec::new()),
                        Err(errs) => Err(errs),
                    },
                }
            } else {
                validate_onboarding_configs(
                    &req.repo_toml,
                    Some(&entry),
                    preview_reports.as_deref(),
                    dry_run_sha.as_deref(),
                )
            };
            match combined {
                Ok(digest) if errors.is_empty() => Ok(digest),
                Ok(_) => Err(errors),
                Err(mut cfg_errs) => {
                    cfg_errs.extend(errors);
                    Err(cfg_errs)
                }
            }
        }
        Err(entry_err) => {
            let mut errors = match validate_onboarding_configs(&req.repo_toml, None, None, None) {
                Ok(_) => Vec::new(),
                Err(repo_errs) => repo_errs,
            };
            errors.push(entry_err);
            Err(errors)
        }
    };

    match res {
        Ok(evidence) => json_no_store(
            StatusCode::OK,
            &OnboardingValidateResponse {
                valid: true,
                validation_evidence_sha256: Some(evidence),
                errors: Vec::new(),
            },
        ),
        Err(errors) => json_no_store(
            StatusCode::OK,
            &OnboardingValidateResponse {
                valid: false,
                validation_evidence_sha256: None,
                errors,
            },
        ),
    }
}

fn canonical_inception_workflow_id(raw_id: &str) -> String {
    let trimmed = raw_id.trim();
    if trimmed.starts_with("workitem/inception/") {
        trimmed.to_string()
    } else {
        workitem_inception_workflow_id(trimmed)
    }
}

/// `POST /local/v1/inception/{id}/authorize-enroll` — Local Mac UDS only (Spec §3.1, §3.4).
/// Authorizes greenfield inception slug selection & `projects.toml` enrollment by validating
/// against recorded `inception-options@1` candidates and signaling `WorkItemWorkflow::pick_inception_slug`.
pub async fn handle_authorize_inception_enroll(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(inception_id): AxumPath<String>,
    body: Option<Json<AuthorizeInceptionEnrollRequest>>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::InceptionEnrollProjectsToml) {
        return resp;
    }
    let Some(orchestrator) = state.orchestrator.clone() else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": format!("Temporal orchestrator unavailable to authorize inception '{inception_id}'"),
                "code": "orchestrator_unavailable",
            }),
        );
    };

    let req = body.map(|Json(r)| r).unwrap_or_default();
    let raw_id = inception_id.trim().to_string();
    let raw_choice = req
        .choice
        .as_deref()
        .or(req.slug.as_deref())
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    if raw_id.is_empty() || raw_choice.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "inception id and non-empty 'choice' (or 'slug') are required" }),
        );
    }
    let workflow_id = canonical_inception_workflow_id(&raw_id);

    let thread_id = req
        .thread_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| workflow_id.clone());

    let (candidates_opt, already_answered) = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let events = match guard.list_ui_thread_events(&thread_id, 50) {
            Ok(evts) => evts,
            Err(err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": format!("ledger error: {err}") }),
                );
            }
        };
        let inbox_st = match guard.get_ui_inbox_state(&thread_id) {
            Ok(st) => st,
            Err(err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": format!("ledger error: {err}") }),
                );
            }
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
        return conflict_response(
            format!("inception slug already selected for '{workflow_id}'"),
            "inception_already_selected",
            None,
            None,
            None,
        );
    }

    let selected_slug = if let Some(candidates) = candidates_opt {
        match resolve_inception_slug_choice(&raw_choice, &candidates) {
            Ok(picked) => picked.slug,
            Err(msg) => return json_no_store(StatusCode::BAD_REQUEST, &json!({ "error": msg })),
        }
    } else {
        raw_choice
    };

    if let Err(err) = orchestrator
        .pick_inception_slug(workflow_id.clone(), selected_slug.clone())
        .await
    {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": format!("failed to signal inception enrollment authorization: {err}") }),
        );
    }

    let now_ms = current_unix_ms();
    {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let _ = guard.record_ui_inbox_thread_reply(&thread_id, req.cursor_id, now_ms);
    }

    json_no_store(
        StatusCode::OK,
        &json!({
            "status": "authorized",
            "inception_id": raw_id,
            "workflow_id": workflow_id,
            "selected_slug": selected_slug,
            "authorized_by": caller.principal(),
        }),
    )
}

/// Render a deterministic, line-based canonical unified diff between `before_toml` and `after_toml`.
///
/// Used both when creating `projects.toml` approval proposals (`diff_text` / `diff_sha256`) and
/// inside `RegistryFlockGuard` immediately prior to committing `projects.toml` so the reviewed
/// diff is cryptographically bound to the exact executed mutation (Spec §1.6).
pub fn render_projects_toml_canonical_diff(before_toml: &str, after_toml: &str) -> String {
    if before_toml == after_toml {
        return String::new();
    }
    let a: Vec<&str> = before_toml.lines().collect();
    let b: Vec<&str> = after_toml.lines().collect();
    let n = a.len();
    let m = b.len();

    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            if a[i] == b[j] {
                dp[i][j] = dp[i + 1][j + 1] + 1;
            } else {
                dp[i][j] = dp[i + 1][j].max(dp[i][j + 1]);
            }
        }
    }

    let mut out = String::from("--- a/projects.toml\n+++ b/projects.toml\n");
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(' ');
            out.push_str(a[i]);
            out.push('\n');
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            out.push('-');
            out.push_str(a[i]);
            out.push('\n');
            i += 1;
        } else {
            out.push('+');
            out.push_str(b[j]);
            out.push('\n');
            j += 1;
        }
    }
    while i < n {
        out.push('-');
        out.push_str(a[i]);
        out.push('\n');
        i += 1;
    }
    while j < m {
        out.push('+');
        out.push_str(b[j]);
        out.push('\n');
        j += 1;
    }
    out
}

/// Exclusive per-approval OS `flock` guard (`<state_dir>/approval-locks/<approval_id>.lock`, `0600`)
/// fencing live approval execution (Phase-1 claim → execute → Phase-3 finalize) against concurrent
/// startup crash recovery in another process (e.g., `tsf ingress` vs `tsf console helper`).
pub struct ApprovalExecutionFlockGuard {
    file: fs::File,
}

impl ApprovalExecutionFlockGuard {
    pub fn lock_path(state_dir: &Path, approval_id: &str) -> Result<PathBuf, String> {
        let trimmed = approval_id.trim();
        if trimmed.is_empty()
            || trimmed.contains('/')
            || trimmed.contains('\\')
            || trimmed.contains("..")
            || trimmed.contains('\0')
        {
            return Err(format!("unsafe approval_id '{approval_id}'"));
        }
        Ok(state_dir
            .join("approval-locks")
            .join(format!("{trimmed}.lock")))
    }

    /// Attempt non-blocking exclusive OS `flock(LOCK_EX | LOCK_NB)`.
    ///
    /// Returns:
    /// - `Ok(Some(guard))` when the lock was acquired exclusively,
    /// - `Ok(None)` when another live process currently holds the lock (`EWOULDBLOCK`),
    /// - `Err(msg)` on invalid `approval_id` or OS/filesystem I/O error.
    pub fn try_acquire(state_dir: &Path, approval_id: &str) -> Result<Option<Self>, String> {
        let lock_path = Self::lock_path(state_dir, approval_id)?;
        let dir = lock_path
            .parent()
            .ok_or_else(|| "missing approval-locks parent directory".to_string())?;
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed to create approval-locks dir {}: {e}", dir.display()))?;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        let file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| format!("failed to open approval lock {}: {e}", lock_path.display()))?;
        let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));

        // SAFETY: `file` owns a valid open file descriptor for the lifetime of the guard.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(format!(
                "flock(LOCK_EX|LOCK_NB) failed on {}: {err}",
                lock_path.display()
            ));
        }
        Ok(Some(Self { file }))
    }
}

impl Drop for ApprovalExecutionFlockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.file` is a valid open file descriptor locked by `try_acquire`.
        unsafe {
            let _ = libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// Verified live default-branch HEAD commit and pinned `.tsf.toml` contents/SHA-256 for `onboarding.enroll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRepoHead {
    pub default_branch: String,
    pub head_sha: String,
    pub tsf_toml_raw: String,
    pub tsf_toml_sha256: String,
}

/// Live GitHub/git verifier enforced fail-closed before committing `onboarding.enroll` into `projects.toml`.
pub trait OnboardingRepoHeadVerifier: Send + Sync {
    fn verify_live_head_and_tsf_toml<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        expected_base_sha: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>>;

    /// Fetch and validate a `CompanionWorking` repository's `.tsf.toml` at its live default-branch
    /// HEAD (P1 #4). Defaults to calling [`Self::verify_live_head_and_tsf_toml`] with an empty
    /// `expected_base_sha` for test mocks that serve per-repo fixtures.
    fn verify_companion_repo_tsf_toml<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>> {
        self.verify_live_head_and_tsf_toml(owner, repo, "")
    }
    /// Return a handle pinned to a specific GitHub hostname (e.g. `"github.com"`) when supported
    /// by the underlying CLI client so ambient `GH_HOST` cannot redirect repo HEAD verification.
    fn pinned_to_hostname(&self, _hostname: &str) -> Option<Arc<dyn OnboardingRepoHeadVerifier>> {
        None
    }
}

/// Production [`OnboardingRepoHeadVerifier`] backed by the authenticated host `gh` CLI.
#[derive(Debug, Clone)]
pub struct LiveGhOnboardingRepoHeadVerifier {
    gh_bin: PathBuf,
    hostname: Option<String>,
}

impl Default for LiveGhOnboardingRepoHeadVerifier {
    fn default() -> Self {
        Self {
            gh_bin: GhCliOperatorClient::resolve_default().gh_bin().to_path_buf(),
            hostname: None,
        }
    }
}

impl LiveGhOnboardingRepoHeadVerifier {
    pub fn new(gh_bin: impl Into<PathBuf>) -> Self {
        Self {
            gh_bin: gh_bin.into(),
            hostname: None,
        }
    }

    pub fn with_hostname(mut self, hostname: impl Into<String>) -> Self {
        let host = hostname.into();
        let trimmed = host.trim();
        self.hostname = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
        self
    }

    fn verify_repo_head_blocking(
        &self,
        owner: &str,
        repo: &str,
        expected_base_sha: Option<&str>,
    ) -> Result<VerifiedRepoHead, String> {
        let mut operator = GhCliOperatorClient::new(&self.gh_bin, DEFAULT_OPERATOR_LOGIN);
        if let Some(host) = self.hostname.as_deref() {
            operator = operator.with_hostname(host);
        }
        let repo_json = operator
            .fetch_repo_metadata_json(owner, repo)
            .map_err(|e| format!("failed GitHub repo lookup for '{owner}/{repo}': {e}"))?;
        let default_branch = extract_exact_github_default_branch(owner, repo, &repo_json)?;

        let ref_endpoint = github_git_ref_head_endpoint(owner, repo, &default_branch);
        let ref_json = operator
            .fetch_git_ref_head_json(owner, repo, &ref_endpoint)
            .map_err(|e| format!("failed GitHub ref lookup for '{owner}/{repo}@{default_branch}': {e}"))?;
        let live_head_sha =
            parse_and_verify_github_git_ref_head(owner, repo, &default_branch, &ref_json)?;

        if let Some(expected_sha) = expected_base_sha
            && !live_head_sha.eq_ignore_ascii_case(expected_sha)
        {
            return Err(format!(
                "default branch '{default_branch}' HEAD for '{owner}/{repo}' moved: expected base_sha '{expected_sha}', live HEAD '{live_head_sha}'"
            ));
        }

        let target_ref = expected_base_sha.unwrap_or(live_head_sha.as_str());
        let raw_tsf_toml = operator
            .fetch_file_raw_at_ref(owner, repo, ".tsf.toml", target_ref)
            .map_err(|e| format!("failed to fetch .tsf.toml for '{owner}/{repo}@{target_ref}': {e}"))?;
        RepoConfig::from_toml_str(&raw_tsf_toml).map_err(|e| {
            format!("pinned .tsf.toml at '{owner}/{repo}@{target_ref}' failed validation: {e}")
        })?;
        let tsf_toml_sha256 = sha256_hex(raw_tsf_toml.as_bytes());
        Ok(VerifiedRepoHead {
            default_branch,
            head_sha: live_head_sha,
            tsf_toml_raw: raw_tsf_toml,
            tsf_toml_sha256,
        })
    }
}

impl OnboardingRepoHeadVerifier for LiveGhOnboardingRepoHeadVerifier {
    fn verify_live_head_and_tsf_toml<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        expected_base_sha: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>> {
        let verifier = self.clone();
        let owner = owner.to_string();
        let repo = repo.to_string();
        let expected_sha = expected_base_sha.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                verifier.verify_repo_head_blocking(&owner, &repo, Some(&expected_sha))
            })
            .await
            .map_err(|e| format!("live repo verification task failed: {e}"))?
        })
    }

    fn verify_companion_repo_tsf_toml<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedRepoHead, String>> + Send + 'a>> {
        let verifier = self.clone();
        let owner = owner.to_string();
        let repo = repo.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                verifier.verify_repo_head_blocking(&owner, &repo, None)
            })
            .await
            .map_err(|e| format!("live companion repo verification task failed: {e}"))?
        })
    }

    fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn OnboardingRepoHeadVerifier>> {
        Some(Arc::new(self.clone().with_hostname(hostname)))
    }
}

fn is_valid_40_hex_sha(sha: &str) -> bool {
    sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn read_projects_toml_raw_and_rev(
    state_dir: &Path,
) -> Result<(ProjectsConfig, String, String), (StatusCode, String)> {
    let snap = read_projects_registry_raw_and_revision(state_dir).map_err(|err| match err {
        ProjectsRegistryReadError::Symlink { path } => (
            StatusCode::CONFLICT,
            format!(
                "projects.toml registry_conflict: refusing to follow or overwrite symlink at '{}'",
                path.display()
            ),
        ),
        ProjectsRegistryReadError::Io { path, source } => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("failed to read '{}': {source}", path.display()),
        ),
    })?;
    let Some(bytes) = snap.bytes else {
        return Err((
            StatusCode::NOT_FOUND,
            format!("projects.toml not found in '{}'", state_dir.display()),
        ));
    };
    let raw = String::from_utf8(bytes).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("invalid UTF-8 in projects.toml: {e}"),
        )
    })?;
    let cfg = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("invalid projects.toml: {e}"),
        )
    })?;
    Ok((cfg, raw, snap.revision))
}

/// Durable operation-specific evidence marker written inside `RegistryFlockGuard` alongside
/// `projects.toml` mutations so crash recovery deterministically reconciles `uncertain_reconciling`
/// approvals ONLY when exact `(operation_id, approval_id, operation, target, payload_sha256, diff_sha256)` match.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ApprovalExecutionEvidence {
    pub(crate) operation_id: String,
    pub(crate) approval_id: String,
    pub(crate) operation: String,
    pub(crate) target: String,
    pub(crate) payload_sha256: String,
    pub(crate) diff_sha256: String,
    pub(crate) project_id: String,
    pub(crate) previous_registry_revision: String,
    pub(crate) resulting_registry_revision: String,
    #[serde(default)]
    pub(crate) reconciled_repos: Vec<String>,
    pub(crate) recorded_at_ms: i64,
}

fn approval_evidence_path(state_dir: &Path, operation_id: &str) -> Result<PathBuf, String> {
    let trimmed = operation_id.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return Err(format!("unsafe operation_id '{operation_id}'"));
    }
    Ok(state_dir
        .join("approval-evidence")
        .join(format!("{trimmed}.json")))
}

pub(crate) fn write_approval_evidence_atomic(
    state_dir: &Path,
    evidence: &ApprovalExecutionEvidence,
) -> Result<(), String> {
    write_approval_evidence_standalone(state_dir, evidence)
}

pub(crate) fn write_approval_evidence_standalone(
    state_dir: &Path,
    evidence: &ApprovalExecutionEvidence,
) -> Result<(), String> {
    static NEXT_EVIDENCE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    let path = approval_evidence_path(state_dir, &evidence.operation_id)?;
    let dir = path
        .parent()
        .ok_or_else(|| "missing approval-evidence parent directory".to_string())?;
    fs::create_dir_all(dir).map_err(|e| format!("create approval-evidence dir: {e}"))?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));

    let seq = NEXT_EVIDENCE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(
        ".{}.tmp.{}.{seq}",
        evidence.operation_id,
        std::process::id()
    ));
    let rendered = serde_json::to_vec_pretty(evidence)
        .map_err(|e| format!("serialize approval evidence: {e}"))?;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("open temp approval evidence: {e}"))?;
    f.write_all(&rendered)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write temp approval evidence: {e}"))?;
    drop(f);
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp_path, &path).map_err(|e| format!("rename approval evidence: {e}"))?;
    Ok(())
}

pub(crate) fn write_approval_evidence_unlocked(
    state_dir: &Path,
    evidence: &ApprovalExecutionEvidence,
    _lock: &RegistryFlockGuard,
) -> Result<(), String> {
    write_approval_evidence_atomic(state_dir, evidence)
}

pub(crate) fn read_approval_evidence(
    state_dir: &Path,
    operation_id: &str,
) -> Option<ApprovalExecutionEvidence> {
    let path = approval_evidence_path(state_dir, operation_id).ok()?;
    let raw = fs::read_to_string(&path).ok()?;
    let ev: ApprovalExecutionEvidence = serde_json::from_str(&raw).ok()?;
    (ev.operation_id == operation_id).then_some(ev)
}

/// Structured durable evidence record written atomically (`0600`) for executed configuration PR
/// approvals (`onboarding.open_config_pr`, `config.open_pr`, `pipeline.open_pr`) so both startup
/// reconciliation (P1 #12) and Step 5 `/local/v1/onboarding/pr-status` (P2 #16) can strictly bind
/// to `(operation_id, approval_id, pr_number, pr_url, branch_name, head_sha, default_branch)`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ConfigPrApprovalEvidence {
    pub(crate) operation_id: String,
    pub(crate) approval_id: String,
    pub(crate) operation: String,
    pub(crate) target: String,
    pub(crate) payload_sha256: String,
    pub(crate) diff_sha256: String,
    pub(crate) config_pr: crate::ui::onboarding_routes::ApprovedConfigPrEvidence,
    pub(crate) recorded_at_ms: i64,
}

fn config_pr_evidence_path(state_dir: &Path, operation_id: &str) -> Result<PathBuf, String> {
    let trimmed = operation_id.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
    {
        return Err(format!("unsafe operation_id '{operation_id}'"));
    }
    Ok(state_dir
        .join("approval-evidence")
        .join(format!("{trimmed}.config-pr.json")))
}

pub(crate) fn write_config_pr_evidence_atomic(
    state_dir: &Path,
    evidence: &ConfigPrApprovalEvidence,
) -> Result<(), String> {
    static NEXT_CONFIG_PR_EV_SEQ: AtomicU64 = AtomicU64::new(1);

    let path = config_pr_evidence_path(state_dir, &evidence.operation_id)?;
    let dir = path
        .parent()
        .ok_or_else(|| "missing approval-evidence parent directory".to_string())?;
    fs::create_dir_all(dir).map_err(|e| format!("create approval-evidence dir: {e}"))?;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));

    let seq = NEXT_CONFIG_PR_EV_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = dir.join(format!(
        ".{}.config-pr.tmp.{}.{seq}",
        evidence.operation_id,
        std::process::id()
    ));
    let rendered = serde_json::to_vec_pretty(evidence)
        .map_err(|e| format!("serialize config PR evidence: {e}"))?;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp_path)
        .map_err(|e| format!("open temp config PR evidence: {e}"))?;
    f.write_all(&rendered)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("write temp config PR evidence: {e}"))?;
    drop(f);
    let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    fs::rename(&tmp_path, &path).map_err(|e| format!("rename config PR evidence: {e}"))?;
    Ok(())
}

pub(crate) fn read_config_pr_evidence(
    state_dir: &Path,
    operation_id: &str,
) -> Option<ConfigPrApprovalEvidence> {
    let path = config_pr_evidence_path(state_dir, operation_id).ok()?;
    let raw = fs::read_to_string(&path).ok()?;
    let ev: ConfigPrApprovalEvidence = serde_json::from_str(&raw).ok()?;
    (ev.operation_id == operation_id).then_some(ev)
}

pub(crate) fn list_config_pr_evidences(state_dir: &Path) -> Vec<ConfigPrApprovalEvidence> {
    let dir = state_dir.join("approval-evidence");
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".config-pr.json"))
            && let Ok(raw) = fs::read_to_string(&path)
            && let Ok(ev) = serde_json::from_str::<ConfigPrApprovalEvidence>(&raw)
        {
            out.push(ev);
        }
    }
    out
}

/// Cryptographic approval binding passed into atomic `projects.toml` mutations so reviewed
/// `diff_sha256` is verified under `RegistryFlockGuard` before write and durable evidence is recorded after.
struct ProjectsApprovalBinding<'a> {
    operation_id: &'a str,
    approval_id: &'a str,
    operation: &'a str,
    target: &'a str,
    payload_sha256: &'a str,
    diff_sha256: &'a str,
}

#[derive(Debug)]
enum ProjectsMutationError {
    /// Failed cleanly BEFORE mutating `projects.toml` (safe to record terminal `Failed`).
    PreCommit { status: StatusCode, message: String },
    /// Pre-commit/pre-reconciliation conflict (e.g. `registry_conflict`): safe to record terminal
    /// `Failed` while preserving HTTP `409 Conflict` and machine-readable `code` (P2 #5).
    PreCommitConflict {
        code: &'static str,
        message: String,
    },
    /// External/registry mutation may have committed; MUST record `uncertain_reconciling` (`202`).
    PostCommitUncertain { message: String },
    /// Post-reconciliation conflict (e.g. `head_moved`, `registry_conflict`, `policy_changed`):
    /// MUST keep ledger in `uncertain_reconciling` AND return HTTP `409 Conflict` with `code` (P2 #11).
    PostCommitUncertainConflict {
        code: &'static str,
        message: String,
    },
}

fn map_enrollment_projects_write_error(
    err: ProjectsRegistryWriteError,
    reconciled_repos: &[String],
) -> ProjectsMutationError {
    match err {
        ProjectsRegistryWriteError::Conflict(msg) => {
            ProjectsMutationError::PostCommitUncertainConflict {
                code: "registry_conflict",
                message: format!(
                    "projects.toml publication conflicted after reconciling GitHub protections for {:?}: {msg}",
                    reconciled_repos
                ),
            }
        }
        ProjectsRegistryWriteError::Io(msg) => ProjectsMutationError::PostCommitUncertain {
            message: format!(
                "failed to write projects.toml after reconciling GitHub protections for {:?}: {msg}",
                reconciled_repos
            ),
        },
    }
}

fn apply_project_settings_patch(
    state_dir: &Path,
    project_id: &str,
    req: &PatchProjectSettingsRequest,
    approval_binding: Option<&ProjectsApprovalBinding<'_>>,
) -> Result<(ProjectEntry, String), ProjectsMutationError> {
    if let Some(ref mode_str) = req.autonomy_mode {
        if mode_str.eq_ignore_ascii_case("autonomous_squash") {
            return Err(ProjectsMutationError::PreCommit {
                status: StatusCode::FORBIDDEN,
                message: "graduation into autonomous_squash is strictly CLI-only (tsf ctl project autonomy)".into(),
            });
        }
        if !mode_str.eq_ignore_ascii_case("human_merge") {
            return Err(ProjectsMutationError::PreCommit {
                status: StatusCode::BAD_REQUEST,
                message: format!("unsupported autonomy_mode '{mode_str}'; only 'human_merge' is permitted via Console API"),
            });
        }
    }
    if let Some(ref fp) = req.feature_planning {
        fp.validate().map_err(|e| ProjectsMutationError::PreCommit {
            status: StatusCode::BAD_REQUEST,
            message: format!("invalid feature_planning: {e}"),
        })?;
    }

    let lock = RegistryFlockGuard::acquire(state_dir).map_err(|e| {
        ProjectsMutationError::PreCommit {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: e,
        }
    })?;
    let (mut cfg, current_raw, current_rev) =
        read_projects_toml_raw_and_rev(state_dir).map_err(|(status, message)| {
            if status == StatusCode::CONFLICT && message.contains("registry_conflict") {
                ProjectsMutationError::PreCommitConflict {
                    code: "registry_conflict",
                    message,
                }
            } else {
                ProjectsMutationError::PreCommit { status, message }
            }
        })?;
    if let Some(expected_rev) = req
        .expected_registry_revision
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && expected_rev != current_rev
    {
        return Err(ProjectsMutationError::PreCommitConflict {
            code: "registry_conflict",
            message: format!(
                "projects.toml registry_revision mismatch: expected '{expected_rev}', current '{current_rev}'"
            ),
        });
    }

    let Some(project) = cfg
        .projects
        .iter_mut()
        .find(|p| p.project_id == project_id)
    else {
        return Err(ProjectsMutationError::PreCommit {
            status: StatusCode::NOT_FOUND,
            message: format!("project '{project_id}' is not enrolled in projects.toml"),
        });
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
    let after_toml = cfg.to_toml_string().map_err(|e| ProjectsMutationError::PreCommit {
        status: StatusCode::BAD_REQUEST,
        message: format!("invalid project settings: {e}"),
    })?;

    if let Some(binding) = approval_binding {
        let canonical_diff = render_projects_toml_canonical_diff(&current_raw, &after_toml);
        if canonical_diff.is_empty() {
            return Err(ProjectsMutationError::PreCommit {
                status: StatusCode::CONFLICT,
                message: "projects.settings.patch produced an empty canonical diff; refusing to execute no-op approval".into(),
            });
        }
        let actual_diff_sha256 = sha256_hex(canonical_diff.as_bytes());
        if actual_diff_sha256 != binding.diff_sha256 {
            return Err(ProjectsMutationError::PreCommit {
                status: StatusCode::CONFLICT,
                message: format!(
                    "reviewed diff_sha256 mismatch: manifest expects '{}', computed canonical diff is '{actual_diff_sha256}'",
                    binding.diff_sha256
                ),
            });
        }
    }

    let new_rev = format!("sha256:{}", sha256_hex(after_toml.as_bytes()));
    write_projects_toml_rendered_unlocked(state_dir, &after_toml, &lock).map_err(|e| {
        if e.contains("symlink") || e.contains("registry_conflict") {
            ProjectsMutationError::PreCommitConflict {
                code: "registry_conflict",
                message: e,
            }
        } else {
            ProjectsMutationError::PreCommit {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                message: e,
            }
        }
    })?;

    // POST-COMMIT BOUNDARY: `projects.toml` is now durably updated on disk. Any error from here
    // onward MUST be classified as `PostCommitUncertain` (never terminal `Failed`).
    if let Some(binding) = approval_binding {
        let evidence = ApprovalExecutionEvidence {
            operation_id: binding.operation_id.to_string(),
            approval_id: binding.approval_id.to_string(),
            operation: binding.operation.to_string(),
            target: binding.target.to_string(),
            payload_sha256: binding.payload_sha256.to_string(),
            diff_sha256: binding.diff_sha256.to_string(),
            project_id: updated_entry.project_id.clone(),
            previous_registry_revision: current_rev,
            resulting_registry_revision: new_rev.clone(),
            reconciled_repos: Vec::new(),
            recorded_at_ms: current_unix_ms(),
        };
        if let Err(err) = write_approval_evidence_unlocked(state_dir, &evidence, &lock) {
            return Err(ProjectsMutationError::PostCommitUncertain {
                message: format!(
                    "projects.toml committed ({new_rev}) for '{}' but failed to persist durable approval evidence: {err}",
                    updated_entry.project_id
                ),
            });
        }
    }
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
        apply_project_settings_patch(&state_dir, &project_id_owned, &req, None)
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
        Ok(Err(ProjectsMutationError::PreCommit { status, message })) => {
            json_no_store(status, &json!({ "error": message }))
        }
        Ok(Err(ProjectsMutationError::PreCommitConflict { code, message })) => json_no_store(
            StatusCode::CONFLICT,
            &json!({ "code": code, "error": message }),
        ),
        Ok(Err(ProjectsMutationError::PostCommitUncertain { message })) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": message }),
        ),
        Ok(Err(ProjectsMutationError::PostCommitUncertainConflict { code, message })) => {
            json_no_store(
                StatusCode::CONFLICT,
                &json!({ "code": code, "error": message }),
            )
        }
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("project settings task failed: {err}") }),
        ),
    }
}

/// `POST /local/v1/projects/{id}/publish-public` — Local Mac UDS only (Spec §3.1, §3.4).
/// Dispatches `workitem/<owner>/<primary>/release/<vX.Y.Z>` via `UiReleaseClient::publish_public`.
pub async fn handle_publish_public(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(project_id): AxumPath<String>,
    body: Option<Json<PublishPublicRequest>>,
) -> Response {
    if let Err(resp) = require_authority(&caller, ConsoleOperation::ReleasePublishPublic) {
        return resp;
    }
    let Some(release_client) = state.release_client.clone() else {
        return json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": format!("release dispatcher unavailable for publish-public on '{project_id}'"),
                "code": "release_dispatcher_unavailable",
            }),
        );
    };
    let tag = body
        .and_then(|Json(r)| r.tag)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if tag.is_empty() {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": "missing required SemVer 'tag' (e.g. {\"tag\":\"v1.2.0\"})",
            }),
        );
    }

    match release_client
        .publish_public(project_id.trim().to_string(), tag)
        .await
    {
        Ok(report) => json_no_store(
            StatusCode::ACCEPTED,
            &json!({
                "status": "dispatched",
                "project_id": report.project_id,
                "primary_repo": report.primary_repo,
                "public_release_repo": report.public_release_repo,
                "tag": report.tag,
                "workflow_id": report.workflow_id,
                "authorized_by": caller.principal(),
            }),
        ),
        Err(ProjectCliError::Config(err)) => {
            json_no_store(StatusCode::BAD_REQUEST, &json!({ "error": err.to_string() }))
        }
        Err(ProjectCliError::Temporal(msg)) => json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": format!("Temporal dispatch failed: {msg}") }),
        ),
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

// ---------------------------------------------------------------------------
// ApprovalOperationExecutor (Spec §1.6: real execution & crash reconciliation keyed by operation_id)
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
    /// Pre-commit/pre-reconciliation conflict (e.g. `registry_conflict`): records terminal `Failed`
    /// in the ledger AND returns HTTP `409 Conflict` with machine-readable `code` (P2 #5).
    FailedConflict { code: String, reason: String },
    /// Mutation may have committed (or committed before a post-commit step failed); MUST NOT be
    /// recorded as terminal `Failed` — transitions to `uncertain_reconciling` (`202 Accepted`).
    Uncertain { reason: String },
    /// Post-reconciliation conflict (e.g. `head_moved` or `registry_conflict`) after external
    /// GitHub mutations were attempted: preserves `uncertain_reconciling` in the ledger AND
    /// returns HTTP `409 Conflict` with machine-readable `code` (Spec §6.2, P2 #11).
    UncertainConflict { code: String, reason: String },
    Unsupported { operation: String },
}

/// Context supplied to [`ApprovalOperationExecutor::reconcile_uncertain`] during startup crash recovery.
pub struct ApprovalReconciliationContext<'a> {
    pub operation_id: &'a str,
    pub manifest: &'a ApprovalManifest,
    pub canonical_payload: &'a str,
    pub state_dir: Option<&'a Path>,
    pub execution_github_hostname: Option<&'a str>,
}

/// Outcome of probing durable evidence / live host state for an `uncertain_reconciling` approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalReconciliationOutcome {
    Executed { summary: String },
    Failed { reason: String },
    StillUncertain { diagnostic: String },
}

/// Explicit approval execution and crash-recovery reconciliation dispatcher keyed by `operation_id`.
pub trait ApprovalOperationExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        ctx: ApprovalExecutionContext<'a>,
    ) -> Pin<Box<dyn Future<Output = ApprovalExecutionOutcome> + Send + 'a>>;

    fn reconcile_uncertain<'a>(
        &'a self,
        ctx: ApprovalReconciliationContext<'a>,
    ) -> Pin<Box<dyn Future<Output = ApprovalReconciliationOutcome> + Send + 'a>> {
        let op = ctx.manifest.operation.clone();
        Box::pin(async move {
            ApprovalReconciliationOutcome::StillUncertain {
                diagnostic: format!("no reconciler registered for operation '{op}'"),
            }
        })
    }
}

fn required_console_operation_for_approval(operation: &str) -> Option<ConsoleOperation> {
    if crate::ui::bootstrap_ops::BootstrapHostOpKind::parse(operation).is_some() {
        return Some(ConsoleOperation::HostOperation);
    }
    match operation {
        "projects.settings.patch" | "project.settings.patch" => {
            Some(ConsoleOperation::ProjectSettingsPatch)
        }
        "onboarding.open_config_pr"
        | "config.open_pr"
        | "pipeline.open_pr"
        | "onboarding.enroll"
        | "projects.enroll"
        | "onboarding.open_ci_migration_pr"
        | "onboarding.reconcile_required_checks" => {
            Some(ConsoleOperation::RepoOnboardingPreEnrollment)
        }
        _ => None,
    }
}

fn manifest_target_matches_project(target: &str, project_id: &str) -> bool {
    let t = target.trim();
    let p = project_id.trim();
    !p.is_empty()
        && (t == p
            || t == format!("project:{p}")
            || t == format!("host:projects.toml:{p}"))
}

fn manifest_target_matches_enrollment(
    target: &str,
    project_id: &str,
    primary_owner: &str,
    primary_repo: &str,
) -> bool {
    let t = target.trim();
    let p = project_id.trim();
    let o = primary_owner.trim();
    let r = primary_repo.trim();
    if p.is_empty() || o.is_empty() || r.is_empty() {
        return false;
    }
    let full_repo = format!("{o}/{r}");
    t == format!("{p}:{full_repo}")
        || t == format!("project:{p}:{full_repo}")
        || t == format!("host:projects.toml:{p}:{full_repo}")
        || (p == r && (t == full_repo || t == format!("host:projects.toml:{full_repo}")))
}

fn require_enrollment_base_sha(manifest: &ApprovalManifest) -> Result<&str, String> {
    let sha = manifest
        .base_sha
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "manifest.base_sha (40-hex commit SHA) is required for onboarding.enroll".to_string()
        })?;
    if !is_valid_40_hex_sha(sha) {
        return Err(format!(
            "manifest.base_sha '{sha}' is not a valid 40-hex Git commit SHA"
        ));
    }
    Ok(sha)
}

fn require_enrollment_validation_evidence_sha256(
    manifest: &ApprovalManifest,
) -> Result<&str, String> {
    manifest
        .validation_evidence_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "manifest.validation_evidence_sha256 (pinned .tsf.toml SHA-256) is required for onboarding.enroll"
                .to_string()
        })
}

fn verify_approval_payload_sha256(
    manifest: &ApprovalManifest,
    canonical_payload: &str,
) -> Result<(), String> {
    let actual_sha = sha256_hex(canonical_payload.as_bytes());
    if actual_sha != manifest.payload_sha256 {
        return Err(format!(
            "approval payload_sha256 mismatch: expected '{}', computed '{actual_sha}'",
            manifest.payload_sha256
        ));
    }
    Ok(())
}

fn require_manifest_registry_revision(manifest: &ApprovalManifest) -> Result<&str, String> {
    manifest
        .registry_revision
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "manifest.registry_revision is required for projects.toml CAS mutations".to_string()
        })
}

fn verify_payload_sha_and_rev_bindings(
    manifest: &ApprovalManifest,
    raw_json: &serde_json::Value,
    manifest_rev: &str,
) -> Result<(), String> {
    if let Some(obj) = raw_json.as_object() {
        for rev_key in ["expected_registry_revision", "registry_revision"] {
            if let Some(val) = obj.get(rev_key).and_then(|v| v.as_str()) {
                let trimmed = val.trim();
                if !trimmed.is_empty() && trimmed != manifest_rev {
                    return Err(format!(
                        "payload '{rev_key}' ('{trimmed}') does not match manifest.registry_revision ('{manifest_rev}')"
                    ));
                }
            }
        }

        let manifest_base_sha = manifest
            .base_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        for sha_key in ["base_sha", "pinned_sha"] {
            if let Some(val) = obj.get(sha_key).and_then(|v| v.as_str()) {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    match manifest_base_sha {
                        Some(expected) if expected == trimmed => {}
                        Some(expected) => {
                            return Err(format!(
                                "payload '{sha_key}' ('{trimmed}') does not match manifest.base_sha ('{expected}')"
                            ));
                        }
                        None => {
                            return Err(format!(
                                "payload specifies '{sha_key}' ('{trimmed}') without manifest.base_sha binding"
                            ));
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct ApprovedSettingsPayload {
    project_id: String,
    #[serde(flatten)]
    patch: PatchProjectSettingsRequest,
}

/// Default production approval executor supporting real host-side `projects.toml` CAS mutations
/// with cryptographic payload/diff/target/base_sha/CAS binding verification, durable `operation_id`
/// evidence, strict operation-specific startup reconciliation, and honest `501 Not Implemented`
/// for unwired operations.
#[derive(Debug, Default)]
pub struct DefaultApprovalOperationExecutor;

impl DefaultApprovalOperationExecutor {
    /// Synchronously probe durable `approval-evidence/<operation_id>.json` to reconcile an
    /// interrupted `uncertain_reconciling` approval with zero false positives and zero false failures:
    /// - Reconciles `-> Executed` ONLY when durable operation-specific evidence exists AND matches
    ///   `(operation_id, approval_id, operation, target, payload_sha256, diff_sha256)`.
    /// - Otherwise ALWAYS returns `StillUncertain` (NEVER declares `Failed` merely because live
    ///   `projects.toml` revision equals `manifest.registry_revision`, since a committed write
    ///   followed by evidence-write failure and an independent revert produces that exact revision).
    pub fn reconcile_uncertain_blocking(
        operation_id: &str,
        manifest: &ApprovalManifest,
        canonical_payload: &str,
        state_dir: Option<&Path>,
    ) -> ApprovalReconciliationOutcome {
        Self::reconcile_uncertain_blocking_with_gh_bin(
            operation_id,
            manifest,
            canonical_payload,
            state_dir,
            None,
        )
    }

    /// Testable variant of [`Self::reconcile_uncertain_blocking`] accepting an optional `gh`
    /// binary override for live config PR reconciliation probing when durable evidence is missing
    /// (P1 #12).
    pub fn reconcile_uncertain_blocking_with_gh_bin(
        operation_id: &str,
        manifest: &ApprovalManifest,
        canonical_payload: &str,
        state_dir: Option<&Path>,
        gh_bin_override: Option<&Path>,
    ) -> ApprovalReconciliationOutcome {
        Self::reconcile_uncertain_blocking_with_gh_bin_and_host(
            operation_id,
            manifest,
            canonical_payload,
            state_dir,
            gh_bin_override,
            None,
        )
    }

    /// Variant of [`Self::reconcile_uncertain_blocking_with_gh_bin`] also accepting the
    /// server-controlled `execution_github_hostname` persisted on `interactive_approvals`
    /// (Round 14 P1-2) so crash recovery always targets the exact execution host.
    pub fn reconcile_uncertain_blocking_with_gh_bin_and_host(
        operation_id: &str,
        manifest: &ApprovalManifest,
        canonical_payload: &str,
        state_dir: Option<&Path>,
        gh_bin_override: Option<&Path>,
        execution_github_hostname: Option<&str>,
    ) -> ApprovalReconciliationOutcome {
        let is_ci_migration_op = matches!(
            manifest.operation.as_str(),
            "onboarding.open_ci_migration_pr" | "onboarding.reconcile_required_checks"
        );
        if is_ci_migration_op {
            let Some(state_dir) = state_dir else {
                return ApprovalReconciliationOutcome::StillUncertain {
                    diagnostic:
                        "host state_dir not configured; cannot probe CI migration approval evidence"
                            .into(),
                };
            };
            return crate::ui::ci_migration_ops::reconcile_ci_migration_operation_blocking(
                operation_id,
                manifest,
                canonical_payload,
                state_dir,
                gh_bin_override,
                execution_github_hostname,
            );
        }
        let is_bootstrap_host_op =
            crate::ui::bootstrap_ops::BootstrapHostOpKind::parse(manifest.operation.as_str())
                .is_some();
        let is_config_pr_op = matches!(
            manifest.operation.as_str(),
            "onboarding.open_config_pr" | "config.open_pr" | "pipeline.open_pr"
        );
        if !is_bootstrap_host_op
            && !is_config_pr_op
            && !matches!(
                manifest.operation.as_str(),
                "projects.settings.patch"
                    | "project.settings.patch"
                    | "onboarding.enroll"
                    | "projects.enroll"
            )
        {
            return ApprovalReconciliationOutcome::StillUncertain {
                diagnostic: format!(
                    "operation '{}' cannot be conclusively probed on startup",
                    manifest.operation
                ),
            };
        }
        let Some(state_dir) = state_dir else {
            return ApprovalReconciliationOutcome::StillUncertain {
                diagnostic: "host state_dir not configured; cannot probe approval evidence".into(),
            };
        };

        // 1. Check structured durable config PR evidence first for config PR operations (P2 #5):
        //    BOTH `<op_id>.config-pr.json` AND `<op_id>.json` must exist and pass strict manifest
        //    binding! If `<op_id>.config-pr.json` exists and binds cleanly but `<op_id>.json` is
        //    missing, atomically repair `<op_id>.json` (returning `StillUncertain` if repair fails).
        if is_config_pr_op && let Some(ev) = read_config_pr_evidence(state_dir, operation_id) {
            if !(ev.operation_id == operation_id
                && ev.approval_id == manifest.approval_id
                && ev.operation == manifest.operation
                && ev.target == manifest.target
                && ev.payload_sha256 == manifest.payload_sha256
                && ev.diff_sha256 == manifest.diff_sha256)
            {
                return ApprovalReconciliationOutcome::StillUncertain {
                    diagnostic: format!(
                        "durable config PR evidence for op={operation_id} failed strict manifest binding check"
                    ),
                };
            }
            if let Some(base_ev) = read_approval_evidence(state_dir, operation_id) {
                if !(base_ev.operation_id == operation_id
                    && base_ev.approval_id == manifest.approval_id
                    && base_ev.operation == manifest.operation
                    && base_ev.target == manifest.target
                    && base_ev.payload_sha256 == manifest.payload_sha256
                    && base_ev.diff_sha256 == manifest.diff_sha256)
                {
                    return ApprovalReconciliationOutcome::StillUncertain {
                        diagnostic: format!(
                            "durable approval evidence for op={operation_id} failed strict manifest binding check"
                        ),
                    };
                }
            } else {
                let project_id = ev
                    .config_pr
                    .repo
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&ev.config_pr.repo)
                    .to_string();
                let repaired_base = ApprovalExecutionEvidence {
                    operation_id: operation_id.to_string(),
                    approval_id: manifest.approval_id.clone(),
                    operation: manifest.operation.clone(),
                    target: manifest.target.clone(),
                    payload_sha256: manifest.payload_sha256.clone(),
                    diff_sha256: manifest.diff_sha256.clone(),
                    project_id,
                    previous_registry_revision: String::new(),
                    resulting_registry_revision: format!(
                        "pr#{}@{}",
                        ev.config_pr.pr_number, ev.config_pr.head_sha
                    ),
                    reconciled_repos: vec![ev.config_pr.repo.clone()],
                    recorded_at_ms: ev.recorded_at_ms,
                };
                if let Err(err) = write_approval_evidence_atomic(state_dir, &repaired_base) {
                    return ApprovalReconciliationOutcome::StillUncertain {
                        diagnostic: format!(
                            "durable config PR evidence matched op={operation_id} but failed to repair missing durable approval evidence: {err}"
                        ),
                    };
                }
            }
            return ApprovalReconciliationOutcome::Executed {
                summary: format!(
                    "reconciled on startup from durable config PR evidence: op={} opened PR #{} ({}) on branch '{}' for '{}' (head {})",
                    ev.operation_id,
                    ev.config_pr.pr_number,
                    ev.config_pr.pr_url,
                    ev.config_pr.branch_name,
                    ev.config_pr.repo,
                    ev.config_pr.head_sha
                ),
            };
        }

        // 2. Check general durable approval evidence (`approval-evidence/<operation_id>.json`).
        //    For `is_config_pr_op`, `<op_id>.json` WITHOUT `<op_id>.config-pr.json` MUST NOT
        //    short-circuit to `Executed` (P2 #5): validate binding if present (failing closed on
        //    tampering), then fall through to the live PR verification probe to reconstruct and
        //    atomically persist `<op_id>.config-pr.json`!
        if let Some(ev) = read_approval_evidence(state_dir, operation_id) {
            let binding_ok = ev.operation_id == operation_id
                && ev.approval_id == manifest.approval_id
                && ev.operation == manifest.operation
                && ev.target == manifest.target
                && ev.payload_sha256 == manifest.payload_sha256
                && ev.diff_sha256 == manifest.diff_sha256;
            if !binding_ok {
                return ApprovalReconciliationOutcome::StillUncertain {
                    diagnostic: format!(
                        "durable evidence for op={operation_id} failed strict manifest binding check"
                    ),
                };
            }
            if !is_config_pr_op {
                return ApprovalReconciliationOutcome::Executed {
                    summary: format!(
                        "reconciled on startup from durable evidence: op={} updated '{}' ({})",
                        ev.operation_id, ev.project_id, ev.resulting_registry_revision
                    ),
                };
            }
        }

        // 3. P1 #12 + P1 #3 + P2 #7: If durable evidence is missing for a config PR operation
        //    (e.g. crash right after `gh pr create` before evidence persisted), probe whether the
        //    deterministic server-generated branch (`tsf/onboard-<short_op_id>` /
        //    `tsf/config-<short_op_id>`) already produced an open or merged same-repo PR whose
        //    single commit, parent (`base_sha`), changed file set, raw contents, and canonical
        //    `diff_sha256` ALL match the approved manifest. NEVER bless a fork or tampered PR,
        //    and NEVER transition to `Executed` if durable evidence writes fail!
        if is_config_pr_op
            && let Ok(payload) = serde_json::from_str::<
                crate::ui::onboarding_routes::OpenConfigPrPayload,
            >(canonical_payload)
            && let Ok(parsed_repo) = tsf_policy::config::ProjectRepoEntry::parse_slug(
                &payload.repo,
                RepoRole::Primary,
            )
            && crate::ui::onboarding_routes::is_safe_git_branch_name(&payload.default_branch)
            && let Some(expected_base_sha) = manifest
                .base_sha
                .as_deref()
                .map(str::trim)
                .filter(|s| is_valid_40_hex_sha(s))
            && payload
                .base_sha
                .trim()
                .eq_ignore_ascii_case(expected_base_sha)
        {
            let expected_branch = crate::ui::onboarding_routes::generate_config_pr_branch_name(
                &manifest.operation,
                operation_id,
            );
            let probe = crate::ui::onboarding_routes::ConfigPrReconciliationProbe {
                owner: &parsed_repo.owner,
                repo: &parsed_repo.name,
                expected_branch: &expected_branch,
                expected_default_branch: &payload.default_branch,
                expected_base_sha,
                expected_head_sha: None,
                expected_diff_sha256: Some(manifest.diff_sha256.as_str())
                    .filter(|s| !s.trim().is_empty()),
                expected_tsf_toml: payload.tsf_toml.as_deref(),
                expected_extra_files: &payload.extra_files,
                operation_id,
                gh_bin: gh_bin_override,
            };
            // Round 15 P1-3: Server-controlled `interactive_approvals.execution_github_hostname`
            // is the SOLE source of truth for crash-recovery host pinning (never reading routing
            // hostname from untrusted `canonical_payload` JSON!).
            let effective_hostname = execution_github_hostname
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match crate::ui::onboarding_routes::probe_config_pr_for_reconciliation_for_host(
                &probe,
                effective_hostname,
            ) {
                Ok(Some(found_pr)) => {
                    let now_ms = current_unix_ms();
                    let pr_ev = ConfigPrApprovalEvidence {
                        operation_id: operation_id.to_string(),
                        approval_id: manifest.approval_id.clone(),
                        operation: manifest.operation.clone(),
                        target: manifest.target.clone(),
                        payload_sha256: manifest.payload_sha256.clone(),
                        diff_sha256: manifest.diff_sha256.clone(),
                        config_pr: found_pr.clone(),
                        recorded_at_ms: now_ms,
                    };
                    if let Err(err) = write_config_pr_evidence_atomic(state_dir, &pr_ev) {
                        return ApprovalReconciliationOutcome::StillUncertain {
                            diagnostic: format!(
                                "live PR probe matched PR #{} for op={operation_id} but failed to persist durable config PR evidence: {err}",
                                found_pr.pr_number
                            ),
                        };
                    }
                    let base_ev = ApprovalExecutionEvidence {
                        operation_id: operation_id.to_string(),
                        approval_id: manifest.approval_id.clone(),
                        operation: manifest.operation.clone(),
                        target: manifest.target.clone(),
                        payload_sha256: manifest.payload_sha256.clone(),
                        diff_sha256: manifest.diff_sha256.clone(),
                        project_id: parsed_repo.name.clone(),
                        previous_registry_revision: String::new(),
                        resulting_registry_revision: format!(
                            "pr#{}@{}",
                            found_pr.pr_number, found_pr.head_sha
                        ),
                        reconciled_repos: vec![found_pr.repo.clone()],
                        recorded_at_ms: now_ms,
                    };
                    if let Err(err) = write_approval_evidence_atomic(state_dir, &base_ev) {
                        return ApprovalReconciliationOutcome::StillUncertain {
                            diagnostic: format!(
                                "live PR probe matched PR #{} for op={operation_id} but failed to persist durable approval evidence: {err}",
                                found_pr.pr_number
                            ),
                        };
                    }
                    return ApprovalReconciliationOutcome::Executed {
                        summary: format!(
                            "reconciled on startup from live PR probe: op={} matched PR #{} ({}) on branch '{}' for '{}' (head {})",
                            operation_id,
                            found_pr.pr_number,
                            found_pr.pr_url,
                            found_pr.branch_name,
                            found_pr.repo,
                            found_pr.head_sha
                        ),
                    };
                }
                Err(security_diagnostic) => {
                    return ApprovalReconciliationOutcome::StillUncertain {
                        diagnostic: security_diagnostic,
                    };
                }
                Ok(None) => {}
            }
        }

        // 4. P1 #12: If durable evidence is missing for a bootstrap host operation, delegate to
        //    bootstrap host-state reconciliation (checkpoint / rendered host.toml / projects.toml).
        if is_bootstrap_host_op {
            return crate::ui::bootstrap_ops::reconcile_bootstrap_operation_blocking(
                operation_id,
                manifest,
                canonical_payload,
                state_dir,
            );
        }

        ApprovalReconciliationOutcome::StillUncertain {
            diagnostic: format!(
                "no durable operation evidence found for op={operation_id}; keeping approval in uncertain_reconciling until operator reconciliation"
            ),
        }
    }
}

impl ApprovalOperationExecutor for DefaultApprovalOperationExecutor {
    fn execute<'a>(
        &'a self,
        ctx: ApprovalExecutionContext<'a>,
    ) -> Pin<Box<dyn Future<Output = ApprovalExecutionOutcome> + Send + 'a>> {
        Box::pin(async move {
            if let Err(reason) =
                verify_approval_payload_sha256(ctx.manifest, ctx.canonical_payload)
            {
                return ApprovalExecutionOutcome::Failed {
                    reason: format!("op={}: {reason}", ctx.operation_id),
                };
            }

            if let Some(required_op) =
                required_console_operation_for_approval(&ctx.manifest.operation)
                && let Err(err) = check_operation_authority(ctx.caller.authority, required_op)
            {
                return ApprovalExecutionOutcome::Failed {
                    reason: format!("op={}: {err}", ctx.operation_id),
                };
            }
            if !ctx
                .manifest
                .required_authority
                .is_satisfied_by(ctx.caller.authority)
            {
                return ApprovalExecutionOutcome::Failed {
                    reason: format!(
                        "op={}: caller authority {:?} does not satisfy manifest required_authority {:?}",
                        ctx.operation_id, ctx.caller.authority, ctx.manifest.required_authority
                    ),
                };
            }
            if ctx.manifest.required_authority == RequiredAuthority::LocalUds
                && ctx.manifest.authorized_principal.trim() != ctx.caller.principal()
            {
                return ApprovalExecutionOutcome::Failed {
                    reason: format!(
                        "op={}: LocalUds manifest authorized_principal '{}' does not match caller principal '{}'",
                        ctx.operation_id,
                        ctx.manifest.authorized_principal,
                        ctx.caller.principal()
                    ),
                };
            }

            // Round 15 P1-1 & P1-2: Server-controlled `interactive_approvals.execution_github_hostname`
            // is the SOLE source of truth for execution host pinning & binding enforcement.
            // Upgrade the ENTIRE `UiConsoleState` via `with_github_com_pinned_clients()` BEFORE
            // validation preview, inspector/pr-opener/head-verifier/ruleset-reconciler calls, and
            // `HostConfigFlockGuard` locked binding revalidation — even when resolved via v1!
            let persisted_exec_hostname = ctx
                .state
                .ledger
                .lock()
                .ok()
                .and_then(|guard| guard.get_approval(&ctx.manifest.approval_id).ok().flatten())
                .and_then(|r| r.execution_github_hostname);
            let upgraded_state = if persisted_exec_hostname
                .as_deref()
                .is_some_and(|h| h.eq_ignore_ascii_case("github.com"))
                && !ctx.state.enforce_github_com_binding
            {
                Some(ctx.state.with_github_com_pinned_clients())
            } else {
                None
            };
            let ctx = ApprovalExecutionContext {
                state: upgraded_state.as_deref().unwrap_or(ctx.state),
                ..ctx
            };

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
                    let manifest_rev = match require_manifest_registry_revision(ctx.manifest) {
                        Ok(r) => r.to_string(),
                        Err(reason) => {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!("op={}: {reason}", ctx.operation_id),
                            };
                        }
                    };
                    let raw_json: serde_json::Value =
                        match serde_json::from_str(ctx.canonical_payload) {
                            Ok(v) => v,
                            Err(err) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: invalid projects.settings.patch JSON: {err}",
                                        ctx.operation_id
                                    ),
                                };
                            }
                        };
                    if let Err(reason) =
                        verify_payload_sha_and_rev_bindings(ctx.manifest, &raw_json, &manifest_rev)
                    {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!("op={}: {reason}", ctx.operation_id),
                        };
                    }
                    let mut parsed: ApprovedSettingsPayload =
                        match serde_json::from_value(raw_json) {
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
                    if !manifest_target_matches_project(&ctx.manifest.target, &parsed.project_id) {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: manifest target '{}' does not match payload project_id '{}'",
                                ctx.operation_id, ctx.manifest.target, parsed.project_id
                            ),
                        };
                    }
                    // Mandatory CAS strictly bound to manifest.registry_revision (never payload fallback).
                    parsed.patch.expected_registry_revision = Some(manifest_rev);
                    let op_id = ctx.operation_id.to_string();
                    let approval_id = ctx.manifest.approval_id.clone();
                    let op_name = ctx.manifest.operation.clone();
                    let target = ctx.manifest.target.clone();
                    let payload_sha256 = ctx.manifest.payload_sha256.clone();
                    let diff_sha256 = ctx.manifest.diff_sha256.clone();
                    let run = tokio::task::spawn_blocking(move || {
                        let binding = ProjectsApprovalBinding {
                            operation_id: &op_id,
                            approval_id: &approval_id,
                            operation: &op_name,
                            target: &target,
                            payload_sha256: &payload_sha256,
                            diff_sha256: &diff_sha256,
                        };
                        apply_project_settings_patch(
                            &state_dir,
                            &parsed.project_id,
                            &parsed.patch,
                            Some(&binding),
                        )
                    })
                    .await;
                    match run {
                        Ok(Ok((updated, new_rev))) => ApprovalExecutionOutcome::Executed {
                            summary: format!(
                                "op={} updated projects.toml for '{}' ({new_rev})",
                                ctx.operation_id, updated.project_id
                            ),
                        },
                        Ok(Err(ProjectsMutationError::PreCommit { message, .. })) => {
                            ApprovalExecutionOutcome::Failed {
                                reason: format!("op={}: {message}", ctx.operation_id),
                            }
                        }
                        Ok(Err(ProjectsMutationError::PreCommitConflict { code, message })) => {
                            ApprovalExecutionOutcome::FailedConflict {
                                code: code.to_string(),
                                reason: format!("op={}: {message}", ctx.operation_id),
                            }
                        }
                        Ok(Err(ProjectsMutationError::PostCommitUncertain { message })) => {
                            ApprovalExecutionOutcome::Uncertain {
                                reason: format!("op={}: {message}", ctx.operation_id),
                            }
                        }
                        Ok(Err(ProjectsMutationError::PostCommitUncertainConflict {
                            code,
                            message,
                        })) => ApprovalExecutionOutcome::UncertainConflict {
                            code: code.to_string(),
                            reason: format!("op={}: {message}", ctx.operation_id),
                        },
                        Err(err) => ApprovalExecutionOutcome::Uncertain {
                            reason: format!(
                                "op={}: executor task join failed (commit state uncertain): {err}",
                                ctx.operation_id
                            ),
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
                    let manifest_rev = match require_manifest_registry_revision(ctx.manifest) {
                        Ok(r) => r.to_string(),
                        Err(reason) => {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!("op={}: {reason}", ctx.operation_id),
                            };
                        }
                    };
                    let expected_base_sha = match require_enrollment_base_sha(ctx.manifest) {
                        Ok(sha) => sha.to_string(),
                        Err(reason) => {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!("op={}: {reason}", ctx.operation_id),
                            };
                        }
                    };
                    let expected_validation_sha =
                        match require_enrollment_validation_evidence_sha256(ctx.manifest) {
                            Ok(sha) => sha.to_string(),
                            Err(reason) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!("op={}: {reason}", ctx.operation_id),
                                };
                            }
                        };
                    let raw_json: serde_json::Value =
                        match serde_json::from_str(ctx.canonical_payload) {
                            Ok(v) => v,
                            Err(err) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: invalid onboarding.enroll JSON: {err}",
                                        ctx.operation_id
                                    ),
                                };
                            }
                        };
                    if let Err(reason) =
                        verify_payload_sha_and_rev_bindings(ctx.manifest, &raw_json, &manifest_rev)
                    {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!("op={}: {reason}", ctx.operation_id),
                        };
                    }
                    let entry: ProjectEntry = match serde_json::from_value(raw_json) {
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
                    let Some(primary_repo) =
                        entry.repos.iter().find(|r| r.role == RepoRole::Primary)
                    else {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: onboarding.enroll payload must include a primary repository",
                                ctx.operation_id
                            ),
                        };
                    };
                    let Some((primary_owner_str, primary_name_str)) =
                        primary_repo.effective_owner_and_name()
                    else {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: onboarding.enroll primary repository '{}' is missing valid owner/name",
                                ctx.operation_id,
                                primary_repo.full_name()
                            ),
                        };
                    };
                    if !manifest_target_matches_enrollment(
                        &ctx.manifest.target,
                        &entry.project_id,
                        primary_owner_str,
                        primary_name_str,
                    ) {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: manifest target '{}' must bind both project_id '{}' and primary repo '{primary_owner_str}/{primary_name_str}'",
                                ctx.operation_id,
                                ctx.manifest.target,
                                entry.project_id,
                            ),
                        };
                    }
                    if entry.autonomy_mode == AutonomyMode::AutonomousSquash {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: graduation into autonomous_squash is CLI-only",
                                ctx.operation_id
                            ),
                        };
                    }
                    // P1 #5 & Round-11 P1-1: Enforce ADR-0015 TestFlight validation AND validate
                    // EVERY repository's `git_host` (primary + all companions) fail-closed BEFORE
                    // live GitHub HEAD verification, companion verification, or live rulesets
                    // reconciliation!
                    if let Err(reason) = validate_project_entry_testflight(&entry) {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: onboarding.enroll testflight validation failed: {reason}",
                                ctx.operation_id
                            ),
                        };
                    }
                    if let Err(reason) = validate_project_repos_github_only(&entry) {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: onboarding.enroll git_host validation failed: {reason}",
                                ctx.operation_id
                            ),
                        };
                    }

                    let Some(expected_policy_revision) = ctx
                        .manifest
                        .policy_revision
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                    else {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: onboarding.enroll requires non-empty manifest.policy_revision binding effective protection policy",
                                ctx.operation_id
                            ),
                        };
                    };

                    let Some(ruleset_reconciler) = ctx.state.ruleset_reconciler.clone() else {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: GitHub ruleset/branch-protection reconciler is not configured (fail closed for onboarding.enroll)",
                                ctx.operation_id
                            ),
                        };
                    };

                    let runtime_handle = tokio::runtime::Handle::current();
                    let repo_head_verifier = Arc::clone(&ctx.state.repo_head_verifier);
                    let dry_run_check_verifier = Arc::clone(&ctx.state.dry_run_check_verifier);
                    let cached_app_ids_by_owner = ctx.state.app_ids_by_owner.clone();
                    let enforce_github_com_binding = ctx.state.enforce_github_com_binding;
                    let state_for_binding = Arc::new(UiConsoleState {
                        ledger: Arc::clone(&ctx.state.ledger),
                        projects: Arc::clone(&ctx.state.projects),
                        secret_store: Arc::clone(&ctx.state.secret_store),
                        ui_allowed_cidrs: ctx.state.ui_allowed_cidrs.clone(),
                        quota_reserves: ctx.state.quota_reserves,
                        poll_interval_ms: ctx.state.poll_interval_ms,
                        default_long_poll_timeout_ms: ctx.state.default_long_poll_timeout_ms,
                        gh_operator: ctx.state.gh_operator.clone(),
                        webhook_processor: ctx.state.webhook_processor.clone(),
                        orchestrator: ctx.state.orchestrator.clone(),
                        state_dir: ctx.state.state_dir.clone(),
                        pr_github: ctx.state.pr_github.clone(),
                        ruleset_reconciler: ctx.state.ruleset_reconciler.clone(),
                        app_ids_by_owner: ctx.state.app_ids_by_owner.clone(),
                        schedules: ctx.state.schedules.clone(),
                        release_client: ctx.state.release_client.clone(),
                        schedule_reconciler: ctx.state.schedule_reconciler.clone(),
                        approval_executor: Arc::clone(&ctx.state.approval_executor),
                        repo_head_verifier: Arc::clone(&ctx.state.repo_head_verifier),
                        dry_run_check_verifier: Arc::clone(&ctx.state.dry_run_check_verifier),
                        onboarding_inspector: Arc::clone(&ctx.state.onboarding_inspector),
                        onboarding_dry_run_executor: Arc::clone(
                            &ctx.state.onboarding_dry_run_executor,
                        ),
                        onboarding_capacity_admitter: ctx
                            .state
                            .onboarding_capacity_admitter
                            .clone(),
                        onboarding_pr_opener: Arc::clone(&ctx.state.onboarding_pr_opener),
                        onboarding_ci_migration_pr_opener: Arc::clone(
                            &ctx.state.onboarding_ci_migration_pr_opener,
                        ),
                        onboarding_pr_status_checker: Arc::clone(
                            &ctx.state.onboarding_pr_status_checker,
                        ),
                        pairing_challenges: Arc::clone(&ctx.state.pairing_challenges),
                        stream_registry: Arc::clone(&ctx.state.stream_registry),
                        tls_spki_pin: ctx.state.tls_spki_pin.clone(),
                        ingress_control_socket: ctx.state.ingress_control_socket.clone(),
                        lan_host_override: ctx.state.lan_host_override.clone(),
                        session_dispatcher: ctx.state.session_dispatcher.clone(),
                        bootstrap_backend: Arc::clone(&ctx.state.bootstrap_backend),
                        host_config: ctx.state.host_config.clone(),
                        runner_registry: ctx.state.runner_registry.clone(),
                        git_hosts: ctx.state.git_hosts.clone(),
                        ticket_trackers: ctx.state.ticket_trackers.clone(),
                        platform_summary_cache: Arc::clone(&ctx.state.platform_summary_cache),
                        enforce_github_com_binding,
                    });
                    let primary_owner = primary_owner_str.to_string();
                    let primary_name = primary_name_str.to_string();

                    let op_id = ctx.operation_id.to_string();
                    let approval_id = ctx.manifest.approval_id.clone();
                    let op_name = ctx.manifest.operation.clone();
                    let target = ctx.manifest.target.clone();
                    let payload_sha256 = ctx.manifest.payload_sha256.clone();
                    let diff_sha256 = ctx.manifest.diff_sha256.clone();
                    let run = tokio::task::spawn_blocking(
                        move || -> Result<String, ProjectsMutationError> {
                            // P1 #3 & global lock order: ALWAYS acquire in strict deadlock-free
                            // order: `HostConfigFlockGuard` -> `RegistryFlockGuard` ->
                            // `DryRunReceiptFlockGuard`, and hold `HostConfigFlockGuard` across
                            // live `host.toml` App ID / `policy_revision` / `github.com` binding
                            // verification, GitHub Rulesets reconciliation, and `projects.toml`
                            // commit so rotating `host.toml` mid-enrollment cannot slip through!
                            let _host_lock = HostConfigFlockGuard::acquire(&state_dir).map_err(|e| {
                                ProjectsMutationError::PreCommit {
                                    status: StatusCode::INTERNAL_SERVER_ERROR,
                                    message: e,
                                }
                            })?;
                            if enforce_github_com_binding
                                && let Err(resp) =
                                    crate::ui::console_v2_routes::ensure_github_com_host_binding_locked(
                                        &state_for_binding,
                                        false,
                                        &_host_lock,
                                    )
                            {
                                return Err(ProjectsMutationError::PreCommit {
                                    status: resp.status(),
                                    message: format!(
                                        "effective github.com host binding check under HostConfigFlockGuard failed for '{}'",
                                        entry.project_id
                                    ),
                                });
                            }
                            // Acquire `RegistryFlockGuard` BEFORE live HEAD/.tsf.toml verification,
                            // cross-config validation, GitHub ruleset reconciliation, and write so a
                            // default-branch advance during lock contention cannot slip past commit.
                            let lock = RegistryFlockGuard::acquire(&state_dir).map_err(|e| {
                                ProjectsMutationError::PreCommit {
                                    status: StatusCode::INTERNAL_SERVER_ERROR,
                                    message: e,
                                }
                            })?;
                            let pre_snap = read_projects_registry_raw_and_revision(&state_dir)
                                .map_err(|err| match err {
                                    ProjectsRegistryReadError::Symlink { path } => {
                                        ProjectsMutationError::PreCommitConflict {
                                            code: "registry_conflict",
                                            message: format!(
                                                "projects.toml registry_conflict: refusing to follow or overwrite symlink at '{}'",
                                                path.display()
                                            ),
                                        }
                                    }
                                    ProjectsRegistryReadError::Io { path, source } => {
                                        ProjectsMutationError::PreCommit {
                                            status: StatusCode::INTERNAL_SERVER_ERROR,
                                            message: format!(
                                                "failed to read '{}': {source}",
                                                path.display()
                                            ),
                                        }
                                    }
                                })?;
                            let pre_bytes_opt = pre_snap.bytes;
                            let current_rev = pre_snap.revision;
                            if manifest_rev != current_rev {
                                return Err(ProjectsMutationError::PreCommitConflict {
                                    code: "registry_conflict",
                                    message: format!(
                                        "projects.toml registry_revision mismatch: expected '{manifest_rev}', current '{current_rev}'"
                                    ),
                                });
                            }
                            let (mut cfg, current_raw) = match pre_bytes_opt {
                                Some(bytes) => {
                                    let raw = String::from_utf8(bytes).map_err(|e| {
                                        ProjectsMutationError::PreCommit {
                                            status: StatusCode::INTERNAL_SERVER_ERROR,
                                            message: format!("invalid UTF-8 in projects.toml: {e}"),
                                        }
                                    })?;
                                    let parsed = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
                                        ProjectsMutationError::PreCommit {
                                            status: StatusCode::INTERNAL_SERVER_ERROR,
                                            message: format!("invalid projects.toml: {e}"),
                                        }
                                    })?;
                                    (parsed, raw)
                                }
                                None => (
                                    ProjectsConfig {
                                        version: 1,
                                        projects: Vec::new(),
                                    },
                                    String::new(),
                                ),
                            };
                            if cfg
                                .projects
                                .iter()
                                .any(|p| p.project_id == entry.project_id)
                            {
                                return Err(ProjectsMutationError::PreCommitConflict {
                                    code: "registry_conflict",
                                    message: format!(
                                        "project '{}' is already enrolled in projects.toml",
                                        entry.project_id
                                    ),
                                });
                            }
                            let enrolled_id = entry.project_id.clone();
                            cfg.projects.push(entry.clone());
                            let after_toml = cfg.to_toml_string().map_err(|e| {
                                ProjectsMutationError::PreCommit {
                                    status: StatusCode::BAD_REQUEST,
                                    message: format!("invalid projects.toml: {e}"),
                                }
                            })?;
                            let canonical_diff =
                                render_projects_toml_canonical_diff(&current_raw, &after_toml);
                            if canonical_diff.is_empty() {
                                return Err(ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: "onboarding.enroll produced an empty canonical diff"
                                        .into(),
                                });
                            }
                            let actual_diff_sha256 = sha256_hex(canonical_diff.as_bytes());
                            if actual_diff_sha256 != diff_sha256 {
                                return Err(ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: format!(
                                        "reviewed diff_sha256 mismatch: manifest expects '{diff_sha256}', computed canonical diff is '{actual_diff_sha256}'"
                                    ),
                                });
                            }

                            // Fail-closed live default-branch HEAD, pinned `.tsf.toml` cross-config
                            // validation (`RepoConfig::validate_against_project`), and canonical
                            // `validation_evidence_sha256` verification UNDER `RegistryFlockGuard`.
                            let verified_head = runtime_handle
                                .block_on(repo_head_verifier.verify_live_head_and_tsf_toml(
                                    &primary_owner,
                                    &primary_name,
                                    &expected_base_sha,
                                ))
                                .map_err(|reason| ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: format!(
                                        "live repo HEAD / .tsf.toml verification failed: {reason}"
                                    ),
                                })?;
                            if !verified_head
                                .head_sha
                                .eq_ignore_ascii_case(&expected_base_sha)
                            {
                                return Err(ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: format!(
                                        "live default-branch '{}' HEAD '{}' does not match manifest.base_sha '{expected_base_sha}'",
                                        verified_head.default_branch, verified_head.head_sha
                                    ),
                                });
                            }
                            let raw_tsf_sha = sha256_hex(verified_head.tsf_toml_raw.as_bytes());
                            if raw_tsf_sha != verified_head.tsf_toml_sha256 {
                                return Err(ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: format!(
                                        "pinned .tsf.toml content digest '{raw_tsf_sha}' does not match verifier sha256 '{}'",
                                        verified_head.tsf_toml_sha256
                                    ),
                                });
                            }
                            // Verify isolated disposable Runner dry-run `[preflight]` + `[[checks]]`
                            // receipt at exact pinned `(owner/repo, base_sha, tsf_toml_sha256)`
                            // AND bind it with live `dry_run: true` GitHub Rulesets preview +
                            // disposable `projects.toml` merge digest into `validation_evidence_sha256`
                            // BEFORE authorizing ANY live GitHub mutation (Spec §6.2).
                            let parsed_repo_cfg = RepoConfig::from_toml_str(&verified_head.tsf_toml_raw)
                                .map_err(|err| ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: format!(
                                        "pinned .tsf.toml parse/validation failed for '{}': {err}",
                                        entry.project_id
                                    ),
                                })?;
                            parsed_repo_cfg
                                .validate_against_project(&entry)
                                .map_err(|err| ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: format!(
                                        "pinned .tsf.toml cross-config validation failed for '{}': {err}",
                                        entry.project_id
                                    ),
                                })?;

                            // P1 #5: Fail-closed validation of EVERY `CompanionWorking` repo's
                            // pinned head SHA and `.tsf.toml` (matching `project.rs` & MCP) BEFORE
                            // reconciling any GitHub rulesets or registering into `projects.toml`,
                            // and bind sorted `(slug, head_sha, tsf_toml_sha256)` into
                            // `validation_evidence_sha256`!
                            let mut companion_evidence: Vec<(String, String, String)> = Vec::new();
                            let mut verified_companions: Vec<(String, String, String, String)> =
                                Vec::new();
                            for companion_repo in entry
                                .repos
                                .iter()
                                .filter(|r| r.role == RepoRole::CompanionWorking)
                            {
                                let companion_slug = companion_repo.full_name();
                                let Some((comp_owner, comp_name)) =
                                    companion_repo.effective_owner_and_name()
                                else {
                                    return Err(ProjectsMutationError::PreCommit {
                                        status: StatusCode::CONFLICT,
                                        message: format!(
                                            "companion_working repository '{companion_slug}' is missing valid owner/name for '{}'",
                                            entry.project_id
                                        ),
                                    });
                                };
                                let companion_head = runtime_handle
                                    .block_on(repo_head_verifier.verify_companion_repo_tsf_toml(
                                        comp_owner,
                                        comp_name,
                                    ))
                                    .map_err(|reason| ProjectsMutationError::PreCommit {
                                        status: StatusCode::CONFLICT,
                                        message: format!(
                                            "companion_working repository '{companion_slug}' .tsf.toml verification failed for '{}': {reason}",
                                            entry.project_id
                                        ),
                                    })?;
                                let companion_head_sha =
                                    companion_head.head_sha.trim().to_ascii_lowercase();
                                if !is_valid_40_hex_sha(&companion_head_sha) {
                                    return Err(ProjectsMutationError::PreCommit {
                                        status: StatusCode::CONFLICT,
                                        message: format!(
                                            "companion_working repository '{companion_slug}' returned invalid 40-hex head_sha '{}' for '{}'",
                                            companion_head.head_sha, entry.project_id
                                        ),
                                    });
                                }
                                let companion_sha =
                                    sha256_hex(companion_head.tsf_toml_raw.as_bytes());
                                if companion_sha != companion_head.tsf_toml_sha256 {
                                    return Err(ProjectsMutationError::PreCommit {
                                        status: StatusCode::CONFLICT,
                                        message: format!(
                                            "companion_working repository '{companion_slug}' .tsf.toml content digest '{companion_sha}' does not match verifier sha256 '{}'",
                                            companion_head.tsf_toml_sha256
                                        ),
                                    });
                                }
                                let companion_cfg =
                                    RepoConfig::from_toml_str(&companion_head.tsf_toml_raw)
                                        .map_err(|err| ProjectsMutationError::PreCommit {
                                            status: StatusCode::CONFLICT,
                                            message: format!(
                                                "companion_working repository '{companion_slug}' .tsf.toml parse/validation failed for '{}': {err}",
                                                entry.project_id
                                            ),
                                        })?;
                                companion_cfg.validate_against_project(&entry).map_err(|err| {
                                    ProjectsMutationError::PreCommit {
                                        status: StatusCode::CONFLICT,
                                        message: format!(
                                            "companion_working repository '{companion_slug}' .tsf.toml cross-config validation failed for '{}': {err}",
                                            entry.project_id
                                        ),
                                    }
                                })?;
                                companion_evidence.push((
                                    companion_slug.to_ascii_lowercase(),
                                    companion_head_sha.clone(),
                                    companion_sha.clone(),
                                ));
                                verified_companions.push((
                                    comp_owner.to_string(),
                                    comp_name.to_string(),
                                    companion_head_sha,
                                    companion_sha,
                                ));
                            }
                            companion_evidence.sort();
                            // P1 #3: Acquire and hold shared `DryRunReceiptFlockGuard` (strictly
                            // AFTER `RegistryFlockGuard` so lock ordering is always
                            // `RegistryFlockGuard` -> `DryRunReceiptFlockGuard` and deadlock is
                            // impossible) BEFORE verifying the dry-run receipt and keep it held
                            // across live GitHub reconciliation, post-reconciliation rechecks, and
                            // `projects.toml` commit so a concurrent rerun cannot invalidate the
                            // receipt mid-enrollment.
                            let _dry_run_receipt_lock =
                                if state_dir.join("onboarding-dry-run").exists() {
                                    Some(
                                        DryRunReceiptFlockGuard::acquire_shared(
                                            &state_dir,
                                            &primary_owner,
                                            &primary_name,
                                            &expected_base_sha,
                                        )
                                        .map_err(|reason| ProjectsMutationError::PreCommit {
                                            status: StatusCode::CONFLICT,
                                            message: format!(
                                                "failed to lock disposable Runner dry-run check receipt for '{}': {reason}",
                                                entry.project_id
                                            ),
                                        })?,
                                    )
                                } else {
                                    None
                                };
                            let empty_extra_sha = empty_onboarding_extra_files_sha256();
                            let expected_git_host = resolve_project_primary_git_host(&entry)
                                .map_err(|reason| ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: format!(
                                        "invalid primary git_host for '{}': {reason}",
                                        entry.project_id
                                    ),
                                })?;
                            let dry_run_checks_sha = dry_run_check_verifier
                                .verify_dry_run_checks_with_repo_context(
                                    &state_dir,
                                    &primary_owner,
                                    &primary_name,
                                    &expected_base_sha,
                                    &verified_head.tsf_toml_sha256,
                                    &parsed_repo_cfg,
                                    Some(&empty_extra_sha),
                                    Some(entry.ci.publish_base_checks),
                                    Some(&expected_git_host),
                                    Some(verified_head.default_branch.as_str()),
                                )
                                .map_err(|reason| ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: format!(
                                        "disposable Runner dry-run check evidence verification failed for '{}': {reason}",
                                        entry.project_id
                                    ),
                                })?;
                            // Reload authoritative `app_ids_by_owner` from live `<state_dir>/host.toml`
                            // under `RegistryFlockGuard` and enforce `policy_revision` before any
                            // preview or live GitHub mutation so App ID rotation in a running
                            // helper/ingress cannot bypass policy drift detection (Spec §6.2).
                            let app_ids_by_owner = resolve_live_app_ids_by_owner(
                                Some(&state_dir),
                                &cached_app_ids_by_owner,
                            )
                            .map_err(|reason| ProjectsMutationError::PreCommit {
                                status: StatusCode::INTERNAL_SERVER_ERROR,
                                message: format!(
                                    "failed to reload live host.toml policy for '{}': {reason}",
                                    entry.project_id
                                ),
                            })?;
                            let actual_policy_revision =
                                compute_enrollment_policy_revision(&entry, &app_ids_by_owner);
                            if actual_policy_revision != expected_policy_revision {
                                return Err(ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: format!(
                                        "effective protection policy_revision mismatch: computed '{actual_policy_revision}', manifest expects '{expected_policy_revision}'"
                                    ),
                                });
                            }

                            let preview_reports = preview_onboarding_rulesets(
                                &entry,
                                ruleset_reconciler.as_ref(),
                                &app_ids_by_owner,
                            )
                            .map_err(|errs| ProjectsMutationError::PreCommit {
                                status: StatusCode::BAD_GATEWAY,
                                message: format!(
                                    "live dry-run GitHub rulesets preview failed before enrollment for '{}': {}",
                                    entry.project_id,
                                    errs.join("; ")
                                ),
                            })?;
                            let dry_run_registry_sha = sha256_hex(after_toml.as_bytes());
                            let actual_validation_sha =
                                compute_enrollment_validation_evidence_with_companions(
                                    &verified_head.tsf_toml_raw,
                                    &entry,
                                    &preview_reports,
                                    &dry_run_registry_sha,
                                    &dry_run_checks_sha,
                                    &companion_evidence,
                                )
                                .map_err(|errs| ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: format!(
                                        "pinned .tsf.toml cross-config validation failed for '{}': {}",
                                        entry.project_id,
                                        errs.join("; ")
                                    ),
                                })?;
                            // P1 #1: Enforce the EXACT SAME unified `validation_evidence_sha256`
                            // (covering pinned `.tsf.toml`, validated `ProjectEntry`, live
                            // `dry_run: true` GitHub Rulesets preview, dry-run `projects.toml`
                            // merge, and disposable Runner `[preflight]+[[checks]]` receipt) for
                            // BOTH `DeterministicWizard` and `AgentTurn` origins — zero bypass!
                            if actual_validation_sha != expected_validation_sha {
                                return Err(ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: format!(
                                        "validation_evidence_sha256 mismatch at '{expected_base_sha}': computed '{actual_validation_sha}', manifest expects '{expected_validation_sha}'"
                                    ),
                                });
                            }

                            // EXTERNAL MUTATION BOUNDARY: Reconcile GitHub Rulesets & Immutable
                            // Releases (Spec §6.2). Once the first live `dry_run: false` call is
                            // attempted, ANY failure (reconciliation error, HEAD drift during
                            // reconciliation, or registry write error) MUST classify as
                            // `PostCommitUncertain` (never terminal `Failed`) because external
                            // GitHub protections may already have been mutated.
                            // Round-11 P1-1: Re-assert every repository (primary + all companions)
                            // targets GitHub right before live GitHub Rulesets reconciliation!
                            if let Err(reason) = validate_project_repos_github_only(&entry) {
                                return Err(ProjectsMutationError::PreCommit {
                                    status: StatusCode::CONFLICT,
                                    message: format!(
                                        "live rulesets reconciliation rejected unsupported git_host for '{}': {reason}",
                                        entry.project_id
                                    ),
                                });
                            }
                            let mut reconciled_repos = Vec::with_capacity(entry.repos.len());
                            for repo_entry in &entry.repos {
                                let full_repo = repo_entry.full_name();
                                let Some((owner, name)) = repo_entry.effective_owner_and_name()
                                else {
                                    return Err(ProjectsMutationError::PreCommit {
                                        status: StatusCode::CONFLICT,
                                        message: format!(
                                            "repository '{full_repo}' is missing valid owner/name for live rulesets reconciliation"
                                        ),
                                    });
                                };
                                let app_integration_id = app_ids_by_owner
                                    .get(&owner.to_ascii_lowercase())
                                    .copied();
                                let merge_method =
                                    tsf_adapters::git_mirror::BareMirrorStore::in_state_dir(
                                        &state_dir,
                                    )
                                    .read_repo_merge_method(owner, name, None)
                                    .unwrap_or_default();
                                ruleset_reconciler
                                    .reconcile_protections(&ReconcileRepoProtectionsRequest {
                                        owner: owner.to_string(),
                                        repo: name.to_string(),
                                        role: repo_entry.role,
                                        autonomy_mode: entry.autonomy_mode,
                                        app_integration_id,
                                        merge_method,
                                        dry_run: false,
                                    })
                                    .map_err(|err| ProjectsMutationError::PostCommitUncertain {
                                        message: format!(
                                            "failed while reconciling live GitHub rulesets/protections for '{}' (previously reconciled: {:?}; external GitHub state may be partially mutated): {err}",
                                            full_repo, reconciled_repos
                                        ),
                                    })?;
                                reconciled_repos.push(full_repo);
                            }

                            // Recheck live default-branch HEAD & pinned `.tsf.toml` IMMEDIATELY
                            // before committing `projects.toml` under `HostConfigFlockGuard` +
                            // `RegistryFlockGuard` so a default-branch advance during GitHub
                            // Rulesets reconciliation cannot enroll a stale commit. Because live
                            // GitHub protections were already reconciled, keep ledger in
                            // `uncertain_reconciling` AND return HTTP `409 Conflict` (`head_moved`)
                            // per Spec §6.2 (P2 #11).
                            let rechecked_head = runtime_handle
                                .block_on(repo_head_verifier.verify_live_head_and_tsf_toml(
                                    &primary_owner,
                                    &primary_name,
                                    &expected_base_sha,
                                ))
                                .map_err(|reason| {
                                    if reason.contains("HEAD")
                                        && (reason.contains("moved")
                                            || reason.contains("advanced")
                                            || reason.contains("does not match"))
                                    {
                                        ProjectsMutationError::PostCommitUncertainConflict {
                                            code: "head_moved",
                                            message: format!(
                                                "post-reconciliation live repo HEAD moved after reconciling {:?}: {reason}",
                                                reconciled_repos
                                            ),
                                        }
                                    } else {
                                        ProjectsMutationError::PostCommitUncertain {
                                            message: format!(
                                                "post-reconciliation live repo HEAD recheck failed after reconciling {:?}: {reason}",
                                                reconciled_repos
                                            ),
                                        }
                                    }
                                })?;
                            if !rechecked_head
                                .head_sha
                                .eq_ignore_ascii_case(&expected_base_sha)
                                || sha256_hex(rechecked_head.tsf_toml_raw.as_bytes())
                                    != verified_head.tsf_toml_sha256
                            {
                                return Err(ProjectsMutationError::PostCommitUncertainConflict {
                                    code: "head_moved",
                                    message: format!(
                                        "default-branch '{}' HEAD advanced to '{}' during GitHub rulesets reconciliation (expected '{expected_base_sha}'; reconciled {:?}, projects.toml not modified)",
                                        rechecked_head.default_branch,
                                        rechecked_head.head_sha,
                                        reconciled_repos
                                    ),
                                });
                            }
                            // P1 #5 & P2 #7: Also re-verify EVERY `CompanionWorking` repo's pinned
                            // HEAD FIRST (passing `expected_comp_sha` so `verify_live_head_and_tsf_toml`
                            // checks `live_head_sha == expected_comp_sha` BEFORE fetching/parsing
                            // `.tsf.toml`) and `.tsf.toml` digest AFTER GitHub Rulesets reconciliation
                            // (under `RegistryFlockGuard`). Even if the moved commit deleted or
                            // broke `.tsf.toml`, companion HEAD movement MUST return HTTP `409 Conflict`
                            // (`code = "head_moved"`) and preserve `uncertain_reconciling`!
                            for (comp_owner, comp_name, expected_comp_sha, expected_comp_toml_sha) in
                                &verified_companions
                            {
                                let comp_slug = format!("{comp_owner}/{comp_name}");
                                let rechecked_comp = runtime_handle
                                    .block_on(repo_head_verifier.verify_live_head_and_tsf_toml(
                                        comp_owner,
                                        comp_name,
                                        expected_comp_sha,
                                    ))
                                    .map_err(|reason| {
                                        if reason.contains("HEAD")
                                            && (reason.contains("moved")
                                                || reason.contains("advanced")
                                                || reason.contains("does not match"))
                                        {
                                            ProjectsMutationError::PostCommitUncertainConflict {
                                                code: "head_moved",
                                                message: format!(
                                                    "post-reconciliation companion_working '{comp_slug}' HEAD moved after reconciling {:?}: {reason}",
                                                    reconciled_repos
                                                ),
                                            }
                                        } else {
                                            ProjectsMutationError::PostCommitUncertain {
                                                message: format!(
                                                    "post-reconciliation companion_working '{comp_slug}' HEAD recheck failed after reconciling {:?}: {reason}",
                                                    reconciled_repos
                                                ),
                                            }
                                        }
                                    })?;
                                if !rechecked_comp
                                    .head_sha
                                    .eq_ignore_ascii_case(expected_comp_sha)
                                {
                                    return Err(ProjectsMutationError::PostCommitUncertainConflict {
                                        code: "head_moved",
                                        message: format!(
                                            "companion_working '{comp_slug}' drifted during GitHub rulesets reconciliation (expected head '{expected_comp_sha}', observed head '{}'; reconciled {:?}, projects.toml not modified)",
                                            rechecked_comp.head_sha,
                                            reconciled_repos
                                        ),
                                    });
                                }
                                let rechecked_comp_toml_sha =
                                    sha256_hex(rechecked_comp.tsf_toml_raw.as_bytes());
                                if rechecked_comp_toml_sha != *expected_comp_toml_sha
                                    || !rechecked_comp
                                        .tsf_toml_sha256
                                        .eq_ignore_ascii_case(expected_comp_toml_sha)
                                {
                                    return Err(ProjectsMutationError::PostCommitUncertainConflict {
                                        code: "head_moved",
                                        message: format!(
                                            "companion_working '{comp_slug}' drifted during GitHub rulesets reconciliation (expected head '{expected_comp_sha}' toml '{expected_comp_toml_sha}', observed head '{}' toml '{rechecked_comp_toml_sha}'; reconciled {:?}, projects.toml not modified)",
                                            rechecked_comp.head_sha,
                                            reconciled_repos
                                        ),
                                    });
                                }
                            }

                            // P1 #3: Re-verify the disposable Runner dry-run receipt immediately
                            // before committing `projects.toml` while STILL holding
                            // `HostConfigFlockGuard`, `RegistryFlockGuard`, and shared
                            // `DryRunReceiptFlockGuard`.
                            let rechecked_dry_run_checks_sha = dry_run_check_verifier
                                .verify_dry_run_checks_with_repo_context(
                                    &state_dir,
                                    &primary_owner,
                                    &primary_name,
                                    &expected_base_sha,
                                    &verified_head.tsf_toml_sha256,
                                    &parsed_repo_cfg,
                                    Some(&empty_extra_sha),
                                    Some(entry.ci.publish_base_checks),
                                    Some(&expected_git_host),
                                    Some(rechecked_head.default_branch.as_str()),
                                )
                                .map_err(|reason| ProjectsMutationError::PostCommitUncertain {
                                    message: format!(
                                        "post-reconciliation disposable Runner dry-run check receipt verification failed after reconciling {:?}: {reason}",
                                        reconciled_repos
                                    ),
                                })?;
                            if rechecked_dry_run_checks_sha != dry_run_checks_sha {
                                return Err(ProjectsMutationError::PostCommitUncertain {
                                    message: format!(
                                        "disposable Runner dry-run check receipt changed during GitHub rulesets reconciliation (expected '{dry_run_checks_sha}', observed '{rechecked_dry_run_checks_sha}'; reconciled {:?}, projects.toml not modified)",
                                        reconciled_repos
                                    ),
                                });
                            }

                            // P1 #3: Re-verify live `host.toml` App ID / `policy_revision` while
                            // still holding `HostConfigFlockGuard` right before committing
                            // `projects.toml`.
                            let rechecked_app_ids = resolve_live_app_ids_by_owner(
                                Some(&state_dir),
                                &cached_app_ids_by_owner,
                            )
                            .map_err(|reason| ProjectsMutationError::PostCommitUncertain {
                                message: format!(
                                    "post-reconciliation host.toml policy reload failed after reconciling {:?}: {reason}",
                                    reconciled_repos
                                ),
                            })?;
                            let rechecked_policy_revision =
                                compute_enrollment_policy_revision(&entry, &rechecked_app_ids);
                            if rechecked_policy_revision != expected_policy_revision {
                                return Err(ProjectsMutationError::PostCommitUncertainConflict {
                                    code: "policy_changed",
                                    message: format!(
                                        "effective protection policy_revision changed during reconciliation: computed '{rechecked_policy_revision}', manifest expects '{expected_policy_revision}' (reconciled {:?}, projects.toml not modified)",
                                        reconciled_repos
                                    ),
                                });
                            }

                            // P1 #2, P2 #4 & P2 #8: IMMEDIATELY BEFORE atomic replacement of
                            // `projects.toml` (still inside `RegistryFlockGuard`), inspect
                            // `symlink_metadata` + read RAW BYTES FIRST via the canonical helper:
                            // - Any symlink (including a dangling symlink!) fails closed with
                            //   HTTP `409 Conflict` (`code = "registry_conflict"`), NEVER treated
                            //   as `NotFound` and NEVER overwritten.
                            // - Any concurrent byte edit (including malformed TOML!) compares
                            //   `fresh_rev != manifest_rev` BEFORE UTF-8/TOML parsing and
                            //   deterministically returns HTTP `409 Conflict` (`registry_conflict`).
                            let live_snap = read_projects_registry_raw_and_revision(&state_dir)
                                .map_err(|err| match err {
                                    ProjectsRegistryReadError::Symlink { path } => {
                                        ProjectsMutationError::PostCommitUncertainConflict {
                                            code: "registry_conflict",
                                            message: format!(
                                                "projects.toml became a symlink at '{}' before enrollment commit (reconciled {:?}, projects.toml not overwritten)",
                                                path.display(),
                                                reconciled_repos
                                            ),
                                        }
                                    }
                                    ProjectsRegistryReadError::Io { path, source } => {
                                        ProjectsMutationError::PostCommitUncertain {
                                            message: format!(
                                                "failed to re-read live '{}' before enrollment commit after reconciling {:?}: {source}",
                                                path.display(),
                                                reconciled_repos
                                            ),
                                        }
                                    }
                                })?;
                            let live_bytes_opt = live_snap.bytes;
                            let expected_absent = live_bytes_opt.is_none();
                            let fresh_rev = live_snap.revision;
                            if fresh_rev != manifest_rev {
                                return Err(ProjectsMutationError::PostCommitUncertainConflict {
                                    code: "registry_conflict",
                                    message: format!(
                                        "projects.toml registry_revision changed before enrollment commit: expected '{manifest_rev}', current '{fresh_rev}' (reconciled {:?}, projects.toml not overwritten)",
                                        reconciled_repos
                                    ),
                                });
                            }
                            let mut fresh_cfg = match live_bytes_opt {
                                Some(bytes) => {
                                    let raw = String::from_utf8(bytes).map_err(|e| {
                                        ProjectsMutationError::PostCommitUncertain {
                                            message: format!(
                                                "invalid UTF-8 in live projects.toml before enrollment commit after reconciling {:?}: {e}",
                                                reconciled_repos
                                            ),
                                        }
                                    })?;
                                    ProjectsConfig::from_toml_str(&raw).map_err(|e| {
                                        ProjectsMutationError::PostCommitUncertain {
                                            message: format!(
                                                "invalid live projects.toml before enrollment commit after reconciling {:?}: {e}",
                                                reconciled_repos
                                            ),
                                        }
                                    })?
                                }
                                None => ProjectsConfig {
                                    version: 1,
                                    projects: Vec::new(),
                                },
                            };
                            if fresh_cfg
                                .projects
                                .iter()
                                .any(|p| p.project_id == entry.project_id)
                            {
                                return Err(ProjectsMutationError::PostCommitUncertainConflict {
                                    code: "registry_conflict",
                                    message: format!(
                                        "project '{}' is already enrolled in live projects.toml (reconciled {:?}, projects.toml not overwritten)",
                                        entry.project_id, reconciled_repos
                                    ),
                                });
                            }
                            fresh_cfg.projects.push(entry.clone());
                            let fresh_after_toml = fresh_cfg.to_toml_string().map_err(|e| {
                                ProjectsMutationError::PostCommitUncertain {
                                    message: format!(
                                        "failed to serialize freshly read projects.toml before commit after reconciling {:?}: {e}",
                                        reconciled_repos
                                    ),
                                }
                            })?;
                            let fresh_registry_sha = sha256_hex(fresh_after_toml.as_bytes());
                            if fresh_registry_sha != dry_run_registry_sha {
                                return Err(ProjectsMutationError::PostCommitUncertainConflict {
                                    code: "registry_conflict",
                                    message: format!(
                                        "freshly rendered projects.toml digest '{fresh_registry_sha}' drifted from validated dry-run digest '{dry_run_registry_sha}' (reconciled {:?}, projects.toml not overwritten)",
                                        reconciled_repos
                                    ),
                                });
                            }

                            let new_rev = format!("sha256:{fresh_registry_sha}");
                            write_projects_toml_rendered_cas_unlocked(
                                &state_dir,
                                &fresh_after_toml,
                                expected_absent,
                                &lock,
                            )
                            .map_err(|err| {
                                map_enrollment_projects_write_error(err, &reconciled_repos)
                            })?;
                            drop(_dry_run_receipt_lock);

                            // POST-COMMIT BOUNDARY: `projects.toml` is committed; any subsequent
                            // error MUST be classified as Uncertain (never terminal Failed).
                            let evidence = ApprovalExecutionEvidence {
                                operation_id: op_id.clone(),
                                approval_id,
                                operation: op_name,
                                target,
                                payload_sha256,
                                diff_sha256,
                                project_id: enrolled_id.clone(),
                                previous_registry_revision: current_rev,
                                resulting_registry_revision: new_rev.clone(),
                                reconciled_repos,
                                recorded_at_ms: current_unix_ms(),
                            };
                            if let Err(err) =
                                write_approval_evidence_unlocked(&state_dir, &evidence, &lock)
                            {
                                return Err(ProjectsMutationError::PostCommitUncertain {
                                    message: format!(
                                        "projects.toml committed ({new_rev}) for '{enrolled_id}' but failed to persist durable approval evidence: {err}"
                                    ),
                                });
                            }
                            drop(lock);
                            drop(_host_lock);
                            Ok(format!(
                                "op={op_id} enrolled '{enrolled_id}' into projects.toml ({new_rev})"
                            ))
                        },
                    )
                    .await;
                    match run {
                        Ok(Ok(summary)) => ApprovalExecutionOutcome::Executed { summary },
                        Ok(Err(ProjectsMutationError::PreCommit { message, .. })) => {
                            ApprovalExecutionOutcome::Failed {
                                reason: format!("op={}: {message}", ctx.operation_id),
                            }
                        }
                        Ok(Err(ProjectsMutationError::PreCommitConflict { code, message })) => {
                            ApprovalExecutionOutcome::FailedConflict {
                                code: code.to_string(),
                                reason: format!("op={}: {message}", ctx.operation_id),
                            }
                        }
                        Ok(Err(ProjectsMutationError::PostCommitUncertain { message })) => {
                            ApprovalExecutionOutcome::Uncertain {
                                reason: format!("op={}: {message}", ctx.operation_id),
                            }
                        }
                        Ok(Err(ProjectsMutationError::PostCommitUncertainConflict {
                            code,
                            message,
                        })) => ApprovalExecutionOutcome::UncertainConflict {
                            code: code.to_string(),
                            reason: format!("op={}: {message}", ctx.operation_id),
                        },
                        Err(err) => ApprovalExecutionOutcome::Uncertain {
                            reason: format!(
                                "op={}: executor task join failed (commit state uncertain): {err}",
                                ctx.operation_id
                            ),
                        },
                    }
                }
                "onboarding.open_config_pr" | "config.open_pr" | "pipeline.open_pr" => {
                    let Some(state_dir) = ctx.state.state_dir.clone() else {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: host state_dir not configured for {} verification",
                                ctx.operation_id, ctx.manifest.operation
                            ),
                        };
                    };
                    // P1 #5: Require non-empty manifest.base_sha, manifest.diff_sha256,
                    // manifest.validation_evidence_sha256, and manifest.policy_revision.
                    let expected_base_sha = match ctx
                        .manifest
                        .base_sha
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| is_valid_40_hex_sha(s))
                    {
                        Some(sha) => sha.to_ascii_lowercase(),
                        None => {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: {} requires a valid 40-hex manifest.base_sha",
                                    ctx.operation_id, ctx.manifest.operation
                                ),
                            };
                        }
                    };
                    let expected_diff_sha256 = ctx.manifest.diff_sha256.trim().to_string();
                    if expected_diff_sha256.is_empty() {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: {} requires non-empty manifest.diff_sha256",
                                ctx.operation_id, ctx.manifest.operation
                            ),
                        };
                    }
                    let Some(expected_validation_sha) = ctx
                        .manifest
                        .validation_evidence_sha256
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                    else {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: {} requires non-empty manifest.validation_evidence_sha256",
                                ctx.operation_id, ctx.manifest.operation
                            ),
                        };
                    };
                    let Some(expected_policy_revision) = ctx
                        .manifest
                        .policy_revision
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                    else {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: {} requires non-empty manifest.policy_revision",
                                ctx.operation_id, ctx.manifest.operation
                            ),
                        };
                    };

                    let payload: crate::ui::onboarding_routes::OpenConfigPrPayload =
                        match serde_json::from_str(ctx.canonical_payload) {
                            Ok(p) => p,
                            Err(err) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: invalid {} JSON payload: {err}",
                                        ctx.operation_id, ctx.manifest.operation
                                    ),
                                };
                            }
                        };
                    let parsed_repo = match tsf_policy::config::ProjectRepoEntry::parse_slug(
                        &payload.repo,
                        RepoRole::Primary,
                    ) {
                        Ok(r) => r,
                        Err(err) => {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!("op={}: invalid payload repo: {err}", ctx.operation_id),
                            };
                        }
                    };
                    if !crate::ui::onboarding_routes::is_safe_git_branch_name(
                        &payload.default_branch,
                    ) {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: unsafe default_branch '{}' in {} payload",
                                ctx.operation_id, payload.default_branch, ctx.manifest.operation
                            ),
                        };
                    }
                    if !payload.base_sha.trim().eq_ignore_ascii_case(&expected_base_sha) {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: payload base_sha '{}' does not match manifest.base_sha '{expected_base_sha}'",
                                ctx.operation_id, payload.base_sha
                            ),
                        };
                    }
                    let full_slug = parsed_repo.full_name();
                    // P1 #2, #3 & P2 #4: Check live `<state_dir>/projects.toml` via canonical
                    // `symlink_metadata` + `O_NOFOLLOW` BEFORE `ctx.state.projects.load_projects()`
                    // so any symlink fails closed with `registry_conflict` without being followed!
                    if let Err(err) =
                        crate::ui::onboarding_routes::ensure_config_pr_repo_not_non_primary(
                            Some(&state_dir),
                            None,
                            &full_slug,
                        )
                    {
                        return match err {
                            crate::ui::onboarding_routes::ConfigPrRepoRoleError::NonPrimaryRepo(
                                msg,
                            ) => ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: public_release_repo_forbidden: {msg}",
                                    ctx.operation_id
                                ),
                            },
                            crate::ui::onboarding_routes::ConfigPrRepoRoleError::RegistryConflict(
                                msg,
                            ) => ApprovalExecutionOutcome::FailedConflict {
                                code: "registry_conflict".to_string(),
                                reason: format!(
                                    "op={}: registry_conflict: {msg}",
                                    ctx.operation_id
                                ),
                            },
                            crate::ui::onboarding_routes::ConfigPrRepoRoleError::RegistryUnavailable(
                                msg,
                            ) => ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: projects_registry_unavailable: {msg}",
                                    ctx.operation_id
                                ),
                            },
                        };
                    }
                    let fallback_projects = match ctx.state.projects.load_projects() {
                        Ok(cfg) => cfg,
                        Err(err) => {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: projects_registry_unavailable: failed to load projects registry to verify repo role before config PR: {err}",
                                    ctx.operation_id
                                ),
                            };
                        }
                    };
                    if let Err(err) =
                        crate::ui::onboarding_routes::ensure_config_pr_repo_not_non_primary(
                            None,
                            Some(&fallback_projects),
                            &full_slug,
                        )
                    {
                        return match err {
                            crate::ui::onboarding_routes::ConfigPrRepoRoleError::NonPrimaryRepo(
                                msg,
                            ) => ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: public_release_repo_forbidden: {msg}",
                                    ctx.operation_id
                                ),
                            },
                            crate::ui::onboarding_routes::ConfigPrRepoRoleError::RegistryConflict(
                                msg,
                            ) => ApprovalExecutionOutcome::FailedConflict {
                                code: "registry_conflict".to_string(),
                                reason: format!(
                                    "op={}: registry_conflict: {msg}",
                                    ctx.operation_id
                                ),
                            },
                            crate::ui::onboarding_routes::ConfigPrRepoRoleError::RegistryUnavailable(
                                msg,
                            ) => ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: projects_registry_unavailable: {msg}",
                                    ctx.operation_id
                                ),
                            },
                        };
                    }
                    if !crate::ui::onboarding_routes::manifest_target_matches_config_pr(
                        &ctx.manifest.target,
                        &full_slug,
                        &payload.default_branch,
                    ) {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: manifest target '{}' does not match payload repo '{full_slug}@{}'",
                                ctx.operation_id, ctx.manifest.target, payload.default_branch
                            ),
                        };
                    }
                    // P1 #1 & #3: Reject `.tsf.toml`, non-normalized paths (`.`, `..`, `//`),
                    // unsafe paths, and duplicate/case-colliding keys inside `extra_files`.
                    if let Err(err) = crate::ui::onboarding_routes::validate_config_pr_extra_files(
                        &payload.extra_files,
                    ) {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!("op={}: {err}", ctx.operation_id),
                        };
                    }

                    let is_onboarding_pr = ctx.manifest.operation == "onboarding.open_config_pr";
                    if is_onboarding_pr && payload.tsf_toml.is_none() {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: onboarding.open_config_pr requires payload.tsf_toml",
                                ctx.operation_id
                            ),
                        };
                    }
                    if payload.tsf_toml.is_none() && payload.extra_files.is_empty() {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: {} payload has no files to commit",
                                ctx.operation_id, ctx.manifest.operation
                            ),
                        };
                    }
                    if let Some(ref entry) = payload.project_entry {
                        if entry.autonomy_mode == AutonomyMode::AutonomousSquash {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: graduation into autonomous_squash is CLI-only",
                                    ctx.operation_id
                                ),
                            };
                        }
                        if entry.repos.iter().any(|r| {
                            r.full_name().eq_ignore_ascii_case(&full_slug)
                                && r.role != RepoRole::Primary
                        }) {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: public_release_repo_forbidden: project_entry registers '{full_slug}' as a non-primary/public_release repository",
                                    ctx.operation_id
                                ),
                            };
                        }
                        let Some(primary) =
                            entry.repos.iter().find(|r| r.role == RepoRole::Primary)
                        else {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: payload project_entry missing primary repo",
                                    ctx.operation_id
                                ),
                            };
                        };
                        if !primary.full_name().eq_ignore_ascii_case(&full_slug) {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: payload project_entry primary repo '{}' does not match '{full_slug}'",
                                    ctx.operation_id,
                                    primary.full_name()
                                ),
                            };
                        }
                    }

                    // Round 16 P1-1: Acquire `HostConfigFlockGuard` FIRST (strictly obeying global
                    // lock order `HostConfigFlockGuard -> DryRunReceiptFlockGuard`), validate the
                    // effective `github.com` host binding UNDER THE LOCK before calling
                    // `ruleset_reconciler` preview, `onboarding_inspector`, or `onboarding_pr_opener`,
                    // and hold `_config_pr_host_lock` through live PR publication so a concurrent
                    // `host.toml` edit cannot withdraw the GitHub binding before publication!
                    let _config_pr_host_lock = if ctx.state.enforce_github_com_binding {
                        let state_dir_lock = state_dir.clone();
                        let state_for_lock = ctx.state.with_github_com_pinned_clients();
                        match tokio::task::spawn_blocking(move || {
                            let host_lock = HostConfigFlockGuard::acquire(&state_dir_lock)?;
                            if crate::ui::console_v2_routes::ensure_github_com_host_binding_locked(
                                &state_for_lock,
                                false,
                                &host_lock,
                            )
                            .is_err()
                            {
                                return Err(
                                    "effective github.com host binding check under HostConfigFlockGuard failed before config PR execution"
                                        .to_string(),
                                );
                            }
                            Ok::<HostConfigFlockGuard, String>(host_lock)
                        })
                        .await
                        {
                            Ok(Ok(lock)) => Some(lock),
                            Ok(Err(reason)) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!("op={}: {reason}", ctx.operation_id),
                                };
                            }
                            Err(err) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: failed to acquire HostConfigFlockGuard before config PR execution: {err}",
                                        ctx.operation_id
                                    ),
                                };
                            }
                        }
                    } else {
                        None
                    };

                    // P1 #5 Check 2: Verify live `policy_revision` matches `manifest.policy_revision`.
                    let live_app_ids = match resolve_live_app_ids_by_owner(
                        Some(&state_dir),
                        &ctx.state.app_ids_by_owner,
                    ) {
                        Ok(ids) => ids,
                        Err(err) => {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: failed to resolve live host app_ids: {err}",
                                    ctx.operation_id
                                ),
                            };
                        }
                    };
                    let live_policy_revision =
                        crate::ui::onboarding_routes::compute_config_pr_policy_revision(
                            &full_slug,
                            &payload.default_branch,
                            payload.project_entry.as_ref(),
                            &live_app_ids,
                        );
                    if live_policy_revision != expected_policy_revision {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: policy_revision mismatch: manifest expects '{expected_policy_revision}', live policy is '{live_policy_revision}'",
                                ctx.operation_id
                            ),
                        };
                    }

                    // P1 #5 & P2 #5 Check 3: Verify disposable dry-run receipt digest & candidate
                    // `.tsf.toml` SHA and recompute canonical `validation_evidence_sha256` against
                    // manifest. For `pipeline.open_pr` in a `pipeline_authoring` session on an
                    // already-enrolled primary repository (Spec §6.3), optional schema-only
                    // validation against the registered `ProjectEntry` is supported when no dry-run
                    // receipt was run; `onboarding.open_config_pr` ALWAYS strictly requires a
                    // passing disposable Runner dry-run receipt!
                    let is_pipeline_open_pr = ctx.manifest.operation == "pipeline.open_pr";
                    let session_is_pipeline_authoring = ctx
                        .state
                        .ledger
                        .lock()
                        .ok()
                        .and_then(|guard| {
                            guard.get_interactive_session(&ctx.manifest.session_id).ok()
                        })
                        .flatten()
                        .is_some_and(|s| s.profile == SessionProfile::PipelineAuthoring);
                    let allow_pipeline_schema_only =
                        is_pipeline_open_pr && session_is_pipeline_authoring;

                    // Round-24 Standards P1-1: Validate ALL repository providers (`git_host`) on
                    // `payload.project_entry` BEFORE selecting receipt vs schema-only evidence so
                    // a same-slug non-GitHub `project_entry` can NEVER bypass provider validation!
                    if let Some(ref entry) = payload.project_entry
                        && let Err(reason) = validate_project_repos_github_only(entry)
                    {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: invalid_project_git_host: {reason}",
                                ctx.operation_id
                            ),
                        };
                    }

                    let compute_verified_pipeline_schema_digest =
                        |repo_cfg: &RepoConfig, computed_sha: &str| -> Result<String, String> {
                            let registered_entry = crate::ui::onboarding_routes::find_registered_primary_project_fail_closed(
                                Some(&state_dir),
                                Some(&fallback_projects),
                                &full_slug,
                            )
                            .map_err(crate::ui::onboarding_routes::ProjectsRegistryLoadError::into_message)?
                            .ok_or_else(|| {
                                format!(
                                    "repository '{full_slug}' is not enrolled as a primary project in projects.toml; schema-only pipeline.open_pr requires an already-enrolled primary project"
                                )
                            })?;
                            validate_project_repos_github_only(&registered_entry)?;
                            if let Some(ref entry) = payload.project_entry {
                                validate_project_repos_github_only(entry)?;
                            }
                            repo_cfg.validate_against_project(&registered_entry).map_err(|e| {
                                format!(
                                    "candidate .tsf.toml failed cross-config validation against registered project '{}': {e}",
                                    registered_entry.project_id
                                )
                            })?;
                            if let Some(ref entry) = payload.project_entry {
                                repo_cfg.validate_against_project(entry).map_err(|e| {
                                    format!("candidate .tsf.toml failed cross-config validation against payload project_entry: {e}")
                                })?;
                            }
                            let extra_sha = crate::ui::onboarding_routes::compute_extra_files_sha256(
                                &payload.extra_files,
                            );
                            Ok(
                                tsf_adapters::mcp_session::compute_pipeline_schema_validation_evidence_sha256(
                                    &full_slug,
                                    &expected_base_sha,
                                    computed_sha,
                                    &extra_sha,
                                ),
                            )
                        };

                    let mut verified_schema_only_evidence = false;
                    let mut validated_tsf_for_schema: Option<(RepoConfig, String)> = None;
                    let mut open_pr_receipt_reverify_ctx: Option<(
                        RepoConfig,
                        String,
                        String,
                        Option<bool>,
                        GitHostId,
                        String,
                    )> = None;
                    let dry_run_checks_sha256 = if let Some(ref tsf_toml_raw) = payload.tsf_toml {
                        let repo_cfg = match RepoConfig::from_toml_str(tsf_toml_raw) {
                            Ok(cfg) => cfg,
                            Err(err) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: candidate .tsf.toml failed validation: {err}",
                                        ctx.operation_id
                                    ),
                                };
                            }
                        };
                        // Round-5 P1 #1 & P2-1: Whenever `<owner>/<repo>` is registered in
                        // `<state_dir>/projects.toml` (or live registry), ALWAYS enforce
                        // `repo_cfg.validate_against_project(&registered_project)` AND reconcile
                        // `[projects.ci] publish_base_checks` fail-closed against `payload.project_entry`!
                        let registered_project = match crate::ui::onboarding_routes::find_registered_primary_project_fail_closed(
                            Some(&state_dir),
                            Some(&fallback_projects),
                            &full_slug,
                        ) {
                            Ok(Some(registered_entry)) => {
                                if let Err(reason) =
                                    validate_project_repos_github_only(&registered_entry)
                                {
                                    return ApprovalExecutionOutcome::Failed {
                                        reason: format!(
                                            "op={}: invalid_project_git_host: {reason}",
                                            ctx.operation_id
                                        ),
                                    };
                                }
                                if let Err(err) =
                                    repo_cfg.validate_against_project(&registered_entry)
                                {
                                    return ApprovalExecutionOutcome::Failed {
                                        reason: format!(
                                            "op={}: candidate .tsf.toml exceeds registered project '{}' limits: {err}",
                                            ctx.operation_id, registered_entry.project_id
                                        ),
                                    };
                                }
                                Some(registered_entry)
                            }
                            Ok(None) => None,
                            Err(crate::ui::onboarding_routes::ProjectsRegistryLoadError::SymlinkConflict(err)) => {
                                return ApprovalExecutionOutcome::FailedConflict {
                                    code: "registry_conflict".to_string(),
                                    reason: format!(
                                        "op={}: registry_conflict: {err}",
                                        ctx.operation_id
                                    ),
                                };
                            }
                            Err(crate::ui::onboarding_routes::ProjectsRegistryLoadError::Unavailable(err)) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: projects_registry_unavailable: {err}",
                                        ctx.operation_id
                                    ),
                                };
                            }
                        };
                        if let Some(ref entry) = payload.project_entry
                            && let Err(err) = repo_cfg.validate_against_project(entry)
                        {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: candidate .tsf.toml failed cross-config validation against payload project_entry: {err}",
                                    ctx.operation_id
                                ),
                            };
                        }
                        let computed_sha = sha256_hex(tsf_toml_raw.as_bytes());
                        if let Some(ref declared) = payload.tsf_toml_sha256
                            && !declared.trim().eq_ignore_ascii_case(&computed_sha)
                        {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: payload tsf_toml_sha256 '{}' does not match computed '{computed_sha}'",
                                    ctx.operation_id, declared
                                ),
                            };
                        }
                        validated_tsf_for_schema = Some((repo_cfg.clone(), computed_sha.clone()));
                        let verifier = Arc::clone(&ctx.state.dry_run_check_verifier);
                        let state_dir_v = state_dir.clone();
                        let owner_v = parsed_repo.owner.clone();
                        let repo_v = parsed_repo.name.clone();
                        let sha_v = expected_base_sha.clone();
                        let toml_sha_v = computed_sha.clone();
                        let extra_sha_v = crate::ui::onboarding_routes::compute_extra_files_sha256(
                            &payload.extra_files,
                        );
                        // Round-6 P2-1: For Phase 4 `onboarding.open_config_pr` (`version >= 2`),
                        // REQUIRE a reviewed `project_entry` so publication policy, rulesets preview,
                        // and registry merge evidence are bound identically across wizard and MCP!
                        if ctx.manifest.operation == "onboarding.open_config_pr"
                            && repo_cfg.version >= 2
                            && payload.project_entry.is_none()
                        {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: missing_project_entry: onboarding.open_config_pr with .tsf.toml version >= 2 requires a reviewed project_entry",
                                    ctx.operation_id
                                ),
                            };
                        }
                        let publish_base_v = if payload.project_entry.is_some()
                            || registered_project.is_some()
                        {
                            match tsf_adapters::ci_workflow_parser::resolve_effective_publish_base_checks_with_registered(
                                None,
                                payload.project_entry.as_ref(),
                                registered_project.as_ref(),
                            ) {
                                Ok(val) => Some(val),
                                Err(err) => {
                                    return ApprovalExecutionOutcome::Failed {
                                        reason: format!(
                                            "op={}: publish_base_checks_mismatch: {err}",
                                            ctx.operation_id
                                        ),
                                    };
                                }
                            }
                        } else if ctx.manifest.operation == "onboarding.open_config_pr" {
                            Some(false)
                        } else {
                            None
                        };
                        let expected_git_host_v = match payload
                            .project_entry
                            .as_ref()
                            .or(registered_project.as_ref())
                        {
                            Some(entry) => match resolve_project_primary_git_host(entry) {
                                Ok(h) => h,
                                Err(err) => {
                                    return ApprovalExecutionOutcome::Failed {
                                        reason: format!(
                                            "op={}: invalid_project_git_host: {err}",
                                            ctx.operation_id
                                        ),
                                    };
                                }
                            },
                            None => GitHostId::github(),
                        };
                        let default_branch_v = payload.default_branch.clone();
                        let reverify_tuple = (
                            repo_cfg.clone(),
                            toml_sha_v.clone(),
                            extra_sha_v.clone(),
                            publish_base_v,
                            expected_git_host_v.clone(),
                            default_branch_v.clone(),
                        );
                        let verify_res = tokio::task::spawn_blocking(move || {
                            verifier.verify_dry_run_checks_with_repo_context(
                                &state_dir_v,
                                &owner_v,
                                &repo_v,
                                &sha_v,
                                &toml_sha_v,
                                &repo_cfg,
                                Some(&extra_sha_v),
                                publish_base_v,
                                Some(&expected_git_host_v),
                                Some(&default_branch_v),
                            )
                        })
                        .await;
                        match verify_res {
                            Ok(Ok(digest)) => {
                                open_pr_receipt_reverify_ctx = Some(reverify_tuple);
                                Some(digest)
                            }
                            Ok(Err(reason)) => {
                                if allow_pipeline_schema_only {
                                    let (rcfg, csha) =
                                        validated_tsf_for_schema.as_ref().expect("set above");
                                    match compute_verified_pipeline_schema_digest(rcfg, csha) {
                                        Ok(schema_digest)
                                            if schema_digest == expected_validation_sha =>
                                        {
                                            verified_schema_only_evidence = true;
                                            None
                                        }
                                        Ok(schema_digest) => {
                                            return ApprovalExecutionOutcome::Failed {
                                                reason: format!(
                                                    "op={}: validation_evidence_sha256 mismatch (dry-run absent: {reason}; schema-only expected '{schema_digest}', manifest has '{expected_validation_sha}')",
                                                    ctx.operation_id
                                                ),
                                            };
                                        }
                                        Err(schema_err) => {
                                            return ApprovalExecutionOutcome::Failed {
                                                reason: format!(
                                                    "op={}: pipeline.open_pr schema validation failed: {schema_err}",
                                                    ctx.operation_id
                                                ),
                                            };
                                        }
                                    }
                                } else {
                                    return ApprovalExecutionOutcome::Failed {
                                        reason: format!(
                                            "op={}: disposable Runner dry-run receipt verification failed before opening config PR: {reason}",
                                            ctx.operation_id
                                        ),
                                    };
                                }
                            }
                            Err(err) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: dry-run receipt verification task failed: {err}",
                                        ctx.operation_id
                                    ),
                                };
                            }
                        }
                    } else {
                        None
                    };

                    if !verified_schema_only_evidence {
                        let state_dir_ev = state_dir.clone();
                        let reconciler_ev = ctx.state.ruleset_reconciler.clone();
                        let app_ids_ev = live_app_ids.clone();
                        let repo_slug_ev = full_slug.clone();
                        let base_sha_ev = expected_base_sha.clone();
                        let tsf_raw_ev = payload.tsf_toml.clone();
                        let entry_ev = payload.project_entry.clone();
                        let extra_ev = payload.extra_files.clone();
                        let checks_ev = dry_run_checks_sha256.clone();
                        let recomputed_evidence = match tokio::task::spawn_blocking(move || {
                            crate::ui::onboarding_routes::compute_config_pr_validation_evidence(
                                &state_dir_ev,
                                reconciler_ev.as_deref(),
                                &app_ids_ev,
                                &repo_slug_ev,
                                &base_sha_ev,
                                tsf_raw_ev.as_deref(),
                                entry_ev.as_ref(),
                                &extra_ev,
                                checks_ev.as_deref(),
                            )
                        })
                        .await
                        {
                            Ok(Ok(digest)) => digest,
                            Ok(Err(err)) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: validation_evidence_sha256 recomputation failed: {err}",
                                        ctx.operation_id
                                    ),
                                };
                            }
                            Err(err) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: validation_evidence_sha256 task failed: {err}",
                                        ctx.operation_id
                                    ),
                                };
                            }
                        };
                        if recomputed_evidence != expected_validation_sha {
                            // P2-1: Both wizard (`onboarding_routes.rs`) and MCP agent turns
                            // (`mcp_session.rs`) compute the EXACT SAME canonical Approval-card
                            // evidence commitment via `compute_canonical_config_pr_validation_evidence`,
                            // so no agent-specific fallback branch is needed! Only optional
                            // schema-only `pipeline.open_pr` for already-enrolled primary repos
                            // remains separate.
                            let schema_only_match = if allow_pipeline_schema_only
                                && let Some((rcfg, csha)) = validated_tsf_for_schema.as_ref()
                            {
                                matches!(
                                    compute_verified_pipeline_schema_digest(rcfg, csha),
                                    Ok(digest) if digest == expected_validation_sha
                                )
                            } else {
                                false
                            };
                            if !schema_only_match {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: validation_evidence_sha256 mismatch: manifest expects '{expected_validation_sha}', recomputed '{recomputed_evidence}'",
                                        ctx.operation_id
                                    ),
                                };
                            }
                        }
                    }

                    // Round 15 P1-1 & P1-2: `ctx.state` was already upgraded at the top of
                    // `execute()` via `with_github_com_pinned_clients()` whenever
                    // `interactive_approvals.execution_github_hostname == Some("github.com")`,
                    // so `onboarding_inspector`, `onboarding_pr_opener`, AND `ruleset_reconciler`
                    // (used during validation preview above) are all consistently pinned.
                    let effective_inspector = Arc::clone(&ctx.state.onboarding_inspector);
                    let effective_pr_opener = Arc::clone(&ctx.state.onboarding_pr_opener);

                    // P1 #5 Check 4: Read actual pinned files at `manifest.base_sha` and verify
                    // exact recomputed unified diff SHA-256 equals `manifest.diff_sha256` BEFORE
                    // pushing or opening the PR!
                    let mut paths_to_read = Vec::new();
                    if payload.tsf_toml.is_some() {
                        paths_to_read.push(".tsf.toml".to_string());
                    }
                    for rel_path in payload.extra_files.keys() {
                        paths_to_read.push(rel_path.clone());
                    }
                    let pinned_snapshot = match effective_inspector
                        .read_pinned_files(
                            Some(&state_dir),
                            &parsed_repo.owner,
                            &parsed_repo.name,
                            &expected_base_sha,
                            &paths_to_read,
                        )
                        .await
                    {
                        Ok(snap) => snap,
                        Err(err) => {
                            return ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: failed to read pinned repository files at '{expected_base_sha}': {err}",
                                    ctx.operation_id
                                ),
                            };
                        }
                    };
                    if pinned_snapshot.default_branch != payload.default_branch {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: payload default_branch '{}' does not match verified repository default branch '{}'",
                                ctx.operation_id,
                                payload.default_branch,
                                pinned_snapshot.default_branch
                            ),
                        };
                    }
                    let recomputed_diff =
                        crate::ui::onboarding_routes::render_config_pr_canonical_diff(
                            &pinned_snapshot.files,
                            payload.tsf_toml.as_deref(),
                            &payload.extra_files,
                        );
                    if recomputed_diff.is_empty() {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: recomputed config PR diff against pinned '{expected_base_sha}' is empty",
                                ctx.operation_id
                            ),
                        };
                    }
                    let actual_diff_sha256 = sha256_hex(recomputed_diff.as_bytes());
                    if actual_diff_sha256 != expected_diff_sha256 {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: reviewed diff_sha256 mismatch: manifest expects '{expected_diff_sha256}', recomputed canonical diff is '{actual_diff_sha256}'",
                                ctx.operation_id
                            ),
                        };
                    }

                    // P1 #2: ALWAYS ignore caller-supplied `payload.branch_name` and mint a fresh
                    // deterministic server-generated branch strictly distinct from default_branch!
                    let server_branch_name =
                        crate::ui::onboarding_routes::generate_config_pr_branch_name(
                            &ctx.manifest.operation,
                            ctx.operation_id,
                        );
                    if server_branch_name.eq_ignore_ascii_case(&pinned_snapshot.default_branch) {
                        return ApprovalExecutionOutcome::Failed {
                            reason: format!(
                                "op={}: refusing to push config PR to default branch '{}'",
                                ctx.operation_id, pinned_snapshot.default_branch
                            ),
                        };
                    }

                    let title = payload.title.clone().unwrap_or_else(|| {
                        format!("chore(tsf): update configuration for {full_slug}")
                    });
                    let body = payload.body.clone().unwrap_or_else(|| {
                        format!(
                            "Opened via TSF Local Mac UDS approval `{}` (`{}`).",
                            ctx.manifest.approval_id, ctx.manifest.operation
                        )
                    });
                    // Round-23 Standards P2-2: Re-verify the approved dry-run check receipt under
                    // shared `DryRunReceiptFlockGuard` immediately BEFORE external `open_config_pr`
                    // publication and hold the shared lock across the call so a concurrent dry-run
                    // cannot supersede or invalidate the approved receipt between initial check
                    // and external PR creation!
                    let _open_pr_receipt_flock_guard = if !verified_schema_only_evidence
                        && let Some(ref initial_checks_sha) = dry_run_checks_sha256
                        && let Some((
                            re_repo_cfg,
                            re_toml_sha,
                            re_extra_sha,
                            re_publish_base,
                            re_git_host,
                            re_default_branch,
                        )) = open_pr_receipt_reverify_ctx.take()
                    {
                        let state_dir_re = state_dir.clone();
                        let owner_re = parsed_repo.owner.clone();
                        let repo_re = parsed_repo.name.clone();
                        let sha_re = expected_base_sha.clone();
                        let verifier_re = Arc::clone(&ctx.state.dry_run_check_verifier);
                        let expected_checks_re = initial_checks_sha.clone();
                        match tokio::task::spawn_blocking(move || {
                            let guard = DryRunReceiptFlockGuard::acquire_shared(
                                &state_dir_re,
                                &owner_re,
                                &repo_re,
                                &sha_re,
                            )?;
                            let reverified = verifier_re.verify_dry_run_checks_with_repo_context(
                                &state_dir_re,
                                &owner_re,
                                &repo_re,
                                &sha_re,
                                &re_toml_sha,
                                &re_repo_cfg,
                                Some(&re_extra_sha),
                                re_publish_base,
                                Some(&re_git_host),
                                Some(&re_default_branch),
                            )?;
                            if reverified != expected_checks_re {
                                return Err(format!(
                                    "dry-run receipt commitment drifted before PR publication: expected '{expected_checks_re}', re-verified '{reverified}'"
                                ));
                            }
                            Ok::<DryRunReceiptFlockGuard, String>(guard)
                        })
                        .await
                        {
                            Ok(Ok(guard)) => Some(guard),
                            Ok(Err(reason)) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: dry-run receipt re-verification under flock failed immediately before opening config PR: {reason}",
                                        ctx.operation_id
                                    ),
                                };
                            }
                            Err(err) => {
                                return ApprovalExecutionOutcome::Failed {
                                    reason: format!(
                                        "op={}: dry-run receipt re-verification task failed: {err}",
                                        ctx.operation_id
                                    ),
                                };
                            }
                        }
                    } else {
                        None
                    };

                    let open_req = crate::ui::onboarding_routes::OpenConfigPrExecutionRequest {
                        operation_id: ctx.operation_id.to_string(),
                        owner: parsed_repo.owner.clone(),
                        repo: parsed_repo.name.clone(),
                        default_branch: pinned_snapshot.default_branch.clone(),
                        base_sha: expected_base_sha,
                        branch_name: server_branch_name.clone(),
                        tsf_toml: payload.tsf_toml.clone(),
                        extra_files: payload.extra_files.clone(),
                        expected_diff_sha256: Some(expected_diff_sha256),
                        title,
                        body,
                        state_dir: Some(state_dir.clone()),
                    };

                    match effective_pr_opener.open_config_pr(open_req).await {
                        Ok(opened) => {
                            let now_ms = current_unix_ms();
                            let pr_evidence =
                                crate::ui::onboarding_routes::ApprovedConfigPrEvidence {
                                    repo: full_slug.clone(),
                                    pr_number: opened.pr_number,
                                    pr_url: opened.pr_url.clone(),
                                    branch_name: opened.branch_name.clone(),
                                    head_sha: opened.head_sha.clone(),
                                    default_branch: opened.default_branch.clone(),
                                };
                            let config_pr_ev = ConfigPrApprovalEvidence {
                                operation_id: ctx.operation_id.to_string(),
                                approval_id: ctx.manifest.approval_id.clone(),
                                operation: ctx.manifest.operation.clone(),
                                target: ctx.manifest.target.clone(),
                                payload_sha256: ctx.manifest.payload_sha256.clone(),
                                diff_sha256: ctx.manifest.diff_sha256.clone(),
                                config_pr: pr_evidence,
                                recorded_at_ms: now_ms,
                            };
                            let base_ev = ApprovalExecutionEvidence {
                                operation_id: ctx.operation_id.to_string(),
                                approval_id: ctx.manifest.approval_id.clone(),
                                operation: ctx.manifest.operation.clone(),
                                target: ctx.manifest.target.clone(),
                                payload_sha256: ctx.manifest.payload_sha256.clone(),
                                diff_sha256: ctx.manifest.diff_sha256.clone(),
                                project_id: parsed_repo.name.clone(),
                                previous_registry_revision: String::new(),
                                resulting_registry_revision: format!(
                                    "pr#{}@{}",
                                    opened.pr_number, opened.head_sha
                                ),
                                reconciled_repos: vec![full_slug.clone()],
                                recorded_at_ms: now_ms,
                            };
                            let state_dir_persist = state_dir.clone();
                            let write_ev = tokio::task::spawn_blocking(move || -> Result<(), String> {
                                write_config_pr_evidence_atomic(&state_dir_persist, &config_pr_ev)?;
                                write_approval_evidence_atomic(&state_dir_persist, &base_ev)?;
                                Ok(())
                            })
                            .await;
                            // P1 #12: Failure to persist durable approval evidence after PR
                            // creation MUST return `Uncertain` (NEVER terminal `Failed`).
                            if !matches!(write_ev, Ok(Ok(()))) {
                                return ApprovalExecutionOutcome::Uncertain {
                                    reason: format!(
                                        "op={} opened PR #{} ({}) on '{}' but failed to persist durable approval evidence",
                                        ctx.operation_id,
                                        opened.pr_number,
                                        opened.pr_url,
                                        opened.branch_name
                                    ),
                                };
                            }
                            ApprovalExecutionOutcome::Executed {
                                summary: format!(
                                    "op={} opened PR #{} ({}) on branch '{}' for '{full_slug}' (head {})",
                                    ctx.operation_id,
                                    opened.pr_number,
                                    opened.pr_url,
                                    opened.branch_name,
                                    opened.head_sha
                                ),
                            }
                        }
                        Err(crate::ui::onboarding_routes::OpenConfigPrError::PreMutation(err)) => {
                            ApprovalExecutionOutcome::Failed {
                                reason: format!(
                                    "op={}: failed to prepare config PR for '{full_slug}': {err}",
                                    ctx.operation_id
                                ),
                            }
                        }
                        // P1 #12: Once push/PR creation starts, ambiguous failure MUST enter
                        // `uncertain_reconciling` (NEVER terminal `Failed`).
                        Err(
                            crate::ui::onboarding_routes::OpenConfigPrError::PostMutationUncertain(
                                err,
                            ),
                        ) => ApprovalExecutionOutcome::Uncertain {
                            reason: format!(
                                "op={}: config PR mutation for '{full_slug}' entered uncertain state after push/PR creation started: {err}",
                                ctx.operation_id
                            ),
                        },
                    }
                }
                "onboarding.reconcile_required_checks" => {
                    crate::ui::ci_migration_ops::execute_reconcile_required_checks(ctx).await
                }
                "onboarding.open_ci_migration_pr" => {
                    crate::ui::ci_migration_ops::execute_open_ci_migration_pr(ctx).await
                }
                other
                    if crate::ui::bootstrap_ops::BootstrapHostOpKind::parse(other).is_some() =>
                {
                    crate::ui::bootstrap_ops::execute_bootstrap_host_operation(ctx).await
                }
                other => ApprovalExecutionOutcome::Unsupported {
                    operation: other.to_string(),
                },
            }
        })
    }

    fn reconcile_uncertain<'a>(
        &'a self,
        ctx: ApprovalReconciliationContext<'a>,
    ) -> Pin<Box<dyn Future<Output = ApprovalReconciliationOutcome> + Send + 'a>> {
        let op_id = ctx.operation_id.to_string();
        let manifest = ctx.manifest.clone();
        let payload = ctx.canonical_payload.to_string();
        let state_dir = ctx.state_dir.map(Path::to_path_buf);
        let exec_host = ctx.execution_github_hostname.map(str::to_string);
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                Self::reconcile_uncertain_blocking_with_gh_bin_and_host(
                    &op_id,
                    &manifest,
                    &payload,
                    state_dir.as_deref(),
                    None,
                    exec_host.as_deref(),
                )
            })
            .await
            .unwrap_or_else(|err| ApprovalReconciliationOutcome::StillUncertain {
                diagnostic: format!("reconcile task join failed: {err}"),
            })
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

fn require_session_idempotency_key(headers: &HeaderMap) -> Result<String, Response> {
    extract_idempotency_key(headers).ok_or_else(|| {
        json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": "missing or blank Idempotency-Key header",
                "code": "idempotency_key_required",
            }),
        )
    })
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

    let idemp = match require_session_idempotency_key(&headers) {
        Ok(k) => k,
        Err(resp) => return resp,
    };

    let resolved_harness = req
        .preferred_harness
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .unwrap_or_else(|| default_harness_for_profile(req.profile).to_string());
    if let Err(err) = validate_session_harness(req.profile, &resolved_harness, false) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": err.to_string(),
                "code": "invalid_harness",
            }),
        );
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
            harness: Some(resolved_harness),
            adapter_mode: "app_server".to_string(),
            execution_mode,
            title,
            created_by_device: caller.device_id.clone(),
            caller_authority: caller.authority,
            idempotency_key: Some(idemp),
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
    let allow_resync_pagination = query.resync.unwrap_or(false);

    let notifier = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.session_event_notifier()
    };
    let mut stream_guard = state.stream_registry.register(&caller.device_id);
    if caller.authority == CallerAuthority::RemotePairedDevice {
        let is_active = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            guard
                .is_console_device_active(&caller.device_id)
                .unwrap_or(false)
        };
        if !is_active || stream_guard.revoked.load(Ordering::Acquire) {
            drop(stream_guard);
            return json_no_store(
                StatusCode::UNAUTHORIZED,
                &json!({ "error": "device revoked", "code": "device_revoked" }),
            );
        }
    }
    let deadline = tokio::time::Instant::now() + Duration::from_millis(wait_ms);

    loop {
        let notified = notifier.notified();
        let page_res = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            guard.list_session_events_after_with_resync(
                &session_id,
                after,
                limit,
                allow_resync_pagination,
            )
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
    if caller.authority == CallerAuthority::RemotePairedDevice {
        let is_active = {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            guard
                .is_console_device_active(&caller.device_id)
                .unwrap_or(false)
        };
        if !is_active || stream_guard.revoked.load(Ordering::Acquire) {
            drop(stream_guard);
            return json_no_store(
                StatusCode::UNAUTHORIZED,
                &json!({ "error": "device revoked", "code": "device_revoked" }),
            );
        }
    }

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
        let initial_len = initial_events.len();
        for evt in initial_events {
            last_delivered_seq = evt.seq;
            let frame = session_event_to_sse(&evt);
            if !send_sse_cancellable(&tx, frame, &mut stream_guard.cancel_rx).await {
                return;
            }
        }
        if initial_len >= 200
            && !drain_new_events(
                &ledger,
                &session_id,
                &mut last_delivered_seq,
                &tx,
                &mut stream_guard.cancel_rx,
            )
            .await
        {
            drop(tx);
            drop(stream_guard);
            return;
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
            // The SSE stream already passed the `410 Gone` pre-flight guard on open; use
            // `allow_resync_pagination = true` during in-stream draining so a fresh `after=0`
            // subscription over >200 surviving pre-boundary compacted events never truncates.
            guard.list_session_events_after_with_resync(session_id, *last_delivered_seq, 200, true)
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

/// Request handed to [`SessionTurnDispatcher::dispatch_turn`] after a turn is durably queued.
#[derive(Debug, Clone)]
pub struct DispatchSessionTurnRequest {
    pub session_id: String,
    pub turn_id: String,
    pub project_id: Option<String>,
    pub profile: SessionProfile,
    pub execution_mode: SessionExecutionMode,
    pub harness: String,
    pub adapter_mode: Option<String>,
    pub model: Option<String>,
    pub prompt: String,
}

/// Errors returned by [`SessionTurnDispatcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionTurnDispatchError {
    BareHostForbidden(String),
    InvalidHarness(String),
    ConcurrencyCapExceeded {
        harness: String,
        active: usize,
        cap: usize,
    },
    /// Temporal is unavailable for a `DisposableRunner` turn — fail closed (503) rather than
    /// bypassing `CapacityCoordinatorWorkflow` P3 Runner RAM + CLI slot admission.
    TemporalRequired(String),
    DispatchFailed(String),
}

impl std::fmt::Display for SessionTurnDispatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BareHostForbidden(msg) => write!(f, "{msg}"),
            Self::InvalidHarness(msg) => write!(f, "{msg}"),
            Self::ConcurrencyCapExceeded {
                harness,
                active,
                cap,
            } => write!(
                f,
                "interactive concurrency cap exceeded for harness '{harness}' ({active}/{cap})"
            ),
            Self::TemporalRequired(msg) => write!(f, "{msg}"),
            Self::DispatchFailed(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for SessionTurnDispatchError {}

/// Injectable asynchronous session turn dispatcher wired onto [`UiConsoleState`].
pub trait SessionTurnDispatcher: Send + Sync {
    fn dispatch_turn<'a>(
        &'a self,
        req: DispatchSessionTurnRequest,
    ) -> Pin<Box<dyn Future<Output = Result<(), SessionTurnDispatchError>> + Send + 'a>>;

    fn interrupt_turn<'a>(
        &'a self,
        session_id: &'a str,
        turn_id: Option<&'a str>,
        reason: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, SessionTurnDispatchError>> + Send + 'a>>;
}

/// Injectable Temporal workflow starter & signaler for [`InteractiveTurnWorkflow`] (Spec §2.5).
pub trait InteractiveTurnWorkflowClient: Send + Sync {
    fn start_turn_workflow<'a>(
        &'a self,
        input: InteractiveTurnWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

    /// Signal `InteractiveTurnWorkflow::interrupt_turn` for `workflow_id`.
    /// Returns `Ok(true)` if delivered, `Ok(false)` if the workflow does not exist or already ended.
    fn signal_interrupt_turn<'a>(
        &'a self,
        workflow_id: &'a str,
        reason: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>>;
}

/// Live Temporal gRPC implementation of [`InteractiveTurnWorkflowClient`].
#[derive(Clone)]
pub struct TemporalInteractiveTurnClient {
    client: Client,
    timing: WorkflowTimingConfig,
    coordinator_workflow_id: Option<String>,
}

impl TemporalInteractiveTurnClient {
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

fn is_already_started_temporal_err(msg: &str) -> bool {
    msg.contains("AlreadyExists")
        || msg.contains("WorkflowExecutionAlreadyStarted")
        || msg.contains("already started")
}

fn is_not_running_temporal_err(msg: &str) -> bool {
    msg.contains("NotFound")
        || msg.contains("not found")
        || msg.contains("already completed")
        || msg.contains("WorkflowExecutionAlreadyCompleted")
}

impl InteractiveTurnWorkflowClient for TemporalInteractiveTurnClient {
    fn start_turn_workflow<'a>(
        &'a self,
        mut input: InteractiveTurnWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            input.timing = self.timing;
            if let Some(coord) = &self.coordinator_workflow_id {
                input.coordinator_workflow_id = Some(coord.clone());
            }
            let wf_id = session_turn_workflow_id(&input.session_id, &input.turn_id);
            match self
                .client
                .start_workflow(
                    InteractiveTurnWorkflow::run,
                    input,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
            {
                Ok(_) => Ok(()),
                Err(err) => {
                    let msg = err.to_string();
                    if is_already_started_temporal_err(&msg) {
                        Ok(())
                    } else {
                        Err(msg)
                    }
                }
            }
        })
    }

    fn signal_interrupt_turn<'a>(
        &'a self,
        workflow_id: &'a str,
        reason: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, String>> + Send + 'a>> {
        let wf_id = workflow_id.to_string();
        let reason = reason.to_string();
        Box::pin(async move {
            let handle = self
                .client
                .get_workflow_handle::<InteractiveTurnWorkflow>(&wf_id);
            match handle
                .signal(
                    InteractiveTurnWorkflow::interrupt_turn,
                    reason,
                    WorkflowSignalOptions::default(),
                )
                .await
            {
                Ok(()) => Ok(true),
                Err(err) => {
                    let msg = err.to_string();
                    if is_not_running_temporal_err(&msg) {
                        Ok(false)
                    } else {
                        Err(msg)
                    }
                }
            }
        })
    }
}

fn cli_slot_for_interactive_harness(harness: &str) -> CliSlotKind {
    match harness.trim().to_ascii_lowercase().as_str() {
        "codex" => CliSlotKind::Codex,
        "claude" => CliSlotKind::Claude,
        _ => CliSlotKind::Agy,
    }
}

fn next_interactive_turn_run_id() -> RunId {
    static NONCE: AtomicU64 = AtomicU64::new(1);
    let now_ms = current_unix_ms().max(0) as u64;
    let seq = NONCE.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    let rand_80 = ((u128::from(pid) << 48) | u128::from(seq)) & ((1u128 << 80) - 1);
    RunId::from_parts(now_ms, rand_80)
}

fn map_session_runtime_dispatch_err(err: SessionRuntimeError) -> SessionTurnDispatchError {
    match err {
        SessionRuntimeError::BareHostExecutionForbidden { .. } => {
            SessionTurnDispatchError::BareHostForbidden(err.to_string())
        }
        SessionRuntimeError::HarnessNotAllowed { .. } => {
            SessionTurnDispatchError::InvalidHarness(err.to_string())
        }
        SessionRuntimeError::ConcurrencyCapExceeded {
            harness,
            active,
            cap,
        } => SessionTurnDispatchError::ConcurrencyCapExceeded {
            harness,
            active,
            cap,
        },
        other => SessionTurnDispatchError::DispatchFailed(other.to_string()),
    }
}

/// Boxed future returned by [`TemporalTurnClientConnector::connect`].
pub type BoxTemporalTurnClientFuture<'a> =
    Pin<Box<dyn Future<Output = Option<Arc<dyn InteractiveTurnWorkflowClient>>> + Send + 'a>>;

/// Lazy / reconnectable connector returning a live [`InteractiveTurnWorkflowClient`] on demand
/// so long-lived helper processes (`tsf console helper`) never freeze Temporal availability once
/// at startup across bootstrap stage transitions (B4 -> B5+).
pub trait TemporalTurnClientConnector: Send + Sync {
    fn connect<'a>(&'a self) -> BoxTemporalTurnClientFuture<'a>;
}

/// Live [`SessionTurnDispatcher`] backed by [`InteractiveSessionRuntime`] and optional Temporal
/// [`InteractiveTurnWorkflowClient`] (Spec §2.5).
///
/// Validates execution mode and active harness policy synchronously before dispatch.
/// - Whenever a live Temporal client is configured or dynamically reachable via
///   [`TemporalTurnClientConnector`] (Stage B5+): routes ALL turns — including post-bootstrap
///   `host_onboarding` (`BootstrapContainer`) — through `InteractiveTurnWorkflow`
///   (`session-turn/<session_id>/<turn_id>`) on `ORCHESTRATOR_TASK_QUEUE` with
///   `CapacityCoordinatorWorkflow` P3 Runner RAM + CLI slot admission, and routes `/interrupt` +
///   `/close` to `InteractiveTurnWorkflow::interrupt_turn` (discovering active turns from SQLite
///   across ingress restarts and surfacing transport failures as `503`).
/// - If Temporal is unreachable AND post-bootstrap host markers (`<state_dir>/host.toml` or
///   `ingress-control.sock`) exist on disk: fails closed with `TemporalRequired` (`503`) for ALL
///   turns including `host_onboarding` so B5+ hosts NEVER bypass Temporal P3 admission.
/// - When Temporal is genuinely unavailable during pre-Temporal bootstrap (B0–B4, no host markers):
///   allows local `BootstrapContainer` execution ONLY, and fails closed with `TemporalRequired`
///   (`503`) for `DisposableRunner` turns when `require_temporal_for_disposable_runner` is enabled.
/// - On `/interrupt` and `/close`: if an active turn exists in SQLite, Temporal is unreachable,
///   and no local in-memory runtime handle owns that turn, fails closed with `TemporalRequired`
///   (`503`) rather than returning `Ok(false)` and letting SQLite falsely mark a remote turn
///   interrupted or closed.
pub struct LiveSessionTurnDispatcher {
    runtime: Arc<InteractiveSessionRuntime>,
    temporal: Arc<tokio::sync::Mutex<Option<Arc<dyn InteractiveTurnWorkflowClient>>>>,
    temporal_connector: Option<Arc<dyn TemporalTurnClientConnector>>,
    temporal_turns: Arc<Mutex<HashMap<String, String>>>,
    require_temporal_for_disposable_runner: bool,
    state_dir: Option<std::path::PathBuf>,
    ingress_control_socket: Option<std::path::PathBuf>,
}

impl LiveSessionTurnDispatcher {
    pub fn new(runtime: Arc<InteractiveSessionRuntime>) -> Self {
        Self {
            runtime,
            temporal: Arc::new(tokio::sync::Mutex::new(None)),
            temporal_connector: None,
            temporal_turns: Arc::new(Mutex::new(HashMap::new())),
            require_temporal_for_disposable_runner: false,
            state_dir: None,
            ingress_control_socket: None,
        }
    }

    pub fn with_temporal_client(
        self,
        temporal: Arc<dyn InteractiveTurnWorkflowClient>,
    ) -> Self {
        if let Ok(mut guard) = self.temporal.try_lock() {
            *guard = Some(temporal);
        }
        self
    }

    /// Attach a lazy/reconnectable Temporal connector queried dynamically whenever no cached
    /// Temporal client is connected (eliminating startup-time freeze of Temporal availability).
    pub fn with_temporal_connector(
        mut self,
        connector: Arc<dyn TemporalTurnClientConnector>,
    ) -> Self {
        self.temporal_connector = Some(connector);
        self
    }

    /// Enforce fail-closed `TemporalRequired` (`503`) for `DisposableRunner` turns whenever a
    /// live Temporal client is not connected (preventing `tsf console helper` from silently
    /// bypassing P3 capacity admission when Temporal is down).
    pub fn with_require_temporal_for_disposable_runner(mut self, require: bool) -> Self {
        self.require_temporal_for_disposable_runner = require;
        self
    }

    /// Configure `<state_dir>` for dynamic post-bootstrap B5+ marker detection (`host.toml` /
    /// `ingress-control.sock`).
    pub fn with_state_dir(mut self, state_dir: impl Into<std::path::PathBuf>) -> Self {
        self.state_dir = Some(state_dir.into());
        self
    }

    /// Configure an explicit `ingress-control.sock` path for dynamic post-bootstrap B5+ detection.
    pub fn with_ingress_control_socket(
        mut self,
        socket_path: impl Into<std::path::PathBuf>,
    ) -> Self {
        self.ingress_control_socket = Some(socket_path.into());
        self
    }

    pub fn runtime(&self) -> &Arc<InteractiveSessionRuntime> {
        &self.runtime
    }

    /// Returns `true` ONLY once Stage B5 (`host.install_and_start_services`) has completed or
    /// `tsf ingress` has started (`ingress-control.sock` present).
    ///
    /// Security & bootstrap invariant (P1 #13): B4 (`host.configure_ingress_network`) writes
    /// `host.toml` BEFORE B5 starts Temporal! Treating `host.toml` alone as post-B5 would
    /// prematurely break Spec §5.1's `host_onboarding` updated-`HostFacts` loop between B4 and B5.
    fn is_post_bootstrap_host(
        state_dir: Option<&std::path::Path>,
        control_socket: Option<&std::path::Path>,
        runtime: &InteractiveSessionRuntime,
    ) -> bool {
        if let Some(sock) = control_socket
            && sock.exists()
        {
            return true;
        }
        if let Some(sd) = state_dir {
            if crate::ui::ingress_control::default_ingress_control_socket_path(sd).exists() {
                return true;
            }
            if let Ok(Some(cp)) = tsf_adapters::session_runtime::read_bootstrap_checkpoint_file(sd)
                && cp.operations.values().any(|rec| {
                    rec.status == "verified"
                        && matches!(
                            rec.operation.as_str(),
                            "host.install_and_start_services"
                                | "bootstrap.install_and_start_services"
                        )
                })
            {
                return true;
            }
        }
        if let Ok(guard) = runtime.ledger().lock()
            && let Ok(steps) = guard.list_bootstrap_steps()
            && steps.iter().any(|step| {
                step.status == "verified"
                    && matches!(
                        step.op_kind.as_str(),
                        "host.install_and_start_services" | "bootstrap.install_and_start_services"
                    )
            })
        {
            return true;
        }
        false
    }

    async fn resolve_temporal_client(
        temporal_slot: &Arc<tokio::sync::Mutex<Option<Arc<dyn InteractiveTurnWorkflowClient>>>>,
        connector: Option<&dyn TemporalTurnClientConnector>,
    ) -> Option<Arc<dyn InteractiveTurnWorkflowClient>> {
        {
            let guard = temporal_slot.lock().await;
            if let Some(ref client) = *guard {
                return Some(Arc::clone(client));
            }
        }
        let conn = connector?;
        let connected = conn.connect().await?;
        let mut guard = temporal_slot.lock().await;
        if guard.is_none() {
            *guard = Some(Arc::clone(&connected));
        }
        guard.clone()
    }
}

impl SessionTurnDispatcher for LiveSessionTurnDispatcher {
    fn dispatch_turn<'a>(
        &'a self,
        req: DispatchSessionTurnRequest,
    ) -> Pin<Box<dyn Future<Output = Result<(), SessionTurnDispatchError>> + Send + 'a>> {
        let runtime = Arc::clone(&self.runtime);
        let temporal_slot = Arc::clone(&self.temporal);
        let temporal_connector = self.temporal_connector.clone();
        let temporal_turns = Arc::clone(&self.temporal_turns);
        let require_temporal_for_disposable = self.require_temporal_for_disposable_runner;
        let state_dir = self.state_dir.clone();
        let control_socket = self.ingress_control_socket.clone();
        Box::pin(async move {
            let run_req = RunInteractiveTurnRequest {
                session_id: req.session_id.clone(),
                turn_id: req.turn_id.clone(),
                run_id: None,
                profile: req.profile,
                execution_mode: req.execution_mode,
                harness: req.harness.clone(),
                adapter_mode: req.adapter_mode.clone(),
                model: req.model.clone(),
                prompt: req.prompt.clone(),
                timeout_secs: None,
            };

            // Always run synchronous validation (no bare-host execution, active harness policy)
            // BEFORE Temporal dispatch so invalid requests return immediate 400/403.
            runtime
                .validate_turn_request(&run_req)
                .map_err(map_session_runtime_dispatch_err)?;

            // Dynamically resolve Temporal client (never frozen at startup): whenever Temporal is
            // live (Stage B5+), route ALL turns — including post-bootstrap `host_onboarding` —
            // through `InteractiveTurnWorkflow` for P3 capacity admission!
            if let Some(temporal_client) = Self::resolve_temporal_client(
                &temporal_slot,
                temporal_connector.as_deref(),
            )
            .await
            {
                let cli_slot = cli_slot_for_interactive_harness(&req.harness);
                let wf_input = InteractiveTurnWorkflowInput {
                    session_id: req.session_id.clone(),
                    turn_id: req.turn_id.clone(),
                    run_id: next_interactive_turn_run_id(),
                    project_id: req.project_id,
                    profile: req.profile,
                    execution_mode: req.execution_mode,
                    harness: req.harness,
                    adapter_mode: req.adapter_mode,
                    model: req.model,
                    prompt: req.prompt,
                    pool: RunnerPool::LinuxStandard,
                    cli_slot,
                    max_duration_secs: None,
                    coordinator_workflow_id: None,
                    timing: WorkflowTimingConfig::production(),
                };
                if let Err(err) = temporal_client.start_turn_workflow(wf_input).await {
                    if temporal_connector.is_some() {
                        *temporal_slot.lock().await = None;
                    }
                    return Err(SessionTurnDispatchError::DispatchFailed(err));
                }
                if let Ok(mut map) = temporal_turns.lock() {
                    map.insert(req.session_id, req.turn_id);
                }
                return Ok(());
            }

            // Temporal is NOT reachable: if post-bootstrap B5+ markers (`ingress-control.sock` or
            // verified B5 `host.install_and_start_services`) exist, the host is post-B5 and ALL
            // turns — INCLUDING `host_onboarding` — MUST fail closed (`503 temporal_required`)
            // rather than bypassing Temporal P3 capacity admission locally (#8, P1 #13)!
            // NOTE: `host.toml` alone (written at B4 before B5 starts Temporal) MUST NOT block
            // `host_onboarding` turns so Spec §5.1's updated-`HostFacts` loop completes B4 -> B5.
            if Self::is_post_bootstrap_host(
                state_dir.as_deref(),
                control_socket.as_deref(),
                runtime.as_ref(),
            ) {
                return Err(SessionTurnDispatchError::TemporalRequired(
                    "host is post-bootstrap B5+ (ingress-control.sock or verified B5 services install detected); Temporal is required for all interactive turns including host_onboarding".into(),
                ));
            }

            // Pre-bootstrap host: NEVER silently fall back to un-admitted local execution
            // for `DisposableRunner` repo/project turns when fail-closed enforcement is active.
            if req.execution_mode == SessionExecutionMode::DisposableRunner
                && require_temporal_for_disposable
            {
                return Err(SessionTurnDispatchError::TemporalRequired(
                    "Temporal is required for DisposableRunner interactive turns; refusing to bypass P3 capacity admission".into(),
                ));
            }

            // Local execution path strictly for pre-Temporal `BootstrapContainer` (B0–B4) or
            // unit tests without Temporal configured.
            if runtime
                .active_turn_workflow_id(&req.session_id, &req.turn_id)
                .is_some()
            {
                return Ok(());
            }
            let (cancel, container_name) = runtime
                .check_and_register_turn(&run_req)
                .map_err(map_session_runtime_dispatch_err)?;

            tokio::spawn(async move {
                if let Err(err) = runtime
                    .execute_turn_with_registered_handle(run_req, cancel, container_name)
                    .await
                {
                    tracing::warn!(error = %err, "interactive session turn execution failed");
                }
            });
            Ok(())
        })
    }

    fn interrupt_turn<'a>(
        &'a self,
        session_id: &'a str,
        turn_id: Option<&'a str>,
        reason: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<bool, SessionTurnDispatchError>> + Send + 'a>> {
        let runtime = Arc::clone(&self.runtime);
        let temporal_slot = Arc::clone(&self.temporal);
        let temporal_connector = self.temporal_connector.clone();
        let temporal_turns = Arc::clone(&self.temporal_turns);
        let session_id = session_id.to_string();
        let turn_id = turn_id.map(str::to_string);
        let reason = reason.to_string();
        Box::pin(async move {
            let mut signaled_temporal = false;
            if let Some(temporal_client) = Self::resolve_temporal_client(
                &temporal_slot,
                temporal_connector.as_deref(),
            )
            .await
            {
                let mut turn_ids: Vec<String> = Vec::new();
                if let Some(ref tid) = turn_id {
                    turn_ids.push(tid.clone());
                } else {
                    if let Ok(guard) = runtime.ledger().lock()
                        && let Ok(active_ids) = guard.list_active_turn_ids(&session_id)
                    {
                        for tid in active_ids {
                            if !turn_ids.contains(&tid) {
                                turn_ids.push(tid);
                            }
                        }
                    }
                    if let Ok(map) = temporal_turns.lock()
                        && let Some(cached) = map.get(&session_id)
                        && !turn_ids.contains(cached)
                    {
                        turn_ids.push(cached.clone());
                    }
                }

                for tid in turn_ids {
                    let wf_id = session_turn_workflow_id(&session_id, &tid);
                    match temporal_client.signal_interrupt_turn(&wf_id, &reason).await {
                        Ok(true) => {
                            signaled_temporal = true;
                            if let Ok(mut map) = temporal_turns.lock()
                                && map.get(&session_id).map(String::as_str) == Some(tid.as_str())
                            {
                                map.remove(&session_id);
                            }
                            let _ = runtime
                                .interrupt_active_turn(&session_id, Some(&tid), &reason)
                                .await;
                        }
                        Ok(false) => {
                            // Workflow already finished or NotFound on Temporal.
                            if let Ok(mut map) = temporal_turns.lock()
                                && map.get(&session_id).map(String::as_str) == Some(tid.as_str())
                            {
                                map.remove(&session_id);
                            }
                        }
                        Err(err) => {
                            if temporal_connector.is_some() {
                                *temporal_slot.lock().await = None;
                            }
                            // Propagate Temporal transport/server failures fail-closed so callers
                            // surface 503 instead of claiming interrupted/closed while workers run!
                            return Err(SessionTurnDispatchError::DispatchFailed(format!(
                                "failed to signal InteractiveTurnWorkflow '{wf_id}': {err}"
                            )));
                        }
                    }
                }
                let local_interrupted = runtime
                    .interrupt_active_turn(&session_id, turn_id.as_deref(), &reason)
                    .await;
                return Ok(signaled_temporal || local_interrupted);
            }

            // Temporal is unavailable: attempt to interrupt a matching local in-memory runtime
            // handle first (pre-Temporal bootstrap container owned by this process).
            let local_interrupted = runtime
                .interrupt_active_turn(&session_id, turn_id.as_deref(), &reason)
                .await;
            if local_interrupted {
                return Ok(true);
            }

            // No local in-memory runtime handle matched! If an active turn exists in SQLite
            // (`turn_id.is_some()` or active rows persisted in `interactive_turns`), fail closed
            // with `TemporalRequired` (`503`) so SQLite is NEVER falsely marked interrupted or
            // closed while a remote Temporal worker is still executing (#8)!
            let has_unowned_active_turn = if turn_id.is_some() {
                true
            } else {
                runtime
                    .ledger()
                    .lock()
                    .ok()
                    .and_then(|g| g.list_active_turn_ids(&session_id).ok())
                    .is_some_and(|ids| !ids.is_empty())
            };
            if has_unowned_active_turn {
                return Err(SessionTurnDispatchError::TemporalRequired(format!(
                    "Temporal is unavailable and no local runtime handle owns active turn {:?} for session '{session_id}'; refusing to mark turn interrupted/closed while a remote worker may still be running",
                    turn_id
                )));
            }
            Ok(false)
        })
    }
}

pub async fn handle_submit_turn(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    AxumPath(session_id): AxumPath<String>,
    Json(req): Json<SubmitTurnRequest>,
) -> Response {
    let session = match require_session_profile_access(&state, &caller, &session_id) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let idemp = match require_session_idempotency_key(&headers) {
        Ok(k) => k,
        Err(resp) => return resp,
    };
    let now_ms = current_unix_ms();
    let prompt_raw = req.prompt.clone();
    let effective_harness = req
        .harness
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .or_else(|| {
            session
                .harness
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_ascii_lowercase)
        })
        .unwrap_or_else(|| default_harness_for_profile(session.profile).to_string());
    if let Err(err) = validate_session_harness(session.profile, &effective_harness, false) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": err.to_string(),
                "code": "invalid_harness",
            }),
        );
    }
    let model_opt = req.model.clone();
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.submit_interactive_turn(&SubmitTurnParams {
            session_id: session_id.clone(),
            caller_device_id: caller.device_id.clone(),
            idempotency_key: idemp,
            prompt: req.prompt,
            harness: effective_harness.clone(),
            model: req.model,
            writer_revision: req.writer_revision,
            now_ms,
        })
    };
    let turn = match res {
        Ok(turn) => turn,
        Err(err) => return map_session_ledger_err(err),
    };

    let should_dispatch = if turn.state == tsf_policy::console_contracts::SessionTurnState::Queued {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard
            .ensure_turn_queued_for_launch(&session_id, &turn.turn_id)
            .is_ok()
    } else {
        false
    };

    if should_dispatch
        && let Some(dispatcher) = &state.session_dispatcher
        && let Err(err) = dispatcher
            .dispatch_turn(DispatchSessionTurnRequest {
                session_id: session_id.clone(),
                turn_id: turn.turn_id.clone(),
                project_id: session.project_id.clone(),
                profile: session.profile,
                execution_mode: session.execution_mode,
                harness: effective_harness,
                adapter_mode: Some(session.adapter_mode.clone()),
                model: model_opt,
                prompt: prompt_raw,
            })
            .await
    {
        let err_msg = err.to_string();
        {
            let guard = state.ledger.lock().expect("runs-ledger mutex");
            let _ = guard.mark_turn_failed(
                &session_id,
                &turn.turn_id,
                "dispatch_rejected",
                None,
                &err_msg,
                true,
                current_unix_ms(),
            );
        }
        let (status, code) = match err {
            SessionTurnDispatchError::BareHostForbidden(_) => {
                (StatusCode::BAD_REQUEST, "bare_host_execution_forbidden")
            }
            SessionTurnDispatchError::InvalidHarness(_) => {
                (StatusCode::BAD_REQUEST, "invalid_harness")
            }
            SessionTurnDispatchError::ConcurrencyCapExceeded { .. } => {
                (StatusCode::TOO_MANY_REQUESTS, "concurrency_cap_exceeded")
            }
            SessionTurnDispatchError::TemporalRequired(_) => {
                (StatusCode::SERVICE_UNAVAILABLE, "temporal_required")
            }
            SessionTurnDispatchError::DispatchFailed(_) => {
                (StatusCode::SERVICE_UNAVAILABLE, "turn_dispatch_failed")
            }
        };
        return json_no_store(status, &json!({ "error": err_msg, "code": code }));
    }

    json_no_store(
        StatusCode::ACCEPTED,
        &SubmitTurnResponse { session_id, turn },
    )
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

    // 1. Verify writer lease and discover persisted active (`queued`/`running`) turn IDs from
    //    SQLite BEFORE signaling Temporal or mutating ledger state (survives ingress restarts!).
    let active_turn_ids = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        match guard.verify_session_writer_and_list_active_turns(
            &session_id,
            &caller.device_id,
            req.writer_revision,
            now_ms,
        ) {
            Ok(ids) => ids,
            Err(err) => return map_session_ledger_err(err),
        }
    };
    let expected_turn_id = active_turn_ids.last().cloned();

    // 2. Signal Temporal / local runtime FIRST ONLY for each explicitly observed active turn ID
    //    and propagate transport/server errors as 503 (ignoring only `NotFound` / already-finished
    //    workflows) so SQLite never falsely claims interrupted while the worker keeps running.
    //    When `active_turn_ids` is empty, do NOT call `dispatcher.interrupt_turn(..., None, ...)`
    //    because re-discovering active turns inside the dispatcher could cancel a newly arrived
    //    replacement turn B before SQLite's fenced commit returns 409 `active_turn_changed` (#10).
    if let Some(dispatcher) = &state.session_dispatcher {
        for tid in &active_turn_ids {
            if let Err(err) = dispatcher.interrupt_turn(&session_id, Some(tid), by).await {
                let code = match err {
                    SessionTurnDispatchError::TemporalRequired(_) => "temporal_required",
                    _ => "interrupt_signal_failed",
                };
                return json_no_store(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({
                        "error": err.to_string(),
                        "code": code,
                    }),
                );
            }
        }
    }

    // 3. Commit ledger interruption fenced on exact observed & signaled `active_turn_ids` (#7):
    //    if a newer turn started concurrently before commit, abort with 409 Conflict leaving the
    //    new turn untouched. If the local runtime already committed `turn.interrupted` during
    //    step 2, preserve `expected_turn_id` in the 200 OK response.
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.interrupt_interactive_turn_fenced(
            &session_id,
            &caller.device_id,
            req.writer_revision,
            &active_turn_ids,
            by,
            current_unix_ms(),
        )
    };
    match res {
        Ok(interrupted_from_db) => json_no_store(
            StatusCode::OK,
            &InterruptSessionResponse {
                session_id,
                interrupted_turn_id: interrupted_from_db.or(expected_turn_id),
                state: SessionState::Idle,
            },
        ),
        Err(SessionLedgerError::Conflict(msg)) => {
            conflict_response(msg, "active_turn_changed", None, None, None)
        }
        Err(err) => map_session_ledger_err(err),
    }
}

/// Extended approval decision response attaching structured `config_pr` metadata (P2 #16)
/// when a configuration PR approval (`onboarding.open_config_pr` / `config.open_pr` /
/// `pipeline.open_pr`) executed cleanly, while remaining 100% wire-compatible with
/// [`ApprovalDecisionResponse`].
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ApprovalDecisionHttpResponse {
    #[serde(flatten)]
    decision: ApprovalDecisionResponse,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    config_pr: Option<crate::ui::onboarding_routes::ApprovedConfigPrEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ci_migration_pr: Option<tsf_policy::console_contracts_v2::OnboardingCiMigrationPrOutcomeV2>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    required_checks_reconciliation:
        Option<crate::ui::ci_migration_ops::RequiredChecksReconciliationOutcome>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    code: Option<String>,
}

fn approval_decision_json_response(
    status: StatusCode,
    state_dir: Option<&Path>,
    decision: ApprovalDecisionResponse,
    code: Option<String>,
) -> Response {
    let config_pr = if decision.status == tsf_policy::console_contracts::ApprovalStatus::Executed {
        state_dir.and_then(|dir| {
            decision
                .operation_id
                .as_deref()
                .and_then(|op_id| read_config_pr_evidence(dir, op_id))
                .map(|ev| ev.config_pr)
        })
    } else {
        None
    };
    let ci_migration_pr =
        if decision.status == tsf_policy::console_contracts::ApprovalStatus::Executed {
            state_dir.and_then(|dir| {
                decision
                    .operation_id
                    .as_deref()
                    .and_then(|op_id| {
                        crate::ui::ci_migration_ops::read_ci_migration_pr_evidence(dir, op_id)
                    })
                    .map(|ev| ev.outcome)
            })
        } else {
            None
        };
    let required_checks_reconciliation =
        if decision.status == tsf_policy::console_contracts::ApprovalStatus::Executed {
            state_dir.and_then(|dir| {
                decision
                    .operation_id
                    .as_deref()
                    .and_then(|op_id| {
                        crate::ui::ci_migration_ops::read_required_checks_evidence(dir, op_id)
                    })
                    .map(|ev| ev.reconciliation)
            })
        } else {
            None
        };
    json_no_store(
        status,
        &ApprovalDecisionHttpResponse {
            decision,
            config_pr,
            ci_migration_pr,
            required_checks_reconciliation,
            code,
        },
    )
}

pub async fn handle_resolve_approval(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    AxumPath((session_id, approval_id)): AxumPath<(String, String)>,
    Json(req): Json<ApprovalDecisionRequest>,
) -> Response {
    resolve_approval_core(state, caller, headers, session_id, approval_id, req).await
}

pub(crate) async fn resolve_approval_core(
    state: Arc<UiConsoleState>,
    caller: AuthenticatedCaller,
    headers: HeaderMap,
    session_id: String,
    approval_id: String,
    req: ApprovalDecisionRequest,
) -> Response {
    if let Err(resp) = require_session_profile_access(&state, &caller, &session_id) {
        return resp;
    }
    // Enforce Local Mac UDS authority for host `projects.toml` approval operations BEFORE Phase-1
    // claim so a remote caller can never execute or burn a host settings/enrollment approval card.
    let preflight_op = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.get_approval(&approval_id).ok().flatten()
    };
    if let Some(rec) = preflight_op
        && rec.manifest.session_id == session_id
    {
        if let Some(required_op) = required_console_operation_for_approval(&rec.manifest.operation)
            && let Err(resp) = require_authority(&caller, required_op)
        {
            return resp;
        }
        if rec.manifest.required_authority == RequiredAuthority::LocalUds
            && caller.authority != CallerAuthority::LocalMacUds
        {
            return forbidden_response(
                "approval operation requires Local Mac UDS authority",
                ERROR_CODE_LOCAL_UDS_REQUIRED,
            );
        }
    }

    let idemp = match require_session_idempotency_key(&headers) {
        Ok(k) => k,
        Err(resp) => return resp,
    };

    // Hold per-approval OS `flock` (`<state_dir>/approval-locks/<approval_id>.lock`, `0600`)
    // inside a detached `tokio::spawn` task that OWNS the guard across the entire
    // Phase-1 claim -> Phase-2 execute -> Phase-3 finalize lifecycle. If the HTTP client
    // disconnects or cancels the Axum request future mid-execution, the detached task runs to
    // completion while holding the flock so concurrent startup recovery can never race with an
    // in-flight mutation (Spec §1.6).
    let approval_flock = if let Some(ref state_dir) = state.state_dir {
        match ApprovalExecutionFlockGuard::try_acquire(state_dir, &approval_id) {
            Ok(Some(guard)) => Some(guard),
            Ok(None) => {
                return conflict_response(
                    format!("approval '{approval_id}' is currently being executed by another process"),
                    "approval_in_progress",
                    None,
                    None,
                    None,
                );
            }
            Err(err) => {
                let status = if err.contains("unsafe approval_id") {
                    StatusCode::BAD_REQUEST
                } else {
                    StatusCode::INTERNAL_SERVER_ERROR
                };
                return json_no_store(status, &json!({ "error": err }));
            }
        }
    } else {
        None
    };

    let state_task = Arc::clone(&state);
    let caller_task = caller.clone();
    let session_id_task = session_id.clone();
    let approval_id_task = approval_id.clone();

    let handle = tokio::spawn(async move {
        let _approval_flock = approval_flock;

        let claim_res = {
            let guard = state_task.ledger.lock().expect("runs-ledger mutex");
            guard.claim_approval_for_execution_live_pinning_github_ops(
                &ClaimApprovalParams {
                    session_id: session_id_task,
                    approval_id: approval_id_task.clone(),
                    decision_idemp_key: idemp,
                    caller_device_id: caller_task.device_id.clone(),
                    caller_principal: caller_task.principal(),
                    caller_authority: caller_task.authority,
                    request: req,
                    // Overridden inside SQLite `BEGIN IMMEDIATE` by `claim_approval_for_execution_live`.
                    now_ms: 0,
                },
                state_task.enforce_github_com_binding,
            )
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
                    return approval_decision_json_response(
                        StatusCode::OK,
                        state_task.state_dir.as_deref(),
                        ApprovalDecisionResponse {
                            approval_id: record.manifest.approval_id,
                            operation_id: record.operation_id,
                            status: record.manifest.status,
                            execution_result: record.execution_result,
                            resolved_at_ms: record.resolved_at_ms,
                        },
                        None,
                    );
                }

                // Phase 2: Verify payload_sha256 before dispatching real execution keyed by `operation_id`.
                // Round 15 P1-1 & P1-2: Upgrade execution state to `with_github_com_pinned_clients()`
                // whenever `record.execution_github_hostname == Some("github.com")`, even if resolved via v1!
                let exec_state = if record
                    .execution_github_hostname
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case("github.com"))
                    && !state_task.enforce_github_com_binding
                {
                    state_task.with_github_com_pinned_clients()
                } else {
                    Arc::clone(&state_task)
                };
                let outcome = if let Err(reason) =
                    verify_approval_payload_sha256(&record.manifest, &canonical_payload)
                {
                    ApprovalExecutionOutcome::Failed {
                        reason: format!("op={operation_id}: {reason}"),
                    }
                } else {
                    exec_state
                        .approval_executor
                        .execute(ApprovalExecutionContext {
                            operation_id: &operation_id,
                            manifest: &record.manifest,
                            canonical_payload: &canonical_payload,
                            caller: &caller_task,
                            state: &exec_state,
                        })
                        .await
                };

                // Phase 3: Finalize `approved_executing -> executed | failed | uncertain_reconciling` truthfully.
                if let ApprovalExecutionOutcome::Uncertain { reason } = outcome {
                    let marked = {
                        let guard = state_task.ledger.lock().expect("runs-ledger mutex");
                        guard.mark_approval_uncertain(
                            &approval_id_task,
                            &operation_id,
                            &reason,
                            current_unix_ms(),
                        )
                    };
                    return match marked {
                        Ok(uncertain_rec) => json_no_store(
                            StatusCode::ACCEPTED,
                            &ApprovalDecisionResponse {
                                approval_id: uncertain_rec.manifest.approval_id,
                                operation_id: uncertain_rec.operation_id,
                                status: uncertain_rec.manifest.status,
                                execution_result: uncertain_rec.execution_result,
                                resolved_at_ms: uncertain_rec.resolved_at_ms,
                            },
                        ),
                        Err(err) => map_session_ledger_err(err),
                    };
                }
                if let ApprovalExecutionOutcome::UncertainConflict { code, reason } = outcome {
                    // P2 #11: Preserve `uncertain_reconciling` in the ledger for audit/reconciliation
                    // AND return HTTP `409 Conflict` with machine-readable `code` (e.g. `head_moved`).
                    let marked = {
                        let guard = state_task.ledger.lock().expect("runs-ledger mutex");
                        guard.mark_approval_uncertain(
                            &approval_id_task,
                            &operation_id,
                            &reason,
                            current_unix_ms(),
                        )
                    };
                    return match marked {
                        Ok(uncertain_rec) => json_no_store(
                            StatusCode::CONFLICT,
                            &ApprovalDecisionHttpResponse {
                                decision: ApprovalDecisionResponse {
                                    approval_id: uncertain_rec.manifest.approval_id,
                                    operation_id: uncertain_rec.operation_id,
                                    status: uncertain_rec.manifest.status,
                                    execution_result: uncertain_rec.execution_result,
                                    resolved_at_ms: uncertain_rec.resolved_at_ms,
                                },
                                config_pr: None,
                                ci_migration_pr: None,
                                required_checks_reconciliation: None,
                                code: Some(code),
                            },
                        ),
                        Err(err) => map_session_ledger_err(err),
                    };
                }

                let (succeeded, result_text, http_status, error_code) = match outcome {
                    ApprovalExecutionOutcome::Executed { summary } => {
                        (true, summary, StatusCode::OK, None)
                    }
                    ApprovalExecutionOutcome::Failed { reason } => {
                        (false, reason, StatusCode::CONFLICT, None)
                    }
                    ApprovalExecutionOutcome::FailedConflict { code, reason } => {
                        (false, reason, StatusCode::CONFLICT, Some(code))
                    }
                    ApprovalExecutionOutcome::Unsupported { operation } => (
                        false,
                        format!(
                            "approval operation '{operation}' has no wired executor (refusing to fabricate executed)"
                        ),
                        StatusCode::NOT_IMPLEMENTED,
                        None,
                    ),
                    ApprovalExecutionOutcome::Uncertain { .. }
                    | ApprovalExecutionOutcome::UncertainConflict { .. } => {
                        unreachable!("handled above")
                    }
                };
                let done = {
                    let guard = state_task.ledger.lock().expect("runs-ledger mutex");
                    guard.complete_approval_execution(
                        &approval_id_task,
                        &operation_id,
                        succeeded,
                        &result_text,
                        current_unix_ms(),
                    )
                };
                match done {
                    Ok(final_rec) => approval_decision_json_response(
                        http_status,
                        state_task.state_dir.as_deref(),
                        ApprovalDecisionResponse {
                            approval_id: final_rec.manifest.approval_id,
                            operation_id: final_rec.operation_id,
                            status: final_rec.manifest.status,
                            execution_result: final_rec.execution_result,
                            resolved_at_ms: final_rec.resolved_at_ms,
                        },
                        error_code,
                    ),
                    Err(err) => map_session_ledger_err(err),
                }
            }
        }
    });

    match handle.await {
        Ok(resp) => resp,
        Err(err) => json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("approval execution task failed: {err}") }),
        ),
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

    // 1. Verify writer lease and query persisted active (`queued`/`running`) turn IDs from
    //    SQLite FIRST (survives ingress restarts!).
    let active_turn_ids = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        match guard.verify_session_writer_and_list_active_turns(
            &session_id,
            &caller.device_id,
            req.writer_revision,
            now_ms,
        ) {
            Ok(ids) => ids,
            Err(err) => return map_session_ledger_err(err),
        }
    };

    // 2. Signal `InteractiveTurnWorkflow::interrupt_turn` ONLY for each explicitly observed active
    //    turn BEFORE transitioning the session to `closed` in SQLite; if Temporal returns a
    //    transport/server error (anything other than `NotFound`), surface `503` rather than
    //    claiming closed while the worker keeps running.
    //    When `active_turn_ids` is empty, do NOT call `dispatcher.interrupt_turn(..., None, ...)`
    //    so a concurrently arrived replacement turn B is never signaled before SQLite's fenced
    //    commit returns 409 `active_turn_changed` (#10).
    if let Some(dispatcher) = &state.session_dispatcher {
        for tid in &active_turn_ids {
            if let Err(err) = dispatcher
                .interrupt_turn(&session_id, Some(tid), "session_closed")
                .await
            {
                let code = match err {
                    SessionTurnDispatchError::TemporalRequired(_) => "temporal_required",
                    _ => "close_interrupt_failed",
                };
                return json_no_store(
                    StatusCode::SERVICE_UNAVAILABLE,
                    &json!({
                        "error": err.to_string(),
                        "code": code,
                    }),
                );
            }
        }
    }

    // 3. Transition the session to `closed`, fenced on exact observed & signaled
    //    `active_turn_ids` (#7) so a newly started turn is never silently interrupted/orphaned.
    let res = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.close_interactive_session_fenced(
            &session_id,
            &caller.device_id,
            req.writer_revision,
            &active_turn_ids,
            reason,
            current_unix_ms(),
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
        Err(SessionLedgerError::Conflict(msg)) => {
            conflict_response(msg, "active_turn_changed", None, None, None)
        }
        Err(err) => map_session_ledger_err(err),
    }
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

#[cfg(test)]
mod session_dispatch_tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use tempfile::TempDir;
    use tower::ServiceExt as _;
    use tsf_activities::webhook::ProjectsProvider;
    use tsf_adapters::keychain::InMemorySecretStore;
    use tsf_adapters::ledger::RunsLedger;
    use tsf_adapters::session_runtime::{
        ExecuteTurnAttemptOutput, ExecuteTurnAttemptRequest, InteractiveSessionRuntime,
        SessionRuntimeError, SessionTurnExecutor, TurnCancellationToken,
    };
    use tsf_policy::config::ProjectsConfig;
    use tsf_policy::console_contracts::{
        CallerAuthority, ConsoleDevicePlatform, SessionEventKind,
    };
    use tsf_policy::harness::QuotaReserves;
    use tsf_policy::webhook::CidrAllowlist;

    use super::*;
    use crate::ui::{UiConsoleConfig, UiConsoleState, build_console_router};

    struct EmptyProjectsProvider;
    impl ProjectsProvider for EmptyProjectsProvider {
        fn load_projects(&self) -> Result<ProjectsConfig, String> {
            Ok(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            })
        }
    }

    struct SlowOrFastExecutor {
        block_until_cancel: bool,
        killed_containers: Arc<Mutex<Vec<String>>>,
    }

    impl SessionTurnExecutor for SlowOrFastExecutor {
        fn execute_attempt<'a>(
            &'a self,
            _req: ExecuteTurnAttemptRequest,
            cancel: TurnCancellationToken,
        ) -> Pin<
            Box<dyn Future<Output = Result<ExecuteTurnAttemptOutput, SessionRuntimeError>> + Send + 'a>,
        > {
            let should_block = self.block_until_cancel;
            Box::pin(async move {
                if should_block {
                    cancel.cancelled().await;
                    return Ok(ExecuteTurnAttemptOutput {
                        interrupted: true,
                        ..Default::default()
                    });
                }
                Ok(ExecuteTurnAttemptOutput {
                    stdout_lines: vec![
                        r#"{"event":"init","conversation_id":"conv_dispatch_1","init":{"model":"gemini-4-neon-high"}}"#.into(),
                        r#"{"event":"agent_response","agent_response":{"text_delta":"Working on it..."}}"#.into(),
                        r#"{"event":"result","conversation_id":"conv_dispatch_1","result":{"response":"Done via dispatcher."}}"#.into(),
                    ],
                    ..Default::default()
                })
            })
        }

        fn kill_container<'a>(
            &'a self,
            container_name: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.killed_containers
                .lock()
                .unwrap()
                .push(container_name.to_string());
            Box::pin(async { Ok(()) })
        }
    }

    fn setup_state(
        block_until_cancel: bool,
    ) -> (
        TempDir,
        Arc<UiConsoleState>,
        String,
        Arc<Mutex<Vec<String>>>,
    ) {
        let tmp = TempDir::new().unwrap();
        let ledger = Arc::new(Mutex::new(
            RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
        ));
        let token = {
            let guard = ledger.lock().unwrap();
            let provisioned = guard
                .provision_console_device(
                    "Test Mac",
                    ConsoleDevicePlatform::MacosLan,
                    CallerAuthority::RemotePairedDevice,
                    None,
                    current_unix_ms(),
                )
                .unwrap();
            provisioned.raw_token.to_string()
        };
        let killed = Arc::new(Mutex::new(Vec::new()));
        let executor = Arc::new(SlowOrFastExecutor {
            block_until_cancel,
            killed_containers: Arc::clone(&killed),
        });
        let runtime = Arc::new(InteractiveSessionRuntime::new(
            Arc::clone(&ledger),
            tmp.path(),
            executor,
        ));
        let state = Arc::new(
            UiConsoleState::new(UiConsoleConfig {
                ledger,
                projects: Arc::new(EmptyProjectsProvider),
                secret_store: Arc::new(InMemorySecretStore::default()),
                ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
                quota_reserves: QuotaReserves::default(),
                poll_interval_ms: 50,
                default_long_poll_timeout_ms: 1000,
            })
            .with_state_dir(tmp.path().to_path_buf())
            .with_session_dispatcher(Arc::new(LiveSessionTurnDispatcher::new(runtime))),
        );
        (tmp, state, token, killed)
    }

    async fn send_json(
        router: &axum::Router,
        method: Method,
        uri: &str,
        token: &str,
        idemp: Option<&str>,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .header("host", "127.0.0.1:7334");
        if let Some(k) = idemp {
            builder = builder.header("idempotency-key", k);
        }
        let req = builder
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
        (status, json)
    }

    #[tokio::test]
    async fn post_sessions_turns_dispatches_and_commits_stream_events() {
        let (_tmp, state, token, _killed) = setup_state(false);
        let router = build_console_router(Arc::clone(&state));

        let (st, created) = send_json(
            &router,
            Method::POST,
            "/api/v1/sessions",
            &token,
            Some("create-1"),
            json!({
                "profile": "project_assist",
                "title": "Dispatch test",
                "preferred_harness": "agy"
            }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let session_id = created["session"]["session_id"].as_str().unwrap().to_string();
        let writer_rev = created["writer_lease"]["writer_revision"].as_i64().unwrap();

        let (st_turn, turn_resp) = send_json(
            &router,
            Method::POST,
            &format!("/api/v1/sessions/{session_id}/turns"),
            &token,
            Some("turn-1"),
            json!({
                "prompt": "Explain pipeline",
                "harness": "agy",
                "writer_revision": writer_rev
            }),
        )
        .await;
        assert_eq!(st_turn, StatusCode::ACCEPTED);
        assert!(turn_resp["turn"]["turn_id"].as_str().is_some());

        // Wait briefly for async dispatched turn to stream and complete
        let mut completed = false;
        for _ in 0..40 {
            let page = {
                let guard = state.ledger.lock().unwrap();
                guard
                    .list_session_events_after(&session_id, 0, 100)
                    .unwrap()
            };
            if page
                .events
                .iter()
                .any(|e| e.kind == SessionEventKind::TurnCompleted)
            {
                assert!(
                    page.events
                        .iter()
                        .any(|e| e.kind == SessionEventKind::TurnStarted)
                );
                assert!(
                    page.events
                        .iter()
                        .any(|e| e.kind == SessionEventKind::AssistantDelta)
                );
                assert!(
                    page.events
                        .iter()
                        .any(|e| e.kind == SessionEventKind::AssistantCompleted)
                );
                completed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(completed, "dispatched turn did not complete in time");
    }

    #[tokio::test]
    async fn post_sessions_interrupt_cancels_active_turn_kills_container_and_commits_event() {
        let (_tmp, state, token, killed) = setup_state(true);
        let router = build_console_router(Arc::clone(&state));

        let (st, created) = send_json(
            &router,
            Method::POST,
            "/api/v1/sessions",
            &token,
            Some("create-int-1"),
            json!({
                "profile": "project_assist",
                "title": "Interrupt test",
                "preferred_harness": "agy"
            }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        let session_id = created["session"]["session_id"].as_str().unwrap().to_string();
        let writer_rev = created["writer_lease"]["writer_revision"].as_i64().unwrap();

        let (st_turn, turn_resp) = send_json(
            &router,
            Method::POST,
            &format!("/api/v1/sessions/{session_id}/turns"),
            &token,
            Some("turn-int-1"),
            json!({
                "prompt": "Run long analysis",
                "harness": "agy",
                "writer_revision": writer_rev
            }),
        )
        .await;
        assert_eq!(st_turn, StatusCode::ACCEPTED);
        let turn_id = turn_resp["turn"]["turn_id"].as_str().unwrap().to_string();

        tokio::time::sleep(Duration::from_millis(30)).await;

        let (st_int, int_resp) = send_json(
            &router,
            Method::POST,
            &format!("/api/v1/sessions/{session_id}/interrupt"),
            &token,
            None,
            json!({
                "writer_revision": writer_rev,
                "reason": "operator"
            }),
        )
        .await;
        assert_eq!(st_int, StatusCode::OK);
        assert_eq!(
            int_resp["interrupted_turn_id"].as_str(),
            Some(turn_id.as_str())
        );

        // Give background task a moment to finish cancellation cleanup
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(killed.lock().unwrap().len(), 1);

        let guard = state.ledger.lock().unwrap();
        let page = guard
            .list_session_events_after(&session_id, 0, 100)
            .unwrap();
        let interrupted_events: Vec<_> = page
            .events
            .iter()
            .filter(|e| e.kind == SessionEventKind::TurnInterrupted)
            .collect();
        assert_eq!(
            interrupted_events.len(),
            1,
            "expected exactly one turn.interrupted event"
        );
    }

    struct FlakyTurnDispatcher {
        failures_remaining: Mutex<Vec<SessionTurnDispatchError>>,
        dispatched: Mutex<Vec<DispatchSessionTurnRequest>>,
    }

    impl SessionTurnDispatcher for FlakyTurnDispatcher {
        fn dispatch_turn<'a>(
            &'a self,
            req: DispatchSessionTurnRequest,
        ) -> Pin<Box<dyn Future<Output = Result<(), SessionTurnDispatchError>> + Send + 'a>>
        {
            let mut failures = self.failures_remaining.lock().unwrap();
            if !failures.is_empty() {
                let err = failures.remove(0);
                return Box::pin(async move { Err(err) });
            }
            self.dispatched.lock().unwrap().push(req);
            Box::pin(async { Ok(()) })
        }

        fn interrupt_turn<'a>(
            &'a self,
            _session_id: &'a str,
            _turn_id: Option<&'a str>,
            _reason: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<bool, SessionTurnDispatchError>> + Send + 'a>>
        {
            Box::pin(async { Ok(false) })
        }
    }

    #[tokio::test]
    async fn failing_session_turn_dispatcher_marks_turn_failed_and_unblocks_subsequent_turn() {
        let tmp = TempDir::new().unwrap();
        let ledger = Arc::new(Mutex::new(
            RunsLedger::open(tmp.path().join("runs-ledger.db")).unwrap(),
        ));
        let token = {
            let guard = ledger.lock().unwrap();
            guard
                .provision_console_device(
                    "Test Mac",
                    ConsoleDevicePlatform::MacosLan,
                    CallerAuthority::RemotePairedDevice,
                    None,
                    current_unix_ms(),
                )
                .unwrap()
                .raw_token
                .to_string()
        };
        let dispatcher = Arc::new(FlakyTurnDispatcher {
            failures_remaining: Mutex::new(vec![
                SessionTurnDispatchError::DispatchFailed("runner daemon unavailable".into()),
                SessionTurnDispatchError::ConcurrencyCapExceeded {
                    harness: "agy".into(),
                    active: 2,
                    cap: 2,
                },
            ]),
            dispatched: Mutex::new(Vec::new()),
        });
        let state = Arc::new(
            UiConsoleState::new(UiConsoleConfig {
                ledger: Arc::clone(&ledger),
                projects: Arc::new(EmptyProjectsProvider),
                secret_store: Arc::new(InMemorySecretStore::default()),
                ui_allowed_cidrs: CidrAllowlist::from_strings(&["127.0.0.1/32".into()]).unwrap(),
                quota_reserves: QuotaReserves::default(),
                poll_interval_ms: 50,
                default_long_poll_timeout_ms: 1000,
            })
            .with_state_dir(tmp.path().to_path_buf())
            .with_session_dispatcher(Arc::clone(&dispatcher) as Arc<dyn SessionTurnDispatcher>),
        );
        let router = build_console_router(Arc::clone(&state));

        let (st, created) = send_json(
            &router,
            Method::POST,
            "/api/v1/sessions",
            &token,
            Some("create-fail-cleanup-1"),
            json!({
                "profile": "project_assist",
                "title": "Failure cleanup test"
            }),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(created["session"]["harness"], "agy");
        let session_id = created["session"]["session_id"].as_str().unwrap().to_string();
        let writer_rev = created["writer_lease"]["writer_revision"].as_i64().unwrap();

        // 1. First turn dispatch fails with 503 -> turn MUST transition out of queued -> failed & session -> idle.
        let (st_fail1, body_fail1) = send_json(
            &router,
            Method::POST,
            &format!("/api/v1/sessions/{session_id}/turns"),
            &token,
            Some("turn-fail-1"),
            json!({
                "prompt": "First attempt",
                "writer_revision": writer_rev
            }),
        )
        .await;
        assert_eq!(st_fail1, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body_fail1["code"], "turn_dispatch_failed");

        {
            let guard = ledger.lock().unwrap();
            assert!(
                guard.get_active_turn(&session_id).unwrap().is_none(),
                "failed dispatch MUST NOT leave a turn wedged in queued"
            );
            let sess = guard.get_interactive_session(&session_id).unwrap().unwrap();
            assert_eq!(sess.state, SessionState::Idle);
        }

        // 2. Second turn fails with 429 concurrency cap -> still marks failed & leaves session idle.
        let (st_fail2, body_fail2) = send_json(
            &router,
            Method::POST,
            &format!("/api/v1/sessions/{session_id}/turns"),
            &token,
            Some("turn-fail-2"),
            json!({
                "prompt": "Second attempt",
                "writer_revision": writer_rev
            }),
        )
        .await;
        assert_eq!(st_fail2, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body_fail2["code"], "concurrency_cap_exceeded");

        // 3. Subsequent turn submission on the SAME session MUST succeed cleanly!
        let (st_ok, body_ok) = send_json(
            &router,
            Method::POST,
            &format!("/api/v1/sessions/{session_id}/turns"),
            &token,
            Some("turn-ok-3"),
            json!({
                "prompt": "Third attempt succeeds",
                "writer_revision": writer_rev
            }),
        )
        .await;
        assert_eq!(st_ok, StatusCode::ACCEPTED);
        assert!(body_ok["turn"]["turn_id"].as_str().is_some());
        assert_eq!(dispatcher.dispatched.lock().unwrap().len(), 1);
        assert_eq!(dispatcher.dispatched.lock().unwrap()[0].harness, "agy");

        let events = ledger
            .lock()
            .unwrap()
            .list_session_events_after(&session_id, 0, 100)
            .unwrap()
            .events;
        let failed_events = events
            .iter()
            .filter(|e| e.kind == SessionEventKind::TurnFailed)
            .count();
        assert_eq!(failed_events, 2, "expected 2 turn.failed events for the 2 failed dispatches");
    }

    #[test]
    fn codex_p1_4_live_repo_head_verifier_percent_encodes_default_branch_and_verifies_exact_ref() {
        let tmp = tempfile::TempDir::new().unwrap();
        let sha = "abcdef1234567890abcdef1234567890abcdef12";
        let valid_tsf = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"
"#;
        let tsf_path = tmp.path().join("tsf.toml");
        fs::write(&tsf_path, valid_tsf).unwrap();

        // 1. Branch `"release#2"` MUST be percent-encoded to `"release%232"` (never raw `#`)
        //    and exact `"ref": "refs/heads/release#2"` succeeds.
        let gh_ok = tmp.path().join("gh-ok.sh");
        fs::write(
            &gh_ok,
            format!(
                r#"#!/bin/sh
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/demo" ]; then
    echo '{{"default_branch":"release#2"}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/demo/git/ref/heads/release%232" ]; then
    echo '{{"ref":"refs/heads/release#2","object":{{"sha":"{sha}","type":"commit"}}}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "-H" ] && [ "$4" = "repos/mikeacjones/demo/contents/.tsf.toml?ref={sha}" ]; then
    cat '{tsf}'
    exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                sha = sha,
                tsf = tsf_path.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&gh_ok, fs::Permissions::from_mode(0o755)).unwrap();

        let verifier = LiveGhOnboardingRepoHeadVerifier::new(&gh_ok);
        let head = verifier
            .verify_repo_head_blocking("mikeacjones", "demo", Some(sha))
            .expect("percent-encoded release#2 with exact refs/heads/release#2 MUST succeed");
        assert_eq!(head.default_branch, "release#2");
        assert_eq!(head.head_sha, sha);

        // 2. Mismatched `"ref": "refs/heads/release"` MUST be rejected!
        let gh_mismatch = tmp.path().join("gh-mismatch.sh");
        fs::write(
            &gh_mismatch,
            format!(
                r#"#!/bin/sh
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/demo" ]; then
    echo '{{"default_branch":"release#2"}}'
    exit 0
fi
if [ "$1" = "api" ] && [ "$2" = "repos/mikeacjones/demo/git/ref/heads/release%232" ]; then
    echo '{{"ref":"refs/heads/release","object":{{"sha":"{sha}","type":"commit"}}}}'
    exit 0
fi
exit 1
"#,
                sha = sha
            ),
        )
        .unwrap();
        fs::set_permissions(&gh_mismatch, fs::Permissions::from_mode(0o755)).unwrap();

        let err = LiveGhOnboardingRepoHeadVerifier::new(&gh_mismatch)
            .verify_repo_head_blocking("mikeacjones", "demo", Some(sha))
            .expect_err("mismatched ref refs/heads/release MUST be rejected");
        assert!(
            err.contains("GitHub ref mismatch") && err.contains("refs/heads/release#2"),
            "unexpected error: {err}"
        );

        // 3. P2 #7: GitHub default_branch padded with ASCII space or U+00A0 MUST be rejected
        //    without calling `.trim()`!
        for padded in ["main ", " main", "main\u{00a0}", "\u{00a0}release#2"] {
            let gh_padded = tmp.path().join("gh-padded.sh");
            let json_body = serde_json::json!({ "default_branch": padded }).to_string();
            fs::write(
                &gh_padded,
                format!("#!/bin/sh\necho '{}'\nexit 0\n", json_body.replace('\'', "'\\''")),
            )
            .unwrap();
            fs::set_permissions(&gh_padded, fs::Permissions::from_mode(0o755)).unwrap();
            let padded_err = LiveGhOnboardingRepoHeadVerifier::new(&gh_padded)
                .verify_repo_head_blocking("mikeacjones", "demo", Some(sha))
                .expect_err("P2 #7: padded/NBSP default_branch MUST be rejected without .trim()");
            assert!(
                padded_err.contains("invalid default_branch"),
                "unexpected error for {padded:?}: {padded_err}"
            );
        }
    }

    #[test]
    fn codex_p2_7_console_verifier_rejects_missing_gen_when_attempt_generation_positive() {
        let tmp = tempfile::TempDir::new().unwrap();
        let sha = "2222222222222222222222222222222222222222";
        let valid_tsf = r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"
"#;
        let repo_cfg = RepoConfig::from_toml_str(valid_tsf).unwrap();
        let toml_sha = sha256_hex(valid_tsf.as_bytes());

        // Stamped receipt (`attempt_generation: 2`) WITHOUT `.gen` sidecar -> MUST fail closed!
        let stamped = OnboardingDryRunCheckReceipt {
            repo: "mikeacjones/demo".into(),
            base_sha: sha.into(),
            repo_toml_sha256: toml_sha.clone(),
            runner_isolation: "disposable_runner".into(),
            pool: "linux-standard".into(),
            preflight_passed: true,
            checks_passed: true,
            passed_checks: vec!["unit".into()],
            completed_at_ms: 1_750_000_000_000,
            attempt_generation: 2,
            requires_v2_receipt: false,
        };
        write_onboarding_dry_run_check_receipt(tmp.path(), &stamped).unwrap();

        let err = HostOnboardingDryRunCheckVerifier
            .verify_dry_run_checks(tmp.path(), "mikeacjones", "demo", sha, &toml_sha, &repo_cfg)
            .expect_err("P2 #7: receipt with attempt_generation=2 and missing .gen MUST be rejected");
        assert!(
            err.contains("attempt_generation 2") && err.contains("missing"),
            "expected missing generation token error, got: {err}"
        );

        // Legacy unstamped receipt (`attempt_generation: 0`) WITHOUT `.gen` -> still accepted.
        let legacy = OnboardingDryRunCheckReceipt {
            attempt_generation: 0,
            ..stamped
        };
        write_onboarding_dry_run_check_receipt(tmp.path(), &legacy).unwrap();
        HostOnboardingDryRunCheckVerifier
            .verify_dry_run_checks(tmp.path(), "mikeacjones", "demo", sha, &toml_sha, &repo_cfg)
            .expect("legacy unstamped receipt (attempt_generation=0) without .gen must remain valid");
    }

    #[test]
    fn codex_r6_p2_6_enrollment_write_conflict_maps_to_409_registry_conflict() {
        let tmp = tempfile::TempDir::new().unwrap();
        let lock = RegistryFlockGuard::acquire(tmp.path()).unwrap();
        let projects_path = tmp.path().join("projects.toml");
        let concurrent = "version = 1\n# concurrent external actor\n";
        fs::write(&projects_path, concurrent).unwrap();

        // First-enrollment publication (`expected_absent = true`) MUST fail atomically with
        // `AlreadyExists` -> `ProjectsRegistryWriteError::Conflict`, NEVER overwriting `projects.toml`.
        let write_err = write_projects_toml_rendered_cas_unlocked(
            tmp.path(),
            "version = 1\n# enrollment payload\n",
            true,
            &lock,
        )
        .expect_err("P2 #6: first-enrollment publish MUST fail when concurrent file exists");
        assert!(
            matches!(write_err, ProjectsRegistryWriteError::Conflict(_)),
            "expected ProjectsRegistryWriteError::Conflict, got: {write_err:?}"
        );
        assert_eq!(
            fs::read_to_string(&projects_path).unwrap(),
            concurrent,
            "P2 #6: concurrent file must remain completely untouched"
        );

        let mapped = map_enrollment_projects_write_error(write_err, &["mikeacjones/demo".into()]);
        assert!(
            matches!(
                mapped,
                ProjectsMutationError::PostCommitUncertainConflict {
                    code: "registry_conflict",
                    ..
                }
            ),
            "P2 #6: Conflict write error MUST map to PostCommitUncertainConflict(registry_conflict), got: {mapped:?}"
        );
    }
}
