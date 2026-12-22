//! Console API v2 side-by-side routes for `:7334` (`/api/v2/*`) and `console-local.sock`
//! (`/local/v2/*`): Meta v2, Host Execution Platforms, Provider-Aware Projects, CI Coverage,
//! Pre-Enrollment CI Migration Preview, Durable Brake Publications, and Provider-Generated
//! PR/Ticket Reference Bundles (ADR-0020, ADR-0021, ADR-0022, Phase 4 Spec §5).
//!
//! Hard invariants enforced by this module:
//! - Strictly side-by-side with frozen `/api/v1/*` and `/local/v1/*`.
//! - Server-derived `CallerAuthority`: never trusts client headers or body fields.
//! - All pre-enrollment / onboarding / bootstrap / device-management mutations are strictly
//!   Local-Mac-UDS-only (`403 local_uds_required` on `:7334` TLS).
//! - Provider-generated `web_url` only: zero hardcoded `https://github.com/...` URLs; every URL
//!   comes from the configured `GitHost` / `TicketTracker` adapter layer in `tsf-adapters`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{Extension, Path as AxumPath, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use futures::future::join_all;
use serde_json::json;
use tsf_adapters::ci_workflow_parser::{
    InspectedHostPlatformContext, inspect_ci_workflows_from_dir_for_base_branch,
    inspect_ci_workflows_from_git_commit_for_base_branch, is_git_repo_or_bare_mirror,
    lookup_registered_project_fail_closed,
};
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::git_host::{
    git_host_descriptor_from_config, provider_pull_request_web_url, provider_repository_web_url,
};
use tsf_adapters::mcp_session::resolve_shared_pinned_onboarding_workspace_for_host;
use tsf_adapters::onboarding_receipt::{
    VerifyOnboardingDryRunReceiptParams, compute_onboarding_extra_files_sha256,
    read_latest_verified_onboarding_ci_plan_v2, validate_project_repos_github_com_configured,
    verify_onboarding_dry_run_receipt_shared,
};
use tsf_adapters::runner_backend::RunnerBackendRegistry;
use tsf_adapters::ticket_tracker::{
    provider_ticket_web_url, ticket_tracker_descriptor_from_config,
};
use tsf_policy::capacity::CapacityGroupBudget;
use tsf_policy::config::{
    GitHostAdapterKind, GitHostConfig, HostConfig, ProjectEntry, ProjectRepoEntry, ProjectsConfig,
    RepoConfig, RepoRole, RunnerPlatformConfig, TicketTrackerAdapterKind, TicketTrackerConfig,
};
use tsf_policy::console_contracts::{
    ACTIVE_ROUTING_POLICY_VERSION, ApprovalDecisionRequest, CallerAuthority, ConsoleOperation,
    CreateFeatureRequestBody, ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY,
    ERROR_CODE_LOCAL_UDS_REQUIRED, ForbiddenErrorResponse, OnboardingValidateRequest,
    check_operation_authority,
};
use tsf_policy::console_contracts_v2::{
    AuthorizeInceptionEnrollRequest, BrakePublicationState, BrakePublicationStatus,
    BrakePublicationsV2Response, CONSOLE_CONTRACT_VERSION_V2, CiCoverageCountsV2,
    ClarificationReplyRequest, ConsoleMetaV2Response, GitHostDescriptor,
    NewProjectComposerRequest, OnboardingCiMigrationPreviewRequestV2,
    OnboardingCiMigrationPreviewV2Response, OnboardingDryRunRequest, OnboardingEnrollRequest,
    OnboardingInspectRequest, OnboardingInspectResponse, OnboardingOpenConfigPrRequest,
    OnboardingPrStatusRequest, PickInceptionSlugActionRequest, PrMergeActionRequest,
    PrReviewActionRequest, PrV2ReferenceBundle, ProjectCiCoverageV2Response, ProjectV2Summary,
    ProjectsV2Response, PromoteIntakeRequest, RunnerPlatformSummary, RunnerPlatformsV2Response,
    SlashCommandActionRequest, TicketTrackerDescriptor, WorkItemV2Summary, WorkItemsV2Response,
    compute_console_schema_v2_sha256,
};
use tsf_policy::execution_plan::{
    CapacityGroupId, RunnerCapability, RunnerPlatformDescriptor,
};
use tsf_policy::identity::{
    GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId, VerificationTarget,
    WorkItemIdentity,
};
use tsf_policy::trigger::{
    BrakePublicationPolicy, BrakePublicationRecord,
    BrakePublicationStatus as LedgerBrakePublicationStatus,
};
use zeroize::Zeroizing;

use crate::build_id::current_build_id;
use crate::ui::auth::{AuthenticatedCaller, enforce_local_uds_capability};
use crate::ui::console_routes::json_no_store;
use crate::ui::onboarding_routes::compute_wizard_onboarding_ci_migration_plan_with_context;
use crate::ui::{
    UiConsoleState, actions, auth, bootstrap_ops, console_routes, onboarding_routes, ops_routes,
    routes,
};

/// Bounded per-platform inspection timeout for `GET /platforms` so degraded or absent
/// container/VM runtimes never stall indefinitely.
const PLATFORM_INSPECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Extended cold first-time inspection budget for Tart (`tart_linux` and `tart_macos`)
/// platforms so initial full-file `disk.img` SHA-256 verification completes and populates the
/// process-wide `DiskHashCacheKey` cache (`< 1ms` on all subsequent calls) without blocking
/// non-Tart platforms.
const TART_COLD_INSPECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Fast non-blocking probe budget on `GET /meta` so cold Tart disk hashing never stalls
/// initial contract negotiation (falls back to pending config summaries + async warmup).
const META_PLATFORM_PROBE_BUDGET: Duration = Duration::from_millis(250);

/// Cache freshness window for inspected [`RunnerPlatformSummary`] snapshots used by `GET /meta`.
const PLATFORM_SUMMARY_CACHE_TTL: Duration = Duration::from_secs(30);

/// Maximum recent Brake publication rows embedded in each `GET /projects` summary entry.
const PROJECT_SUMMARY_BRAKES_LIMIT: usize = 10;

/// Maximum Brake publication rows returned by `GET /projects/{project_id}/brakes` and `/ci-coverage`.
const PROJECT_DETAIL_BRAKES_LIMIT: usize = 50;

/// Maximum Work item snapshots returned by `GET /projects/{project_id}/workitems`.
const PROJECT_WORKITEMS_LIMIT: usize = 200;

/// Maximum linked ticket workitem IDs queried per pull request.
const PR_LINKED_WORKITEMS_LIMIT: usize = 50;

/// Maximum Brake publication rows returned by `GET /projects/{project_id}/prs/{n}/refs`.
const PR_REFS_BRAKES_LIMIT: usize = 50;

async fn v2_not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}

/// Fail-closed middleware rejecting any non-Local-Mac-UDS request to local-only routes mounted
/// under `/api/v2/*` BEFORE JSON body extraction runs.
async fn reject_remote_local_uds_only(req: Request, next: Next) -> Response {
    let caller = req.extensions().get::<AuthenticatedCaller>();
    if caller.is_some_and(|c| c.authority == CallerAuthority::LocalMacUds) {
        return next.run(req).await;
    }
    json_no_store(
        StatusCode::FORBIDDEN,
        &ForbiddenErrorResponse {
            error: "operation requires Local Mac UDS (console-local.sock) authority".to_string(),
            code: ERROR_CODE_LOCAL_UDS_REQUIRED.to_string(),
        },
    )
}

/// Validate a URL `{project_id}` path segment fail-closed against traversal or malformed input.
fn validate_project_id_segment(raw: &str) -> Result<&str, Response> {
    if raw.is_empty()
        || raw.len() > 128
        || raw.trim() != raw
        || raw == "."
        || raw == ".."
        || raw.contains("..")
        || raw.contains('/')
        || raw.contains('\\')
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": "invalid project_id path segment",
                "code": "invalid_project_id"
            }),
        ));
    }
    Ok(raw)
}

fn parse_strict_repo_slug(raw: &str) -> Result<(&str, &str), String> {
    let trimmed = raw.trim();
    let Some((owner, repo)) = trimmed.split_once('/') else {
        return Err("repo must be in '<owner>/<repo>' format".to_string());
    };
    let valid_seg = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && !s.contains("..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if !valid_seg(owner) || !valid_seg(repo) {
        return Err(format!("unsafe repository slug '{raw}'"));
    }
    Ok((owner, repo))
}

fn load_host_config_no_follow(state: &UiConsoleState) -> Result<Option<HostConfig>, Response> {
    // Prefer reloading live `$state_dir/host.toml` when present on disk so runtime `host.toml`
    // changes take effect without restarting the Console server; fall back to startup
    // `state.host_config` ONLY when `$state_dir/host.toml` is absent (`NotFound`). If it EXISTS
    // on disk as a symlink or fails to read/parse, fail closed instead of silently serving stale
    // startup config (Spec P2-3).
    if let Some(host_path) = state.state_dir.as_deref().map(|sd| sd.join("host.toml")) {
        match fs::symlink_metadata(&host_path) {
            Ok(meta) => {
                if !meta.file_type().is_file() {
                    return Err(json_no_store(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({
                            "error": format!("refusing non-regular or symlink host.toml at '{}'", host_path.display()),
                            "code": "invalid_host_config"
                        }),
                    ));
                }
                let mut file = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&host_path)
                    .map_err(|err| {
                        json_no_store(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            &json!({
                                "error": format!("failed to open host.toml with O_NOFOLLOW: {err}"),
                                "code": "invalid_host_config"
                            }),
                        )
                    })?;
                let mut raw = String::new();
                file.read_to_string(&mut raw).map_err(|err| {
                    json_no_store(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({
                            "error": format!("failed to read host.toml: {err}"),
                            "code": "invalid_host_config"
                        }),
                    )
                })?;
                let cfg = HostConfig::from_toml_str(&raw).map_err(|err| {
                    json_no_store(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &json!({
                            "error": format!("failed to parse live host.toml: {err}"),
                            "code": "invalid_host_config"
                        }),
                    )
                })?;
                return Ok(Some(cfg));
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({
                        "error": format!("failed to stat host.toml: {err}"),
                        "code": "invalid_host_config"
                    }),
                ));
            }
        }
    }
    Ok(state.host_config.clone())
}

fn default_github_git_host_config() -> GitHostConfig {
    GitHostConfig {
        adapter: GitHostAdapterKind::Github,
        base_url: None,
        credential_account: None,
    }
}

fn default_github_ticket_tracker_config() -> TicketTrackerConfig {
    TicketTrackerConfig {
        adapter: TicketTrackerAdapterKind::Github,
        base_url: None,
        credential_account: None,
    }
}

fn resolve_effective_git_hosts(
    state: &UiConsoleState,
    host_cfg: Option<&HostConfig>,
) -> BTreeMap<GitHostId, GitHostConfig> {
    let mut map = host_cfg
        .map(HostConfig::effective_git_hosts)
        .unwrap_or_default();
    if map.is_empty() && state.git_hosts.is_empty() {
        map.insert(GitHostId::github(), default_github_git_host_config());
    }
    map
}

fn resolve_effective_ticket_trackers(
    state: &UiConsoleState,
    host_cfg: Option<&HostConfig>,
) -> BTreeMap<TicketTrackerId, TicketTrackerConfig> {
    let mut map = host_cfg
        .map(HostConfig::effective_ticket_trackers)
        .unwrap_or_default();
    if map.is_empty() && state.ticket_trackers.is_empty() {
        map.insert(
            TicketTrackerId::github(),
            default_github_ticket_tracker_config(),
        );
    }
    map
}

fn build_git_host_descriptors(
    state: &UiConsoleState,
    effective: &BTreeMap<GitHostId, GitHostConfig>,
) -> Vec<GitHostDescriptor> {
    let mut descriptors: BTreeMap<GitHostId, GitHostDescriptor> = effective
        .iter()
        .map(|(id, cfg)| (id.clone(), git_host_descriptor_from_config(id, cfg)))
        .collect();
    // Prefer adapter-supplied descriptors directly so custom provider IDs (e.g.
    // `github-enterprise`) report their true adapter kind and capabilities without guessing.
    for (id, adapter) in &state.git_hosts {
        descriptors.insert(id.clone(), adapter.descriptor());
    }
    descriptors.into_values().collect()
}

fn build_ticket_tracker_descriptors(
    state: &UiConsoleState,
    effective: &BTreeMap<TicketTrackerId, TicketTrackerConfig>,
) -> Vec<TicketTrackerDescriptor> {
    let mut descriptors: BTreeMap<TicketTrackerId, TicketTrackerDescriptor> = effective
        .iter()
        .map(|(id, cfg)| (id.clone(), ticket_tracker_descriptor_from_config(id, cfg)))
        .collect();
    for (id, adapter) in &state.ticket_trackers {
        descriptors.insert(id.clone(), adapter.descriptor());
    }
    descriptors.into_values().collect()
}

fn resolve_repo_web_url(
    state: &UiConsoleState,
    effective_git_hosts: &BTreeMap<GitHostId, GitHostConfig>,
    host_id: &GitHostId,
    repo_slug: &str,
) -> Option<String> {
    if let Some(adapter) = state.git_hosts.get(host_id) {
        return Some(adapter.repository_web_url(repo_slug));
    }
    if let Some(cfg) = effective_git_hosts.get(host_id) {
        return provider_repository_web_url(cfg, repo_slug);
    }
    if host_id.is_default_github() {
        return provider_repository_web_url(&default_github_git_host_config(), repo_slug);
    }
    None
}

fn resolve_pr_web_url(
    state: &UiConsoleState,
    effective_git_hosts: &BTreeMap<GitHostId, GitHostConfig>,
    host_id: &GitHostId,
    repo_slug: &str,
    pr_id: &str,
) -> Option<String> {
    if let Some(adapter) = state.git_hosts.get(host_id) {
        return Some(adapter.pull_request_web_url(repo_slug, pr_id));
    }
    if let Some(cfg) = effective_git_hosts.get(host_id) {
        return provider_pull_request_web_url(cfg, repo_slug, pr_id);
    }
    if host_id.is_default_github() {
        return provider_pull_request_web_url(&default_github_git_host_config(), repo_slug, pr_id);
    }
    None
}

fn resolve_ticket_web_url(
    state: &UiConsoleState,
    effective_trackers: &BTreeMap<TicketTrackerId, TicketTrackerConfig>,
    tracker_id: &TicketTrackerId,
    repo_slug: &str,
    ticket_id: &str,
) -> Option<String> {
    if let Some(adapter) = state.ticket_trackers.get(tracker_id) {
        return Some(adapter.ticket_web_url(repo_slug, ticket_id));
    }
    if let Some(cfg) = effective_trackers.get(tracker_id) {
        return provider_ticket_web_url(cfg, repo_slug, ticket_id);
    }
    if tracker_id.is_default_github() {
        return provider_ticket_web_url(&default_github_ticket_tracker_config(), repo_slug, ticket_id);
    }
    None
}

fn resolve_runner_registry(
    state: &UiConsoleState,
    host_cfg: Option<&HostConfig>,
) -> Arc<RunnerBackendRegistry> {
    if let Some(reg) = &state.runner_registry {
        Arc::clone(reg)
    } else if let Some(cfg) = host_cfg {
        Arc::new(RunnerBackendRegistry::from_host_config(cfg, None, None, None))
    } else {
        // Spec P2: When `$state_dir/host.toml` does not exist and no custom registry was
        // injected, surface the default host Execution platforms (matching onboarding_routes.rs)
        // instead of returning an empty platform list.
        Arc::new(RunnerBackendRegistry::from_platform_configs(
            HostConfig::default_runner_platforms(Some("tsf-macos-xcode-27.2")),
            None,
            None,
            None,
            None,
        ))
    }
}

fn pending_platform_summary_from_config(cfg: &RunnerPlatformConfig) -> RunnerPlatformSummary {
    let capabilities = cfg
        .capabilities
        .iter()
        .filter_map(|c| RunnerCapability::new(c.as_str()).ok())
        .collect();
    RunnerPlatformSummary {
        platform_id: cfg.id.clone(),
        adapter: cfg.adapter.as_str().to_string(),
        capacity_group: CapacityGroupId(cfg.capacity_group.clone()),
        os: cfg.os.as_str().to_string(),
        arch: cfg.arch.as_str().to_string(),
        isolation: cfg.isolation,
        capabilities,
        platform_revision: String::new(),
        image_revision: String::new(),
        verified: false,
        diagnostics: vec![
            "platform probe pending; query GET /platforms for live inspection".to_string(),
        ],
    }
}

/// Probe all configured Runner platforms **concurrently** via `join_all` with a bounded
/// per-platform timeout, updating `state.platform_summary_cache` (Spec P2-3).
async fn inspect_runner_platform_summaries_concurrent(
    state: &UiConsoleState,
    host_cfg: Option<&HostConfig>,
) -> Vec<RunnerPlatformSummary> {
    let registry = resolve_runner_registry(state, host_cfg);

    let futs = registry.platform_ids().into_iter().filter_map(|platform_id| {
        let backend = registry.get(&platform_id).map(Arc::clone)?;
        Some(async move {
            let cfg = backend.platform_config().clone();
            let cap_group = CapacityGroupId(cfg.capacity_group.clone());
            let adapter_name = cfg.adapter.as_str().to_string();
            let inspect_timeout = if matches!(
                cfg.adapter,
                tsf_policy::config::RunnerAdapterKind::TartLinux
                    | tsf_policy::config::RunnerAdapterKind::TartMacos
            ) {
                TART_COLD_INSPECT_TIMEOUT
            } else {
                PLATFORM_INSPECT_TIMEOUT
            };
            match tokio::time::timeout(inspect_timeout, backend.inspect()).await {
                Ok(Ok(caps)) => RunnerPlatformSummary {
                    platform_id: caps.platform_id,
                    adapter: adapter_name,
                    capacity_group: cap_group,
                    os: caps.os,
                    arch: caps.arch,
                    isolation: caps.isolation,
                    capabilities: caps.capabilities,
                    platform_revision: caps.platform_revision,
                    image_revision: caps.image_revision,
                    verified: caps.verified,
                    diagnostics: caps.diagnostics,
                },
                Ok(Err(err)) => RunnerPlatformSummary {
                    platform_id: cfg.id.clone(),
                    adapter: adapter_name,
                    capacity_group: cap_group,
                    os: cfg.os.as_str().to_string(),
                    arch: cfg.arch.as_str().to_string(),
                    isolation: cfg.isolation,
                    capabilities: BTreeSet::new(),
                    platform_revision: String::new(),
                    image_revision: String::new(),
                    verified: false,
                    diagnostics: vec![err.to_string()],
                },
                Err(_) => RunnerPlatformSummary {
                    platform_id: cfg.id.clone(),
                    adapter: adapter_name,
                    capacity_group: cap_group,
                    os: cfg.os.as_str().to_string(),
                    arch: cfg.arch.as_str().to_string(),
                    isolation: cfg.isolation,
                    capabilities: BTreeSet::new(),
                    platform_revision: String::new(),
                    image_revision: String::new(),
                    verified: false,
                    diagnostics: vec![format!(
                        "platform '{}' inspection timed out after {}s",
                        cfg.id,
                        inspect_timeout.as_secs()
                    )],
                },
            }
        })
    });

    let summaries = join_all(futs).await;
    if let Ok(mut guard) = state.platform_summary_cache.lock() {
        *guard = Some((Instant::now(), summaries.clone()));
    }
    summaries
}

/// Non-blocking platform summary lookup for `GET /meta`:
/// 1. Returns cached snapshots immediately when fresh (`<= PLATFORM_SUMMARY_CACHE_TTL`).
/// 2. Otherwise races concurrent inspection against a tight `META_PLATFORM_PROBE_BUDGET` (`250ms`):
///    - Fast registries / cached runtimes complete within milliseconds with live verified summaries.
///    - Slow cold probes (e.g. cold Tart VM image hashing) return config-derived pending summaries
///      immediately so `/meta` negotiation NEVER stalls, while warming the cache asynchronously.
async fn inspect_runner_platform_summaries_for_meta(
    state: &Arc<UiConsoleState>,
    host_cfg: Option<&HostConfig>,
) -> Vec<RunnerPlatformSummary> {
    if let Ok(guard) = state.platform_summary_cache.lock()
        && let Some((captured_at, cached)) = guard.as_ref()
        && captured_at.elapsed() <= PLATFORM_SUMMARY_CACHE_TTL
    {
        return cached.clone();
    }

    let registry = resolve_runner_registry(state, host_cfg);

    let fallback_pending: Vec<RunnerPlatformSummary> = registry
        .platform_ids()
        .into_iter()
        .filter_map(|id| {
            registry
                .get(&id)
                .map(|b| pending_platform_summary_from_config(b.platform_config()))
        })
        .collect();

    let state_bg = Arc::clone(state);
    let host_bg = host_cfg.cloned();
    let probe_handle = tokio::spawn(async move {
        inspect_runner_platform_summaries_concurrent(&state_bg, host_bg.as_ref()).await
    });

    // Wait up to `META_PLATFORM_PROBE_BUDGET` without aborting the background warmup on timeout.
    let mut handle = probe_handle;
    tokio::select! {
        res = &mut handle => {
            res.unwrap_or(fallback_pending)
        }
        _ = tokio::time::sleep(META_PLATFORM_PROBE_BUDGET) => {
            fallback_pending
        }
    }
}

fn project_repo_to_ref(
    state: &UiConsoleState,
    effective_git_hosts: &BTreeMap<GitHostId, GitHostConfig>,
    entry: &ProjectRepoEntry,
) -> RepositoryRef {
    let host_id = entry.effective_git_host_id();
    let slug = entry.canonical_repository();
    let web_url = resolve_repo_web_url(state, effective_git_hosts, &host_id, &slug);
    RepositoryRef {
        git_host: host_id,
        repository: slug,
        web_url,
    }
}

fn primary_repo_entry(project: &ProjectEntry) -> Option<&ProjectRepoEntry> {
    project
        .repos
        .iter()
        .find(|r| r.role == RepoRole::Primary)
        .or_else(|| project.repos.first())
}

fn effective_project_ticket_tracker_id(project: &ProjectEntry) -> TicketTrackerId {
    project
        .ticket_tracker
        .as_deref()
        .and_then(|raw| TicketTrackerId::new(raw).ok())
        .unwrap_or_else(TicketTrackerId::github)
}

fn map_brake_record_to_v2(
    state: &UiConsoleState,
    effective_git_hosts: &BTreeMap<GitHostId, GitHostConfig>,
    rec: &BrakePublicationRecord,
) -> BrakePublicationStatus {
    let web_url = rec.repository.web_url.clone().or_else(|| {
        resolve_repo_web_url(
            state,
            effective_git_hosts,
            &rec.repository.git_host,
            &rec.repository.repository,
        )
    });
    let repository = RepositoryRef {
        git_host: rec.repository.git_host.clone(),
        repository: rec.repository.repository.clone(),
        web_url,
    };
    let target = rec.verification_target.unwrap_or(match rec.policy {
        BrakePublicationPolicy::BaseBranch => VerificationTarget::BaseBranch,
        BrakePublicationPolicy::PullRequest => VerificationTarget::PullRequestHead,
        BrakePublicationPolicy::LedgerOnly => {
            if rec.workitem_id.contains("/pr/") || rec.workitem_id.starts_with("workitem/v2/pr/") {
                VerificationTarget::PullRequestHead
            } else {
                VerificationTarget::BaseBranch
            }
        }
    });
    let state_v2 = match rec.status {
        LedgerBrakePublicationStatus::Published => BrakePublicationState::Published,
        LedgerBrakePublicationStatus::NotRequired => BrakePublicationState::NotRequired,
        LedgerBrakePublicationStatus::Exhausted => BrakePublicationState::FailedLocalPreserved,
        LedgerBrakePublicationStatus::Pending => {
            if rec.attempt_count > 0 || rec.last_error.is_some() {
                BrakePublicationState::Retrying
            } else {
                BrakePublicationState::Pending
            }
        }
    };
    // Preserve honest LedgerOnly / NotRequired semantics without fabricating external publication
    // SHA/context or receipts (Standards P1-4, Spec P1-3).
    let (published_sha, context_name, receipt) = match state_v2 {
        BrakePublicationState::NotRequired => (String::new(), String::new(), None),
        _ => (
            rec.receipt
                .as_ref()
                .map(|r| r.published_sha.clone())
                .unwrap_or_else(|| rec.head_sha.clone()),
            rec.receipt
                .as_ref()
                .map(|r| r.context_name.clone())
                .or_else(|| rec.context_name.clone())
                .unwrap_or_default(),
            rec.receipt.clone(),
        ),
    };

    BrakePublicationStatus {
        policy: rec.policy,
        target,
        repository,
        published_sha,
        context_name,
        state: state_v2,
        conclusion: Some(rec.conclusion),
        receipt,
        attempt_count: rec.attempt_count,
        last_error: rec.last_error.clone(),
    }
}

fn load_project_brakes_v2(
    state: &UiConsoleState,
    effective_git_hosts: &BTreeMap<GitHostId, GitHostConfig>,
    project_id: &str,
    limit: usize,
) -> Result<Vec<BrakePublicationStatus>, Response> {
    let records = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        guard.list_brake_publications_for_project(project_id, limit)
    }
    .map_err(|err| {
        json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("failed to query brake publications: {err}") }),
        )
    })?;
    Ok(records
        .iter()
        .map(|rec| map_brake_record_to_v2(state, effective_git_hosts, rec))
        .collect())
}

fn load_projects_config(state: &UiConsoleState) -> Result<ProjectsConfig, Response> {
    state.projects.load_projects().map_err(|err| {
        json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": format!("failed to load projects registry: {err}") }),
        )
    })
}

fn load_latest_verified_ci_plan_for_repo(
    state_dir: Option<&Path>,
    primary_repo: &ProjectRepoEntry,
) -> Option<tsf_policy::ci_migration::CiMigrationPlan> {
    let dir = state_dir?;
    let (owner, name) = primary_repo.effective_owner_and_name()?;
    let git_host_id = primary_repo.effective_git_host_id();
    match read_latest_verified_onboarding_ci_plan_v2(dir, &git_host_id, owner, name) {
        Ok(Some((artifact, _receipt))) => Some(artifact.plan),
        Ok(None) => None,
        Err(err) => {
            tracing::warn!(
                git_host = %git_host_id,
                owner,
                repo = name,
                error = %err,
                "failed to load latest verified v2 CI migration plan"
            );
            None
        }
    }
}

// ---------------------------------------------------------------------------
// GET /api/v2/meta & GET /local/v2/meta
// ---------------------------------------------------------------------------

pub async fn handle_get_meta_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
) -> Response {
    let build_id = current_build_id().unwrap_or_else(|_| "0.1.0+unknown".to_string());
    let host_cfg = match load_host_config_no_follow(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let effective_git_hosts = resolve_effective_git_hosts(&state, host_cfg.as_ref());
    let effective_trackers = resolve_effective_ticket_trackers(&state, host_cfg.as_ref());

    let git_hosts = build_git_host_descriptors(&state, &effective_git_hosts);
    let ticket_trackers = build_ticket_tracker_descriptors(&state, &effective_trackers);
    let runner_platforms = inspect_runner_platform_summaries_for_meta(&state, host_cfg.as_ref()).await;

    let mut capabilities = vec![
        "console_v2".to_string(),
        "platforms_v2".to_string(),
        "ci_coverage_v2".to_string(),
        "brake_publications_v2".to_string(),
        "provider_urls_v2".to_string(),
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
        &ConsoleMetaV2Response {
            build_id,
            contract_version: CONSOLE_CONTRACT_VERSION_V2,
            schema_sha256: compute_console_schema_v2_sha256(),
            tls_spki_pin: state.tls_spki_pin.clone(),
            routing_policy_version: ACTIVE_ROUTING_POLICY_VERSION.to_string(),
            caller_authority: caller.authority,
            capabilities,
            git_hosts,
            ticket_trackers,
            runner_platforms,
        },
    )
}

// ---------------------------------------------------------------------------
// GET /api/v2/platforms & GET /local/v2/platforms
// ---------------------------------------------------------------------------

pub async fn handle_get_platforms_v2(State(state): State<Arc<UiConsoleState>>) -> Response {
    let host_cfg = match load_host_config_no_follow(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let effective_git_hosts = resolve_effective_git_hosts(&state, host_cfg.as_ref());
    let effective_trackers = resolve_effective_ticket_trackers(&state, host_cfg.as_ref());

    let git_hosts = build_git_host_descriptors(&state, &effective_git_hosts);
    let ticket_trackers = build_ticket_tracker_descriptors(&state, &effective_trackers);
    let platforms = inspect_runner_platform_summaries_concurrent(&state, host_cfg.as_ref()).await;

    json_no_store(
        StatusCode::OK,
        &RunnerPlatformsV2Response {
            platforms,
            git_hosts,
            ticket_trackers,
        },
    )
}

// ---------------------------------------------------------------------------
// GET /api/v2/projects & GET /local/v2/projects
// ---------------------------------------------------------------------------

pub async fn handle_list_projects_v2(State(state): State<Arc<UiConsoleState>>) -> Response {
    let projects_cfg = match load_projects_config(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let host_cfg = match load_host_config_no_follow(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let effective_git_hosts = resolve_effective_git_hosts(&state, host_cfg.as_ref());

    let mut summaries = Vec::with_capacity(projects_cfg.projects.len());
    for project in &projects_cfg.projects {
        let Some(primary_entry) = primary_repo_entry(project) else {
            continue;
        };
        let primary_repository = project_repo_to_ref(&state, &effective_git_hosts, primary_entry);
        let repositories = project
            .repos
            .iter()
            .map(|r| project_repo_to_ref(&state, &effective_git_hosts, r))
            .collect();
        let ticket_tracker_id = effective_project_ticket_tracker_id(project);

        let ci_coverage_summary =
            load_latest_verified_ci_plan_for_repo(state.state_dir.as_deref(), primary_entry)
                .map(|plan| CiCoverageCountsV2::from_plan(&plan));

        let latest_brake_publications = match load_project_brakes_v2(
            &state,
            &effective_git_hosts,
            &project.project_id,
            PROJECT_SUMMARY_BRAKES_LIMIT,
        ) {
            Ok(pubs) => pubs,
            Err(resp) => return resp,
        };

        summaries.push(ProjectV2Summary {
            project_id: project.project_id.clone(),
            enabled: project.enabled,
            autonomy_mode: project.autonomy_mode,
            publish_base_checks: project.ci.publish_base_checks,
            primary_repository,
            repositories,
            ticket_tracker_id,
            ci_coverage_summary,
            latest_brake_publications,
        });
    }

    json_no_store(StatusCode::OK, &ProjectsV2Response { projects: summaries })
}

// ---------------------------------------------------------------------------
// GET /api/v2/projects/{project_id}/ci-coverage & /local/v2/...
// ---------------------------------------------------------------------------

pub async fn handle_get_project_ci_coverage_v2(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(project_id): AxumPath<String>,
) -> Response {
    let project_id = match validate_project_id_segment(&project_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let projects_cfg = match load_projects_config(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let Some(project) = projects_cfg
        .projects
        .iter()
        .find(|p| p.project_id == project_id)
    else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("project '{project_id}' not found") }),
        );
    };
    let Some(primary_entry) = primary_repo_entry(project) else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("project '{project_id}' has no configured repository") }),
        );
    };

    let host_cfg = match load_host_config_no_follow(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let effective_git_hosts = resolve_effective_git_hosts(&state, host_cfg.as_ref());
    let repository = project_repo_to_ref(&state, &effective_git_hosts, primary_entry);

    let latest_plan =
        load_latest_verified_ci_plan_for_repo(state.state_dir.as_deref(), primary_entry);
    let coverage = latest_plan
        .as_ref()
        .map(|p| p.coverage_entries.clone())
        .unwrap_or_default();
    let advisories = latest_plan
        .as_ref()
        .map(|p| p.advisories.clone())
        .unwrap_or_default();

    let brake_publications = match load_project_brakes_v2(
        &state,
        &effective_git_hosts,
        project_id,
        PROJECT_DETAIL_BRAKES_LIMIT,
    ) {
        Ok(pubs) => pubs,
        Err(resp) => return resp,
    };

    json_no_store(
        StatusCode::OK,
        &ProjectCiCoverageV2Response {
            project_id: project.project_id.clone(),
            repository,
            publish_base_checks: project.ci.publish_base_checks,
            latest_plan,
            coverage,
            advisories,
            brake_publications,
        },
    )
}

// ---------------------------------------------------------------------------
// GET /api/v2/projects/{project_id}/brakes & /local/v2/...
// ---------------------------------------------------------------------------

pub async fn handle_get_project_brakes_v2(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(project_id): AxumPath<String>,
) -> Response {
    let project_id = match validate_project_id_segment(&project_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    let projects_cfg = match load_projects_config(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let Some(project) = projects_cfg
        .projects
        .iter()
        .find(|p| p.project_id == project_id)
    else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("project '{project_id}' not found") }),
        );
    };

    let host_cfg = match load_host_config_no_follow(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let effective_git_hosts = resolve_effective_git_hosts(&state, host_cfg.as_ref());
    let publications = match load_project_brakes_v2(
        &state,
        &effective_git_hosts,
        &project.project_id,
        PROJECT_DETAIL_BRAKES_LIMIT,
    ) {
        Ok(pubs) => pubs,
        Err(resp) => return resp,
    };

    json_no_store(
        StatusCode::OK,
        &BrakePublicationsV2Response {
            project_id: project.project_id.clone(),
            publications,
        },
    )
}

// ---------------------------------------------------------------------------
// GET /api/v2/projects/{project_id}/prs/{pr_number}/refs & /local/v2/...
// ---------------------------------------------------------------------------

pub async fn handle_get_pr_refs_v2(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath((project_id, pr_number)): AxumPath<(String, u64)>,
) -> Response {
    let project_id = match validate_project_id_segment(&project_id) {
        Ok(id) => id,
        Err(resp) => return resp,
    };
    if pr_number == 0 {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "pr_number must be >= 1" }),
        );
    }

    let projects_cfg = match load_projects_config(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let Some(project) = projects_cfg
        .projects
        .iter()
        .find(|p| p.project_id == project_id)
    else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("project '{project_id}' not found") }),
        );
    };
    let Some(primary_entry) = primary_repo_entry(project) else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("project '{project_id}' has no configured repository") }),
        );
    };

    let host_cfg = match load_host_config_no_follow(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let effective_git_hosts = resolve_effective_git_hosts(&state, host_cfg.as_ref());
    let effective_trackers = resolve_effective_ticket_trackers(&state, host_cfg.as_ref());

    let repository = project_repo_to_ref(&state, &effective_git_hosts, primary_entry);
    let pr_id = pr_number.to_string();
    let pr_web_url = resolve_pr_web_url(
        &state,
        &effective_git_hosts,
        &repository.git_host,
        &repository.repository,
        &pr_id,
    );
    let pull_request = PullRequestRef {
        repository: repository.clone(),
        pull_request_id: pr_id,
        display_key: format!("#{pr_number}"),
        web_url: pr_web_url,
    };

    let (pr_linked_workitems, matching_brakes) = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        let workitems = match guard.list_workitem_ids_for_pr(
            project_id,
            repository.git_host.as_str(),
            &repository.repository,
            pr_number,
            PR_LINKED_WORKITEMS_LIMIT,
        ) {
            Ok(ids) => ids,
            Err(err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": format!("failed to query PR workitem links: {err}") }),
                );
            }
        };
        let brakes = match guard.list_brake_publications_for_pr(
            project_id,
            repository.git_host.as_str(),
            &repository.repository,
            pr_number,
            &workitems,
            PR_REFS_BRAKES_LIMIT,
        ) {
            Ok(rows) => rows,
            Err(err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": format!("failed to query PR brake publications: {err}") }),
                );
            }
        };
        (workitems, brakes)
    };

    let mut candidate_workitems: BTreeSet<String> = pr_linked_workitems.into_iter().collect();
    for rec in &matching_brakes {
        candidate_workitems.insert(rec.workitem_id.clone());
    }

    let primary_repo_slug = primary_repo_entry(project)
        .map(ProjectRepoEntry::canonical_repository)
        .unwrap_or_else(|| repository.repository.clone());
    let default_tracker_repo = project
        .ticket_tracker_repository
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&primary_repo_slug);
    let project_tracker_id = project.effective_ticket_tracker_id();

    let mut linked_tickets_map: BTreeMap<(TicketTrackerId, String), TicketRef> = BTreeMap::new();
    for wi_id in &candidate_workitems {
        if let Ok(WorkItemIdentity::Ticket {
            repository: wi_repo,
            mut ticket,
        }) = WorkItemIdentity::from_workflow_id(wi_id)
        {
            if !wi_repo
                .repository
                .eq_ignore_ascii_case(&repository.repository)
                || wi_repo.git_host != repository.git_host
            {
                continue;
            }
            // Standards P2-3 & Spec P2-4: Apply `project.ticket_tracker_repository` override
            // (or default to the project's primary repository slug, NOT a companion repo) ONLY
            // when the ticket's tracker matches the project's effective ticket tracker!
            let repo_for_url = if ticket.tracker == project_tracker_id {
                default_tracker_repo
            } else {
                &wi_repo.repository
            };
            if ticket.web_url.is_none() {
                ticket.web_url = resolve_ticket_web_url(
                    &state,
                    &effective_trackers,
                    &ticket.tracker,
                    repo_for_url,
                    &ticket.ticket_id,
                );
            }
            linked_tickets_map.insert((ticket.tracker.clone(), ticket.ticket_id.clone()), ticket);
        }
    }

    let brake_publications = matching_brakes
        .iter()
        .map(|rec| map_brake_record_to_v2(&state, &effective_git_hosts, rec))
        .collect();

    json_no_store(
        StatusCode::OK,
        &PrV2ReferenceBundle {
            project_id: project.project_id.clone(),
            repository,
            pull_request,
            linked_tickets: linked_tickets_map.into_values().collect(),
            brake_publications,
        },
    )
}

// ---------------------------------------------------------------------------
// POST /local/v2/onboarding/ci-migration-plan (Local-Mac-UDS-only, Spec P1-2)
// ---------------------------------------------------------------------------

pub async fn handle_onboarding_ci_migration_plan_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingCiMigrationPreviewRequestV2>,
) -> Response {
    if let Err(err) =
        check_operation_authority(caller.authority, ConsoleOperation::RepoOnboardingPreEnrollment)
    {
        return json_no_store(
            StatusCode::FORBIDDEN,
            &ForbiddenErrorResponse {
                error: err.to_string(),
                code: err.error_code().to_string(),
            },
        );
    }

    let git_host_id = match req.git_host.as_deref() {
        Some(raw) => match GitHostId::new(raw) {
            Ok(id) => id,
            Err(err) => {
                return json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": format!("invalid git_host '{raw}': {err}") }),
                );
            }
        },
        None => GitHostId::github(),
    };
    if git_host_id == GitHostId::github()
        && let Err(resp) = ensure_github_com_host_binding(&state, false)
    {
        return resp;
    }

    let (owner, name) = match parse_strict_repo_slug(&req.repo) {
        Ok(pair) => pair,
        Err(msg) => {
            return json_no_store(StatusCode::BAD_REQUEST, &json!({ "error": msg }));
        }
    };
    let sha = req.base_sha.trim();
    if sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "base_sha must be a 40-character hex commit SHA" }),
        );
    }
    let repo_cfg = match RepoConfig::from_toml_str(&req.tsf_toml) {
        Ok(cfg) => cfg,
        Err(err) => {
            return json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!("invalid candidate .tsf.toml: {err}") }),
            );
        }
    };

    let Some(pinned_workspace) = resolve_shared_pinned_onboarding_workspace_for_host(
        None,
        state.state_dir.as_deref(),
        &git_host_id,
        owner,
        name,
        sha,
        true,
    ) else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({
                "error": format!(
                    "no pinned onboarding workspace or bare mirror found for '{}:{owner}/{name}@{sha}'; run onboarding inspect first",
                    git_host_id.as_str()
                )
            }),
        );
    };

    let host_cfg = match load_host_config_no_follow(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let effective_git_hosts = resolve_effective_git_hosts(&state, host_cfg.as_ref());
    let platforms = inspect_runner_platform_summaries_concurrent(&state, host_cfg.as_ref()).await;

    let capacity_groups: BTreeMap<String, CapacityGroupBudget> = host_cfg
        .as_ref()
        .map(|cfg| {
            let macos_groups: BTreeSet<String> = cfg
                .effective_runner_platforms()
                .into_iter()
                .filter(|p| p.adapter == tsf_policy::config::RunnerAdapterKind::TartMacos)
                .map(|p| p.capacity_group)
                .collect();
            cfg.effective_capacity_groups()
                .into_iter()
                .map(|g| {
                    let is_macos_guest = macos_groups.contains(&g.id);
                    (
                        g.id,
                        CapacityGroupBudget {
                            memory_mib: g.memory_mib,
                            max_concurrent_runs: g.max_concurrent_runs,
                            is_macos_guest,
                        },
                    )
                })
                .collect()
        })
        .unwrap_or_else(|| {
            let mut defaults = BTreeMap::new();
            defaults.insert(
                "studio-linux".to_string(),
                CapacityGroupBudget {
                    memory_mib: 49_152,
                    max_concurrent_runs: 6,
                    is_macos_guest: false,
                },
            );
            defaults.insert(
                "studio-linux-vm".to_string(),
                CapacityGroupBudget {
                    memory_mib: 12_288,
                    max_concurrent_runs: 1,
                    is_macos_guest: false,
                },
            );
            defaults.insert(
                "studio-macos".to_string(),
                CapacityGroupBudget {
                    memory_mib: 49_152,
                    max_concurrent_runs: 2,
                    is_macos_guest: true,
                },
            );
            defaults
        });

    let descriptors: Vec<RunnerPlatformDescriptor> = platforms
        .iter()
        .map(|p| RunnerPlatformDescriptor {
            id: p.platform_id.clone(),
            adapter: p.adapter.clone(),
            capacity_group: p.capacity_group.clone(),
            os: p.os.clone(),
            arch: p.arch.clone(),
            isolation: p.isolation,
            capabilities: p.capabilities.clone(),
            platform_revision: p.platform_revision.clone(),
            image_revision: p.image_revision.clone(),
            verified: p.verified,
        })
        .collect();
    let host_context = InspectedHostPlatformContext::new(descriptors, capacity_groups);
    let canonical_repo = format!("{owner}/{name}");
    let mut options = req.ci_plan_options.unwrap_or_default();

    // Spec P1-2 (Spec §2.6 line 192 & §4.2 line 371): Default `[projects.ci] publish_base_checks`
    // to `true` for newly CI-migrated private Projects (not yet enrolled in `projects.toml` AND
    // containing non-empty CI workflows) while preserving already-enrolled Projects' configured
    // `publish_base_checks` value (`false` until opted in).
    if options.publish_base_checks.is_none() {
        let is_registered = match state.state_dir.as_deref() {
            Some(sd) => match lookup_registered_project_fail_closed(sd, &git_host_id, &canonical_repo)
            {
                Ok(opt) => opt.is_some(),
                Err(err) => {
                    return json_no_store(StatusCode::BAD_REQUEST, &json!({ "error": err }));
                }
            },
            None => false,
        };
        if !is_registered
            && pinned_workspace_has_ci_workflows(
                &pinned_workspace,
                Some(sha),
                Some(&repo_cfg.git.base_branch),
            )
        {
            options.publish_base_checks = Some(true);
        }
    }

    let (plan, effective_publish_base_checks, effective_default_branch) =
        match compute_wizard_onboarding_ci_migration_plan_with_context(
            state.state_dir.as_deref(),
            &git_host_id,
            Some(&canonical_repo),
            &pinned_workspace,
            Some(sha),
            &req.tsf_toml,
            &host_context,
            &options,
        ) {
            Ok(res) => res,
            Err(err) => {
                return json_no_store(StatusCode::BAD_REQUEST, &json!({ "error": err }));
            }
        };

    let tsf_toml_sha = sha256_hex(req.tsf_toml.as_bytes());
    let expected_extra_files_sha256 = compute_onboarding_extra_files_sha256(&req.extra_files);

    // Spec P1-1: Reuse the single canonical `verify_onboarding_dry_run_receipt_shared` gate
    // directly so preview `verified_receipt_v2` enforces 100% enrollment-equivalent validation
    // (v1/v2/.slot.gen/.toml.gen bundle, declared checks, full canonical plan, pinned workflow
    // blobs, `publish_base_checks`, `repo_default_branch`, live platform/image revisions, and
    // live `capacity_groups` execution-plan re-resolution).
    let verified_receipt_v2 = state.state_dir.as_deref().and_then(|sd| {
        verify_onboarding_dry_run_receipt_shared(&VerifyOnboardingDryRunReceiptParams {
            state_dir: sd,
            owner,
            repo: name,
            expected_base_sha: sha,
            expected_tsf_toml_sha256: &tsf_toml_sha,
            repo_cfg: &repo_cfg,
            expected_extra_files_sha256: Some(expected_extra_files_sha256.as_str()),
            expected_publish_base_checks: Some(effective_publish_base_checks),
            expected_plan: Some(&plan),
            pinned_workspace_root: Some(&pinned_workspace),
            live_host_platforms: Some(&host_context.platforms),
            live_capacity_groups: Some(&host_context.capacity_groups),
            live_host_probe: None,
            expected_git_host: Some(&git_host_id),
            expected_repo_default_branch: effective_default_branch.as_deref(),
            live_default_branch_probe: None,
        })
        .ok()
        .and_then(|verified| verified.v2_receipt)
    });

    let repository = RepositoryRef {
        web_url: resolve_repo_web_url(&state, &effective_git_hosts, &git_host_id, &canonical_repo),
        git_host: git_host_id,
        repository: canonical_repo,
    };
    let coverage = plan.coverage_entries.clone();
    let advisories = plan.advisories.clone();

    json_no_store(
        StatusCode::OK,
        &OnboardingCiMigrationPreviewV2Response {
            repository,
            plan,
            coverage,
            advisories,
            verified_receipt_v2,
            platforms,
        },
    )
}

// ---------------------------------------------------------------------------
// GET /projects/{project_id}/workitems (provider-generated standalone ticket/PR URLs)
// ---------------------------------------------------------------------------

pub async fn handle_get_project_workitems_v2(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(project_id): AxumPath<String>,
) -> Response {
    let project_id = project_id.trim();
    if let Err(resp) = validate_project_id_segment(project_id) {
        return resp;
    }

    let projects_cfg = match load_projects_config(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let Some(project) = projects_cfg
        .projects
        .iter()
        .find(|p| p.project_id == project_id)
    else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("project '{project_id}' not found") }),
        );
    };
    let Some(primary_entry) = primary_repo_entry(project) else {
        return json_no_store(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("project '{project_id}' has no configured repository") }),
        );
    };

    let host_cfg = match load_host_config_no_follow(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    let effective_git_hosts = resolve_effective_git_hosts(&state, host_cfg.as_ref());
    let effective_trackers = resolve_effective_ticket_trackers(&state, host_cfg.as_ref());
    let primary_repository = project_repo_to_ref(&state, &effective_git_hosts, primary_entry);
    let default_tracker_repo = project
        .ticket_tracker_repository
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&primary_repository.repository);

    let snapshots = {
        let guard = state.ledger.lock().expect("runs-ledger mutex");
        match guard.list_workitem_status_snapshots(Some(project_id), PROJECT_WORKITEMS_LIMIT) {
            Ok(rows) => rows,
            Err(err) => {
                return json_no_store(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": format!("failed to query project workitems: {err}") }),
                );
            }
        }
    };

    let workitems: Vec<WorkItemV2Summary> = snapshots
        .into_iter()
        .map(|wi| {
            let mut repository = primary_repository.clone();
            let mut ticket: Option<TicketRef> = None;
            let mut pull_request: Option<PullRequestRef> = None;

            if let Ok(identity) = WorkItemIdentity::from_workflow_id(&wi.workitem_id) {
                match identity {
                    WorkItemIdentity::Ticket {
                        repository: wi_repo,
                        ticket: mut parsed_ticket,
                    } => {
                        // Standards P2-1: Legacy `workitem/<owner>/<repo>/...` IDs always belong
                        // to `GitHostId::github()` (parsed by `WorkItemIdentity::from_workflow_id`),
                        // NEVER reassigned to a Forgejo primary host!
                        let host_id = wi_repo.git_host;
                        let repo_slug = if wi_repo.repository.trim().is_empty() {
                            primary_repository.repository.clone()
                        } else {
                            wi_repo.repository
                        };
                        repository = RepositoryRef {
                            web_url: resolve_repo_web_url(
                                &state,
                                &effective_git_hosts,
                                &host_id,
                                &repo_slug,
                            ),
                            git_host: host_id,
                            repository: repo_slug,
                        };
                        // Standards P2-3 & Spec P2-4: Apply `project.ticket_tracker_repository`
                        // override (or default to primary repository slug, NOT a companion repo)
                        // ONLY when the ticket's tracker matches the project's effective tracker.
                        let repo_for_url =
                            if parsed_ticket.tracker == project.effective_ticket_tracker_id() {
                                default_tracker_repo
                            } else {
                                &repository.repository
                            };
                        if parsed_ticket.web_url.is_none() {
                            parsed_ticket.web_url = resolve_ticket_web_url(
                                &state,
                                &effective_trackers,
                                &parsed_ticket.tracker,
                                repo_for_url,
                                &parsed_ticket.ticket_id,
                            );
                        }
                        ticket = Some(parsed_ticket);
                    }
                    WorkItemIdentity::PullRequest {
                        pull_request: mut parsed_pr,
                    } => {
                        let host_id = parsed_pr.repository.git_host.clone();
                        let repo_slug = if parsed_pr.repository.repository.trim().is_empty() {
                            primary_repository.repository.clone()
                        } else {
                            parsed_pr.repository.repository.clone()
                        };
                        repository = RepositoryRef {
                            web_url: resolve_repo_web_url(
                                &state,
                                &effective_git_hosts,
                                &host_id,
                                &repo_slug,
                            ),
                            git_host: host_id,
                            repository: repo_slug,
                        };
                        parsed_pr.repository = repository.clone();
                        if parsed_pr.web_url.is_none() {
                            parsed_pr.web_url = resolve_pr_web_url(
                                &state,
                                &effective_git_hosts,
                                &repository.git_host,
                                &repository.repository,
                                &parsed_pr.pull_request_id,
                            );
                        }
                        pull_request = Some(parsed_pr);
                    }
                }
            }

            WorkItemV2Summary {
                workitem_id: wi.workitem_id,
                project_id: wi.project_id,
                repository,
                ticket,
                pull_request,
                status: wi.status,
                latest_run_ulid: wi.latest_run_ulid,
                head_sha: wi.head_sha,
            }
        })
        .collect();

    json_no_store(
        StatusCode::OK,
        &WorkItemsV2Response {
            project_id: project.project_id.clone(),
            workitems,
        },
    )
}

// ---------------------------------------------------------------------------
// POST /local/v2/onboarding/inspect — v2 wrapper defaulting `publish_base_checks = true`
// for newly CI-migrated private Projects (Spec §2.6, §4.2, Spec P1-2) while keeping
// `/local/v1/onboarding/inspect` 100% untouched.
// ---------------------------------------------------------------------------

fn pinned_workspace_has_ci_workflows(
    workspace_root: &Path,
    pinned_commit: Option<&str>,
    base_branch: Option<&str>,
) -> bool {
    let workflows = if let Some(sha) = pinned_commit
        && is_git_repo_or_bare_mirror(workspace_root)
    {
        inspect_ci_workflows_from_git_commit_for_base_branch(workspace_root, sha, base_branch)
    } else {
        inspect_ci_workflows_from_dir_for_base_branch(workspace_root, base_branch)
    };
    workflows.is_ok_and(|list| !list.is_empty())
}

async fn handle_onboarding_inspect_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingInspectRequest>,
) -> Response {
    if let Err(resp) = ensure_github_com_host_binding(&state, false) {
        return resp;
    }
    let pinned_state = state.with_github_com_pinned_clients();
    let state_for_ws = Arc::clone(&pinned_state);
    let resp = onboarding_routes::handle_onboarding_inspect(
        State(pinned_state),
        Extension(caller),
        Json(req),
    )
    .await;
    if resp.status() != StatusCode::OK {
        return resp;
    }
    let Ok(bytes) = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024).await else {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": "failed to read onboarding inspect response body" }),
        );
    };
    let Ok(mut parsed) = serde_json::from_slice::<OnboardingInspectResponse>(&bytes) else {
        return json_no_store(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": "failed to parse onboarding inspect response body" }),
        );
    };
    if !parsed.already_enrolled
        && let Ok((owner, name)) = parse_strict_repo_slug(&parsed.repo)
        && let Some(pinned_ws) = resolve_shared_pinned_onboarding_workspace_for_host(
            None,
            state_for_ws.state_dir.as_deref(),
            &GitHostId::github(),
            owner,
            name,
            &parsed.pinned_sha,
            true,
        )
        && pinned_workspace_has_ci_workflows(
            &pinned_ws,
            Some(&parsed.pinned_sha),
            Some(&parsed.default_branch),
        )
    {
        parsed.draft_project_entry.ci.publish_base_checks = true;
    }
    json_no_store(StatusCode::OK, &parsed)
}

async fn handle_onboarding_dry_run_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(mut req): Json<OnboardingDryRunRequest>,
) -> Response {
    if let Err(resp) = ensure_github_com_host_binding(&state, false) {
        return resp;
    }
    let pinned_state = state.with_github_com_pinned_clients();
    // Spec P2-2: Apply the exact same `publish_base_checks = true` default for newly CI-migrated
    // unregistered private Projects as `/local/v2/onboarding/inspect` and `/ci-migration-plan`,
    // leaving `/local/v1/onboarding/dry-run` 100% untouched!
    let explicitly_set = req
        .ci_plan_options
        .as_ref()
        .and_then(|o| o.publish_base_checks)
        .is_some();
    if !explicitly_set
        && req.project_entry.is_none()
        && let Ok((owner, name)) = parse_strict_repo_slug(&req.repo)
        && let sha = req.base_sha.trim()
        && sha.len() == 40
        && sha.bytes().all(|b| b.is_ascii_hexdigit())
    {
        let canonical_repo = format!("{owner}/{name}");
        let is_registered = pinned_state
            .state_dir
            .as_deref()
            .and_then(|sd| {
                lookup_registered_project_fail_closed(sd, &GitHostId::github(), &canonical_repo).ok()
            })
            .flatten()
            .is_some();
        if !is_registered
            && let Some(pinned_ws) = resolve_shared_pinned_onboarding_workspace_for_host(
                None,
                pinned_state.state_dir.as_deref(),
                &GitHostId::github(),
                owner,
                name,
                sha,
                true,
            )
        {
            let base_branch = RepoConfig::from_toml_str(&req.tsf_toml)
                .ok()
                .map(|c| c.git.base_branch);
            if pinned_workspace_has_ci_workflows(&pinned_ws, Some(sha), base_branch.as_deref()) {
                req.ci_plan_options
                    .get_or_insert_with(Default::default)
                    .publish_base_checks = Some(true);
            }
        }
    }
    onboarding_routes::handle_onboarding_dry_run(State(pinned_state), Extension(caller), Json(req))
        .await
}

// ---------------------------------------------------------------------------
// Provider-qualified guard for legacy GitHub-only PR & ticket action routes under `/api/v2/*`
// (Standards P1-1, P1-2, P1-3: strictly isolated inside Console v2 without touching frozen v1
// `actions.rs`, enforcing uniqueness, `effective_owner_and_name()`, `GitHostId::github()`,
// `TicketTrackerId::github()`, and `effective_ticket_tracker_repository()`!)
// ---------------------------------------------------------------------------

struct ResolvedV2LegacyTarget {
    owner: String,
    repo: String,
    project_id: String,
    git_host: GitHostId,
    ticket_tracker: TicketTrackerId,
    ticket_tracker_repository: Option<String>,
}

fn resolve_v2_legacy_action_target(
    state: &UiConsoleState,
    project_id: Option<&str>,
    owner: Option<&str>,
    repo: Option<&str>,
) -> Result<ResolvedV2LegacyTarget, Response> {
    let projects = load_projects_config(state)?;
    let owner_clean = owner.map(str::trim).filter(|s| !s.is_empty());
    let repo_clean = repo.map(str::trim).filter(|s| !s.is_empty());
    let pid_clean = project_id.map(str::trim).filter(|s| !s.is_empty());

    let to_target = |proj: &ProjectEntry, entry: &ProjectRepoEntry| -> Result<ResolvedV2LegacyTarget, Response> {
        let Some((eo, er)) = entry.effective_owner_and_name() else {
            return Err(json_no_store(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": format!("enrolled repository in project '{}' has invalid owner/name", proj.project_id) }),
            ));
        };
        Ok(ResolvedV2LegacyTarget {
            owner: eo.to_string(),
            repo: er.to_string(),
            project_id: proj.project_id.clone(),
            git_host: entry.effective_git_host_id(),
            ticket_tracker: proj.effective_ticket_tracker_id(),
            ticket_tracker_repository: proj.effective_ticket_tracker_repository(),
        })
    };

    if let Some(pid) = pid_clean {
        let Some(proj) = projects.projects.iter().find(|p| p.project_id == pid) else {
            return Err(json_no_store(
                StatusCode::NOT_FOUND,
                &json!({ "error": format!("project '{pid}' not found in projects.toml") }),
            ));
        };
        if !proj.enabled {
            return Err(json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!("project '{pid}' is disabled in projects.toml"),
                    "code": "project_disabled"
                }),
            ));
        }
        let matches: Vec<&ProjectRepoEntry> = match (owner_clean, repo_clean) {
            (Some(o), Some(r)) => proj
                .repos
                .iter()
                .filter(|entry| {
                    entry
                        .effective_owner_and_name()
                        .is_some_and(|(eo, er)| eo.eq_ignore_ascii_case(o) && er.eq_ignore_ascii_case(r))
                })
                .collect(),
            (None, Some(target_repo)) => proj
                .repos
                .iter()
                .filter(|entry| {
                    entry
                        .effective_owner_and_name()
                        .is_some_and(|(_, name)| name.eq_ignore_ascii_case(target_repo))
                        || entry.full_name().eq_ignore_ascii_case(target_repo)
                })
                .collect(),
            _ => primary_repo_entry(proj).into_iter().collect(),
        };
        if matches.len() > 1 {
            return Err(json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!(
                        "repository selector in project '{pid}' matched {} repositories; refusing ambiguous legacy GitHub-only PR/action route",
                        matches.len()
                    ),
                    "code": "ambiguous_repository_git_host"
                }),
            ));
        }
        let Some(entry) = matches.into_iter().next() else {
            return Err(json_no_store(
                StatusCode::NOT_FOUND,
                &json!({ "error": format!("matching repository not found in project '{pid}'") }),
            ));
        };
        return to_target(proj, entry);
    }

    if let (Some(o), Some(r)) = (owner_clean, repo_clean) {
        let mut matches: Vec<(&ProjectEntry, &ProjectRepoEntry)> = Vec::new();
        let mut matched_hosts: BTreeSet<GitHostId> = BTreeSet::new();
        for proj in &projects.projects {
            for entry in &proj.repos {
                if let Some((eo, er)) = entry.effective_owner_and_name()
                    && eo.eq_ignore_ascii_case(o)
                    && er.eq_ignore_ascii_case(r)
                {
                    matched_hosts.insert(entry.effective_git_host_id());
                    matches.push((proj, entry));
                }
            }
        }
        if matched_hosts.len() > 1 || matches.len() > 1 {
            return Err(json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!(
                        "repository '{o}/{r}' matched {} enrolled entries across Git hosts ({:?}); refusing ambiguous legacy GitHub-only PR/action route",
                        matches.len(),
                        matched_hosts.iter().map(GitHostId::as_str).collect::<Vec<_>>()
                    ),
                    "code": "ambiguous_repository_git_host"
                }),
            ));
        }
        let Some((proj, entry)) = matches.into_iter().next() else {
            return Err(json_no_store(
                StatusCode::NOT_FOUND,
                &json!({ "error": format!("repository '{o}/{r}' is not enrolled in projects.toml") }),
            ));
        };
        if !proj.enabled {
            return Err(json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!(
                        "project '{}' owning repository '{o}/{r}' is disabled in projects.toml",
                        proj.project_id
                    ),
                    "code": "project_disabled"
                }),
            ));
        }
        return to_target(proj, entry);
    }

    Err(json_no_store(
        StatusCode::BAD_REQUEST,
        &json!({ "error": "either project_id or explicit (owner, repo) must be provided" }),
    ))
}

fn is_standard_github_com_endpoint(base_url: Option<&str>) -> bool {
    let Some(raw) = base_url else {
        return true;
    };
    let trimmed = raw.trim();
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    parsed.scheme() == "https"
        && parsed
            .host_str()
            .is_some_and(|h| h.eq_ignore_ascii_case("github.com"))
        && parsed.port().is_none()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && (parsed.path().is_empty() || parsed.path() == "/")
        && parsed.query().is_none()
        && parsed.fragment().is_none()
}

/// Validate that the host has an effective `github` binding resolving strictly to standard
/// `https://github.com` (failing closed on Forgejo-only `host.toml` with zero GitHub binding AND
/// on custom GitHub Enterprise / non-`github.com` endpoints) before dispatching any legacy GitHub
/// CLI / operator / ruleset / config-PR call under Console API v2.
pub(crate) fn ensure_github_com_host_binding_locked(
    state: &UiConsoleState,
    require_github_ticket_tracker: bool,
    _host_lock: &tsf_adapters::host_checks::HostConfigFlockGuard,
) -> Result<(), Response> {
    ensure_github_com_host_binding(state, require_github_ticket_tracker)
}

fn ensure_github_com_host_binding(
    state: &UiConsoleState,
    require_github_ticket_tracker: bool,
) -> Result<(), Response> {
    let host_cfg = load_host_config_no_follow(state)?;
    let effective_git_hosts = resolve_effective_git_hosts(state, host_cfg.as_ref());
    let mut has_github_git_host_binding = false;
    if let Some(adapter) = state.git_hosts.get(&GitHostId::github()) {
        has_github_git_host_binding = true;
        let desc = adapter.descriptor();
        if desc.adapter != "github"
            || !is_standard_github_com_endpoint(desc.web_base_url.as_deref())
        {
            return Err(json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!(
                        "git_host 'github' is bound to custom endpoint {:?} (adapter '{}') which is not supported on legacy default github.com action routes",
                        desc.web_base_url,
                        desc.adapter
                    ),
                    "code": "custom_git_host_endpoint_not_supported_on_legacy_action_route"
                }),
            ));
        }
    }
    if let Some(cfg) = effective_git_hosts.get(&GitHostId::github()) {
        has_github_git_host_binding = true;
        if cfg.adapter != GitHostAdapterKind::Github
            || !is_standard_github_com_endpoint(cfg.base_url.as_deref())
        {
            return Err(json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!(
                        "git_host 'github' has custom endpoint {:?} which is not supported on legacy default github.com action routes",
                        cfg.base_url
                    ),
                    "code": "custom_git_host_endpoint_not_supported_on_legacy_action_route"
                }),
            ));
        }
    }
    if !has_github_git_host_binding {
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": "git_host 'github' is not configured on this host; refusing legacy GitHub-only PR/action route",
                "code": "git_host_not_configured_for_legacy_action_route"
            }),
        ));
    }

    if require_github_ticket_tracker {
        let effective_trackers = resolve_effective_ticket_trackers(state, host_cfg.as_ref());
        let mut has_github_tracker_binding = false;
        if let Some(adapter) = state.ticket_trackers.get(&TicketTrackerId::github()) {
            has_github_tracker_binding = true;
            let desc = adapter.descriptor();
            if desc.adapter != "github"
                || !is_standard_github_com_endpoint(desc.web_base_url.as_deref())
            {
                return Err(json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({
                        "error": format!(
                            "ticket_tracker 'github' is bound to custom endpoint {:?} (adapter '{}') which is not supported on legacy default github.com action routes",
                            desc.web_base_url,
                            desc.adapter
                        ),
                        "code": "custom_git_host_endpoint_not_supported_on_legacy_action_route"
                    }),
                ));
            }
        }
        if let Some(cfg) = effective_trackers.get(&TicketTrackerId::github()) {
            has_github_tracker_binding = true;
            if cfg.adapter != TicketTrackerAdapterKind::Github
                || !is_standard_github_com_endpoint(cfg.base_url.as_deref())
            {
                return Err(json_no_store(
                    StatusCode::BAD_REQUEST,
                    &json!({
                        "error": format!(
                            "ticket_tracker 'github' has custom endpoint {:?} which is not supported on legacy default github.com action routes",
                            cfg.base_url
                        ),
                        "code": "custom_git_host_endpoint_not_supported_on_legacy_action_route"
                    }),
                ));
            }
        }
        if !has_github_tracker_binding {
            return Err(json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": "ticket_tracker 'github' is not configured on this host; refusing legacy GitHub-only ticket action route",
                    "code": "ticket_tracker_not_configured_for_legacy_action_route"
                }),
            ));
        }
    }
    Ok(())
}

fn ensure_github_target_for_legacy_v2_route(
    state: &UiConsoleState,
    project_id: Option<&str>,
    owner: Option<&str>,
    repo: Option<&str>,
    require_github_ticket_tracker: bool,
) -> Result<ResolvedV2LegacyTarget, Response> {
    let resolved = resolve_v2_legacy_action_target(state, project_id, owner, repo)?;
    if resolved.git_host != GitHostId::github() {
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "repository '{}/{}' in project '{}' uses non-GitHub git_host '{}' which is not supported on legacy GitHub-only PR/action routes",
                    resolved.owner,
                    resolved.repo,
                    resolved.project_id,
                    resolved.git_host.as_str()
                ),
                "code": "git_host_not_supported_on_legacy_pr_route"
            }),
        ));
    }

    ensure_github_com_host_binding(state, false)?;

    // Because legacy `actions.rs` / `ops_routes.rs` resolve `(owner, repo)` globally across
    // enabled projects, refuse to forward if another enabled project also enrolls the exact
    // same `(owner, repo)` slug so dispatch can never cross-attribute to a different project/host.
    let projects = load_projects_config(state)?;
    let cross_project_matches: Vec<&ProjectEntry> = projects
        .projects
        .iter()
        .filter(|p| p.enabled)
        .filter(|p| {
            p.repos.iter().any(|r| {
                r.effective_owner_and_name().is_some_and(|(o, n)| {
                    o.eq_ignore_ascii_case(&resolved.owner)
                        && n.eq_ignore_ascii_case(&resolved.repo)
                })
            })
        })
        .collect();
    if cross_project_matches.len() > 1 {
        return Err(json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": format!(
                    "repository '{}/{}' is enrolled in multiple enabled projects ({:?}); refusing ambiguous legacy GitHub-only PR/action route",
                    resolved.owner,
                    resolved.repo,
                    cross_project_matches.iter().map(|p| p.project_id.as_str()).collect::<Vec<_>>()
                ),
                "code": "ambiguous_repository_git_host"
            }),
        ));
    }
    if require_github_ticket_tracker {
        if resolved.ticket_tracker != TicketTrackerId::github() {
            return Err(json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!(
                        "project '{}' uses non-GitHub ticket_tracker '{}' which is not supported on legacy GitHub-only ticket action routes",
                        resolved.project_id,
                        resolved.ticket_tracker.as_str()
                    ),
                    "code": "ticket_tracker_not_supported_on_legacy_action_route"
                }),
            ));
        }
        ensure_github_com_host_binding(state, true)?;
        let resolved_slug = format!("{}/{}", resolved.owner, resolved.repo);
        if let Some(tracker_repo) = resolved.ticket_tracker_repository.as_deref()
            && !tracker_repo.eq_ignore_ascii_case(&resolved_slug)
        {
            return Err(json_no_store(
                StatusCode::BAD_REQUEST,
                &json!({
                    "error": format!(
                        "project '{}' routes tickets to separate ticket_tracker_repository '{}' (differs from working repo '{}'); refusing legacy GitHub-only ticket action route",
                        resolved.project_id,
                        tracker_repo,
                        resolved_slug
                    ),
                    "code": "separate_ticket_tracker_repository_not_supported_on_legacy_action_route"
                }),
            ));
        }
    }
    Ok(resolved)
}

async fn handle_get_pr_detail_v2(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath((owner, repo, number)): AxumPath<(String, String, u64)>,
) -> Response {
    let resolved = match ensure_github_target_for_legacy_v2_route(
        &state,
        None,
        Some(&owner),
        Some(&repo),
        false,
    ) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    ops_routes::handle_get_pr_detail(
        State(state),
        AxumPath((resolved.owner, resolved.repo, number)),
    )
    .await
}

async fn handle_get_pr_artifact_v2(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath((owner, repo, number, filename)): AxumPath<(String, String, u64, String)>,
) -> Response {
    let resolved = match ensure_github_target_for_legacy_v2_route(
        &state,
        None,
        Some(&owner),
        Some(&repo),
        false,
    ) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    ops_routes::handle_get_pr_artifact(
        State(state),
        AxumPath((resolved.owner, resolved.repo, number, filename)),
    )
    .await
}

fn require_github_com_gh_operator(
    state: &UiConsoleState,
) -> Result<Arc<dyn tsf_adapters::gh_operator::OperatorGitHubClient>, Response> {
    let gh = state.gh_operator.clone().ok_or_else(|| {
        json_no_store(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({
                "error": "host gh operator client not configured on :7334 console",
                "code": "gh_operator_unavailable",
            }),
        )
    })?;
    // Standards P1-1 (Round 11): Pin `GhCliOperatorClient` strictly to `github.com`
    // (`--hostname github.com` + `GH_HOST=github.com`) so ambient `GH_HOST` cannot redirect v2
    // operator identity checks, reads, or mutations away from validated `github.com`.
    Ok(gh.pinned_to_hostname("github.com").unwrap_or(gh))
}

async fn handle_submit_pr_review_v2(
    State(state): State<Arc<UiConsoleState>>,
    Json(req): Json<PrReviewActionRequest>,
) -> Response {
    let resolved = match ensure_github_target_for_legacy_v2_route(
        &state,
        req.project_id.as_deref(),
        req.owner.as_deref(),
        req.repo.as_deref(),
        false,
    ) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let gh = match require_github_com_gh_operator(&state) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    actions::execute_submit_pr_review_with_resolved_target(
        state,
        gh,
        resolved.owner,
        resolved.repo,
        req,
    )
    .await
}

async fn handle_merge_pr_v2(
    State(state): State<Arc<UiConsoleState>>,
    Json(req): Json<PrMergeActionRequest>,
) -> Response {
    let resolved = match ensure_github_target_for_legacy_v2_route(
        &state,
        req.project_id.as_deref(),
        req.owner.as_deref(),
        req.repo.as_deref(),
        false,
    ) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let gh = match require_github_com_gh_operator(&state) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    actions::execute_merge_pr_with_resolved_target(state, gh, resolved.owner, resolved.repo, req)
        .await
}

async fn handle_answer_clarification_v2(
    State(state): State<Arc<UiConsoleState>>,
    Json(req): Json<ClarificationReplyRequest>,
) -> Response {
    let resolved = match ensure_github_target_for_legacy_v2_route(
        &state,
        req.project_id.as_deref(),
        req.owner.as_deref(),
        req.repo.as_deref(),
        true,
    ) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let gh = match require_github_com_gh_operator(&state) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    actions::execute_answer_clarification_with_resolved_target(
        state,
        gh,
        resolved.owner,
        resolved.repo,
        req,
    )
    .await
}

async fn handle_promote_intake_v2(
    State(state): State<Arc<UiConsoleState>>,
    Json(req): Json<PromoteIntakeRequest>,
) -> Response {
    let resolved = match ensure_github_target_for_legacy_v2_route(
        &state,
        req.project_id.as_deref(),
        req.owner.as_deref(),
        req.repo.as_deref(),
        true,
    ) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let gh = match require_github_com_gh_operator(&state) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    actions::execute_promote_intake_with_resolved_target(
        state,
        gh,
        resolved.owner,
        resolved.repo,
        req,
    )
    .await
}

async fn handle_post_slash_command_v2(
    State(state): State<Arc<UiConsoleState>>,
    Json(req): Json<SlashCommandActionRequest>,
) -> Response {
    // Standards P2-2: Only require GitHub ticket tracker when targeting a ticket (`!req.is_pr`);
    // PR slash commands (`req.is_pr == true`) target the Git host PR directly so hybrid
    // GitHub-repo + Forgejo-tickets projects can still post PR slash commands!
    let resolved = match ensure_github_target_for_legacy_v2_route(
        &state,
        req.project_id.as_deref(),
        req.owner.as_deref(),
        req.repo.as_deref(),
        !req.is_pr,
    ) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let gh = match require_github_com_gh_operator(&state) {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    actions::execute_post_slash_command_with_resolved_target(
        state,
        gh,
        resolved.owner,
        resolved.repo,
        req,
    )
    .await
}

async fn handle_start_inception_v2(
    State(state): State<Arc<UiConsoleState>>,
    caller: Option<Extension<AuthenticatedCaller>>,
    Json(req): Json<NewProjectComposerRequest>,
) -> Response {
    // Round 14 P1-3: Inception creates the Wayfinder issue via GitHub AND registers the default
    // tracker, so validate BOTH Git host AND Ticket tracker bindings!
    if let Err(resp) = ensure_github_com_host_binding(&state, true) {
        return resp;
    }
    let gh = state
        .gh_operator
        .as_ref()
        .map(|g| g.pinned_to_hostname("github.com").unwrap_or_else(|| Arc::clone(g)));
    actions::execute_start_inception_with_gh(state, caller, req, gh).await
}

async fn handle_pick_inception_slug_v2(
    State(state): State<Arc<UiConsoleState>>,
    caller: Option<Extension<AuthenticatedCaller>>,
    Json(req): Json<PickInceptionSlugActionRequest>,
) -> Response {
    if let Err(resp) = ensure_github_com_host_binding(&state, true) {
        return resp;
    }
    let gh = state
        .gh_operator
        .as_ref()
        .map(|g| g.pinned_to_hostname("github.com").unwrap_or_else(|| Arc::clone(g)));
    actions::execute_pick_inception_slug_with_gh(state, caller, req, gh).await
}

async fn handle_demote_project_autonomy_v2(
    State(state): State<Arc<UiConsoleState>>,
    AxumPath(project_id): AxumPath<String>,
    body: Bytes,
) -> Response {
    let pinned_state = state.with_github_com_pinned_clients();
    ops_routes::handle_demote_project_autonomy_v2_provider_aware(pinned_state, project_id, body)
        .await
}

async fn handle_create_feature_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    Json(req): Json<CreateFeatureRequestBody>,
) -> Response {
    let project_id = req.project_id.trim();
    if !project_id.is_empty()
        && let Err(resp) = ensure_github_target_for_legacy_v2_route(
            &state,
            Some(project_id),
            None,
            None,
            true,
        )
    {
        return resp;
    }
    let pinned_state = state.with_github_com_pinned_clients();
    console_routes::execute_create_feature_with_options(pinned_state, caller, headers, req, true)
        .await
}

async fn handle_onboarding_validate_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingValidateRequest>,
) -> Response {
    // Preserve CLI-only autonomous_squash graduation rejection (403) before host-binding check.
    if let Some(raw_entry) = req
        .project_entry_toml
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Ok(entry) = toml::from_str::<ProjectEntry>(raw_entry)
        && entry.autonomy_mode == tsf_policy::config::AutonomyMode::AutonomousSquash
    {
        return json_no_store(
            StatusCode::FORBIDDEN,
            &ForbiddenErrorResponse {
                error: "graduation into autonomous_squash is strictly CLI-only (tsf ctl project set-autonomy)".to_string(),
                code: ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY.to_string(),
            },
        );
    }
    if let Err(resp) = ensure_github_com_host_binding(&state, false) {
        return resp;
    }
    let pinned_state = state.with_github_com_pinned_clients();
    console_routes::handle_onboarding_validate(State(pinned_state), Extension(caller), Json(req))
        .await
}

async fn handle_onboarding_open_config_pr_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingOpenConfigPrRequest>,
) -> Response {
    if let Err(resp) = ensure_github_com_host_binding(&state, false) {
        return resp;
    }
    let pinned_state = state.with_github_com_pinned_clients();
    onboarding_routes::handle_onboarding_open_config_pr(
        State(pinned_state),
        Extension(caller),
        Json(req),
    )
    .await
}

async fn handle_onboarding_pr_status_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingPrStatusRequest>,
) -> Response {
    if let Err(resp) = ensure_github_com_host_binding(&state, false) {
        return resp;
    }
    let pinned_state = state.with_github_com_pinned_clients();
    onboarding_routes::handle_onboarding_pr_status(
        State(pinned_state),
        Extension(caller),
        Json(req),
    )
    .await
}

async fn handle_onboarding_enroll_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    Json(req): Json<OnboardingEnrollRequest>,
) -> Response {
    // Preserve CLI-only autonomous_squash graduation rejection (403) before host-binding check.
    if req.project_entry.autonomy_mode == tsf_policy::config::AutonomyMode::AutonomousSquash {
        return json_no_store(
            StatusCode::FORBIDDEN,
            &ForbiddenErrorResponse {
                error: "graduation into autonomous_squash is strictly CLI-only (tsf ctl project set-autonomy)".to_string(),
                code: ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY.to_string(),
            },
        );
    }
    if let Err(resp) = ensure_github_com_host_binding(&state, false) {
        return resp;
    }
    let host_cfg = match load_host_config_no_follow(&state) {
        Ok(cfg) => cfg,
        Err(resp) => return resp,
    };
    if let Err(err) = validate_project_repos_github_com_configured(&req.project_entry, host_cfg.as_ref()) {
        return json_no_store(
            StatusCode::BAD_REQUEST,
            &json!({
                "error": err,
                "code": "custom_git_host_endpoint_not_supported_on_legacy_action_route"
            }),
        );
    }
    let pinned_state = state.with_github_com_pinned_clients();
    onboarding_routes::handle_onboarding_enroll(State(pinned_state), Extension(caller), Json(req))
        .await
}

async fn handle_authorize_inception_enroll_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    AxumPath(inception_id): AxumPath<String>,
    body: Option<Json<AuthorizeInceptionEnrollRequest>>,
) -> Response {
    if let Err(resp) = ensure_github_com_host_binding(&state, true) {
        return resp;
    }
    let pinned_state = state.with_github_com_pinned_clients();
    console_routes::handle_authorize_inception_enroll(
        State(pinned_state),
        Extension(caller),
        AxumPath(inception_id),
        body,
    )
    .await
}

fn approval_requires_github_com_binding(state: &UiConsoleState, approval_id: &str) -> bool {
    let Ok(Some(rec)) = state
        .ledger
        .lock()
        .expect("runs-ledger mutex")
        .get_approval(approval_id)
    else {
        return false;
    };
    matches!(
        rec.manifest.operation.as_str(),
        "onboarding.open_config_pr"
            | "projects.open_config_pr"
            | "config.open_pr"
            | "pipeline.open_pr"
            | "onboarding.enroll"
            | "projects.enroll"
            | "onboarding.open_ci_migration_pr"
            | "onboarding.reconcile_required_checks"
    )
}

async fn handle_resolve_onboarding_approval_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    AxumPath(approval_id): AxumPath<String>,
    Json(req): Json<ApprovalDecisionRequest>,
) -> Response {
    if approval_requires_github_com_binding(&state, &approval_id)
        && let Err(resp) = ensure_github_com_host_binding(&state, false)
    {
        return resp;
    }
    let pinned_state = state.with_github_com_pinned_clients();
    onboarding_routes::handle_resolve_onboarding_approval(
        State(pinned_state),
        Extension(caller),
        headers,
        AxumPath(approval_id),
        Json(req),
    )
    .await
}

async fn handle_resolve_approval_v2(
    State(state): State<Arc<UiConsoleState>>,
    Extension(caller): Extension<AuthenticatedCaller>,
    headers: HeaderMap,
    AxumPath((session_id, approval_id)): AxumPath<(String, String)>,
    Json(req): Json<ApprovalDecisionRequest>,
) -> Response {
    if approval_requires_github_com_binding(&state, &approval_id)
        && let Err(resp) = ensure_github_com_host_binding(&state, false)
    {
        return resp;
    }
    let pinned_state = state.with_github_com_pinned_clients();
    console_routes::handle_resolve_approval(
        State(pinned_state),
        Extension(caller),
        headers,
        AxumPath((session_id, approval_id)),
        Json(req),
    )
    .await
}

// ---------------------------------------------------------------------------
// Shared v2 read routes & side-by-side `/api/v2/*` and `/local/v2/*` routers
// ---------------------------------------------------------------------------

/// Single canonical builder for all Console API v2 routes shared identically across BOTH
/// `/api/v2/*` (remote TLS `:7334`) and `/local/v2/*` (`console-local.sock`) (Standards P2-2, P2-5).
fn build_v2_common_routes() -> Router<Arc<UiConsoleState>> {
    Router::new()
        // Console API v2 native read models
        .route("/meta", get(handle_get_meta_v2))
        .route("/platforms", get(handle_get_platforms_v2))
        .route("/projects", get(handle_list_projects_v2))
        .route(
            "/projects/{project_id}/ci-coverage",
            get(handle_get_project_ci_coverage_v2),
        )
        .route(
            "/projects/{project_id}/brakes",
            get(handle_get_project_brakes_v2),
        )
        .route(
            "/projects/{project_id}/workitems",
            get(handle_get_project_workitems_v2),
        )
        .route(
            "/projects/{project_id}/prs/{pr_number}/refs",
            get(handle_get_pr_refs_v2),
        )
        // Shared v1-compatible board, ops, feature, skill, device-list, project, and session routes
        .route("/snapshot", get(routes::handle_get_snapshot))
        .route("/events", get(routes::handle_poll_events))
        .route("/channel", get(routes::handle_get_channel_events))
        .route("/thread", get(routes::handle_get_thread_events))
        .route("/blackboard", get(routes::handle_get_blackboard))
        .route(
            "/inbox",
            get(actions::handle_get_inbox).post(actions::handle_triage_inbox),
        )
        .route(
            "/actions/inception/pick",
            post(handle_pick_inception_slug_v2),
        )
        .route(
            "/projects/{project_id}",
            get(ops_routes::handle_get_project),
        )
        .route(
            "/projects/{project_id}/settings",
            patch(console_routes::handle_patch_project_settings),
        )
        .route(
            "/projects/{project_id}/publish-public",
            post(console_routes::handle_publish_public),
        )
        .route(
            "/schedules/reconcile",
            post(console_routes::handle_reconcile_schedules),
        )
        .route("/doctor", get(console_routes::handle_get_doctor))
        .route("/doctor/run", post(console_routes::handle_get_doctor))
        .route("/ops/status", get(console_routes::handle_get_ops_status))
        .route("/clis", get(console_routes::handle_get_clis))
        .route(
            "/clis/{harness}/probe",
            post(console_routes::handle_probe_cli),
        )
        .route("/watches", get(console_routes::handle_get_watches))
        .route("/releases", get(console_routes::handle_get_releases))
        .route(
            "/releases/{project_id}/stage",
            post(console_routes::handle_stage_release),
        )
        .route(
            "/releases/{project_id}/{version}/restage",
            post(console_routes::handle_restage_release),
        )
        .route(
            "/features",
            get(console_routes::handle_list_features).post(handle_create_feature_v2),
        )
        .route("/features/{id}", get(console_routes::handle_get_feature))
        .route(
            "/features/{id}/approve-stage",
            post(console_routes::handle_approve_feature_stage),
        )
        .route(
            "/features/{id}/approve-plan",
            post(console_routes::handle_approve_feature_plan),
        )
        .route(
            "/features/{id}/checkpoint/approve",
            post(console_routes::handle_approve_feature_plan),
        )
        .route(
            "/features/{id}/checkpoint/request-changes",
            post(console_routes::handle_request_feature_plan_changes),
        )
        .route(
            "/features/{id}/request-changes",
            post(console_routes::handle_request_feature_plan_changes),
        )
        .route(
            "/features/{id}/blockers/{blocker_id}/resolve",
            post(console_routes::handle_resolve_feature_blocker),
        )
        .route("/skills", get(console_routes::handle_get_skills))
        .route("/skills/{name}", get(console_routes::handle_get_skill_detail))
        .route("/devices", get(console_routes::handle_list_devices))
        .route(
            "/sessions",
            get(console_routes::handle_list_sessions).post(console_routes::handle_create_session),
        )
        .route("/sessions/{id}", get(console_routes::handle_get_session))
        .route(
            "/sessions/{id}/stream",
            get(console_routes::handle_stream_session_events),
        )
        .route(
            "/sessions/{id}/events",
            get(console_routes::handle_get_session_events),
        )
        .route(
            "/sessions/{id}/attach",
            post(console_routes::handle_attach_session),
        )
        .route(
            "/sessions/{id}/detach",
            post(console_routes::handle_detach_session),
        )
        .route(
            "/sessions/{id}/turns",
            post(console_routes::handle_submit_turn),
        )
        .route(
            "/sessions/{id}/interrupt",
            post(console_routes::handle_interrupt_session),
        )
        .route(
            "/sessions/{id}/approvals/{approval_id}",
            post(handle_resolve_approval_v2),
        )
        .route(
            "/sessions/{id}/close",
            post(console_routes::handle_close_session),
        )
}

/// Build the local-only privileged onboarding, bootstrap, device-mutation, and inception
/// authorization routes. Mounted directly under `/local/v2/*` (protected by `LOCAL_PEERCRED` +
/// `X-TSF-Local-Capability`) and wrapped in `reject_remote_local_uds_only` (`403 local_uds_required`)
/// under `/api/v2/*`.
fn build_v2_local_privileged_routes() -> Router<Arc<UiConsoleState>> {
    Router::new()
        .route("/onboarding/inspect", post(handle_onboarding_inspect_v2))
        .route("/onboarding/validate", post(handle_onboarding_validate_v2))
        .route(
            "/onboarding/ci-migration-plan",
            post(handle_onboarding_ci_migration_plan_v2),
        )
        .route("/onboarding/dry-run", post(handle_onboarding_dry_run_v2))
        .route(
            "/onboarding/open-config-pr",
            post(handle_onboarding_open_config_pr_v2),
        )
        .route(
            "/onboarding/pr-status",
            post(handle_onboarding_pr_status_v2),
        )
        .route(
            "/onboarding/enroll",
            post(handle_onboarding_enroll_v2),
        )
        .route(
            "/onboarding/reconcile-required-checks",
            post(crate::ui::ci_migration_ops::handle_onboarding_reconcile_required_checks_v2),
        )
        .route(
            "/onboarding/open-ci-migration-pr",
            post(crate::ui::ci_migration_ops::handle_onboarding_open_ci_migration_pr_v2),
        )
        .route(
            "/onboarding/approvals/{approval_id}",
            post(handle_resolve_onboarding_approval_v2),
        )
        .route(
            "/devices/pair-challenge",
            post(console_routes::handle_create_pair_challenge),
        )
        .route(
            "/devices/{id}/revoke",
            post(console_routes::handle_revoke_device),
        )
        .route(
            "/bootstrap/status",
            get(bootstrap_ops::handle_bootstrap_status),
        )
        .route(
            "/bootstrap/probe",
            post(bootstrap_ops::handle_bootstrap_probe),
        )
        .route(
            "/bootstrap/steps/skip",
            post(bootstrap_ops::handle_bootstrap_step_skip),
        )
        .route(
            "/bootstrap/proposals",
            post(bootstrap_ops::handle_create_bootstrap_proposal),
        )
        .route(
            "/bootstrap/approvals/{approval_id}",
            post(bootstrap_ops::handle_resolve_bootstrap_approval),
        )
        .route(
            "/bootstrap/pair-local",
            post(console_routes::handle_pair_local),
        )
        .route(
            "/inception/{id}/authorize-enroll",
            post(handle_authorize_inception_enroll_v2),
        )
}

/// Build the `/api/v2/*` router mounted side-by-side with `/api/v1/*` on `:7334` TLS.
///
/// Enforces identical per-device authentication (`enforce_console_api_auth`) and fails closed
/// (`403 local_uds_required`) on every Local-Mac-UDS-only onboarding, bootstrap, and device
/// management route.
pub fn build_console_v2_api_router(state: Arc<UiConsoleState>) -> Router {
    let pairing_exchange_routes = Router::new()
        .route("/devices/pair", post(console_routes::handle_pair_exchange))
        .route(
            "/devices/pair/exchange",
            post(console_routes::handle_pair_exchange),
        )
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::enforce_console_headers_only,
        ))
        .with_state(Arc::clone(&state));

    let remote_local_only_rejected =
        build_v2_local_privileged_routes().layer(middleware::from_fn(reject_remote_local_uds_only));

    let authed_v2 = build_v2_common_routes()
        .route("/actions/clarification", post(handle_answer_clarification_v2))
        .route("/actions/promote-intake", post(handle_promote_intake_v2))
        .route("/actions/slash-command", post(handle_post_slash_command_v2))
        .route("/actions/pr/review", post(handle_submit_pr_review_v2))
        .route("/actions/pr/merge", post(handle_merge_pr_v2))
        .route(
            "/actions/inception/new",
            post(handle_start_inception_v2),
        )
        .route("/runs", get(ops_routes::handle_list_runs))
        .route("/runs/{ulid}", get(ops_routes::handle_get_run))
        .route("/runs/{ulid}/log", get(ops_routes::handle_get_run_log))
        .route(
            "/runs/{ulid}/transcript",
            get(ops_routes::handle_get_run_transcript),
        )
        .route("/prs/{owner}/{repo}/{number}", get(handle_get_pr_detail_v2))
        .route(
            "/artifacts/run/{ulid}/{filename}",
            get(ops_routes::handle_get_run_artifact),
        )
        .route(
            "/artifacts/repo/{owner}/{repo}/pr/{number}/{filename}",
            get(handle_get_pr_artifact_v2),
        )
        .route(
            "/projects/{project_id}/pause",
            post(ops_routes::handle_pause_project),
        )
        .route(
            "/projects/{project_id}/resume",
            post(ops_routes::handle_resume_project),
        )
        .route(
            "/projects/{project_id}/demote-autonomy",
            post(handle_demote_project_autonomy_v2),
        )
        .route("/schedules", get(ops_routes::handle_list_schedules))
        .route(
            "/schedules/{project_id}/{name}/trigger",
            post(ops_routes::handle_trigger_schedule),
        )
        .route(
            "/schedules/{project_id}/{name}/pause",
            post(ops_routes::handle_pause_schedule),
        )
        .route(
            "/schedules/{project_id}/{name}/resume",
            post(ops_routes::handle_resume_schedule),
        )
        .route(
            "/schedules/{project_id}/{name}/reassess",
            post(ops_routes::handle_reassess_schedule),
        )
        .route(
            "/schedules/{project_id}/{name}/retry",
            post(ops_routes::handle_retry_schedule),
        )
        .merge(remote_local_only_rejected)
        .method_not_allowed_fallback(v2_not_found)
        .fallback(v2_not_found)
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            auth::enforce_console_api_auth,
        ))
        .with_state(state);

    pairing_exchange_routes.merge(authed_v2)
}

/// Build the `/local/v2/*` router mounted side-by-side with `/local/v1/*` on `console-local.sock`.
///
/// Protected by `LOCAL_PEERCRED` + `X-TSF-Local-Capability` (`CallerAuthority::LocalMacUds`),
/// providing full v2 read models plus all Local-Mac-UDS privileged onboarding, bootstrap, device,
/// session, feature, and operational endpoints.
pub fn build_local_v2_router(
    state: Arc<UiConsoleState>,
    expected_capability: Arc<Zeroizing<String>>,
) -> Router {
    build_v2_common_routes()
        .merge(build_v2_local_privileged_routes())
        .method_not_allowed_fallback(v2_not_found)
        .fallback(v2_not_found)
        .layer(middleware::from_fn_with_state(
            expected_capability,
            enforce_local_uds_capability,
        ))
        .with_state(state)
}
