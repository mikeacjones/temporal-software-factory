//! Live `FetchDecomposeContext`, retryable `PublishDecomposeEffects`, and `/tsf approve-plan`
//! `ApproveDecomposePlan` executors on the `orchestrator` Task Queue (`#49`, Spec §2.1 #9,
//! §2.2 #4, §2.3, ADR-0012, ADR-0013).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::gh_operator::GhCliOperatorClient;
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::github::{GitHubError, HumanSurface, OpsFaultReport};
use tsf_adapters::github_subissues::SubIssueSummary;
use tsf_adapters::host_checks::{
    CheckStatus, DEFAULT_SOFTNET_PATH, DEFAULT_SSD_FLOOR_GIB, DEFAULT_TART_BIN, HostCheckResult,
    check_agy_credentials, check_codex_credentials, check_codex_quota_live, check_free_ssd_floor,
    check_keychain_read, check_softnet_suid, check_tart_base_image, check_temporal_sqlite_wal,
};
use tsf_adapters::keychain::{FactoryKeychain, SecretStore};
use tsf_adapters::ledger::{EventInsert, RunFtsEntry, RunRecord, RunsLedger};
use tsf_adapters::ledger_sessions::{CreateHumanOnlyBlockerParams, scrub_json_value};
use tsf_adapters::tart_runner::DEFAULT_TART_BASE_IMAGE;
use tsf_adapters::ticket_tracker::{AuthorizedTicketPlan, PlannedTicketItem, TicketTracker};
use tsf_adapters::time::{current_unix_ms, current_utc_rfc3339};
use tsf_policy::config::{
    AutonomyMode, GitHostAdapterKind, HostConfig, ProjectsConfig, RepoConfig, RunnerPool,
    TicketTrackerAdapterKind,
};
use tsf_policy::console_contracts::{
    CheckpointPackageDto, ConsoleFeatureInvolvement, ConsoleFeaturePlanningLimits,
    ConsoleHumanOnlyBlockerKind, ConsoleHumanOnlyBlockerStatus, ConsolePlanAuthorizationState,
};
use tsf_policy::contract::{compute_contract_sha256, parse_verification_contract};
use tsf_policy::decompose::{
    DecomposeExistingSubIssue, DecomposePromptPacketInput, DecomposeSubIssuePromotionCandidate,
    FrontierPromotionPlan, FrozenParentDagSnapshot, FrozenPlanAuthSnapshot,
    LiveDecomposeChildSnapshot, PromotedFrontierChild, ReconciledDecomposeNodeSummary,
    build_decompose_prompt_packet, compute_live_decompose_dag_sha256,
    initial_decompose_child_label_with_plan_auth, parse_decompose_marker,
    plan_auth_promotes_immediately, plan_frontier_promotion_for_authorization,
    render_decompose_pinned_summary_with_plan_auth, render_decomposed_child_issue_body,
    topological_order_children_with_ci_config, verify_live_decompose_dag_integrity,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::identity::{GitHostId, RepositoryRef, TicketRef, TicketTrackerId};
use tsf_policy::trigger::AuthorityContext;
use tsf_policy::feature::{
    CheckpointReviewPackage, CheckpointTicketContract, CheckpointTicketNode, CommandProbeKind,
    FeatureInvolvement, HumanOnlyBlockerKind, PlanAuthorization, VerificationRequirement,
    compute_feature_plan_sha256,
};
use tsf_policy::implement::{
    MAX_DISCOVERIES_COUNT, PromptCommentInput, PromptDiscoveryInput, compute_issue_body_sha256,
    is_bot_status_comment,
};
use tsf_policy::webhook::{extract_factory_issue_number, workitem_issue_workflow_id};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::WorkflowTimingConfig;
use tsf_workflows::activities::{
    ApproveDecomposePlanInput, ApproveDecomposePlanOutput, BrokerContextItemDto,
    BrokerContextSnapshot, DecomposeEffectKind, EnsureFeatureParentIssueInput,
    EnsureFeatureParentIssueOutput, FetchDecomposeContextInput, FetchDecomposeContextOutput,
    LEGACY_PLAN_SNAPSHOT_MISSING_CODE, PublishDecomposeEffectsInput, PublishDecomposeEffectsOutput,
    ReconcileFeatureFrontierInput, ReconcileFeatureFrontierOutput, SyncFeatureLedgerStateInput,
    SyncFeatureLedgerStateOutput, VerifyHumanBlockerInput, VerifyHumanBlockerOutput,
};
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflowInput};

use crate::webhook::{ProjectsProvider, WebhookTriggerClient};
use crate::{OpsAlertSink, github_error_to_activity_error, ticket_tracker_error_to_activity_error};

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

    fn reconcile_feature_frontier<'a>(
        &'a self,
        input: ReconcileFeatureFrontierInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ReconcileFeatureFrontierOutput, ActivityError>> + Send + 'a,
        >,
    >;

    fn verify_human_blocker<'a>(
        &'a self,
        input: VerifyHumanBlockerInput,
    ) -> Pin<Box<dyn Future<Output = Result<VerifyHumanBlockerOutput, ActivityError>> + Send + 'a>>;

    fn sync_feature_ledger_state<'a>(
        &'a self,
        input: SyncFeatureLedgerStateInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<SyncFeatureLedgerStateOutput, ActivityError>> + Send + 'a>,
    >;

    fn ensure_feature_parent_issue<'a>(
        &'a self,
        input: EnsureFeatureParentIssueInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<EnsureFeatureParentIssueOutput, ActivityError>> + Send + 'a,
        >,
    >;
}

/// Injectable execution seam for `OrchestratorActivities::verify_human_blocker` (Spec §8.5, ADR-0019).
pub trait HumanBlockerVerifier: Send + Sync {
    fn verify_human_blocker<'a>(
        &'a self,
        input: VerifyHumanBlockerInput,
    ) -> Pin<Box<dyn Future<Output = Result<VerifyHumanBlockerOutput, ActivityError>> + Send + 'a>>;
}

/// Authoritative GitHub pull request merge metadata checked by `reconcile_feature_frontier`
/// (Spec §8.3, Finding #12: closed-but-unmerged PRs and missing `merge_commit_sha` MUST fail closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestMergeStatus {
    pub pr_number: u64,
    pub state: String,
    pub merged: bool,
    pub merged_at: Option<String>,
    pub merge_commit_sha: Option<String>,
    pub base_ref: String,
    pub head_ref: String,
    pub body: String,
}

/// Injectable seam for querying authoritative PR merge metadata (`merged`, `merged_at`,
/// `merge_commit_sha`, `base_ref`, `head_ref`, `body`) from GitHub.
pub trait PullRequestMergeProbe: Send + Sync {
    fn fetch_pr_merge_status<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestMergeStatus, ActivityError>> + Send + 'a>>;
}

/// Injectable seam for host `tsf doctor` check evaluation inside `verify_human_blocker`.
pub trait DoctorCheckProbe: Send + Sync {
    fn run_doctor_check<'a>(
        &'a self,
        check_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = HostCheckResult> + Send + 'a>>;
}

/// Injectable seam for allowlisted host command probes inside `verify_human_blocker`.
pub trait CommandProbeRunner: Send + Sync {
    fn run_command_probe<'a>(
        &'a self,
        probe_id: &'a str,
        description: &'a str,
    ) -> Pin<Box<dyn Future<Output = HostCheckResult> + Send + 'a>>;
}

/// Single canonical host command-probe verifier shared identically by Console HTTP
/// (`POST /api/v1/features/{id}/blockers/{bid}/resolve`) and Temporal Worker
/// (`OrchestratorActivities::verify_human_blocker`, Spec §8.5, ADR-0019).
pub fn verify_host_command_probe(
    probe_id: &str,
    description: &str,
    state_dir: Option<&Path>,
    projects_override: Option<&dyn ProjectsProvider>,
) -> HostCheckResult {
    let Some(kind) = CommandProbeKind::parse(probe_id) else {
        return HostCheckResult {
            name: probe_id.to_string(),
            status: CheckStatus::Fail,
            detail: format!(
                "unregistered command probe_id '{probe_id}' ({description}); refusing arbitrary execution"
            ),
        };
    };

    match kind {
        CommandProbeKind::StateDirExists => {
            if state_dir.is_some_and(Path::is_dir) {
                HostCheckResult {
                    name: kind.as_str().into(),
                    status: CheckStatus::Pass,
                    detail: format!(
                        "state_dir '{}' exists",
                        state_dir.map(|p| p.display().to_string()).unwrap_or_default()
                    ),
                }
            } else {
                HostCheckResult {
                    name: kind.as_str().into(),
                    status: CheckStatus::Fail,
                    detail: "state_dir is not present on host".into(),
                }
            }
        }
        CommandProbeKind::ProjectsTomlValid => {
            if let Some(provider) = projects_override {
                match provider.load_projects() {
                    Ok(cfg) => match cfg.validate() {
                        Ok(()) => HostCheckResult {
                            name: kind.as_str().into(),
                            status: CheckStatus::Pass,
                            detail: format!("projects.toml valid ({} project(s))", cfg.projects.len()),
                        },
                        Err(err) => HostCheckResult {
                            name: kind.as_str().into(),
                            status: CheckStatus::Fail,
                            detail: format!("projects.toml validation failed: {err}"),
                        },
                    },
                    Err(err) => HostCheckResult {
                        name: kind.as_str().into(),
                        status: CheckStatus::Fail,
                        detail: format!("projects.toml load failed: {err}"),
                    },
                }
            } else if let Some(dir) = state_dir {
                let path = dir.join("projects.toml");
                match fs::read_to_string(&path) {
                    Ok(raw) => match ProjectsConfig::from_toml_str(&raw) {
                        Ok(cfg) => HostCheckResult {
                            name: kind.as_str().into(),
                            status: CheckStatus::Pass,
                            detail: format!("projects.toml valid ({} project(s))", cfg.projects.len()),
                        },
                        Err(err) => HostCheckResult {
                            name: kind.as_str().into(),
                            status: CheckStatus::Fail,
                            detail: format!("projects.toml parse/validate failed: {err}"),
                        },
                    },
                    Err(err) => HostCheckResult {
                        name: kind.as_str().into(),
                        status: CheckStatus::Fail,
                        detail: format!("failed to read '{}': {err}", path.display()),
                    },
                }
            } else {
                HostCheckResult {
                    name: kind.as_str().into(),
                    status: CheckStatus::Fail,
                    detail: "state_dir not configured for projects.toml verification".into(),
                }
            }
        }
        CommandProbeKind::AgyAuthValid => {
            if let Some(dir) = state_dir {
                let mut res = check_agy_credentials(dir);
                res.name = kind.as_str().into();
                res
            } else {
                HostCheckResult {
                    name: kind.as_str().into(),
                    status: CheckStatus::Fail,
                    detail: "state_dir not configured for agy_auth_valid verification".into(),
                }
            }
        }
        CommandProbeKind::CodexAuthValid => {
            if let Some(dir) = state_dir {
                let mut res = check_codex_credentials(dir);
                res.name = kind.as_str().into();
                res
            } else {
                HostCheckResult {
                    name: kind.as_str().into(),
                    status: CheckStatus::Fail,
                    detail: "state_dir not configured for codex_auth_valid verification".into(),
                }
            }
        }
        CommandProbeKind::GhAuthValid => probe_gh_auth_status_via_operator(kind.as_str()),
        CommandProbeKind::XcodeInstalled => {
            let bin = if Path::new("/usr/bin/xcodebuild").exists() {
                "/usr/bin/xcodebuild"
            } else {
                "xcodebuild"
            };
            match Command::new(bin).arg("-version").output() {
                Ok(out) if out.status.success() => {
                    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if stdout.is_empty() {
                        HostCheckResult {
                            name: kind.as_str().into(),
                            status: CheckStatus::Fail,
                            detail: "xcodebuild -version returned empty output".into(),
                        }
                    } else {
                        let first_line = stdout.lines().next().unwrap_or(&stdout).to_string();
                        HostCheckResult {
                            name: kind.as_str().into(),
                            status: CheckStatus::Pass,
                            detail: first_line,
                        }
                    }
                }
                Ok(out) => HostCheckResult {
                    name: kind.as_str().into(),
                    status: CheckStatus::Fail,
                    detail: format!(
                        "xcodebuild -version failed (exit {:?}): {}",
                        out.status.code(),
                        String::from_utf8_lossy(&out.stderr).trim()
                    ),
                },
                Err(err) => HostCheckResult {
                    name: kind.as_str().into(),
                    status: CheckStatus::Fail,
                    detail: format!("failed to execute xcodebuild: {err}"),
                },
            }
        }
        CommandProbeKind::TartBaseImagePresent => {
            let tart_bin = if Path::new(DEFAULT_TART_BIN).exists() {
                PathBuf::from(DEFAULT_TART_BIN)
            } else {
                PathBuf::from("tart")
            };
            let expected_image = state_dir
                .and_then(|d| fs::read_to_string(d.join("host.toml")).ok())
                .and_then(|raw| HostConfig::from_toml_str(&raw).ok())
                .map(|cfg| cfg.capacity.tart_base_image)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_TART_BASE_IMAGE.to_string());
            let mut res = check_tart_base_image(&tart_bin, &expected_image);
            res.name = kind.as_str().into();
            res
        }
    }
}

fn sanitize_snapshot_token(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn parent_dag_snapshot_path(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    parent_issue_number: u64,
) -> PathBuf {
    state_dir.join("decompose-snapshots").join(format!(
        "{}__{}__parent-{parent_issue_number}.json",
        sanitize_snapshot_token(owner),
        sanitize_snapshot_token(repo)
    ))
}

/// Plan-bound immutable `FrozenParentDagSnapshot` path keyed by `(owner, repo, parent, plan_sha256)`
/// so subsequent reauthorization captures can NEVER silently overwrite an earlier approved snapshot (#6).
fn parent_dag_snapshot_path_for_plan(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    parent_issue_number: u64,
    plan_sha256: &str,
) -> PathBuf {
    state_dir.join("decompose-snapshots").join(format!(
        "{}__{}__parent-{parent_issue_number}__plan-{}.json",
        sanitize_snapshot_token(owner),
        sanitize_snapshot_token(repo),
        sanitize_snapshot_token(plan_sha256)
    ))
}

/// Content-addressed immutable `FrozenParentDagSnapshot` path keyed by `(owner, repo, parent, live_dag_sha256)`
/// written by `publish_decompose_effects` so initial plans bind every child body hash immutably (#1).
fn parent_dag_snapshot_path_for_digest(
    state_dir: &Path,
    owner: &str,
    repo: &str,
    parent_issue_number: u64,
    live_dag_sha256: &str,
) -> PathBuf {
    state_dir.join("decompose-snapshots").join(format!(
        "{}__{}__parent-{parent_issue_number}__dag-{}.json",
        sanitize_snapshot_token(owner),
        sanitize_snapshot_token(repo),
        sanitize_snapshot_token(live_dag_sha256)
    ))
}

const FROZEN_DAG_START_MARKER: &str = "<!-- tsf-frozen-dag-snapshot:start -->";
const FROZEN_DAG_END_MARKER: &str = "<!-- tsf-frozen-dag-snapshot:end -->";

/// Remove EVERY occurrence of `<!-- tsf-frozen-dag-snapshot:start -->...<!-- tsf-frozen-dag-snapshot:end -->`
/// AND any stray marker tokens so agent-authored Markdown can never smuggle duplicate markers (#1).
fn strip_all_frozen_dag_snapshot_markers(raw: &str) -> String {
    let mut cur = raw.to_string();
    loop {
        if let Some(start) = cur.find(FROZEN_DAG_START_MARKER) {
            let search_from = start + FROZEN_DAG_START_MARKER.len();
            if let Some(rel_end) = cur[search_from..].find(FROZEN_DAG_END_MARKER) {
                let end = search_from + rel_end + FROZEN_DAG_END_MARKER.len();
                let before = cur[..start].trim_end();
                let after = cur[end..].trim_start();
                cur = if before.is_empty() {
                    after.to_string()
                } else if after.is_empty() {
                    before.to_string()
                } else {
                    format!("{before}\n\n{after}")
                };
                continue;
            }
        }
        break;
    }
    cur.replace(FROZEN_DAG_START_MARKER, "")
        .replace(FROZEN_DAG_END_MARKER, "")
        .trim()
        .to_string()
}

/// Strictly extract the canonical `- live_dag_sha256: \`<64-hex>\`` digest from `spec_summary_md`.
///
/// Fails closed (`Err`) whenever duplicate, mismatched, or malformed snapshot markers exist
/// (preventing marker-smuggling bypasses in agent-authored Markdown, #1). Returns `Ok(None)`
/// ONLY when zero snapshot markers appear in `spec_summary_md`.
fn extract_frozen_live_dag_sha256(spec_summary_md: &str) -> Result<Option<String>, String> {
    let start_count = spec_summary_md.matches(FROZEN_DAG_START_MARKER).count();
    let end_count = spec_summary_md.matches(FROZEN_DAG_END_MARKER).count();
    if start_count == 0 && end_count == 0 {
        return Ok(None);
    }
    if start_count != 1 || end_count != 1 {
        return Err(format!(
            "ambiguous frozen DAG snapshot markers in spec_summary_md (start_count={start_count}, end_count={end_count})"
        ));
    }
    let start = spec_summary_md
        .find(FROZEN_DAG_START_MARKER)
        .expect("start_count == 1");
    let end = spec_summary_md
        .find(FROZEN_DAG_END_MARKER)
        .expect("end_count == 1");
    if end <= start {
        return Err("malformed frozen DAG snapshot markers (end precedes start)".to_string());
    }
    let block = &spec_summary_md[start + FROZEN_DAG_START_MARKER.len()..end];
    let mut found: Vec<String> = Vec::new();
    for line in block.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("- live_dag_sha256: `")
            && let Some(hex) = rest.strip_suffix('`')
        {
            let h = hex.trim();
            if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                found.push(h.to_ascii_lowercase());
            } else {
                return Err(format!("invalid live_dag_sha256 digest '{h}' in snapshot marker"));
            }
        }
    }
    if found.len() != 1 {
        return Err(format!(
            "frozen DAG snapshot marker must contain exactly one valid live_dag_sha256 digest (found {})",
            found.len()
        ));
    }
    Ok(found.into_iter().next())
}

fn plan_auth_snapshot_path(state_dir: &Path, plan_sha256: &str) -> PathBuf {
    state_dir.join("decompose-snapshots").join(format!(
        "plan-auth-{}.json",
        sanitize_snapshot_token(plan_sha256)
    ))
}

fn atomic_write_json_bytes(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("create snapshot dir: {e}"))?;
    }
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    fs::write(&tmp, bytes).map_err(|e| format!("write temp snapshot: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| format!("rename snapshot: {e}"))?;
    Ok(())
}

fn policy_to_console_involvement(inv: FeatureInvolvement) -> ConsoleFeatureInvolvement {
    match inv {
        FeatureInvolvement::HandsOn => ConsoleFeatureInvolvement::HandsOn,
        FeatureInvolvement::Checkpoint => ConsoleFeatureInvolvement::Checkpoint,
        FeatureInvolvement::Autonomous => ConsoleFeatureInvolvement::Autonomous,
    }
}

fn policy_to_console_blocker_kind(kind: HumanOnlyBlockerKind) -> ConsoleHumanOnlyBlockerKind {
    match kind {
        HumanOnlyBlockerKind::MissingCredential => ConsoleHumanOnlyBlockerKind::MissingCredential,
        HumanOnlyBlockerKind::InteractiveAuthentication => {
            ConsoleHumanOnlyBlockerKind::InteractiveAuthentication
        }
        HumanOnlyBlockerKind::PrivilegedHostOperation => {
            ConsoleHumanOnlyBlockerKind::PrivilegedHostOperation
        }
        HumanOnlyBlockerKind::KeychainAuthorization => {
            ConsoleHumanOnlyBlockerKind::KeychainAuthorization
        }
        HumanOnlyBlockerKind::ExternalDashboardSetup => {
            ConsoleHumanOnlyBlockerKind::ExternalDashboardSetup
        }
        HumanOnlyBlockerKind::BillingAuthorization => {
            ConsoleHumanOnlyBlockerKind::BillingAuthorization
        }
        HumanOnlyBlockerKind::PhysicalHardwareRequired => {
            ConsoleHumanOnlyBlockerKind::PhysicalHardwareRequired
        }
        HumanOnlyBlockerKind::DecisionRoundCapExceeded => {
            ConsoleHumanOnlyBlockerKind::DecisionRoundCapExceeded
        }
        HumanOnlyBlockerKind::PlanningTurnCapExceeded => {
            ConsoleHumanOnlyBlockerKind::PlanningTurnCapExceeded
        }
        HumanOnlyBlockerKind::TicketCapExceeded => ConsoleHumanOnlyBlockerKind::TicketCapExceeded,
        HumanOnlyBlockerKind::ReplanCapExceeded => ConsoleHumanOnlyBlockerKind::ReplanCapExceeded,
    }
}

/// Shared production implementation for `OrchestratorActivities::sync_feature_ledger_state`,
/// synchronizing Temporal checkpoints, `HumanOnlyBlocker`s, verified blocker resolutions, and
/// frozen plan snapshots into `RunsLedger` + `<state_dir>/decompose-snapshots/`.
pub fn sync_feature_ledger_state_with_ledger(
    ledger: &Arc<Mutex<RunsLedger>>,
    state_dir: Option<&Path>,
    input: SyncFeatureLedgerStateInput,
) -> Result<SyncFeatureLedgerStateOutput, ActivityError> {
    let now_ms = current_unix_ms();
    match input {
        SyncFeatureLedgerStateInput::RecordPendingCheckpoint {
            feature_id,
            planning_revision,
            package,
            owner,
            repo,
            parent_issue_number,
            ..
        } => {
            if let Some(dir) = state_dir
                && !package.plan_sha256.trim().is_empty()
            {
                let snap = FrozenPlanAuthSnapshot {
                    planning_revision,
                    plan_sha256: package.plan_sha256.clone(),
                    spec_summary_md: package.spec_summary_md.clone(),
                    ticket_dag: package.ticket_dag.clone(),
                };
                let bytes = serde_json::to_vec_pretty(&snap).map_err(|err| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "failed to serialize pending checkpoint plan snapshot: {err}"
                    ))))
                })?;
                atomic_write_json_bytes(&plan_auth_snapshot_path(dir, &package.plan_sha256), &bytes)
                    .map_err(|err| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("failed to persist pending checkpoint plan snapshot: {err}"),
                        )))
                    })?;
                // Also pin the immutable plan-bound parent DAG snapshot for initial plans when
                // `spec_summary_md` binds a `live_dag_sha256` from `publish_decompose_effects` (#1).
                let expected_dag_sha =
                    extract_frozen_live_dag_sha256(&package.spec_summary_md).map_err(|reason| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("RecordPendingCheckpoint failed closed: {reason}"),
                        )))
                    })?;
                if let (Some(own), Some(rp), Some(expected_dag_sha)) = (
                    owner.as_deref().filter(|s| !s.trim().is_empty()),
                    repo.as_deref().filter(|s| !s.trim().is_empty()),
                    expected_dag_sha,
                ) && parent_issue_number > 0
                {
                    let plan_bound = parent_dag_snapshot_path_for_plan(
                        dir,
                        own,
                        rp,
                        parent_issue_number,
                        &package.plan_sha256,
                    );
                    if !plan_bound.exists() {
                        let digest_bound = parent_dag_snapshot_path_for_digest(
                            dir,
                            own,
                            rp,
                            parent_issue_number,
                            &expected_dag_sha,
                        );
                        let src = if digest_bound.exists() {
                            Some(digest_bound)
                        } else {
                            let legacy = parent_dag_snapshot_path(dir, own, rp, parent_issue_number);
                            legacy.exists().then_some(legacy)
                        };
                        if let Some(src_path) = src
                            && let Ok(raw) = fs::read_to_string(&src_path)
                            && let Ok(parsed) = serde_json::from_str::<FrozenParentDagSnapshot>(&raw)
                            && compute_live_decompose_dag_sha256(&parsed.children) == expected_dag_sha
                        {
                            atomic_write_json_bytes(&plan_bound, raw.as_bytes()).map_err(|err| {
                                ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "failed to pin plan-bound parent DAG snapshot: {err}"
                                    )),
                                ))
                            })?;
                        }
                    }
                }
            }

            let dto = CheckpointPackageDto {
                feature_id: feature_id.clone(),
                planning_revision,
                plan_sha256: package.plan_sha256.clone(),
                spec_summary_md: package.spec_summary_md.clone(),
                accepted_decisions: package
                    .arbiter_summaries
                    .iter()
                    .filter_map(|s| serde_json::to_value(s).ok())
                    .collect(),
                child_issue_numbers: package.ticket_dag.iter().map(|n| n.issue_number).collect(),
                prerequisites: package.setup_prerequisites.clone(),
                assumptions_and_risks: package.assumptions_and_risks.clone(),
                limits: ConsoleFeaturePlanningLimits {
                    default_involvement: policy_to_console_involvement(
                        package.limits.default_involvement,
                    ),
                    max_involvement: policy_to_console_involvement(package.limits.max_involvement),
                    max_decision_rounds: package.limits.max_decision_rounds,
                    max_planning_turns: package.limits.max_planning_turns,
                    max_delivery_tickets: package.limits.max_delivery_tickets,
                    max_replans: package.limits.max_replans,
                },
            };

            let blocked_by_edges: Vec<serde_json::Value> = package
                .ticket_dag
                .iter()
                .flat_map(|n| {
                    n.blocked_by_issue_numbers.iter().map(move |&dep| {
                        serde_json::json!({
                            "issue_number": n.issue_number,
                            "node_slug": n.node_slug,
                            "blocked_by_issue_number": dep,
                        })
                    })
                })
                .collect();
            let contracts_by_issue: BTreeMap<u64, &tsf_policy::feature::CheckpointTicketContract> =
                package
                    .verification_contracts
                    .iter()
                    .map(|c| (c.issue_number, c))
                    .collect();
            let verification_contracts: Vec<serde_json::Value> = package
                .ticket_dag
                .iter()
                .map(|n| {
                    let attached = contracts_by_issue.get(&n.issue_number).copied();
                    let contract_obj = attached.and_then(|c| c.verification_contract.as_ref());
                    let verifications = contract_obj
                        .map(|vc| serde_json::to_value(&vc.verifications).unwrap_or_default())
                        .unwrap_or_else(|| serde_json::Value::Array(Vec::new()));
                    let behavioral_criteria = contract_obj
                        .map(|vc| vc.behavioral_criteria.clone())
                        .unwrap_or_default();
                    let must_touch_globs = contract_obj
                        .map(|vc| vc.must_touch_globs.clone())
                        .unwrap_or_default();
                    let must_not_modify_globs = contract_obj
                        .map(|vc| vc.must_not_modify_globs.clone())
                        .unwrap_or_default();
                    let expected_change_kind = contract_obj
                        .and_then(|vc| serde_json::to_value(vc.expected_change_kind).ok());
                    serde_json::json!({
                        "issue_number": n.issue_number,
                        "node_slug": n.node_slug,
                        "title": n.title,
                        "contract_sha256": n.contract_sha256,
                        "blocked_by_issue_numbers": n.blocked_by_issue_numbers,
                        "verification_contract": contract_obj.and_then(|vc| serde_json::to_value(vc).ok()),
                        "expected_change_kind": expected_change_kind,
                        "verifications": verifications,
                        "behavioral_criteria": behavioral_criteria,
                        "must_touch_globs": must_touch_globs,
                        "must_not_modify_globs": must_not_modify_globs,
                    })
                })
                .collect();
            let pending_impasses: Vec<serde_json::Value> = package
                .pending_impasse_blockers
                .iter()
                .filter_map(|b| serde_json::to_value(b).ok())
                .collect();
            let mut extras = serde_json::Map::new();
            extras.insert(
                "blocked_by_edges".to_string(),
                serde_json::Value::Array(blocked_by_edges),
            );
            extras.insert(
                "verification_contracts".to_string(),
                serde_json::Value::Array(verification_contracts),
            );
            extras.insert(
                "pending_impasses".to_string(),
                serde_json::Value::Array(pending_impasses),
            );
            extras.insert(
                "risks".to_string(),
                serde_json::Value::Array(
                    package
                        .assumptions_and_risks
                        .iter()
                        .cloned()
                        .map(serde_json::Value::String)
                        .collect(),
                ),
            );

            let guard = ledger.lock().expect("poisoned RunsLedger mutex");
            let exists = guard
                .get_feature_request(&feature_id)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("RunsLedger::get_feature_request failed: {e}"),
                    )))
                })?
                .is_some();
            if !exists {
                return Ok(SyncFeatureLedgerStateOutput {
                    synced: false,
                    ledger_blocker_id: None,
                    detail: format!(
                        "feature_id '{feature_id}' not present in RunsLedger; skipped checkpoint sync"
                    ),
                    updated_checkpoint_package: None,
                });
            }
            guard
                .record_pending_feature_checkpoint_with_details(&dto, Some(&extras), now_ms)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("RunsLedger::record_pending_feature_checkpoint failed: {e}"),
                    )))
                })?;
            Ok(SyncFeatureLedgerStateOutput {
                synced: true,
                ledger_blocker_id: None,
                detail: format!(
                    "synced pending checkpoint rev {planning_revision} ({}) for '{feature_id}'",
                    dto.plan_sha256
                ),
                updated_checkpoint_package: None,
            })
        }
        SyncFeatureLedgerStateInput::RecordApprovedPlanSnapshot {
            feature_id,
            plan_sha256,
            planning_revision,
            spec_summary_md,
            ticket_dag,
            plan_authorization_state,
            ..
        } => {
            if let Some(dir) = state_dir
                && !plan_sha256.trim().is_empty()
            {
                let snap = FrozenPlanAuthSnapshot {
                    planning_revision,
                    plan_sha256: plan_sha256.clone(),
                    spec_summary_md,
                    ticket_dag,
                };
                let bytes = serde_json::to_vec_pretty(&snap).map_err(|err| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "failed to serialize approved plan snapshot: {err}"
                    ))))
                })?;
                atomic_write_json_bytes(&plan_auth_snapshot_path(dir, &plan_sha256), &bytes)
                    .map_err(|err| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("failed to persist approved plan snapshot: {err}"),
                        )))
                    })?;
            }
            if !plan_sha256.trim().is_empty() {
                let auth_state = plan_authorization_state
                    .as_deref()
                    .and_then(ConsolePlanAuthorizationState::parse_db_str)
                    .unwrap_or(ConsolePlanAuthorizationState::PolicyAuthorized);
                let guard = ledger.lock().expect("poisoned RunsLedger mutex");
                let exists = guard
                    .get_feature_request(&feature_id)
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("RunsLedger::get_feature_request failed: {e}"),
                        )))
                    })?
                    .is_some();
                if exists {
                    guard
                        .record_feature_plan_authorization(
                            &feature_id,
                            planning_revision,
                            auth_state,
                            &plan_sha256,
                            now_ms,
                        )
                        .map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("RunsLedger::record_feature_plan_authorization failed: {e}"),
                            )))
                        })?;
                }
            }
            Ok(SyncFeatureLedgerStateOutput {
                synced: true,
                ledger_blocker_id: None,
                detail: format!(
                    "persisted frozen plan snapshot rev {planning_revision} ({plan_sha256}) for '{feature_id}'"
                ),
                updated_checkpoint_package: None,
            })
        }
        SyncFeatureLedgerStateInput::RecordFeatureStage {
            feature_id,
            planning_revision,
            stage,
        } => {
            let guard = ledger.lock().expect("poisoned RunsLedger mutex");
            let synced = guard
                .record_feature_planning_stage(&feature_id, planning_revision, &stage, now_ms)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("RunsLedger::record_feature_planning_stage failed: {e}"),
                    )))
                })?;
            Ok(SyncFeatureLedgerStateOutput {
                synced,
                ledger_blocker_id: None,
                detail: format!(
                    "recorded feature stage '{stage}' rev {planning_revision} for '{feature_id}' (synced={synced})"
                ),
                updated_checkpoint_package: None,
            })
        }
        SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker {
            feature_id,
            workitem_id,
            planning_revision,
            blocker,
        } => {
            let guard = ledger.lock().expect("poisoned RunsLedger mutex");
            let exists = guard
                .get_feature_request(&feature_id)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("RunsLedger::get_feature_request failed: {e}"),
                    )))
                })?
                .is_some();
            if !exists {
                // #15: Never return `Ok(synced: false)` and let the workflow park a branch with a
                // phantom unresolvable blocker when the parent `feature_requests` row is absent.
                // Return a retryable ActivityError so Temporal retries until the ledger row exists.
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!(
                        "feature_id '{feature_id}' not yet present in RunsLedger; retrying human_only_blocker sync"
                    ))
                    .type_name("FeatureLedgerRowNotFound".to_string())
                    .build(),
                )));
            }

            let effective_workitem_id = if !blocker.workitem_id.trim().is_empty() {
                blocker.workitem_id.clone()
            } else {
                workitem_id
            };
            let verification = serde_json::to_value(&blocker.verification).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "serialize VerificationRequirement failed: {e}"
                ))))
            })?;
            let scrubbed_verification = scrub_json_value(&verification);
            let canonical_verification_json =
                serde_json::to_string(&scrubbed_verification).map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "canonicalize VerificationRequirement failed: {e}"
                    ))))
                })?;

            let console_kind = policy_to_console_blocker_kind(blocker.kind);
            let existing_blockers = guard.list_feature_blockers(&feature_id).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "RunsLedger::list_feature_blockers failed: {e}"
                ))))
            })?;
            if let Some(existing) = existing_blockers.into_iter().find(|b| {
                let existing_verif_json =
                    serde_json::to_string(&b.verification).unwrap_or_default();
                matches!(
                    b.status,
                    ConsoleHumanOnlyBlockerStatus::Open | ConsoleHumanOnlyBlockerStatus::Verifying
                ) && (b.blocker_id == blocker.blocker_id
                    || (b.workitem_id == effective_workitem_id
                        && b.kind == console_kind
                        && b.planning_revision == planning_revision
                        && b.summary == blocker.summary
                        && b.required_action == blocker.required_action
                        && existing_verif_json == canonical_verification_json))
            }) {
                return Ok(SyncFeatureLedgerStateOutput {
                    synced: true,
                    ledger_blocker_id: Some(existing.blocker_id),
                    detail: "human_only_blocker already recorded in RunsLedger".into(),
                    updated_checkpoint_package: None,
                });
            }

            let created = guard
                .create_human_only_blocker(&CreateHumanOnlyBlockerParams {
                    feature_id: feature_id.clone(),
                    workitem_id: effective_workitem_id,
                    kind: console_kind,
                    summary: blocker.summary,
                    required_action: blocker.required_action,
                    verification,
                    planning_revision,
                    now_ms,
                })
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("RunsLedger::create_human_only_blocker failed: {e}"),
                    )))
                })?;
            Ok(SyncFeatureLedgerStateOutput {
                synced: true,
                ledger_blocker_id: Some(created.blocker_id),
                detail: format!("recorded human_only_blocker on feature '{feature_id}'"),
                updated_checkpoint_package: None,
            })
        }
        SyncFeatureLedgerStateInput::MarkBlockerResolved {
            feature_id,
            blocker_id,
            resolved_by_principal,
            resolution_note,
        } => {
            let guard = ledger.lock().expect("poisoned RunsLedger mutex");
            let existing = guard.get_human_only_blocker(&blocker_id).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "RunsLedger::get_human_only_blocker failed: {e}"
                ))))
            })?;
            let Some(existing) = existing else {
                return Ok(SyncFeatureLedgerStateOutput {
                    synced: false,
                    ledger_blocker_id: None,
                    detail: format!(
                        "blocker '{blocker_id}' not present in RunsLedger; skipped resolve sync"
                    ),
                    updated_checkpoint_package: None,
                });
            };
            if existing.status == ConsoleHumanOnlyBlockerStatus::Resolved {
                return Ok(SyncFeatureLedgerStateOutput {
                    synced: true,
                    ledger_blocker_id: Some(blocker_id),
                    detail: "human_only_blocker already resolved in RunsLedger".into(),
                    updated_checkpoint_package: None,
                });
            }
            let target_feature_id = if !feature_id.trim().is_empty() {
                feature_id
            } else {
                existing.feature_id
            };
            let principal = resolved_by_principal
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("workflow");
            let evidence = if resolution_note.trim().is_empty() {
                "verified by workflow"
            } else {
                resolution_note.trim()
            };
            guard
                .resolve_human_only_blocker(
                    &target_feature_id,
                    &blocker_id,
                    principal,
                    evidence,
                    now_ms,
                )
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("RunsLedger::resolve_human_only_blocker failed: {e}"),
                    )))
                })?;
            Ok(SyncFeatureLedgerStateOutput {
                synced: true,
                ledger_blocker_id: Some(blocker_id),
                detail: format!("marked blocker resolved on feature '{target_feature_id}'"),
                updated_checkpoint_package: None,
            })
        }
        SyncFeatureLedgerStateInput::MarkBlockerVerificationFailed {
            feature_id,
            blocker_id,
            reason,
        } => {
            let guard = ledger.lock().expect("poisoned RunsLedger mutex");
            let existing = guard.get_human_only_blocker(&blocker_id).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "RunsLedger::get_human_only_blocker failed: {e}"
                ))))
            })?;
            let Some(existing) = existing else {
                return Ok(SyncFeatureLedgerStateOutput {
                    synced: false,
                    ledger_blocker_id: None,
                    detail: format!(
                        "blocker '{blocker_id}' not present in RunsLedger; skipped verification-failed sync"
                    ),
                    updated_checkpoint_package: None,
                });
            };
            if existing.status == ConsoleHumanOnlyBlockerStatus::Resolved {
                return Ok(SyncFeatureLedgerStateOutput {
                    synced: false,
                    ledger_blocker_id: Some(blocker_id),
                    detail: "human_only_blocker already resolved in RunsLedger".into(),
                    updated_checkpoint_package: None,
                });
            }
            let target_feature_id = if !feature_id.trim().is_empty() {
                feature_id
            } else {
                existing.feature_id
            };
            guard
                .reopen_human_only_blocker_after_failed_verification(
                    &target_feature_id,
                    &blocker_id,
                )
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!(
                            "RunsLedger::reopen_human_only_blocker_after_failed_verification failed: {e}"
                        ),
                    )))
                })?;
            Ok(SyncFeatureLedgerStateOutput {
                synced: true,
                ledger_blocker_id: Some(blocker_id),
                detail: format!(
                    "reopened blocker on feature '{target_feature_id}' after failed verification: {reason}"
                ),
                updated_checkpoint_package: None,
            })
        }
    }
}

fn probe_gh_auth_status_via_operator(name: &str) -> HostCheckResult {
    match GhCliOperatorClient::resolve_default().probe_auth_status() {
        Ok((true, combined)) => {
            let first_line = combined
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("gh auth status succeeded");
            HostCheckResult {
                name: name.to_string(),
                status: CheckStatus::Pass,
                detail: first_line.to_string(),
            }
        }
        Ok((false, combined)) => HostCheckResult {
            name: name.to_string(),
            status: CheckStatus::Fail,
            detail: if combined.is_empty() {
                "gh auth status failed".into()
            } else {
                combined
            },
        },
        Err(err) => HostCheckResult {
            name: name.to_string(),
            status: CheckStatus::Fail,
            detail: format!("gh auth status failed: {err}"),
        },
    }
}

/// Production [`PullRequestMergeProbe`] delegating to [`GhCliOperatorClient`] (`AuthorityContext::Operator`).
pub struct GhApiPullRequestMergeProbe {
    operator: Arc<GhCliOperatorClient>,
}

impl Default for GhApiPullRequestMergeProbe {
    fn default() -> Self {
        Self {
            operator: Arc::new(GhCliOperatorClient::resolve_default()),
        }
    }
}

impl PullRequestMergeProbe for GhApiPullRequestMergeProbe {
    fn fetch_pr_merge_status<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestMergeStatus, ActivityError>> + Send + 'a>>
    {
        let operator = Arc::clone(&self.operator);
        let owner = owner.to_string();
        let repo = repo.to_string();
        Box::pin(async move {
            let endpoint = format!("repos/{owner}/{repo}/pulls/{pr_number}");
            let val = tokio::task::spawn_blocking(move || {
                operator.fetch_git_ref_head_json(&owner, &repo, &endpoint)
            })
            .await
            .map_err(|err| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!("operator PR probe join error: {err}"))
                        .type_name(FaultCode::NetworkBlip.as_str().to_string())
                        .build(),
                ))
            })?
            .map_err(|err| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!(
                        "operator PR #{pr_number} lookup failed: {err}"
                    ))
                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                    .build(),
                ))
            })?;

            Ok(PullRequestMergeStatus {
                pr_number: val
                    .get("number")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(pr_number),
                state: val
                    .get("state")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                merged: val
                    .get("merged")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                merged_at: val
                    .get("merged_at")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                merge_commit_sha: val
                    .get("merge_commit_sha")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                base_ref: val
                    .get("base")
                    .and_then(|b| b.get("ref"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                head_ref: val
                    .get("head")
                    .and_then(|h| h.get("ref"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                body: val
                    .get("body")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            })
        })
    }
}

/// Configuration for [`LiveDecomposeExecutor`].
pub struct LiveDecomposeConfig {
    pub state_dir: PathBuf,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub github: Arc<dyn HumanSurface>,
    pub trigger_client: Option<Arc<dyn WebhookTriggerClient>>,
    pub ops_sink: Option<Arc<dyn OpsAlertSink>>,
}

/// Production frontier selection result returned by [`select_frontier_ready_issues_for_dispatch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrontierDispatchSelection {
    pub promotion: FrontierPromotionPlan,
    pub ready_to_dispatch: Vec<PromotedFrontierChild>,
}

/// Production frontier filtering and capacity selection shared between [`LiveDecomposeExecutor`]
/// (`approve_decompose_plan` / `reconcile_feature_frontier`) and end-to-end acceptance tests.
///
/// 1. Partitions `candidates` under `plan_authorization` via
///    [`plan_frontier_promotion_for_authorization`] (honoring open state, `tsf:paused`,
///    `open_blockers` / `blocked_by`, and frozen authorized child issue membership).
/// 2. Excludes issues already in `already_dispatched_issue_numbers` or `parked_branch_issue_numbers`.
/// 3. Applies `max_parallel_tickets` capacity capping against active in-flight dispatched children
///    (`already_dispatched_issue_numbers` not yet in `verified_merged_issue_numbers`).
pub fn select_frontier_ready_issues_for_dispatch(
    candidates: &[DecomposeSubIssuePromotionCandidate],
    plan_authorization: Option<&PlanAuthorization>,
    already_dispatched_issue_numbers: &[u64],
    parked_branch_issue_numbers: &[u64],
    verified_merged_issue_numbers: &BTreeSet<u64>,
    max_parallel_tickets: Option<u32>,
) -> FrontierDispatchSelection {
    let promotion = plan_frontier_promotion_for_authorization(candidates, plan_authorization);
    let already_dispatched: BTreeSet<u64> =
        already_dispatched_issue_numbers.iter().copied().collect();
    let parked: BTreeSet<u64> = parked_branch_issue_numbers.iter().copied().collect();

    let mut ready_to_dispatch: Vec<PromotedFrontierChild> = promotion
        .unblocked_frontier
        .iter()
        .filter(|c| {
            !already_dispatched.contains(&c.issue_number) && !parked.contains(&c.issue_number)
        })
        .cloned()
        .collect();
    if let Some(cap) = max_parallel_tickets {
        let active_in_flight = already_dispatched
            .iter()
            .filter(|n| !verified_merged_issue_numbers.contains(n))
            .count();
        let remaining_slots = (cap as usize).saturating_sub(active_in_flight);
        ready_to_dispatch.truncate(remaining_slots);
    }

    FrontierDispatchSelection {
        promotion,
        ready_to_dispatch,
    }
}

/// Production frontier child kickoff helper shared between [`LiveDecomposeExecutor`] and
/// end-to-end acceptance tests.
///
/// Builds the canonical [`WorkItemWorkflowInput`] (`WorkItemKind::Delivery`,
/// `enable_implement_execution: true`, `enable_explore_execution: true`, `autonomy_mode`,
/// `base_branch`, `branch_prefix`, ...) and [`WorkItemSignal`] (`tsf-factory[bot]`,
/// `tsf:ready`, `issue_body_sha256`) for each promoted frontier child and dispatches it via
/// [`WebhookTriggerClient::signal_with_start_workitem`].
#[allow(clippy::too_many_arguments)]
pub async fn kickoff_frontier_children_with_trigger(
    trigger: &dyn WebhookTriggerClient,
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

/// Production `Decompose`, `/tsf approve-plan`, `ReconcileFeatureFrontier`, and
/// `VerifyHumanBlocker` executor implementing `<!-- tsf-decompose -->` marker reconciliation,
/// native GitHub Sub-issues (`issue.id`), native `blocked_by` edges (`issue.id`), secondary
/// rate-limit pacing, strict default-branch PR merge verification, fail-closed human blocker
/// verification, and unblocked frontier kickoff.
pub struct LiveDecomposeExecutor {
    cfg: LiveDecomposeConfig,
    ticket_tracker: Option<Arc<dyn TicketTracker>>,
    mutation_pacing: Duration,
    pacer: Arc<dyn MutationPacer>,
    secret_store: Option<Arc<dyn SecretStore>>,
    doctor_check_probe: Option<Arc<dyn DoctorCheckProbe>>,
    command_probe_runner: Option<Arc<dyn CommandProbeRunner>>,
    pr_merge_probe: Option<Arc<dyn PullRequestMergeProbe>>,
}

impl LiveDecomposeExecutor {
    pub fn new(cfg: LiveDecomposeConfig) -> Self {
        Self {
            cfg,
            ticket_tracker: None,
            mutation_pacing: DEFAULT_GITHUB_MUTATION_PACING,
            pacer: Arc::new(TokioSleepMutationPacer),
            secret_store: None,
            doctor_check_probe: None,
            command_probe_runner: None,
            pr_merge_probe: None,
        }
    }

    pub fn with_ticket_tracker(mut self, ticket_tracker: Arc<dyn TicketTracker>) -> Self {
        self.ticket_tracker = Some(ticket_tracker);
        self
    }

    pub fn with_mutation_pacing(mut self, delay: Duration, pacer: Arc<dyn MutationPacer>) -> Self {
        self.mutation_pacing = delay;
        self.pacer = pacer;
        self
    }

    pub fn with_secret_store(mut self, secret_store: Arc<dyn SecretStore>) -> Self {
        self.secret_store = Some(secret_store);
        self
    }

    pub fn with_doctor_check_probe(mut self, probe: Arc<dyn DoctorCheckProbe>) -> Self {
        self.doctor_check_probe = Some(probe);
        self
    }

    pub fn with_command_probe_runner(mut self, runner: Arc<dyn CommandProbeRunner>) -> Self {
        self.command_probe_runner = Some(runner);
        self
    }

    pub fn with_pr_merge_probe(mut self, probe: Arc<dyn PullRequestMergeProbe>) -> Self {
        self.pr_merge_probe = Some(probe);
        self
    }

    async fn fetch_pr_merge_status(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<PullRequestMergeStatus, ActivityError> {
        if let Some(probe) = &self.pr_merge_probe {
            return probe.fetch_pr_merge_status(owner, repo, pr_number).await;
        }
        GhApiPullRequestMergeProbe::default()
            .fetch_pr_merge_status(owner, repo, pr_number)
            .await
    }

    async fn run_host_doctor_check(&self, check_name: &str) -> HostCheckResult {
        if let Some(probe) = &self.doctor_check_probe {
            return probe.run_doctor_check(check_name).await;
        }
        let normalized = check_name.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "softnet_suid" => check_softnet_suid(Path::new(DEFAULT_SOFTNET_PATH)),
            "free_ssd_floor" => check_free_ssd_floor(&self.cfg.state_dir, DEFAULT_SSD_FLOOR_GIB),
            "gh_auth_status" => probe_gh_auth_status_via_operator("gh_auth_status"),
            "agy_credentials" | "cli_auth:agy" => check_agy_credentials(&self.cfg.state_dir),
            "codex_credentials" | "cli_auth:codex" => check_codex_credentials(&self.cfg.state_dir),
            "codex_quota_live" => check_codex_quota_live(&self.cfg.state_dir).await,
            "temporal_db_wal" => {
                check_temporal_sqlite_wal(&self.cfg.state_dir.join("temporal.db"))
            }
            "keychain_read" => check_keychain_read(
                &FactoryKeychain::in_dir(&self.cfg.state_dir),
                "tsf-webhook-secret",
            ),
            _ => HostCheckResult {
                name: check_name.to_string(),
                status: CheckStatus::Fail,
                detail: format!("unknown or unsupported doctor check '{check_name}'"),
            },
        }
    }

    async fn run_host_command_probe(&self, probe_id: &str, description: &str) -> HostCheckResult {
        if let Some(runner) = &self.command_probe_runner {
            return runner.run_command_probe(probe_id, description).await;
        }
        verify_host_command_probe(probe_id, description, Some(&self.cfg.state_dir), None)
    }

    async fn verify_child_pr_merged(
        &self,
        owner: &str,
        repo: &str,
        base_branch: &str,
        pr_num: u64,
        child_issue_number: Option<u64>,
        expected_commit_sha: Option<&str>,
    ) -> Result<Result<(Option<u64>, String), String>, ActivityError> {
        let pr = self
            .cfg
            .github
            .get_pull_request(owner, repo, pr_num)
            .await
            .map_err(|err| {
                github_error_to_activity_error("get_pull_request(reconcile_frontier)", err)
            })?;
        let merge_status = self.fetch_pr_merge_status(owner, repo, pr_num).await?;

        // Criterion 1: PR MUST be genuinely merged (`merged == true` AND closed state),
        // NEVER closed-but-unmerged!
        if !pr.state.eq_ignore_ascii_case("closed")
            || !merge_status.state.eq_ignore_ascii_case("closed")
            || !merge_status.merged
        {
            return Ok(Err(format!(
                "PR #{pr_num} is NOT merged onto '{base_branch}' (state='{}', probe_state='{}', merged={})",
                pr.state, merge_status.state, merge_status.merged
            )));
        }

        // Criterion 2: Non-empty valid `merge_commit_sha` (and matches supplied SHA if present).
        let Some(merge_sha) = merge_status
            .merge_commit_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| is_valid_commit_sha(s))
        else {
            return Ok(Err(format!(
                "PR #{pr_num} lacks a valid non-empty merge_commit_sha"
            )));
        };
        if let Some(expected_sha) = expected_commit_sha
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && !merge_sha.eq_ignore_ascii_case(expected_sha)
        {
            return Ok(Err(format!(
                "PR #{pr_num} merge_commit_sha '{merge_sha}' does not match expected '{expected_sha}'"
            )));
        }

        // Criterion 3: Exact default branch match (`base_ref == base_branch`).
        if pr.base_ref != base_branch || merge_status.base_ref != base_branch {
            return Ok(Err(format!(
                "PR #{pr_num} targeted '{}' / '{}' instead of default branch '{base_branch}'",
                pr.base_ref, merge_status.base_ref
            )));
        }

        // Criterion 4: PR genuinely corresponds to `child_issue_number`.
        if let Some(child_num) = child_issue_number {
            let matches_probe =
                pr_matches_child_issue(&merge_status.head_ref, &merge_status.body, child_num);
            let matches_detail = pr_matches_child_issue(&pr.head_ref, &pr.body, child_num);
            if !matches_probe && !matches_detail {
                return Ok(Err(format!(
                    "PR #{pr_num} (head='{}') does not correspond to child issue #{child_num}",
                    merge_status.head_ref
                )));
            }
        }

        Ok(Ok((
            child_issue_number,
            format!("verified PR #{pr_num} merged onto '{base_branch}' at {merge_sha}"),
        )))
    }

    async fn fetch_live_blocked_by_deps(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        context_label: &str,
    ) -> Result<Option<Vec<SubIssueSummary>>, ActivityError> {
        match self
            .cfg
            .github
            .list_blocked_by_dependencies(owner, repo, issue_number)
            .await
        {
            Ok(deps) => Ok(Some(deps)),
            Err(GitHubError::Api { status: 501, .. }) => Ok(None),
            Err(err) => Err(github_error_to_activity_error(context_label, err)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn count_effective_open_blockers(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
        parent_sub_numbers: &BTreeSet<u64>,
        verified_merged_set: &BTreeSet<u64>,
        enforce_verified_merge: bool,
        live_deps: Option<&[SubIssueSummary]>,
        context_label: &str,
    ) -> Result<u32, ActivityError> {
        let gh_open_blockers = self
            .cfg
            .github
            .count_open_blockers(owner, repo, issue_number)
            .await
            .map_err(|err| github_error_to_activity_error(context_label, err))?;
        if !enforce_verified_merge {
            return Ok(gh_open_blockers);
        }
        // Enforce Spec §8.3: if an upstream sibling sub-issue was closed manually
        // WITHOUT a verified default-branch PR merge, it MUST still block downstream
        // children even though GitHub considers the issue closed!
        let unverified_closed_sibling_blockers = if let Some(deps) = live_deps {
            deps.iter()
                .filter(|dep| {
                    !dep.state.eq_ignore_ascii_case("open")
                        && parent_sub_numbers.contains(&dep.number)
                        && !verified_merged_set.contains(&dep.number)
                })
                .count() as u32
        } else {
            0
        };
        Ok(gh_open_blockers.saturating_add(unverified_closed_sibling_blockers))
    }

    fn verify_live_dag_against_plan_authorization(
        &self,
        owner: &str,
        repo: &str,
        parent_issue_number: u64,
        plan_auth: &PlanAuthorization,
        subs: &[SubIssueSummary],
        live_deps_by_issue: &BTreeMap<u64, Vec<u64>>,
    ) -> Result<(), (Option<&'static str>, String)> {
        let (planning_revision, expected_plan_sha, approved_children) = match plan_auth {
            PlanAuthorization::AwaitingOperator => {
                return Err((None, "plan_authorization is awaiting_operator".into()));
            }
            PlanAuthorization::OperatorApproved {
                planning_revision,
                plan_sha256,
                approved_child_issue_numbers,
            }
            | PlanAuthorization::PolicyAuthorized {
                planning_revision,
                plan_sha256,
                approved_child_issue_numbers,
            } => (
                *planning_revision,
                plan_sha256.as_str(),
                approved_child_issue_numbers.as_slice(),
            ),
        };
        if approved_children.is_empty() {
            return Err((None, "approved_child_issue_numbers must not be empty".into()));
        }
        if expected_plan_sha.trim().is_empty() {
            return Err((None, "plan_authorization.plan_sha256 must not be empty".into()));
        }

        let subs_by_num: BTreeMap<u64, &SubIssueSummary> =
            subs.iter().map(|s| (s.number, s)).collect();
        let mut live_snapshots = Vec::with_capacity(approved_children.len());
        let mut live_checkpoint_by_num: BTreeMap<u64, CheckpointTicketNode> = BTreeMap::new();

        for &num in approved_children {
            let Some(&sub) = subs_by_num.get(&num) else {
                return Err((
                    None,
                    format!(
                        "post-approval DAG integrity failure: approved child #{num} is missing from parent #{parent_issue_number}"
                    ),
                ));
            };
            let Some(marker) = parse_decompose_marker(&sub.body) else {
                return Err((
                    None,
                    format!(
                        "post-approval DAG integrity failure: approved child #{num} is missing <!-- tsf-decompose --> marker"
                    ),
                ));
            };
            if marker.parent_issue_number != parent_issue_number {
                return Err((
                    None,
                    format!(
                        "post-approval DAG integrity failure: approved child #{num} marker points to parent #{} instead of #{parent_issue_number}",
                        marker.parent_issue_number
                    ),
                ));
            }
            let parsed_contract = parse_verification_contract(&sub.body)
                .map_err(|err| {
                    (
                        None,
                        format!(
                            "post-approval DAG integrity failure: approved child #{num} VerificationContract invalid: {err}"
                        ),
                    )
                })?
                .ok_or_else(|| {
                    (
                        None,
                        format!(
                            "post-approval DAG integrity failure: approved child #{num} is missing VerificationContract"
                        ),
                    )
                })?;

            let mut deps = live_deps_by_issue.get(&num).cloned().unwrap_or_default();
            deps.sort_unstable();
            deps.dedup();

            live_checkpoint_by_num.insert(
                num,
                CheckpointTicketNode {
                    node_slug: marker.node_slug.clone(),
                    issue_number: num,
                    title: sub.title.clone(),
                    blocked_by_issue_numbers: deps.clone(),
                    contract_sha256: parsed_contract.contract_sha256.clone(),
                },
            );
            live_snapshots.push(LiveDecomposeChildSnapshot {
                issue_number: num,
                node_slug: marker.node_slug,
                title: sub.title.clone(),
                issue_body_sha256: compute_issue_body_sha256(&sub.body),
                contract_sha256: parsed_contract.contract_sha256,
                blocked_by_issue_numbers: deps,
            });
        }

        // Check 1 (fail-closed, Spec §8.3): Frozen plan-auth snapshot MUST exist and parse cleanly
        // so we recompute canonical `compute_feature_plan_sha256` from LIVE GitHub children & edges!
        let auth_snap_path = plan_auth_snapshot_path(&self.cfg.state_dir, expected_plan_sha);
        let raw_auth = fs::read_to_string(&auth_snap_path).map_err(|err| {
            let is_missing = err.kind() == std::io::ErrorKind::NotFound;
            let code = is_missing.then_some(LEGACY_PLAN_SNAPSHOT_MISSING_CODE);
            let prefix = if is_missing {
                format!("{LEGACY_PLAN_SNAPSHOT_MISSING_CODE}: ")
            } else {
                String::new()
            };
            (
                code,
                format!(
                    "{prefix}post-approval DAG integrity failure: frozen plan-auth snapshot missing or unreadable at '{}': {err}",
                    auth_snap_path.display()
                ),
            )
        })?;
        let snap: FrozenPlanAuthSnapshot = serde_json::from_str(&raw_auth).map_err(|err| {
            (
                None,
                format!(
                    "post-approval DAG integrity failure: corrupt frozen plan-auth snapshot at '{}': {err}",
                    auth_snap_path.display()
                ),
            )
        })?;
        if snap.planning_revision != planning_revision {
            return Err((
                None,
                format!(
                    "post-approval plan revision mismatch: frozen snapshot rev {}, plan_auth rev {planning_revision}",
                    snap.planning_revision
                ),
            ));
        }
        let mut live_nodes_for_plan = Vec::with_capacity(snap.ticket_dag.len());
        for expected_node in &snap.ticket_dag {
            if let Some(live_node) = live_checkpoint_by_num.get(&expected_node.issue_number) {
                live_nodes_for_plan.push(live_node.clone());
            } else if let Some(&sub) = subs_by_num.get(&expected_node.issue_number) {
                let marker = parse_decompose_marker(&sub.body).ok_or_else(|| {
                    (
                        None,
                        format!(
                            "post-approval DAG mutation: child #{} missing decompose marker",
                            expected_node.issue_number
                        ),
                    )
                })?;
                let parsed_contract = parse_verification_contract(&sub.body)
                    .map_err(|e| {
                        (
                            None,
                            format!(
                                "post-approval DAG mutation: child #{} invalid VerificationContract: {e}",
                                expected_node.issue_number
                            ),
                        )
                    })?
                    .ok_or_else(|| {
                        (
                            None,
                            format!(
                                "post-approval DAG mutation: child #{} missing VerificationContract",
                                expected_node.issue_number
                            ),
                        )
                    })?;
                let mut deps = live_deps_by_issue
                    .get(&expected_node.issue_number)
                    .cloned()
                    .unwrap_or_default();
                deps.sort_unstable();
                deps.dedup();
                live_nodes_for_plan.push(CheckpointTicketNode {
                    node_slug: marker.node_slug,
                    issue_number: expected_node.issue_number,
                    title: sub.title.clone(),
                    blocked_by_issue_numbers: deps,
                    contract_sha256: parsed_contract.contract_sha256,
                });
            } else {
                return Err((
                    None,
                    format!(
                        "post-approval DAG mutation: child #{} from approved plan is missing on GitHub",
                        expected_node.issue_number
                    ),
                ));
            }
        }
        let recomputed_plan_sha = compute_feature_plan_sha256(
            snap.planning_revision,
            &snap.spec_summary_md,
            &live_nodes_for_plan,
        );
        if recomputed_plan_sha != expected_plan_sha {
            return Err((
                None,
                format!(
                    "post-approval DAG mutation detected: recomputed plan_sha256 '{recomputed_plan_sha}' does not match authorized '{expected_plan_sha}'"
                ),
            ));
        }

        // Check 2 (fail-closed, Spec §8.3): Frozen parent DAG snapshot MUST exist and parse cleanly
        // so live child titles, bodies, VerificationContracts, and `blocked_by` edges are verified!
        // Prefer the immutable plan-bound snapshot path when present so a later capture can NEVER
        // overwrite an earlier approved snapshot (#6).
        let expected_dag_sha =
            extract_frozen_live_dag_sha256(&snap.spec_summary_md).map_err(|reason| {
                (
                    None,
                    format!("post-approval DAG integrity failure: {reason}"),
                )
            })?;
        let plan_bound_parent_path = parent_dag_snapshot_path_for_plan(
            &self.cfg.state_dir,
            owner,
            repo,
            parent_issue_number,
            expected_plan_sha,
        );
        let digest_bound_parent_path = expected_dag_sha.as_deref().map(|dag_sha| {
            parent_dag_snapshot_path_for_digest(
                &self.cfg.state_dir,
                owner,
                repo,
                parent_issue_number,
                dag_sha,
            )
        });
        let parent_snap_path = if plan_bound_parent_path.exists() {
            plan_bound_parent_path
        } else if let Some(dp) = digest_bound_parent_path.filter(|p| p.exists()) {
            dp
        } else {
            parent_dag_snapshot_path(&self.cfg.state_dir, owner, repo, parent_issue_number)
        };
        let raw_parent = fs::read_to_string(&parent_snap_path).map_err(|err| {
            let is_missing = err.kind() == std::io::ErrorKind::NotFound;
            let code = is_missing.then_some(LEGACY_PLAN_SNAPSHOT_MISSING_CODE);
            let prefix = if is_missing {
                format!("{LEGACY_PLAN_SNAPSHOT_MISSING_CODE}: ")
            } else {
                String::new()
            };
            (
                code,
                format!(
                    "{prefix}post-approval DAG integrity failure: frozen parent DAG snapshot missing or unreadable at '{}': {err}",
                    parent_snap_path.display()
                ),
            )
        })?;
        let parent_snap: FrozenParentDagSnapshot =
            serde_json::from_str(&raw_parent).map_err(|err| {
                (
                    None,
                    format!(
                        "post-approval DAG integrity failure: corrupt frozen parent DAG snapshot at '{}': {err}",
                        parent_snap_path.display()
                    ),
                )
            })?;
        let actual_parent_dag_sha = compute_live_decompose_dag_sha256(&parent_snap.children);
        if !parent_snap.live_dag_sha256.is_empty()
            && actual_parent_dag_sha != parent_snap.live_dag_sha256
        {
            return Err((
                None,
                format!(
                    "post-approval DAG integrity failure: FrozenParentDagSnapshot internal live_dag_sha256 mismatch (stored '{}', recomputed '{actual_parent_dag_sha}')",
                    parent_snap.live_dag_sha256
                ),
            ));
        }
        if let Some(expected_dag_sha) = expected_dag_sha
            && actual_parent_dag_sha != expected_dag_sha
        {
            return Err((
                None,
                format!(
                    "post-approval DAG integrity failure: FrozenParentDagSnapshot body digest '{actual_parent_dag_sha}' does not match approved spec digest '{expected_dag_sha}'"
                ),
            ));
        }
        verify_live_decompose_dag_integrity(
            approved_children,
            &parent_snap.children,
            &live_snapshots,
        )
        .map_err(|reason| (None, reason))?;

        Ok(())
    }

    /// Capture live GitHub child bodies, contracts, and `blocked_by` edges into a pre-approval
    /// `FrozenParentDagSnapshot` DURING `RecordPendingCheckpoint` (BEFORE operator review &
    /// approval), embedding every child's body hash into `package.spec_summary_md` and recomputing
    /// `package.plan_sha256` so the operator cryptographically approves the EXACT bodies frozen (#6).
    async fn capture_pre_approval_reauth_snapshot(
        &self,
        owner: &str,
        repo: &str,
        parent_issue_number: u64,
        planning_revision: u64,
        package: &mut CheckpointReviewPackage,
    ) -> Result<(), ActivityError> {
        if parent_issue_number == 0 || owner.trim().is_empty() || repo.trim().is_empty() {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "cannot capture pre-approval reauthorization DAG snapshot without valid owner/repo/parent_issue_number (got '{owner}/{repo}' #{parent_issue_number})"
                )),
            )));
        }
        if package.ticket_dag.is_empty() {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(
                    "cannot capture pre-approval reauthorization DAG snapshot for empty ticket_dag"
                        .to_string(),
                ),
            )));
        }

        let (subs, _) = self
            .collect_parent_sub_issues(owner, repo, parent_issue_number)
            .await?;
        let subs_by_num: BTreeMap<u64, &SubIssueSummary> =
            subs.iter().map(|s| (s.number, s)).collect();

        let existing_contracts_by_num: BTreeMap<u64, CheckpointTicketContract> = package
            .verification_contracts
            .iter()
            .map(|c| (c.issue_number, c.clone()))
            .collect();

        let mut snapshot_children = Vec::with_capacity(package.ticket_dag.len());
        let mut live_ticket_dag = Vec::with_capacity(package.ticket_dag.len());
        let mut updated_contracts = Vec::with_capacity(package.ticket_dag.len());

        for node in &package.ticket_dag {
            let Some(&sub) = subs_by_num.get(&node.issue_number) else {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "pre-approval reauthorization snapshot failed closed: child #{} missing on GitHub parent #{parent_issue_number}",
                        node.issue_number
                    )),
                )));
            };
            let Some(marker) = parse_decompose_marker(&sub.body) else {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "pre-approval reauthorization snapshot failed closed: child #{} missing <!-- tsf-decompose --> marker",
                        node.issue_number
                    )),
                )));
            };
            if marker.parent_issue_number != parent_issue_number {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "pre-approval reauthorization snapshot failed closed: child #{} marker points to parent #{} instead of #{parent_issue_number}",
                        node.issue_number, marker.parent_issue_number
                    )),
                )));
            }
            let parsed_contract = parse_verification_contract(&sub.body)
                .map_err(|err| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "pre-approval reauthorization snapshot failed closed: child #{} invalid VerificationContract: {err}",
                        node.issue_number
                    ))))
                })?
                .ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "pre-approval reauthorization snapshot failed closed: child #{} missing VerificationContract",
                        node.issue_number
                    ))))
                })?;

            let mut deps = self
                .fetch_live_blocked_by_deps(
                    owner,
                    repo,
                    sub.number,
                    "list_blocked_by_dependencies(pre_approval_reauth_snapshot)",
                )
                .await?
                .map(|list| list.into_iter().map(|d| d.number).collect::<Vec<_>>())
                .unwrap_or_else(|| node.blocked_by_issue_numbers.clone());
            deps.sort_unstable();
            deps.dedup();

            let body_sha = compute_issue_body_sha256(&sub.body);
            snapshot_children.push(LiveDecomposeChildSnapshot {
                issue_number: node.issue_number,
                node_slug: marker.node_slug.clone(),
                title: sub.title.clone(),
                issue_body_sha256: body_sha,
                contract_sha256: parsed_contract.contract_sha256.clone(),
                blocked_by_issue_numbers: deps.clone(),
            });
            live_ticket_dag.push(CheckpointTicketNode {
                node_slug: marker.node_slug.clone(),
                issue_number: node.issue_number,
                title: sub.title.clone(),
                blocked_by_issue_numbers: deps.clone(),
                contract_sha256: parsed_contract.contract_sha256.clone(),
            });
            // Always populate the freshly parsed live GitHub VerificationContract matching
            // `parsed_contract.contract_sha256` so the operator reviews the exact contract
            // contents that will be enforced after reauthorization (#18).
            let _ = &existing_contracts_by_num;
            updated_contracts.push(CheckpointTicketContract {
                node_slug: marker.node_slug,
                issue_number: node.issue_number,
                title: sub.title.clone(),
                contract_sha256: parsed_contract.contract_sha256,
                blocked_by_issue_numbers: deps,
                verification_contract: Some(parsed_contract.contract),
            });
        }

        snapshot_children.sort_by_key(|c| c.issue_number);
        let live_dag_sha256 = compute_live_decompose_dag_sha256(&snapshot_children);
        let parent_snapshot = FrozenParentDagSnapshot {
            parent_issue_number,
            live_dag_sha256: live_dag_sha256.clone(),
            children: snapshot_children.clone(),
        };

        // Strip ALL prior/smuggled snapshot marker pairs before appending the single canonical
        // reauth digest block so agent-authored Markdown cannot inject duplicate markers (#1).
        let base_spec = strip_all_frozen_dag_snapshot_markers(&package.spec_summary_md);

        let mut digest_lines = vec![
            FROZEN_DAG_START_MARKER.to_string(),
            "### Frozen Live DAG Snapshot (Pre-Approval Reauthorization)".to_string(),
            format!("- live_dag_sha256: `{live_dag_sha256}`"),
        ];
        for child in &snapshot_children {
            digest_lines.push(format!(
                "- #{} (`{}`): body_sha256=`{}` contract_sha256=`{}`",
                child.issue_number,
                child.node_slug,
                child.issue_body_sha256,
                child.contract_sha256
            ));
        }
        digest_lines.push(FROZEN_DAG_END_MARKER.to_string());
        let digest_block = digest_lines.join("\n");
        package.spec_summary_md = if base_spec.is_empty() {
            digest_block
        } else {
            format!("{base_spec}\n\n{digest_block}")
        };
        package.ticket_dag = live_ticket_dag;
        package.verification_contracts = updated_contracts;
        package.plan_sha256 = compute_feature_plan_sha256(
            planning_revision,
            &package.spec_summary_md,
            &package.ticket_dag,
        );

        let bytes = serde_json::to_vec_pretty(&parent_snapshot).map_err(|err| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "failed to serialize pre-approval reauth parent DAG snapshot: {err}"
            ))))
        })?;
        // Persist immutably keyed by `package.plan_sha256` (#6) so a later capture can NEVER
        // silently replace an earlier operator-reviewed snapshot, and also update the legacy path.
        let plan_bound_snap_path = parent_dag_snapshot_path_for_plan(
            &self.cfg.state_dir,
            owner,
            repo,
            parent_issue_number,
            &package.plan_sha256,
        );
        atomic_write_json_bytes(&plan_bound_snap_path, &bytes).map_err(|err| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "failed to persist plan-bound pre-approval reauth parent DAG snapshot: {err}"
            ))))
        })?;
        let parent_snap_path =
            parent_dag_snapshot_path(&self.cfg.state_dir, owner, repo, parent_issue_number);
        atomic_write_json_bytes(&parent_snap_path, &bytes).map_err(|err| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "failed to persist pre-approval reauth parent DAG snapshot: {err}"
            ))))
        })?;
        Ok(())
    }

    /// Fail-closed verification run during `RecordApprovedPlanSnapshot` (#6):
    /// NEVER captures or trusts live GitHub bodies after approval! Instead, verifies that the
    /// pre-approval `FrozenParentDagSnapshot` already exists on disk, matches `ticket_dag`, matches
    /// `plan_sha256`, and that live GitHub child bodies/titles/contracts/edges have NOT mutated!
    #[allow(clippy::too_many_arguments)]
    async fn verify_pre_approval_frozen_parent_dag_snapshot(
        &self,
        owner: &str,
        repo: &str,
        parent_issue_number: u64,
        planning_revision: u64,
        plan_sha256: &str,
        spec_summary_md: &str,
        ticket_dag: &[CheckpointTicketNode],
    ) -> Result<(), ActivityError> {
        let expected_dag_sha = extract_frozen_live_dag_sha256(spec_summary_md).map_err(|reason| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "RecordApprovedPlanSnapshot failed closed: {reason}"
            ))))
        })?;
        let plan_bound_snap_path = if !plan_sha256.trim().is_empty() {
            Some(parent_dag_snapshot_path_for_plan(
                &self.cfg.state_dir,
                owner,
                repo,
                parent_issue_number,
                plan_sha256,
            ))
        } else {
            None
        };
        let digest_bound_snap_path = expected_dag_sha.as_deref().map(|dag_sha| {
            parent_dag_snapshot_path_for_digest(
                &self.cfg.state_dir,
                owner,
                repo,
                parent_issue_number,
                dag_sha,
            )
        });
        let parent_snap_path = if let Some(p) = plan_bound_snap_path.as_ref().filter(|p| p.exists())
        {
            p.clone()
        } else if let Some(dp) = digest_bound_snap_path.as_ref().filter(|p| p.exists()) {
            dp.clone()
        } else {
            parent_dag_snapshot_path(&self.cfg.state_dir, owner, repo, parent_issue_number)
        };
        let raw_parent = fs::read_to_string(&parent_snap_path).map_err(|err| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "RecordApprovedPlanSnapshot refused to trust unreviewed post-approval GitHub state: pre-approval FrozenParentDagSnapshot missing or unreadable at '{}': {err}",
                parent_snap_path.display()
            ))))
        })?;
        let parent_snap: FrozenParentDagSnapshot =
            serde_json::from_str(&raw_parent).map_err(|err| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "RecordApprovedPlanSnapshot failed closed: corrupt pre-approval FrozenParentDagSnapshot at '{}': {err}",
                    parent_snap_path.display()
                ))))
            })?;
        if parent_snap.parent_issue_number != parent_issue_number {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "RecordApprovedPlanSnapshot failed closed: FrozenParentDagSnapshot parent #{} does not match #{parent_issue_number}",
                    parent_snap.parent_issue_number
                )),
            )));
        }
        let actual_snap_dag_sha = compute_live_decompose_dag_sha256(&parent_snap.children);
        if !parent_snap.live_dag_sha256.is_empty()
            && actual_snap_dag_sha != parent_snap.live_dag_sha256
        {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "RecordApprovedPlanSnapshot failed closed: FrozenParentDagSnapshot internal digest mismatch (stored '{}', recomputed '{actual_snap_dag_sha}')",
                    parent_snap.live_dag_sha256
                )),
            )));
        }
        if let Some(expected_dag_sha) = expected_dag_sha
            && actual_snap_dag_sha != expected_dag_sha
        {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "RecordApprovedPlanSnapshot failed closed: FrozenParentDagSnapshot body digest '{actual_snap_dag_sha}' does not match approved spec digest '{expected_dag_sha}' (#6)"
                )),
            )));
        }
        if !plan_sha256.trim().is_empty() {
            let expected_sha =
                compute_feature_plan_sha256(planning_revision, spec_summary_md, ticket_dag);
            if expected_sha != plan_sha256 {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "RecordApprovedPlanSnapshot failed closed: plan_sha256 '{plan_sha256}' does not match canonical digest '{expected_sha}'"
                    )),
                )));
            }
        }
        if ticket_dag.is_empty() {
            return Ok(());
        }

        let (subs, _) = self
            .collect_parent_sub_issues(owner, repo, parent_issue_number)
            .await?;
        let subs_by_num: BTreeMap<u64, &SubIssueSummary> =
            subs.iter().map(|s| (s.number, s)).collect();
        let mut live_snapshots = Vec::with_capacity(ticket_dag.len());
        let mut approved_nums = Vec::with_capacity(ticket_dag.len());
        for node in ticket_dag {
            approved_nums.push(node.issue_number);
            let Some(&sub) = subs_by_num.get(&node.issue_number) else {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "RecordApprovedPlanSnapshot failed closed: child #{} missing on GitHub",
                        node.issue_number
                    )),
                )));
            };
            let Some(marker) = parse_decompose_marker(&sub.body) else {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "RecordApprovedPlanSnapshot failed closed: child #{} missing decompose marker",
                        node.issue_number
                    )),
                )));
            };
            if marker.parent_issue_number != parent_issue_number {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "RecordApprovedPlanSnapshot failed closed: child #{} marker points to parent #{} instead of #{parent_issue_number}",
                        node.issue_number, marker.parent_issue_number
                    )),
                )));
            }
            let parsed_contract = parse_verification_contract(&sub.body)
                .map_err(|err| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "RecordApprovedPlanSnapshot failed closed: child #{} invalid VerificationContract: {err}",
                        node.issue_number
                    ))))
                })?
                .ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "RecordApprovedPlanSnapshot failed closed: child #{} missing VerificationContract",
                        node.issue_number
                    ))))
                })?;
            let mut deps = self
                .fetch_live_blocked_by_deps(
                    owner,
                    repo,
                    sub.number,
                    "list_blocked_by_dependencies(verify_approved_plan_snapshot)",
                )
                .await?
                .map(|list| list.into_iter().map(|d| d.number).collect::<Vec<_>>())
                .unwrap_or_default();
            deps.sort_unstable();
            deps.dedup();
            live_snapshots.push(LiveDecomposeChildSnapshot {
                issue_number: node.issue_number,
                node_slug: marker.node_slug,
                title: sub.title.clone(),
                issue_body_sha256: compute_issue_body_sha256(&sub.body),
                contract_sha256: parsed_contract.contract_sha256,
                blocked_by_issue_numbers: deps,
            });
        }
        verify_live_decompose_dag_integrity(&approved_nums, &parent_snap.children, &live_snapshots)
            .map_err(|reason| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "RecordApprovedPlanSnapshot failed closed (post-approval DAG mutation): {reason}"
                ))))
            })?;
        // Pin verified snapshot under immutable plan-bound key if not already present (covers Autonomous).
        if let Some(plan_path) = plan_bound_snap_path
            && !plan_path.exists()
            && let Ok(snap_bytes) = serde_json::to_vec_pretty(&parent_snap)
        {
            atomic_write_json_bytes(&plan_path, &snap_bytes).map_err(|err| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "RecordApprovedPlanSnapshot failed to pin plan-bound snapshot: {err}"
                ))))
            })?;
        }
        Ok(())
    }

    async fn reject_legacy_approve_on_feature_parent(
        &self,
        project_id: &str,
        owner: &str,
        repo: &str,
        parent_issue_number: u64,
        workitem_id: &str,
    ) -> Result<(), ActivityError> {
        let ledger_matches_feature = {
            let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
            guard
                .list_feature_requests(Some(project_id), 200)
                .unwrap_or_default()
                .into_iter()
                .any(|f| {
                    (parent_issue_number > 0 && f.parent_issue_number == parent_issue_number)
                        || f.workitem_id == workitem_id
                })
        };
        if ledger_matches_feature {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "rejected legacy `/tsf approve-plan` (plan_authorization=None) on feature parent #{parent_issue_number}: feature plans require immutable Checkpoint / approve_feature_plan authorization"
                )),
            )));
        }

        match self
            .cfg
            .github
            .get_issue(owner, repo, parent_issue_number)
            .await
        {
            Ok(parent_issue) => {
                let has_feature_label = parent_issue
                    .labels
                    .iter()
                    .any(|l| l.eq_ignore_ascii_case("tsf:feature"));
                let has_feature_marker = parent_issue.body.contains("<!-- tsf-feature-request");
                if has_feature_label || has_feature_marker {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!(
                            "rejected legacy `/tsf approve-plan` (plan_authorization=None) on `tsf:feature` parent #{parent_issue_number}: feature plans require immutable PlanAuthorization"
                        )),
                    )));
                }
            }
            Err(GitHubError::Api { status: 501, .. }) => {}
            Err(err) => {
                return Err(github_error_to_activity_error(
                    "get_issue(approve_plan_feature_guard)",
                    err,
                ));
            }
        }
        Ok(())
    }

    async fn verify_human_blocker_impl(
        &self,
        input: VerifyHumanBlockerInput,
    ) -> Result<VerifyHumanBlockerOutput, ActivityError> {
        let blocker_id = input.blocker.blocker_id.clone();
        if let Err(errs) = input.blocker.validate() {
            return Ok(VerifyHumanBlockerOutput {
                blocker_id,
                verified: false,
                detail: format!("invalid HumanOnlyBlocker: {}", errs.join("; ")),
            });
        }
        if let Err(err) = input.requirement.validate() {
            return Ok(VerifyHumanBlockerOutput {
                blocker_id,
                verified: false,
                detail: format!("invalid VerificationRequirement: {err}"),
            });
        }
        if input.blocker.verification != input.requirement {
            return Ok(VerifyHumanBlockerOutput {
                blocker_id,
                verified: false,
                detail: "VerificationRequirement mismatch between blocker and verification request"
                    .into(),
            });
        }

        match &input.requirement {
            VerificationRequirement::CredentialPresent { account } => {
                let acct = account.trim();
                let res = if let Some(store) = &self.secret_store {
                    store.read_secret(acct)
                } else {
                    FactoryKeychain::in_dir(&self.cfg.state_dir).read_secret(acct)
                };
                match res {
                    Ok(secret_bytes) if !secret_bytes.is_empty() => Ok(VerifyHumanBlockerOutput {
                        blocker_id,
                        verified: true,
                        detail: format!(
                            "Keychain secret account '{acct}' verified present ({} bytes)",
                            secret_bytes.len()
                        ),
                    }),
                    Ok(_) => Ok(VerifyHumanBlockerOutput {
                        blocker_id,
                        verified: false,
                        detail: format!("Keychain secret account '{acct}' is empty"),
                    }),
                    Err(err) => Ok(VerifyHumanBlockerOutput {
                        blocker_id,
                        verified: false,
                        detail: format!("Keychain secret account '{acct}' unavailable: {err}"),
                    }),
                }
            }
            VerificationRequirement::DoctorCheckPass { check_name } => {
                let check = self.run_host_doctor_check(check_name).await;
                let verified = check.status == CheckStatus::Pass;
                Ok(VerifyHumanBlockerOutput {
                    blocker_id,
                    verified,
                    detail: format!(
                        "doctor check '{}' {:?}: {}",
                        check.name, check.status, check.detail
                    ),
                })
            }
            VerificationRequirement::CommandProbe {
                description,
                probe_id,
            } => {
                let check = self.run_host_command_probe(probe_id, description).await;
                let verified = check.status == CheckStatus::Pass;
                Ok(VerifyHumanBlockerOutput {
                    blocker_id,
                    verified,
                    detail: format!(
                        "command probe '{}' ({description}) {:?}: {}",
                        probe_id, check.status, check.detail
                    ),
                })
            }
            VerificationRequirement::OperatorConfirmation { confirmation_key } => {
                let has_note = !input.resolution_note.trim().is_empty();
                let has_principal = input
                    .resolved_by_principal
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty());
                if input.operator_confirmation_passed && has_note && has_principal {
                    Ok(VerifyHumanBlockerOutput {
                        blocker_id,
                        verified: true,
                        detail: format!(
                            "operator confirmation '{}' attested by '{}'",
                            confirmation_key,
                            input.resolved_by_principal.as_deref().unwrap_or("")
                        ),
                    })
                } else {
                    Ok(VerifyHumanBlockerOutput {
                        blocker_id,
                        verified: false,
                        detail: format!(
                            "operator confirmation '{confirmation_key}' rejected: requires operator_confirmation_passed=true, non-empty resolution_note (present={has_note}), and non-empty resolved_by_principal (present={has_principal})"
                        ),
                    })
                }
            }
        }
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
            effort: Some(
                tsf_policy::harness::infer_ledger_effort(input.harness, input.model.as_deref())
                    .into(),
            ),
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
            findings_text: fault_code
                .map(|f| f.as_str().to_string())
                .unwrap_or_default(),
            check_excerpt: String::new(),
            tool_signatures: String::new(),
        };
        guard.upsert_run(&record, Some(&fts)).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "RunsLedger::upsert_run(decompose) failed: {e}"
            ))))
        })?;

        if emit_ops_fault_event && let Some(fc) = fault_code {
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
        kickoff_frontier_children_with_trigger(
            trigger.as_ref(),
            delivery_prefix,
            project_id,
            owner,
            repo,
            autonomy_mode,
            default_pool,
            max_project_workitems,
            operator_login,
            base_branch,
            branch_prefix,
            frontier,
        )
        .await
    }

    fn validate_decompose_tracker_binding(
        &self,
        project_id: &str,
        owner: &str,
        repo: &str,
        tracker: Option<&dyn TicketTracker>,
    ) -> Result<(GitHostId, Option<GitHostAdapterKind>), ActivityError> {
        let projects_path = self.cfg.state_dir.join("projects.toml");
        let host_toml_path = self.cfg.state_dir.join("host.toml");

        let load_host_cfg = || -> Result<Option<HostConfig>, ActivityError> {
            if !host_toml_path.exists() {
                return Ok(None);
            }
            let raw = fs::read_to_string(&host_toml_path).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Decompose cannot load '{}' to verify ticket_tracker/git_host binding (failing closed): {e}",
                    host_toml_path.display()
                ))))
            })?;
            HostConfig::from_toml_str(&raw).map(Some).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Decompose invalid host.toml '{}' (failing closed): {e}",
                    host_toml_path.display()
                ))))
            })
        };

        if let Some(tracker) = tracker {
            let raw = fs::read_to_string(&projects_path).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Decompose cannot load '{}' to verify project ticket_tracker binding (failing closed): {e}",
                    projects_path.display()
                ))))
            })?;
            let projects_cfg = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Decompose invalid projects.toml '{}' (failing closed): {e}",
                    projects_path.display()
                ))))
            })?;
            let Some(project) = projects_cfg
                .projects
                .iter()
                .find(|p| p.project_id == project_id)
            else {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "Decompose project '{project_id}' is not enrolled in '{}' (failing closed)",
                        projects_path.display()
                    )),
                )));
            };
            if !project.enabled {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!(
                        "Decompose project '{project_id}' is disabled (`enabled = false`); refusing TicketTracker reconciliation"
                    ))
                    .type_name(tsf_policy::fault::PROJECT_DISABLED_ERROR_TYPE.to_string())
                    .non_retryable(true)
                    .build(),
                )));
            }
            let repo_entry = match project.resolve_repo_for_host(None, owner, repo) {
                Ok(Some(entry)) => entry,
                Err(ambig) => {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!("Decompose {ambig}")),
                    )));
                }
                Ok(None) => {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!(
                            "Decompose repository '{owner}/{repo}' is not enrolled in project '{project_id}' (failing closed)"
                        )),
                    )));
                }
            };

            let configured_tracker = project.effective_ticket_tracker_id();
            if tracker.tracker_id() != &configured_tracker {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "Decompose TicketTracker adapter '{}' does not match project '{project_id}' configured ticket_tracker '{configured_tracker}'",
                        tracker.tracker_id()
                    )),
                )));
            }

            let configured_git_host = repo_entry.effective_git_host_id();
            let git_host_adapter_kind = if let Some(host_cfg) = load_host_cfg()? {
                let trackers = host_cfg.effective_ticket_trackers();
                let tracker_cfg = trackers.get(&configured_tracker).ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!(
                            "Decompose project '{project_id}' references ticket_tracker '{configured_tracker}' which is not configured in '{}'",
                            host_toml_path.display()
                        ),
                    )))
                })?;
                if tracker.adapter_kind() != tracker_cfg.adapter {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!(
                            "Decompose TicketTracker adapter kind '{}' does not match host.toml [ticket_trackers.{configured_tracker}] adapter '{}'",
                            tracker.adapter_kind().as_str(),
                            tracker_cfg.adapter.as_str()
                        )),
                    )));
                }
                if tracker_cfg.adapter != TicketTrackerAdapterKind::Github {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!(
                            "Decompose requires a GitHub TicketTracker adapter because LiveDecomposeExecutor still executes GitHub issue/label/comment mutations; refusing non-GitHub ticket_tracker '{configured_tracker}' (adapter '{}')",
                            tracker_cfg.adapter.as_str()
                        )),
                    )));
                }
                let hosts = host_cfg.effective_git_hosts();
                let host_entry = hosts.get(&configured_git_host).ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!(
                            "Decompose repository '{owner}/{repo}' references git_host '{configured_git_host}' which is not configured in '{}'",
                            host_toml_path.display()
                        ),
                    )))
                })?;
                Some(host_entry.adapter)
            } else {
                if configured_tracker != TicketTrackerId::github()
                    && tracker.adapter_kind() == TicketTrackerAdapterKind::Github
                {
                    // Non-default tracker ID requires explicit host.toml verification.
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!(
                            "Decompose project '{project_id}' configures non-default ticket_tracker '{configured_tracker}' without host.toml configuration"
                        )),
                    )));
                }
                None
            };

            // LiveDecomposeExecutor's ValidPlan (post-reconcile comments/labels), approve_decompose_plan,
            // reconcile_feature_frontier, and ensure_feature_parent_issue still execute direct GitHub
            // surface mutations, so reject non-GitHub TicketTracker adapters upfront (`#129` R4 P1 #3).
            if tracker.adapter_kind() != TicketTrackerAdapterKind::Github
                || configured_tracker != TicketTrackerId::github()
            {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "Decompose requires the GitHub TicketTracker adapter because LiveDecomposeExecutor still executes GitHub issue/label/comment mutations; refusing non-GitHub ticket_tracker '{configured_tracker}' (adapter '{}')",
                        tracker.adapter_kind().as_str()
                    )),
                )));
            }

            return Ok((configured_git_host, git_host_adapter_kind));
        }

        // Legacy fallback without an injected `TicketTracker` still validates `projects.toml` / `host.toml`
        // when present so a project configured for a non-GitHub tracker or ambiguous same-slug repo
        // NEVER silently targets GitHub (`#129` R4 P2 #3).
        if projects_path.exists() {
            let raw = fs::read_to_string(&projects_path).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Decompose cannot load '{}' (failing closed): {e}",
                    projects_path.display()
                ))))
            })?;
            let projects_cfg = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Decompose invalid projects.toml '{}' (failing closed): {e}",
                    projects_path.display()
                ))))
            })?;
            if let Some(project) = projects_cfg
                .projects
                .iter()
                .find(|p| p.project_id == project_id)
            {
                if !project.enabled {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::builder(format!(
                            "Decompose project '{project_id}' is disabled (`enabled = false`); refusing Decompose execution"
                        ))
                        .type_name(tsf_policy::fault::PROJECT_DISABLED_ERROR_TYPE.to_string())
                        .non_retryable(true)
                        .build(),
                    )));
                }
                let repo_entry = match project.resolve_repo_for_host(None, owner, repo) {
                    Ok(Some(entry)) => entry,
                    Err(ambig) => {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!("Decompose {ambig}")),
                        )));
                    }
                    Ok(None) => {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "Decompose repository '{owner}/{repo}' is not enrolled in project '{project_id}' (failing closed)"
                            )),
                        )));
                    }
                };
                let configured_tracker = project.effective_ticket_tracker_id();
                if configured_tracker != TicketTrackerId::github() {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!(
                            "Decompose project '{project_id}' configures non-GitHub ticket_tracker '{configured_tracker}' without a matching TicketTracker adapter"
                        )),
                    )));
                }
                let configured_git_host = repo_entry.effective_git_host_id();
                let git_host_adapter_kind = if let Some(host_cfg) = load_host_cfg()? {
                    let trackers = host_cfg.effective_ticket_trackers();
                    let tracker_cfg = trackers.get(&configured_tracker).ok_or_else(|| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!(
                                "Decompose project '{project_id}' references ticket_tracker '{configured_tracker}' which is not configured in '{}'",
                                host_toml_path.display()
                            ),
                        )))
                    })?;
                    if tracker_cfg.adapter != TicketTrackerAdapterKind::Github {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "Decompose project '{project_id}' ticket_tracker '{configured_tracker}' uses non-GitHub adapter '{}' without a matching TicketTracker adapter",
                                tracker_cfg.adapter.as_str()
                            )),
                        )));
                    }
                    let hosts = host_cfg.effective_git_hosts();
                    let host_entry = hosts.get(&configured_git_host).ok_or_else(|| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!(
                                "Decompose repository '{owner}/{repo}' references git_host '{configured_git_host}' which is not configured in '{}'",
                                host_toml_path.display()
                            ),
                        )))
                    })?;
                    Some(host_entry.adapter)
                } else {
                    None
                };
                return Ok((configured_git_host, git_host_adapter_kind));
            }
        }

        Ok((GitHostId::github(), None))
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
        let mut combined_by_number: BTreeMap<u64, SubIssueSummary> =
            linked.into_iter().map(|i| (i.number, i)).collect();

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
            if input.parent_issue_number == 0 {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(
                        "fetch_decompose_context refused parent_issue_number == 0; provision a real GitHub parent issue first",
                    ),
                )));
            }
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
                    ..Default::default()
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
            // Phase 4B (`#129` R3 P1 #2, R4 P1 #3): validate project's configured `ticket_tracker` +
            // `host.toml` adapter binding BEFORE dispatching ANY external effect (including
            // `InvalidPlan`, `QuotaPaused`, `Fault`, and `ValidPlan`).
            let (configured_git_host, _) = self.validate_decompose_tracker_binding(
                &input.project_id,
                &input.owner,
                &input.repo,
                self.ticket_tracker.as_deref(),
            )?;

            let ensure_github_surface_allowed = |op: &str| -> Result<(), ActivityError> {
                if let Some(tracker) = &self.ticket_tracker
                    && (tracker.adapter_kind() != TicketTrackerAdapterKind::Github
                        || tracker.tracker_id() != &TicketTrackerId::github())
                {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!(
                            "Decompose {op} cannot execute GitHub issue/comment mutations against non-GitHub ticket_tracker '{}'",
                            tracker.tracker_id()
                        )),
                    )));
                }
                Ok(())
            };

            match &input.effect {
                DecomposeEffectKind::Plan {
                    plan,
                    autonomy_mode,
                    max_project_workitems,
                    default_pool,
                    base_branch,
                    branch_prefix,
                    operator_login,
                    prompt_rev: _,
                    issue_body_sha256: _,
                    plan_authorization,
                } => {
                    let repo_ci_cfg = BareMirrorStore::in_state_dir(&self.cfg.state_dir)
                        .read_blob(&input.owner, &input.repo, "HEAD", ".tsf.toml")
                        .ok()
                        .flatten()
                        .and_then(|b| String::from_utf8(b).ok())
                        .and_then(|s| RepoConfig::from_toml_str(&s).ok())
                        .map(|c| c.ci_automation);
                    let order =
                        match topological_order_children_with_ci_config(plan, repo_ci_cfg.as_ref())
                        {
                        Ok(ord) => ord,
                        Err(errs) => {
                            ensure_github_surface_allowed("InvalidPlan")?;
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
                                live_dag_sha256: None,
                            });
                        }
                    };

                    let mut did_first_mutation = false;
                    let mut resolved_by_slug: BTreeMap<String, SubIssueSummary> = BTreeMap::new();
                    let mut reconciled_nodes: Vec<ReconciledDecomposeNodeSummary> =
                        Vec::with_capacity(order.len());
                    let target_label = initial_decompose_child_label_with_plan_auth(
                        *autonomy_mode,
                        plan_authorization.clone(),
                    );
                    let should_promote_immediately = plan_auth_promotes_immediately(
                        *autonomy_mode,
                        plan_authorization.as_ref(),
                    );

                    if let Some(tracker) = &self.ticket_tracker {
                        let repo_slug = format!("{}/{}", input.owner, input.repo);
                        let repository = RepositoryRef {
                            git_host: configured_git_host,
                            repository: repo_slug.clone(),
                            web_url: None,
                        };
                        let parent_ticket = TicketRef {
                            tracker: tracker.tracker_id().clone(),
                            ticket_id: format!("{repo_slug}#{}", input.parent_issue_number),
                            display_key: format!("#{}", input.parent_issue_number),
                            web_url: Some(tracker.ticket_web_url(
                                &repo_slug,
                                &input.parent_issue_number.to_string(),
                            )),
                        };
                        let stable_key_for = |slug: &str| {
                            format!("decompose:{}:{slug}", input.parent_issue_number)
                        };
                        let create_labels: Vec<String> = if should_promote_immediately {
                            Vec::new()
                        } else {
                            vec![target_label.into()]
                        };

                        let initial_items: Vec<PlannedTicketItem> = order
                            .iter()
                            .map(|&child_idx| {
                                let child = &plan.children[child_idx];
                                let contract = child
                                    .contract
                                    .as_ref()
                                    .expect("topological_order_children verified contract presence");
                                let body = render_decomposed_child_issue_body(
                                    input.parent_issue_number,
                                    child,
                                    contract,
                                    &[],
                                );
                                PlannedTicketItem {
                                    stable_key: stable_key_for(&child.id),
                                    title: child.title.clone(),
                                    body,
                                    labels: create_labels.clone(),
                                    blocked_by_keys: child
                                        .depends_on
                                        .iter()
                                        .map(|dep| stable_key_for(dep))
                                        .collect(),
                                }
                            })
                            .collect();

                        let receipt = tracker
                            .reconcile_plan(&AuthorizedTicketPlan {
                                repository: repository.clone(),
                                parent: parent_ticket.clone(),
                                items: initial_items,
                                authority: AuthorityContext::Factory,
                            })
                            .await
                            .map_err(|err| {
                                ticket_tracker_error_to_activity_error("reconcile_plan", err)
                            })?;

                        let _dep_snapshot = tracker
                            .reconcile_dependencies(&parent_ticket)
                            .await
                            .map_err(|err| {
                                ticket_tracker_error_to_activity_error(
                                    "reconcile_dependencies",
                                    err,
                                )
                            })?;

                        let parse_ticket_num = |raw: &str| -> Option<u64> {
                            raw.rsplit_once('#')
                                .map(|(_, n)| n)
                                .unwrap_or(raw)
                                .trim()
                                .parse::<u64>()
                                .ok()
                        };
                        let created_nums: BTreeSet<u64> = receipt
                            .created_tickets
                            .iter()
                            .filter_map(|t| parse_ticket_num(&t.ticket_id))
                            .collect();

                        let db_ids_by_num: BTreeMap<u64, u64> = self
                            .collect_parent_sub_issues(
                                &input.owner,
                                &input.repo,
                                input.parent_issue_number,
                            )
                            .await
                            .map(|(subs, _)| subs.into_iter().map(|s| (s.number, s.id)).collect())
                            .unwrap_or_default();

                        for ticket_ref in receipt
                            .created_tickets
                            .iter()
                            .chain(receipt.updated_tickets.iter())
                        {
                            let Some(num) = parse_ticket_num(&ticket_ref.ticket_id) else {
                                continue;
                            };
                            let qualified_ref = TicketRef {
                                tracker: ticket_ref.tracker.clone(),
                                ticket_id: if ticket_ref.ticket_id.contains('#') {
                                    ticket_ref.ticket_id.clone()
                                } else {
                                    format!("{repo_slug}#{num}")
                                },
                                display_key: ticket_ref.display_key.clone(),
                                web_url: ticket_ref.web_url.clone().or_else(|| {
                                    Some(tracker.ticket_web_url(&repo_slug, &num.to_string()))
                                }),
                            };
                            let snap = tracker.read(&qualified_ref).await.map_err(|err| {
                                ticket_tracker_error_to_activity_error("read", err)
                            })?;
                            if let Some(marker) = parse_decompose_marker(&snap.body)
                                && marker.parent_issue_number == input.parent_issue_number
                            {
                                let db_id = db_ids_by_num.get(&num).copied().unwrap_or(num);
                                resolved_by_slug.insert(
                                    marker.node_slug,
                                    SubIssueSummary {
                                        id: db_id,
                                        number: num,
                                        title: snap.title,
                                        body: snap.body,
                                        state: snap.state,
                                        labels: snap.labels,
                                    },
                                );
                            }
                        }

                        // If any child has blockers (intra-plan or cross-epic external_blocked_by),
                        // stamp concrete `#blocker` numbers into its body via an idempotent second
                        // `TicketTracker::reconcile_plan` pass so live ticket bodies match the
                        // frozen DAG digest.
                        let mut restamp_items = Vec::new();
                        for &child_idx in &order {
                            let child = &plan.children[child_idx];
                            if child.depends_on.is_empty() && child.external_blocked_by.is_empty() {
                                continue;
                            }
                            let contract = child
                                .contract
                                .as_ref()
                                .expect("topological_order_children verified contract presence");
                            let mut blocker_issue_numbers: Vec<u64> = child
                                .depends_on
                                .iter()
                                .filter_map(|dep_slug| {
                                    resolved_by_slug.get(dep_slug).map(|s| s.number)
                                })
                                .collect();
                            for &ext_num in &child.external_blocked_by {
                                if let Ok(n) = u64::try_from(ext_num)
                                    && n > 0
                                    && n != input.parent_issue_number
                                    && !blocker_issue_numbers.contains(&n)
                                {
                                    blocker_issue_numbers.push(n);
                                }
                            }
                            if blocker_issue_numbers.is_empty() {
                                continue;
                            }
                            let stamped = render_decomposed_child_issue_body(
                                input.parent_issue_number,
                                child,
                                contract,
                                &blocker_issue_numbers,
                            );
                            let current_body = resolved_by_slug
                                .get(&child.id)
                                .map(|s| s.body.as_str())
                                .unwrap_or_default();
                            if !current_body.contains(&stamped) {
                                restamp_items.push(PlannedTicketItem {
                                    stable_key: stable_key_for(&child.id),
                                    title: child.title.clone(),
                                    body: stamped,
                                    labels: create_labels.clone(),
                                    blocked_by_keys: child
                                        .depends_on
                                        .iter()
                                        .map(|dep| stable_key_for(dep))
                                        .collect(),
                                });
                            }
                        }
                        if !restamp_items.is_empty() {
                            let _ = tracker
                                .reconcile_plan(&AuthorizedTicketPlan {
                                    repository,
                                    parent: parent_ticket,
                                    items: restamp_items,
                                    authority: AuthorityContext::Factory,
                                })
                                .await
                                .map_err(|err| {
                                    ticket_tracker_error_to_activity_error(
                                        "reconcile_plan(restamp)",
                                        err,
                                    )
                                })?;
                            for &child_idx in &order {
                                let child = &plan.children[child_idx];
                                if child.depends_on.is_empty()
                                    && child.external_blocked_by.is_empty()
                                {
                                    continue;
                                }
                                if let Some(entry) = resolved_by_slug.get_mut(&child.id) {
                                    let q_ref = TicketRef {
                                        tracker: tracker.tracker_id().clone(),
                                        ticket_id: format!("{repo_slug}#{}", entry.number),
                                        display_key: format!("#{}", entry.number),
                                        web_url: Some(tracker.ticket_web_url(
                                            &repo_slug,
                                            &entry.number.to_string(),
                                        )),
                                    };
                                    if let Ok(snap) = tracker.read(&q_ref).await {
                                        entry.body = snap.body;
                                        entry.title = snap.title;
                                        entry.labels = snap.labels;
                                    }
                                }
                            }
                        }

                        // Wire native GitHub `blocked_by` edges for cross-epic `external_blocked_by`
                        // references (Fix #60), since `TicketTracker::reconcile_plan` only links
                        // intra-plan `stable_key` dependencies.
                        let mut external_issue_db_ids: BTreeMap<u64, Option<u64>> = BTreeMap::new();
                        let mut did_first_ext_mutation = false;
                        for &child_idx in &order {
                            let child = &plan.children[child_idx];
                            if child.external_blocked_by.is_empty() {
                                continue;
                            }
                            let Some(child_summary) = resolved_by_slug.get(&child.id) else {
                                continue;
                            };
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
                                    github_error_to_activity_error(
                                        "list_blocked_by_dependencies(external)",
                                        err,
                                    )
                                })?;
                            let mut existing_blocker_ids: BTreeSet<u64> =
                                existing_blockers.iter().map(|b| b.id).collect();
                            for &ext_num_i64 in &child.external_blocked_by {
                                let Ok(ext_num) = u64::try_from(ext_num_i64) else {
                                    continue;
                                };
                                if ext_num == 0
                                    || ext_num == child_summary.number
                                    || ext_num == input.parent_issue_number
                                {
                                    continue;
                                }
                                let cached_id = if let Some(&entry) =
                                    external_issue_db_ids.get(&ext_num)
                                {
                                    entry
                                } else {
                                    let fetched = self
                                        .cfg
                                        .github
                                        .get_issue_database_id(&input.owner, &input.repo, ext_num)
                                        .await
                                        .map_err(|err| {
                                            github_error_to_activity_error(
                                                "get_issue_database_id(external)",
                                                err,
                                            )
                                        })?;
                                    external_issue_db_ids.insert(ext_num, fetched);
                                    fetched
                                };
                                if let Some(ext_db_id) = cached_id
                                    && existing_blocker_ids.insert(ext_db_id)
                                {
                                    self.pace_before_next_mutation(&mut did_first_ext_mutation)
                                        .await;
                                    self.cfg
                                        .github
                                        .add_blocked_by_dependency(
                                            &input.owner,
                                            &input.repo,
                                            child_summary.number,
                                            ext_db_id,
                                        )
                                        .await
                                        .map_err(|err| {
                                            github_error_to_activity_error(
                                                "add_blocked_by_dependency(external)",
                                                err,
                                            )
                                        })?;
                                }
                            }
                        }

                        for &child_idx in &order {
                            let child = &plan.children[child_idx];
                            let contract = child
                                .contract
                                .as_ref()
                                .expect("topological_order_children verified contract presence");
                            let contract_sha256 = compute_contract_sha256(contract);
                            let mut blocker_issue_numbers: Vec<u64> = child
                                .depends_on
                                .iter()
                                .filter_map(|dep_slug| {
                                    resolved_by_slug.get(dep_slug).map(|s| s.number)
                                })
                                .collect();
                            for &ext_num in &child.external_blocked_by {
                                if let Ok(n) = u64::try_from(ext_num)
                                    && n > 0
                                    && n != input.parent_issue_number
                                    && !blocker_issue_numbers.contains(&n)
                                {
                                    blocker_issue_numbers.push(n);
                                }
                            }
                            let Some(summary) = resolved_by_slug.get(&child.id) else {
                                return Err(ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "TicketTracker::reconcile_plan did not return reconciled ticket for child '{}'",
                                        child.id
                                    )),
                                )));
                            };
                            reconciled_nodes.push(ReconciledDecomposeNodeSummary {
                                node_slug: child.id.clone(),
                                issue_number: summary.number,
                                issue_database_id: summary.id,
                                title: child.title.clone(),
                                created: created_nums.contains(&summary.number),
                                blocked_by_issue_numbers: blocker_issue_numbers,
                                initial_label: target_label.into(),
                                contract_sha256,
                            });
                        }
                    } else {
                        let (existing_subs, linked_sub_issue_ids) = self
                            .collect_parent_sub_issues(
                                &input.owner,
                                &input.repo,
                                input.parent_issue_number,
                            )
                            .await?;

                        let mut existing_by_slug: BTreeMap<String, SubIssueSummary> =
                            BTreeMap::new();
                        for sub in existing_subs {
                            if let Some(marker) = parse_decompose_marker(&sub.body)
                                && marker.parent_issue_number == input.parent_issue_number
                            {
                                existing_by_slug.entry(marker.node_slug).or_insert(sub);
                            }
                        }

                        // Pass 1: Topologically create/reconcile sub-issues and link them via `issue.id`.
                        // When immediately promoting (`PlanAuthorization::{OperatorApproved,PolicyAuthorized}`
                        // or legacy `autonomous_squash`), defer `tsf:ready` until Pass 3 STRICTLY AFTER
                        // `blocked_by` edges are wired so GitHub webhooks never observe an unblocked
                        // `tsf:ready` child early!
                        for &child_idx in &order {
                            let child = &plan.children[child_idx];
                            let contract = child
                                .contract
                                .as_ref()
                                .expect("topological_order_children verified contract presence");
                            let contract_sha256 = compute_contract_sha256(contract);

                            let mut blocker_issue_numbers: Vec<u64> = child
                                .depends_on
                                .iter()
                                .filter_map(|dep_slug| {
                                    resolved_by_slug.get(dep_slug).map(|s| s.number)
                                })
                                .collect();
                            for &ext_num in &child.external_blocked_by {
                                if let Ok(n) = u64::try_from(ext_num)
                                    && n > 0
                                    && n != input.parent_issue_number
                                    && !blocker_issue_numbers.contains(&n)
                                {
                                    blocker_issue_numbers.push(n);
                                }
                            }

                            let stamped_body = render_decomposed_child_issue_body(
                                input.parent_issue_number,
                                child,
                                contract,
                                &blocker_issue_numbers,
                            );

                            let (mut summary, created) = if let Some(existing) =
                                existing_by_slug.get(&child.id)
                            {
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

                                if !should_promote_immediately
                                    && updated.state.eq_ignore_ascii_case("open")
                                    && !updated.labels.iter().any(|l| l == target_label)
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
                                            &[target_label.to_string()],
                                        )
                                        .await
                                        .map_err(|err| {
                                            github_error_to_activity_error(
                                                "add_labels(initial_decompose)",
                                                err,
                                            )
                                        })?;
                                }
                                (updated, false)
                            } else {
                                let create_labels: Vec<String> = if should_promote_immediately {
                                    Vec::new()
                                } else {
                                    vec![target_label.into()]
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
                        let mut external_issue_db_ids: BTreeMap<u64, Option<u64>> = BTreeMap::new();
                        for &child_idx in &order {
                            let child = &plan.children[child_idx];
                            if child.depends_on.is_empty() && child.external_blocked_by.is_empty() {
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
                                    github_error_to_activity_error(
                                        "list_blocked_by_dependencies",
                                        err,
                                    )
                                })?;
                            let mut existing_blocker_ids: BTreeSet<u64> =
                                existing_blockers.iter().map(|b| b.id).collect();

                            for dep_slug in &child.depends_on {
                                let blocker = &resolved_by_slug[dep_slug];
                                if existing_blocker_ids.insert(blocker.id) {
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

                            for &ext_num_i64 in &child.external_blocked_by {
                                let Ok(ext_num) = u64::try_from(ext_num_i64) else {
                                    continue;
                                };
                                if ext_num == 0
                                    || ext_num == child_summary.number
                                    || ext_num == input.parent_issue_number
                                {
                                    continue;
                                }
                                let cached_id = if let Some(&entry) =
                                    external_issue_db_ids.get(&ext_num)
                                {
                                    entry
                                } else {
                                    let fetched = self
                                        .cfg
                                        .github
                                        .get_issue_database_id(&input.owner, &input.repo, ext_num)
                                        .await
                                        .map_err(|err| {
                                            github_error_to_activity_error(
                                                "get_issue_database_id",
                                                err,
                                            )
                                        })?;
                                    external_issue_db_ids.insert(ext_num, fetched);
                                    fetched
                                };
                                if let Some(ext_db_id) = cached_id
                                    && existing_blocker_ids.insert(ext_db_id)
                                {
                                    self.pace_before_next_mutation(&mut did_first_mutation)
                                        .await;
                                    self.cfg
                                        .github
                                        .add_blocked_by_dependency(
                                            &input.owner,
                                            &input.repo,
                                            child_summary.number,
                                            ext_db_id,
                                        )
                                        .await
                                        .map_err(|err| {
                                            github_error_to_activity_error(
                                                "add_blocked_by_dependency(external)",
                                                err,
                                            )
                                        })?;
                                }
                            }
                        }
                    }

                    // Persist frozen reconciled DAG snapshot (titles, bodies, VerificationContracts,
                    // and `blocked_by` edges) so both initial promotion (`approve_decompose_plan`)
                    // and incremental reconciliation (`reconcile_feature_frontier`) detect any
                    // post-approval GitHub mutations fail-closed (Spec §8.3, ADR-0019).
                    let snapshot_children: Vec<LiveDecomposeChildSnapshot> = reconciled_nodes
                        .iter()
                        .map(|node| {
                            let body_sha = resolved_by_slug
                                .get(&node.node_slug)
                                .map(|s| compute_issue_body_sha256(&s.body))
                                .unwrap_or_default();
                            let mut deps = node.blocked_by_issue_numbers.clone();
                            deps.sort_unstable();
                            deps.dedup();
                            LiveDecomposeChildSnapshot {
                                issue_number: node.issue_number,
                                node_slug: node.node_slug.clone(),
                                title: node.title.clone(),
                                issue_body_sha256: body_sha,
                                contract_sha256: node.contract_sha256.clone(),
                                blocked_by_issue_numbers: deps,
                            }
                        })
                        .collect();
                    let parent_snapshot_dag_sha = compute_live_decompose_dag_sha256(&snapshot_children);
                    let parent_snapshot = FrozenParentDagSnapshot {
                        parent_issue_number: input.parent_issue_number,
                        live_dag_sha256: parent_snapshot_dag_sha.clone(),
                        children: snapshot_children,
                    };
                    let bytes = serde_json::to_vec_pretty(&parent_snapshot).map_err(|err| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("failed to serialize frozen parent DAG snapshot: {err}"),
                        )))
                    })?;
                    atomic_write_json_bytes(
                        &parent_dag_snapshot_path_for_digest(
                            &self.cfg.state_dir,
                            &input.owner,
                            &input.repo,
                            input.parent_issue_number,
                            &parent_snapshot_dag_sha,
                        ),
                        &bytes,
                    )
                    .map_err(|err| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("failed to persist digest-bound frozen parent DAG snapshot: {err}"),
                        )))
                    })?;
                    atomic_write_json_bytes(
                        &parent_dag_snapshot_path(
                            &self.cfg.state_dir,
                            &input.owner,
                            &input.repo,
                            input.parent_issue_number,
                        ),
                        &bytes,
                    )
                    .map_err(|err| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("failed to persist frozen parent DAG snapshot: {err}"),
                        )))
                    })?;

                    // Pass 3: When `PlanAuthorization` authorizes promotion (or legacy `autonomous_squash`),
                    // apply `tsf:ready` (strictly AFTER `blocked_by` edges are live!) and kick off
                    // unblocked frontier items (`open_blockers == 0`), ALWAYS preserving the Project's
                    // real `autonomy_mode` on launched child WorkItemWorkflows (ADR-0019).
                    let mut frontier_started = Vec::new();
                    if should_promote_immediately {
                        let parent_sub_numbers: BTreeSet<u64> =
                            reconciled_nodes.iter().map(|n| n.issue_number).collect();
                        let empty_verified = BTreeSet::new();
                        let mut candidates = Vec::with_capacity(order.len());
                        for &child_idx in &order {
                            let child = &plan.children[child_idx];
                            let summary = &resolved_by_slug[&child.id];
                            let is_open = summary.state.eq_ignore_ascii_case("open");
                            let open_blockers = if is_open {
                                let live_deps = if plan_authorization.is_some() {
                                    self.fetch_live_blocked_by_deps(
                                        &input.owner,
                                        &input.repo,
                                        summary.number,
                                        "list_blocked_by_dependencies(autonomous_decompose)",
                                    )
                                    .await?
                                } else {
                                    None
                                };
                                self.count_effective_open_blockers(
                                    &input.owner,
                                    &input.repo,
                                    summary.number,
                                    &parent_sub_numbers,
                                    &empty_verified,
                                    plan_authorization.is_some(),
                                    live_deps.as_deref(),
                                    "count_open_blockers(autonomous_decompose)",
                                )
                                .await?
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

                        let promotion = plan_frontier_promotion_for_authorization(
                            &candidates,
                            plan_authorization.as_ref(),
                        );
                        let unblocked_set: BTreeSet<u64> = promotion
                            .unblocked_frontier
                            .iter()
                            .map(|c| c.issue_number)
                            .collect();
                        let ready_targets: Vec<u64> = if plan_authorization.is_some() {
                            // Spec §8.3: only unblocked approved children receive `tsf:ready` initially;
                            // blocked downstream children wait for parent-owned frontier reconciliation.
                            promotion
                                .add_ready_issue_numbers
                                .iter()
                                .copied()
                                .filter(|num| unblocked_set.contains(num))
                                .collect()
                        } else {
                            promotion.add_ready_issue_numbers.clone()
                        };
                        let intake_removals: Vec<u64> = if plan_authorization.is_some() {
                            promotion
                                .remove_intake_issue_numbers
                                .iter()
                                .copied()
                                .filter(|num| unblocked_set.contains(num))
                                .collect()
                        } else {
                            promotion.remove_intake_issue_numbers.clone()
                        };
                        let proposed_removals: Vec<u64> = if plan_authorization.is_some() {
                            promotion
                                .remove_proposed_issue_numbers
                                .iter()
                                .copied()
                                .filter(|num| unblocked_set.contains(num))
                                .collect()
                        } else {
                            promotion.remove_proposed_issue_numbers.clone()
                        };

                        for num in &intake_removals {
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
                        for num in &proposed_removals {
                            self.pace_before_next_mutation(&mut did_first_mutation)
                                .await;
                            self.cfg
                                .github
                                .remove_label(&input.owner, &input.repo, *num, "tsf:proposed")
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error(
                                        "remove_label(tsf:proposed)",
                                        err,
                                    )
                                })?;
                        }
                        for num in &ready_targets {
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

                    let pinned_md = render_decompose_pinned_summary_with_plan_auth(
                        input.parent_issue_number,
                        *autonomy_mode,
                        plan_authorization.as_ref(),
                        &reconciled_nodes,
                        &frontier_started,
                    );
                    self.record_decompose_run(&input, None, &pinned_md, false)?;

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
                        live_dag_sha256: Some(parent_snapshot_dag_sha),
                    })
                }

                DecomposeEffectKind::QuotaPaused {
                    resets_at_ms,
                    escalate_needs_human,
                    operator_login,
                    reason,
                } => {
                    ensure_github_surface_allowed("QuotaPaused")?;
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
                        let reset_utc = tsf_policy::workitem::format_quota_reset_utc(*resets_at_ms);
                        self.cfg
                            .github
                            .create_issue_comment(
                                &input.owner,
                                &input.repo,
                                input.parent_issue_number,
                                &format!(
                                    "@{operator_login} Decompose paused on quota exhaustion: {reason} (resets at `{reset_utc}`)"
                                ),
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("create_issue_comment(quota)", err)
                            })?;
                        None
                    } else {
                        let reset_utc = tsf_policy::workitem::format_quota_reset_utc(*resets_at_ms);
                        Some(
                            self.cfg
                                .github
                                .upsert_pinned_status_comment(
                                    &input.owner,
                                    &input.repo,
                                    input.parent_issue_number,
                                    &input.workitem_id,
                                    &format!(
                                        "Decompose sleeping until quota reset (`{reset_utc}`): {reason}"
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
                        live_dag_sha256: None,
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
                    ensure_github_surface_allowed("Fault")?;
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

                    if *trigger_global_ops && let Some(sink) = &self.cfg.ops_sink {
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
                        live_dag_sha256: None,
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
            let _ = self.validate_decompose_tracker_binding(
                &input.project_id,
                &input.owner,
                &input.repo,
                self.ticket_tracker.as_deref(),
            )?;
            // Cross-workflow legacy `/tsf approve-plan` guard (Finding 6C): reject `plan_authorization: None`
            // on ANY feature parent issue (checked via both `RunsLedger` and live `tsf:feature` metadata).
            if input.plan_authorization.is_none() {
                self.reject_legacy_approve_on_feature_parent(
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    input.parent_issue_number,
                    &input.workitem_id,
                )
                .await?;
            }

            let (subs, _) = self
                .collect_parent_sub_issues(&input.owner, &input.repo, input.parent_issue_number)
                .await?;
            let parent_sub_numbers: BTreeSet<u64> = subs.iter().map(|s| s.number).collect();
            let verified_merged_set: BTreeSet<u64> = input
                .verified_merged_issue_numbers
                .iter()
                .copied()
                .collect();

            // Fetch live `blocked_by` edges for all sub-issues when enforcing `PlanAuthorization`
            // so BOTH post-approval DAG integrity AND verified-merge blocking are checked live!
            let enforce_plan_auth = input.plan_authorization.is_some();
            let mut live_deps_raw: BTreeMap<u64, Vec<SubIssueSummary>> = BTreeMap::new();
            let mut live_deps_nums: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            if enforce_plan_auth {
                for sub in &subs {
                    if let Some(deps) = self
                        .fetch_live_blocked_by_deps(
                            &input.owner,
                            &input.repo,
                            sub.number,
                            "list_blocked_by_dependencies(approve_plan)",
                        )
                        .await?
                    {
                        let mut nums: Vec<u64> = deps.iter().map(|d| d.number).collect();
                        nums.sort_unstable();
                        nums.dedup();
                        live_deps_nums.insert(sub.number, nums);
                        live_deps_raw.insert(sub.number, deps);
                    }
                }
            }

            // Post-approval DAG mutation check (Finding 6B / #7): fail closed if any approved child's
            // title, body, VerificationContract, `blocked_by` edge, or `plan_sha256` drifted!
            // If an upgraded legacy feature is missing its frozen snapshot files on disk, emit the
            // typed `LEGACY_PLAN_SNAPSHOT_MISSING_CODE` failure_code with zero promotions so the
            // workflow can transition cleanly into operator reauthorization (matching ReconcileFeatureFrontier).
            if let Some(auth) = &input.plan_authorization
                && !matches!(auth, PlanAuthorization::AwaitingOperator)
                && let Err((code, reason)) = self.verify_live_dag_against_plan_authorization(
                    &input.owner,
                    &input.repo,
                    input.parent_issue_number,
                    auth,
                    &subs,
                    &live_deps_nums,
                )
            {
                if code == Some(LEGACY_PLAN_SNAPSHOT_MISSING_CODE) {
                    return Ok(ApproveDecomposePlanOutput {
                        parent_issue_number: input.parent_issue_number,
                        promoted_issue_numbers: Vec::new(),
                        started_frontier_issue_numbers: Vec::new(),
                        blocked_issue_numbers: Vec::new(),
                        pinned_comment_id: None,
                        failure_code: Some(LEGACY_PLAN_SNAPSHOT_MISSING_CODE.to_string()),
                    });
                }
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(reason),
                )));
            }

            let mut candidates = Vec::with_capacity(subs.len());
            for sub in &subs {
                let is_open = sub.state.eq_ignore_ascii_case("open");
                let open_blockers = if is_open {
                    self.count_effective_open_blockers(
                        &input.owner,
                        &input.repo,
                        sub.number,
                        &parent_sub_numbers,
                        &verified_merged_set,
                        enforce_plan_auth,
                        live_deps_raw.get(&sub.number).map(Vec::as_slice),
                        "count_open_blockers(approve_plan)",
                    )
                    .await?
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

            let FrontierDispatchSelection {
                promotion,
                ready_to_dispatch: frontier_to_launch,
            } = select_frontier_ready_issues_for_dispatch(
                &candidates,
                input.plan_authorization.as_ref(),
                &input.already_dispatched_issue_numbers,
                &input.parked_branch_issue_numbers,
                &verified_merged_set,
                input.max_parallel_tickets,
            );
            let launch_set: BTreeSet<u64> = frontier_to_launch
                .iter()
                .map(|c| c.issue_number)
                .collect();

            let mut did_first_mutation = false;

            let intake_removals: Vec<u64> = if input.plan_authorization.is_some() {
                promotion
                    .remove_intake_issue_numbers
                    .iter()
                    .copied()
                    .filter(|n| launch_set.contains(n))
                    .collect()
            } else {
                promotion.remove_intake_issue_numbers.clone()
            };
            let proposed_removals: Vec<u64> = if input.plan_authorization.is_some() {
                promotion
                    .remove_proposed_issue_numbers
                    .iter()
                    .copied()
                    .filter(|n| launch_set.contains(n))
                    .collect()
            } else {
                promotion.remove_proposed_issue_numbers.clone()
            };
            let ready_adds: Vec<u64> = if input.plan_authorization.is_some() {
                promotion
                    .add_ready_issue_numbers
                    .iter()
                    .copied()
                    .filter(|n| launch_set.contains(n))
                    .collect()
            } else {
                promotion.add_ready_issue_numbers.clone()
            };

            for num in &intake_removals {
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

            for num in &proposed_removals {
                self.pace_before_next_mutation(&mut did_first_mutation)
                    .await;
                self.cfg
                    .github
                    .remove_label(&input.owner, &input.repo, *num, "tsf:proposed")
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("remove_label(approve_plan_proposed)", err)
                    })?;
            }

            for num in &ready_adds {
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
                    &frontier_to_launch,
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
                failure_code: None,
            })
        })
    }

    fn reconcile_feature_frontier<'a>(
        &'a self,
        input: ReconcileFeatureFrontierInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ReconcileFeatureFrontierOutput, ActivityError>> + Send + 'a,
        >,
    > {
        Box::pin(async move {
            let (configured_git_host, git_host_adapter_kind) = self
                .validate_decompose_tracker_binding(
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    self.ticket_tracker.as_deref(),
                )?;
            // Phase 4B (`#129` R4 P1 #4): `reconcile_feature_frontier` verifies child PR merges
            // against GitHub (`self.cfg.github` + `pr_merge_probe`), so reject any non-GitHub
            // `git_host` upfront with zero PR merge-probe or GitHub API calls.
            if configured_git_host.as_str() != "github"
                || git_host_adapter_kind.is_some_and(|kind| kind != GitHostAdapterKind::Github)
            {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "Decompose reconcile_feature_frontier GitHub PR merge verification for '{}/{}' cannot execute against non-GitHub git_host '{}' (adapter {:?})",
                        input.owner, input.repo, configured_git_host, git_host_adapter_kind
                    )),
                )));
            }
            // 1. Fail-closed PR merge verification (Spec §8.3, Finding #12):
            //    NEVER treat a closed-but-unmerged PR or an ordinary closed issue without a
            //    merged default-branch PR as a verified merge!
            if input.merged_child_issue_number.is_some() && input.merged_pr_number.is_none() {
                return Ok(ReconcileFeatureFrontierOutput {
                    parent_issue_number: input.parent_issue_number,
                    merge_verified: false,
                    verification_detail: Some(format!(
                        "child issue #{} closed without a merged default-branch PR (pr_number missing)",
                        input.merged_child_issue_number.unwrap_or(0)
                    )),
                    failure_code: None,
                    promoted_issue_numbers: Vec::new(),
                    started_frontier_issue_numbers: Vec::new(),
                    blocked_issue_numbers: Vec::new(),
                    closed_issue_numbers: Vec::new(),
                    verified_merged_child_issues: Vec::new(),
                });
            }

            let mut verified_merged_child_issues: Vec<u64> = Vec::new();
            let mut verified_detail: Option<String> = None;

            let reject = |code: Option<&'static str>, reason: String| {
                Ok(ReconcileFeatureFrontierOutput {
                    parent_issue_number: input.parent_issue_number,
                    merge_verified: false,
                    verification_detail: Some(reason),
                    failure_code: code.map(str::to_string),
                    promoted_issue_numbers: Vec::new(),
                    started_frontier_issue_numbers: Vec::new(),
                    blocked_issue_numbers: Vec::new(),
                    closed_issue_numbers: Vec::new(),
                    verified_merged_child_issues: Vec::new(),
                })
            };

            if let Some(pr_num) = input.merged_pr_number {
                match self
                    .verify_child_pr_merged(
                        &input.owner,
                        &input.repo,
                        &input.base_branch,
                        pr_num,
                        input.merged_child_issue_number,
                        input.merged_commit_sha.as_deref(),
                    )
                    .await?
                {
                    Ok((verified_child, detail)) => {
                        if let Some(child_num) = verified_child {
                            verified_merged_child_issues.push(child_num);
                        }
                        verified_detail = Some(detail);
                    }
                    Err(reason) => return reject(None, reason),
                }
            }

            let mut verified_merged_set: BTreeSet<u64> = input
                .verified_merged_issue_numbers
                .iter()
                .copied()
                .collect();
            for n in &verified_merged_child_issues {
                verified_merged_set.insert(*n);
            }

            let (subs, _) = self
                .collect_parent_sub_issues(&input.owner, &input.repo, input.parent_issue_number)
                .await?;
            let parent_sub_numbers: BTreeSet<u64> = subs.iter().map(|s| s.number).collect();

            let mut live_deps_raw: BTreeMap<u64, Vec<SubIssueSummary>> = BTreeMap::new();
            let mut live_deps_nums: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
            for sub in &subs {
                if let Some(deps) = self
                    .fetch_live_blocked_by_deps(
                        &input.owner,
                        &input.repo,
                        sub.number,
                        "list_blocked_by_dependencies(reconcile_frontier)",
                    )
                    .await?
                {
                    let mut nums: Vec<u64> = deps.iter().map(|d| d.number).collect();
                    nums.sort_unstable();
                    nums.dedup();
                    live_deps_nums.insert(sub.number, nums);
                    live_deps_raw.insert(sub.number, deps);
                }
            }

            // Post-approval DAG mutation check (Finding 6B): fail closed if any child contract,
            // title, body, `blocked_by` edge, or recomputed `plan_sha256` drifted after approval!
            if let Err((code, reason)) = self.verify_live_dag_against_plan_authorization(
                &input.owner,
                &input.repo,
                input.parent_issue_number,
                &input.plan_authorization,
                &subs,
                &live_deps_nums,
            ) {
                return reject(code, reason);
            }

            let mut closed_issue_numbers = Vec::new();
            let mut candidates = Vec::with_capacity(subs.len());
            for sub in &subs {
                let is_open = sub.state.eq_ignore_ascii_case("open");
                if !is_open {
                    closed_issue_numbers.push(sub.number);
                }
                let open_blockers = if is_open {
                    self.count_effective_open_blockers(
                        &input.owner,
                        &input.repo,
                        sub.number,
                        &parent_sub_numbers,
                        &verified_merged_set,
                        true,
                        live_deps_raw.get(&sub.number).map(Vec::as_slice),
                        "count_open_blockers(reconcile_frontier)",
                    )
                    .await?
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

            let FrontierDispatchSelection {
                promotion,
                ready_to_dispatch: newly_unblocked,
            } = select_frontier_ready_issues_for_dispatch(
                &candidates,
                Some(&input.plan_authorization),
                &input.already_dispatched_issue_numbers,
                &input.parked_branch_issue_numbers,
                &verified_merged_set,
                input.max_parallel_tickets,
            );

            let launch_set: BTreeSet<u64> =
                newly_unblocked.iter().map(|c| c.issue_number).collect();
            let mut did_first_mutation = false;

            for num in promotion
                .remove_intake_issue_numbers
                .iter()
                .copied()
                .filter(|n| launch_set.contains(n))
            {
                self.pace_before_next_mutation(&mut did_first_mutation)
                    .await;
                self.cfg
                    .github
                    .remove_label(&input.owner, &input.repo, num, "tsf:intake")
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("remove_label(reconcile_intake)", err)
                    })?;
            }
            for num in promotion
                .remove_proposed_issue_numbers
                .iter()
                .copied()
                .filter(|n| launch_set.contains(n))
            {
                self.pace_before_next_mutation(&mut did_first_mutation)
                    .await;
                self.cfg
                    .github
                    .remove_label(&input.owner, &input.repo, num, "tsf:proposed")
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("remove_label(reconcile_proposed)", err)
                    })?;
            }
            for num in promotion
                .add_ready_issue_numbers
                .iter()
                .copied()
                .filter(|n| launch_set.contains(n))
            {
                self.pace_before_next_mutation(&mut did_first_mutation)
                    .await;
                self.cfg
                    .github
                    .add_labels(&input.owner, &input.repo, num, &["tsf:ready".to_string()])
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("add_labels(reconcile_ready)", err)
                    })?;
            }

            let started_frontier_issue_numbers = self
                .kickoff_frontier_children(
                    &format!("reconcile-frontier-{}", input.run_id),
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    input.autonomy_mode,
                    input.default_pool,
                    input.max_project_workitems,
                    &input.operator_login,
                    &input.base_branch,
                    &input.branch_prefix,
                    &newly_unblocked,
                )
                .await?;

            let promoted_issue_numbers: Vec<u64> =
                newly_unblocked.iter().map(|c| c.issue_number).collect();

            Ok(ReconcileFeatureFrontierOutput {
                parent_issue_number: input.parent_issue_number,
                merge_verified: true,
                verification_detail: verified_detail,
                failure_code: None,
                promoted_issue_numbers,
                started_frontier_issue_numbers,
                blocked_issue_numbers: promotion.blocked_issue_numbers,
                closed_issue_numbers,
                verified_merged_child_issues,
            })
        })
    }

    fn verify_human_blocker<'a>(
        &'a self,
        input: VerifyHumanBlockerInput,
    ) -> Pin<Box<dyn Future<Output = Result<VerifyHumanBlockerOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move { self.verify_human_blocker_impl(input).await })
    }

    fn sync_feature_ledger_state<'a>(
        &'a self,
        mut input: SyncFeatureLedgerStateInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<SyncFeatureLedgerStateOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let mut captured_checkpoint_package: Option<Box<CheckpointReviewPackage>> = None;
            match &mut input {
                SyncFeatureLedgerStateInput::RecordPendingCheckpoint {
                    feature_id,
                    planning_revision,
                    package,
                    owner,
                    repo,
                    parent_issue_number,
                    capture_parent_dag_snapshot,
                } if *capture_parent_dag_snapshot => {
                    let (mut eff_owner, mut eff_repo, mut eff_parent) = (
                        owner.clone().unwrap_or_default(),
                        repo.clone().unwrap_or_default(),
                        *parent_issue_number,
                    );
                    if eff_owner.trim().is_empty()
                        || eff_repo.trim().is_empty()
                        || eff_parent == 0
                    {
                        let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                        if let Ok(Some(feat)) = guard.get_feature_request(feature_id) {
                            if eff_parent == 0 {
                                eff_parent = feat.parent_issue_number;
                            }
                            if (eff_owner.trim().is_empty() || eff_repo.trim().is_empty())
                                && let Some((o, r)) = feat.repo.split_once('/')
                            {
                                eff_owner = o.to_string();
                                eff_repo = r.to_string();
                            }
                        }
                    }
                    self.capture_pre_approval_reauth_snapshot(
                        &eff_owner,
                        &eff_repo,
                        eff_parent,
                        *planning_revision,
                        package,
                    )
                    .await?;
                    captured_checkpoint_package = Some(package.clone());
                }
                SyncFeatureLedgerStateInput::RecordApprovedPlanSnapshot {
                    owner,
                    repo,
                    parent_issue_number,
                    planning_revision,
                    plan_sha256,
                    spec_summary_md,
                    ticket_dag,
                    ..
                } if *parent_issue_number > 0
                    && !owner.trim().is_empty()
                    && !repo.trim().is_empty() =>
                {
                    self.verify_pre_approval_frozen_parent_dag_snapshot(
                        owner,
                        repo,
                        *parent_issue_number,
                        *planning_revision,
                        plan_sha256,
                        spec_summary_md,
                        ticket_dag,
                    )
                    .await?;
                }
                _ => {}
            }
            let mut out = sync_feature_ledger_state_with_ledger(
                &self.cfg.ledger,
                Some(&self.cfg.state_dir),
                input,
            )?;
            if captured_checkpoint_package.is_some() {
                out.updated_checkpoint_package = captured_checkpoint_package;
            }
            Ok(out)
        })
    }

    fn ensure_feature_parent_issue<'a>(
        &'a self,
        input: EnsureFeatureParentIssueInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<EnsureFeatureParentIssueOutput, ActivityError>> + Send + 'a,
        >,
    > {
        Box::pin(async move {
            let _ = self.validate_decompose_tracker_binding(
                &input.project_id,
                &input.owner,
                &input.repo,
                self.ticket_tracker.as_deref(),
            )?;
            // Check local bare mirror for the repository's real default branch (`symbolic-ref --short HEAD`).
            let resolved_base_branch = BareMirrorStore::in_state_dir(&self.cfg.state_dir)
                .repo_mirror_path(&input.owner, &input.repo)
                .ok()
                .filter(|p| p.exists())
                .and_then(|mirror_path| {
                    Command::new("git")
                        .arg("--git-dir")
                        .arg(&mirror_path)
                        .args(["symbolic-ref", "--short", "HEAD"])
                        .output()
                        .ok()
                        .filter(|o| o.status.success())
                        .and_then(|o| String::from_utf8(o.stdout).ok())
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                });

            // Idempotency: if `RunsLedger` already records a real parent issue number (`> 0`), reuse it.
            let existing_parent = {
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                guard
                    .get_feature_request(&input.feature_id)
                    .ok()
                    .flatten()
                    .map(|f| f.parent_issue_number)
                    .filter(|&n| n > 0)
            };
            if let Some(parent_issue_number) = existing_parent {
                return Ok(EnsureFeatureParentIssueOutput {
                    parent_issue_number,
                    base_branch: resolved_base_branch,
                });
            }

            // GitHub-side idempotency (#2): before creating a new parent issue, scan open
            // `tsf:feature` issues for our canonical `feature_id` marker so even if an eager
            // HTTP creation succeeded right before stalling/crashing, we adopt that issue
            // instead of creating a duplicate!
            let id_marker = format!("<!-- tsf-feature-request: id={} ", input.feature_id);
            let existing_on_github = self
                .cfg
                .github
                .list_open_ops_issues(&input.owner, &input.repo, "tsf:feature")
                .await
                .map_err(|err| {
                    github_error_to_activity_error("list_open_ops_issues(ensure_feature_parent)", err)
                })?
                .into_iter()
                .find(|iss| iss.body.contains(&id_marker))
                .map(|iss| iss.number)
                .filter(|&n| n > 0);
            if let Some(adopted_num) = existing_on_github {
                let canonical_parent_issue_number = {
                    let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                    let persisted = guard
                        .record_feature_parent_issue_number(
                            &input.feature_id,
                            adopted_num,
                            current_unix_ms(),
                        )
                        .map_err(|err| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!(
                                    "failed to persist adopted parent issue #{adopted_num} for '{}': {err}",
                                    input.feature_id
                                ),
                            )))
                        })?;
                    if persisted {
                        adopted_num
                    } else {
                        guard
                            .get_feature_request(&input.feature_id)
                            .map_err(|err| {
                                ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "failed to reload canonical parent issue for '{}': {err}",
                                        input.feature_id
                                    )),
                                ))
                            })?
                            .map(|f| f.parent_issue_number)
                            .filter(|&n| n > 0)
                            .unwrap_or(adopted_num)
                    }
                };
                return Ok(EnsureFeatureParentIssueOutput {
                    parent_issue_number: canonical_parent_issue_number,
                    base_branch: resolved_base_branch,
                });
            }

            let first_line = input
                .request_prompt
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("Feature Request");
            let truncated = if first_line.len() > 80 {
                format!("{}...", &first_line[..first_line.floor_char_boundary(80)])
            } else {
                first_line.to_string()
            };
            let title = format!("Feature: {truncated}");
            let body = format!(
                "<!-- tsf-feature-request: id={} workitem={} -->\n\n{}",
                input.feature_id,
                input.workitem_id,
                input.request_prompt.trim()
            );
            let labels = vec!["tsf:feature".to_string()];
            let created_num = self
                .cfg
                .github
                .create_issue(&input.owner, &input.repo, &title, &body, &labels)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("create_issue(ensure_feature_parent)", err)
                })?;
            if created_num == 0 {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(
                        "create_issue returned invalid issue number 0 for feature parent issue",
                    ),
                )));
            }
            // Persist `parent_issue_number` immediately into `RunsLedger` so activity retries
            // read the persisted issue number instead of creating a duplicate GitHub issue!
            // If another concurrent attempt already persisted a canonical non-zero parent issue
            // number (`persisted == false`), re-read and return the persisted canonical number.
            let canonical_parent_issue_number = {
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                let persisted = guard
                    .record_feature_parent_issue_number(
                        &input.feature_id,
                        created_num,
                        current_unix_ms(),
                    )
                    .map_err(|err| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!(
                                "failed to persist provisioned parent issue #{created_num} in RunsLedger: {err}"
                            ),
                        )))
                    })?;
                if persisted {
                    created_num
                } else {
                    guard
                        .get_feature_request(&input.feature_id)
                        .map_err(|err| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!(
                                    "failed to re-read canonical parent issue for '{}' from RunsLedger: {err}",
                                    input.feature_id
                                ),
                            )))
                        })?
                        .map(|f| f.parent_issue_number)
                        .filter(|&n| n > 0)
                        .unwrap_or(created_num)
                }
            };
            Ok(EnsureFeatureParentIssueOutput {
                parent_issue_number: canonical_parent_issue_number,
                base_branch: resolved_base_branch,
            })
        })
    }
}

impl HumanBlockerVerifier for LiveDecomposeExecutor {
    fn verify_human_blocker<'a>(
        &'a self,
        input: VerifyHumanBlockerInput,
    ) -> Pin<Box<dyn Future<Output = Result<VerifyHumanBlockerOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move { self.verify_human_blocker_impl(input).await })
    }
}

fn is_valid_commit_sha(sha: &str) -> bool {
    let trimmed = sha.trim();
    trimmed.len() >= 7
        && trimmed.len() <= 64
        && trimmed.chars().all(|c| c.is_ascii_hexdigit())
}

/// Return `true` iff a pull request's head branch or body genuinely references `child_issue_number`
/// (e.g., `tsf/issue-<n>`, `tsf/<n>`, `issue-<n>`, `<!-- tsf-workitem: .../issue/<n> -->`, or
/// `Fixes #<n>` / `Closes #<n>` / `Resolves #<n>` with strict numeric word boundaries).
pub fn pr_matches_child_issue(head_ref: &str, body: &str, child_issue_number: u64) -> bool {
    if child_issue_number == 0 {
        return false;
    }
    if extract_factory_issue_number(Some(head_ref), Some(body)) == Some(child_issue_number) {
        return true;
    }
    let head_lower = head_ref.trim().to_ascii_lowercase();
    let num_str = child_issue_number.to_string();
    for prefix in ["issue-", "tsf/"] {
        let needle = format!("{prefix}{num_str}");
        let mut cursor = head_lower.as_str();
        while let Some(pos) = cursor.find(&needle) {
            let after_idx = pos + needle.len();
            let before_ok = pos == 0
                || !cursor.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let after_ok = after_idx == cursor.len()
                || !cursor.as_bytes()[after_idx].is_ascii_digit();
            if before_ok && after_ok {
                return true;
            }
            cursor = &cursor[after_idx..];
        }
    }

    let body_lower = body.to_ascii_lowercase();
    for kw in ["fixes", "closes", "resolves"] {
        let mut cursor = body_lower.as_str();
        while let Some(pos) = cursor.find(kw) {
            let before_ok = pos == 0 || !cursor.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let rest = &cursor[pos + kw.len()..];
            if before_ok {
                let trimmed = rest.trim_start_matches([' ', '\t', ':']);
                if let Some(after_hash) = trimmed.strip_prefix('#')
                    && let Some(after_num) = after_hash.strip_prefix(&num_str)
                    && (after_num.is_empty() || !after_num.as_bytes()[0].is_ascii_digit())
                {
                    return true;
                }
            }
            cursor = rest;
        }
    }
    false
}

#[cfg(test)]
mod plan_auth_executor_tests {
    use super::*;
    use tsf_adapters::github::{GitHubError, OpsIssueSummary};
    use tsf_adapters::github_review::ReviewPullRequestDetail;
    use tsf_adapters::keychain::InMemorySecretStore;
    use tsf_policy::config::CheckTier;
    use tsf_policy::contract::{ContractCheck, VerificationContract};
    use tsf_policy::feature::{HumanOnlyBlocker, HumanOnlyBlockerKind, PlanAuthorization};
    use tsf_policy::harness::UsageStats;
    use tsf_policy::id::RunId;
    use tsf_policy::mcp::{ChangeKind, ChildSpec, DecomposePlanProposal};

    struct MockMergeProbe {
        statuses: Arc<Mutex<BTreeMap<u64, PullRequestMergeStatus>>>,
    }

    impl PullRequestMergeProbe for MockMergeProbe {
        fn fetch_pr_merge_status<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            pr_number: u64,
        ) -> Pin<Box<dyn Future<Output = Result<PullRequestMergeStatus, ActivityError>> + Send + 'a>>
        {
            let status = self.statuses.lock().unwrap().get(&pr_number).cloned();
            Box::pin(async move {
                status.ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("mock merge status missing for PR #{pr_number}"),
                    )))
                })
            })
        }
    }

    struct MockDoctorProbe {
        results: Arc<Mutex<BTreeMap<String, CheckStatus>>>,
    }

    impl DoctorCheckProbe for MockDoctorProbe {
        fn run_doctor_check<'a>(
            &'a self,
            check_name: &'a str,
        ) -> Pin<Box<dyn Future<Output = HostCheckResult> + Send + 'a>> {
            let st = self
                .results
                .lock()
                .unwrap()
                .get(check_name)
                .copied()
                .unwrap_or(CheckStatus::Fail);
            let name = check_name.to_string();
            Box::pin(async move {
                HostCheckResult {
                    name,
                    status: st,
                    detail: format!("mock doctor check -> {st:?}"),
                }
            })
        }
    }

    struct MockCommandProbe {
        results: Arc<Mutex<BTreeMap<String, CheckStatus>>>,
    }

    impl CommandProbeRunner for MockCommandProbe {
        fn run_command_probe<'a>(
            &'a self,
            probe_id: &'a str,
            description: &'a str,
        ) -> Pin<Box<dyn Future<Output = HostCheckResult> + Send + 'a>> {
            let st = self
                .results
                .lock()
                .unwrap()
                .get(probe_id)
                .copied()
                .unwrap_or(CheckStatus::Fail);
            let name = probe_id.to_string();
            let desc = description.to_string();
            Box::pin(async move {
                HostCheckResult {
                    name,
                    status: st,
                    detail: format!("mock command probe ({desc}) -> {st:?}"),
                }
            })
        }
    }

    struct NoopPacer;
    impl MutationPacer for NoopPacer {
        fn pace<'a>(&'a self, _delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            Box::pin(async {})
        }
    }

    #[derive(Default)]
    struct MockGhState {
        next_num: u64,
        issues: BTreeMap<u64, SubIssueSummary>,
        linked_ids: BTreeSet<u64>,
        blockers: BTreeMap<u64, Vec<u64>>,
        prs: BTreeMap<u64, ReviewPullRequestDetail>,
        events: Vec<String>,
    }

    struct MockGh {
        st: Arc<Mutex<MockGhState>>,
    }

    impl HumanSurface for MockGh {
        fn list_open_ops_issues<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _label: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<OpsIssueSummary>, GitHubError>> + Send + 'a>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn create_issue<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _title: &'a str,
            _body: &'a str,
            _labels: &'a [String],
        ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
            Box::pin(async { Ok(1) })
        }

        fn create_issue_comment<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _issue_number: u64,
            _body: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn list_sub_issues<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _parent: u64,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SubIssueSummary>, GitHubError>> + Send + 'a>>
        {
            let st = self.st.lock().unwrap();
            let list = st
                .issues
                .values()
                .filter(|i| st.linked_ids.contains(&i.id))
                .cloned()
                .collect();
            Box::pin(async move { Ok(list) })
        }

        fn list_repo_issues_detailed<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SubIssueSummary>, GitHubError>> + Send + 'a>>
        {
            let list = self.st.lock().unwrap().issues.values().cloned().collect();
            Box::pin(async move { Ok(list) })
        }

        fn create_sub_issue_ticket<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            title: &'a str,
            body: &'a str,
            labels: &'a [String],
        ) -> Pin<Box<dyn Future<Output = Result<SubIssueSummary, GitHubError>> + Send + 'a>>
        {
            let mut st = self.st.lock().unwrap();
            st.next_num += 1;
            let num = 100 + st.next_num;
            let id = 900_000 + num;
            let summary = SubIssueSummary {
                id,
                number: num,
                title: title.to_string(),
                body: body.to_string(),
                state: "open".into(),
                labels: labels.to_vec(),
            };
            st.events.push(format!("create:#{num}:labels={labels:?}"));
            st.issues.insert(num, summary.clone());
            Box::pin(async move { Ok(summary) })
        }

        fn add_sub_issue_link<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _parent: u64,
            sub_issue_id: u64,
        ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
            let mut st = self.st.lock().unwrap();
            st.linked_ids.insert(sub_issue_id);
            st.events.push(format!("link:{sub_issue_id}"));
            Box::pin(async { Ok(()) })
        }

        fn list_blocked_by_dependencies<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            issue_number: u64,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SubIssueSummary>, GitHubError>> + Send + 'a>>
        {
            let st = self.st.lock().unwrap();
            let blocker_ids = st.blockers.get(&issue_number).cloned().unwrap_or_default();
            let list = st
                .issues
                .values()
                .filter(|i| blocker_ids.contains(&i.id))
                .cloned()
                .collect();
            Box::pin(async move { Ok(list) })
        }

        fn add_blocked_by_dependency<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            issue_number: u64,
            blocking_issue_id: u64,
        ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
            let mut st = self.st.lock().unwrap();
            st.blockers
                .entry(issue_number)
                .or_default()
                .push(blocking_issue_id);
            st.events
                .push(format!("blocked_by:#{issue_number}<-{blocking_issue_id}"));
            Box::pin(async { Ok(()) })
        }

        fn count_open_blockers<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            issue_number: u64,
        ) -> Pin<Box<dyn Future<Output = Result<u32, GitHubError>> + Send + 'a>> {
            let st = self.st.lock().unwrap();
            let blocker_ids = st.blockers.get(&issue_number).cloned().unwrap_or_default();
            let open_cnt = st
                .issues
                .values()
                .filter(|i| blocker_ids.contains(&i.id) && i.state == "open")
                .count() as u32;
            Box::pin(async move { Ok(open_cnt) })
        }

        fn add_labels<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            issue_number: u64,
            labels: &'a [String],
        ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
            let mut st = self.st.lock().unwrap();
            if let Some(iss) = st.issues.get_mut(&issue_number) {
                for l in labels {
                    if !iss.labels.contains(l) {
                        iss.labels.push(l.clone());
                    }
                }
            }
            st.events
                .push(format!("add_labels:#{issue_number}:{labels:?}"));
            Box::pin(async { Ok(()) })
        }

        fn remove_label<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            issue_number: u64,
            label: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
            let mut st = self.st.lock().unwrap();
            if let Some(iss) = st.issues.get_mut(&issue_number) {
                iss.labels.retain(|l| l != label);
            }
            st.events
                .push(format!("remove_label:#{issue_number}:{label}"));
            Box::pin(async { Ok(()) })
        }

        fn upsert_pinned_status_comment<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _issue_number: u64,
            _workitem_id: &'a str,
            _body: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
            Box::pin(async { Ok(9999) })
        }

        fn get_pull_request<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            pr_number: u64,
        ) -> Pin<
            Box<dyn Future<Output = Result<ReviewPullRequestDetail, GitHubError>> + Send + 'a>,
        > {
            let pr = self.st.lock().unwrap().prs.get(&pr_number).cloned();
            Box::pin(async move {
                pr.ok_or_else(|| GitHubError::Api {
                    status: 404,
                    message: format!("pr #{pr_number} not found"),
                })
            })
        }
    }

    struct RecordingTrigger {
        launched: Arc<Mutex<Vec<WorkItemWorkflowInput>>>,
    }

    impl WebhookTriggerClient for RecordingTrigger {
        fn signal_with_start_workitem<'a>(
            &'a self,
            input: WorkItemWorkflowInput,
            _signal: WorkItemSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.launched.lock().unwrap().push(input);
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn live_decompose_executor_decouples_plan_auth_from_human_merge_and_reconciles_frontier()
    {
        let tmp = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Mutex::new(
            RunsLedger::open_in_memory().expect("in-memory ledger"),
        ));
        let gh_state = Arc::new(Mutex::new(MockGhState::default()));
        let merge_statuses = Arc::new(Mutex::new(BTreeMap::new()));
        let launched = Arc::new(Mutex::new(Vec::new()));

        let exec = LiveDecomposeExecutor::new(LiveDecomposeConfig {
            state_dir: tmp.path().to_path_buf(),
            ledger,
            github: Arc::new(MockGh {
                st: Arc::clone(&gh_state),
            }),
            trigger_client: Some(Arc::new(RecordingTrigger {
                launched: Arc::clone(&launched),
            })),
            ops_sink: None,
        })
        .with_mutation_pacing(Duration::ZERO, Arc::new(NoopPacer))
        .with_pr_merge_probe(Arc::new(MockMergeProbe {
            statuses: Arc::clone(&merge_statuses),
        }));

        let contract = |cmd: &str| VerificationContract {
            expected_change_kind: ChangeKind::NewFeature,
            verifications: vec![ContractCheck {
                name: "unit".into(),
                cmd: cmd.into(),
                tier: CheckTier::Hermetic,
                expect_fail_on_base: false,
            }],
            must_touch_globs: vec!["src/**".into()],
            must_not_modify_globs: vec![],
            behavioral_criteria: vec!["Positive: verified".into()],
        };

        let plan = DecomposePlanProposal {
            rationale_md: Some("Root A -> Dependent B".into()),
            children: vec![
                ChildSpec {
                    id: "root-a".into(),
                    title: "Root A".into(),
                    body_md: "Do A".into(),
                    depends_on: vec![],
                    external_blocked_by: Vec::new(),
                    contract: Some(contract("cargo test a")),
                },
                ChildSpec {
                    id: "dep-b".into(),
                    title: "Dep B".into(),
                    body_md: "Do B".into(),
                    depends_on: vec!["root-a".into()],
                    external_blocked_by: Vec::new(),
                    contract: Some(contract("cargo test b")),
                },
            ],
        };

        // 0. Empty approved_child_issue_numbers MUST fail closed (promote ZERO children!).
        let pub_empty = exec
            .publish_decompose_effects(PublishDecomposeEffectsInput {
                run_id: RunId::from_parts(900, 0),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                epoch_id: 1,
                pool: RunnerPool::LinuxStandard,
                harness: None,
                model: None,
                duration_ms: 10,
                started_at_ms: 900,
                finished_at_ms: 910,
                usage: UsageStats::default(),
                effect: DecomposeEffectKind::Plan {
                    plan: plan.clone(),
                    autonomy_mode: AutonomyMode::HumanMerge,
                    max_project_workitems: 2,
                    default_pool: RunnerPool::LinuxStandard,
                    base_branch: "main".into(),
                    branch_prefix: "tsf/".into(),
                    operator_login: "mikeacjones".into(),
                    prompt_rev: 1,
                    issue_body_sha256: "sha".into(),
                    plan_authorization: Some(PlanAuthorization::PolicyAuthorized {
                        planning_revision: 1,
                        plan_sha256: "plan-sha-1".into(),
                        approved_child_issue_numbers: vec![],
                    }),
                },
            })
            .await
            .expect("publish_decompose_effects empty auth");
        assert!(
            pub_empty.frontier_started.is_empty(),
            "empty approved_child_issue_numbers must promote ZERO children"
        );
        assert!(launched.lock().unwrap().is_empty());

        // 1. Persist frozen plan snapshot (matching production `RecordApprovedPlanSnapshot`) so
        //    fail-closed §8.3 DAG verification passes, then PolicyAuthorized with concrete child
        //    numbers on a Rung-0 HumanMerge Project promotes ONLY unblocked #101 to tsf:ready
        //    AFTER blocked_by edge is wired, while launched child retains HumanMerge!
        let ticket_dag: Vec<CheckpointTicketNode> = pub_empty
            .reconciled_nodes
            .iter()
            .map(|n| CheckpointTicketNode {
                node_slug: n.node_slug.clone(),
                issue_number: n.issue_number,
                title: n.title.clone(),
                blocked_by_issue_numbers: n.blocked_by_issue_numbers.clone(),
                contract_sha256: n.contract_sha256.clone(),
            })
            .collect();
        let real_plan_sha = compute_feature_plan_sha256(1, "spec v1", &ticket_dag);
        exec.sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordApprovedPlanSnapshot {
            feature_id: "feat-50".into(),
            workitem_id: "workitem/o/r/issue/50".into(),
            owner: "o".into(),
            repo: "r".into(),
            parent_issue_number: 50,
            planning_revision: 1,
            plan_sha256: real_plan_sha.clone(),
            spec_summary_md: "spec v1".into(),
            ticket_dag,
            plan_authorization_state: Some("policy_authorized".into()),
        })
        .await
        .expect("record approved plan snapshot");

        let auth = PlanAuthorization::PolicyAuthorized {
            planning_revision: 1,
            plan_sha256: real_plan_sha,
            approved_child_issue_numbers: vec![101, 102],
        };
        let approve_out = exec
            .approve_decompose_plan(ApproveDecomposePlanInput {
                run_id: RunId::from_parts(1000, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                plan_authorization: Some(auth.clone()),
                max_parallel_tickets: Some(2),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("approve_decompose_plan");

        assert_eq!(approve_out.started_frontier_issue_numbers, vec![101]);
        {
            let st = gh_state.lock().unwrap();
            let blocked_pos = st
                .events
                .iter()
                .position(|e| e.starts_with("blocked_by:#102<-"))
                .expect("blocked_by edge recorded");
            let ready_pos = st
                .events
                .iter()
                .position(|e| e == "add_labels:#101:[\"tsf:ready\"]")
                .expect("tsf:ready added to #101");
            assert!(
                blocked_pos < ready_pos,
                "blocked_by MUST be wired before promoting tsf:ready: {:?}",
                st.events
            );
            assert!(
                !st.issues[&102].labels.iter().any(|l| l == "tsf:ready"),
                "blocked child #102 must NOT receive tsf:ready prematurely"
            );
        }
        {
            let started = launched.lock().unwrap();
            assert_eq!(started.len(), 1);
            assert_eq!(started[0].autonomy_mode, AutonomyMode::HumanMerge);
        }

        // 2. Reconcile with an OPEN PR -> merge_verified == false, #102 NOT launched!
        gh_state.lock().unwrap().prs.insert(
            201,
            ReviewPullRequestDetail {
                number: 201,
                node_id: "pr-201".into(),
                title: "PR 201".into(),
                body: "Closes #101".into(),
                state: "open".into(),
                draft: false,
                mergeable: Some(true),
                html_url: None,
                author_login: "bot".into(),
                author_is_bot: true,
                labels: vec![],
                requested_reviewers: vec![],
                head_ref: "tsf/issue-101".into(),
                head_sha: "head-101".into(),
                base_ref: "main".into(),
                base_sha: "base-0".into(),
            },
        );
        merge_statuses.lock().unwrap().insert(
            201,
            PullRequestMergeStatus {
                pr_number: 201,
                state: "open".into(),
                merged: false,
                merged_at: None,
                merge_commit_sha: None,
                base_ref: "main".into(),
                head_ref: "tsf/issue-101".into(),
                body: "Closes #101".into(),
            },
        );
        let rec_open = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(2000, 2),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: Some(101),
                merged_pr_number: Some(201),
                merged_commit_sha: None,
                plan_authorization: auth.clone(),
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![101],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile open");
        assert!(!rec_open.merge_verified);
        assert!(rec_open.verified_merged_child_issues.is_empty());
        assert!(rec_open.started_frontier_issue_numbers.is_empty());

        // 2b. Closed-but-UNMERGED PR (`state=closed, merged=false`) + manually closed issue #101
        //     MUST NOT verify merge, MUST NOT unblock #102, and MUST NOT list #101 as verified merged!
        {
            let mut st = gh_state.lock().unwrap();
            st.prs.get_mut(&201).unwrap().state = "closed".into();
            st.issues.get_mut(&101).unwrap().state = "closed".into();
        }
        {
            let mut ms = merge_statuses.lock().unwrap();
            let entry = ms.get_mut(&201).unwrap();
            entry.state = "closed".into();
            entry.merged = false;
            entry.merge_commit_sha = None;
        }
        let rec_closed_unmerged = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(2100, 21),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: Some(101),
                merged_pr_number: Some(201),
                merged_commit_sha: None,
                plan_authorization: auth.clone(),
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![101],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile closed unmerged");
        assert!(!rec_closed_unmerged.merge_verified);
        assert!(rec_closed_unmerged.verified_merged_child_issues.is_empty());
        assert!(rec_closed_unmerged.started_frontier_issue_numbers.is_empty());

        // 2c. Reconcile triggered without a PR (e.g. manually closed issue #101) MUST NOT unblock #102!
        let rec_manual_close = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(2200, 22),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: None,
                merged_pr_number: None,
                merged_commit_sha: None,
                plan_authorization: auth.clone(),
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![101],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile manual close");
        assert!(
            rec_manual_close.verified_merged_child_issues.is_empty(),
            "manually closed issue #101 must NOT be treated as verified merged"
        );
        assert!(
            rec_manual_close.started_frontier_issue_numbers.is_empty(),
            "manually closed issue #101 without merged PR must NOT unblock downstream #102"
        );
        assert_eq!(rec_manual_close.blocked_issue_numbers, vec![102]);

        // 2d. Merged PR for an UNRELATED child issue (#999) MUST fail closed for #101!
        {
            let mut st = gh_state.lock().unwrap();
            st.prs.get_mut(&201).unwrap().head_ref = "tsf/issue-999".into();
            st.prs.get_mut(&201).unwrap().body = "Fixes #999".into();
        }
        {
            let mut ms = merge_statuses.lock().unwrap();
            let entry = ms.get_mut(&201).unwrap();
            entry.merged = true;
            entry.merged_at = Some("2026-12-19T12:00:00Z".into());
            entry.merge_commit_sha = Some("abcdef1234567890abcdef1234567890abcdef12".into());
            entry.head_ref = "tsf/issue-999".into();
            entry.body = "Fixes #999".into();
        }
        let rec_wrong_child = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(2300, 23),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: Some(101),
                merged_pr_number: Some(201),
                merged_commit_sha: Some("abcdef1234567890abcdef1234567890abcdef12".into()),
                plan_authorization: auth.clone(),
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![101],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile wrong child");
        assert!(!rec_wrong_child.merge_verified);
        assert!(rec_wrong_child.verified_merged_child_issues.is_empty());

        // 3. Verified merged PR #201 on default branch `main` with valid merge_commit_sha &
        //    matching child issue #101 -> #102 unblocks & launches with HumanMerge!
        {
            let mut st = gh_state.lock().unwrap();
            st.prs.get_mut(&201).unwrap().head_ref = "tsf/issue-101".into();
            st.prs.get_mut(&201).unwrap().body = "Fixes #101".into();
        }
        {
            let mut ms = merge_statuses.lock().unwrap();
            let entry = ms.get_mut(&201).unwrap();
            entry.head_ref = "tsf/issue-101".into();
            entry.body = "Fixes #101".into();
        }
        let rec_merged = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(3000, 3),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: Some(101),
                merged_pr_number: Some(201),
                merged_commit_sha: Some("abcdef1234567890abcdef1234567890abcdef12".into()),
                plan_authorization: auth,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![101],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile merged");
        assert!(rec_merged.merge_verified);
        assert_eq!(rec_merged.verified_merged_child_issues, vec![101]);
        assert_eq!(rec_merged.started_frontier_issue_numbers, vec![102]);
        {
            let started = launched.lock().unwrap();
            assert_eq!(started.len(), 2);
            assert_eq!(started[1].workitem_id, "workitem/o/r/issue/102");
            assert_eq!(started[1].autonomy_mode, AutonomyMode::HumanMerge);
        }
    }

    #[tokio::test]
    async fn live_verify_human_blocker_handles_every_verification_requirement_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Mutex::new(
            RunsLedger::open_in_memory().expect("in-memory ledger"),
        ));
        let gh_state = Arc::new(Mutex::new(MockGhState::default()));
        let secrets = Arc::new(InMemorySecretStore::new());
        let doctor_results = Arc::new(Mutex::new(BTreeMap::new()));
        let command_results = Arc::new(Mutex::new(BTreeMap::new()));

        let exec = LiveDecomposeExecutor::new(LiveDecomposeConfig {
            state_dir: tmp.path().to_path_buf(),
            ledger,
            github: Arc::new(MockGh { st: gh_state }),
            trigger_client: None,
            ops_sink: None,
        })
        .with_secret_store(Arc::clone(&secrets) as Arc<dyn SecretStore>)
        .with_doctor_check_probe(Arc::new(MockDoctorProbe {
            results: Arc::clone(&doctor_results),
        }))
        .with_command_probe_runner(Arc::new(MockCommandProbe {
            results: Arc::clone(&command_results),
        }));

        let mk_blocker = |id: &str, kind: HumanOnlyBlockerKind, req: VerificationRequirement| {
            HumanOnlyBlocker {
                blocker_id: id.into(),
                feature_id: "feat-1".into(),
                workitem_id: "workitem/o/r/issue/50".into(),
                kind,
                summary: "Needs host action".into(),
                required_action: "Complete action".into(),
                verification: req,
                planning_revision: 1,
                created_at_ms: 1000,
            }
        };

        // 1. CredentialPresent: absent -> fail closed; present -> verified.
        let cred_req = VerificationRequirement::CredentialPresent {
            account: "stripe-api-key".into(),
        };
        let r1 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-cred",
                    HumanOnlyBlockerKind::MissingCredential,
                    cred_req.clone(),
                ),
                requirement: cred_req.clone(),
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: true,
            },
        )
        .await
        .unwrap();
        assert!(!r1.verified);

        secrets
            .set_secret("stripe-api-key", b"sk_live_secret_value")
            .unwrap();
        let r2 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-cred",
                    HumanOnlyBlockerKind::MissingCredential,
                    cred_req.clone(),
                ),
                requirement: cred_req,
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: false,
            },
        )
        .await
        .unwrap();
        assert!(r2.verified);
        assert!(
            !r2.detail.contains("sk_live_secret_value"),
            "must never leak secret bytes in detail"
        );

        // 2. DoctorCheckPass: Warn/Fail -> fail closed; Pass -> verified.
        let doc_req = VerificationRequirement::DoctorCheckPass {
            check_name: "codex_credentials".into(),
        };
        doctor_results
            .lock()
            .unwrap()
            .insert("codex_credentials".into(), CheckStatus::Warn);
        let r3 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-doc",
                    HumanOnlyBlockerKind::InteractiveAuthentication,
                    doc_req.clone(),
                ),
                requirement: doc_req.clone(),
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: true,
            },
        )
        .await
        .unwrap();
        assert!(!r3.verified);

        doctor_results
            .lock()
            .unwrap()
            .insert("codex_credentials".into(), CheckStatus::Pass);
        let r4 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-doc",
                    HumanOnlyBlockerKind::InteractiveAuthentication,
                    doc_req.clone(),
                ),
                requirement: doc_req,
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: false,
            },
        )
        .await
        .unwrap();
        assert!(r4.verified);

        // 3. CommandProbe: Fail -> fail closed; Pass -> verified.
        let cmd_req = VerificationRequirement::CommandProbe {
            description: "Check agy CLI auth".into(),
            probe_id: "cli_auth:agy".into(),
        };
        let r5 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-cmd",
                    HumanOnlyBlockerKind::InteractiveAuthentication,
                    cmd_req.clone(),
                ),
                requirement: cmd_req.clone(),
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: true,
            },
        )
        .await
        .unwrap();
        assert!(!r5.verified);

        command_results
            .lock()
            .unwrap()
            .insert("cli_auth:agy".into(), CheckStatus::Pass);
        let r6 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-cmd",
                    HumanOnlyBlockerKind::InteractiveAuthentication,
                    cmd_req.clone(),
                ),
                requirement: cmd_req,
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: false,
            },
        )
        .await
        .unwrap();
        assert!(r6.verified);

        // 4. OperatorConfirmation: missing note or principal -> fail closed; both present -> verified.
        let op_req = VerificationRequirement::OperatorConfirmation {
            confirmation_key: "oauth-callback-configured".into(),
        };
        let r7 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-op",
                    HumanOnlyBlockerKind::ExternalDashboardSetup,
                    op_req.clone(),
                ),
                requirement: op_req.clone(),
                resolution_note: "Configured".into(),
                resolved_by_principal: None,
                operator_confirmation_passed: true,
            },
        )
        .await
        .unwrap();
        assert!(!r7.verified, "missing resolved_by_principal must fail closed");

        let r8 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-op",
                    HumanOnlyBlockerKind::ExternalDashboardSetup,
                    op_req.clone(),
                ),
                requirement: op_req,
                resolution_note: "Configured callback URI".into(),
                resolved_by_principal: Some("mikeacjones".into()),
                operator_confirmation_passed: true,
            },
        )
        .await
        .unwrap();
        assert!(r8.verified);
    }

    #[test]
    fn pr_matches_child_issue_enforces_exact_issue_boundaries() {
        assert!(pr_matches_child_issue("tsf/issue-101-slice", "", 101));
        assert!(pr_matches_child_issue("tsf/101-foo", "", 101));
        assert!(pr_matches_child_issue("feat/bar", "Fixes #101\n", 101));
        assert!(pr_matches_child_issue("feat/bar", "closes: #101.", 101));
        assert!(pr_matches_child_issue("feat/bar", "Resolves #101", 101));
        // Must NOT false-match prefix numbers (#10 vs #101)!
        assert!(!pr_matches_child_issue("tsf/issue-101", "", 10));
        assert!(!pr_matches_child_issue("feat/bar", "Fixes #101", 10));
        assert!(!pr_matches_child_issue("tsf/issue-999", "Fixes #999", 101));
    }

    #[tokio::test]
    async fn p3e_part2_initial_promotion_blocks_unverified_close_and_parked_and_detects_dag_mutation() {
        use tsf_adapters::ledger_sessions::CreateFeatureRequestParams;
        use tsf_policy::console_contracts::ConsoleFeaturePlanningLimits;
        use tsf_policy::feature::{CheckpointReviewPackage, FeaturePlanningLimits};

        let tmp = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Mutex::new(
            RunsLedger::open_in_memory().expect("in-memory ledger"),
        ));
        let gh_state = Arc::new(Mutex::new(MockGhState::default()));
        let launched = Arc::new(Mutex::new(Vec::new()));

        let exec = LiveDecomposeExecutor::new(LiveDecomposeConfig {
            state_dir: tmp.path().to_path_buf(),
            ledger: Arc::clone(&ledger),
            github: Arc::new(MockGh {
                st: Arc::clone(&gh_state),
            }),
            trigger_client: Some(Arc::new(RecordingTrigger {
                launched: Arc::clone(&launched),
            })),
            ops_sink: None,
        })
        .with_mutation_pacing(Duration::ZERO, Arc::new(NoopPacer));

        // 1. fetch_decompose_context refuses parent_issue_number == 0 fail-closed!
        let zero_err = exec
            .fetch_decompose_context(FetchDecomposeContextInput {
                workitem_id: "workitem/feature/proj/1".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 0,
                base_branch: "main".into(),
            })
            .await;
        assert!(zero_err.is_err(), "parent_issue_number == 0 must fail closed");

        // 2. EnsureFeatureParentIssue creates a real parent issue (> 0).
        let ensured = exec
            .ensure_feature_parent_issue(EnsureFeatureParentIssueInput {
                feature_id: "ftr-test-1".into(),
                workitem_id: "workitem/feature/proj/1".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                request_prompt: "Implement OAuth callback verifier".into(),
            })
            .await
            .expect("ensure parent issue");
        assert!(ensured.parent_issue_number > 0);

        // 3. Publish a 3-child DAG: root-a (#101), root-parked (#102), dep-c (#103 blocked by #101).
        let mk_contract = |cmd: &str| VerificationContract {
            expected_change_kind: ChangeKind::NewFeature,
            verifications: vec![ContractCheck {
                name: "unit".into(),
                cmd: cmd.into(),
                tier: CheckTier::Hermetic,
                expect_fail_on_base: false,
            }],
            must_touch_globs: vec!["src/**".into()],
            must_not_modify_globs: vec![],
            behavioral_criteria: vec!["Positive: verified".into()],
        };
        let plan = DecomposePlanProposal {
            rationale_md: Some("DAG test".into()),
            children: vec![
                ChildSpec {
                    id: "root-a".into(),
                    title: "Root A".into(),
                    body_md: "Do A".into(),
                    depends_on: vec![],
                    external_blocked_by: Vec::new(),
                    contract: Some(mk_contract("cargo test a")),
                },
                ChildSpec {
                    id: "root-parked".into(),
                    title: "Root Parked".into(),
                    body_md: "Do Parked".into(),
                    depends_on: vec![],
                    external_blocked_by: Vec::new(),
                    contract: Some(mk_contract("cargo test p")),
                },
                ChildSpec {
                    id: "dep-c".into(),
                    title: "Dep C".into(),
                    body_md: "Do C".into(),
                    depends_on: vec!["root-a".into()],
                    external_blocked_by: Vec::new(),
                    contract: Some(mk_contract("cargo test c")),
                },
            ],
        };
        let pub_out = exec
            .publish_decompose_effects(PublishDecomposeEffectsInput {
                run_id: RunId::from_parts(100, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                epoch_id: 1,
                pool: RunnerPool::LinuxStandard,
                harness: None,
                model: None,
                duration_ms: 10,
                started_at_ms: 100,
                finished_at_ms: 110,
                usage: UsageStats::default(),
                effect: DecomposeEffectKind::Plan {
                    plan,
                    autonomy_mode: AutonomyMode::HumanMerge,
                    max_project_workitems: 4,
                    default_pool: RunnerPool::LinuxStandard,
                    base_branch: "main".into(),
                    branch_prefix: "tsf/".into(),
                    operator_login: "mikeacjones".into(),
                    prompt_rev: 1,
                    issue_body_sha256: "sha".into(),
                    plan_authorization: Some(PlanAuthorization::AwaitingOperator),
                },
            })
            .await
            .expect("publish");
        let ticket_dag: Vec<CheckpointTicketNode> = pub_out
            .reconciled_nodes
            .iter()
            .map(|n| CheckpointTicketNode {
                node_slug: n.node_slug.clone(),
                issue_number: n.issue_number,
                title: n.title.clone(),
                blocked_by_issue_numbers: n.blocked_by_issue_numbers.clone(),
                contract_sha256: n.contract_sha256.clone(),
            })
            .collect();
        let plan_sha = compute_feature_plan_sha256(1, "spec v1", &ticket_dag);

        // 4. Sync feature + checkpoint + blocker + resolution via SyncFeatureLedgerState!
        let created_feat = {
            let guard = ledger.lock().unwrap();
            guard
                .create_feature_request(&CreateFeatureRequestParams {
                    project_id: "proj".into(),
                    repo: "o/r".into(),
                    parent_issue_number: 50,
                    workitem_id: "workitem/o/r/issue/50".into(),
                    involvement: ConsoleFeatureInvolvement::Checkpoint,
                    request_body: "Feature spec".into(),
                    policy_revision: "v3:neon_astra_high_v2".into(),
                    limits: ConsoleFeaturePlanningLimits::default(),
                    created_by_principal: "mikeacjones".into(),
                    now_ms: 1_700_000_000_000,
                })
                .expect("create feature")
        };
        let cp_pkg = CheckpointReviewPackage {
            feature_id: created_feat.feature_id.clone(),
            planning_revision: 1,
            plan_sha256: plan_sha.clone(),
            spec_summary_md: "spec v1".into(),
            wayfinder_decisions: vec![],
            arbiter_summaries: vec![],
            ticket_dag: ticket_dag.clone(),
            verification_contracts: vec![],
            setup_prerequisites: vec![],
            assumptions_and_risks: vec![],
            limits: FeaturePlanningLimits::default(),
            plan_authorization: PlanAuthorization::AwaitingOperator,
            pending_impasse_blockers: vec![],
        };
        let cp_sync = exec
            .sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordPendingCheckpoint {
                feature_id: created_feat.feature_id.clone(),
                planning_revision: 1,
                package: Box::new(cp_pkg),
                owner: None,
                repo: None,
                parent_issue_number: 0,
                capture_parent_dag_snapshot: false,
            })
            .await
            .expect("sync checkpoint");
        assert!(cp_sync.synced);
        assert_eq!(
            ledger
                .lock()
                .unwrap()
                .get_pending_feature_checkpoint(&created_feat.feature_id)
                .unwrap()
                .unwrap()
                .plan_sha256,
            plan_sha
        );

        let blk = HumanOnlyBlocker {
            blocker_id: "blk-wf-1".into(),
            feature_id: created_feat.feature_id.clone(),
            workitem_id: "workitem/o/r/issue/50".into(),
            kind: HumanOnlyBlockerKind::MissingCredential,
            summary: "Missing Stripe secret".into(),
            required_action: "Add stripe-secret".into(),
            verification: VerificationRequirement::CredentialPresent {
                account: "stripe-secret".into(),
            },
            planning_revision: 1,
            created_at_ms: 1_700_000_000_001,
        };
        let blk_sync1 = exec
            .sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker {
                feature_id: created_feat.feature_id.clone(),
                workitem_id: "workitem/o/r/issue/50".into(),
                planning_revision: 1,
                blocker: blk.clone(),
            })
            .await
            .expect("sync blocker");
        let ledger_bid = blk_sync1.ledger_blocker_id.clone().expect("ledger id");
        // Retrying the same blocker sync MUST be idempotent and return the same ledger blocker ID!
        let blk_sync2 = exec
            .sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker {
                feature_id: created_feat.feature_id.clone(),
                workitem_id: "workitem/o/r/issue/50".into(),
                planning_revision: 1,
                blocker: blk,
            })
            .await
            .expect("idempotent sync blocker");
        assert_eq!(blk_sync2.ledger_blocker_id.as_deref(), Some(ledger_bid.as_str()));

        let res_sync = exec
            .sync_feature_ledger_state(SyncFeatureLedgerStateInput::MarkBlockerResolved {
                feature_id: created_feat.feature_id.clone(),
                blocker_id: ledger_bid.clone(),
                resolved_by_principal: Some("mikeacjones".into()),
                resolution_note: "verified credential".into(),
            })
            .await
            .expect("mark blocker resolved");
        assert!(res_sync.synced);
        assert_eq!(
            ledger
                .lock()
                .unwrap()
                .get_human_only_blocker(&ledger_bid)
                .unwrap()
                .unwrap()
                .status,
            ConsoleHumanOnlyBlockerStatus::Resolved
        );

        // 5. Cross-workflow legacy `/tsf approve-plan` (`plan_authorization: None`) MUST fail closed
        //    on feature parent #50 (detected via RunsLedger)!
        let legacy_err = exec
            .approve_decompose_plan(ApproveDecomposePlanInput {
                run_id: RunId::from_parts(200, 1),
                workitem_id: "workitem/other/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 4,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                plan_authorization: None,
                max_parallel_tickets: None,
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await;
        assert!(
            legacy_err.is_err(),
            "legacy plan_authorization=None must fail closed on feature parent #50"
        );

        // 6. Finding 5: Manually close #101 WITHOUT a verified merged PR, and park #102.
        //    Initial `approve_decompose_plan` MUST NOT unblock #103 and MUST NOT launch parked #102!
        gh_state.lock().unwrap().issues.get_mut(&101).unwrap().state = "closed".into();
        let auth = PlanAuthorization::OperatorApproved {
            planning_revision: 1,
            plan_sha256: plan_sha.clone(),
            approved_child_issue_numbers: vec![101, 102, 103],
        };
        let initial_out = exec
            .approve_decompose_plan(ApproveDecomposePlanInput {
                run_id: RunId::from_parts(300, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 4,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                plan_authorization: Some(auth.clone()),
                max_parallel_tickets: Some(4),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![102],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("initial approve");
        assert!(
            initial_out.started_frontier_issue_numbers.is_empty(),
            "manually closed #101 must keep #103 blocked and parked #102 must NOT launch: {:?}",
            initial_out.started_frontier_issue_numbers
        );
        assert!(initial_out.blocked_issue_numbers.contains(&103));
        assert!(launched.lock().unwrap().is_empty());

        // 7. Finding 6B: Mutate child #103's title post-approval -> BOTH `approve_decompose_plan`
        //    AND `reconcile_feature_frontier` MUST fail closed!
        let orig_title = gh_state.lock().unwrap().issues[&103].title.clone();
        gh_state.lock().unwrap().issues.get_mut(&103).unwrap().title = "Dep C (tampered)".into();
        let mutated_approve = exec
            .approve_decompose_plan(ApproveDecomposePlanInput {
                run_id: RunId::from_parts(301, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 4,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                plan_authorization: Some(auth.clone()),
                max_parallel_tickets: Some(4),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await;
        assert!(
            mutated_approve.is_err(),
            "post-approval title mutation must fail closed in approve_decompose_plan"
        );

        let mutated_reconcile = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(302, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: None,
                merged_pr_number: None,
                merged_commit_sha: None,
                plan_authorization: auth.clone(),
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 4,
                max_parallel_tickets: Some(4),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile response");
        assert!(!mutated_reconcile.merge_verified);
        assert!(mutated_reconcile.started_frontier_issue_numbers.is_empty());

        // Restore title, then remove `blocked_by` edge on #103 -> MUST ALSO fail closed!
        gh_state.lock().unwrap().issues.get_mut(&103).unwrap().title = orig_title;
        gh_state.lock().unwrap().blockers.remove(&103);
        let edge_tampered = exec
            .approve_decompose_plan(ApproveDecomposePlanInput {
                run_id: RunId::from_parts(303, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 4,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                plan_authorization: Some(auth),
                max_parallel_tickets: Some(4),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await;
        assert!(
            edge_tampered.is_err(),
            "post-approval blocked_by edge removal must fail closed"
        );

        // 8. Finding 4: Unified host command probe verifier checks allowlist identically!
        assert_eq!(
            verify_host_command_probe("state_dir_exists", "check dir", Some(tmp.path()), None).status,
            CheckStatus::Pass
        );
        assert_eq!(
            verify_host_command_probe("arbitrary_shell_cmd", "bad", Some(tmp.path()), None).status,
            CheckStatus::Fail
        );
    }

    #[tokio::test]
    async fn p3e_polish_dag_snapshot_fail_closed_branch_blocker_isolation_and_ledger_sync() {
        use tsf_adapters::ledger_sessions::CreateFeatureRequestParams;
        use tsf_policy::feature::{
            CheckpointReviewPackage, FeaturePlanningLimits, HumanOnlyBlocker,
        };
        use tsf_workflows::activities::{
            EnsureFeatureParentIssueInput, SyncFeatureLedgerStateInput,
        };

        let tmp = tempfile::tempdir().expect("tempdir");
        let gh_state = Arc::new(Mutex::new(MockGhState::default()));
        let launched = Arc::new(Mutex::new(Vec::new()));
        let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().expect("ledger")));
        let exec = LiveDecomposeExecutor::new(LiveDecomposeConfig {
            state_dir: tmp.path().to_path_buf(),
            ledger: Arc::clone(&ledger),
            github: Arc::new(MockGh {
                st: Arc::clone(&gh_state),
            }),
            trigger_client: Some(Arc::new(RecordingTrigger {
                launched: Arc::clone(&launched),
            })),
            ops_sink: None,
        })
        .with_mutation_pacing(Duration::ZERO, Arc::new(NoopPacer));

        let mk_contract = |cmd: &str| VerificationContract {
            expected_change_kind: ChangeKind::NewFeature,
            verifications: vec![ContractCheck {
                name: "unit".into(),
                cmd: cmd.into(),
                tier: CheckTier::Hermetic,
                expect_fail_on_base: false,
            }],
            must_touch_globs: vec!["src/**".into()],
            must_not_modify_globs: vec![],
            behavioral_criteria: vec!["Positive: verified".into()],
        };
        let plan = DecomposePlanProposal {
            rationale_md: Some("Two-node DAG".into()),
            children: vec![
                ChildSpec {
                    id: "a".into(),
                    title: "Node A".into(),
                    body_md: "Do A".into(),
                    depends_on: vec![],
                    external_blocked_by: Vec::new(),
                    contract: Some(mk_contract("echo a")),
                },
                ChildSpec {
                    id: "b".into(),
                    title: "Node B".into(),
                    body_md: "Do B".into(),
                    depends_on: vec!["a".into()],
                    external_blocked_by: Vec::new(),
                    contract: Some(mk_contract("echo b")),
                },
            ],
        };
        let pub_out = exec
            .publish_decompose_effects(PublishDecomposeEffectsInput {
                run_id: RunId::from_parts(100, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                epoch_id: 1,
                pool: RunnerPool::LinuxStandard,
                harness: None,
                model: None,
                duration_ms: 10,
                started_at_ms: 900,
                finished_at_ms: 910,
                usage: UsageStats::default(),
                effect: DecomposeEffectKind::Plan {
                    plan: plan.clone(),
                    autonomy_mode: AutonomyMode::HumanMerge,
                    max_project_workitems: 4,
                    default_pool: RunnerPool::LinuxStandard,
                    base_branch: "main".into(),
                    branch_prefix: "tsf/".into(),
                    operator_login: "mikeacjones".into(),
                    prompt_rev: 1,
                    issue_body_sha256: "sha".into(),
                    plan_authorization: Some(PlanAuthorization::AwaitingOperator),
                },
            })
            .await
            .expect("publish");

        let ticket_dag: Vec<CheckpointTicketNode> = pub_out
            .reconciled_nodes
            .iter()
            .map(|n| CheckpointTicketNode {
                node_slug: n.node_slug.clone(),
                issue_number: n.issue_number,
                title: n.title.clone(),
                blocked_by_issue_numbers: n.blocked_by_issue_numbers.clone(),
                contract_sha256: n.contract_sha256.clone(),
            })
            .collect();
        let plan_sha = compute_feature_plan_sha256(1, "spec v1", &ticket_dag);
        let auth = PlanAuthorization::PolicyAuthorized {
            planning_revision: 1,
            plan_sha256: plan_sha.clone(),
            approved_child_issue_numbers: vec![101, 102],
        };

        // --- #11A: Missing FrozenPlanAuthSnapshot MUST fail closed on approve & reconcile ---
        let approve_missing_auth = exec
            .approve_decompose_plan(ApproveDecomposePlanInput {
                run_id: RunId::from_parts(101, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 4,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                plan_authorization: Some(auth.clone()),
                max_parallel_tickets: Some(2),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("approve missing auth returns typed failure_code");
        assert_eq!(
            approve_missing_auth.failure_code.as_deref(),
            Some(LEGACY_PLAN_SNAPSHOT_MISSING_CODE),
            "missing FrozenPlanAuthSnapshot must emit typed legacy_plan_snapshot_missing on approve_decompose_plan"
        );
        assert!(approve_missing_auth.promoted_issue_numbers.is_empty());
        assert!(approve_missing_auth.started_frontier_issue_numbers.is_empty());
        let rec_missing_auth = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(102, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: None,
                merged_pr_number: None,
                merged_commit_sha: None,
                plan_authorization: auth.clone(),
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 4,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile response");
        assert!(!rec_missing_auth.merge_verified);
        assert!(rec_missing_auth.started_frontier_issue_numbers.is_empty());
        assert_eq!(
            rec_missing_auth.failure_code.as_deref(),
            Some(LEGACY_PLAN_SNAPSHOT_MISSING_CODE),
            "missing frozen plan-auth snapshot must emit typed legacy_plan_snapshot_missing code"
        );
        assert!(
            rec_missing_auth
                .verification_detail
                .as_deref()
                .unwrap_or("")
                .contains("snapshot missing")
        );

        // --- #11B: Corrupt FrozenPlanAuthSnapshot MUST fail closed on approve & reconcile ---
        let auth_snap = plan_auth_snapshot_path(tmp.path(), &plan_sha);
        fs::write(&auth_snap, "{corrupt json").expect("write corrupt auth snapshot");
        assert!(
            exec.approve_decompose_plan(ApproveDecomposePlanInput {
                run_id: RunId::from_parts(103, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 4,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                plan_authorization: Some(auth.clone()),
                max_parallel_tickets: Some(2),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .is_err()
        );
        let rec_corrupt_auth = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(104, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: None,
                merged_pr_number: None,
                merged_commit_sha: None,
                plan_authorization: auth.clone(),
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 4,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile corrupt auth");
        assert!(!rec_corrupt_auth.merge_verified);
        assert_eq!(
            rec_corrupt_auth.failure_code, None,
            "corrupt snapshot must NOT emit legacy_plan_snapshot_missing"
        );
        assert!(
            rec_corrupt_auth
                .verification_detail
                .as_deref()
                .unwrap_or("")
                .contains("corrupt")
        );

        // --- #17: RecordPendingCheckpoint persists blocked_by_edges, verification_contracts, pending_impasses;
        //          RecordApprovedPlanSnapshot persists policy_authorized + authorized_plan_sha256 in SQLite ---
        let feat = {
            let guard = ledger.lock().unwrap();
            guard
                .create_feature_request(&CreateFeatureRequestParams {
                    project_id: "proj".into(),
                    repo: "o/r".into(),
                    parent_issue_number: 0,
                    workitem_id: "workitem/o/r/issue/50".into(),
                    involvement: ConsoleFeatureInvolvement::Checkpoint,
                    request_body: "Feature spec".into(),
                    policy_revision: "v3:neon_astra_high_v2".into(),
                    limits: ConsoleFeaturePlanningLimits::default(),
                    created_by_principal: "mikeacjones".into(),
                    now_ms: 1_700_000_000_000,
                })
                .expect("create feature")
        };

        let impasse = HumanOnlyBlocker {
            blocker_id: "blk-impasse-1".into(),
            feature_id: feat.feature_id.clone(),
            workitem_id: "workitem/o/r/issue/50".into(),
            kind: HumanOnlyBlockerKind::DecisionRoundCapExceeded,
            summary: "Arbiter impasse on storage engine".into(),
            required_action: "Choose SQLite vs Postgres".into(),
            verification: VerificationRequirement::OperatorConfirmation {
                confirmation_key: "confirm-storage".into(),
            },
            planning_revision: 1,
            created_at_ms: 1_700_000_000_005,
        };
        let cp_pkg = CheckpointReviewPackage {
            feature_id: feat.feature_id.clone(),
            planning_revision: 1,
            plan_sha256: plan_sha.clone(),
            spec_summary_md: "spec v1".into(),
            wayfinder_decisions: vec![],
            arbiter_summaries: vec![],
            ticket_dag: ticket_dag.clone(),
            verification_contracts: vec![
                tsf_policy::feature::CheckpointTicketContract {
                    node_slug: ticket_dag[0].node_slug.clone(),
                    issue_number: ticket_dag[0].issue_number,
                    title: ticket_dag[0].title.clone(),
                    contract_sha256: ticket_dag[0].contract_sha256.clone(),
                    blocked_by_issue_numbers: ticket_dag[0].blocked_by_issue_numbers.clone(),
                    verification_contract: Some(mk_contract("echo a")),
                },
                tsf_policy::feature::CheckpointTicketContract {
                    node_slug: ticket_dag[1].node_slug.clone(),
                    issue_number: ticket_dag[1].issue_number,
                    title: ticket_dag[1].title.clone(),
                    contract_sha256: ticket_dag[1].contract_sha256.clone(),
                    blocked_by_issue_numbers: ticket_dag[1].blocked_by_issue_numbers.clone(),
                    verification_contract: Some(mk_contract("echo b")),
                },
            ],
            setup_prerequisites: vec![],
            assumptions_and_risks: vec![
                "Risk: migration requires schema lock".into(),
                "Assumption: single writer".into(),
            ],
            limits: FeaturePlanningLimits::default(),
            plan_authorization: PlanAuthorization::AwaitingOperator,
            pending_impasse_blockers: vec![impasse],
        };
        exec.sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordPendingCheckpoint {
            feature_id: feat.feature_id.clone(),
            planning_revision: 1,
            package: Box::new(cp_pkg),
            owner: None,
            repo: None,
            parent_issue_number: 0,
            capture_parent_dag_snapshot: false,
        })
        .await
        .expect("sync checkpoint");

        let cp_json = ledger
            .lock()
            .unwrap()
            .get_pending_feature_checkpoint_json(&feat.feature_id)
            .expect("get cp json")
            .expect("some cp json");
        assert_eq!(cp_json["blocked_by_edges"].as_array().unwrap().len(), 1);
        assert_eq!(cp_json["blocked_by_edges"][0]["issue_number"], 102);
        assert_eq!(cp_json["blocked_by_edges"][0]["blocked_by_issue_number"], 101);
        assert_eq!(cp_json["verification_contracts"].as_array().unwrap().len(), 2);
        assert_eq!(
            cp_json["verification_contracts"][0]["verifications"][0]["cmd"],
            "echo a"
        );
        assert_eq!(
            cp_json["verification_contracts"][0]["behavioral_criteria"][0],
            "Positive: verified"
        );
        assert_eq!(cp_json["risks"].as_array().unwrap().len(), 2);
        assert_eq!(cp_json["assumptions_and_risks"].as_array().unwrap().len(), 2);
        assert_eq!(cp_json["pending_impasses"].as_array().unwrap().len(), 1);

        exec.sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordApprovedPlanSnapshot {
            feature_id: feat.feature_id.clone(),
            workitem_id: "workitem/o/r/issue/50".into(),
            owner: "o".into(),
            repo: "r".into(),
            parent_issue_number: 50,
            planning_revision: 1,
            plan_sha256: plan_sha.clone(),
            spec_summary_md: "spec v1".into(),
            ticket_dag: ticket_dag.clone(),
            plan_authorization_state: Some("policy_authorized".into()),
        })
        .await
        .expect("record approved plan snapshot");

        let updated_feat = ledger
            .lock()
            .unwrap()
            .get_feature_request(&feat.feature_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            updated_feat.plan_authorization_state,
            ConsolePlanAuthorizationState::PolicyAuthorized
        );
        assert_eq!(
            updated_feat.authorized_plan_sha256.as_deref(),
            Some(plan_sha.as_str())
        );

        // --- #11C: Missing & corrupt FrozenParentDagSnapshot MUST fail closed on approve & reconcile ---
        let parent_snap = parent_dag_snapshot_path(tmp.path(), "o", "r", 50);
        let plan_bound_snap = parent_dag_snapshot_path_for_plan(tmp.path(), "o", "r", 50, &plan_sha);
        fs::write(&parent_snap, "not-valid-json").expect("corrupt parent snapshot");
        if plan_bound_snap.exists() {
            fs::write(&plan_bound_snap, "not-valid-json").expect("corrupt plan-bound snapshot");
        }
        assert!(
            exec.approve_decompose_plan(ApproveDecomposePlanInput {
                run_id: RunId::from_parts(105, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 4,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                plan_authorization: Some(auth.clone()),
                max_parallel_tickets: Some(2),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .is_err()
        );
        let _ = fs::remove_file(&parent_snap);
        let _ = fs::remove_file(&plan_bound_snap);
        let rec_missing_parent = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(106, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: None,
                merged_pr_number: None,
                merged_commit_sha: None,
                plan_authorization: auth,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 4,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile missing parent");
        assert!(!rec_missing_parent.merge_verified);
        assert_eq!(
            rec_missing_parent.failure_code.as_deref(),
            Some(LEGACY_PLAN_SNAPSHOT_MISSING_CODE),
            "missing frozen parent DAG snapshot must emit typed legacy_plan_snapshot_missing code"
        );
        assert!(
            rec_missing_parent
                .verification_detail
                .as_deref()
                .unwrap_or("")
                .contains("parent DAG snapshot missing")
        );

        // --- #11D: Unwritable state_dir MUST fail closed when writing FrozenParentDagSnapshot ---
        let blocking_file = tmp.path().join("not-a-dir");
        fs::write(&blocking_file, "file-not-dir").expect("write blocking file");
        let bad_dir_exec = LiveDecomposeExecutor::new(LiveDecomposeConfig {
            state_dir: blocking_file,
            ledger: Arc::clone(&ledger),
            github: Arc::new(MockGh {
                st: Arc::clone(&gh_state),
            }),
            trigger_client: None,
            ops_sink: None,
        })
        .with_mutation_pacing(Duration::ZERO, Arc::new(NoopPacer));
        let write_fail = bad_dir_exec
            .publish_decompose_effects(PublishDecomposeEffectsInput {
                run_id: RunId::from_parts(107, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                epoch_id: 1,
                pool: RunnerPool::LinuxStandard,
                harness: None,
                model: None,
                duration_ms: 10,
                started_at_ms: 900,
                finished_at_ms: 910,
                usage: UsageStats::default(),
                effect: DecomposeEffectKind::Plan {
                    plan,
                    autonomy_mode: AutonomyMode::HumanMerge,
                    max_project_workitems: 4,
                    default_pool: RunnerPool::LinuxStandard,
                    base_branch: "main".into(),
                    branch_prefix: "tsf/".into(),
                    operator_login: "mikeacjones".into(),
                    prompt_rev: 1,
                    issue_body_sha256: "sha".into(),
                    plan_authorization: Some(PlanAuthorization::AwaitingOperator),
                },
            })
            .await;
        assert!(
            write_fail.is_err(),
            "FrozenParentDagSnapshot write failure must fail closed"
        );

        // --- #12: Distinct branch blockers with identical kind/summary/required_action get DISTINCT ledger IDs ---
        let branch_blk_a = HumanOnlyBlocker {
            blocker_id: "blk-branch-101".into(),
            feature_id: feat.feature_id.clone(),
            workitem_id: "workitem/o/r/issue/101".into(),
            kind: HumanOnlyBlockerKind::MissingCredential,
            summary: "Missing external API key".into(),
            required_action: "Add secret to Keychain".into(),
            verification: VerificationRequirement::CredentialPresent {
                account: "shared-key".into(),
            },
            planning_revision: 1,
            created_at_ms: 1_700_000_000_010,
        };
        let branch_blk_b = HumanOnlyBlocker {
            blocker_id: "blk-branch-102".into(),
            feature_id: feat.feature_id.clone(),
            workitem_id: "workitem/o/r/issue/102".into(),
            kind: HumanOnlyBlockerKind::MissingCredential,
            summary: "Missing external API key".into(),
            required_action: "Add secret to Keychain".into(),
            verification: VerificationRequirement::CredentialPresent {
                account: "shared-key".into(),
            },
            planning_revision: 1,
            created_at_ms: 1_700_000_000_011,
        };
        let branch_blk_a_diff_verif = HumanOnlyBlocker {
            blocker_id: "blk-branch-101-other-cred".into(),
            feature_id: feat.feature_id.clone(),
            workitem_id: "workitem/o/r/issue/101".into(),
            kind: HumanOnlyBlockerKind::MissingCredential,
            summary: "Missing external API key".into(),
            required_action: "Add secret to Keychain".into(),
            verification: VerificationRequirement::CredentialPresent {
                account: "other-key".into(),
            },
            planning_revision: 1,
            created_at_ms: 1_700_000_000_012,
        };
        let sync_a = exec
            .sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker {
                feature_id: feat.feature_id.clone(),
                workitem_id: "workitem/o/r/issue/50".into(),
                planning_revision: 1,
                blocker: branch_blk_a,
            })
            .await
            .expect("sync branch A");
        let sync_b = exec
            .sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker {
                feature_id: feat.feature_id.clone(),
                workitem_id: "workitem/o/r/issue/50".into(),
                planning_revision: 1,
                blocker: branch_blk_b,
            })
            .await
            .expect("sync branch B");
        let sync_a2 = exec
            .sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker {
                feature_id: feat.feature_id.clone(),
                workitem_id: "workitem/o/r/issue/50".into(),
                planning_revision: 1,
                blocker: branch_blk_a_diff_verif,
            })
            .await
            .expect("sync branch A diff verif");
        let id_a = sync_a.ledger_blocker_id.unwrap();
        let id_b = sync_b.ledger_blocker_id.unwrap();
        let id_a2 = sync_a2.ledger_blocker_id.unwrap();
        assert_ne!(id_a, id_b, "distinct branch blockers must never collapse into one ledger ID");
        assert_ne!(id_a, id_a2, "distinct verification requirements must never collapse");

        // --- #16: MarkBlockerVerificationFailed reopens verifying -> open ---
        {
            let guard = ledger.lock().unwrap();
            guard
                .mark_human_only_blocker_verifying(&feat.feature_id, &id_a, "mikeacjones", "probe")
                .expect("mark verifying");
            assert_eq!(
                guard.get_human_only_blocker(&id_a).unwrap().unwrap().status,
                ConsoleHumanOnlyBlockerStatus::Verifying
            );
        }
        exec.sync_feature_ledger_state(
            SyncFeatureLedgerStateInput::MarkBlockerVerificationFailed {
                feature_id: feat.feature_id.clone(),
                blocker_id: id_a.clone(),
                reason: "keychain lookup failed on worker".into(),
            },
        )
        .await
        .expect("mark verification failed");
        assert_eq!(
            ledger
                .lock()
                .unwrap()
                .get_human_only_blocker(&id_a)
                .unwrap()
                .unwrap()
                .status,
            ConsoleHumanOnlyBlockerStatus::Open
        );
        // Resolving branch A does NOT resolve branch B!
        exec.sync_feature_ledger_state(SyncFeatureLedgerStateInput::MarkBlockerResolved {
            feature_id: feat.feature_id.clone(),
            blocker_id: id_a.clone(),
            resolved_by_principal: Some("mikeacjones".into()),
            resolution_note: "verified".into(),
        })
        .await
        .expect("resolve A");
        assert_eq!(
            ledger.lock().unwrap().get_human_only_blocker(&id_a).unwrap().unwrap().status,
            ConsoleHumanOnlyBlockerStatus::Resolved
        );
        assert_eq!(
            ledger.lock().unwrap().get_human_only_blocker(&id_b).unwrap().unwrap().status,
            ConsoleHumanOnlyBlockerStatus::Open
        );

        // --- #15: EnsureFeatureParentIssue persists parent_issue_number so retries reuse it ---
        let p1 = exec
            .ensure_feature_parent_issue(EnsureFeatureParentIssueInput {
                feature_id: feat.feature_id.clone(),
                workitem_id: "workitem/o/r/issue/0".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                request_prompt: "Provision once".into(),
            })
            .await
            .expect("provision first");
        assert!(p1.parent_issue_number > 0);
        let p2 = exec
            .ensure_feature_parent_issue(EnsureFeatureParentIssueInput {
                feature_id: feat.feature_id.clone(),
                workitem_id: "workitem/o/r/issue/0".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                request_prompt: "Provision once".into(),
            })
            .await
            .expect("provision retry");
        assert_eq!(
            p1.parent_issue_number, p2.parent_issue_number,
            "EnsureFeatureParentIssue retry must reuse persisted parent_issue_number"
        );

        // --- #15: RecordHumanOnlyBlocker with missing feature_id MUST return retryable ActivityError
        //          (NEVER Ok(synced: false) that would silently park a phantom blocker!) ---
        let missing_feat_blk = exec
            .sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker {
                feature_id: "ftr_does_not_exist".into(),
                workitem_id: "workitem/o/r/issue/50".into(),
                planning_revision: 1,
                blocker: HumanOnlyBlocker {
                    blocker_id: "blk-missing-parent".into(),
                    feature_id: "ftr_does_not_exist".into(),
                    workitem_id: "workitem/o/r/issue/50".into(),
                    kind: HumanOnlyBlockerKind::MissingCredential,
                    summary: "Missing token".into(),
                    required_action: "Add token".into(),
                    verification: VerificationRequirement::CredentialPresent {
                        account: "tok".into(),
                    },
                    planning_revision: 1,
                    created_at_ms: 1_700_000_000_999,
                },
            })
            .await;
        match missing_feat_blk {
            Err(ActivityError::Application(app)) => {
                assert!(
                    !app.is_non_retryable(),
                    "missing feature_requests row must return retryable ActivityError"
                );
            }
            other => panic!("expected retryable ActivityError, got {other:?}"),
        }

        // --- #6: Legacy reauth MUST capture FrozenParentDagSnapshot DURING RecordPendingCheckpoint
        //         BEFORE operator approval, NEVER trusting unreviewed post-approval GitHub bodies! ---
        // Remove the parent snapshot file to simulate an upgraded legacy feature.
        let parent_snap_path_reauth = parent_dag_snapshot_path(tmp.path(), "o", "r", 50);
        let _ = fs::remove_file(&parent_snap_path_reauth);
        assert!(!parent_snap_path_reauth.exists());

        // 1. Calling RecordApprovedPlanSnapshot directly while FrozenParentDagSnapshot is missing
        //    MUST fail closed (no post-approval capture fallback!).
        let post_approval_err = exec
            .sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordApprovedPlanSnapshot {
                feature_id: feat.feature_id.clone(),
                workitem_id: "workitem/o/r/issue/50".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                planning_revision: 1,
                plan_sha256: plan_sha.clone(),
                spec_summary_md: "spec v1".into(),
                ticket_dag: ticket_dag.clone(),
                plan_authorization_state: Some("operator_approved".into()),
            })
            .await;
        assert!(
            post_approval_err.is_err(),
            "RecordApprovedPlanSnapshot must refuse missing pre-approval FrozenParentDagSnapshot"
        );
        assert!(
            !parent_snap_path_reauth.exists(),
            "RecordApprovedPlanSnapshot must NEVER fabricate FrozenParentDagSnapshot post-approval"
        );

        // 2. RecordPendingCheckpoint with `capture_parent_dag_snapshot: true` captures the live
        //    GitHub bodies into FrozenParentDagSnapshot BEFORE approval, embeds child body hashes
        //    into spec_summary_md, and recomputes a new plan_sha256!
        let pre_reauth_pkg = CheckpointReviewPackage {
            feature_id: feat.feature_id.clone(),
            planning_revision: 1,
            plan_sha256: plan_sha.clone(),
            spec_summary_md: "spec v1".into(),
            wayfinder_decisions: vec![],
            arbiter_summaries: vec![],
            ticket_dag: ticket_dag.clone(),
            verification_contracts: vec![],
            setup_prerequisites: vec![],
            assumptions_and_risks: vec![],
            limits: FeaturePlanningLimits::default(),
            plan_authorization: PlanAuthorization::AwaitingOperator,
            pending_impasse_blockers: vec![],
        };
        let reauth_cp_out = exec
            .sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordPendingCheckpoint {
                feature_id: feat.feature_id.clone(),
                planning_revision: 1,
                package: Box::new(pre_reauth_pkg),
                owner: Some("o".into()),
                repo: Some("r".into()),
                parent_issue_number: 50,
                capture_parent_dag_snapshot: true,
            })
            .await
            .expect("pre-approval reauth RecordPendingCheckpoint succeeds");
        assert!(parent_snap_path_reauth.exists());
        let updated_pkg = reauth_cp_out
            .updated_checkpoint_package
            .expect("updated_checkpoint_package returned with pre-approval body hashes");
        assert_ne!(
            updated_pkg.plan_sha256, plan_sha,
            "reauth plan_sha256 must commit to frozen child body hashes"
        );
        assert!(
            updated_pkg.spec_summary_md.contains("body_sha256=")
                && updated_pkg.spec_summary_md.contains("live_dag_sha256:"),
            "reauth spec_summary_md must expose frozen child body hashes to operator"
        );
        assert_eq!(updated_pkg.verification_contracts.len(), 2);
        assert!(
            updated_pkg
                .verification_contracts
                .iter()
                .all(|c| c.verification_contract.is_some()),
            "pre-approval reauth checkpoint must populate full VerificationContract entries"
        );

        // 3. Mutate child #101 body on GitHub AFTER pre-approval capture -> RecordApprovedPlanSnapshot
        //    MUST fail closed (rejecting the unreviewed post-approval body mutation!).
        let orig_body_101 = gh_state
            .lock()
            .unwrap()
            .issues
            .get(&101)
            .expect("child 101")
            .body
            .clone();
        gh_state
            .lock()
            .unwrap()
            .issues
            .get_mut(&101)
            .unwrap()
            .body
            .push_str("\nMALICIOUS_UNREVIEWED_POST_APPROVAL_EDIT");
        let mutated_err = exec
            .sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordApprovedPlanSnapshot {
                feature_id: feat.feature_id.clone(),
                workitem_id: "workitem/o/r/issue/50".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                planning_revision: 1,
                plan_sha256: updated_pkg.plan_sha256.clone(),
                spec_summary_md: updated_pkg.spec_summary_md.clone(),
                ticket_dag: updated_pkg.ticket_dag.clone(),
                plan_authorization_state: Some("operator_approved".into()),
            })
            .await;
        assert!(
            mutated_err.is_err(),
            "RecordApprovedPlanSnapshot must reject post-approval child body mutation"
        );

        // 4. Restore reviewed body -> RecordApprovedPlanSnapshot succeeds against frozen snapshot!
        gh_state.lock().unwrap().issues.get_mut(&101).unwrap().body = orig_body_101;
        exec.sync_feature_ledger_state(SyncFeatureLedgerStateInput::RecordApprovedPlanSnapshot {
            feature_id: feat.feature_id.clone(),
            workitem_id: "workitem/o/r/issue/50".into(),
            owner: "o".into(),
            repo: "r".into(),
            parent_issue_number: 50,
            planning_revision: 1,
            plan_sha256: updated_pkg.plan_sha256.clone(),
            spec_summary_md: updated_pkg.spec_summary_md.clone(),
            ticket_dag: updated_pkg.ticket_dag.clone(),
            plan_authorization_state: Some("operator_approved".into()),
        })
        .await
        .expect("unmodified reviewed bodies pass RecordApprovedPlanSnapshot");
    }
}
