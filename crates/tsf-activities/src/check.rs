//! Live `ExecuteCheckRun`, `ReapAndClassifyOrphanRun`, `LookupBaseCheckCache`,
//! and `PublishCheckEffects` activity executors (Spec §2.1 #2, §2.3, §2.4, ADR-0005, ADR-0008).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::git_host::{BrakePublicationRequest, GitHost};
use tsf_adapters::git_mirror::{BareMirrorStore, CheckoutStreamRequest};
use tsf_adapters::github::{
    CheckPublishSurface, CreateCheckRunRequest, GitHubAppClient, OpsFaultReport,
};
use tsf_adapters::github_webhook::DEFAULT_GITHUB_WEB_BASE_URL;
use tsf_adapters::host_checks::{GIB_BYTES, free_bytes_at};
use tsf_adapters::ledger::{
    BaseCheckCacheRow, CheckOutcomePersistence, CiHealthRow, EventInsert,
    ExecutedTestCountCacheRow, RunFtsEntry, RunRecord, RunsLedger,
};
use tsf_adapters::reaper::{ActiveRunLease, wipe_active_run_dir};
use tsf_adapters::runner::{
    RunArchiveManifest, Runner, RunnerContainerSpec, RunnerError, write_check_archive_zst,
};
use tsf_adapters::runner_backend::{
    AdmittedExecutionPlan, CancellationToken as BackendCancellationToken, CheckGroupWorkload,
    DEFAULT_MAX_ARTIFACT_BYTES, DEFAULT_MAX_OUTPUT_BYTES, HookExecutionResult, RunnerBackend,
    RunnerBackendRegistry, RunnerExecutionHook, RunnerWorkload, WorkloadExecutionOptions,
};
use tsf_adapters::tart_runner::{provision_and_boot_simulators, verify_macos_zero_apple_certs};
use tsf_adapters::time::{current_unix_ms, current_utc_rfc3339};
use tsf_policy::adversarial::{
    parse_executed_test_count, select_stage1_checks, stage1_checks_hash,
};
use tsf_policy::capacity::runner_pool_as_str;
use tsf_policy::climb::{
    compute_median_score, effective_climb_immutable_globs, parse_metric_sample_json,
    validate_climb_immutable_coverage,
};
use tsf_policy::config::{
    AutonomyMode, CheckStepConfig, CheckTier, ClimbConfig, GitHostAdapterKind, HostConfig,
    PerfGuardConfig, PerfOptimizeConfig, ProjectsConfig, RepoConfig, RepoRole, RunnerAdapterKind,
    RunnerPool,
};
use tsf_policy::contract::{
    evaluate_base_anchored_repo_config, prepend_greppable_error_summary,
    validate_interactive_ui_checks,
};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::identity::{GitHostId, RepositoryRef};
use tsf_policy::macos::{SIMCTL_BOOTSTATUS_TIMEOUT_SECS, simulator_adhoc_signing_env};
use tsf_policy::mcp::{glob_match, validate_changed_paths};
use tsf_policy::perf_guard::{
    ParsedPerfMetric, check_perf_guard_immutable_paths, compute_harness_tree_sha,
    compute_perf_config_sha, compute_perf_fingerprint, evaluate_perf_guard_samples,
    is_guard_optimize_recommended, parse_perf_metric_output, perf_guard_matches_changed_paths,
};
use tsf_policy::triage::{BaseCheckResult, PreflightFailure, RunnerFailureKind};
use tsf_policy::trigger::{
    BrakePublicationIntent, BrakePublicationPolicy, BrakePublicationStatus, PublicationReceipt,
    deterministic_brake_external_id, resolve_brake_publication_policy,
};
use tsf_workflows::activities::{
    CheckStepResult, CiHealthKind, ClimbCheckMeasurement, DiskFloorRefusal, ExecuteCheckRunInput,
    ExecuteCheckRunOutput, LookupBaseCheckCacheInput, PerfEvidenceSnapshot, PerfGuardResult,
    PersistBrakeOutcomeInput, PersistBrakeOutcomeOutput, PublishBrakeInput, PublishBrakeOutput,
    PublishCheckEffectsInput, PublishCheckEffectsOutput, ReapOrphanRunInput, ReapOrphanRunOutput,
    RecordBrakePublicationExhaustedInput, RecordBrakePublicationExhaustedOutput,
    VerifiedCompanionRepo,
};

use crate::execution_plan::{
    persist_captured_failure_artifacts, stale_execution_plan_activity_error,
};
use crate::runner_common::{
    ActivityHeartbeatGuard, CancellableExecParams, CompanionMirrorState, EgressGuardPreflightError,
    MirrorRunSyncParams, WorkingRepoKey, allocate_companion_workspace_dirs, ensure_egress_guard,
    exec_cancellable_params, find_delivery_branch_at_sha_for_host, load_companion_working_repos,
    load_companion_working_repos_excluding_host, load_project_working_repos,
    resolve_checkout_refspecs,
    resolve_companion_mirror_state_for_host, resolve_public_release_project_context,
    resolve_workitem_repo_git_host_opt, sync_bare_mirror_for_run_with_host,
    write_initial_active_run_lease,
};
use crate::{OpsAlertSink, git_host_error_to_activity_error, github_error_to_activity_error};

/// Default heartbeat interval for `ExecuteCheckRun` (`500ms` so server-initiated superseded-SHA
/// cancellations arrive in `< 700ms` even during `40m` Stage-A drain, Spec §1.2 / ADR-0008).
pub const RUNNER_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(500);

/// Default host free-SSD floor (`80 GiB`, Spec §1.4 / ADR-0005).
pub const DEFAULT_FREE_SSD_FLOOR_GIB: u64 = 80;

/// Maximum UTF-8 bytes retained in `ExecuteCheckRunOutput.raw_excerpt` (keeps workflow history lean).
const MAX_EXCERPT_BYTES: usize = 16 * 1024;

/// Injectable execution seam for `RunnerActivities::execute_check_run`.
pub trait CheckRunExecutor: Send + Sync {
    fn execute_check<'a>(
        &'a self,
        ctx: ActivityContext,
        input: ExecuteCheckRunInput,
        drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteCheckRunOutput, ActivityError>> + Send + 'a>>;
}

/// Injectable execution seam for `RunnerActivities::reap_and_classify_orphan_run`.
pub trait ReapOrphanRunExecutor: Send + Sync {
    fn reap_and_classify<'a>(
        &'a self,
        input: ReapOrphanRunInput,
    ) -> Pin<Box<dyn Future<Output = Result<ReapOrphanRunOutput, ActivityError>> + Send + 'a>>;
}

/// Injectable execution seam for `OrchestratorActivities::{lookup_base_check_cache,
/// publish_check_effects, persist_brake_outcome, publish_brake, record_brake_publication_exhausted}`.
pub trait CheckEffectsPublisher: Send + Sync {
    fn lookup_base_check_cache<'a>(
        &'a self,
        input: LookupBaseCheckCacheInput,
    ) -> Pin<Box<dyn Future<Output = Result<Option<BaseCheckResult>, ActivityError>> + Send + 'a>>;

    fn publish_check_effects<'a>(
        &'a self,
        input: PublishCheckEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishCheckEffectsOutput, ActivityError>> + Send + 'a>>;

    /// Atomically persist the aggregate Brake result and durable publication intent in
    /// `runs-ledger.db` before any external Git host API call (Spec §2.6).
    ///
    /// Default implementation delegates to [`Self::publish_check_effects`] for backward
    /// compatibility with lightweight test doubles.
    fn persist_brake_outcome<'a>(
        &'a self,
        input: PersistBrakeOutcomeInput,
    ) -> Pin<Box<dyn Future<Output = Result<PersistBrakeOutcomeOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let external_id = deterministic_brake_external_id(
                &input.effects.project_id,
                &input.effects.workitem_id,
                &input.effects.run_id.to_string(),
            );
            let role = input.repo_role.unwrap_or(RepoRole::Primary);
            let publish_base = input.publish_base_checks_override.unwrap_or(false);
            let policy = if !input.effects.is_base_check && !input.effects.publish_github_check {
                BrakePublicationPolicy::LedgerOnly
            } else {
                resolve_brake_publication_policy(
                    role,
                    input.effects.is_base_check,
                    input.is_base_comparison,
                    publish_base,
                )
            };
            let run_id = input.effects.run_id;
            let out = self.publish_check_effects(input.effects).await?;
            Ok(PersistBrakeOutcomeOutput {
                run_id,
                external_id,
                policy,
                ledger_recorded: out.ledger_recorded,
                base_cache_written: out.base_cache_written,
                already_published: true,
                receipt: None,
            })
        })
    }

    /// Independently retryable external Brake publication via `GitHost::publish_brake` (Spec §2.6).
    fn publish_brake<'a>(
        &'a self,
        input: PublishBrakeInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishBrakeOutput, ActivityError>> + Send + 'a>> {
        Box::pin(async move {
            Ok(PublishBrakeOutput {
                run_id: input.run_id,
                external_id: input.external_id,
                status: BrakePublicationStatus::Published,
                receipt: None,
                check_run_id: None,
                pinned_comment_id: None,
            })
        })
    }

    /// Record `BrakePublicationStatus::Exhausted` in `runs-ledger.db` and surface an Attention
    /// Inbox / operator alert while preserving the completed local Brake result (Spec §2.6).
    fn record_brake_publication_exhausted<'a>(
        &'a self,
        input: RecordBrakePublicationExhaustedInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<RecordBrakePublicationExhaustedOutput, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            Ok(RecordBrakePublicationExhaustedOutput {
                run_id: input.run_id,
                external_id: input.external_id,
                status: BrakePublicationStatus::Exhausted,
                inbox_event_recorded: false,
            })
        })
    }
}

/// Configuration for [`RunnerCheckRunExecutor`].
#[derive(Clone)]
pub struct RunnerCheckRunConfig {
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub runner: Arc<dyn Runner>,
    pub free_ssd_floor_gib: u64,
    pub heartbeat_interval: Duration,
    /// Optional override remote URL base for local/test git mirrors (defaults to `https://github.com`).
    pub git_remote_base_url: Option<String>,
    /// Optional GitHub App client used to mint short-lived `contents: read` tokens for private mirror fetch.
    pub github_client: Option<Arc<GitHubAppClient>>,
    /// When `true` (default in production), verifies `DOCKER-USER` `tsf-egress-guard` (or `softnet` SUID on `TartRunner`) in Gate-0 preflight.
    pub verify_egress_guard: bool,
    /// When `true` (default in production), syncs bare mirror from remote before streaming checkout.
    pub sync_mirror_before_checkout: bool,
    /// Readiness timeout for `xcrun simctl bootstatus <udid> -b` on `macos-xcode` (`90s` default, ADR-0005).
    pub simctl_boot_timeout: Duration,
    /// Optional shared `RunsLedger` handle for caching executed test counts (`#84`).
    /// When `None`, falls back to opening `<state_dir>/runs-ledger.db`.
    pub ledger: Option<Arc<Mutex<RunsLedger>>>,
    /// Optional Phase 4C host-owned [`RunnerBackendRegistry`] used to verify live platform/image
    /// revisions against `input.resolved_plan` and execute Check groups through [`RunnerBackend`]
    /// (Spec §3.2, §3.3, ADR-0021).
    pub runner_backend_registry: Option<Arc<RunnerBackendRegistry>>,
}

impl RunnerCheckRunConfig {
    pub fn new(state_dir: PathBuf, cache_dir: PathBuf, runner: impl Into<Arc<dyn Runner>>) -> Self {
        Self {
            state_dir,
            cache_dir,
            runner: runner.into(),
            free_ssd_floor_gib: DEFAULT_FREE_SSD_FLOOR_GIB,
            heartbeat_interval: RUNNER_HEARTBEAT_INTERVAL,
            git_remote_base_url: None,
            github_client: None,
            verify_egress_guard: true,
            sync_mirror_before_checkout: true,
            simctl_boot_timeout: Duration::from_secs(SIMCTL_BOOTSTATUS_TIMEOUT_SECS),
            ledger: None,
            runner_backend_registry: None,
        }
    }

    /// Attach a host-owned [`RunnerBackendRegistry`] for Phase 4C admitted execution (Spec §3.3).
    pub fn with_runner_backend_registry(
        mut self,
        registry: Arc<RunnerBackendRegistry>,
    ) -> Self {
        self.runner_backend_registry = Some(registry);
        self
    }
}

/// Production disposable Runner `Check` Brake executor across Linux (`DockerRunner`) and macOS (`TartRunner`) (Spec §2.1 #2, ADR-0005, ADR-0008).
pub struct RunnerCheckRunExecutor {
    cfg: RunnerCheckRunConfig,
}

impl RunnerCheckRunExecutor {
    pub fn new(cfg: RunnerCheckRunConfig) -> Self {
        Self { cfg }
    }

    fn store_executed_test_count(&self, row: &ExecutedTestCountCacheRow) {
        if let Some(ref ledger) = self.cfg.ledger {
            if let Ok(guard) = ledger.lock() {
                let _ = guard.put_executed_test_count(row);
            }
            return;
        }
        if let Ok(ledger) = RunsLedger::open(self.cfg.state_dir.join("runs-ledger.db")) {
            let _ = ledger.put_executed_test_count(row);
        }
    }

    /// Persist a Check Brake archive to `<state_dir>/runs/<run_id>/` and record a matching
    /// baseline row in `runs-ledger.db` (when configured) so superseded, retried, or
    /// un-published check runs never leave unindexed orphan archives.
    ///
    /// Downstream `PublishCheckEffects` (`record_check_outcome_and_publication_intent`)
    /// idempotently enriches the same `run_ulid` row with authoritative post-triage
    /// classification, `epoch_id`, `failure_sig_hash`, `ci_health`, and `brake_publications`.
    fn archive_and_record_check_run(
        &self,
        input: &ExecuteCheckRunInput,
        log_bytes: &[u8],
        manifest: &RunArchiveManifest,
        excerpt_for_fts: Option<&str>,
    ) -> Option<String> {
        let archive_path = write_check_archive_zst(
            &self.cfg.state_dir,
            input.run_id,
            log_bytes,
            manifest,
        )
        .ok()
        .map(|p| p.check_log_zst.display().to_string());

        if let Some(ref ledger) = self.cfg.ledger
            && let Ok(guard) = ledger.lock()
        {
            let parsed_fault = manifest
                .fault_code
                .as_deref()
                .and_then(|s| s.parse::<FaultCode>().ok())
                .or_else(|| (!manifest.passed).then_some(FaultCode::CheckFailed));
            let workitem_id = manifest
                .workitem_id
                .clone()
                .unwrap_or_else(|| format!("workitem/{}/{}", manifest.task, manifest.run_id));
            let record = RunRecord {
                run_ulid: manifest.run_id.clone(),
                workitem_id,
                project_id: manifest.project_id.clone(),
                repo: format!("{}/{}", input.owner, input.repo),
                task: manifest.task.clone(),
                tier: "0-token".into(),
                runner_pool: input.pool.as_str().into(),
                harness: None,
                model: None,
                effort: None,
                epoch_id: 1,
                base_sha: manifest.base_sha.clone(),
                head_sha: manifest.head_sha.clone(),
                failure_bucket: parsed_fault.map(|f| f.bucket().as_str().to_string()),
                fault_code: parsed_fault.map(|f| f.as_str().to_string()),
                failure_sig_hash: None,
                duration_ms: Some(manifest.duration_ms as i64),
                turns: None,
                input_tokens: None,
                output_tokens: None,
                cache_read_tokens: None,
                thinking_tokens: None,
                landed_at_ms: None,
                archive_pruned_stage: 0,
                started_at_ms: manifest.started_at_ms,
                finished_at_ms: Some(manifest.finished_at_ms),
            };
            let fts = excerpt_for_fts.filter(|s| !s.is_empty()).map(|excerpt| RunFtsEntry {
                summary_text: if manifest.passed {
                    format!("{} passed", manifest.task)
                } else {
                    format!(
                        "{} failed ({})",
                        manifest.task,
                        parsed_fault.map(|f| f.as_str()).unwrap_or("CheckFailed")
                    )
                },
                findings_text: parsed_fault
                    .map(|f| f.as_str().to_string())
                    .unwrap_or_default(),
                check_excerpt: excerpt.to_string(),
                tool_signatures: String::new(),
            });
            let _ = guard.upsert_run(&record, fts.as_ref());
        }

        archive_path
    }

    #[allow(clippy::too_many_arguments)]
    fn persist_executed_test_count_cache(
        &self,
        owner: &str,
        repo: &str,
        head_sha: &str,
        run_id: tsf_policy::id::RunId,
        finished_at_ms: i64,
        effective_checks: &[CheckStepConfig],
        effective_stage1_checks: &[String],
        step_test_counts: &[(String, Option<u64>)],
        truncated_steps: &BTreeSet<String>,
    ) -> Option<u64> {
        let compute_subset_count = |subset: &[CheckStepConfig]| -> Option<u64> {
            // R7 P2-3: Suppress caching executed_tests if ANY step in the subset had truncated
            // output so an incomplete prefix can never poison the base-check test count cache.
            if subset.iter().any(|s| truncated_steps.contains(&s.name)) {
                return None;
            }
            let mut sum = 0u64;
            let mut saw_any = false;
            for s in subset {
                if let Some((_, Some(n))) = step_test_counts.iter().find(|(name, _)| name == &s.name)
                {
                    sum = sum.saturating_add(*n);
                    saw_any = true;
                }
            }
            saw_any.then_some(sum)
        };

        let repo_slug = format!("{owner}/{repo}");
        let full_hash = stage1_checks_hash(effective_checks);
        let full_count = compute_subset_count(effective_checks);
        if let Some(count) = full_count {
            self.store_executed_test_count(&ExecutedTestCountCacheRow {
                repo: repo_slug.clone(),
                sha: head_sha.to_string(),
                checks_hash: full_hash.clone(),
                executed_tests: count as i64,
                run_ulid: run_id.to_string(),
                recorded_at_ms: finished_at_ms,
            });
        }
        if !effective_stage1_checks.is_empty() {
            let stage1_subset = select_stage1_checks(effective_checks, effective_stage1_checks);
            let stage1_hash = stage1_checks_hash(&stage1_subset);
            if stage1_hash != full_hash
                && let Some(sub_count) = compute_subset_count(&stage1_subset)
            {
                self.store_executed_test_count(&ExecutedTestCountCacheRow {
                    repo: repo_slug,
                    sha: head_sha.to_string(),
                    checks_hash: stage1_hash,
                    executed_tests: sub_count as i64,
                    run_ulid: run_id.to_string(),
                    recorded_at_ms: finished_at_ms,
                });
            }
        }
        full_count
    }

    /// Execute a clean-room `Check` Brake Run directly (used by both Temporal `CheckRunExecutor`
    /// and deterministic host integration tests).
    pub async fn run_without_temporal_ctx(
        &self,
        input: ExecuteCheckRunInput,
        ctx_and_drain: Option<(ActivityContext, Arc<AtomicBool>)>,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        let started_at_ms = current_unix_ms();
        let mut hb_guard = ActivityHeartbeatGuard::spawn(
            ctx_and_drain.as_ref(),
            self.cfg.heartbeat_interval,
            "running-check",
        );

        // 1. Check host free-SSD floor (`80 GiB` default) BEFORE starting any Runner!
        if let Ok(avail_bytes) = free_bytes_at(&self.cfg.state_dir) {
            let floor_bytes = self.cfg.free_ssd_floor_gib.saturating_mul(GIB_BYTES);
            if avail_bytes < floor_bytes {
                let avail_gib = avail_bytes / GIB_BYTES;
                let finished_at_ms = current_unix_ms();
                return Ok(ExecuteCheckRunOutput {
                    run_id: input.run_id,
                    passed: false,
                    check_config_sha: String::new(),
                    flaky_reruns_allowed: 0,
                    failing_step: None,
                    exit_code: None,
                    raw_excerpt: format!(
                        "DiskFloorRefused: {avail_gib} GiB free < {} GiB floor",
                        self.cfg.free_ssd_floor_gib
                    ),
                    preflight_failure: None,
                    runner_failure: None,
                    disk_floor_refused: Some(DiskFloorRefusal {
                        available_gib: avail_gib,
                        floor_gib: self.cfg.free_ssd_floor_gib,
                    }),
                    duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                    step_results: Vec::new(),
                    archive_path: None,
                    started_at_ms,
                    finished_at_ms,
                    adversarial_enabled: false,
                    force_human_merge: false,
                    policy_floor_relaxations: Vec::new(),
                    forbidden_path_failure: None,
                    climb_measurement: None,
                    executed_tests: None,
                    perf_guard_results: Vec::new(),
                    perf_evidence: None,
                    verified_companions: Vec::new(),
                    check_group_name: None,
                    failure_artifact_paths: Vec::new(),
                });
            }
        }

        // 1b. Phase 4C fail-closed live revision verification BEFORE starting any Runner (Spec §3.3).
        let admitted_backend: Option<Arc<dyn RunnerBackend>> = if let (Some(plan), Some(registry)) = (
            input.resolved_plan.as_ref(),
            self.cfg.runner_backend_registry.as_ref(),
        ) {
            let Some(backend) = registry.get(&plan.platform_id) else {
                return Err(stale_execution_plan_activity_error(format!(
                    "admitted platform '{}' not found in RunnerBackendRegistry",
                    plan.platform_id
                )));
            };
            let live_caps = backend.inspect().await.map_err(|err| {
                stale_execution_plan_activity_error(format!(
                    "failed to inspect admitted platform '{}': {err}",
                    plan.platform_id
                ))
            })?;
            if let Err(drift_err) = plan.verify_matches_live(&live_caps) {
                return Err(stale_execution_plan_activity_error(drift_err.to_string()));
            }
            Some(Arc::clone(backend))
        } else {
            None
        };

        // 2. Gate-0 preflight: verify OrbStack `DOCKER-USER` `tsf-egress-guard` or macOS `softnet`
        //    SUID, reconciling volatile rules once if missing (`#77`).
        //    When an admitted Phase 4C `RunnerBackend` was verified above, `backend.inspect()`
        //    already verified egress guard isolation for that platform.
        if self.cfg.verify_egress_guard && admitted_backend.is_none() {
            match ensure_egress_guard(self.cfg.runner.as_ref()).await {
                Ok(()) => {}
                Err(EgressGuardPreflightError::SoftnetPermissionsInvalid(detail)) => {
                    let finished_at_ms = current_unix_ms();
                    return Ok(preflight_failed_output(
                        input.run_id,
                        PreflightFailure::SoftnetPermissionsInvalid,
                        detail,
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
                Err(EgressGuardPreflightError::Missing(detail)) => {
                    let finished_at_ms = current_unix_ms();
                    return Ok(preflight_failed_output(
                        input.run_id,
                        PreflightFailure::EgressGuardMissing,
                        detail,
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
            }
        }

        // 3. Sync bare mirror (when configured) and read/validate `<head_sha>:.tsf.toml`
        //    (falling back to paired `primary` `.tsf.toml` for zero-bot `public_release` clean-room Checks)
        //    plus `<base_sha>:.tsf.toml` policy floors (`#45`, `#46` AC 2).
        let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
        let repo_git_host_res = if let Some(raw_host) = input
            .git_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            GitHostId::new(raw_host)
                .map_err(|e| format!("invalid explicit git_host '{raw_host}': {e}"))
        } else {
            resolve_workitem_repo_git_host_opt(
                &self.cfg.state_dir,
                input.workitem_id.as_deref(),
                Some(&input.project_id),
                &input.owner,
                &input.repo,
            )
        };
        let repo_git_host = match repo_git_host_res {
            Ok(host) => host,
            Err(detail) => {
                let finished_at_ms = current_unix_ms();
                return Ok(runner_failed_output(
                    input.run_id,
                    RunnerFailureKind::StartFailed,
                    detail,
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        };
        let public_release_ctx = resolve_public_release_project_context(
            &self.cfg.state_dir,
            &input.project_id,
            &input.owner,
            &input.repo,
        );
        let skip_sync = public_release_ctx.is_some()
            && mirrors
                .resolve_commit_sha_for_host(
                    &repo_git_host,
                    &input.owner,
                    &input.repo,
                    &input.head_sha,
                )
                .is_ok();
        let filtered_refspecs: Vec<String> = input
            .extra_refspecs
            .iter()
            .filter(|r| !r.starts_with("tsf-primary-config:"))
            .cloned()
            .collect();
        let effective_refspecs = resolve_checkout_refspecs(
            input.checkout_target.as_ref(),
            &filtered_refspecs,
            self.cfg.git_remote_base_url.as_deref(),
        );
        if self.cfg.sync_mirror_before_checkout && !skip_sync {
            let gh_for_sync = if public_release_ctx.is_some() {
                None
            } else {
                self.cfg.github_client.as_ref()
            };
            let sync_res = sync_bare_mirror_for_run_with_host(
                MirrorRunSyncParams {
                    state_dir: &self.cfg.state_dir,
                    github_client: gh_for_sync,
                    git_remote_base_url: self.cfg.git_remote_base_url.as_deref(),
                    owner: &input.owner,
                    repo: &input.repo,
                    target_sha: &input.head_sha,
                    extra_refspecs: &effective_refspecs,
                },
                Some(&repo_git_host),
            )
            .await?;
            if let Err(err) = sync_res {
                let finished_at_ms = current_unix_ms();
                return Ok(runner_failed_output(
                    input.run_id,
                    RunnerFailureKind::StartFailed,
                    format!("bare mirror sync failed: {err}"),
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        }

        let base_repo_cfg = if !input.is_base_check && public_release_ctx.is_none() {
            if let Some(bsha) = input
                .base_sha
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let mut base_blob = mirrors.read_blob_at_verified_commit_for_host(
                    &repo_git_host,
                    &input.owner,
                    &input.repo,
                    bsha,
                    ".tsf.toml",
                );
                if base_blob.is_err() && self.cfg.sync_mirror_before_checkout && !skip_sync {
                    let sync_res = sync_bare_mirror_for_run_with_host(
                        MirrorRunSyncParams {
                            state_dir: &self.cfg.state_dir,
                            github_client: self.cfg.github_client.as_ref(),
                            git_remote_base_url: self.cfg.git_remote_base_url.as_deref(),
                            owner: &input.owner,
                            repo: &input.repo,
                            target_sha: bsha,
                            extra_refspecs: &[],
                        },
                        Some(&repo_git_host),
                    )
                    .await?;
                    if let Err(err) = sync_res {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "bare mirror sync failed for pinned base_sha '{bsha}' of {}/{}: {err}",
                                input.owner, input.repo
                            )),
                        )));
                    }
                    base_blob = mirrors.read_blob_at_verified_commit_for_host(
                        &repo_git_host,
                        &input.owner,
                        &input.repo,
                        bsha,
                        ".tsf.toml",
                    );
                }
                match base_blob {
                    Ok(Some(bytes)) => {
                        let text = String::from_utf8(bytes).map_err(|err| {
                            ActivityError::Application(Box::new(
                                ApplicationFailure::non_retryable(format!(
                                    "base_sha .tsf.toml at {}/{}@{bsha} is not valid UTF-8: {err}",
                                    input.owner, input.repo
                                )),
                            ))
                        })?;
                        let parsed = RepoConfig::from_toml_str(&text).map_err(|err| {
                            ActivityError::Application(Box::new(
                                ApplicationFailure::non_retryable(format!(
                                    "invalid base_sha .tsf.toml at {}/{}@{bsha}: {err}",
                                    input.owner, input.repo
                                )),
                            ))
                        })?;
                        Some(parsed)
                    }
                    Ok(None) => None,
                    Err(err) => {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "failed reading pinned base_sha '{bsha}' in {}/{} for base-anchored policy floor: {err}",
                                input.owner, input.repo
                            )),
                        )));
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        let blob_res = match mirrors.read_blob_for_host(
            &repo_git_host,
            &input.owner,
            &input.repo,
            &input.head_sha,
            ".tsf.toml",
        ) {
            Ok(None) if public_release_ctx.is_some() => {
                let (primary_entry, _) = public_release_ctx.as_ref().unwrap();
                let primary_host = primary_entry.effective_git_host_id();
                let primary_rev = input
                    .extra_refspecs
                    .iter()
                    .find_map(|r| r.strip_prefix("tsf-primary-config:"))
                    .unwrap_or("HEAD");
                mirrors.read_blob_for_host(
                    &primary_host,
                    &primary_entry.owner,
                    &primary_entry.name,
                    primary_rev,
                    ".tsf.toml",
                )
            }
            other => other,
        };

        let raw_tsf_toml = match blob_res {
            Ok(Some(bytes)) => match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(err) => {
                    let finished_at_ms = current_unix_ms();
                    return Ok(preflight_failed_output(
                        input.run_id,
                        PreflightFailure::InvalidTsfToml(format!("non-UTF8 .tsf.toml: {err}")),
                        format!(".tsf.toml is not valid UTF-8: {err}"),
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
            },
            Ok(None) => {
                let finished_at_ms = current_unix_ms();
                if base_repo_cfg.is_some() && input.autonomy_mode == AutonomyMode::AutonomousSquash
                {
                    let msg =
                        "ForbiddenPath: .tsf.toml deleted relative to base_sha under autonomous_squash"
                            .to_string();
                    let formatted =
                        prepend_greppable_error_summary("policy-floor", Some(1), 0, 1, &msg);
                    return Ok(ExecuteCheckRunOutput {
                        run_id: input.run_id,
                        passed: false,
                        check_config_sha: String::new(),
                        flaky_reruns_allowed: 0,
                        failing_step: Some("policy-floor".into()),
                        exit_code: Some(1),
                        raw_excerpt: formatted,
                        preflight_failure: None,
                        runner_failure: None,
                        disk_floor_refused: None,
                        duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                        step_results: Vec::new(),
                        archive_path: None,
                        started_at_ms,
                        finished_at_ms,
                        adversarial_enabled: false,
                        force_human_merge: false,
                        policy_floor_relaxations: vec![msg.clone()],
                        forbidden_path_failure: Some(msg),
                        climb_measurement: None,
                        executed_tests: None,
                        perf_guard_results: Vec::new(),
                        perf_evidence: None,
                        verified_companions: Vec::new(),
                        check_group_name: None,
                        failure_artifact_paths: Vec::new(),
                    });
                }
                let mut out = preflight_failed_output(
                    input.run_id,
                    PreflightFailure::InvalidTsfToml(".tsf.toml not found at head_sha".into()),
                    format!(".tsf.toml missing at {}", input.head_sha),
                    started_at_ms,
                    finished_at_ms,
                );
                if base_repo_cfg.is_some() {
                    out.force_human_merge = true;
                }
                return Ok(out);
            }
            Err(err) => {
                let finished_at_ms = current_unix_ms();
                return Ok(runner_failed_output(
                    input.run_id,
                    RunnerFailureKind::StartFailed,
                    format!("failed to read .tsf.toml from bare mirror: {err}"),
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        };

        let check_config_sha = sha256_hex(raw_tsf_toml.as_bytes());
        let repo_cfg = match RepoConfig::from_toml_str(&raw_tsf_toml) {
            Ok(cfg) => cfg,
            Err(err) => {
                let finished_at_ms = current_unix_ms();
                return Ok(preflight_failed_output(
                    input.run_id,
                    PreflightFailure::InvalidTsfToml(err.to_string()),
                    format!("invalid .tsf.toml: {err}"),
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        };

        // 3b. Evaluate `base_sha`-anchored `.tsf.toml` policy floors (`[[checks]]`, `[[check_groups]]`,
        //     `[adversarial]`, `[evidence]`, `[triage]`, `[[climbs]]`, `[[perf_guards]]`, `[perf_optimize]`)
        //     and interactive UI check requirement (`#46` AC 2 & AC 3, ADR-0013 amendment).
        let (
            effective_checks,
            effective_check_groups,
            effective_flaky_reruns,
            adversarial_enabled,
            effective_stage1_checks,
            effective_ui_globs,
            force_human_merge,
            policy_floor_relaxations,
            effective_climbs,
            effective_perf_guards,
            effective_perf_optimize,
        ) = if !input.is_base_check && input.base_sha.is_some() && public_release_ctx.is_none() {
            let floor = evaluate_base_anchored_repo_config(
                base_repo_cfg.as_ref(),
                &repo_cfg,
                input.autonomy_mode,
            );
            if floor.rejected_fault == Some(FaultCode::ForbiddenPath) {
                let finished_at_ms = current_unix_ms();
                let msg = format!(
                    "ForbiddenPath: .tsf.toml relaxes base_sha policy floor under autonomous_squash: {}",
                    floor.relaxations.join("; ")
                );
                let formatted =
                    prepend_greppable_error_summary("policy-floor", Some(1), 0, 1, &msg);
                let manifest = RunArchiveManifest {
                    run_id: input.run_id.to_string(),
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    task: "check".into(),
                    head_sha: Some(input.head_sha.clone()),
                    base_sha: input.base_sha.clone(),
                    passed: false,
                    fault_code: Some(FaultCode::ForbiddenPath.as_str().into()),
                    duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                    started_at_ms,
                    finished_at_ms,
                };
                let archive_path = self.archive_and_record_check_run(
                    &input,
                    formatted.as_bytes(),
                    &manifest,
                    Some(&formatted),
                );
                return Ok(ExecuteCheckRunOutput {
                    run_id: input.run_id,
                    passed: false,
                    check_config_sha,
                    flaky_reruns_allowed: floor.effective_triage.flaky_reruns,
                    failing_step: Some("policy-floor".into()),
                    exit_code: Some(1),
                    raw_excerpt: formatted,
                    preflight_failure: None,
                    runner_failure: None,
                    disk_floor_refused: None,
                    duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                    step_results: Vec::new(),
                    archive_path,
                    started_at_ms,
                    finished_at_ms,
                    adversarial_enabled: floor
                        .effective_adversarial
                        .as_ref()
                        .is_some_and(|a| a.enabled),
                    force_human_merge: floor.force_human_merge,
                    policy_floor_relaxations: floor.relaxations,
                    forbidden_path_failure: Some(msg),
                    climb_measurement: None,
                    executed_tests: None,
                    perf_guard_results: Vec::new(),
                    perf_evidence: None,
                    verified_companions: Vec::new(),
                    check_group_name: None,
                    failure_artifact_paths: Vec::new(),
                });
            }
            let adv_on = floor
                .effective_adversarial
                .as_ref()
                .is_some_and(|a| a.enabled);
            let s1_checks = floor
                .effective_adversarial
                .as_ref()
                .map(|a| a.stage1_checks.clone())
                .unwrap_or_default();
            let ui_globs = floor
                .effective_evidence
                .as_ref()
                .map(|e| e.require_pr_screenshots_on_globs.clone())
                .unwrap_or_default();
            (
                floor.effective_checks,
                floor.effective_check_groups,
                floor.effective_triage.flaky_reruns,
                adv_on,
                s1_checks,
                ui_globs,
                floor.force_human_merge,
                floor.relaxations,
                floor.effective_climbs,
                floor.effective_perf_guards,
                floor.effective_perf_optimize,
            )
        } else {
            let adv_on = repo_cfg.adversarial.as_ref().is_some_and(|a| a.enabled);
            let s1_checks = repo_cfg
                .adversarial
                .as_ref()
                .map(|a| a.stage1_checks.clone())
                .unwrap_or_default();
            let ui_globs = repo_cfg
                .evidence
                .as_ref()
                .map(|e| e.require_pr_screenshots_on_globs.clone())
                .unwrap_or_default();
            (
                repo_cfg.checks.clone(),
                repo_cfg.effective_check_groups(),
                repo_cfg.triage.flaky_reruns,
                adv_on,
                s1_checks,
                ui_globs,
                false,
                Vec::new(),
                repo_cfg.climbs.clone(),
                Vec::new(),
                None,
            )
        };

        // 3e. Resolve base-anchored `.tsf.toml` v2 Check group selection (`prep_commands`, group
        //     `checks`, and `artifacts_on_failure`, Spec §3.2, §3.3, ADR-0013).
        //     Uses `effective_check_groups` from the base-anchored policy floor (NEVER raw head
        //     groups) and NEVER silently drops later groups when `input.check_group_name` is `None`.
        let (effective_checks, group_prep_commands, group_artifacts_on_failure, active_group_name) = {
            if let Some(ref requested_group) = input.check_group_name {
                let Some(group) = effective_check_groups
                    .into_iter()
                    .find(|g| g.name == *requested_group)
                else {
                    let finished_at_ms = current_unix_ms();
                    return Ok(preflight_failed_output(
                        input.run_id,
                        PreflightFailure::InvalidTsfToml(format!(
                            "check group '{requested_group}' not found in .tsf.toml"
                        )),
                        format!("check group '{requested_group}' not found in .tsf.toml"),
                        started_at_ms,
                        finished_at_ms,
                    ));
                };
                (
                    group.checks,
                    group.prep_commands,
                    group.artifacts_on_failure,
                    Some(group.name),
                )
            } else if effective_check_groups.len() > 1 {
                // Spec §3.2 / ADR-0021: Multi-group `.tsf.toml` v2 repos MUST execute each
                // Check group in its own independently admitted child Run via `check_group_name`.
                // Never concatenate heterogeneous groups (e.g. Linux + macOS) onto a single Runner!
                let group_names: Vec<&str> = effective_check_groups
                    .iter()
                    .map(|g| g.name.as_str())
                    .collect();
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "multi-group .tsf.toml defines {} check groups ({}); each check group requires independent execution via check_group_name",
                        effective_check_groups.len(),
                        group_names.join(", ")
                    )),
                )));
            } else if effective_check_groups.len() == 1 {
                // Single effective group (v2 single-group or base-anchored floor): ALWAYS preserve
                // `prep_commands` and `artifacts_on_failure` even when `effective_checks` was
                // already populated by `EffectiveRepoPolicyFloor`!
                let only_group = effective_check_groups
                    .into_iter()
                    .next()
                    .expect("single effective group");
                let is_v2_group = repo_cfg.version >= 2
                    || !repo_cfg.check_groups.is_empty()
                    || base_repo_cfg
                        .as_ref()
                        .is_some_and(|b| b.version >= 2 || !b.check_groups.is_empty());
                let checks = if !only_group.checks.is_empty() {
                    only_group.checks
                } else {
                    effective_checks
                };
                (
                    checks,
                    only_group.prep_commands,
                    only_group.artifacts_on_failure,
                    if is_v2_group {
                        Some(only_group.name)
                    } else {
                        None
                    },
                )
            } else {
                (effective_checks, Vec::new(), Vec::new(), None)
            }
        };

        let base_perf_guard_names: BTreeSet<String> = base_repo_cfg
            .as_ref()
            .map(|cfg| cfg.perf_guards.iter().map(|g| g.name.clone()).collect())
            .unwrap_or_default();

        // 3c. Resolve selected `[[climbs]]` entry (if any) and enforce immutable_globs covering
        //     `metric_cmd` + `.tsf.toml`, as well as immutable diff check against `base_sha` (`#51` AC 1).
        let selected_climb: Option<ClimbConfig> = if let Some(ref climb_name) = input.climb_name {
            let found = effective_climbs.iter().find(|c| c.name == *climb_name).cloned();
            let climb_err = match found {
                None => Some(format!(
                    "ForbiddenPath: [[climbs]] target '{climb_name}' missing from effective .tsf.toml"
                )),
                Some(ref climb) => {
                    if let Err(reason) = validate_climb_immutable_coverage(climb) {
                        Some(format!("ForbiddenPath: {reason}"))
                    } else if !input.is_base_check
                        && let Some(ref base_sha) = input.base_sha
                    {
                        match mirrors
                            .repo_mirror_path_for_host(&repo_git_host, &input.owner, &input.repo)
                            .map_err(|e| format!("failed to locate bare mirror: {e}"))
                            .and_then(|mirror_dir| {
                                list_mirror_changed_paths(&mirror_dir, base_sha, &input.head_sha)
                            }) {
                            Ok(changed_paths) => {
                                let imm = effective_climb_immutable_globs(climb, &[]);
                                validate_changed_paths(&changed_paths, &imm)
                                    .err()
                                    .map(|errs| errs.join("; "))
                            }
                            Err(diff_err) => Some(format!(
                                "ForbiddenPath: failed to compute changed paths ({base_sha}..{}) for [[climbs]] immutable_globs verification: {diff_err}",
                                input.head_sha
                            )),
                        }
                    } else {
                        None
                    }
                }
            };
            if let Some(msg) = climb_err {
                let finished_at_ms = current_unix_ms();
                let formatted =
                    prepend_greppable_error_summary("climb-immutable", Some(1), 0, 1, &msg);
                let manifest = RunArchiveManifest {
                    run_id: input.run_id.to_string(),
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    task: if input.is_base_check {
                        "check-base".into()
                    } else {
                        "check".into()
                    },
                    head_sha: Some(input.head_sha.clone()),
                    base_sha: input.base_sha.clone(),
                    passed: false,
                    fault_code: Some(FaultCode::ForbiddenPath.as_str().into()),
                    duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                    started_at_ms,
                    finished_at_ms,
                };
                let archive_path = self.archive_and_record_check_run(
                    &input,
                    formatted.as_bytes(),
                    &manifest,
                    Some(&formatted),
                );
                return Ok(ExecuteCheckRunOutput {
                    run_id: input.run_id,
                    passed: false,
                    check_config_sha,
                    flaky_reruns_allowed: effective_flaky_reruns,
                    failing_step: Some("climb-immutable".into()),
                    exit_code: Some(1),
                    raw_excerpt: formatted,
                    preflight_failure: None,
                    runner_failure: None,
                    disk_floor_refused: None,
                    duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                    step_results: Vec::new(),
                    archive_path,
                    started_at_ms,
                    finished_at_ms,
                    adversarial_enabled,
                    force_human_merge,
                    policy_floor_relaxations,
                    forbidden_path_failure: Some(msg),
                    climb_measurement: None,
                    executed_tests: None,
                    perf_guard_results: Vec::new(),
                    perf_evidence: None,
                    verified_companions: Vec::new(),
                    check_group_name: None,
                    failure_artifact_paths: Vec::new(),
                });
            }
            found
        } else {
            None
        };

        // 3d. Base-anchored `[[perf_guards]]` immutable/harness tampering enforcement (ADR-0013)
        //     and deterministic perf fingerprint preparation (`#108`).
        let mut perf_changed_paths: Vec<String> = Vec::new();
        let mut applicable_perf_guards: Vec<PerfGuardConfig> = Vec::new();
        let mut perf_config_sha = String::new();
        let mut harness_tree_sha = String::new();
        let mut perf_fingerprint: Option<String> = None;
        if !input.is_base_check
            && public_release_ctx.is_none()
            && !effective_perf_guards.is_empty()
            && let Some(ref base_sha) = input.base_sha
        {
            match mirrors
                .repo_mirror_path_for_host(&repo_git_host, &input.owner, &input.repo)
                .map_err(|e| format!("failed to locate bare mirror: {e}"))
                .and_then(|mirror_dir| {
                    list_mirror_changed_paths(&mirror_dir, base_sha, &input.head_sha)
                }) {
                Ok(paths) => perf_changed_paths = paths,
                Err(diff_err) => {
                    let finished_at_ms = current_unix_ms();
                    let msg = format!(
                        "ForbiddenPath: failed to compute changed paths ({base_sha}..{}) for [[perf_guards]] verification: {diff_err}",
                        input.head_sha
                    );
                    let formatted = prepend_greppable_error_summary(
                        "perf-guard-immutable",
                        Some(1),
                        0,
                        1,
                        &msg,
                    );
                    let manifest = RunArchiveManifest {
                        run_id: input.run_id.to_string(),
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        task: "check".into(),
                        head_sha: Some(input.head_sha.clone()),
                        base_sha: input.base_sha.clone(),
                        passed: false,
                        fault_code: Some(FaultCode::ForbiddenPath.as_str().into()),
                        duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                        started_at_ms,
                        finished_at_ms,
                    };
                    let archive_path = self.archive_and_record_check_run(
                        &input,
                        formatted.as_bytes(),
                        &manifest,
                        Some(&formatted),
                    );
                    return Ok(ExecuteCheckRunOutput {
                        run_id: input.run_id,
                        passed: false,
                        check_config_sha,
                        flaky_reruns_allowed: effective_flaky_reruns,
                        failing_step: Some("perf-guard-immutable".into()),
                        exit_code: Some(1),
                        raw_excerpt: formatted,
                        preflight_failure: None,
                        runner_failure: None,
                        disk_floor_refused: None,
                        duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                        step_results: Vec::new(),
                        archive_path,
                        started_at_ms,
                        finished_at_ms,
                        adversarial_enabled,
                        force_human_merge: force_human_merge
                            || input.autonomy_mode == AutonomyMode::HumanMerge,
                        policy_floor_relaxations,
                        forbidden_path_failure: Some(msg),
                        climb_measurement: None,
                        executed_tests: None,
                        perf_guard_results: Vec::new(),
                        perf_evidence: None,
                        verified_companions: Vec::new(),
                        check_group_name: None,
                        failure_artifact_paths: Vec::new(),
                    });
                }
            }
            if let Some(ref base_cfg) = base_repo_cfg
                && !base_cfg.perf_guards.is_empty()
                && let Err(violations) =
                    check_perf_guard_immutable_paths(&base_cfg.perf_guards, &perf_changed_paths)
            {
                let finished_at_ms = current_unix_ms();
                let detail = violations
                    .iter()
                    .map(|v| {
                        format!(
                            "guard '{}' {} matched modified path '{}' (glob '{}')",
                            v.guard_name, v.source, v.path, v.matched_glob
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ");
                let msg = format!(
                    "ForbiddenPath: candidate PR modified base_sha [[perf_guards]] protected path(s): {detail}"
                );
                let formatted =
                    prepend_greppable_error_summary("perf-guard-immutable", Some(1), 0, 1, &msg);
                let manifest = RunArchiveManifest {
                    run_id: input.run_id.to_string(),
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    task: "check".into(),
                    head_sha: Some(input.head_sha.clone()),
                    base_sha: input.base_sha.clone(),
                    passed: false,
                    fault_code: Some(FaultCode::ForbiddenPath.as_str().into()),
                    duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                    started_at_ms,
                    finished_at_ms,
                };
                let archive_path = self.archive_and_record_check_run(
                    &input,
                    formatted.as_bytes(),
                    &manifest,
                    Some(&formatted),
                );
                return Ok(ExecuteCheckRunOutput {
                    run_id: input.run_id,
                    passed: false,
                    check_config_sha,
                    flaky_reruns_allowed: effective_flaky_reruns,
                    failing_step: Some("perf-guard-immutable".into()),
                    exit_code: Some(1),
                    raw_excerpt: formatted,
                    preflight_failure: None,
                    runner_failure: None,
                    disk_floor_refused: None,
                    duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                    step_results: Vec::new(),
                    archive_path,
                    started_at_ms,
                    finished_at_ms,
                    adversarial_enabled,
                    force_human_merge: force_human_merge
                        || input.autonomy_mode == AutonomyMode::HumanMerge,
                    policy_floor_relaxations,
                    forbidden_path_failure: Some(msg),
                    climb_measurement: None,
                    executed_tests: None,
                    perf_guard_results: Vec::new(),
                    perf_evidence: None,
                    verified_companions: Vec::new(),
                    check_group_name: None,
                    failure_artifact_paths: Vec::new(),
                });
            }

            applicable_perf_guards = effective_perf_guards
                .iter()
                .filter(|g| perf_guard_matches_changed_paths(g, &perf_changed_paths))
                .cloned()
                .collect();
            perf_config_sha = compute_perf_config_sha(
                &effective_perf_guards,
                effective_perf_optimize.as_ref(),
            );
            let harness_files = collect_base_harness_files(
                &mirrors,
                &repo_git_host,
                &input.owner,
                &input.repo,
                base_sha,
                &effective_perf_guards,
            );
            harness_tree_sha = compute_harness_tree_sha(&harness_files);
            perf_fingerprint = Some(compute_perf_fingerprint(
                base_sha,
                &perf_config_sha,
                &harness_tree_sha,
            ));
        }

        if !input.is_base_check
            && public_release_ctx.is_none()
            && let Some(ref base_sha) = input.base_sha
            && !effective_ui_globs.is_empty()
        {
            let ui_err_opt = match mirrors
                .repo_mirror_path_for_host(&repo_git_host, &input.owner, &input.repo)
                .map_err(|e| format!("failed to locate bare mirror: {e}"))
                .and_then(|mirror_dir| {
                    list_mirror_changed_paths(&mirror_dir, base_sha, &input.head_sha)
                }) {
                Ok(changed_paths) => validate_interactive_ui_checks(
                    &changed_paths,
                    &effective_ui_globs,
                    &effective_checks,
                    input.verification_contract.as_ref(),
                )
                .err(),
                Err(diff_err) => Some(format!(
                    "failed to compute changed paths ({base_sha}..{}) for ui_globs verification: {diff_err}",
                    input.head_sha
                )),
            };
            if let Some(ui_err) = ui_err_opt {
                let finished_at_ms = current_unix_ms();
                let formatted = prepend_greppable_error_summary(
                    "ui-interactive-contract",
                    Some(1),
                    0,
                    1,
                    &ui_err,
                );
                let manifest = RunArchiveManifest {
                    run_id: input.run_id.to_string(),
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    task: "check".into(),
                    head_sha: Some(input.head_sha.clone()),
                    base_sha: input.base_sha.clone(),
                    passed: false,
                    fault_code: Some(FaultCode::CheckFailed.as_str().into()),
                    duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                    started_at_ms,
                    finished_at_ms,
                };
                let archive_path = self.archive_and_record_check_run(
                    &input,
                    formatted.as_bytes(),
                    &manifest,
                    Some(&formatted),
                );
                return Ok(ExecuteCheckRunOutput {
                    run_id: input.run_id,
                    passed: false,
                    check_config_sha,
                    flaky_reruns_allowed: effective_flaky_reruns,
                    failing_step: Some("ui-interactive-contract".into()),
                    exit_code: Some(1),
                    raw_excerpt: truncate_head_preserving_summary(&formatted, MAX_EXCERPT_BYTES),
                    preflight_failure: None,
                    runner_failure: None,
                    disk_floor_refused: None,
                    duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                    step_results: Vec::new(),
                    archive_path,
                    started_at_ms,
                    finished_at_ms,
                    adversarial_enabled,
                    force_human_merge,
                    policy_floor_relaxations,
                    forbidden_path_failure: None,
                    climb_measurement: None,
                    executed_tests: None,
                    perf_guard_results: Vec::new(),
                    perf_evidence: None,
                    verified_companions: Vec::new(),
                    check_group_name: None,
                    failure_artifact_paths: Vec::new(),
                });
            }
        }

        // 3f. Base-anchored `[governance]` Project Constitution Brake (ADR-0024, Fix #65):
        //     Enforces immutable project license files, lockfile -> notices-file attribution,
        //     SPDX dependency license allowlists, and local-vs-CI parity strictly on the host
        //     before spawning any Runner container.
        if !input.is_base_check
            && public_release_ctx.is_none()
            && let Some(ref base_sha) = input.base_sha
            && let Some(ref base_cfg) = base_repo_cfg
            && base_cfg.governance.is_active()
        {
            let gov = &base_cfg.governance;
            let changed_paths_res = mirrors
                .repo_mirror_path_for_host(&repo_git_host, &input.owner, &input.repo)
                .map_err(|e| format!("failed to locate bare mirror: {e}"))
                .and_then(|mirror_dir| {
                    list_mirror_changed_paths(&mirror_dir, base_sha, &input.head_sha)
                });
            let gov_failure: Option<(bool, String)> = match changed_paths_res {
                Err(diff_err) => Some((
                    false,
                    format!(
                        "Governance audit failed to compute changed paths ({base_sha}..{}): {diff_err}",
                        input.head_sha
                    ),
                )),
                Ok(changed_paths) => {
                    let mut modified_manifests = Vec::new();
                    for path in &changed_paths {
                        if tsf_policy::governance::is_monitored_dependency_manifest(path, gov) {
                            let base_content = mirrors
                                .read_blob_for_host(
                                    &repo_git_host,
                                    &input.owner,
                                    &input.repo,
                                    base_sha,
                                    path,
                                )
                                .ok()
                                .flatten()
                                .and_then(|b| String::from_utf8(b).ok());
                            let head_content = mirrors
                                .read_blob_for_host(
                                    &repo_git_host,
                                    &input.owner,
                                    &input.repo,
                                    &input.head_sha,
                                    path,
                                )
                                .ok()
                                .flatten()
                                .and_then(|b| String::from_utf8(b).ok());
                            modified_manifests.push(tsf_policy::governance::GovernanceFileDiff {
                                path: path.clone(),
                                base_content,
                                head_content,
                            });
                        }
                    }
                    let notices_file_content = gov
                        .notices_file
                        .as_deref()
                        .map(|p| p.trim().trim_start_matches("./"))
                        .filter(|p| !p.is_empty())
                        .and_then(|notices_path| {
                            mirrors
                                .read_blob_for_host(
                                    &repo_git_host,
                                    &input.owner,
                                    &input.repo,
                                    &input.head_sha,
                                    notices_path,
                                )
                                .ok()
                                .flatten()
                                .and_then(|b| String::from_utf8(b).ok())
                        });
                    let ci_workflow_content = if gov.enforce_ci_parity {
                        let wf_path = gov.effective_ci_parity_workflow_path();
                        mirrors
                            .read_blob_for_host(
                                &repo_git_host,
                                &input.owner,
                                &input.repo,
                                &input.head_sha,
                                wf_path,
                            )
                            .ok()
                            .flatten()
                            .and_then(|b| String::from_utf8(b).ok())
                    } else {
                        None
                    };
                    let audit = tsf_policy::governance::evaluate_governance_audit(
                        &tsf_policy::governance::GovernanceAuditInput {
                            changed_paths,
                            modified_manifests,
                            notices_file_content,
                            checks: effective_checks.clone(),
                            ci_workflow_content,
                        },
                        gov,
                    );
                    if audit.is_ok() {
                        None
                    } else {
                        let is_forbidden = !audit.forbidden_path_errors.is_empty();
                        Some((is_forbidden, audit.all_errors().join("\n")))
                    }
                }
            };

            if let Some((is_forbidden, gov_err)) = gov_failure {
                let finished_at_ms = current_unix_ms();
                let fault_code = if is_forbidden {
                    FaultCode::ForbiddenPath
                } else {
                    FaultCode::CheckFailed
                };
                let formatted =
                    prepend_greppable_error_summary("governance", Some(1), 0, 1, &gov_err);
                let manifest = RunArchiveManifest {
                    run_id: input.run_id.to_string(),
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    task: "check".into(),
                    head_sha: Some(input.head_sha.clone()),
                    base_sha: input.base_sha.clone(),
                    passed: false,
                    fault_code: Some(fault_code.as_str().into()),
                    duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                    started_at_ms,
                    finished_at_ms,
                };
                let archive_path = self.archive_and_record_check_run(
                    &input,
                    formatted.as_bytes(),
                    &manifest,
                    Some(&formatted),
                );
                return Ok(ExecuteCheckRunOutput {
                    run_id: input.run_id,
                    passed: false,
                    check_config_sha,
                    flaky_reruns_allowed: effective_flaky_reruns,
                    failing_step: Some("governance".into()),
                    exit_code: Some(1),
                    raw_excerpt: truncate_head_preserving_summary(&formatted, MAX_EXCERPT_BYTES),
                    preflight_failure: None,
                    runner_failure: None,
                    disk_floor_refused: None,
                    duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                    step_results: Vec::new(),
                    archive_path,
                    started_at_ms,
                    finished_at_ms,
                    adversarial_enabled,
                    force_human_merge,
                    policy_floor_relaxations,
                    forbidden_path_failure: is_forbidden.then_some(gov_err),
                    climb_measurement: None,
                    executed_tests: None,
                    perf_guard_results: Vec::new(),
                    perf_evidence: None,
                    verified_companions: Vec::new(),
                    check_group_name: None,
                    failure_artifact_paths: Vec::new(),
                });
            }
        }

        // 4. Stream bare-mirror checkout tar archive (zero host git worktree, zero VirtioFS).
        let checkout_req = CheckoutStreamRequest {
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            commit_sha: input.head_sha.clone(),
            extra_shas: input.base_sha.iter().cloned().collect(),
            extra_refs: Vec::new(),
            workspace_dir_name: Some(input.repo.clone()),
            remote_url: None,
        };
        let mirrors_clone = mirrors.clone();
        let repo_git_host_clone = repo_git_host.clone();
        let tar_bytes = tokio::task::spawn_blocking(move || {
            let mut buf = Vec::new();
            mirrors_clone
                .stream_checkout_tar_for_host(&repo_git_host_clone, &checkout_req, &mut buf)
                .map(|_| buf)
        })
        .await
        .map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "checkout tar task panicked: {e}"
            ))))
        })?;
        let tar_bytes = match tar_bytes {
            Ok(b) => b,
            Err(err) => {
                let finished_at_ms = current_unix_ms();
                return Ok(runner_failed_output(
                    input.run_id,
                    RunnerFailureKind::StartFailed,
                    format!("checkout tar streaming failed: {err}"),
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        };

        // 4a. Stream clean `base_sha` checkout tar for paired/baseline `[[perf_guards]]` execution
        //     inside the same disposable Runner (`#108`).
        let base_perf_dir_name = format!("{}-tsf-perf-base", input.repo);
        let needs_base_perf_checkout = applicable_perf_guards
            .iter()
            .any(|g| base_perf_guard_names.contains(&g.name));
        let base_perf_tar_bytes: Option<Vec<u8>> = if needs_base_perf_checkout
            && let Some(ref base_sha) = input.base_sha
        {
            let base_req = CheckoutStreamRequest {
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                commit_sha: base_sha.clone(),
                extra_shas: Vec::new(),
                extra_refs: Vec::new(),
                workspace_dir_name: Some(base_perf_dir_name.clone()),
                remote_url: None,
            };
            let mirrors_base = mirrors.clone();
            let repo_git_host_base = repo_git_host.clone();
            let base_res = tokio::task::spawn_blocking(move || {
                let mut buf = Vec::new();
                mirrors_base
                    .stream_checkout_tar_for_host(&repo_git_host_base, &base_req, &mut buf)
                    .map(|_| buf)
            })
            .await
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "base perf checkout tar task panicked: {e}"
                ))))
            })?;
            match base_res {
                Ok(b) => Some(b),
                Err(err) => {
                    let finished_at_ms = current_unix_ms();
                    return Ok(runner_failed_output(
                        input.run_id,
                        RunnerFailureKind::StartFailed,
                        format!("base perf checkout tar streaming failed: {err}"),
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
            }
        } else {
            None
        };

        // 4b. Discover sibling `companion_working` repositories (`public_release` physically excluded).
        let delivery_branch = if input.is_base_check {
            None
        } else {
            find_delivery_branch_at_sha_for_host(
                &mirrors,
                &repo_git_host,
                &input.owner,
                &input.repo,
                &input.head_sha,
                &repo_cfg.git.base_branch,
            )
        };
        let all_working_repos = load_project_working_repos(
            &self.cfg.state_dir,
            &input.project_id,
            &input.owner,
            &input.repo,
        );
        let companion_entries = if public_release_ctx.is_some() {
            Vec::new()
        } else {
            load_companion_working_repos_excluding_host(
                &self.cfg.state_dir,
                &input.project_id,
                &repo_git_host,
                &input.owner,
                &input.repo,
            )
        };
        let allocated_companion_dirs = match allocate_companion_workspace_dirs(
            &all_working_repos,
            &repo_git_host,
            &input.owner,
            &input.repo,
        ) {
            Ok(dirs) => dirs,
            Err(err) => {
                let finished_at_ms = current_unix_ms();
                return Ok(runner_failed_output(
                    input.run_id,
                    RunnerFailureKind::StartFailed,
                    format!("failed to allocate unique companion workspace directories: {err}"),
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        };
        let mut companion_checkouts: Vec<CompanionCheckCheckout> = Vec::new();
        for comp in &companion_entries {
            let comp_git_host = comp.effective_git_host_id();
            if self.cfg.sync_mirror_before_checkout {
                let sync_res = sync_bare_mirror_for_run_with_host(
                    MirrorRunSyncParams {
                        state_dir: &self.cfg.state_dir,
                        github_client: self.cfg.github_client.as_ref(),
                        git_remote_base_url: self.cfg.git_remote_base_url.as_deref(),
                        owner: &comp.owner,
                        repo: &comp.name,
                        target_sha: "HEAD",
                        extra_refspecs: &["+refs/heads/*:refs/heads/*".into()],
                    },
                    Some(&comp_git_host),
                )
                .await?;
                if let Err(err) = sync_res {
                    let finished_at_ms = current_unix_ms();
                    return Ok(runner_failed_output(
                        input.run_id,
                        RunnerFailureKind::StartFailed,
                        format!(
                            "companion bare mirror sync failed ({}/{}): {err}",
                            comp.owner, comp.name
                        ),
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
            }
            if let Ok(CompanionMirrorState {
                checkout_sha: comp_sha,
                base_sha: comp_base,
                existing_delivery_tip: existing_tip,
                base_branch: comp_base_branch,
                repo_cfg: comp_cfg,
            }) = resolve_companion_mirror_state_for_host(
                &mirrors,
                &comp_git_host,
                &comp.owner,
                &comp.name,
                delivery_branch.as_deref(),
            ) {
                let modified_on_branch =
                    existing_tip.as_deref().is_some_and(|tip| tip != comp_base);
                let comp_workspace_dir = match allocated_companion_dirs
                    .get(&WorkingRepoKey::new(&comp_git_host, &comp.owner, &comp.name))
                    .cloned()
                {
                    Some(dir) => dir,
                    None => {
                        let finished_at_ms = current_unix_ms();
                        return Ok(runner_failed_output(
                            input.run_id,
                            RunnerFailureKind::StartFailed,
                            format!(
                                "missing workspace directory allocation for companion {}/{}/{}",
                                comp_git_host.as_str(),
                                comp.owner,
                                comp.name
                            ),
                            started_at_ms,
                            finished_at_ms,
                        ));
                    }
                };
                let comp_req = CheckoutStreamRequest {
                    owner: comp.owner.clone(),
                    repo: comp.name.clone(),
                    commit_sha: comp_sha.clone(),
                    extra_shas: if comp_sha != comp_base {
                        vec![comp_base.clone()]
                    } else {
                        vec![]
                    },
                    extra_refs: Vec::new(),
                    workspace_dir_name: Some(comp_workspace_dir.clone()),
                    remote_url: None,
                };
                let mirrors_c = mirrors.clone();
                let comp_git_host_c = comp_git_host.clone();
                let comp_tar = tokio::task::spawn_blocking(move || {
                    let mut buf = Vec::new();
                    mirrors_c
                        .stream_checkout_tar_for_host(&comp_git_host_c, &comp_req, &mut buf)
                        .map(|_| buf)
                })
                .await
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("companion checkout tar panicked: {e}"),
                    )))
                })?;
                match comp_tar {
                    Ok(bytes) => companion_checkouts.push(CompanionCheckCheckout {
                        owner: comp.owner.clone(),
                        name: comp.name.clone(),
                        workspace_dir_name: comp_workspace_dir,
                        head_sha: comp_sha,
                        git_host: Some(comp_git_host.as_str().to_string()),
                        tar_bytes: bytes,
                        repo_cfg: comp_cfg,
                        modified_on_branch,
                        base_branch: comp_base_branch,
                        base_sha: comp_base,
                    }),
                    Err(err) => {
                        let finished_at_ms = current_unix_ms();
                        return Ok(runner_failed_output(
                            input.run_id,
                            RunnerFailureKind::StartFailed,
                            format!(
                                "companion checkout tar streaming failed ({}/{}): {err}",
                                comp.owner, comp.name
                            ),
                            started_at_ms,
                            finished_at_ms,
                        ));
                    }
                }
            }
        }

        let primary_base_ref_sha = input
            .base_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| input.is_base_check.then_some(input.head_sha.as_str()));

        let mut container_env = vec![
            ("CI".into(), "true".into()),
            ("TSF_CHECK".into(), "1".into()),
        ];
        if let Some(base_sha) = primary_base_ref_sha {
            container_env.push(("TSF_BASE_SHA".into(), base_sha.to_string()));
        }
        let is_macos_platform = admitted_backend
            .as_ref()
            .is_some_and(|b| b.platform_config().adapter == RunnerAdapterKind::TartMacos)
            || (admitted_backend.is_none()
                && (repo_cfg.runner.pool == RunnerPool::MacosXcode
                    || self.cfg.runner.runner_kind() == "tart"));
        if is_macos_platform {
            for (k, v) in simulator_adhoc_signing_env() {
                container_env.push((k.to_string(), v.to_string()));
            }
        } else {
            let eff_git_host = input
                .git_host
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(|s| tsf_policy::identity::GitHostId(s.trim().to_string()))
                .unwrap_or_else(tsf_policy::identity::GitHostId::github);
            if let Ok(mirror_path) = BareMirrorStore::in_state_dir(&self.cfg.state_dir)
                .repo_mirror_path_for_host(&eff_git_host, &input.owner, &input.repo)
            {
                let toolchain_env = crate::runner_common::prepare_branch_toolchain_env(
                    &self.cfg.state_dir,
                    &mirror_path,
                    &input.head_sha,
                    &repo_cfg.runner.toolchains,
                )
                .await;
                container_env.extend(toolchain_env);
            }
        }

        // 5a. Phase 4C unified `RunnerBackend::execute` path when an admitted `ResolvedExecutionPlan`
        //     and `RunnerBackendRegistry` are configured for standard/grouped Checks (Spec §3.2, §3.3).
        let can_use_runner_backend_direct = admitted_backend.is_some()
            && input.resolved_plan.is_some()
            && companion_checkouts.is_empty()
            && applicable_perf_guards.is_empty()
            && selected_climb.is_none()
            && repo_cfg
                .simulator
                .as_ref()
                .is_none_or(|s| s.devices.is_empty());

        if can_use_runner_backend_direct
            && let (Some(plan), Some(backend)) =
                (input.resolved_plan.as_ref(), admitted_backend.as_ref())
        {
            let repo_dir_quoted = shell_single_quote(&input.repo);
            let wrap_in_repo = |cmd: &str| format!("cd {repo_dir_quoted} && {{ {cmd}\n}}");

            let mut prep_commands = Vec::new();
            if let Some(base_sha) = primary_base_ref_sha
                && let Some(stage_refs_cmd) =
                    build_stage_base_refs_script(&repo_cfg.git.base_branch, base_sha)
            {
                prep_commands.push(wrap_in_repo(&stage_refs_cmd));
            }
            if let Some(pf) = &repo_cfg.preflight {
                for bin in &pf.require_bins {
                    prep_commands.push(wrap_in_repo(&format!(
                        "command -v {}",
                        shell_single_quote(bin)
                    )));
                }
                for pf_cmd in &pf.commands {
                    prep_commands.push(wrap_in_repo(pf_cmd));
                }
            }
            for prep_cmd in &group_prep_commands {
                prep_commands.push(wrap_in_repo(prep_cmd));
            }

            let mut backend_checks: Vec<CheckStepConfig> = effective_checks
                .iter()
                .map(|step| CheckStepConfig {
                    name: step.name.clone(),
                    tier: step.tier,
                    cmd: wrap_in_repo(&step.cmd),
                })
                .collect();
            if !input.is_base_check
                && let Some(ref contract) = input.verification_contract
            {
                for (idx, v) in contract.verifications.iter().enumerate() {
                    backend_checks.push(CheckStepConfig {
                        name: format!("contract:{}", v.effective_name(idx)),
                        tier: v.tier,
                        cmd: wrap_in_repo(&v.cmd),
                    });
                }
            }

            let artifacts_on_failure: Vec<String> = group_artifacts_on_failure
                .iter()
                .map(|glob| prefix_repo_relative_artifact_glob(&input.repo, glob))
                .collect();

            let admitted_plan = AdmittedExecutionPlan {
                run_id: input.run_id,
                workitem_id: input.workitem_id.clone(),
                owner_workflow_id: Some(input.run_id.workflow_id()),
                plan: plan.clone(),
            };
            let workload = RunnerWorkload::CheckGroup(CheckGroupWorkload {
                group_name: active_group_name
                    .clone()
                    .unwrap_or_else(|| "default".to_string()),
                workspace_tar: Some(tar_bytes),
                caches: repo_cfg.runner.caches.clone(),
                env: container_env,
                prep_commands,
                checks: backend_checks,
                artifacts_on_failure,
                max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
                max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
                options: Default::default(),
            });

            let backend_cancel = BackendCancellationToken::new();
            let cancel_watcher = ctx_and_drain.as_ref().map(|(ctx, _)| {
                let c_ctx = ctx.clone();
                let c_tok = backend_cancel.clone();
                tokio::spawn(async move {
                    c_ctx.cancelled().await;
                    c_tok.cancel();
                })
            });

            let exec_res = backend
                .execute(&admitted_plan, workload, backend_cancel)
                .await;
            if let Some(handle) = cancel_watcher {
                handle.abort();
            }
            hb_guard.stop();

            match exec_res {
                Err(RunnerError::StaleExecutionPlan {
                    expected_platform_rev,
                    live_platform_rev,
                    expected_image_rev,
                    live_image_rev,
                }) => {
                    return Err(stale_execution_plan_activity_error(format!(
                        "platform/image revision drift (platform {expected_platform_rev} != {live_platform_rev}, image {expected_image_rev} != {live_image_rev})"
                    )));
                }
                Err(RunnerError::Cancelled { .. }) => {
                    if ctx_and_drain
                        .as_ref()
                        .is_some_and(|(_, drain)| drain.load(std::sync::atomic::Ordering::SeqCst))
                    {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::builder(
                                "DrainStalled: RunnerFault:RunnerReaped after Stage-A drain deadline expired",
                            )
                            .type_name(FaultCode::RunnerReaped.as_str().to_string())
                            .non_retryable(true)
                            .build(),
                        )));
                    }
                    return Err(ActivityError::Cancelled { details: None });
                }
                Err(err) => {
                    let finished_at_ms = current_unix_ms();
                    let kind = match err {
                        RunnerError::ExecReadinessTimeout { .. } => {
                            RunnerFailureKind::ExecReadinessTimeout
                        }
                        RunnerError::CleanupFailed { .. } => RunnerFailureKind::CleanupFailed,
                        _ => RunnerFailureKind::StartFailed,
                    };
                    return Ok(runner_failed_output(
                        input.run_id,
                        kind,
                        format!("RunnerBackend::execute failed: {err}"),
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
                Ok(outcome) => {
                    let finished_at_ms = current_unix_ms();
                    let duration_ms = if outcome.duration_ms > 0 {
                        outcome.duration_ms
                    } else {
                        finished_at_ms.saturating_sub(started_at_ms) as u64
                    };
                    let runner_failure = outcome.oom_killed.then_some(RunnerFailureKind::RunnerOom);
                    let failing_step_rec = outcome.steps.iter().find(|s| !s.passed);
                    let failing_step = failing_step_rec.map(|s| s.name.clone());
                    let failing_exit = failing_step_rec
                        .and_then(|s| s.exit_code)
                        .or(outcome.exit_code);
                    let step_results: Vec<CheckStepResult> = outcome
                        .steps
                        .iter()
                        .filter(|s| s.phase == "check")
                        .map(|s| CheckStepResult {
                            name: s.name.clone(),
                            passed: s.passed,
                            exit_code: s.exit_code,
                            duration_ms: 0,
                        })
                        .collect();
                    let final_passed = outcome.passed && runner_failure.is_none();
                    let combined_truncated =
                        is_captured_output_truncated(&outcome.combined_output);
                    let mut truncated_steps: BTreeSet<String> = BTreeSet::new();
                    let mut step_test_counts: Vec<(String, Option<u64>)> = Vec::new();
                    for s in outcome.steps.iter().filter(|s| s.phase == "check") {
                        if combined_truncated || is_captured_output_truncated(&s.output) {
                            truncated_steps.insert(s.name.clone());
                        }
                        step_test_counts
                            .push((s.name.clone(), parse_executed_test_count(&s.output)));
                    }
                    let executed_tests = if final_passed {
                        self.persist_executed_test_count_cache(
                            &input.owner,
                            &input.repo,
                            &input.head_sha,
                            input.run_id,
                            finished_at_ms,
                            &effective_checks,
                            &effective_stage1_checks,
                            &step_test_counts,
                            &truncated_steps,
                        )
                    } else {
                        None
                    };
                    let failure_artifact_paths = persist_captured_failure_artifacts(
                        &self.cfg.state_dir,
                        input.run_id,
                        &outcome.failure_artifacts,
                    );
                    let manifest = RunArchiveManifest {
                        run_id: input.run_id.to_string(),
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        task: if input.is_base_check {
                            "check-base".into()
                        } else {
                            "check".into()
                        },
                        head_sha: Some(input.head_sha.clone()),
                        base_sha: input.base_sha.clone(),
                        passed: outcome.passed && runner_failure.is_none(),
                        fault_code: runner_failure.map(|r| r.fault_code().as_str().to_string()),
                        duration_ms,
                        started_at_ms,
                        finished_at_ms,
                    };
                    let raw_excerpt = truncate_tail(&outcome.combined_output, MAX_EXCERPT_BYTES);
                    let archive_path = self.archive_and_record_check_run(
                        &input,
                        outcome.combined_output.as_bytes(),
                        &manifest,
                        (!manifest.passed).then_some(raw_excerpt.as_str()),
                    );

                    return Ok(ExecuteCheckRunOutput {
                        run_id: input.run_id,
                        passed: outcome.passed && runner_failure.is_none(),
                        check_config_sha,
                        flaky_reruns_allowed: effective_flaky_reruns,
                        failing_step,
                        exit_code: failing_exit,
                        raw_excerpt,
                        preflight_failure: None,
                        runner_failure,
                        disk_floor_refused: None,
                        duration_ms,
                        step_results,
                        archive_path,
                        started_at_ms,
                        finished_at_ms,
                        adversarial_enabled,
                        force_human_merge,
                        policy_floor_relaxations,
                        forbidden_path_failure: None,
                        climb_measurement: None,
                        executed_tests,
                        perf_guard_results: Vec::new(),
                        perf_evidence: None,
                        verified_companions: Vec::new(),
                        check_group_name: active_group_name,
                        failure_artifact_paths,
                    });
                }
            }
        }

        // 5b. Specialized container path (companions / perf_guards / climbs / simulators).
        //     When an admitted `ResolvedExecutionPlan` + `RunnerBackendRegistry` are configured,
        //     ALL specialized Checks STILL execute strictly through `RunnerBackend::execute` via
        //     `RunnerExecutionHook` (preserving exact `plan.allocation`, immutable
        //     `plan.image_revision`, live revision verification, and guaranteed teardown,
        //     Spec §3.2, §3.3, ADR-0021).
        let container_name = input.run_id.runner_name();
        let lease_runner_kind = if admitted_backend.is_some() {
            if is_macos_platform { "tart" } else { "docker" }
        } else {
            self.cfg.runner.runner_kind()
        };
        let active_lease = write_initial_active_run_lease(
            &self.cfg.cache_dir,
            input.run_id,
            lease_runner_kind,
            &container_name,
            started_at_ms,
        );

        let artifacts_on_failure: Vec<String> = group_artifacts_on_failure
            .iter()
            .map(|glob| prefix_repo_relative_artifact_glob(&input.repo, glob))
            .collect();

        let primary_base_ref_sha_owned = primary_base_ref_sha.map(str::to_string);
        let shared = Arc::new(SpecializedCheckSharedInputs {
            input,
            repo_cfg,
            active_lease,
            tar_bytes,
            companion_checkouts,
            base_perf_tar_bytes,
            base_perf_dir_name,
            primary_base_ref_sha: primary_base_ref_sha_owned,
            effective_checks,
            group_prep_commands,
            applicable_perf_guards,
            base_perf_guard_names,
            effective_perf_optimize,
            perf_changed_paths,
            selected_climb,
            ctx_and_drain,
        });

        let (mut state, failure_artifact_paths) = if let (Some(plan), Some(backend)) = (
            shared.input.resolved_plan.as_ref(),
            admitted_backend.as_ref(),
        ) {
            let state_slot: Arc<Mutex<Option<SpecializedCheckRunState>>> =
                Arc::new(Mutex::new(None));
            let state_slot_hook = Arc::clone(&state_slot);
            let hook_cfg_template = self.cfg.clone();
            let hook_shared = Arc::clone(&shared);
            let hook_is_macos = is_macos_platform;

            let hook = RunnerExecutionHook::new(move |hook_ctx, _hook_cancel| {
                let mut cfg_for_hook = hook_cfg_template.clone();
                cfg_for_hook.runner = Arc::clone(&hook_ctx.runner);
                let exec = RunnerCheckRunExecutor::new(cfg_for_hook);
                let shared_c = Arc::clone(&hook_shared);
                let state_slot_c = Arc::clone(&state_slot_hook);
                let container_name_c = hook_ctx.container_name.clone();
                let workspace_root_c = hook_ctx.workspace_root.clone();

                Box::pin(async move {
                    let st = exec
                        .execute_specialized_check_inside_container(
                            &shared_c,
                            &container_name_c,
                            &workspace_root_c,
                            hook_is_macos,
                        )
                        .await;
                    let (passed, _fstep, fexit) = aggregate_check_run_outcome(
                        st.preflight_failure.as_ref(),
                        st.runner_failure,
                        &st.step_results,
                        &st.perf_guard_results,
                        st.failing_step.as_deref(),
                        st.failing_exit,
                    );
                    let hook_passed = passed && st.cancelled_err.is_none();
                    if let Ok(mut slot) = state_slot_c.lock() {
                        *slot = Some(st);
                    }
                    Ok(HookExecutionResult {
                        passed: hook_passed,
                        exit_code: fexit.or(Some(if hook_passed { 0 } else { 1 })),
                        ..Default::default()
                    })
                })
            });

            let admitted_plan = AdmittedExecutionPlan {
                run_id: shared.input.run_id,
                workitem_id: shared.input.workitem_id.clone(),
                owner_workflow_id: Some(shared.input.run_id.workflow_id()),
                plan: plan.clone(),
            };
            let workload = RunnerWorkload::CheckGroup(CheckGroupWorkload {
                group_name: active_group_name
                    .clone()
                    .unwrap_or_else(|| "default".to_string()),
                workspace_tar: None,
                caches: shared.repo_cfg.runner.caches.clone(),
                env: container_env,
                prep_commands: Vec::new(),
                checks: Vec::new(),
                artifacts_on_failure,
                max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
                max_artifact_bytes: DEFAULT_MAX_ARTIFACT_BYTES,
                options: WorkloadExecutionOptions {
                    custom_hook: Some(hook),
                    ..Default::default()
                },
            });

            let backend_cancel = BackendCancellationToken::new();
            let cancel_watcher = shared.ctx_and_drain.as_ref().map(|(ctx, _)| {
                let c_ctx = ctx.clone();
                let c_tok = backend_cancel.clone();
                tokio::spawn(async move {
                    c_ctx.cancelled().await;
                    c_tok.cancel();
                })
            });

            let exec_res = backend
                .execute(&admitted_plan, workload, backend_cancel)
                .await;
            if let Some(handle) = cancel_watcher {
                handle.abort();
            }
            hb_guard.stop();
            let _ = wipe_active_run_dir(&self.cfg.cache_dir, shared.input.run_id);

            match exec_res {
                Err(RunnerError::StaleExecutionPlan {
                    expected_platform_rev,
                    live_platform_rev,
                    expected_image_rev,
                    live_image_rev,
                }) => {
                    return Err(stale_execution_plan_activity_error(format!(
                        "platform/image revision drift (platform {expected_platform_rev} != {live_platform_rev}, image {expected_image_rev} != {live_image_rev})"
                    )));
                }
                Err(RunnerError::Cancelled { .. }) => {
                    if shared
                        .ctx_and_drain
                        .as_ref()
                        .is_some_and(|(_, drain)| drain.load(std::sync::atomic::Ordering::SeqCst))
                    {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::builder(
                                "DrainStalled: RunnerFault:RunnerReaped after Stage-A drain deadline expired",
                            )
                            .type_name(FaultCode::RunnerReaped.as_str().to_string())
                            .non_retryable(true)
                            .build(),
                        )));
                    }
                    return Err(ActivityError::Cancelled { details: None });
                }
                Err(err) => {
                    let finished_at_ms = current_unix_ms();
                    let kind = match err {
                        RunnerError::ExecReadinessTimeout { .. } => {
                            RunnerFailureKind::ExecReadinessTimeout
                        }
                        RunnerError::CleanupFailed { .. } => RunnerFailureKind::CleanupFailed,
                        _ => RunnerFailureKind::StartFailed,
                    };
                    return Ok(runner_failed_output(
                        shared.input.run_id,
                        kind,
                        format!("RunnerBackend::execute failed: {err}"),
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
                Ok(outcome) => {
                    let mut st = state_slot
                        .lock()
                        .ok()
                        .and_then(|mut s| s.take())
                        .unwrap_or_else(|| SpecializedCheckRunState {
                            full_log: outcome.combined_output.clone(),
                            runner_failure: Some(RunnerFailureKind::StartFailed),
                            ..Default::default()
                        });
                    if outcome.oom_killed && st.runner_failure.is_none() {
                        st.runner_failure = Some(RunnerFailureKind::RunnerOom);
                    }
                    let paths = persist_captured_failure_artifacts(
                        &self.cfg.state_dir,
                        shared.input.run_id,
                        &outcome.failure_artifacts,
                    );
                    (st, paths)
                }
            }
        } else {
            let container_spec = RunnerContainerSpec {
                run_id: shared.input.run_id,
                workitem_id: shared.input.workitem_id.clone(),
                pool: shared.repo_cfg.runner.pool,
                image: self.cfg.runner.image().to_string(),
                caches: shared.repo_cfg.runner.caches.clone(),
                env: container_env,
            };

            if let Err(err) = self.cfg.runner.start_container(&container_spec).await {
                let _ = wipe_active_run_dir(&self.cfg.cache_dir, shared.input.run_id);
                let finished_at_ms = current_unix_ms();
                let kind = match err {
                    RunnerError::ExecReadinessTimeout { .. } => {
                        RunnerFailureKind::ExecReadinessTimeout
                    }
                    _ => RunnerFailureKind::StartFailed,
                };
                return Ok(runner_failed_output(
                    shared.input.run_id,
                    kind,
                    format!("failed to start Runner: {err}"),
                    started_at_ms,
                    finished_at_ms,
                ));
            }

            let workspace_root = self.cfg.runner.guest_workspace_root().to_string();
            let st = self
                .execute_specialized_check_inside_container(
                    &shared,
                    &container_name,
                    &workspace_root,
                    is_macos_platform,
                )
                .await;

            hb_guard.stop();
            // 9. Always destroy disposable container and wipe `active-runs/<ulid>/`!
            let _ = self.cfg.runner.remove_container(&container_name).await;
            let _ = wipe_active_run_dir(&self.cfg.cache_dir, shared.input.run_id);

            (st, Vec::new())
        };

        if let Some(act_err) = state.cancelled_err.take() {
            return Err(act_err);
        }

        let input = &shared.input;
        let effective_checks = &shared.effective_checks;
        let companion_checkouts = &shared.companion_checkouts;
        let effective_perf_optimize = &shared.effective_perf_optimize;
        let full_log = state.full_log;
        let step_results = state.step_results;
        let step_test_counts = state.step_test_counts;
        let perf_guard_results = state.perf_guard_results;
        let preflight_failure = state.preflight_failure;
        let runner_failure = state.runner_failure;
        let climb_measurement = state.climb_measurement;

        let finished_at_ms = current_unix_ms();
        let duration_ms = finished_at_ms.saturating_sub(started_at_ms) as u64;
        let (passed, failing_step, failing_exit) = aggregate_check_run_outcome(
            preflight_failure.as_ref(),
            runner_failure,
            &step_results,
            &perf_guard_results,
            state.failing_step.as_deref(),
            state.failing_exit,
        );

        // 9b. Persist executed test count cache for both full `effective_checks` AND any
        //     configured `[adversarial].stage1_checks` subset so Stage-1 `AdversarialVerify` can
        //     reuse `head_sha` and `base_sha` counts at 0 re-run cost (`#84`).
        let truncated_steps = state.truncated_test_steps;
        let executed_tests = if passed {
            self.persist_executed_test_count_cache(
                &input.owner,
                &input.repo,
                &input.head_sha,
                input.run_id,
                finished_at_ms,
                effective_checks,
                &effective_stage1_checks,
                &step_test_counts,
                &truncated_steps,
            )
        } else {
            None
        };

        let (archive_log, raw_excerpt) = if !passed && let Some(ref step_name) = failing_step {
            let passed_steps = step_results.iter().filter(|s| s.passed).count();
            let total_steps = step_results.len().max(1);
            let full_with_summary = prepend_greppable_error_summary(
                step_name,
                failing_exit,
                passed_steps,
                total_steps,
                &full_log,
            );
            let tail = truncate_tail(&full_log, MAX_EXCERPT_BYTES.saturating_sub(2048));
            let excerpt_with_summary = prepend_greppable_error_summary(
                step_name,
                failing_exit,
                passed_steps,
                total_steps,
                &tail,
            );
            (
                full_with_summary,
                truncate_head_preserving_summary(&excerpt_with_summary, MAX_EXCERPT_BYTES),
            )
        } else {
            let excerpt = truncate_tail(&full_log, MAX_EXCERPT_BYTES);
            (full_log, excerpt)
        };

        // 10. Compress and persist `runs/<ulid>/check.log.zst` + `manifest.json`.
        let manifest = RunArchiveManifest {
            run_id: input.run_id.to_string(),
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            task: if input.is_base_check {
                "check-base".into()
            } else {
                "check".into()
            },
            head_sha: Some(input.head_sha.clone()),
            base_sha: input.base_sha.clone(),
            passed,
            fault_code: if preflight_failure.is_some() {
                Some(FaultCode::CiRefused.as_str().into())
            } else {
                runner_failure.map(|r| r.fault_code().as_str().into())
            },
            duration_ms,
            started_at_ms,
            finished_at_ms,
        };
        let archive_path = self.archive_and_record_check_run(
            input,
            archive_log.as_bytes(),
            &manifest,
            (!passed).then_some(raw_excerpt.as_str()),
        );

        let perf_evidence = if !effective_perf_guards.is_empty()
            && !input.is_base_check
            && public_release_ctx.is_none()
            && let Some(ref base_sha) = input.base_sha
        {
            let eligible_optimize_guards: Vec<String> = perf_guard_results
                .iter()
                .filter(|r| r.optimize_eligible)
                .map(|r| r.name.clone())
                .collect();
            Some(PerfEvidenceSnapshot {
                base_sha: base_sha.clone(),
                head_sha: input.head_sha.clone(),
                perf_config_sha,
                harness_tree_sha,
                perf_fingerprint,
                results: perf_guard_results.clone(),
                optimize_enabled: effective_perf_optimize.as_ref().is_some_and(|o| o.enabled),
                eligible_optimize_guards,
                optimize_min_gain_rel: effective_perf_optimize.as_ref().map(|o| o.min_gain_rel),
            })
        } else {
            None
        };

        let verified_companions: Vec<VerifiedCompanionRepo> = if input.is_base_check {
            Vec::new()
        } else {
            companion_checkouts
                .iter()
                .filter(|c| c.modified_on_branch && !c.head_sha.is_empty())
                .map(|c| VerifiedCompanionRepo {
                    owner: c.owner.clone(),
                    repo: c.name.clone(),
                    head_sha: c.head_sha.clone(),
                    git_host: c.git_host.clone(),
                })
                .collect()
        };

        Ok(ExecuteCheckRunOutput {
            run_id: input.run_id,
            passed,
            check_config_sha,
            flaky_reruns_allowed: effective_flaky_reruns,
            failing_step,
            exit_code: failing_exit,
            raw_excerpt,
            preflight_failure,
            runner_failure,
            disk_floor_refused: None,
            duration_ms,
            step_results,
            archive_path,
            started_at_ms,
            finished_at_ms,
            adversarial_enabled,
            force_human_merge,
            policy_floor_relaxations,
            forbidden_path_failure: None,
            climb_measurement,
            executed_tests,
            perf_guard_results,
            perf_evidence,
            verified_companions,
            check_group_name: active_group_name,
            failure_artifact_paths,
        })
    }

    async fn execute_specialized_check_inside_container(
        &self,
        shared: &SpecializedCheckSharedInputs,
        container_name: &str,
        workspace_root: &str,
        is_macos_runner: bool,
    ) -> SpecializedCheckRunState {
        let input = &shared.input;
        let repo_cfg = &shared.repo_cfg;
        let active_lease = &shared.active_lease;
        let container_name = container_name.to_string();
        let tar_bytes = &shared.tar_bytes;
        let companion_checkouts = &shared.companion_checkouts;
        let base_perf_tar_bytes = &shared.base_perf_tar_bytes;
        let base_perf_dir_name = &shared.base_perf_dir_name;
        let primary_base_ref_sha = shared.primary_base_ref_sha.as_deref();
        let effective_checks = &shared.effective_checks;
        let group_prep_commands = &shared.group_prep_commands;
        let applicable_perf_guards = &shared.applicable_perf_guards;
        let base_perf_guard_names = &shared.base_perf_guard_names;
        let effective_perf_optimize = &shared.effective_perf_optimize;
        let perf_changed_paths = &shared.perf_changed_paths;
        let selected_climb = &shared.selected_climb;
        let ctx_and_drain = &shared.ctx_and_drain;

        let workdir = format!("{workspace_root}/{}", input.repo);
        let mut full_log = String::new();
        let mut step_results = Vec::new();
        let mut failing_step: Option<String> = None;
        let mut failing_exit: Option<i32> = None;
        let mut preflight_failure: Option<PreflightFailure> = None;
        let mut runner_failure: Option<RunnerFailureKind> = None;
        let mut cancelled_err: Option<ActivityError> = None;

        // 6. Stream checkout tar(s) into `<workspace_root>/<repo>` (`primary` + `companion_working`).
        if let Err(err) = self
            .cfg
            .runner
            .stream_tar_to_workspace(&container_name, tar_bytes)
            .await
        {
            runner_failure = Some(RunnerFailureKind::StartFailed);
            full_log.push_str(&format!("stream_tar_to_workspace failed: {err}\n"));
        }
        if runner_failure.is_none() {
            for comp in companion_checkouts {
                if let Err(err) = self
                    .cfg
                    .runner
                    .stream_tar_to_workspace(&container_name, &comp.tar_bytes)
                    .await
                {
                    runner_failure = Some(RunnerFailureKind::StartFailed);
                    full_log.push_str(&format!(
                        "stream_tar_to_workspace ({}) failed: {err}\n",
                        comp.name
                    ));
                    break;
                }
            }
        }

        if runner_failure.is_none()
            && let Some(base_tar) = base_perf_tar_bytes
            && let Err(err) = self
                .cfg
                .runner
                .stream_tar_to_workspace(&container_name, base_tar)
                .await
        {
            runner_failure = Some(RunnerFailureKind::StartFailed);
            full_log.push_str(&format!(
                "stream_tar_to_workspace (base perf checkout) failed: {err}\n"
            ));
        }
        let base_perf_workdir = base_perf_tar_bytes
            .as_ref()
            .map(|_| format!("{workspace_root}/{base_perf_dir_name}"));

        // 6a. Stage `refs/heads/<base_branch>` and `refs/remotes/origin/<base_branch>` at `base_sha`
        //     inside clean-room `Check` containers so `VerificationContract` / `[[checks]]` commands
        //     like `git diff --quiet origin/main -- <path>` or `git diff main` succeed (`#71`).
        if runner_failure.is_none()
            && let Some(base_sha) = primary_base_ref_sha
            && let Some(stage_refs_cmd) =
                build_stage_base_refs_script(&repo_cfg.git.base_branch, base_sha)
        {
            match self
                .cfg
                .runner
                .exec_shell(&container_name, Some(&workdir), &stage_refs_cmd)
                .await
            {
                Ok(out) if out.exit_code == Some(0) => {}
                Ok(out) => {
                    full_log.push_str(&format!(
                        "[check:base-refs] warning: staging '{}' refs at {} exited {:?}: {}\n",
                        repo_cfg.git.base_branch,
                        base_sha,
                        out.exit_code,
                        out.combined_output.trim()
                    ));
                }
                Err(err) => {
                    full_log.push_str(&format!(
                        "[check:base-refs] warning: failed to stage '{}' refs at {}: {err}\n",
                        repo_cfg.git.base_branch, base_sha
                    ));
                }
            }
        }
        if runner_failure.is_none() {
            for comp in companion_checkouts {
                if let Some(stage_refs_cmd) =
                    build_stage_base_refs_script(&comp.base_branch, &comp.base_sha)
                {
                    let comp_workdir = format!("{workspace_root}/{}", comp.workspace_dir_name);
                    let _ = self
                        .cfg
                        .runner
                        .exec_shell(&container_name, Some(&comp_workdir), &stage_refs_cmd)
                        .await;
                }
            }
        }

        // 6b. Gate-0 macOS Xcode zero-Apple-Developer-certificate check & Simulator provisioning (`90s` bound).
        //     When fast `[[perf_guards]]` run ahead of `simulator`-tier `[[checks]]`, defer Simulator
        //     boot until perf guards pass so perf regressions fail fast without booting simulators.
        let first_simulator_idx = effective_checks
            .iter()
            .position(|s| s.tier == CheckTier::Simulator);
        let has_applicable_perf_guards = !applicable_perf_guards.is_empty();
        let defer_simulator_boot = has_applicable_perf_guards && first_simulator_idx.is_some();

        if runner_failure.is_none() && is_macos_runner {
            if let Err(pf_err) =
                verify_macos_zero_apple_certs(self.cfg.runner.as_ref(), &container_name).await
            {
                full_log.push_str(&format!("[preflight:codesign] FAILED: {pf_err:?}\n"));
                preflight_failure = Some(pf_err);
                failing_step = Some("preflight".into());
            } else {
                full_log.push_str("[preflight:codesign] 0 Apple Developer identities OK\n");
            }

            if !defer_simulator_boot
                && preflight_failure.is_none()
                && let Some(sim) = &repo_cfg.simulator
                && !sim.devices.is_empty()
            {
                match provision_and_boot_simulators(
                    self.cfg.runner.as_ref(),
                    &container_name,
                    &sim.devices,
                    self.cfg.simctl_boot_timeout,
                )
                .await
                {
                    Ok(devs) => {
                        for d in devs {
                            full_log.push_str(&format!(
                                "[preflight:simulator] {} ({}) udid={} booted={} created={}\n",
                                d.name, d.runtime, d.udid, d.booted, d.created
                            ));
                        }
                    }
                    Err(pf_err) => {
                        full_log.push_str(&format!("[preflight:simulator] FAILED: {pf_err:?}\n"));
                        preflight_failure = Some(pf_err);
                        failing_step = Some("preflight".into());
                    }
                }
            }
        }

        // 7. Gate-0 in-Runner `[preflight]` checks (`require_bins` & `commands`).
        if runner_failure.is_none()
            && let Some(pf) = &repo_cfg.preflight
        {
            for bin in &pf.require_bins {
                let cmd = format!("command -v {}", shell_single_quote(bin));
                match exec_cancellable_params(CancellableExecParams {
                    runner: &self.cfg.runner,
                    container_name: &container_name,
                    workdir: Some(&workdir),
                    script: &cmd,
                    cache_dir: &self.cfg.cache_dir,
                    active_lease,
                    ctx_and_drain: ctx_and_drain.as_ref(),
                })
                .await
                {
                    Ok(out) if out.exit_code == Some(0) => {
                        full_log.push_str(&format!("[preflight:bin] {bin} OK\n"));
                    }
                    Ok(out) => {
                        full_log.push_str(&format!(
                            "[preflight:bin] MISSING {bin}: {}\n",
                            out.combined_output
                        ));
                        preflight_failure =
                            Some(PreflightFailure::MissingPreflightBinary(bin.clone()));
                        failing_step = Some("preflight".into());
                        failing_exit = out.exit_code;
                        break;
                    }
                    Err(act_err) => {
                        cancelled_err = Some(act_err);
                        break;
                    }
                }
            }

            if preflight_failure.is_none() && cancelled_err.is_none() {
                for pf_cmd in &pf.commands {
                    match exec_cancellable_params(CancellableExecParams {
                        runner: &self.cfg.runner,
                        container_name: &container_name,
                        workdir: Some(&workdir),
                        script: pf_cmd,
                        cache_dir: &self.cfg.cache_dir,
                        active_lease,
                        ctx_and_drain: ctx_and_drain.as_ref(),
                    })
                    .await
                    {
                        Ok(out) if out.exit_code == Some(0) => {
                            append_bounded_check_log(
                                &mut full_log,
                                &format!("[preflight:cmd] `{pf_cmd}` OK\n{}", out.combined_output),
                            );
                        }
                        Ok(out) => {
                            append_bounded_check_log(
                                &mut full_log,
                                &format!(
                                    "[preflight:cmd] `{pf_cmd}` FAILED (exit {:?}):\n{}",
                                    out.exit_code, out.combined_output
                                ),
                            );
                            preflight_failure = Some(PreflightFailure::PreflightCommandFailed {
                                command: pf_cmd.clone(),
                                detail: truncate_tail(&out.combined_output, 1024),
                            });
                            failing_step = Some("preflight".into());
                            failing_exit = out.exit_code;
                            break;
                        }
                        Err(act_err) => {
                            cancelled_err = Some(act_err);
                            break;
                        }
                    }
                }
            }
        }

        // 7b. Execute `.tsf.toml` v2 Check group `prep_commands` before checks (Spec §3.2, §3.3).
        if runner_failure.is_none()
            && preflight_failure.is_none()
            && cancelled_err.is_none()
            && !group_prep_commands.is_empty()
        {
            for (idx, prep_cmd) in group_prep_commands.iter().enumerate() {
                let step_label = format!("prep_{idx}");
                full_log.push_str(&format!("=== prep step: {step_label} ===\n$ {prep_cmd}\n"));
                match exec_cancellable_params(CancellableExecParams {
                    runner: &self.cfg.runner,
                    container_name: &container_name,
                    workdir: Some(&workdir),
                    script: prep_cmd,
                    cache_dir: &self.cfg.cache_dir,
                    active_lease,
                    ctx_and_drain: ctx_and_drain.as_ref(),
                })
                .await
                {
                    Ok(out) => {
                        append_bounded_check_log(&mut full_log, &out.combined_output);
                        if out.exit_code != Some(0) {
                            failing_step = Some(step_label);
                            failing_exit = out.exit_code;
                            let oom_hit = out.exit_code == Some(137)
                                || self
                                    .cfg
                                    .runner
                                    .inspect_oom(&container_name)
                                    .await
                                    .is_ok_and(|insp| insp.is_oom());
                            if oom_hit {
                                runner_failure = Some(RunnerFailureKind::RunnerOom);
                            }
                            break;
                        }
                    }
                    Err(act_err) => {
                        cancelled_err = Some(act_err);
                        break;
                    }
                }
            }
        }

        // 8. Ordered `base_sha`-anchored `.tsf.toml` `[[checks]]` + fail-fast `[[perf_guards]]`
        //    execution (`#46` AC 2, `#108`, Spec §3.1 #6):
        //    - Run fast `hermetic`/`host` `[[checks]]` prefix before any `simulator` check.
        //    - Run applicable `[[perf_guards]]` BEFORE slow `simulator`-tier `[[checks]]`.
        //    - Boot simulators (if deferred) and execute remaining `[[checks]]`.
        let mut step_test_counts: Vec<(String, Option<u64>)> =
            Vec::with_capacity(effective_checks.len());
        let mut truncated_test_steps: BTreeSet<String> = BTreeSet::new();
        let mut perf_guard_results: Vec<PerfGuardResult> = Vec::new();
        let perf_insert_idx = if has_applicable_perf_guards {
            first_simulator_idx.unwrap_or(effective_checks.len())
        } else {
            effective_checks.len()
        };

        // 8a-prefix. Execute fast `[[checks]]` preceding the first `simulator`-tier step.
        if runner_failure.is_none()
            && preflight_failure.is_none()
            && cancelled_err.is_none()
            && failing_step.is_none()
        {
            for step in &effective_checks[..perf_insert_idx] {
                let step_start = current_unix_ms();
                full_log.push_str(&format!(
                    "=== check step: {} ===\n$ {}\n",
                    step.name, step.cmd
                ));
                match exec_cancellable_params(CancellableExecParams {
                    runner: &self.cfg.runner,
                    container_name: &container_name,
                    workdir: Some(&workdir),
                    script: &step.cmd,
                    cache_dir: &self.cfg.cache_dir,
                    active_lease,
                    ctx_and_drain: ctx_and_drain.as_ref(),
                })
                .await
                {
                    Ok(out) => {
                        let step_dur = current_unix_ms().saturating_sub(step_start) as u64;
                        if is_captured_output_truncated(&out.combined_output) {
                            truncated_test_steps.insert(step.name.clone());
                            step_test_counts.push((step.name.clone(), None));
                        } else {
                            step_test_counts.push((
                                step.name.clone(),
                                parse_executed_test_count(&out.combined_output),
                            ));
                        }
                        append_bounded_check_log(&mut full_log, &out.combined_output);
                        let step_ok = out.exit_code == Some(0);
                        step_results.push(CheckStepResult {
                            name: step.name.clone(),
                            passed: step_ok,
                            exit_code: out.exit_code,
                            duration_ms: step_dur,
                        });
                        if !step_ok {
                            failing_step = Some(step.name.clone());
                            failing_exit = out.exit_code;
                            let oom_hit = out.exit_code == Some(137)
                                || self
                                    .cfg
                                    .runner
                                    .inspect_oom(&container_name)
                                    .await
                                    .is_ok_and(|insp| insp.is_oom());
                            if oom_hit {
                                runner_failure = Some(RunnerFailureKind::RunnerOom);
                            }
                            break;
                        }
                    }
                    Err(act_err) => {
                        cancelled_err = Some(act_err);
                        break;
                    }
                }
            }
        }

        // 8a-perf. Execute base-anchored `[[perf_guards]]` BEFORE slow `simulator`-tier `[[checks]]`.
        if runner_failure.is_none()
            && preflight_failure.is_none()
            && cancelled_err.is_none()
            && failing_step.is_none()
            && has_applicable_perf_guards
        {
            for guard in applicable_perf_guards {
                let guard_start = current_unix_ms();
                let step_label = format!("perf-guard:{}", guard.name);
                let total_runs =
                    usize::from(guard.warmup_samples) + usize::from(guard.samples.clamp(1, 5));
                let is_base_anchored =
                    base_perf_guard_names.contains(&guard.name) && base_perf_workdir.is_some();
                full_log.push_str(&format!(
                    "=== perf guard: {} (mode={:?}, direction={:?}, paired={}, samples={}, warmup={}) ===\n$ {}\n",
                    guard.name,
                    guard.mode,
                    guard.direction,
                    guard.is_paired(),
                    guard.samples,
                    guard.warmup_samples,
                    guard.cmd
                ));

                let mut raw_base_scores: Vec<f64> = Vec::with_capacity(total_runs);
                let mut raw_head_scores: Vec<f64> = Vec::with_capacity(total_runs);
                let mut guard_unit: Option<String> = None;
                let mut guard_exec_failed = false;

                if is_base_anchored {
                    let base_dir = base_perf_workdir.as_deref().unwrap();
                    if guard.is_paired() {
                        // Interleaved (base, head) sample pairs on the same Runner: B1, H1, B2, H2, ...
                        for sample_idx in 1..=total_runs {
                            match self
                                .run_perf_guard_sample(
                                    &container_name,
                                    base_dir,
                                    &guard.cmd,
                                    active_lease,
                                    ctx_and_drain.as_ref(),
                                    &mut full_log,
                                    &format!("perf:{}:base-{sample_idx}", guard.name),
                                )
                                .await
                            {
                                Ok(PerfSampleRunOutcome::Measured(metric)) => {
                                    if let Err(unit_err) =
                                        reconcile_perf_unit(&mut guard_unit, &metric.unit)
                                    {
                                        full_log.push_str(&format!("{unit_err}\n"));
                                        failing_step = Some(step_label.clone());
                                        failing_exit = Some(1);
                                        guard_exec_failed = true;
                                        break;
                                    }
                                    raw_base_scores.push(metric.score);
                                }
                                Ok(PerfSampleRunOutcome::Failed { exit_code, oom }) => {
                                    failing_step = Some(step_label.clone());
                                    failing_exit = exit_code.or(Some(1));
                                    if oom {
                                        runner_failure = Some(RunnerFailureKind::RunnerOom);
                                    }
                                    guard_exec_failed = true;
                                    break;
                                }
                                Err(act_err) => {
                                    cancelled_err = Some(act_err);
                                    guard_exec_failed = true;
                                    break;
                                }
                            }

                            match self
                                .run_perf_guard_sample(
                                    &container_name,
                                    &workdir,
                                    &guard.cmd,
                                    active_lease,
                                    ctx_and_drain.as_ref(),
                                    &mut full_log,
                                    &format!("perf:{}:head-{sample_idx}", guard.name),
                                )
                                .await
                            {
                                Ok(PerfSampleRunOutcome::Measured(metric)) => {
                                    if let Err(unit_err) =
                                        reconcile_perf_unit(&mut guard_unit, &metric.unit)
                                    {
                                        full_log.push_str(&format!("{unit_err}\n"));
                                        failing_step = Some(step_label.clone());
                                        failing_exit = Some(1);
                                        guard_exec_failed = true;
                                        break;
                                    }
                                    raw_head_scores.push(metric.score);
                                }
                                Ok(PerfSampleRunOutcome::Failed { exit_code, oom }) => {
                                    failing_step = Some(step_label.clone());
                                    failing_exit = exit_code.or(Some(1));
                                    if oom {
                                        runner_failure = Some(RunnerFailureKind::RunnerOom);
                                    }
                                    guard_exec_failed = true;
                                    break;
                                }
                                Err(act_err) => {
                                    cancelled_err = Some(act_err);
                                    guard_exec_failed = true;
                                    break;
                                }
                            }
                        }
                    } else {
                        // Unpaired: measure base samples cleanly, then candidate head samples.
                        for sample_idx in 1..=total_runs {
                            match self
                                .run_perf_guard_sample(
                                    &container_name,
                                    base_dir,
                                    &guard.cmd,
                                    active_lease,
                                    ctx_and_drain.as_ref(),
                                    &mut full_log,
                                    &format!("perf:{}:base-{sample_idx}", guard.name),
                                )
                                .await
                            {
                                Ok(PerfSampleRunOutcome::Measured(metric)) => {
                                    if let Err(unit_err) =
                                        reconcile_perf_unit(&mut guard_unit, &metric.unit)
                                    {
                                        full_log.push_str(&format!("{unit_err}\n"));
                                        failing_step = Some(step_label.clone());
                                        failing_exit = Some(1);
                                        guard_exec_failed = true;
                                        break;
                                    }
                                    raw_base_scores.push(metric.score);
                                }
                                Ok(PerfSampleRunOutcome::Failed { exit_code, oom }) => {
                                    failing_step = Some(step_label.clone());
                                    failing_exit = exit_code.or(Some(1));
                                    if oom {
                                        runner_failure = Some(RunnerFailureKind::RunnerOom);
                                    }
                                    guard_exec_failed = true;
                                    break;
                                }
                                Err(act_err) => {
                                    cancelled_err = Some(act_err);
                                    guard_exec_failed = true;
                                    break;
                                }
                            }
                        }
                        if !guard_exec_failed {
                            for sample_idx in 1..=total_runs {
                                match self
                                    .run_perf_guard_sample(
                                        &container_name,
                                        &workdir,
                                        &guard.cmd,
                                        active_lease,
                                        ctx_and_drain.as_ref(),
                                        &mut full_log,
                                        &format!("perf:{}:head-{sample_idx}", guard.name),
                                    )
                                    .await
                                {
                                    Ok(PerfSampleRunOutcome::Measured(metric)) => {
                                        if let Err(unit_err) =
                                            reconcile_perf_unit(&mut guard_unit, &metric.unit)
                                        {
                                            full_log.push_str(&format!("{unit_err}\n"));
                                            failing_step = Some(step_label.clone());
                                            failing_exit = Some(1);
                                            guard_exec_failed = true;
                                            break;
                                        }
                                        raw_head_scores.push(metric.score);
                                    }
                                    Ok(PerfSampleRunOutcome::Failed { exit_code, oom }) => {
                                        failing_step = Some(step_label.clone());
                                        failing_exit = exit_code.or(Some(1));
                                        if oom {
                                            runner_failure = Some(RunnerFailureKind::RunnerOom);
                                        }
                                        guard_exec_failed = true;
                                        break;
                                    }
                                    Err(act_err) => {
                                        cancelled_err = Some(act_err);
                                        guard_exec_failed = true;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                } else {
                    // Strictly additive guard introduced by candidate PR (not present on base_sha):
                    // validate that it runs cleanly and emits finite metrics on candidate head_sha.
                    for sample_idx in 1..=total_runs {
                        match self
                            .run_perf_guard_sample(
                                &container_name,
                                &workdir,
                                &guard.cmd,
                                active_lease,
                                ctx_and_drain.as_ref(),
                                &mut full_log,
                                &format!("perf:{}:head-{sample_idx}", guard.name),
                            )
                            .await
                        {
                            Ok(PerfSampleRunOutcome::Measured(metric)) => {
                                if let Err(unit_err) =
                                    reconcile_perf_unit(&mut guard_unit, &metric.unit)
                                {
                                    full_log.push_str(&format!("{unit_err}\n"));
                                    failing_step = Some(step_label.clone());
                                    failing_exit = Some(1);
                                    guard_exec_failed = true;
                                    break;
                                }
                                raw_base_scores.push(metric.score);
                                raw_head_scores.push(metric.score);
                            }
                            Ok(PerfSampleRunOutcome::Failed { exit_code, oom }) => {
                                failing_step = Some(step_label.clone());
                                failing_exit = exit_code.or(Some(1));
                                if oom {
                                    runner_failure = Some(RunnerFailureKind::RunnerOom);
                                }
                                guard_exec_failed = true;
                                break;
                            }
                            Err(act_err) => {
                                cancelled_err = Some(act_err);
                                guard_exec_failed = true;
                                break;
                            }
                        }
                    }
                }

                let guard_dur = current_unix_ms().saturating_sub(guard_start) as u64;
                if guard_exec_failed {
                    if cancelled_err.is_none() {
                        step_results.push(CheckStepResult {
                            name: step_label,
                            passed: false,
                            exit_code: failing_exit,
                            duration_ms: guard_dur,
                        });
                    }
                    break;
                }

                let unit_str = guard_unit.unwrap_or_default();
                match evaluate_perf_guard_to_check_outcome(
                    guard,
                    &raw_base_scores,
                    &raw_head_scores,
                    &unit_str,
                    effective_perf_optimize.as_ref(),
                    perf_changed_paths,
                    guard_dur,
                ) {
                    Ok(outcome) => {
                        full_log.push_str(&format!(
                            "[perf:{}] verdict={:?} baseline_median={} candidate_median={} delta={} rel_delta={:.4} tol={} unit='{}' warn={} optimize_eligible={}\n",
                            guard.name,
                            outcome.result.verdict,
                            outcome.result.baseline_median,
                            outcome.result.candidate_median,
                            outcome.result.delta,
                            outcome.result.rel_delta,
                            outcome.result.tolerance,
                            outcome.result.unit,
                            outcome.warn_triggered,
                            outcome.result.optimize_eligible,
                        ));
                        let blocking_failed = outcome.blocking_failed;
                        let step_name = outcome.step_result.name.clone();
                        perf_guard_results.push(outcome.result);
                        step_results.push(outcome.step_result);
                        if blocking_failed {
                            failing_step = Some(step_name);
                            failing_exit = Some(1);
                            break;
                        }
                    }
                    Err(eval_err) => {
                        full_log.push_str(&format!(
                            "[perf:{}] evaluation error: {eval_err}\n",
                            guard.name
                        ));
                        step_results.push(CheckStepResult {
                            name: step_label.clone(),
                            passed: false,
                            exit_code: Some(1),
                            duration_ms: guard_dur,
                        });
                        failing_step = Some(step_label);
                        failing_exit = Some(1);
                        break;
                    }
                }
            }
        }

        // 8a-sim-boot. Boot deferred macOS Simulators only after fast `[[perf_guards]]` pass.
        if defer_simulator_boot
            && is_macos_runner
            && runner_failure.is_none()
            && preflight_failure.is_none()
            && cancelled_err.is_none()
            && failing_step.is_none()
            && let Some(sim) = &repo_cfg.simulator
            && !sim.devices.is_empty()
        {
            match provision_and_boot_simulators(
                self.cfg.runner.as_ref(),
                &container_name,
                &sim.devices,
                self.cfg.simctl_boot_timeout,
            )
            .await
            {
                Ok(devs) => {
                    for d in devs {
                        full_log.push_str(&format!(
                            "[preflight:simulator] {} ({}) udid={} booted={} created={}\n",
                            d.name, d.runtime, d.udid, d.booted, d.created
                        ));
                    }
                }
                Err(pf_err) => {
                    full_log.push_str(&format!("[preflight:simulator] FAILED: {pf_err:?}\n"));
                    preflight_failure = Some(pf_err);
                    failing_step = Some("preflight".into());
                }
            }
        }

        // 8a-rest. Execute remaining `[[checks]]` (starting from the first `simulator`-tier step).
        if runner_failure.is_none()
            && preflight_failure.is_none()
            && cancelled_err.is_none()
            && failing_step.is_none()
        {
            for step in &effective_checks[perf_insert_idx..] {
                let step_start = current_unix_ms();
                full_log.push_str(&format!(
                    "=== check step: {} ===\n$ {}\n",
                    step.name, step.cmd
                ));
                match exec_cancellable_params(CancellableExecParams {
                    runner: &self.cfg.runner,
                    container_name: &container_name,
                    workdir: Some(&workdir),
                    script: &step.cmd,
                    cache_dir: &self.cfg.cache_dir,
                    active_lease,
                    ctx_and_drain: ctx_and_drain.as_ref(),
                })
                .await
                {
                    Ok(out) => {
                        let step_dur = current_unix_ms().saturating_sub(step_start) as u64;
                        if is_captured_output_truncated(&out.combined_output) {
                            truncated_test_steps.insert(step.name.clone());
                            step_test_counts.push((step.name.clone(), None));
                        } else {
                            step_test_counts.push((
                                step.name.clone(),
                                parse_executed_test_count(&out.combined_output),
                            ));
                        }
                        append_bounded_check_log(&mut full_log, &out.combined_output);
                        let step_ok = out.exit_code == Some(0);
                        step_results.push(CheckStepResult {
                            name: step.name.clone(),
                            passed: step_ok,
                            exit_code: out.exit_code,
                            duration_ms: step_dur,
                        });
                        if !step_ok {
                            failing_step = Some(step.name.clone());
                            failing_exit = out.exit_code;
                            let oom_hit = out.exit_code == Some(137)
                                || self
                                    .cfg
                                    .runner
                                    .inspect_oom(&container_name)
                                    .await
                                    .is_ok_and(|insp| insp.is_oom());
                            if oom_hit {
                                runner_failure = Some(RunnerFailureKind::RunnerOom);
                            }
                            break;
                        }
                    }
                    Err(act_err) => {
                        cancelled_err = Some(act_err);
                        break;
                    }
                }
            }
        }

        // 8b. Execute `.tsf.toml` `[[checks]]` inside modified `companion_working` sibling checkouts.
        if runner_failure.is_none()
            && preflight_failure.is_none()
            && cancelled_err.is_none()
            && failing_step.is_none()
        {
            for comp in companion_checkouts {
                if !comp.modified_on_branch {
                    continue;
                }
                let Some(comp_cfg) = &comp.repo_cfg else {
                    continue;
                };
                let comp_name = &comp.name;
                let comp_workdir = format!("{workspace_root}/{}", comp.workspace_dir_name);
                for step in &comp_cfg.checks {
                    let step_label = format!("{comp_name}:{}", step.name);
                    let step_start = current_unix_ms();
                    full_log.push_str(&format!(
                        "=== check step: {step_label} ===\n$ {}\n",
                        step.cmd
                    ));
                    match exec_cancellable_params(CancellableExecParams {
                        runner: &self.cfg.runner,
                        container_name: &container_name,
                        workdir: Some(&comp_workdir),
                        script: &step.cmd,
                        cache_dir: &self.cfg.cache_dir,
                        active_lease,
                        ctx_and_drain: ctx_and_drain.as_ref(),
                    })
                    .await
                    {
                        Ok(out) => {
                            let step_dur = current_unix_ms().saturating_sub(step_start) as u64;
                            append_bounded_check_log(&mut full_log, &out.combined_output);
                            let step_ok = out.exit_code == Some(0);
                            step_results.push(CheckStepResult {
                                name: step_label.clone(),
                                passed: step_ok,
                                exit_code: out.exit_code,
                                duration_ms: step_dur,
                            });
                            if !step_ok {
                                failing_step = Some(step_label);
                                failing_exit = out.exit_code;
                                break;
                            }
                        }
                        Err(act_err) => {
                            cancelled_err = Some(act_err);
                            break;
                        }
                    }
                }
                if failing_step.is_some() || cancelled_err.is_some() {
                    break;
                }
            }
        }

        // 8c. Execute every `ContractCheck` in the Work item's `VerificationContract` after
        //     `.tsf.toml` `[[checks]]` (`#46` AC 3 — skipped on Gate 5 `is_base_check` probes!).
        if !input.is_base_check
            && runner_failure.is_none()
            && preflight_failure.is_none()
            && cancelled_err.is_none()
            && failing_step.is_none()
            && let Some(ref contract) = input.verification_contract
        {
            for (idx, c_check) in contract.verifications.iter().enumerate() {
                let step_label = format!("contract:{}", c_check.effective_name(idx));
                let step_start = current_unix_ms();
                full_log.push_str(&format!(
                    "=== check step: {step_label} ===\n$ {}\n",
                    c_check.cmd
                ));
                match exec_cancellable_params(CancellableExecParams {
                    runner: &self.cfg.runner,
                    container_name: &container_name,
                    workdir: Some(&workdir),
                    script: &c_check.cmd,
                    cache_dir: &self.cfg.cache_dir,
                    active_lease,
                    ctx_and_drain: ctx_and_drain.as_ref(),
                })
                .await
                {
                    Ok(out) => {
                        let step_dur = current_unix_ms().saturating_sub(step_start) as u64;
                        append_bounded_check_log(&mut full_log, &out.combined_output);
                        let step_ok = out.exit_code == Some(0);
                        step_results.push(CheckStepResult {
                            name: step_label.clone(),
                            passed: step_ok,
                            exit_code: out.exit_code,
                            duration_ms: step_dur,
                        });
                        if !step_ok {
                            failing_step = Some(step_label);
                            failing_exit = out.exit_code;
                            let oom_hit = out.exit_code == Some(137)
                                || self
                                    .cfg
                                    .runner
                                    .inspect_oom(&container_name)
                                    .await
                                    .is_ok_and(|insp| insp.is_oom());
                            if oom_hit {
                                runner_failure = Some(RunnerFailureKind::RunnerOom);
                            }
                            break;
                        }
                    }
                    Err(act_err) => {
                        cancelled_err = Some(act_err);
                        break;
                    }
                }
            }
        }

        // 8d. Execute clean-room multi-sample `[[climbs]].metric_cmd` (`1..=5`) after all
        //     deterministic `[[checks]]` and contract checks pass (`#51` AC 2).
        let mut climb_measurement: Option<ClimbCheckMeasurement> = None;
        if runner_failure.is_none()
            && preflight_failure.is_none()
            && cancelled_err.is_none()
            && failing_step.is_none()
            && let Some(climb) = selected_climb
        {
            let sample_count = climb.samples.clamp(1, 5);
            let mut sample_scores: Vec<f64> = Vec::with_capacity(sample_count as usize);
            let mut sample_unit: Option<String> = None;
            for sample_idx in 1..=sample_count {
                let step_label = format!("climb-metric:{}:sample-{sample_idx}", climb.name);
                let step_start = current_unix_ms();
                full_log.push_str(&format!(
                    "=== check step: {step_label} ===\n$ {}\n",
                    climb.metric_cmd
                ));
                match exec_cancellable_params(CancellableExecParams {
                    runner: &self.cfg.runner,
                    container_name: &container_name,
                    workdir: Some(&workdir),
                    script: &climb.metric_cmd,
                    cache_dir: &self.cfg.cache_dir,
                    active_lease,
                    ctx_and_drain: ctx_and_drain.as_ref(),
                })
                .await
                {
                    Ok(out) => {
                        let step_dur = current_unix_ms().saturating_sub(step_start) as u64;
                        append_bounded_check_log(&mut full_log, &out.combined_output);
                        if out.exit_code != Some(0) {
                            step_results.push(CheckStepResult {
                                name: step_label.clone(),
                                passed: false,
                                exit_code: out.exit_code,
                                duration_ms: step_dur,
                            });
                            failing_step = Some(step_label);
                            failing_exit = out.exit_code;
                            let oom_hit = out.exit_code == Some(137)
                                || self
                                    .cfg
                                    .runner
                                    .inspect_oom(&container_name)
                                    .await
                                    .is_ok_and(|insp| insp.is_oom());
                            if oom_hit {
                                runner_failure = Some(RunnerFailureKind::RunnerOom);
                            }
                            break;
                        }
                        if is_captured_output_truncated(&out.combined_output) {
                            full_log.push_str(&format!(
                                "metric output truncated on sample {sample_idx}; refusing to parse incomplete metric\n"
                            ));
                            step_results.push(CheckStepResult {
                                name: step_label.clone(),
                                passed: false,
                                exit_code: Some(1),
                                duration_ms: step_dur,
                            });
                            failing_step = Some(step_label);
                            failing_exit = Some(1);
                            break;
                        }
                        match parse_metric_sample_json(&out.combined_output) {
                            Ok(sample) => {
                                if let Some(ref existing_unit) = sample_unit {
                                    if *existing_unit != sample.unit {
                                        let msg = format!(
                                            "inconsistent metric unit across samples: expected '{existing_unit}', got '{}'",
                                            sample.unit
                                        );
                                        full_log.push_str(&format!("{msg}\n"));
                                        step_results.push(CheckStepResult {
                                            name: step_label.clone(),
                                            passed: false,
                                            exit_code: Some(1),
                                            duration_ms: step_dur,
                                        });
                                        failing_step = Some(step_label);
                                        failing_exit = Some(1);
                                        break;
                                    }
                                } else {
                                    sample_unit = Some(sample.unit.clone());
                                }
                                sample_scores.push(sample.score);
                                step_results.push(CheckStepResult {
                                    name: step_label,
                                    passed: true,
                                    exit_code: out.exit_code,
                                    duration_ms: step_dur,
                                });
                            }
                            Err(parse_err) => {
                                full_log.push_str(&format!(
                                    "metric output parse error on sample {sample_idx}: {parse_err}\n"
                                ));
                                step_results.push(CheckStepResult {
                                    name: step_label.clone(),
                                    passed: false,
                                    exit_code: Some(1),
                                    duration_ms: step_dur,
                                });
                                failing_step = Some(step_label);
                                failing_exit = Some(1);
                                break;
                            }
                        }
                    }
                    Err(act_err) => {
                        cancelled_err = Some(act_err);
                        break;
                    }
                }
            }
            if failing_step.is_none()
                && cancelled_err.is_none()
                && runner_failure.is_none()
                && let Ok(median_score) = compute_median_score(&sample_scores)
            {
                climb_measurement = Some(ClimbCheckMeasurement {
                    climb_name: climb.name.clone(),
                    direction: climb.direction,
                    min_delta: climb.min_delta,
                    target_score: climb.target_score,
                    samples: sample_scores,
                    median_score,
                    unit: sample_unit.unwrap_or_default(),
                });
            }
        }

        SpecializedCheckRunState {
            full_log,
            step_results,
            step_test_counts,
            truncated_test_steps,
            perf_guard_results,
            failing_step,
            failing_exit,
            preflight_failure,
            runner_failure,
            cancelled_err,
            climb_measurement,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_perf_guard_sample(
        &self,
        container_name: &str,
        workdir: &str,
        cmd: &str,
        active_lease: &ActiveRunLease,
        ctx_and_drain: Option<&(ActivityContext, Arc<AtomicBool>)>,
        full_log: &mut String,
        label: &str,
    ) -> Result<PerfSampleRunOutcome, ActivityError> {
        let out = exec_cancellable_params(CancellableExecParams {
            runner: &self.cfg.runner,
            container_name,
            workdir: Some(workdir),
            script: cmd,
            cache_dir: &self.cfg.cache_dir,
            active_lease,
            ctx_and_drain,
        })
        .await?;

        full_log.push_str(&format!("[{label}]\n"));
        append_bounded_check_log(full_log, &out.combined_output);
        if out.exit_code != Some(0) {
            let oom = out.exit_code == Some(137)
                || self
                    .cfg
                    .runner
                    .inspect_oom(container_name)
                    .await
                    .is_ok_and(|insp| insp.is_oom());
            return Ok(PerfSampleRunOutcome::Failed {
                exit_code: out.exit_code,
                oom,
            });
        }

        if is_captured_output_truncated(&out.combined_output) {
            full_log.push_str(&format!(
                "[{label}] metric output was truncated; refusing to parse incomplete metric\n"
            ));
            return Ok(PerfSampleRunOutcome::Failed {
                exit_code: Some(1),
                oom: false,
            });
        }

        match parse_perf_metric_output(&out.combined_output) {
            Ok(metric) => Ok(PerfSampleRunOutcome::Measured(metric)),
            Err(parse_err) => {
                full_log.push_str(&format!(
                    "[{label}] metric parse/finite error: {parse_err}\n"
                ));
                Ok(PerfSampleRunOutcome::Failed {
                    exit_code: Some(1),
                    oom: false,
                })
            }
        }
    }
}

impl CheckRunExecutor for RunnerCheckRunExecutor {
    fn execute_check<'a>(
        &'a self,
        ctx: ActivityContext,
        input: ExecuteCheckRunInput,
        drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteCheckRunOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.run_without_temporal_ctx(input, Some((ctx, drain_deadline_expired)))
                .await
        })
    }
}

/// Production `ReapAndClassifyOrphanRun` executor for disposable Runners (ADR-0005, ADR-0008, ADR-0021).
///
/// When configured with a host-owned [`RunnerBackendRegistry`] and optional [`RunsLedger`],
/// verifies adapter agreement against persisted `runner_vm_ownership` records and dispatches
/// targeted single-run cleanup strictly through the matching [`RunnerBackend::reconcile`]
/// (`Docker`, `TartMacos`, or `TartLinux`) — failing closed (`container_removed = false`) on
/// missing registry/platform or adapter disagreement rather than letting Docker report empty success.
pub struct RunnerReapOrphanExecutor {
    runner: Arc<dyn Runner>,
    cache_dir: PathBuf,
    runner_backend_registry: Option<Arc<RunnerBackendRegistry>>,
    ledger: Option<Arc<Mutex<RunsLedger>>>,
}

impl RunnerReapOrphanExecutor {
    pub fn new(runner: impl Into<Arc<dyn Runner>>, cache_dir: PathBuf) -> Self {
        Self {
            runner: runner.into(),
            cache_dir,
            runner_backend_registry: None,
            ledger: None,
        }
    }

    /// Attach the host-owned [`RunnerBackendRegistry`] so activity-timeout and `CleanupFailed`
    /// recovery dispatch to the exact admitted Execution platform (`docker`, `tart_macos`,
    /// `tart_linux`).
    pub fn with_runner_backend_registry(
        mut self,
        registry: Arc<RunnerBackendRegistry>,
    ) -> Self {
        self.runner_backend_registry = Some(registry);
        self
    }

    /// Attach the host [`RunsLedger`] so targeted recovery verifies persisted `runner_vm_ownership`
    /// adapter kind before confirming cleanup.
    pub fn with_ledger(mut self, ledger: Arc<Mutex<RunsLedger>>) -> Self {
        self.ledger = Some(ledger);
        self
    }
}

fn runner_kind_matches_adapter(runner_kind: &str, adapter_kind: &str) -> bool {
    match adapter_kind {
        "docker" => runner_kind == "docker",
        "tart_macos" => runner_kind == "tart" || runner_kind == "tart_macos",
        "tart_linux" => runner_kind == "tart_linux",
        _ => runner_kind == adapter_kind,
    }
}

impl ReapOrphanRunExecutor for RunnerReapOrphanExecutor {
    fn reap_and_classify<'a>(
        &'a self,
        input: ReapOrphanRunInput,
    ) -> Pin<Box<dyn Future<Output = Result<ReapOrphanRunOutput, ActivityError>> + Send + 'a>> {
        Box::pin(async move {
            let name = input.run_id.runner_name();
            let ownership = tsf_adapters::runner_backend::ResourceOwnership {
                run_id: Some(input.run_id),
                workitem_id: None,
                owner_workflow_id: None,
                active_run_ids: std::collections::BTreeSet::new(),
            };

            let requested_platform_id = input
                .platform_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            // P1-1 (fail-closed): NEVER silently swallow ledger lock poisoning or SQLite query
            // errors into `None` ("absent"). When a durable ledger is attached, any query error
            // MUST fail closed (`container_removed = false`, `CleanupFailed`) so coordinator
            // capacity is retained. Likewise, when multi-platform registry / explicit platform_id
            // recovery runs without a durable ledger attached, fail closed instead of assuming no
            // VM ownership record exists.
            let persisted_ownership = match self.ledger.as_ref() {
                Some(ledger) => match ledger.lock() {
                    Ok(guard) => match guard.get_runner_vm_ownership(&name) {
                        Ok(row) => row,
                        Err(err) => {
                            let _ = wipe_active_run_dir(&self.cache_dir, input.run_id);
                            return Ok(ReapOrphanRunOutput {
                                run_id: input.run_id,
                                failure_kind: RunnerFailureKind::CleanupFailed,
                                container_removed: false,
                                detail: format!(
                                    "{} (failed querying runner_vm_ownership from runs-ledger: {err})",
                                    input.error_detail
                                ),
                            });
                        }
                    },
                    Err(err) => {
                        let _ = wipe_active_run_dir(&self.cache_dir, input.run_id);
                        return Ok(ReapOrphanRunOutput {
                            run_id: input.run_id,
                            failure_kind: RunnerFailureKind::CleanupFailed,
                            container_removed: false,
                            detail: format!(
                                "{} (runs-ledger mutex poisoned while reading runner_vm_ownership: {err})",
                                input.error_detail
                            ),
                        });
                    }
                },
                None => {
                    if self.runner_backend_registry.is_some() || requested_platform_id.is_some() {
                        let _ = wipe_active_run_dir(&self.cache_dir, input.run_id);
                        return Ok(ReapOrphanRunOutput {
                            run_id: input.run_id,
                            failure_kind: RunnerFailureKind::CleanupFailed,
                            container_removed: false,
                            detail: format!(
                                "{} (durable runs-ledger unavailable to verify runner_vm_ownership)",
                                input.error_detail
                            ),
                        });
                    }
                    None
                }
            };
            let expected_adapter = persisted_ownership
                .as_ref()
                .map(|r| r.adapter_kind.as_str());
            let target_platform_id = requested_platform_id.or_else(|| {
                persisted_ownership
                    .as_ref()
                    .map(|r| r.platform_id.as_str())
                    .filter(|s| !s.trim().is_empty())
            });

            let (failure_kind, removed, detail) = if let Some(pid_str) = target_platform_id {
                let Some(registry) = self.runner_backend_registry.as_ref() else {
                    let _ = wipe_active_run_dir(&self.cache_dir, input.run_id);
                    return Ok(ReapOrphanRunOutput {
                        run_id: input.run_id,
                        failure_kind: RunnerFailureKind::CleanupFailed,
                        container_removed: false,
                        detail: format!(
                            "{} (cannot confirm cleanup for platform '{pid_str}' without RunnerBackendRegistry)",
                            input.error_detail
                        ),
                    });
                };

                if let Some(backend) = registry.get(&tsf_policy::execution_plan::PlatformId(
                    pid_str.to_string(),
                )) {
                    let backend_adapter = backend.platform_config().adapter.as_str();
                    if let Some(exp_adapter) = expected_adapter
                        && backend_adapter != exp_adapter
                    {
                        let _ = wipe_active_run_dir(&self.cache_dir, input.run_id);
                        return Ok(ReapOrphanRunOutput {
                            run_id: input.run_id,
                            failure_kind: RunnerFailureKind::CleanupFailed,
                            container_removed: false,
                            detail: format!(
                                "{} (adapter mismatch for platform '{pid_str}': persisted ownership requires '{exp_adapter}', registry resolved '{backend_adapter}')",
                                input.error_detail
                            ),
                        });
                    }
                    let failure_kind = if backend.platform_config().adapter
                        == tsf_policy::config::RunnerAdapterKind::Docker
                    {
                        match self.runner.inspect_oom(&name).await {
                            Ok(insp) if insp.is_oom() => RunnerFailureKind::RunnerOom,
                            _ => RunnerFailureKind::RunnerReaped,
                        }
                    } else {
                        RunnerFailureKind::RunnerReaped
                    };
                    match backend.reconcile(&ownership).await {
                        Ok(cleanup) if cleanup.errors.is_empty() => {
                            if persisted_ownership.is_some()
                                && let Some(ref ledger) = self.ledger
                                && let Ok(guard) = ledger.lock()
                            {
                                let _ = guard.clear_runner_vm_ownership(&name);
                            }
                            (failure_kind, true, input.error_detail)
                        }
                        Ok(cleanup) => (
                            RunnerFailureKind::CleanupFailed,
                            false,
                            format!(
                                "{} (backend '{}' reconcile errors: {})",
                                input.error_detail,
                                pid_str,
                                cleanup.errors.join("; ")
                            ),
                        ),
                        Err(err) => (
                            RunnerFailureKind::CleanupFailed,
                            false,
                            format!(
                                "{} (backend '{}' reconcile failed: {err})",
                                input.error_detail, pid_str
                            ),
                        ),
                    }
                } else {
                    (
                        RunnerFailureKind::CleanupFailed,
                        false,
                        format!(
                            "{} (admitted platform '{}' missing from RunnerBackendRegistry)",
                            input.error_detail, pid_str
                        ),
                    )
                }
            } else if let Some(exp_adapter) = expected_adapter {
                // Persisted ownership without explicit platform_id: must match a backend with
                // identical adapter kind or our fallback runner's exact kind!
                if let Some(registry) = self.runner_backend_registry.as_ref() {
                    let matching: Vec<_> = registry
                        .platform_ids()
                        .into_iter()
                        .filter_map(|pid| registry.get(&pid).cloned())
                        .filter(|b| b.platform_config().adapter.as_str() == exp_adapter)
                        .collect();
                    if matching.is_empty() {
                        (
                            RunnerFailureKind::CleanupFailed,
                            false,
                            format!(
                                "{} (no backend matching persisted adapter '{exp_adapter}')",
                                input.error_detail
                            ),
                        )
                    } else {
                        let mut all_ok = true;
                        let mut errs = Vec::new();
                        for backend in matching {
                            match backend.reconcile(&ownership).await {
                                Ok(cleanup) if cleanup.errors.is_empty() => {}
                                Ok(cleanup) => {
                                    all_ok = false;
                                    errs.push(cleanup.errors.join("; "));
                                }
                                Err(err) => {
                                    all_ok = false;
                                    errs.push(err.to_string());
                                }
                            }
                        }
                        if all_ok {
                            if let Some(ref ledger) = self.ledger
                                && let Ok(guard) = ledger.lock()
                            {
                                let _ = guard.clear_runner_vm_ownership(&name);
                            }
                            (RunnerFailureKind::RunnerReaped, true, input.error_detail)
                        } else {
                            (
                                RunnerFailureKind::CleanupFailed,
                                false,
                                format!("{} (reconcile errors: {})", input.error_detail, errs.join("; ")),
                            )
                        }
                    }
                } else if runner_kind_matches_adapter(self.runner.runner_kind(), exp_adapter) {
                    let removed = self.runner.remove_container(&name).await.is_ok();
                    if removed
                        && let Some(ref ledger) = self.ledger
                        && let Ok(guard) = ledger.lock()
                    {
                        let _ = guard.clear_runner_vm_ownership(&name);
                    }
                    (
                        if removed {
                            RunnerFailureKind::RunnerReaped
                        } else {
                            RunnerFailureKind::CleanupFailed
                        },
                        removed,
                        input.error_detail,
                    )
                } else {
                    (
                        RunnerFailureKind::CleanupFailed,
                        false,
                        format!(
                            "{} (fallback runner '{}' cannot confirm cleanup for persisted '{}' VM)",
                            input.error_detail,
                            self.runner.runner_kind(),
                            exp_adapter
                        ),
                    )
                }
            } else if let Some(registry) = self.runner_backend_registry.as_ref() {
                let failure_kind = match self.runner.inspect_oom(&name).await {
                    Ok(insp) if insp.is_oom() => RunnerFailureKind::RunnerOom,
                    _ => RunnerFailureKind::RunnerReaped,
                };
                let mut all_ok = self.runner.remove_container(&name).await.is_ok();
                let mut errs = Vec::new();
                for pid in registry.platform_ids() {
                    if let Some(backend) = registry.get(&pid) {
                        match backend.reconcile(&ownership).await {
                            Ok(cleanup) if cleanup.errors.is_empty() => {}
                            Ok(cleanup) => {
                                all_ok = false;
                                errs.push(format!("{}: {}", pid, cleanup.errors.join("; ")));
                            }
                            Err(err) => {
                                all_ok = false;
                                errs.push(format!("{pid}: {err}"));
                            }
                        }
                    }
                }
                if all_ok {
                    (failure_kind, true, input.error_detail)
                } else {
                    (
                        RunnerFailureKind::CleanupFailed,
                        false,
                        format!(
                            "{} (reconcile errors: {})",
                            input.error_detail,
                            errs.join("; ")
                        ),
                    )
                }
            } else {
                let failure_kind = match self.runner.inspect_oom(&name).await {
                    Ok(insp) if insp.is_oom() => RunnerFailureKind::RunnerOom,
                    _ => RunnerFailureKind::RunnerReaped,
                };
                let removed = self.runner.remove_container(&name).await.is_ok();
                (failure_kind, removed, input.error_detail)
            };

            let _ = wipe_active_run_dir(&self.cache_dir, input.run_id);

            Ok(ReapOrphanRunOutput {
                run_id: input.run_id,
                failure_kind,
                container_removed: removed,
                detail,
            })
        })
    }
}

/// Production retryable `PublishCheckEffects`, `PersistBrakeOutcome`, `PublishBrake`,
/// `RecordBrakePublicationExhausted`, and `LookupBaseCheckCache` implementation on `orchestrator`.
pub struct LiveCheckEffectsPublisher {
    ledger: Arc<Mutex<RunsLedger>>,
    github: Option<Arc<dyn CheckPublishSurface>>,
    human_surface: Option<Arc<dyn tsf_adapters::github::HumanSurface>>,
    git_host: Option<Arc<dyn GitHost>>,
    git_hosts: std::collections::BTreeMap<GitHostId, Arc<dyn GitHost>>,
    ops_sink: Option<Arc<dyn OpsAlertSink>>,
    state_dir: Option<PathBuf>,
    circuit_breaker: Option<Arc<crate::automerge::AutonomyCircuitBreakerController>>,
}

/// Deterministic external publication key for a verified `companion_working` repository
/// inside a multi-repo Check Run (`#129` P1 #7, R4 P1 #2).
///
/// Includes `git_host` so same-slug companion repositories across different Git hosts
/// never collide in `brake_publications`.
pub fn companion_brake_external_id(
    project_id: &str,
    workitem_id: &str,
    git_host: &str,
    comp_owner: &str,
    comp_repo: &str,
    run_id: &str,
) -> String {
    let canonical_host = git_host.to_ascii_lowercase();
    let canonical_owner = comp_owner.to_ascii_lowercase();
    let canonical_repo = comp_repo.to_ascii_lowercase();
    deterministic_brake_external_id(
        project_id,
        &format!("{workitem_id}/companion/{canonical_host}/{canonical_owner}/{canonical_repo}"),
        run_id,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_persisted_brake_intent(
    row: &tsf_policy::trigger::BrakePublicationRecord,
    expected_project_id: &str,
    expected_workitem_id: &str,
    expected_run_id: &str,
    expected_git_host: &GitHostId,
    expected_repo_slug: &str,
    expected_head_sha: &str,
    expected_conclusion: CheckRunConclusion,
    expected_policy: BrakePublicationPolicy,
    label: &str,
) -> Result<(), ActivityError> {
    let mut mismatches = Vec::new();
    if row.project_id != expected_project_id {
        mismatches.push(format!(
            "project_id expected '{}' got '{}'",
            expected_project_id, row.project_id
        ));
    }
    if row.workitem_id != expected_workitem_id {
        mismatches.push(format!(
            "workitem_id expected '{}' got '{}'",
            expected_workitem_id, row.workitem_id
        ));
    }
    if row.run_id != expected_run_id {
        mismatches.push(format!(
            "run_id expected '{}' got '{}'",
            expected_run_id, row.run_id
        ));
    }
    if row.repository.git_host != *expected_git_host {
        mismatches.push(format!(
            "git_host expected '{}' got '{}'",
            expected_git_host, row.repository.git_host
        ));
    }
    if row.repository.repository != expected_repo_slug {
        mismatches.push(format!(
            "repository expected '{}' got '{}'",
            expected_repo_slug, row.repository.repository
        ));
    }
    if row.head_sha != expected_head_sha {
        mismatches.push(format!(
            "head_sha expected '{}' got '{}'",
            expected_head_sha, row.head_sha
        ));
    }
    if row.conclusion != expected_conclusion {
        mismatches.push(format!(
            "conclusion expected '{}' got '{}'",
            expected_conclusion.as_str(),
            row.conclusion.as_str()
        ));
    }
    if row.policy != expected_policy {
        mismatches.push(format!(
            "policy expected '{:?}' got '{:?}'",
            expected_policy, row.policy
        ));
    }
    if !mismatches.is_empty() {
        return Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(format!(
                "refusing {label} brake publication for '{}': persisted brake_publications intent identity mismatch ({})",
                row.external_id,
                mismatches.join("; ")
            )),
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct ResolvedRepoBinding {
    role: RepoRole,
    publish_base_checks: bool,
    git_host: GitHostId,
    adapter_kind: Option<GitHostAdapterKind>,
}

enum ExternalBrakePublisher<'a> {
    GitHost(&'a Arc<dyn GitHost>),
    GitHubFallback(&'a Arc<dyn CheckPublishSurface>),
}

impl LiveCheckEffectsPublisher {
    pub fn new(
        ledger: Arc<Mutex<RunsLedger>>,
        github: Option<Arc<dyn CheckPublishSurface>>,
        ops_sink: Option<Arc<dyn OpsAlertSink>>,
    ) -> Self {
        Self {
            ledger,
            github,
            human_surface: None,
            git_host: None,
            git_hosts: std::collections::BTreeMap::new(),
            ops_sink,
            state_dir: None,
            circuit_breaker: None,
        }
    }

    pub fn with_human_surface(
        mut self,
        human_surface: Arc<dyn tsf_adapters::github::HumanSurface>,
    ) -> Self {
        self.human_surface = Some(human_surface);
        self
    }

    pub fn with_git_host(mut self, git_host: Arc<dyn GitHost>) -> Self {
        self.git_hosts
            .insert(git_host.host_id().clone(), Arc::clone(&git_host));
        self.git_host = Some(git_host);
        self
    }

    /// Register a multi-provider `GitHost` registry so one production worker publishes Brakes
    /// independently across GitHub, Forgejo, and any additional configured Git hosts (`P4H`).
    pub fn with_git_hosts(
        mut self,
        git_hosts: std::collections::BTreeMap<GitHostId, Arc<dyn GitHost>>,
    ) -> Self {
        for (id, host) in git_hosts {
            self.git_hosts.insert(id, host);
        }
        self
    }

    pub fn with_state_dir(mut self, state_dir: PathBuf) -> Self {
        self.state_dir = Some(state_dir);
        self
    }

    pub fn with_circuit_breaker(
        mut self,
        breaker: Arc<crate::automerge::AutonomyCircuitBreakerController>,
    ) -> Self {
        self.circuit_breaker = Some(breaker);
        self
    }

    fn resolve_repo_binding(
        &self,
        project_id: &str,
        owner: &str,
        repo: &str,
        role_override: Option<RepoRole>,
        publish_base_override: Option<bool>,
        git_host_override: Option<&str>,
    ) -> Result<ResolvedRepoBinding, ActivityError> {
        let non_retryable = |msg: String| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(msg)))
        };

        let parsed_override_host = match git_host_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(GitHostId::new(raw).map_err(|e| {
                non_retryable(format!(
                    "invalid git_host override '{raw}' for '{owner}/{repo}': {e}"
                ))
            })?),
            None => None,
        };

        if let Some(state_dir) = &self.state_dir {
            let projects_path = state_dir.join("projects.toml");
            let raw = std::fs::read_to_string(&projects_path).map_err(|e| {
                non_retryable(format!(
                    "cannot load '{}' to verify repository role/git_host for '{owner}/{repo}' (failing closed): {e}",
                    projects_path.display()
                ))
            })?;
            let cfg = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
                non_retryable(format!(
                    "invalid projects.toml '{}' while resolving '{owner}/{repo}' (failing closed): {e}",
                    projects_path.display()
                ))
            })?;

            let Some(project) = cfg.projects.iter().find(|p| p.project_id == project_id) else {
                return Err(non_retryable(format!(
                    "project '{project_id}' is not enrolled in '{}' (failing closed for '{owner}/{repo}')",
                    projects_path.display()
                )));
            };
            if !project.enabled {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!(
                        "project '{project_id}' is disabled (`enabled = false`) in '{}' (failing closed for '{owner}/{repo}')",
                        projects_path.display()
                    ))
                    .type_name(tsf_policy::fault::PROJECT_DISABLED_ERROR_TYPE.to_string())
                    .non_retryable(true)
                    .build(),
                )));
            }
            let repo_entry = match project.resolve_repo_for_host(
                parsed_override_host.as_ref(),
                owner,
                repo,
            ) {
                Ok(Some(entry)) => entry,
                Err(ambig) => return Err(non_retryable(ambig.to_string())),
                Ok(None) => {
                    if let Some(ref ov) = parsed_override_host {
                        match project.resolve_repo_for_host(None, owner, repo) {
                            Ok(Some(other)) => {
                                return Err(non_retryable(format!(
                                    "git_host mismatch for '{owner}/{repo}': request specified '{ov}' but projects.toml binds '{}'",
                                    other.effective_git_host_id()
                                )));
                            }
                            Err(ambig) => {
                                return Err(non_retryable(format!(
                                    "git_host mismatch for '{owner}/{repo}': request specified '{ov}' which is not bound in project '{project_id}' ({ambig})"
                                )));
                            }
                            Ok(None) => {}
                        }
                    }
                    return Err(non_retryable(format!(
                        "repository '{owner}/{repo}' is not enrolled in project '{project_id}' in '{}'; refusing cross-project fallback or primary role default",
                        projects_path.display()
                    )));
                }
            };

            if let Some(ov_role) = role_override
                && ov_role != repo_entry.role
            {
                return Err(non_retryable(format!(
                    "repo_role mismatch for '{owner}/{repo}' in project '{project_id}': request specified '{:?}' but projects.toml binds '{:?}'",
                    ov_role, repo_entry.role
                )));
            }

            let cfg_host = repo_entry.effective_git_host_id();

            let host_toml_path = state_dir.join("host.toml");
            let adapter_kind = if host_toml_path.exists() {
                let host_raw = std::fs::read_to_string(&host_toml_path).map_err(|e| {
                    non_retryable(format!(
                        "cannot load '{}' to verify git_host adapter for '{owner}/{repo}' (failing closed): {e}",
                        host_toml_path.display()
                    ))
                })?;
                let host_cfg = HostConfig::from_toml_str(&host_raw).map_err(|e| {
                    non_retryable(format!(
                        "invalid host.toml '{}' while resolving '{owner}/{repo}' (failing closed): {e}",
                        host_toml_path.display()
                    ))
                })?;
                let hosts = host_cfg.effective_git_hosts();
                let entry = hosts.get(&cfg_host).ok_or_else(|| {
                    non_retryable(format!(
                        "repository '{owner}/{repo}' references git_host '{cfg_host}' which is not configured in '{}'",
                        host_toml_path.display()
                    ))
                })?;
                Some(entry.adapter)
            } else {
                None
            };

            return Ok(ResolvedRepoBinding {
                role: repo_entry.role,
                publish_base_checks: publish_base_override.unwrap_or(project.ci.publish_base_checks),
                git_host: cfg_host,
                adapter_kind,
            });
        }

        let Some(role) = role_override else {
            return Err(non_retryable(format!(
                "cannot resolve repository role for '{owner}/{repo}' (project '{project_id}'): state_dir/projects.toml is not configured and no explicit repo_role was supplied"
            )));
        };

        Ok(ResolvedRepoBinding {
            role,
            publish_base_checks: publish_base_override.unwrap_or(false),
            git_host: parsed_override_host.unwrap_or_else(GitHostId::github),
            adapter_kind: None,
        })
    }

    fn build_repository_ref(&self, owner: &str, repo: &str, git_host: &GitHostId) -> RepositoryRef {
        let repo_slug = format!("{owner}/{repo}");
        let web_url = if let Some(host) = self.git_hosts.get(git_host) {
            Some(host.repository_web_url(&repo_slug))
        } else if let Some(host) = &self.git_host
            && host.host_id() == git_host
        {
            Some(host.repository_web_url(&repo_slug))
        } else if git_host.as_str() == "github" {
            Some(format!("{DEFAULT_GITHUB_WEB_BASE_URL}/{repo_slug}"))
        } else {
            None
        };
        RepositoryRef {
            git_host: git_host.clone(),
            repository: repo_slug,
            web_url,
        }
    }

    fn validate_external_publisher_for_host(
        &self,
        binding: &ResolvedRepoBinding,
        repo_slug: &str,
    ) -> Result<ExternalBrakePublisher<'_>, ActivityError> {
        let non_retryable = |msg: String| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(msg)))
        };

        if binding.role == RepoRole::PublicRelease {
            return Err(non_retryable(format!(
                "refusing external Brake publication on public_release repository '{repo_slug}'"
            )));
        }

        if let Some(host) = self.git_hosts.get(&binding.git_host) {
            if host.host_id() != &binding.git_host {
                return Err(non_retryable(format!(
                    "registered GitHost adapter '{}' does not match repository '{repo_slug}' configured git_host '{}'",
                    host.host_id(),
                    binding.git_host
                )));
            }
            if binding.adapter_kind == Some(GitHostAdapterKind::Forgejo)
                && host.host_id().as_str() == "github"
            {
                return Err(non_retryable(format!(
                    "repository '{repo_slug}' resolves to Forgejo adapter in host.toml; refusing to route to GitHub adapter"
                )));
            }
            return Ok(ExternalBrakePublisher::GitHost(host));
        }

        if let Some(host) = &self.git_host {
            if host.host_id() != &binding.git_host {
                return Err(non_retryable(format!(
                    "configured GitHost adapter '{}' does not match repository '{repo_slug}' configured git_host '{}'",
                    host.host_id(),
                    binding.git_host
                )));
            }
            if binding.adapter_kind == Some(GitHostAdapterKind::Forgejo)
                && host.host_id().as_str() == "github"
            {
                return Err(non_retryable(format!(
                    "repository '{repo_slug}' resolves to Forgejo adapter in host.toml; refusing to route to GitHub adapter"
                )));
            }
            return Ok(ExternalBrakePublisher::GitHost(host));
        }

        if let Some(gh) = &self.github {
            let is_github_host = binding.git_host.as_str() == "github"
                && binding
                    .adapter_kind
                    .is_none_or(|kind| kind == GitHostAdapterKind::Github);
            if !is_github_host {
                return Err(non_retryable(format!(
                    "repository '{repo_slug}' is bound to non-GitHub git_host '{}' (adapter {:?}); refusing to route to legacy GitHub CheckPublishSurface",
                    binding.git_host, binding.adapter_kind
                )));
            }
            return Ok(ExternalBrakePublisher::GitHubFallback(gh));
        }

        Err(non_retryable(format!(
            "cannot publish Brake for '{repo_slug}': neither GitHost nor CheckPublishSurface is configured on this worker"
        )))
    }

    fn persist_check_ledger_rows(
        &self,
        input: &PublishCheckEffectsInput,
        repo_slug: &str,
        now_ms: i64,
        brake_intent: Option<&BrakePublicationIntent>,
        companion_brake_intents: &[BrakePublicationIntent],
        is_base_comparison: bool,
    ) -> Result<(bool, Option<tsf_policy::trigger::BrakePublicationRecord>), ActivityError> {
        let record = RunRecord {
            run_ulid: input.run_id.to_string(),
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            repo: repo_slug.to_string(),
            task: if input.is_base_check {
                "check-base".into()
            } else {
                "check".into()
            },
            tier: "deterministic".into(),
            runner_pool: runner_pool_as_str(input.pool).into(),
            harness: None,
            model: None,
            effort: None,
            epoch_id: i64::from(input.epoch_id),
            base_sha: input.base_sha.clone(),
            head_sha: Some(input.head_sha.clone()),
            failure_bucket: input.fault_code.map(|c| c.bucket().as_str().into()),
            fault_code: input.fault_code.map(|c| c.as_str().into()),
            failure_sig_hash: input.failure_sig_hash.clone(),
            duration_ms: Some(input.duration_ms as i64),
            turns: None,
            input_tokens: None,
            output_tokens: None,
            cache_read_tokens: None,
            thinking_tokens: None,
            landed_at_ms: None,
            archive_pruned_stage: 0,
            started_at_ms: input.started_at_ms,
            finished_at_ms: Some(now_ms),
        };
        let fts = RunFtsEntry {
            summary_text: input.summary.clone(),
            findings_text: input.title.clone(),
            check_excerpt: input.excerpt.clone(),
            tool_signatures: String::new(),
        };

        let default_step_name = input
            .failing_step
            .clone()
            .unwrap_or_else(|| "tsf/check".into());

        let mut ci_health_rows = Vec::new();
        if input.step_results.is_empty() {
            ci_health_rows.push(CiHealthRow {
                sighting_id: 0,
                project_id: input.project_id.clone(),
                repo: repo_slug.to_string(),
                step_name: default_step_name.clone(),
                event_kind: input.ci_health_kind.as_str().into(),
                duration_ms: input.duration_ms as i64,
                failure_sig_hash: input.failure_sig_hash.clone(),
                fault_code: input.fault_code.map(|c| c.as_str().into()),
                run_ulid: input.run_id.to_string(),
                recorded_at_ms: now_ms,
            });
        } else {
            let mut recorded_non_pass = false;
            for step in &input.step_results {
                let (step_kind, sig_hash, fault_str) = if step.passed {
                    ("pass", None, None)
                } else {
                    recorded_non_pass = true;
                    let kind = match input.ci_health_kind {
                        CiHealthKind::Flake => "flake",
                        CiHealthKind::Refused => "refused",
                        CiHealthKind::Fail | CiHealthKind::Pass => "fail",
                    };
                    (
                        kind,
                        input.failure_sig_hash.clone(),
                        input.fault_code.map(|c| c.as_str().to_string()),
                    )
                };
                ci_health_rows.push(CiHealthRow {
                    sighting_id: 0,
                    project_id: input.project_id.clone(),
                    repo: repo_slug.to_string(),
                    step_name: step.name.clone(),
                    event_kind: step_kind.into(),
                    duration_ms: step.duration_ms as i64,
                    failure_sig_hash: sig_hash,
                    fault_code: fault_str,
                    run_ulid: input.run_id.to_string(),
                    recorded_at_ms: now_ms,
                });
            }
            if input.ci_health_kind != CiHealthKind::Pass && !recorded_non_pass {
                ci_health_rows.push(CiHealthRow {
                    sighting_id: 0,
                    project_id: input.project_id.clone(),
                    repo: repo_slug.to_string(),
                    step_name: default_step_name.clone(),
                    event_kind: input.ci_health_kind.as_str().into(),
                    duration_ms: input.duration_ms as i64,
                    failure_sig_hash: input.failure_sig_hash.clone(),
                    fault_code: input.fault_code.map(|c| c.as_str().into()),
                    run_ulid: input.run_id.to_string(),
                    recorded_at_ms: now_ms,
                });
            }
        }

        let platform_fingerprint =
            compute_host_runner_platforms_fingerprint(self.state_dir.as_deref());
        let base_check_cache = input.is_base_check.then(|| BaseCheckCacheRow {
            repo: repo_slug.to_string(),
            base_sha: input.head_sha.clone(),
            check_config_sha: input.check_config_sha.clone(),
            passed: input.conclusion == CheckRunConclusion::Success,
            failing_step: input.failing_step.clone(),
            failure_sig_hash: input.failure_sig_hash.clone(),
            run_ulid: input.run_id.to_string(),
            recorded_at_ms: now_ms,
            platform_fingerprint,
        });

        let event = if matches!(
            input.ci_health_kind,
            CiHealthKind::Flake | CiHealthKind::Fail | CiHealthKind::Refused
        ) {
            let block_schema = if input.ci_health_kind == CiHealthKind::Flake {
                "flake-sighting@1"
            } else {
                "check-failure@1"
            };
            let payload_json = serde_json::json!({
                "repo": repo_slug,
                "head_sha": input.head_sha,
                "conclusion": input.conclusion.as_str(),
                "fault_code": input.fault_code.map(|c| c.as_str()),
                "step_name": default_step_name,
                "failing_step": input.failing_step,
                "failure_sig_hash": input.failure_sig_hash,
                "summary": input.summary,
            })
            .to_string();
            Some(EventInsert {
                project_id: input.project_id.clone(),
                channel_path: format!("{}/prs", input.project_id),
                thread_id: input.workitem_id.clone(),
                workitem_id: Some(input.workitem_id.clone()),
                run_ulid: Some(input.run_id.to_string()),
                block_schema: block_schema.into(),
                actionable: input.loud_escalation_message.is_some(),
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json,
                created_at_ms: now_ms,
            })
        } else {
            None
        };

        // Circuit-Breaker #1 (`#52` AC 4): record post-merge `base_branch` break whenever
        // `BaseBranchBroken` is reported or a `base_branch` check (`is_base_check`) fails.
        let is_base_break = input.fault_code == Some(FaultCode::BaseBranchBroken)
            || (input.is_base_check && input.conclusion != CheckRunConclusion::Success);
        let post_merge_base_break_at_ms = is_base_break.then_some(now_ms);

        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
        let pub_record = guard
            .record_check_outcome_and_publication_intent(&CheckOutcomePersistence {
                run_record: &record,
                fts: Some(&fts),
                ci_health_rows: &ci_health_rows,
                base_check_cache: base_check_cache.as_ref(),
                event: event.as_ref(),
                post_merge_base_break_at_ms,
                brake_intent,
                companion_brake_intents,
                is_base_comparison,
            })
            .map_err(|e| ledger_activity_err("record_check_outcome_and_publication_intent", e))?;

        // Round 11 P1-6 + Round 12 P1-1: Persist `.tsf.toml` SHA-256 and ACTUALLY EXECUTED,
        // PASSING Check group names on the `brake_publications` row ONLY when:
        // 1. The aggregate run succeeded and EVERY recorded step in `step_results` passed,
        // 2. Head `.tsf.toml` matches `input.check_config_sha`,
        // 3. For PR runs (`!is_base_check`), `evaluate_base_anchored_repo_config` against
        //    `base_sha` `.tsf.toml` proves ZERO base-anchored policy-floor substitution/downgrade
        //    occurred (so `human_merge` keeping an older base command NEVER credits the new
        //    head `.tsf.toml` SHA/groups!), AND
        // 4. Every declared check step of each credited Check group actually appeared as
        //    `passed == true` in `input.step_results`!
        if let Some(intent) = brake_intent
            && let Some(ref sd) = self.state_dir
            && let Some((verified_sha, covered_groups)) =
                derive_verified_brake_coverage(sd, input, is_base_comparison)
        {
            guard
                .record_brake_publication_coverage(
                    &intent.external_id,
                    Some(&verified_sha),
                    &covered_groups,
                )
                .map_err(|e| ledger_activity_err("record_brake_publication_coverage", e))?;
        }

        Ok((base_check_cache.is_some(), pub_record))
    }

    async fn trigger_post_persist_alerts(&self, input: &PublishCheckEffectsInput, repo_slug: &str) {
        let is_base_break = input.fault_code == Some(FaultCode::BaseBranchBroken)
            || (input.is_base_check && input.conclusion != CheckRunConclusion::Success);

        // ADR-0025 (Fix #66): Cross-ticket failure-cluster quarantine & automatic CI/env self-healing.
        let mut self_heal_ticket_opened_for_base_break = false;
        if input.conclusion != CheckRunConclusion::Success
            && let Some(ref sd) = self.state_dir
        {
            let repo_cfg = BareMirrorStore::in_state_dir(sd)
                .read_blob(&input.owner, &input.repo, "HEAD", ".tsf.toml")
                .ok()
                .flatten()
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|s| RepoConfig::from_toml_str(&s).ok());
            if let Some(cfg) = repo_cfg.filter(|c| c.self_healing.enabled) {
                let now_ms = current_unix_ms();
                let since_ms = now_ms.saturating_sub(cfg.self_healing.effective_window_ms());
                let mut recent_failures = {
                    let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                    guard
                        .query_recent_project_failures(&input.project_id, since_ms, 100)
                        .unwrap_or_default()
                };
                // `RunsLedger::query_recent_project_failures` does not populate `failing_step`;
                // hydrate the current run's failing step from `input` before cluster evaluation so
                // `OpenCiRepairTicket` receives the exact step name (e.g. `governance`) instead of
                // falling back to `"ci"`.
                let current_run_ulid = input.run_id.to_string();
                let current_failing_step = input
                    .failing_step
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        input
                            .step_results
                            .iter()
                            .find(|s| !s.passed)
                            .map(|s| s.name.trim())
                            .filter(|s| !s.is_empty())
                    });
                if let Some(step) = current_failing_step {
                    for f in &mut recent_failures {
                        if f.run_ulid == current_run_ulid && f.failing_step.is_none() {
                            f.failing_step = Some(step.to_string());
                        }
                    }
                }
                let base_break = is_base_break.then(|| tsf_policy::self_healing::BaseBreakTrigger {
                    workitem_id: input.workitem_id.clone(),
                    base_sha: input.head_sha.clone(),
                    failing_step: current_failing_step.map(str::to_string),
                    failure_sig_hash: input.failure_sig_hash.clone(),
                    summary: input.summary.clone(),
                });
                let decision = tsf_policy::self_healing::evaluate_failure_cluster(
                    &recent_failures,
                    base_break.as_ref(),
                    &cfg.self_healing,
                    cfg.ci_automation.enabled,
                    now_ms,
                );
                if let tsf_policy::self_healing::FailureClusterDecision::Quarantine {
                    cluster_key,
                    fault_code,
                    affected_workitems,
                    action,
                } = decision
                {
                    let existing_active = {
                        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                        guard
                            .active_project_quarantine(&input.project_id, now_ms)
                            .ok()
                            .flatten()
                            .filter(|q| q.cluster_key == cluster_key)
                    };
                    if let Some(existing) = existing_active {
                        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                        let _ = guard.record_quarantine_parked_workitem(
                            &existing.quarantine_id,
                            &input.workitem_id,
                        );
                        if is_base_break && existing.repair_issue_number.is_some() {
                            self_heal_ticket_opened_for_base_break = true;
                        }
                    } else {
                        let expires_at_ms =
                            now_ms.saturating_add(cfg.self_healing.effective_quarantine_ttl_ms());
                        let quarantine_id = format!("q-{}-{}", input.run_id, now_ms);
                        match action {
                            tsf_policy::self_healing::SelfHealAction::RunHostEnvSelfHeal {
                                ref summary,
                            } => {
                                let disk_ok = free_bytes_at(sd).is_ok_and(|free| {
                                    free >= tsf_adapters::host_checks::DEFAULT_SSD_FLOOR_GIB
                                        * GIB_BYTES
                                });
                                let docker_ok = std::process::Command::new("docker")
                                    .args(["info", "--format", "{{.ServerVersion}}"])
                                    .output()
                                    .is_ok_and(|o| o.status.success());
                                if disk_ok && docker_ok {
                                    tracing::info!(
                                        project_id = %input.project_id,
                                        cluster_key = %cluster_key,
                                        "deterministic host self-check passed during RunnerEnv cluster; clearing transient cluster without lingering quarantine"
                                    );
                                } else {
                                    let row = tsf_adapters::ledger::ProjectQuarantineRow {
                                        quarantine_id,
                                        project_id: input.project_id.clone(),
                                        cluster_key: cluster_key.clone(),
                                        fault_code: fault_code.as_str().into(),
                                        action_kind: action.kind_str().into(),
                                        summary: summary.clone(),
                                        repair_issue_number: None,
                                        affected_workitems,
                                        quarantined_at_ms: now_ms,
                                        expires_at_ms,
                                        resolved_at_ms: None,
                                        resolution_detail: None,
                                    };
                                    let inserted = {
                                        let guard =
                                            self.ledger.lock().expect("poisoned RunsLedger mutex");
                                        guard.upsert_active_project_quarantine(&row).unwrap_or(false)
                                    };
                                    if inserted && let Some(sink) = &self.ops_sink {
                                        let _ = sink
                                            .report_ops_fault(OpsFaultReport {
                                                fault_code,
                                                summary: format!(
                                                    "Project '{}' quarantined on RunnerEnv cluster '{cluster_key}'",
                                                    input.project_id
                                                ),
                                                detail: format!(
                                                    "{summary}\nhost_check: disk_ok={disk_ok}, docker_ok={docker_ok}"
                                                ),
                                                occurred_at_utc: current_utc_rfc3339(),
                                            })
                                            .await;
                                    }
                                }
                            }
                            tsf_policy::self_healing::SelfHealAction::OpenCiRepairTicket {
                                ref failing_step,
                                ref failure_summary,
                                allow_workflow_edit,
                            } => {
                                let input_matches_cluster = is_base_break
                                    || input
                                        .fault_code
                                        .and_then(|fc| {
                                            tsf_policy::self_healing::compute_failure_cluster_key(
                                                fc,
                                                input.failure_sig_hash.as_deref(),
                                                current_failing_step,
                                            )
                                        })
                                        .as_deref()
                                        == Some(cluster_key.as_str());

                                let mut ledger_failing_step: Option<String> = None;
                                let mut ledger_excerpt: Option<String> = None;
                                let need_ledger_step = failing_step
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .is_none()
                                    && !(input_matches_cluster && current_failing_step.is_some());
                                let need_ledger_excerpt =
                                    !(input_matches_cluster && !input.excerpt.trim().is_empty());
                                if need_ledger_step || need_ledger_excerpt {
                                    let fallback_run_ulid = recent_failures
                                        .iter()
                                        .find(|f| {
                                            tsf_policy::self_healing::compute_failure_cluster_key(
                                                f.fault_code,
                                                f.failure_sig_hash.as_deref(),
                                                f.failing_step.as_deref(),
                                            )
                                            .as_deref()
                                                == Some(cluster_key.as_str())
                                        })
                                        .map(|f| f.run_ulid.as_str())
                                        .unwrap_or(current_run_ulid.as_str());
                                    let guard =
                                        self.ledger.lock().expect("poisoned RunsLedger mutex");
                                    if let Ok(Some(detail)) = guard.get_run(fallback_run_ulid) {
                                        if need_ledger_excerpt {
                                            ledger_excerpt = detail
                                                .fts
                                                .as_ref()
                                                .map(|fts| fts.check_excerpt.trim().to_string())
                                                .filter(|s| !s.is_empty());
                                        }
                                        if need_ledger_step {
                                            ledger_failing_step = extract_failing_step_from_events(
                                                &detail.events,
                                            );
                                        }
                                    }
                                }

                                let (effective_failing_step, failing_step_labels) =
                                    resolve_self_heal_failing_steps(
                                        failing_step.as_deref(),
                                        input,
                                        input_matches_cluster,
                                        ledger_failing_step.as_deref(),
                                    );
                                let raw_excerpt = if input_matches_cluster
                                    && !input.excerpt.trim().is_empty()
                                {
                                    Some(input.excerpt.as_str())
                                } else {
                                    ledger_excerpt.as_deref()
                                };

                                let (title, body) = render_self_heal_repair_issue_with_diagnostics(
                                    &tsf_policy::self_healing::SelfHealRepairIssueInput {
                                        repo_slug,
                                        cluster_key: &cluster_key,
                                        fault_code,
                                        failing_step: effective_failing_step.as_deref(),
                                        failure_summary,
                                        affected_workitems: &affected_workitems,
                                        base_branch: &cfg.git.base_branch,
                                        base_sha: &input.head_sha,
                                        allow_workflow_edit,
                                        ci_workflow_path: cfg
                                            .governance
                                            .effective_ci_parity_workflow_path(),
                                    },
                                    &failing_step_labels,
                                    raw_excerpt,
                                );
                                let mut repair_issue_number = None;
                                if let Some(ref gh) = self.human_surface {
                                    let labels = vec![
                                        "tsf:ready".to_string(),
                                        tsf_policy::self_healing::SELF_HEAL_LABEL.to_string(),
                                    ];
                                    match gh
                                        .create_sub_issue_ticket(
                                            &input.owner,
                                            &input.repo,
                                            &title,
                                            &body,
                                            &labels,
                                        )
                                        .await
                                    {
                                        Ok(created) => {
                                            repair_issue_number = Some(created.number);
                                            if is_base_break {
                                                self_heal_ticket_opened_for_base_break = true;
                                            }
                                            tracing::info!(
                                                project_id = %input.project_id,
                                                cluster_key = %cluster_key,
                                                repair_issue = created.number,
                                                "opened deduplicated tsf:self-heal repair ticket and quarantined unrelated feature dispatch (ADR-0025)"
                                            );
                                        }
                                        Err(err) => {
                                            tracing::warn!(
                                                project_id = %input.project_id,
                                                cluster_key = %cluster_key,
                                                error = %err,
                                                "failed to open tsf:self-heal repair issue"
                                            );
                                        }
                                    }
                                }
                                let row = tsf_adapters::ledger::ProjectQuarantineRow {
                                    quarantine_id,
                                    project_id: input.project_id.clone(),
                                    cluster_key: cluster_key.clone(),
                                    fault_code: fault_code.as_str().into(),
                                    action_kind: action.kind_str().into(),
                                    summary: failure_summary.clone(),
                                    repair_issue_number,
                                    affected_workitems,
                                    quarantined_at_ms: now_ms,
                                    expires_at_ms,
                                    resolved_at_ms: None,
                                    resolution_detail: None,
                                };
                                let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                                let _ = guard.upsert_active_project_quarantine(&row);
                            }
                            tsf_policy::self_healing::SelfHealAction::PauseAndAlertOps {
                                ref summary,
                            } => {
                                let row = tsf_adapters::ledger::ProjectQuarantineRow {
                                    quarantine_id,
                                    project_id: input.project_id.clone(),
                                    cluster_key: cluster_key.clone(),
                                    fault_code: fault_code.as_str().into(),
                                    action_kind: action.kind_str().into(),
                                    summary: summary.clone(),
                                    repair_issue_number: None,
                                    affected_workitems,
                                    quarantined_at_ms: now_ms,
                                    expires_at_ms,
                                    resolved_at_ms: None,
                                    resolution_detail: None,
                                };
                                let inserted = {
                                    let guard =
                                        self.ledger.lock().expect("poisoned RunsLedger mutex");
                                    guard.upsert_active_project_quarantine(&row).unwrap_or(false)
                                };
                                if inserted && let Some(sink) = &self.ops_sink {
                                    let _ = sink
                                        .report_ops_fault(OpsFaultReport {
                                            fault_code,
                                            summary: format!(
                                                "Project '{}' quarantined on failure cluster '{cluster_key}'",
                                                input.project_id
                                            ),
                                            detail: summary.clone(),
                                            occurred_at_utc: current_utc_rfc3339(),
                                        })
                                        .await;
                                }
                            }
                        }
                    }
                }
            }
        }

        if is_base_break
            && !self_heal_ticket_opened_for_base_break
            && let Some(breaker) = &self.circuit_breaker
        {
            let _ = breaker
                .evaluate_and_trip_if_needed(
                    &input.project_id,
                    Some(format!(
                        "base_branch Check failed on {}: {}",
                        input.head_sha, input.summary
                    )),
                    None,
                    Some(input.workitem_id.clone()),
                )
                .await;
        }

        if input.trigger_global_ops
            && let Some(sink) = &self.ops_sink
            && let Some(code) = input.fault_code
        {
            let report = OpsFaultReport {
                fault_code: code,
                summary: input.title.clone(),
                detail: format!(
                    "workitem={} repo={repo_slug} sha={}\n{}",
                    input.workitem_id, input.head_sha, input.summary
                ),
                occurred_at_utc: current_utc_rfc3339(),
            };
            if let Err(err) = sink.report_ops_fault(report).await {
                tracing::warn!(error = %err, fault = %code, "failed to deliver global tsf:ops alert");
            }
        }
    }
}

/// Maximum age (24 hours) for reusing a cached Gate-5 `base_check_cache` result.
/// External dev servers, host-tier checks, and upstream dependencies can drift even when
/// `(repo, base_sha, check_config_sha)` is unchanged; expiring after 24h prevents falsely blaming
/// unrelated PRs on a broken default branch.
pub const BASE_CHECK_CACHE_TTL_MS: i64 = 24 * 60 * 60 * 1_000;

/// Compute a deterministic SHA-256 fingerprint of host `[[runner_platforms]]` definitions from
/// `<state_dir>/host.toml` (covering id, adapter, image, base_image, and capabilities) so
/// rebuilding runner images or updating host platforms invalidates stale `base_check_cache` rows.
pub fn compute_host_runner_platforms_fingerprint(state_dir: Option<&Path>) -> Option<String> {
    let sd = state_dir?;
    let raw = std::fs::read_to_string(sd.join("host.toml")).ok()?;
    let host_cfg = tsf_policy::config::HostConfig::from_toml_str(&raw).ok()?;
    if host_cfg.runner_platforms.is_empty() {
        return None;
    }
    let mut entries: Vec<String> = host_cfg
        .runner_platforms
        .iter()
        .map(|p| {
            let mut caps: Vec<&str> = p.capabilities.iter().map(String::as_str).collect();
            caps.sort_unstable();
            format!(
                "id={}|adapter={}|image={}|base_image={}|caps={}",
                p.id,
                p.adapter.as_str(),
                p.image.as_deref().unwrap_or(""),
                p.base_image.as_deref().unwrap_or(""),
                caps.join(","),
            )
        })
        .collect();
    entries.sort();
    Some(sha256_hex(entries.join("\n").as_bytes()))
}

impl CheckEffectsPublisher for LiveCheckEffectsPublisher {
    fn lookup_base_check_cache<'a>(
        &'a self,
        input: LookupBaseCheckCacheInput,
    ) -> Pin<Box<dyn Future<Output = Result<Option<BaseCheckResult>, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let expected_fp =
                compute_host_runner_platforms_fingerprint(self.state_dir.as_deref());
            let now_ms = current_unix_ms();
            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
            let row = guard
                .get_base_check_cache(&input.repo, &input.base_sha, &input.check_config_sha)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("base_check_cache lookup failed: {e}"),
                    )))
                })?;
            let Some(r) = row else {
                return Ok(None);
            };
            if expected_fp.is_some() && r.platform_fingerprint != expected_fp {
                tracing::info!(
                    repo = %input.repo,
                    base_sha = %input.base_sha,
                    cached_fp = ?r.platform_fingerprint,
                    current_fp = ?expected_fp,
                    "ignoring stale base_check_cache entry due to runner platform fingerprint change"
                );
                return Ok(None);
            }
            if r.recorded_at_ms > 0 && now_ms.saturating_sub(r.recorded_at_ms) > BASE_CHECK_CACHE_TTL_MS {
                tracing::info!(
                    repo = %input.repo,
                    base_sha = %input.base_sha,
                    age_ms = now_ms.saturating_sub(r.recorded_at_ms),
                    ttl_ms = BASE_CHECK_CACHE_TTL_MS,
                    "ignoring expired base_check_cache entry older than TTL"
                );
                return Ok(None);
            }
            Ok(Some(if r.passed {
                BaseCheckResult::Passed
            } else {
                BaseCheckResult::Failed {
                    failing_step: r.failing_step,
                    failure_sig_hash: r.failure_sig_hash,
                }
            }))
        })
    }

    fn publish_check_effects<'a>(
        &'a self,
        input: PublishCheckEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishCheckEffectsOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let repo_slug = format!("{}/{}", input.owner, input.repo);
            let now_ms = if input.finished_at_ms > 0 {
                input.finished_at_ms
            } else {
                current_unix_ms()
            };

            // 1. Publish fresh GitHub Check Run (`POST /repos/{o}/{r}/check-runs`) when requested.
            let mut check_run_id = None;
            let mut pinned_comment_id = None;

            if let Some(gh) = &self.github {
                if input.publish_github_check {
                    let req = CreateCheckRunRequest {
                        name: "tsf/check".into(),
                        head_sha: input.head_sha.clone(),
                        status: "completed".into(),
                        conclusion: Some(input.conclusion),
                        external_id: Some(input.run_id.workflow_id()),
                        output_title: input.title.clone(),
                        output_summary: input.summary.clone(),
                        output_text: (!input.excerpt.is_empty())
                            .then(|| format!("```\n{}\n```", truncate_tail(&input.excerpt, 8192))),
                    };
                    let created = gh
                        .create_check_run(&input.owner, &input.repo, &req)
                        .await
                        .map_err(|err| github_error_to_activity_error("create_check_run", err))?;
                    check_run_id = Some(created.id);

                    // Publish `tsf/check` onto open `companion_working` PRs sharing this delivery branch (`#34` AC 3).
                    if !input.is_base_check
                        && let Some(state_dir) = &self.state_dir
                    {
                        let mirrors = BareMirrorStore::in_state_dir(state_dir);
                        let primary_git_host = resolve_workitem_repo_git_host_opt(
                            state_dir,
                            Some(&input.workitem_id),
                            Some(&input.project_id),
                            &input.owner,
                            &input.repo,
                        )
                        .unwrap_or_else(|_| GitHostId::github());
                        let base_branch = mirrors
                            .read_blob_for_host(
                                &primary_git_host,
                                &input.owner,
                                &input.repo,
                                &input.head_sha,
                                ".tsf.toml",
                            )
                            .ok()
                            .flatten()
                            .and_then(|b| String::from_utf8(b).ok())
                            .and_then(|s| RepoConfig::from_toml_str(&s).ok())
                            .map(|c| c.git.base_branch)
                            .unwrap_or_else(|| "main".into());
                        if let Some(delivery_branch) = find_delivery_branch_at_sha_for_host(
                            &mirrors,
                            &primary_git_host,
                            &input.owner,
                            &input.repo,
                            &input.head_sha,
                            &base_branch,
                        ) {
                            for comp in load_companion_working_repos(
                                state_dir,
                                &input.project_id,
                                &input.owner,
                                &input.repo,
                            ) {
                                if let Ok(Some(comp_pr)) = gh
                                    .find_open_pr_for_branch(
                                        &comp.owner,
                                        &comp.name,
                                        &delivery_branch,
                                    )
                                    .await
                                    && !comp_pr.head_sha.is_empty()
                                {
                                    let mut comp_req = req.clone();
                                    comp_req.head_sha = comp_pr.head_sha;
                                    let _ = gh
                                        .create_check_run(&comp.owner, &comp.name, &comp_req)
                                        .await;
                                }
                            }
                        }
                    }
                }

                if let Some(target_num) = input.pr_number.or(input.issue_number) {
                    if let Some(pinned_msg) = &input.pinned_status_message {
                        let cid = gh
                            .upsert_pinned_status_comment(
                                &input.owner,
                                &input.repo,
                                target_num,
                                &input.workitem_id,
                                pinned_msg,
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("upsert_pinned_status_comment", err)
                            })?;
                        pinned_comment_id = Some(cid);
                    }
                    if let Some(loud_msg) = &input.loud_escalation_message {
                        gh.create_escalation_comment(
                            &input.owner,
                            &input.repo,
                            target_num,
                            loud_msg,
                        )
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("create_escalation_comment", err)
                        })?;
                    }
                    if !input.add_labels.is_empty() {
                        gh.add_labels(&input.owner, &input.repo, target_num, &input.add_labels)
                            .await
                            .map_err(|err| github_error_to_activity_error("add_labels", err))?;
                    }
                }
            }

            // 2. Persist `runs` (+ `runs_fts`), `ci_health`, `base_check_cache`, and `events` in `runs-ledger.db`.
            let (base_cache_written, _) =
                self.persist_check_ledger_rows(&input, &repo_slug, now_ms, None, &[], false)?;

            // 3. Circuit-breaker & global `tsf:ops` alert when triggered.
            self.trigger_post_persist_alerts(&input, &repo_slug).await;

            Ok(PublishCheckEffectsOutput {
                run_id: input.run_id,
                check_run_id,
                ledger_recorded: true,
                base_cache_written,
                pinned_comment_id,
            })
        })
    }

    fn persist_brake_outcome<'a>(
        &'a self,
        input: PersistBrakeOutcomeInput,
    ) -> Pin<Box<dyn Future<Output = Result<PersistBrakeOutcomeOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let effects = &input.effects;
            let repo_slug = format!("{}/{}", effects.owner, effects.repo);
            let now_ms = if effects.finished_at_ms > 0 {
                effects.finished_at_ms
            } else {
                current_unix_ms()
            };

            let explicit_workitem_git_host = effects
                .git_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    crate::runner_common::extract_git_host_and_repo_from_workitem_id(
                        &effects.workitem_id,
                    )
                    .filter(|(_, slug)| slug.eq_ignore_ascii_case(&repo_slug))
                    .map(|(h, _)| h.as_str().to_string())
                });
            let binding = self.resolve_repo_binding(
                &effects.project_id,
                &effects.owner,
                &effects.repo,
                input.repo_role,
                input.publish_base_checks_override,
                explicit_workitem_git_host.as_deref(),
            )?;
            let policy = if !effects.is_base_check && !effects.publish_github_check {
                BrakePublicationPolicy::LedgerOnly
            } else {
                resolve_brake_publication_policy(
                    binding.role,
                    effects.is_base_check,
                    input.is_base_comparison,
                    binding.publish_base_checks,
                )
            };

            let external_id = deterministic_brake_external_id(
                &effects.project_id,
                &effects.workitem_id,
                &effects.run_id.to_string(),
            );
            let repository =
                self.build_repository_ref(&effects.owner, &effects.repo, &binding.git_host);
            let verification_target = if effects.is_base_check || input.is_base_comparison {
                tsf_policy::identity::VerificationTarget::BaseBranch
            } else {
                tsf_policy::identity::VerificationTarget::PullRequestHead
            };
            let intent = BrakePublicationIntent {
                external_id: external_id.clone(),
                project_id: effects.project_id.clone(),
                workitem_id: effects.workitem_id.clone(),
                run_id: effects.run_id.to_string(),
                repository,
                head_sha: effects.head_sha.clone(),
                policy,
                conclusion: effects.conclusion,
                summary_title: effects.title.clone(),
                summary_markdown: effects.summary.clone(),
                created_at_ms: now_ms,
                pr_number: if effects.is_base_check || input.is_base_comparison {
                    None
                } else {
                    effects.pr_number
                },
                verification_target: Some(verification_target),
                context_name: Some("tsf/check".to_string()),
            };

            let mut companion_intents = Vec::new();
            let mut seen_persist_companion_ids: std::collections::BTreeSet<String> =
                std::collections::BTreeSet::new();
            if !effects.is_base_check
                && !input.is_base_comparison
                && policy != BrakePublicationPolicy::LedgerOnly
            {
                for comp in &effects.verified_companions {
                    if comp.head_sha.trim().is_empty() {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "refusing brake outcome persistence for companion '{}/{}': verified companion head_sha is blank",
                                comp.owner, comp.repo
                            )),
                        )));
                    }
                    let comp_binding = self.resolve_repo_binding(
                        &effects.project_id,
                        &comp.owner,
                        &comp.repo,
                        None,
                        None,
                        comp.git_host.as_deref(),
                    )?;
                    let comp_policy = resolve_brake_publication_policy(
                        comp_binding.role,
                        false,
                        false,
                        false,
                    );
                    let comp_ext_id = companion_brake_external_id(
                        &effects.project_id,
                        &effects.workitem_id,
                        comp_binding.git_host.as_str(),
                        &comp.owner,
                        &comp.repo,
                        &effects.run_id.to_string(),
                    );
                    if !seen_persist_companion_ids.insert(comp_ext_id.clone()) {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "refusing brake outcome persistence: duplicate verified companion '{}/{}' ('{comp_ext_id}')",
                                comp.owner, comp.repo
                            )),
                        )));
                    }
                    let comp_repo_ref = self.build_repository_ref(
                        &comp.owner,
                        &comp.repo,
                        &comp_binding.git_host,
                    );
                    companion_intents.push(BrakePublicationIntent {
                        external_id: comp_ext_id,
                        project_id: effects.project_id.clone(),
                        workitem_id: effects.workitem_id.clone(),
                        run_id: effects.run_id.to_string(),
                        repository: comp_repo_ref,
                        head_sha: comp.head_sha.clone(),
                        policy: comp_policy,
                        conclusion: effects.conclusion,
                        summary_title: effects.title.clone(),
                        summary_markdown: effects.summary.clone(),
                        created_at_ms: now_ms,
                        pr_number: None,
                        verification_target: Some(
                            tsf_policy::identity::VerificationTarget::PullRequestHead,
                        ),
                        context_name: Some("tsf/check".to_string()),
                    });
                }
            }

            let (base_cache_written, pub_record) = self.persist_check_ledger_rows(
                effects,
                &repo_slug,
                now_ms,
                Some(&intent),
                &companion_intents,
                input.is_base_comparison,
            )?;

            let effects_run_id = effects.run_id.to_string();
            if let Some(ref rec) = pub_record {
                validate_persisted_brake_intent(
                    rec,
                    &effects.project_id,
                    &effects.workitem_id,
                    &effects_run_id,
                    &binding.git_host,
                    &repo_slug,
                    &effects.head_sha,
                    effects.conclusion,
                    policy,
                    &format!("primary '{repo_slug}'"),
                )?;
            }

            let companions_already_published = {
                let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                let mut all_done = true;
                for ci in &companion_intents {
                    if ci.policy == BrakePublicationPolicy::LedgerOnly {
                        continue;
                    }
                    let Some(rec) = guard
                        .get_brake_publication(&ci.external_id)
                        .map_err(|e| ledger_activity_err("get_brake_publication", e))?
                    else {
                        all_done = false;
                        break;
                    };
                    validate_persisted_brake_intent(
                        &rec,
                        &ci.project_id,
                        &ci.workitem_id,
                        &ci.run_id,
                        &ci.repository.git_host,
                        &ci.repository.repository,
                        &ci.head_sha,
                        ci.conclusion,
                        ci.policy,
                        &format!("companion '{}'", ci.repository.repository),
                    )?;
                    if !matches!(
                        rec.status,
                        BrakePublicationStatus::Published | BrakePublicationStatus::NotRequired
                    ) {
                        all_done = false;
                        break;
                    }
                }
                if all_done {
                    let all_run_rows = guard
                        .list_brake_publications_for_run(&effects.run_id.to_string())
                        .map_err(|e| ledger_activity_err("list_brake_publications_for_run", e))?;
                    for row in all_run_rows {
                        if row.external_id == external_id {
                            continue;
                        }
                        if row.policy != BrakePublicationPolicy::LedgerOnly
                            && !matches!(
                                row.status,
                                BrakePublicationStatus::Published
                                    | BrakePublicationStatus::NotRequired
                            )
                        {
                            all_done = false;
                            break;
                        }
                    }
                }
                all_done
            };

            self.trigger_post_persist_alerts(effects, &repo_slug).await;

            let (already_published, receipt) = match pub_record {
                Some(rec) => (
                    rec.status == BrakePublicationStatus::Published && companions_already_published,
                    rec.receipt,
                ),
                None => (false, None),
            };

            Ok(PersistBrakeOutcomeOutput {
                run_id: effects.run_id,
                external_id,
                policy,
                ledger_recorded: true,
                base_cache_written,
                already_published,
                receipt,
            })
        })
    }

    fn publish_brake<'a>(
        &'a self,
        input: PublishBrakeInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishBrakeOutput, ActivityError>> + Send + 'a>> {
        Box::pin(async move {
            let now_ms = current_unix_ms();
            if input.policy == BrakePublicationPolicy::LedgerOnly {
                return Ok(PublishBrakeOutput {
                    run_id: input.run_id,
                    external_id: input.external_id,
                    status: BrakePublicationStatus::NotRequired,
                    receipt: None,
                    check_run_id: None,
                    pinned_comment_id: None,
                });
            }

            let repo_slug = format!("{}/{}", input.owner, input.repo);
            let effective_git_host: Option<String> = input
                .git_host
                .clone()
                .or_else(|| {
                    crate::runner_common::extract_git_host_and_repo_from_workitem_id(
                        &input.workitem_id,
                    )
                    .filter(|(_, slug)| slug.eq_ignore_ascii_case(&repo_slug))
                    .map(|(h, _)| h.as_str().to_string())
                })
                .or_else(|| {
                    let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                    guard
                        .get_brake_publication(&input.external_id)
                        .ok()
                        .flatten()
                        .map(|row| row.repository.git_host.as_str().to_string())
                });
            let primary_binding = self.resolve_repo_binding(
                &input.project_id,
                &input.owner,
                &input.repo,
                None,
                None,
                effective_git_host.as_deref(),
            )?;
            if primary_binding.role == RepoRole::PublicRelease {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "refusing external brake publication for public_release repository '{repo_slug}' (project '{}')",
                        input.project_id
                    )),
                )));
            }
            let primary_publisher =
                self.validate_external_publisher_for_host(&primary_binding, &repo_slug)?;

            let details_text = (!input.excerpt.is_empty())
                .then(|| format!("```\n{}\n```", truncate_tail(&input.excerpt, 8192)));

            // Preflight ALL required durable `brake_publications` intent rows (primary AND every
            // companion) BEFORE issuing ANY external GitHost / GitHub publication call or reusing
            // an existing `Published` receipt (`#129` R4 P1 #1, R4 P1 #2).
            let primary_row = {
                let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                guard
                    .get_brake_publication(&input.external_id)
                    .map_err(|e| ledger_activity_err("get_brake_publication", e))?
            }
            .ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "refusing external brake publication for '{}': durable brake_publications intent row is missing in runs-ledger.db",
                    input.external_id
                ))))
            })?;
            let input_run_id = input.run_id.to_string();
            validate_persisted_brake_intent(
                &primary_row,
                &input.project_id,
                &input.workitem_id,
                &input_run_id,
                &primary_binding.git_host,
                &repo_slug,
                &input.head_sha,
                input.conclusion,
                input.policy,
                "primary",
            )?;
            if (input.is_base_check && primary_row.policy == BrakePublicationPolicy::PullRequest)
                || (!input.is_base_check && primary_row.policy == BrakePublicationPolicy::BaseBranch)
            {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "refusing primary brake publication for '{}': is_base_check={} is inconsistent with persisted policy {:?}",
                        input.external_id, input.is_base_check, primary_row.policy
                    )),
                )));
            }

            struct PreflightedCompanion<'a> {
                owner: &'a str,
                repo: &'a str,
                slug: String,
                head_sha: &'a str,
                external_id: String,
                binding: ResolvedRepoBinding,
                policy: BrakePublicationPolicy,
                publisher: ExternalBrakePublisher<'a>,
            }

            let mut companions_to_publish: Vec<PreflightedCompanion<'_>> = Vec::new();
            let mut seen_companion_ids: std::collections::BTreeSet<String> =
                std::collections::BTreeSet::new();
            if !input.is_base_check {
                for comp in &input.verified_companions {
                    let comp_slug = format!("{}/{}", comp.owner, comp.repo);
                    if comp.head_sha.trim().is_empty() {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "refusing external companion brake publication for '{comp_slug}': verified companion head_sha is blank"
                            )),
                        )));
                    }
                    let comp_binding = self.resolve_repo_binding(
                        &input.project_id,
                        &comp.owner,
                        &comp.repo,
                        None,
                        None,
                        comp.git_host.as_deref(),
                    )?;
                    if comp_binding.role == RepoRole::PublicRelease {
                        continue;
                    }
                    let comp_policy = resolve_brake_publication_policy(
                        comp_binding.role,
                        false,
                        false,
                        false,
                    );
                    if comp_policy == BrakePublicationPolicy::LedgerOnly {
                        continue;
                    }
                    let comp_ext_id = companion_brake_external_id(
                        &input.project_id,
                        &input.workitem_id,
                        comp_binding.git_host.as_str(),
                        &comp.owner,
                        &comp.repo,
                        &input.run_id.to_string(),
                    );
                    if !seen_companion_ids.insert(comp_ext_id.clone()) {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "refusing external companion brake publication for '{comp_slug}': duplicate companion external_id '{comp_ext_id}'"
                            )),
                        )));
                    }
                    let comp_row = {
                        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                        guard
                            .get_brake_publication(&comp_ext_id)
                            .map_err(|e| ledger_activity_err("get_brake_publication", e))?
                    }
                    .ok_or_else(|| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                            "refusing external companion brake publication for '{comp_slug}' ('{comp_ext_id}'): durable brake_publications intent row is missing in runs-ledger.db"
                        ))))
                    })?;
                    validate_persisted_brake_intent(
                        &comp_row,
                        &input.project_id,
                        &input.workitem_id,
                        &input_run_id,
                        &comp_binding.git_host,
                        &comp_slug,
                        &comp.head_sha,
                        input.conclusion,
                        comp_policy,
                        &format!("companion '{comp_slug}'"),
                    )?;
                    if matches!(
                        comp_row.status,
                        BrakePublicationStatus::Published | BrakePublicationStatus::NotRequired
                    ) {
                        continue;
                    }
                    let comp_publisher =
                        self.validate_external_publisher_for_host(&comp_binding, &comp_slug)?;
                    companions_to_publish.push(PreflightedCompanion {
                        owner: &comp.owner,
                        repo: &comp.repo,
                        slug: comp_slug,
                        head_sha: &comp.head_sha,
                        external_id: comp_ext_id,
                        binding: comp_binding,
                        policy: comp_policy,
                        publisher: comp_publisher,
                    });
                }
            }

            // Completeness check: ALWAYS verify EVERY durable non-primary required companion intent
            // persisted for `primary_row.run_id` is accounted for in `seen_companion_ids` BEFORE
            // dispatching ANY external publication call (independent of caller-supplied `is_base_check`).
            let durable_run_rows = {
                let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                guard
                    .list_brake_publications_for_run(&primary_row.run_id)
                    .map_err(|e| ledger_activity_err("list_brake_publications_for_run", e))?
            };
            for row in durable_run_rows {
                if row.external_id == input.external_id {
                    continue;
                }
                if row.policy == BrakePublicationPolicy::LedgerOnly
                    || row.status == BrakePublicationStatus::NotRequired
                {
                    continue;
                }
                if !seen_companion_ids.contains(&row.external_id) {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!(
                            "refusing external brake publication for run {}: durable companion intent '{}' ({}) is omitted from publish_brake input",
                            primary_row.run_id, row.external_id, row.repository.repository
                        )),
                    )));
                }
            }

            if primary_row.status == BrakePublicationStatus::NotRequired
                || primary_row.policy == BrakePublicationPolicy::LedgerOnly
            {
                return Ok(PublishBrakeOutput {
                    run_id: input.run_id,
                    external_id: input.external_id,
                    status: BrakePublicationStatus::NotRequired,
                    receipt: primary_row.receipt,
                    check_run_id: None,
                    pinned_comment_id: None,
                });
            }

            let existing_primary_receipt = (primary_row.status == BrakePublicationStatus::Published)
                .then_some(primary_row.receipt)
                .flatten();

            let receipt = if let Some(existing) = existing_primary_receipt {
                existing
            } else {
                let repository =
                    self.build_repository_ref(&input.owner, &input.repo, &primary_binding.git_host);
                let pub_req = BrakePublicationRequest {
                    external_id: input.external_id.clone(),
                    repository,
                    head_sha: input.head_sha.clone(),
                    context_name: "tsf/check".into(),
                    conclusion: input.conclusion,
                    summary_title: input.title.clone(),
                    summary_markdown: input.summary.clone(),
                    details_text: details_text.clone(),
                    policy: input.policy,
                };

                let publish_result: Result<PublicationReceipt, (String, ActivityError)> =
                    match primary_publisher {
                        ExternalBrakePublisher::GitHost(host) => {
                            host.publish_brake(&pub_req).await.map_err(|err| {
                                let msg = err.to_string();
                                let act_err = git_host_error_to_activity_error("publish_brake", err);
                                (msg, act_err)
                            })
                        }
                        ExternalBrakePublisher::GitHubFallback(gh) => {
                            let req = CreateCheckRunRequest {
                                name: "tsf/check".into(),
                                head_sha: input.head_sha.clone(),
                                status: "completed".into(),
                                conclusion: Some(input.conclusion),
                                external_id: Some(input.external_id.clone()),
                                output_title: input.title.clone(),
                                output_summary: input.summary.clone(),
                                output_text: details_text.clone(),
                            };
                            gh.create_check_run(&input.owner, &input.repo, &req)
                                .await
                                .map(|created| PublicationReceipt {
                                    external_id: input.external_id.clone(),
                                    external_check_id: Some(created.id.to_string()),
                                    published_sha: input.head_sha.clone(),
                                    context_name: "tsf/check".into(),
                                    published_at_ms: now_ms,
                                })
                                .map_err(|err| {
                                    let msg = err.to_string();
                                    let act_err =
                                        github_error_to_activity_error("publish_brake", err);
                                    (msg, act_err)
                                })
                        }
                    };

                match publish_result {
                    Ok(receipt) => {
                        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                        guard
                            .record_brake_publication_attempt_result(
                                &input.external_id,
                                Ok(&receipt),
                                now_ms,
                                false,
                            )
                            .map_err(|err| {
                                ledger_activity_err(
                                    "record_brake_publication_attempt_result",
                                    err,
                                )
                            })?;
                        receipt
                    }
                    Err((err_msg, act_err)) => {
                        {
                            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                            let _ = guard.record_brake_publication_attempt_result(
                                &input.external_id,
                                Err(&err_msg),
                                now_ms,
                                false,
                            );
                        }
                        return Err(act_err);
                    }
                }
            };

            let check_run_id = receipt
                .external_check_id
                .as_deref()
                .and_then(|s| s.parse::<u64>().ok());

            // Publish `tsf/check` onto preflighted `companion_working` repos using their EXACT pinned
            // `verified_head_sha` and independent deterministic `external_id` reconciliation (`#129` P1 #7).
            for comp in companions_to_publish {
                let comp_repo_ref =
                    self.build_repository_ref(comp.owner, comp.repo, &comp.binding.git_host);
                let comp_pub_req = BrakePublicationRequest {
                    external_id: comp.external_id.clone(),
                    repository: comp_repo_ref,
                    head_sha: comp.head_sha.to_string(),
                    context_name: "tsf/check".into(),
                    conclusion: input.conclusion,
                    summary_title: input.title.clone(),
                    summary_markdown: input.summary.clone(),
                    details_text: details_text.clone(),
                    policy: comp.policy,
                };

                let comp_short_sha = &comp.head_sha[..comp.head_sha.len().min(12)];
                let comp_op_label =
                    format!("publish_brake(companion {}@{comp_short_sha})", comp.slug);
                let comp_result: Result<PublicationReceipt, (String, ActivityError)> =
                    match comp.publisher {
                        ExternalBrakePublisher::GitHost(host) => {
                            host.publish_brake(&comp_pub_req).await.map_err(|err| {
                                let msg = format!(
                                    "companion {}@{comp_short_sha} ({}): {err}",
                                    comp.slug, comp.external_id
                                );
                                let act_err =
                                    git_host_error_to_activity_error(&comp_op_label, err);
                                (msg, act_err)
                            })
                        }
                        ExternalBrakePublisher::GitHubFallback(gh) => {
                            let req = CreateCheckRunRequest {
                                name: "tsf/check".into(),
                                head_sha: comp.head_sha.to_string(),
                                status: "completed".into(),
                                conclusion: Some(input.conclusion),
                                external_id: Some(comp.external_id.clone()),
                                output_title: input.title.clone(),
                                output_summary: input.summary.clone(),
                                output_text: details_text.clone(),
                            };
                            gh.create_check_run(comp.owner, comp.repo, &req)
                                .await
                                .map(|created| PublicationReceipt {
                                    external_id: comp.external_id.clone(),
                                    external_check_id: Some(created.id.to_string()),
                                    published_sha: comp.head_sha.to_string(),
                                    context_name: "tsf/check".into(),
                                    published_at_ms: now_ms,
                                })
                                .map_err(|err| {
                                    let msg = format!(
                                        "companion {}@{comp_short_sha} ({}): {err}",
                                        comp.slug, comp.external_id
                                    );
                                    let act_err =
                                        github_error_to_activity_error(&comp_op_label, err);
                                    (msg, act_err)
                                })
                        }
                    };

                match comp_result {
                    Ok(comp_receipt) => {
                        let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                        guard
                            .record_brake_publication_attempt_result(
                                &comp.external_id,
                                Ok(&comp_receipt),
                                now_ms,
                                false,
                            )
                            .map_err(|err| {
                                ledger_activity_err(
                                    "record_brake_publication_attempt_result(companion)",
                                    err,
                                )
                            })?;
                    }
                    Err((err_msg, act_err)) => {
                        {
                            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                            let _ = guard.record_brake_publication_attempt_result(
                                &comp.external_id,
                                Err(&err_msg),
                                now_ms,
                                false,
                            );
                        }
                        return Err(act_err);
                    }
                }
            }

            let mut pinned_comment_id = None;
            let primary_is_github = primary_binding.git_host.as_str() == "github"
                && primary_binding
                    .adapter_kind
                    .is_none_or(|kind| kind == GitHostAdapterKind::Github);

            if primary_is_github
                && let Some(gh) = &self.github
                && let Some(target_num) = input.pr_number.or(input.issue_number)
            {
                if let Some(pinned_msg) = &input.pinned_status_message {
                    let cid = gh
                        .upsert_pinned_status_comment(
                            &input.owner,
                            &input.repo,
                            target_num,
                            &input.workitem_id,
                            pinned_msg,
                        )
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("upsert_pinned_status_comment", err)
                        })?;
                    pinned_comment_id = Some(cid);
                }
                if let Some(loud_msg) = &input.loud_escalation_message {
                    gh.create_escalation_comment(&input.owner, &input.repo, target_num, loud_msg)
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("create_escalation_comment", err)
                        })?;
                }
                if !input.add_labels.is_empty() {
                    gh.add_labels(&input.owner, &input.repo, target_num, &input.add_labels)
                        .await
                        .map_err(|err| github_error_to_activity_error("add_labels", err))?;
                }
            }

            Ok(PublishBrakeOutput {
                run_id: input.run_id,
                external_id: input.external_id,
                status: BrakePublicationStatus::Published,
                receipt: Some(receipt),
                check_run_id,
                pinned_comment_id,
            })
        })
    }

    fn record_brake_publication_exhausted<'a>(
        &'a self,
        input: RecordBrakePublicationExhaustedInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<RecordBrakePublicationExhaustedOutput, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let now_ms = current_unix_ms();
            let repo_slug = format!("{}/{}", input.owner, input.repo);
            let mut exhausted_companions: Vec<serde_json::Value> = Vec::new();
            let mut companion_descs: Vec<String> = Vec::new();
            let primary_already_published: bool;
            let summary: String;
            let inbox_already_recorded: bool;
            {
                let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                let existing_primary = guard
                    .get_brake_publication(&input.external_id)
                    .map_err(|err| ledger_retryable_activity_err("get_brake_publication", err))?;
                let primary_rec = match existing_primary {
                    Some(rec)
                        if matches!(
                            rec.status,
                            BrakePublicationStatus::Published
                                | BrakePublicationStatus::NotRequired
                                | BrakePublicationStatus::Exhausted
                        ) =>
                    {
                        Some(rec)
                    }
                    Some(_) => match guard.record_brake_publication_attempt_result(
                        &input.external_id,
                        Err(&input.error_message),
                        now_ms,
                        true,
                    ) {
                        Ok(rec) => Some(rec),
                        Err(tsf_adapters::ledger::LedgerError::BrakePublicationNotFound(_)) => None,
                        Err(err) => {
                            return Err(ledger_retryable_activity_err(
                                "record_brake_publication_attempt_result",
                                err,
                            ));
                        }
                    },
                    None => None,
                };
                primary_already_published = primary_rec
                    .as_ref()
                    .is_some_and(|r| r.status == BrakePublicationStatus::Published);

                // Mark any still-pending companion `brake_publications` rows for this run as
                // `Exhausted` too and capture exact companion repo/SHA/external_id details!
                // If a companion row is ALREADY `Exhausted` (e.g. redelivery after a failed Inbox
                // write), preserve its details in `companion_descs`/`exhausted_companions` WITHOUT
                // re-incrementing `attempt_count` (`#129` R4 P2 #1).
                let run_rows = guard
                    .list_brake_publications_for_run(&input.run_id.to_string())
                    .map_err(|err| {
                        ledger_retryable_activity_err("list_brake_publications_for_run", err)
                    })?;
                for row in run_rows {
                    if row.external_id == input.external_id
                        || row.policy == BrakePublicationPolicy::LedgerOnly
                        || matches!(
                            row.status,
                            BrakePublicationStatus::Published
                                | BrakePublicationStatus::NotRequired
                        )
                    {
                        continue;
                    }
                    let updated = if row.status == BrakePublicationStatus::Exhausted {
                        row
                    } else {
                        guard
                            .record_brake_publication_attempt_result(
                                &row.external_id,
                                Err(&input.error_message),
                                now_ms,
                                true,
                            )
                            .map_err(|err| {
                                ledger_retryable_activity_err(
                                    "record_brake_publication_attempt_result(companion_exhausted)",
                                    err,
                                )
                            })?
                    };
                    let short_sha = &updated.head_sha[..updated.head_sha.len().min(12)];
                    companion_descs.push(format!(
                        "{}@{short_sha} ({})",
                        updated.repository.repository, updated.external_id
                    ));
                    exhausted_companions.push(serde_json::json!({
                        "external_id": updated.external_id,
                        "repo": updated.repository.repository,
                        "head_sha": updated.head_sha,
                        "policy": updated.policy,
                        "status": updated.status,
                    }));
                }

                summary = if primary_already_published && !companion_descs.is_empty() {
                    format!(
                        "Companion brake publication retries exhausted for [{}] (primary {} on {repo_slug}@{} already published; local result {} preserved)",
                        companion_descs.join(", "),
                        input.external_id,
                        &input.head_sha[..input.head_sha.len().min(12)],
                        input.conclusion.as_str(),
                    )
                } else if !companion_descs.is_empty() {
                    format!(
                        "Brake publication retries exhausted for {} on {repo_slug}@{} and companions [{}] (local result {} preserved)",
                        input.external_id,
                        &input.head_sha[..input.head_sha.len().min(12)],
                        companion_descs.join(", "),
                        input.conclusion.as_str(),
                    )
                } else {
                    format!(
                        "Brake publication retries exhausted for {} on {repo_slug}@{} (local result {} preserved)",
                        input.external_id,
                        &input.head_sha[..input.head_sha.len().min(12)],
                        input.conclusion.as_str(),
                    )
                };

                let run_ulid_str = input.run_id.to_string();
                inbox_already_recorded = guard
                    .has_event_for_run_schema_matching_fields(
                        &run_ulid_str,
                        "ops-fault@1",
                        &[
                            ("kind", "brake_publication_exhausted"),
                            ("external_id", input.external_id.as_str()),
                        ],
                    )
                    .map_err(|err| {
                        ledger_retryable_activity_err(
                            "has_event_for_run_schema_matching_fields",
                            err,
                        )
                    })?;
                if !inbox_already_recorded {
                    let payload_json = serde_json::json!({
                        "fault_code": FaultCode::NetworkBlip.as_str(),
                        "kind": "brake_publication_exhausted",
                        "external_id": input.external_id,
                        "project_id": input.project_id,
                        "repo": repo_slug,
                        "head_sha": input.head_sha,
                        "policy": input.policy,
                        "conclusion": input.conclusion.as_str(),
                        "primary_published": primary_already_published,
                        "exhausted_companions": exhausted_companions,
                        "summary": summary,
                        "detail": input.error_message,
                    })
                    .to_string();
                    guard
                        .append_event(&EventInsert {
                            project_id: "_ops".into(),
                            channel_path: "ops/".into(),
                            thread_id: input.workitem_id.clone(),
                            workitem_id: Some(input.workitem_id.clone()),
                            run_ulid: Some(run_ulid_str),
                            block_schema: "ops-fault@1".into(),
                            actionable: true,
                            prompt_rev: None,
                            issue_body_sha256: None,
                            payload_json,
                            created_at_ms: now_ms,
                        })
                        .map_err(|err| {
                            ledger_retryable_activity_err(
                                "append_event(brake_publication_exhausted)",
                                err,
                            )
                        })?;
                }
            }

            if !inbox_already_recorded && let Some(sink) = &self.ops_sink {
                let companions_line = if companion_descs.is_empty() {
                    String::new()
                } else {
                    format!("\nexhausted_companions={}", companion_descs.join(", "))
                };
                let report = OpsFaultReport {
                    fault_code: FaultCode::NetworkBlip,
                    summary: summary.clone(),
                    detail: format!(
                        "external_id={} workitem={} repo={repo_slug} sha={} conclusion={}{companions_line}\nerror: {}",
                        input.external_id,
                        input.workitem_id,
                        input.head_sha,
                        input.conclusion.as_str(),
                        input.error_message,
                    ),
                    occurred_at_utc: current_utc_rfc3339(),
                };
                if let Err(err) = sink.report_ops_fault(report).await {
                    tracing::warn!(
                        error = %err,
                        external_id = %input.external_id,
                        "failed to deliver ops alert for exhausted brake publication"
                    );
                }
            }

            Ok(RecordBrakePublicationExhaustedOutput {
                run_id: input.run_id,
                external_id: input.external_id,
                status: BrakePublicationStatus::Exhausted,
                inbox_event_recorded: true,
            })
        })
    }
}

fn ledger_activity_err(op: &str, err: tsf_adapters::ledger::LedgerError) -> ActivityError {
    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
        "runs-ledger.db {op} failed: {err}"
    ))))
}

fn ledger_retryable_activity_err(
    op: &str,
    err: tsf_adapters::ledger::LedgerError,
) -> ActivityError {
    ActivityError::Application(Box::new(
        ApplicationFailure::builder(format!("runs-ledger.db {op} failed: {err}"))
            .type_name("LedgerWriteError".to_string())
            .build(),
    ))
}

fn preflight_failed_output(
    run_id: tsf_policy::id::RunId,
    failure: PreflightFailure,
    excerpt: String,
    started_at_ms: i64,
    finished_at_ms: i64,
) -> ExecuteCheckRunOutput {
    ExecuteCheckRunOutput {
        run_id,
        passed: false,
        check_config_sha: String::new(),
        flaky_reruns_allowed: 0,
        failing_step: Some("preflight".into()),
        exit_code: Some(1),
        raw_excerpt: excerpt,
        preflight_failure: Some(failure),
        runner_failure: None,
        disk_floor_refused: None,
        duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
        step_results: Vec::new(),
        archive_path: None,
        started_at_ms,
        finished_at_ms,
        adversarial_enabled: false,
        force_human_merge: false,
        policy_floor_relaxations: Vec::new(),
        forbidden_path_failure: None,
        climb_measurement: None,
        executed_tests: None,
        perf_guard_results: Vec::new(),
        perf_evidence: None,
        verified_companions: Vec::new(),
        check_group_name: None,
        failure_artifact_paths: Vec::new(),
    }
}

fn runner_failed_output(
    run_id: tsf_policy::id::RunId,
    failure: RunnerFailureKind,
    excerpt: String,
    started_at_ms: i64,
    finished_at_ms: i64,
) -> ExecuteCheckRunOutput {
    ExecuteCheckRunOutput {
        run_id,
        passed: false,
        check_config_sha: String::new(),
        flaky_reruns_allowed: 0,
        failing_step: None,
        exit_code: None,
        raw_excerpt: excerpt,
        preflight_failure: None,
        runner_failure: Some(failure),
        disk_floor_refused: None,
        duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
        step_results: Vec::new(),
        archive_path: None,
        started_at_ms,
        finished_at_ms,
        adversarial_enabled: false,
        force_human_merge: false,
        policy_floor_relaxations: Vec::new(),
        forbidden_path_failure: None,
        climb_measurement: None,
        executed_tests: None,
        perf_guard_results: Vec::new(),
        perf_evidence: None,
        verified_companions: Vec::new(),
        check_group_name: None,
        failure_artifact_paths: Vec::new(),
    }
}

struct CompanionCheckCheckout {
    owner: String,
    name: String,
    workspace_dir_name: String,
    head_sha: String,
    git_host: Option<String>,
    tar_bytes: Vec<u8>,
    repo_cfg: Option<RepoConfig>,
    modified_on_branch: bool,
    base_branch: String,
    base_sha: String,
}

struct SpecializedCheckSharedInputs {
    input: ExecuteCheckRunInput,
    repo_cfg: RepoConfig,
    active_lease: ActiveRunLease,
    tar_bytes: Vec<u8>,
    companion_checkouts: Vec<CompanionCheckCheckout>,
    base_perf_tar_bytes: Option<Vec<u8>>,
    base_perf_dir_name: String,
    primary_base_ref_sha: Option<String>,
    effective_checks: Vec<CheckStepConfig>,
    group_prep_commands: Vec<String>,
    applicable_perf_guards: Vec<PerfGuardConfig>,
    base_perf_guard_names: BTreeSet<String>,
    effective_perf_optimize: Option<PerfOptimizeConfig>,
    perf_changed_paths: Vec<String>,
    selected_climb: Option<ClimbConfig>,
    ctx_and_drain: Option<(ActivityContext, Arc<AtomicBool>)>,
}

/// Maximum in-memory log bytes retained in `full_log` during specialized Check execution
/// (companion checkouts, perf guards, climb measurements) so verbose commands never cause OOM
/// while preserving both the initial context head and the latest failing tail (R6 P2-4).
const MAX_SPECIALIZED_CHECK_LOG_BYTES: usize = 2 * 1024 * 1024;
const SPECIALIZED_CHECK_LOG_HEAD_BYTES: usize = 512 * 1024;

fn append_bounded_check_log(full_log: &mut String, chunk: &str) {
    full_log.push_str(chunk);
    if !full_log.ends_with('\n') {
        full_log.push('\n');
    }
    if full_log.len() > MAX_SPECIALIZED_CHECK_LOG_BYTES {
        let marker = "\n...[check log truncated]...\n";
        let head_budget = SPECIALIZED_CHECK_LOG_HEAD_BYTES
            .min(MAX_SPECIALIZED_CHECK_LOG_BYTES.saturating_sub(marker.len()));
        let tail_budget = MAX_SPECIALIZED_CHECK_LOG_BYTES
            .saturating_sub(head_budget)
            .saturating_sub(marker.len());
        let mut head_end = head_budget.min(full_log.len());
        while head_end > 0 && !full_log.is_char_boundary(head_end) {
            head_end -= 1;
        }
        let mut tail_start = full_log.len().saturating_sub(tail_budget);
        while tail_start < full_log.len() && !full_log.is_char_boundary(tail_start) {
            tail_start += 1;
        }
        let mut compacted = String::with_capacity(MAX_SPECIALIZED_CHECK_LOG_BYTES);
        compacted.push_str(&full_log[..head_end]);
        compacted.push_str(marker);
        if tail_start > head_end {
            compacted.push_str(&full_log[tail_start..]);
        }
        *full_log = compacted;
    }
}

fn is_captured_output_truncated(output: &str) -> bool {
    output.contains("...[truncated]")
        || output.contains("...[output truncated]")
        || output.contains("...[check log truncated]...")
}

#[derive(Default)]
struct SpecializedCheckRunState {
    full_log: String,
    step_results: Vec<CheckStepResult>,
    step_test_counts: Vec<(String, Option<u64>)>,
    truncated_test_steps: BTreeSet<String>,
    perf_guard_results: Vec<PerfGuardResult>,
    failing_step: Option<String>,
    failing_exit: Option<i32>,
    preflight_failure: Option<PreflightFailure>,
    runner_failure: Option<RunnerFailureKind>,
    cancelled_err: Option<ActivityError>,
    climb_measurement: Option<ClimbCheckMeasurement>,
}

/// Outcome of evaluating one `[[perf_guards]]` benchmark from raw baseline/candidate samples
/// and converting its policy verdict into the check runner's [`PerfGuardResult`] and
/// [`CheckStepResult`].
#[derive(Debug, Clone)]
pub struct PerfGuardCheckOutcome {
    pub result: PerfGuardResult,
    pub step_result: CheckStepResult,
    pub warn_triggered: bool,
    pub blocking_failed: bool,
}

/// Evaluate raw baseline and candidate benchmark samples against `guard` via
/// [`evaluate_perf_guard_samples`] and [`is_guard_optimize_recommended`], converting the
/// policy verdict into the check runner's [`PerfGuardResult`] and [`CheckStepResult`].
pub fn evaluate_perf_guard_to_check_outcome(
    guard: &PerfGuardConfig,
    baseline_samples: &[f64],
    candidate_samples: &[f64],
    unit: &str,
    optimize_cfg: Option<&PerfOptimizeConfig>,
    changed_paths: &[String],
    duration_ms: u64,
) -> Result<PerfGuardCheckOutcome, String> {
    let (eval, base_agg, head_agg) =
        evaluate_perf_guard_samples(guard, baseline_samples, candidate_samples, unit)?;
    let optimize_eligible =
        is_guard_optimize_recommended(guard, &eval, optimize_cfg, changed_paths);
    let blocking_failed = eval.verdict.is_blocking_failure();
    let result = PerfGuardResult {
        name: guard.name.clone(),
        direction: eval.direction,
        mode: eval.mode,
        baseline_median: eval.baseline_median,
        candidate_median: eval.candidate_median,
        delta: eval.delta,
        rel_delta: eval.rel_delta,
        tolerance: eval.tolerance,
        unit: eval.unit,
        verdict: eval.verdict,
        paired: eval.paired,
        baseline_samples: base_agg.measured_samples,
        candidate_samples: head_agg.measured_samples,
        optimize_eligible,
    };
    let step_result = CheckStepResult {
        name: format!("perf-guard:{}", guard.name),
        passed: !blocking_failed,
        exit_code: Some(if blocking_failed { 1 } else { 0 }),
        duration_ms,
    };
    Ok(PerfGuardCheckOutcome {
        result,
        step_result,
        warn_triggered: eval.warn_triggered,
        blocking_failed,
    })
}

/// Aggregate check run pass/fail outcome from `step_results`, `perf_guard_results`, and
/// preflight/runner fault flags: a check run passes iff there is no preflight/runner failure,
/// no explicit failing step, every recorded [`CheckStepResult`] passed, and no
/// [`PerfGuardResult`] recorded a blocking regression.
pub fn aggregate_check_run_outcome(
    preflight_failure: Option<&PreflightFailure>,
    runner_failure: Option<RunnerFailureKind>,
    step_results: &[CheckStepResult],
    perf_guard_results: &[PerfGuardResult],
    explicit_failing_step: Option<&str>,
    explicit_failing_exit: Option<i32>,
) -> (bool, Option<String>, Option<i32>) {
    let first_failed_step = step_results.iter().find(|s| !s.passed);
    let first_blocking_perf = perf_guard_results
        .iter()
        .find(|r| r.verdict.is_blocking_failure());
    let failing_step = explicit_failing_step
        .map(str::to_string)
        .or_else(|| first_failed_step.map(|s| s.name.clone()))
        .or_else(|| first_blocking_perf.map(|r| format!("perf-guard:{}", r.name)));
    let failing_exit = explicit_failing_exit
        .or_else(|| first_failed_step.and_then(|s| s.exit_code))
        .or_else(|| first_blocking_perf.map(|_| 1));
    let passed =
        preflight_failure.is_none() && runner_failure.is_none() && failing_step.is_none();
    (passed, failing_step, failing_exit)
}

/// Build the shell command that stages `refs/heads/<base_branch>` and
/// `refs/remotes/origin/<base_branch>` at `base_sha` inside a clean-room `Check` checkout so
/// `VerificationContract` / `[[checks]]` commands comparing against `<base_branch>` or
/// `origin/<base_branch>` (e.g. `git diff --quiet origin/main -- <path>`) resolve cleanly (`#71`).
pub fn build_stage_base_refs_script(base_branch: &str, base_sha: &str) -> Option<String> {
    let branch = base_branch.trim().trim_start_matches("refs/heads/");
    let sha = base_sha.trim();
    if branch.is_empty() || sha.is_empty() {
        return None;
    }
    let head_ref = format!("refs/heads/{branch}");
    let origin_ref = format!("refs/remotes/origin/{branch}");
    let q_sha = shell_single_quote(sha);
    let q_head = shell_single_quote(&head_ref);
    let q_origin = shell_single_quote(&origin_ref);
    Some(format!(
        "base_commit=\"$(git -c safe.directory='*' rev-parse --verify --quiet {q_sha}^{{commit}} 2>/dev/null || true)\"; \
         if [ -n \"$base_commit\" ]; then \
             git -c safe.directory='*' update-ref {q_head} \"$base_commit\" && \
             git -c safe.directory='*' update-ref {q_origin} \"$base_commit\"; \
         fi"
    ))
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn truncate_tail(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut start = s.len() - max_bytes;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    s[start..].to_string()
}

fn truncate_head_preserving_summary(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Maximum number of Unicode scalar characters included in a `tsf:self-heal` repair ticket's
/// fenced failing-step diagnostic excerpt (Fix D).
const SELF_HEAL_EXCERPT_MAX_CHARS: usize = 3_000;

/// Clean and bound a failing check step's raw stderr/stdout diagnostic excerpt for embedding
/// inside a Markdown ```` ```text ... ``` ```` code fence in a `tsf:self-heal` repair ticket.
///
/// Preserves both the leading summary header (e.g. `prepend_greppable_error_summary`) and the
/// trailing stderr lines when truncation is required, and neutralizes embedded triple backticks
/// so the code fence cannot be broken prematurely.
fn bound_self_heal_diagnostic_excerpt(raw: &str, max_chars: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || max_chars == 0 {
        return None;
    }
    // Neutralize embedded triple backticks so the outer ```text fence stays intact.
    let sanitized = trimmed.replace("```", "` ` `");
    let total_chars = sanitized.chars().count();
    if total_chars <= max_chars {
        return Some(sanitized);
    }

    // Reserve room for the truncation marker and split the remaining budget evenly between head
    // (greppable failure summary / command banner) and tail (most recent stderr lines).
    let marker_probe = format!("\n... [truncated {total_chars} chars] ...\n");
    let marker_reserve = marker_probe.chars().count();
    if max_chars <= marker_reserve + 2 {
        return Some(sanitized.chars().take(max_chars).collect());
    }

    let content_budget = max_chars - marker_reserve;
    let head_budget = content_budget / 2;
    let tail_budget = content_budget - head_budget;
    let omitted = total_chars.saturating_sub(head_budget + tail_budget);
    let marker = format!("\n... [truncated {omitted} chars] ...\n");

    let head: String = sanitized.chars().take(head_budget).collect();
    let tail: String = sanitized
        .chars()
        .skip(total_chars.saturating_sub(tail_budget))
        .collect();
    let combined = format!("{head}{marker}{tail}");
    debug_assert!(combined.chars().count() <= max_chars);
    Some(combined)
}

/// Extract a non-generic failing step name from persisted `RunsLedger` event rows
/// (`check-failure@1` / `flake-sighting@1`).
fn extract_failing_step_from_events(events: &[tsf_adapters::ledger::EventRow]) -> Option<String> {
    for evt in events.iter().rev() {
        let Ok(payload) = serde_json::from_str::<serde_json::Value>(&evt.payload_json) else {
            continue;
        };
        if let Some(step) = payload
            .get("failing_step")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(step.to_string());
        }
        if let Some(step) = payload
            .get("step_name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "tsf/check")
        {
            return Some(step.to_string());
        }
    }
    None
}

/// Resolve the primary failing step name and formatted failing step label list for an automatic
/// `tsf:self-heal` repair ticket, preferring explicit step metadata and falling back to
/// `step_results` and `RunsLedger` events.
fn resolve_self_heal_failing_steps(
    action_failing_step: Option<&str>,
    input: &PublishCheckEffectsInput,
    input_matches_cluster: bool,
    ledger_failing_step: Option<&str>,
) -> (Option<String>, Vec<String>) {
    let mut step_labels = Vec::new();
    let mut seen_names = BTreeSet::new();
    let mut first_failed_step_result: Option<String> = None;

    if input_matches_cluster {
        for step in &input.step_results {
            if step.passed {
                continue;
            }
            let name = step.name.trim();
            if name.is_empty() {
                continue;
            }
            if first_failed_step_result.is_none() {
                first_failed_step_result = Some(name.to_string());
            }
            if seen_names.insert(name.to_string()) {
                let label = match step.exit_code {
                    Some(code) => format!("`{name}` (exit {code})"),
                    None => format!("`{name}`"),
                };
                step_labels.push(label);
            }
        }
    }

    let primary_step = action_failing_step
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            if input_matches_cluster {
                input
                    .failing_step
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or(first_failed_step_result)
            } else {
                None
            }
        })
        .or_else(|| {
            ledger_failing_step
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });

    if let Some(ref primary) = primary_step
        && seen_names.insert(primary.clone())
    {
        step_labels.insert(0, format!("`{primary}`"));
    }

    (primary_step, step_labels)
}

/// Render a `tsf:self-heal` repair issue `(title, body)` enriched with the exact failing step
/// name(s) and a bounded fenced ```` ```text ... ``` ```` diagnostic excerpt when available
/// (Fix D). Gracefully omits the excerpt section when `raw_excerpt` is absent or blank.
fn render_self_heal_repair_issue_with_diagnostics(
    base_input: &tsf_policy::self_healing::SelfHealRepairIssueInput<'_>,
    failing_step_labels: &[String],
    raw_excerpt: Option<&str>,
) -> (String, String) {
    let (title, mut body) = tsf_policy::self_healing::render_self_heal_repair_issue(base_input);
    let Some(bounded_excerpt) =
        raw_excerpt.and_then(|raw| bound_self_heal_diagnostic_excerpt(raw, SELF_HEAL_EXCERPT_MAX_CHARS))
    else {
        return (title, body);
    };

    let steps_line = if !failing_step_labels.is_empty() {
        failing_step_labels.join(", ")
    } else {
        let fallback = base_input
            .failing_step
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ci");
        format!("`{fallback}`")
    };

    let excerpt_section = format!(
        "\n### Failing Step Output Excerpt\n\
         Failing step(s): {steps_line}\n\n\
         ```text\n\
         {bounded_excerpt}\n\
         ```\n"
    );

    if let Some(idx) = body.find("\n### Quarantined / Affected WorkItems") {
        body.insert_str(idx, &excerpt_section);
    } else if let Some(idx) = body.find("<!-- tsf-verification-contract:") {
        body.insert_str(idx, &format!("{excerpt_section}\n"));
    } else {
        body.push_str(&excerpt_section);
    }

    (title, body)
}

pub fn list_mirror_changed_paths(
    mirror_dir: &Path,
    base_sha: &str,
    head_sha: &str,
) -> Result<Vec<String>, String> {
    if !mirror_dir.exists() {
        return Err(format!(
            "bare mirror path '{}' does not exist",
            mirror_dir.display()
        ));
    }
    let base = base_sha.trim();
    let head = head_sha.trim();
    if base.is_empty() || head.is_empty() {
        return Err("base_sha and head_sha must be non-empty".into());
    }
    if base.starts_with('-') || head.starts_with('-') {
        return Err("base_sha and head_sha must not start with '-'".into());
    }
    let range = format!("{base}...{head}");
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_dir)
        .args(["diff", "--no-renames", "--name-only", "-z", &range, "--"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| format!("failed to execute git diff for {range}: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!(
            "git diff --no-renames --name-only -z {range} failed (exit {:?}): {stderr}",
            out.status.code()
        ));
    }
    Ok(out
        .stdout
        .split(|&b| b == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8_lossy(entry).into_owned())
        .collect())
}

enum PerfSampleRunOutcome {
    Measured(ParsedPerfMetric),
    Failed { exit_code: Option<i32>, oom: bool },
}

fn reconcile_perf_unit(existing: &mut Option<String>, observed: &str) -> Result<(), String> {
    let obs = observed.trim();
    if obs.is_empty() {
        return Ok(());
    }
    match existing {
        Some(prev) if prev != obs => Err(format!(
            "inconsistent perf guard metric unit across samples: expected '{prev}', got '{obs}'"
        )),
        Some(_) => Ok(()),
        None => {
            *existing = Some(obs.to_string());
            Ok(())
        }
    }
}

fn collect_base_harness_files(
    mirrors: &BareMirrorStore,
    git_host: &GitHostId,
    owner: &str,
    repo: &str,
    base_sha: &str,
    guards: &[PerfGuardConfig],
) -> BTreeMap<String, Vec<u8>> {
    let mut globs: Vec<&str> = Vec::new();
    for guard in guards {
        for g in &guard.harness_globs {
            let trimmed = g.trim();
            if !trimmed.is_empty() {
                globs.push(trimmed);
            }
        }
    }
    if globs.is_empty() {
        return BTreeMap::new();
    }
    let Ok(paths) = mirrors.list_tree_paths_for_host(git_host, owner, repo, base_sha, "") else {
        return BTreeMap::new();
    };
    let mut files = BTreeMap::new();
    for path in paths {
        let norm = path.trim().trim_start_matches("./");
        if globs.iter().any(|g| glob_match(g, norm))
            && let Ok(Some(bytes)) = mirrors.read_blob_for_host(git_host, owner, repo, base_sha, norm)
        {
            files.insert(norm.to_string(), bytes);
        }
    }
    files
}

/// Prefix a repository-relative `artifacts_on_failure` glob with `{repo_dir}/` unconditionally
/// (Round-15 Spec P1-8).
///
/// The runner extracts the repo checkout into `/workspace/{repo_dir}/`, so a repo named `web`
/// containing `web/results.xml` lives at `/workspace/web/web/results.xml` — we MUST NEVER skip
/// the `{repo_dir}/` prefix when the glob happens to start with `{repo_dir}/`!
pub fn prefix_repo_relative_artifact_glob(repo_dir: &str, glob: &str) -> String {
    let repo_prefix = format!("{}/", repo_dir.trim_end_matches('/'));
    let rel = glob.trim().trim_start_matches("./").trim_start_matches('/');
    format!("{repo_prefix}{rel}")
}

/// Derive `(verified_tsf_toml_sha256, covered_check_groups)` STRICTLY from actually executed,
/// passing Check group steps AND effective configuration parity without base-anchored policy-floor
/// substitution (Round 12 P1-1).
///
/// Fails closed (`None`) whenever:
/// - `input.conclusion != Success` or `is_base_comparison == true` or `check_config_sha` is empty,
/// - `input.step_results` is empty or contains any non-passing step,
/// - head `.tsf.toml` cannot be read from the repo's bare mirror or its SHA-256 != `check_config_sha`,
/// - for PR runs (`!input.is_base_check`): `base_sha` is absent/unreadable OR
///   `evaluate_base_anchored_repo_config(Some(&base_cfg), &head_cfg, HumanMerge)` detects ANY
///   policy-floor relaxation or effective Check-group command/requirement divergence from `head_cfg`
///   (e.g. `human_merge` kept an older base command when the PR edited a check step!), OR
/// - zero Check groups in `head_cfg.effective_check_groups()` had EVERY declared check step
///   actually execute and pass in `input.step_results`.
pub fn derive_verified_brake_coverage(
    state_dir: &Path,
    input: &PublishCheckEffectsInput,
    is_base_comparison: bool,
) -> Option<(String, Vec<String>)> {
    if is_base_comparison || input.conclusion != CheckRunConclusion::Success {
        return None;
    }
    let cfg_sha = input.check_config_sha.trim();
    if cfg_sha.is_empty()
        || input.step_results.is_empty()
        || input.step_results.iter().any(|s| !s.passed)
    {
        return None;
    }

    let mirrors = BareMirrorStore::in_state_dir(state_dir);
    let mirror_path = mirrors.repo_mirror_path(&input.owner, &input.repo).ok()?;
    if !mirror_path.exists() {
        return None;
    }

    // Round 13 P1-1: Use `mirrors.read_blob_at_verified_commit` for BOTH head and base
    // `.tsf.toml` reads so missing/unreadable commits fail closed (`None`) while honoring
    // host-owned `<repo_configs_dir>/repos/<git_host>/<owner>/<repo>/tsf.toml` overrides!
    let head_bytes = mirrors
        .read_blob_at_verified_commit(&input.owner, &input.repo, &input.head_sha, ".tsf.toml")
        .ok()??;
    if !tsf_adapters::crypto::sha256_hex(&head_bytes).eq_ignore_ascii_case(cfg_sha) {
        return None;
    }
    let head_str = std::str::from_utf8(&head_bytes).ok()?;
    let head_cfg = RepoConfig::from_toml_str(head_str).ok()?;
    let head_groups = head_cfg.effective_check_groups();
    if head_groups.is_empty() {
        return None;
    }

    // For PR runs (`!is_base_check`), prove that base-anchored policy floor did NOT substitute or
    // preserve older base commands/requirements under `human_merge`!
    if !input.is_base_check {
        let base_sha = input
            .base_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let base_bytes_opt = mirrors
            .read_blob_at_verified_commit(&input.owner, &input.repo, base_sha, ".tsf.toml")
            .ok()?;
        if let Some(base_bytes) = base_bytes_opt {
            let base_str = std::str::from_utf8(&base_bytes).ok()?;
            let base_cfg = RepoConfig::from_toml_str(base_str).ok()?;
            let floor = evaluate_base_anchored_repo_config(
                Some(&base_cfg),
                &head_cfg,
                AutonomyMode::HumanMerge,
            );
            if !floor.relaxations.is_empty() {
                return None;
            }
            // Independently verify every effective group's commands, prep commands, and
            // requirements match `head_cfg` 1-to-1 (never crediting substituted config!).
            if floor.effective_check_groups.len() != head_groups.len() {
                return None;
            }
            for head_grp in &head_groups {
                let eff_grp = floor
                    .effective_check_groups
                    .iter()
                    .find(|g| g.name == head_grp.name)?;
                if eff_grp.effective_requirements(&head_cfg.runner)
                    != head_grp.effective_requirements(&head_cfg.runner)
                    || eff_grp.prep_commands != head_grp.prep_commands
                    || eff_grp.checks.len() != head_grp.checks.len()
                {
                    return None;
                }
                for (eff_step, head_step) in eff_grp.checks.iter().zip(head_grp.checks.iter()) {
                    if eff_step.name != head_step.name
                        || eff_step.cmd != head_step.cmd
                        || eff_step.tier != head_step.tier
                    {
                        return None;
                    }
                }
            }
        }
    }

    // Round 13 P1-2 + Round 14 P1-1: Match ONLY the exact untrimmed canonical step-name
    // representation emitted by the workflow (single-group: exact `chk.name`; multi-group: exact
    // `format!("{}/{}", group.name, chk.name)` from `aggregate_check_group_outcomes`).
    // Pre-scan EVERY declared `(group, check)` across `head_groups` BEFORE assigning any coverage
    // and refuse to credit ANY group involved in a canonical-name collision (e.g. group `ci`
    // declaring `test/unit` colliding with group `ci/test` declaring `unit` on `ci/test/unit`)!
    let single_group = head_groups.len() == 1;
    let mut canonical_claim_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut group_canonical_names: Vec<(&str, Vec<String>)> = Vec::with_capacity(head_groups.len());
    for group in &head_groups {
        let mut names = Vec::with_capacity(group.checks.len());
        for chk in &group.checks {
            let canonical_name = if single_group {
                chk.name.clone()
            } else {
                format!("{}/{}", group.name, chk.name)
            };
            *canonical_claim_counts
                .entry(canonical_name.clone())
                .or_insert(0) += 1;
            names.push(canonical_name);
        }
        group_canonical_names.push((group.name.as_str(), names));
    }
    let ambiguous_canonical_names: BTreeSet<String> = canonical_claim_counts
        .into_iter()
        .filter_map(|(name, count)| (count > 1).then_some(name))
        .collect();

    let mut passing_counts: BTreeMap<String, usize> = BTreeMap::new();
    for step in &input.step_results {
        if step.passed {
            *passing_counts.entry(step.name.clone()).or_insert(0) += 1;
        }
    }
    let mut covered_groups: BTreeSet<String> = BTreeSet::new();
    for (group_name, canonical_names) in group_canonical_names {
        if canonical_names.is_empty() {
            continue;
        }
        if canonical_names
            .iter()
            .any(|name| ambiguous_canonical_names.contains(name))
        {
            continue;
        }
        let all_distinct_steps_passed = canonical_names
            .iter()
            .all(|name| passing_counts.get(name).copied().unwrap_or(0) >= 1);
        if all_distinct_steps_passed {
            for name in canonical_names {
                if let Some(rem) = passing_counts.get_mut(&name) {
                    *rem = rem.saturating_sub(1);
                }
            }
            covered_groups.insert(group_name.to_string());
        }
    }

    if covered_groups.is_empty() {
        return None;
    }
    Some((
        cfg_sha.to_ascii_lowercase(),
        covered_groups.into_iter().collect(),
    ))
}

#[cfg(test)]
mod artifact_glob_prefix_tests {
    use super::{
        CheckEffectsPublisher, LiveCheckEffectsPublisher, derive_verified_brake_coverage,
        prefix_repo_relative_artifact_glob,
    };
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use tsf_adapters::crypto::sha256_hex;
    use tsf_adapters::git_mirror::BareMirrorStore;
    use tsf_adapters::ledger::RunsLedger;
    use tsf_policy::config::{RepoRole, RunnerPool};
    use tsf_policy::fault::CheckRunConclusion;
    use tsf_policy::id::RunId;
    use tsf_policy::trigger::PublicationReceipt;
    use tsf_workflows::activities::{
        CheckStepResult, CiHealthKind, PersistBrakeOutcomeInput, PublishCheckEffectsInput,
    };

    #[test]
    fn round15_p1_8_prefix_never_skips_repo_dir_when_glob_starts_with_repo_name() {
        assert_eq!(
            prefix_repo_relative_artifact_glob("web", "web/results.xml"),
            "web/web/results.xml"
        );
        assert_eq!(
            prefix_repo_relative_artifact_glob("web", "./web/test-results/**"),
            "web/web/test-results/**"
        );
        assert_eq!(
            prefix_repo_relative_artifact_glob("shelfarr", "web/test-results/**"),
            "shelfarr/web/test-results/**"
        );
    }

    fn git_ok(dir: &std::path::Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[tokio::test]
    async fn round12_p1_1_pr_coverage_rejects_base_floor_downgrade_and_credits_only_executed_groups() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();

        // Build a real git bare mirror under `<state_dir>/mirrors/...` with 3 commits:
        // - base_sha: 2 Check groups (`rust-and-web` with `cargo test --old`, `playwright-e2e` with `npm test`)
        // - head_altered_sha: edits `rust-and-web` check command to `cargo test --new` (triggering `human_merge` policy floor!)
        // - head_clean_sha: identical commands + adds 3rd group `container-verify` (ZERO policy floor relaxation!)
        let work = tmp.path().join("work");
        std::fs::create_dir_all(&work).unwrap();
        git_ok(&work, &["init", "-b", "main"]);
        git_ok(&work, &["config", "user.name", "Test"]);
        git_ok(&work, &["config", "user.email", "test@example.com"]);
        git_ok(&work, &["config", "commit.gpgsign", "false"]);

        let base_toml = r#"version = 2
[runner]
os = "linux"
arch = "arm64"
resources = "standard"
timeout_minutes = 15

[[check_groups]]
name = "rust-and-web"
[[check_groups.checks]]
name = "rust-tests"
tier = "hermetic"
cmd = "cargo test --old"

[[check_groups]]
name = "playwright-e2e"
[[check_groups.checks]]
name = "e2e"
tier = "host"
cmd = "npm test"
"#;
        assert!(
            tsf_policy::config::RepoConfig::from_toml_str(base_toml).is_ok(),
            "base_toml must parse cleanly"
        );
        std::fs::write(work.join(".tsf.toml"), base_toml).unwrap();
        git_ok(&work, &["add", ".tsf.toml"]);
        git_ok(&work, &["commit", "-m", "base"]);
        let base_sha = git_ok(&work, &["rev-parse", "HEAD"]);

        // Branch A: PR edits existing check command -> `human_merge` policy floor preserves `--old`!
        git_ok(&work, &["checkout", "-b", "pr-altered"]);
        let altered_toml = base_toml.replace("cargo test --old", "cargo test --new");
        let altered_sha_hash = sha256_hex(altered_toml.as_bytes());
        std::fs::write(work.join(".tsf.toml"), &altered_toml).unwrap();
        git_ok(&work, &["add", ".tsf.toml"]);
        git_ok(&work, &["commit", "-m", "alter cmd"]);
        let head_altered_sha = git_ok(&work, &["rev-parse", "HEAD"]);

        // Branch B: PR keeps existing commands untouched and adds `container-verify` (zero relaxation!)
        git_ok(&work, &["checkout", "main"]);
        git_ok(&work, &["checkout", "-b", "pr-clean"]);
        let clean_toml = format!(
            "{base_toml}\n[[check_groups]]\nname = \"container-verify\"\n[[check_groups.checks]]\nname = \"docker-verify\"\ntier = \"host\"\ncmd = \"docker build .\"\n"
        );
        let clean_sha_hash = sha256_hex(clean_toml.as_bytes());
        std::fs::write(work.join(".tsf.toml"), &clean_toml).unwrap();
        git_ok(&work, &["add", ".tsf.toml"]);
        git_ok(&work, &["commit", "-m", "add container group"]);
        let head_clean_sha = git_ok(&work, &["rev-parse", "HEAD"]);

        let mirrors = BareMirrorStore::in_state_dir(&state_dir);
        let mirror_path = mirrors.repo_mirror_path("mikeacjones", "shelfarr").unwrap();
        std::fs::create_dir_all(mirror_path.parent().unwrap()).unwrap();
        git_ok(
            tmp.path(),
            &[
                "clone",
                "--bare",
                work.to_str().unwrap(),
                mirror_path.to_str().unwrap(),
            ],
        );

        std::fs::write(
            state_dir.join("projects.toml"),
            r#"version = 1

[[projects]]
project_id = "shelfarr"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[projects.ci]
publish_base_checks = true

[[projects.repos]]
repository = "mikeacjones/shelfarr"
git_host = "github"
role = "primary"
"#,
        )
        .unwrap();
        let ledger = Arc::new(Mutex::new(
            RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
        ));
        let publisher = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
            .with_state_dir(state_dir.clone());

        let mk_input = |seq: u128, head_sha: &str, cfg_sha: &str, steps: Vec<CheckStepResult>| {
            PublishCheckEffectsInput {
                run_id: RunId::from_parts(1_766_000_010_000, seq),
                workitem_id: "wi-r12-p1-1".into(),
                project_id: "shelfarr".into(),
                owner: "mikeacjones".into(),
                repo: "shelfarr".into(),
                git_host: Some("github".into()),
                pr_number: Some(77),
                issue_number: None,
                head_sha: head_sha.into(),
                base_sha: Some(base_sha.clone()),
                epoch_id: 1,
                pool: RunnerPool::LinuxStandard,
                check_config_sha: cfg_sha.into(),
                is_base_check: false,
                publish_github_check: true,
                conclusion: CheckRunConclusion::Success,
                ci_health_kind: CiHealthKind::Pass,
                fault_code: None,
                failing_step: None,
                failure_sig_hash: None,
                title: "tsf/check passed".into(),
                summary: "ok".into(),
                excerpt: String::new(),
                duration_ms: 1000,
                started_at_ms: 1_766_000_010_000,
                finished_at_ms: 1_766_000_011_000,
                pinned_status_message: None,
                loud_escalation_message: None,
                add_labels: Vec::new(),
                trigger_global_ops: false,
                step_results: steps,
                verified_companions: Vec::new(),
            }
        };

        // Case (a): `human_merge` policy floor substituted `--old` for `--new` -> MUST NOT credit!
        let altered_input = mk_input(
            1,
            &head_altered_sha,
            &altered_sha_hash,
            vec![
                CheckStepResult {
                    name: "rust-and-web/rust-tests".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 100,
                },
                CheckStepResult {
                    name: "playwright-e2e/e2e".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 100,
                },
            ],
        );
        assert!(
            derive_verified_brake_coverage(&state_dir, &altered_input, false).is_none(),
            "human_merge policy floor substitution MUST NOT credit head .tsf.toml SHA/groups"
        );
        let out_a = publisher
            .persist_brake_outcome(PersistBrakeOutcomeInput {
                effects: altered_input,
                is_base_comparison: false,
                repo_role: Some(RepoRole::Primary),
                publish_base_checks_override: Some(true),
            })
            .await
            .unwrap();
        {
            let guard = ledger.lock().unwrap();
            guard
                .record_brake_publication_attempt_result(
                    &out_a.external_id,
                    Ok(&PublicationReceipt {
                        external_id: out_a.external_id.clone(),
                        external_check_id: Some("gh-r12-a".into()),
                        published_sha: head_altered_sha.clone(),
                        context_name: "tsf/check".into(),
                        published_at_ms: 1_766_000_012_000,
                    }),
                    1_766_000_012_000,
                    false,
                )
                .unwrap();
            assert!(
                !guard
                    .has_fresh_published_pr_brake_success(
                        "shelfarr",
                        "mikeacjones/shelfarr",
                        1_766_000_000_000,
                        &altered_sha_hash,
                        &std::collections::BTreeSet::from(["rust-and-web".to_string()]),
                    )
                    .unwrap(),
                "persisted row for base-floor-substituted run MUST fail closed on PR parity"
            );
        }

        // Case (b): Clean `.tsf.toml`, but ONLY 2 of 3 groups actually executed in `step_results`
        // -> ONLY those 2 groups are credited; `container-verify` MUST NOT be credited!
        let partial_input = mk_input(
            2,
            &head_clean_sha,
            &clean_sha_hash,
            vec![
                CheckStepResult {
                    name: "rust-and-web/rust-tests".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 100,
                },
                CheckStepResult {
                    name: "playwright-e2e/e2e".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 100,
                },
            ],
        );
        let (sha_b, groups_b) =
            derive_verified_brake_coverage(&state_dir, &partial_input, false).unwrap();
        assert_eq!(sha_b, clean_sha_hash);
        assert_eq!(
            groups_b,
            vec!["playwright-e2e".to_string(), "rust-and-web".to_string()],
            "unexecuted container-verify MUST NOT be credited"
        );

        // Case (c): Clean `.tsf.toml` with ALL 3 groups actually executed & passing -> persisted
        // coverage credits all 3 groups and satisfies `has_fresh_published_pr_brake_success`!
        let full_input = mk_input(
            3,
            &head_clean_sha,
            &clean_sha_hash,
            vec![
                CheckStepResult {
                    name: "rust-and-web/rust-tests".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 100,
                },
                CheckStepResult {
                    name: "playwright-e2e/e2e".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 100,
                },
                CheckStepResult {
                    name: "container-verify/docker-verify".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 100,
                },
            ],
        );
        let out_c = publisher
            .persist_brake_outcome(PersistBrakeOutcomeInput {
                effects: full_input,
                is_base_comparison: false,
                repo_role: Some(RepoRole::Primary),
                publish_base_checks_override: Some(true),
            })
            .await
            .unwrap();
        {
            let guard = ledger.lock().unwrap();
            guard
                .record_brake_publication_attempt_result(
                    &out_c.external_id,
                    Ok(&PublicationReceipt {
                        external_id: out_c.external_id.clone(),
                        external_check_id: Some("gh-r12-c".into()),
                        published_sha: head_clean_sha,
                        context_name: "tsf/check".into(),
                        published_at_ms: 1_766_000_015_000,
                    }),
                    1_766_000_015_000,
                    false,
                )
                .unwrap();
            assert!(
                guard
                    .has_fresh_published_pr_brake_success(
                        "shelfarr",
                        "mikeacjones/shelfarr",
                        1_766_000_000_000,
                        &clean_sha_hash,
                        &std::collections::BTreeSet::from([
                            "rust-and-web".to_string(),
                            "playwright-e2e".to_string(),
                            "container-verify".to_string(),
                        ]),
                    )
                    .unwrap(),
                "full passing non-downgraded PR run MUST satisfy PR Brake parity for all 3 groups"
            );
        }

        // Case (d) — Round 13 P1-1: Missing base commit SHA in the bare mirror MUST fail closed
        // (`None` coverage), NEVER silently skipping policy-floor comparison!
        let mut missing_base_input = mk_input(
            4,
            &head_altered_sha,
            &altered_sha_hash,
            vec![
                CheckStepResult {
                    name: "rust-and-web/rust-tests".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 100,
                },
                CheckStepResult {
                    name: "playwright-e2e/e2e".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 100,
                },
            ],
        );
        missing_base_input.base_sha = Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into());
        assert!(
            derive_verified_brake_coverage(&state_dir, &missing_base_input, false).is_none(),
            "missing base_sha commit in bare mirror MUST fail closed instead of skipping policy-floor check"
        );

        // Case (e) — Round 13 P1-2: Single group `ci` declaring BOTH `test` and `ci/test` with
        // ONLY `ci/test` passing MUST NOT credit group `ci` through `persist_brake_outcome`!
        let single_grp_toml = r#"version = 2
[runner]
os = "linux"
arch = "arm64"
resources = "standard"
timeout_minutes = 15

[[check_groups]]
name = "ci"
[[check_groups.checks]]
name = "test"
tier = "hermetic"
cmd = "cargo test"
[[check_groups.checks]]
name = "ci/test"
tier = "hermetic"
cmd = "cargo test --doc"
"#;
        let single_grp_sha_hash = sha256_hex(single_grp_toml.as_bytes());
        git_ok(&work, &["checkout", "--orphan", "single-grp-branch"]);
        std::fs::write(work.join(".tsf.toml"), single_grp_toml).unwrap();
        git_ok(&work, &["add", ".tsf.toml"]);
        git_ok(&work, &["commit", "-m", "single group with test and ci/test"]);
        let single_grp_commit = git_ok(&work, &["rev-parse", "HEAD"]);
        // Refresh bare mirror so `single_grp_commit` is present.
        git_ok(
            &mirror_path,
            &["fetch", work.to_str().unwrap(), "single-grp-branch:refs/heads/single-grp-branch"],
        );

        let mut single_partial = mk_input(
            5,
            &single_grp_commit,
            &single_grp_sha_hash,
            vec![CheckStepResult {
                name: "ci/test".into(),
                passed: true,
                exit_code: Some(0),
                duration_ms: 50,
            }],
        );
        single_partial.base_sha = Some(single_grp_commit.clone());
        assert!(
            derive_verified_brake_coverage(&state_dir, &single_partial, false).is_none(),
            "single group declaring `test` and `ci/test` with only `ci/test` passing MUST NOT credit `ci`"
        );
        let out_e = publisher
            .persist_brake_outcome(PersistBrakeOutcomeInput {
                effects: single_partial,
                is_base_comparison: false,
                repo_role: Some(RepoRole::Primary),
                publish_base_checks_override: Some(true),
            })
            .await
            .unwrap();
        {
            let guard = ledger.lock().unwrap();
            guard
                .record_brake_publication_attempt_result(
                    &out_e.external_id,
                    Ok(&PublicationReceipt {
                        external_id: out_e.external_id.clone(),
                        external_check_id: Some("gh-r13-e".into()),
                        published_sha: single_grp_commit.clone(),
                        context_name: "tsf/check".into(),
                        published_at_ms: 1_766_000_016_000,
                    }),
                    1_766_000_016_000,
                    false,
                )
                .unwrap();
            assert!(
                !guard
                    .has_fresh_published_pr_brake_success(
                        "shelfarr",
                        "mikeacjones/shelfarr",
                        1_766_000_000_000,
                        &single_grp_sha_hash,
                        &std::collections::BTreeSet::from(["ci".to_string()]),
                    )
                    .unwrap(),
                "ambiguous single-group step result MUST fail closed on PR parity"
            );
        }

        // Providing BOTH distinct canonical steps (`test` AND `ci/test`) DOES credit `ci`!
        let mut single_complete = mk_input(
            6,
            &single_grp_commit,
            &single_grp_sha_hash,
            vec![
                CheckStepResult {
                    name: "test".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 50,
                },
                CheckStepResult {
                    name: "ci/test".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 50,
                },
            ],
        );
        single_complete.base_sha = Some(single_grp_commit);
        let (sha_f, groups_f) =
            derive_verified_brake_coverage(&state_dir, &single_complete, false).unwrap();
        assert_eq!(sha_f, single_grp_sha_hash);
        assert_eq!(groups_f, vec!["ci".to_string()]);

        // Case (f) — Round 14 P1-1 + Round 15 P1: Group `ci` declaring `test/unit` and group
        // `ci/test` declaring `unit` both produce canonical step name `ci/test/unit` -> canonical
        // collision MUST prevent crediting EITHER group (for both 1 and 2 `ci/test/unit` step
        // results), AND a third group `"ci "` running `smoke` MUST NOT satisfy excluded `"ci"` on
        // EITHER PR or BaseBranch parity (exact untrimmed group names everywhere!).
        let colliding_toml = r#"version = 2
[runner]
os = "linux"
arch = "arm64"
resources = "standard"
timeout_minutes = 15

[[check_groups]]
name = "ci"
[[check_groups.checks]]
name = "test/unit"
tier = "hermetic"
cmd = "cargo test --lib"

[[check_groups]]
name = "ci/test"
[[check_groups.checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test --tests"

[[check_groups]]
name = "ci "
[[check_groups.checks]]
name = "smoke"
tier = "hermetic"
cmd = "echo smoke"
"#;
        let colliding_sha_hash = sha256_hex(colliding_toml.as_bytes());
        git_ok(&work, &["checkout", "--orphan", "colliding-grp-branch"]);
        std::fs::write(work.join(".tsf.toml"), colliding_toml).unwrap();
        git_ok(&work, &["add", ".tsf.toml"]);
        git_ok(&work, &["commit", "-m", "colliding canonical step names"]);
        let colliding_commit = git_ok(&work, &["rev-parse", "HEAD"]);
        git_ok(
            &mirror_path,
            &[
                "fetch",
                work.to_str().unwrap(),
                "colliding-grp-branch:refs/heads/colliding-grp-branch",
            ],
        );

        let mut colliding_input = mk_input(
            7,
            &colliding_commit,
            &colliding_sha_hash,
            vec![CheckStepResult {
                name: "ci/test/unit".into(),
                passed: true,
                exit_code: Some(0),
                duration_ms: 50,
            }],
        );
        colliding_input.base_sha = Some(colliding_commit.clone());
        assert!(
            derive_verified_brake_coverage(&state_dir, &colliding_input, false).is_none(),
            "colliding canonical step name `ci/test/unit` across groups `ci` and `ci/test` MUST NOT credit either group"
        );
        let mut colliding_two = mk_input(
            8,
            &colliding_commit,
            &colliding_sha_hash,
            vec![
                CheckStepResult {
                    name: "ci/test/unit".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 50,
                },
                CheckStepResult {
                    name: "ci/test/unit".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 50,
                },
            ],
        );
        colliding_two.base_sha = Some(colliding_commit.clone());
        assert!(
            derive_verified_brake_coverage(&state_dir, &colliding_two, false).is_none(),
            "ambiguous canonical step names MUST remain uncredited even with two passing results"
        );

        // Third group `"ci "` running `smoke` alongside colliding `ci/test/unit` credits ONLY
        // `"ci "` (never `"ci"` or `"ci/test"`) and MUST NOT satisfy required `"ci"` on EITHER
        // PR or BaseBranch parity!
        let mut trailing_space_pr = mk_input(
            9,
            &colliding_commit,
            &colliding_sha_hash,
            vec![
                CheckStepResult {
                    name: "ci/test/unit".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 50,
                },
                CheckStepResult {
                    name: "ci /smoke".into(),
                    passed: true,
                    exit_code: Some(0),
                    duration_ms: 50,
                },
            ],
        );
        trailing_space_pr.base_sha = Some(colliding_commit.clone());
        let (sha_ts, groups_ts) =
            derive_verified_brake_coverage(&state_dir, &trailing_space_pr, false).unwrap();
        assert_eq!(sha_ts, colliding_sha_hash);
        assert_eq!(groups_ts, vec!["ci ".to_string()]);

        let mut trailing_space_base = trailing_space_pr.clone();
        trailing_space_base.run_id = RunId::from_parts(1_766_000_010_000, 10);
        trailing_space_base.is_base_check = true;
        trailing_space_base.pr_number = None;
        trailing_space_base.base_sha = None;

        let out_ts_pr = publisher
            .persist_brake_outcome(PersistBrakeOutcomeInput {
                effects: trailing_space_pr,
                is_base_comparison: false,
                repo_role: Some(RepoRole::Primary),
                publish_base_checks_override: Some(true),
            })
            .await
            .unwrap();
        let out_ts_base = publisher
            .persist_brake_outcome(PersistBrakeOutcomeInput {
                effects: trailing_space_base,
                is_base_comparison: false,
                repo_role: Some(RepoRole::Primary),
                publish_base_checks_override: Some(true),
            })
            .await
            .unwrap();
        {
            let guard = ledger.lock().unwrap();
            guard
                .record_brake_publication_attempt_result(
                    &out_ts_pr.external_id,
                    Ok(&PublicationReceipt {
                        external_id: out_ts_pr.external_id.clone(),
                        external_check_id: Some("gh-r15-pr".into()),
                        published_sha: colliding_commit.clone(),
                        context_name: "tsf/check".into(),
                        published_at_ms: 1_766_000_017_000,
                    }),
                    1_766_000_017_000,
                    false,
                )
                .unwrap();
            guard
                .record_brake_publication_attempt_result(
                    &out_ts_base.external_id,
                    Ok(&PublicationReceipt {
                        external_id: out_ts_base.external_id.clone(),
                        external_check_id: Some("gh-r15-base".into()),
                        published_sha: colliding_commit.clone(),
                        context_name: "tsf/check".into(),
                        published_at_ms: 1_766_000_017_500,
                    }),
                    1_766_000_017_500,
                    false,
                )
                .unwrap();

            // Neither PR parity NOR combined PR+BaseBranch parity may match `"ci "` against `"ci"`!
            let req_ci = std::collections::BTreeSet::from(["ci".to_string()]);
            assert!(
                !guard
                    .has_fresh_published_pr_brake_success(
                        "shelfarr",
                        "mikeacjones/shelfarr",
                        1_766_000_000_000,
                        &colliding_sha_hash,
                        &req_ci,
                    )
                    .unwrap(),
                "PR parity MUST NOT trim `\"ci \"` into excluded `\"ci\"`"
            );
            assert!(
                !tsf_adapters::ci_workflow_editor::has_verified_live_tsf_check_brake_parity(
                    &guard,
                    "shelfarr",
                    "mikeacjones/shelfarr",
                    1_766_000_000_000,
                    &colliding_commit,
                    &colliding_sha_hash,
                    &req_ci,
                )
                .unwrap(),
                "combined PR+BaseBranch parity MUST NOT trim `\"ci \"` into excluded `\"ci\"`"
            );
            // Also verify BaseBranch parity explicitly fails for `"ci"` even if PR had `"ci"`:
            guard
                .record_brake_publication_coverage(
                    &out_ts_pr.external_id,
                    Some(&colliding_sha_hash),
                    &["ci".to_string(), "ci ".to_string()],
                )
                .unwrap();
            assert!(
                !tsf_adapters::ci_workflow_editor::has_verified_live_tsf_check_brake_parity(
                    &guard,
                    "shelfarr",
                    "mikeacjones/shelfarr",
                    1_766_000_000_000,
                    &colliding_commit,
                    &colliding_sha_hash,
                    &req_ci,
                )
                .unwrap(),
                "BaseBranch parity MUST NOT trim `\"ci \"` into excluded `\"ci\"`"
            );
            // Exact untrimmed group `"ci "` DOES pass!
            let req_ci_space = std::collections::BTreeSet::from(["ci ".to_string()]);
            assert!(
                tsf_adapters::ci_workflow_editor::has_verified_live_tsf_check_brake_parity(
                    &guard,
                    "shelfarr",
                    "mikeacjones/shelfarr",
                    1_766_000_000_000,
                    &colliding_commit,
                    &colliding_sha_hash,
                    &req_ci_space,
                )
                .unwrap(),
                "exact untrimmed group `\"ci \"` MUST pass PR+BaseBranch parity"
            );
        }
    }

    #[tokio::test]
    async fn base_check_cache_invalidates_on_platform_fingerprint_drift_and_ttl_expiry() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().to_path_buf();
        let ledger_path = state_dir.join("runs-ledger.db");
        let ledger = Arc::new(Mutex::new(RunsLedger::open(&ledger_path).unwrap()));

        let write_host_toml = |image_digest: &str| {
            let toml = format!(
                r#"
version = 1
[temporal]
profile = "factory"
[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]
[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 1
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 1
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
[[capacity_groups]]
id = "studio-linux"
memory_mib = 49152
max_concurrent_runs = 6
[[runner_platforms]]
id = "studio-linux-base"
adapter = "docker"
image = "tsf-linux-runner@sha256:{image_digest}"
capacity_group = "studio-linux"
os = "linux"
arch = "arm64"
isolation = "container_egress_guarded"
capabilities = ["linux", "arm64", "zig"]
[signing]
committer_name = "Bot"
committer_email = "bot@example.com"
ssh_signing_keychain_account = "ssh"
codesign_cert_sha1 = ""
[github]
[observability]
ops_repo = "acme/ops"
desktop_notifications = false
"#
            );
            std::fs::write(state_dir.join("host.toml"), toml).unwrap();
        };

        use crate::check::{
            BASE_CHECK_CACHE_TTL_MS, compute_host_runner_platforms_fingerprint,
        };
        use tsf_adapters::ledger::BaseCheckCacheRow;
        use tsf_policy::triage::BaseCheckResult;
        use tsf_workflows::activities::LookupBaseCheckCacheInput;

        let digest_v1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let digest_v2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        write_host_toml(digest_v1);
        let fp_v1 = compute_host_runner_platforms_fingerprint(Some(&state_dir)).unwrap();
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;

        let pub_impl = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
            .with_state_dir(state_dir.clone());
        let lookup = LookupBaseCheckCacheInput {
            repo: "mikeacjones/temporal-sdk-zig".into(),
            base_sha: "166f79ec33ca".into(),
            check_config_sha: "cfg-1".into(),
        };

        // 1. Fresh row with matching platform fingerprint hits cache.
        ledger
            .lock()
            .unwrap()
            .put_base_check_cache(&BaseCheckCacheRow {
                repo: lookup.repo.clone(),
                base_sha: lookup.base_sha.clone(),
                check_config_sha: lookup.check_config_sha.clone(),
                passed: true,
                failing_step: None,
                failure_sig_hash: None,
                run_ulid: "01FRESH".into(),
                recorded_at_ms: now_ms,
                platform_fingerprint: Some(fp_v1.clone()),
            })
            .unwrap();
        assert_eq!(
            pub_impl
                .lookup_base_check_cache(lookup.clone())
                .await
                .unwrap(),
            Some(BaseCheckResult::Passed)
        );

        // 2. Rebuilding the runner image (host.toml digest v1 -> v2) invalidates cache.
        write_host_toml(digest_v2);
        assert_eq!(
            pub_impl
                .lookup_base_check_cache(lookup.clone())
                .await
                .unwrap(),
            None,
            "runner image digest change must invalidate stale base_check_cache entry"
        );

        // 3. Legacy row with `platform_fingerprint: None` is also invalidated when host.toml has platforms.
        write_host_toml(digest_v1);
        ledger
            .lock()
            .unwrap()
            .put_base_check_cache(&BaseCheckCacheRow {
                repo: lookup.repo.clone(),
                base_sha: lookup.base_sha.clone(),
                check_config_sha: lookup.check_config_sha.clone(),
                passed: true,
                failing_step: None,
                failure_sig_hash: None,
                run_ulid: "01LEGACY".into(),
                recorded_at_ms: now_ms,
                platform_fingerprint: None,
            })
            .unwrap();
        assert_eq!(
            pub_impl
                .lookup_base_check_cache(lookup.clone())
                .await
                .unwrap(),
            None,
            "legacy base_check_cache row without platform_fingerprint must be refreshed"
        );

        // 4. Matching fingerprint but older than 24h TTL expires cleanly.
        ledger
            .lock()
            .unwrap()
            .put_base_check_cache(&BaseCheckCacheRow {
                repo: lookup.repo.clone(),
                base_sha: lookup.base_sha.clone(),
                check_config_sha: lookup.check_config_sha.clone(),
                passed: true,
                failing_step: None,
                failure_sig_hash: None,
                run_ulid: "01EXPIRED".into(),
                recorded_at_ms: now_ms - BASE_CHECK_CACHE_TTL_MS - 60_000,
                platform_fingerprint: Some(fp_v1),
            })
            .unwrap();
        assert_eq!(
            pub_impl.lookup_base_check_cache(lookup).await.unwrap(),
            None,
            "base_check_cache entry older than 24h TTL must expire"
        );
    }

    #[test]
    fn persist_executed_test_count_cache_stores_full_and_stage1_and_skips_truncated() {
        use std::collections::BTreeSet;
        use crate::check::{RunnerCheckRunConfig, RunnerCheckRunExecutor};
        use tsf_adapters::ledger::RunsLedger;
        use tsf_adapters::runner::{DockerRunner, DockerRunnerConfig};
        use tsf_policy::adversarial::{select_stage1_checks, stage1_checks_hash};
        use tsf_policy::config::{CheckStepConfig, CheckTier};
        use tsf_policy::id::RunId;

        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().to_path_buf();
        let ledger = Arc::new(Mutex::new(
            RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
        ));
        let mut cfg = RunnerCheckRunConfig::new(
            state_dir.clone(),
            state_dir.join("cache"),
            DockerRunner::new(DockerRunnerConfig::default()),
        );
        cfg.ledger = Some(Arc::clone(&ledger));
        let exec = RunnerCheckRunExecutor::new(cfg);

        let checks = vec![
            CheckStepConfig {
                name: "unit-debug".into(),
                cmd: "zig build test".into(),
                tier: CheckTier::Hermetic,
            },
            CheckStepConfig {
                name: "unit-release".into(),
                cmd: "zig build test -Doptimize=ReleaseSafe".into(),
                tier: CheckTier::Hermetic,
            },
        ];
        let stage1_names = vec!["unit-debug".to_string()];
        let counts = vec![
            ("unit-debug".to_string(), Some(2108)),
            ("unit-release".to_string(), Some(2004)),
        ];
        let run_id: RunId = "01MAN4BZ3ET4BST4MPBADG0YAD".parse().unwrap();

        let total = exec.persist_executed_test_count_cache(
            "mikeacjones",
            "temporal-sdk-zig",
            "797967302caf",
            run_id,
            1_798_155_000_000,
            &checks,
            &stage1_names,
            &counts,
            &BTreeSet::new(),
        );
        assert_eq!(total, Some(4112));

        let full_hash = stage1_checks_hash(&checks);
        let s1_hash = stage1_checks_hash(&select_stage1_checks(&checks, &stage1_names));
        assert_eq!(
            ledger
                .lock()
                .unwrap()
                .get_executed_test_count("mikeacjones/temporal-sdk-zig", "797967302caf", &full_hash)
                .unwrap()
                .map(|r| r.executed_tests),
            Some(4112)
        );
        assert_eq!(
            ledger
                .lock()
                .unwrap()
                .get_executed_test_count("mikeacjones/temporal-sdk-zig", "797967302caf", &s1_hash)
                .unwrap()
                .map(|r| r.executed_tests),
            Some(2108)
        );

        // Truncated release step suppresses full count but still allows untruncated stage1 subset.
        let mut trunc = BTreeSet::new();
        trunc.insert("unit-release".to_string());
        let total_trunc = exec.persist_executed_test_count_cache(
            "mikeacjones",
            "temporal-sdk-zig",
            "aaaa1111bbbb",
            run_id,
            1_798_155_000_000,
            &checks,
            &stage1_names,
            &counts,
            &trunc,
        );
        assert_eq!(total_trunc, None);
        assert_eq!(
            ledger
                .lock()
                .unwrap()
                .get_executed_test_count("mikeacjones/temporal-sdk-zig", "aaaa1111bbbb", &full_hash)
                .unwrap(),
            None
        );
        assert_eq!(
            ledger
                .lock()
                .unwrap()
                .get_executed_test_count("mikeacjones/temporal-sdk-zig", "aaaa1111bbbb", &s1_hash)
                .unwrap()
                .map(|r| r.executed_tests),
            Some(2108)
        );
    }

    #[test]
    fn archive_and_record_check_run_persists_baseline_row_and_allows_downstream_enrichment() {
        use super::{
            AutonomyMode, ExecuteCheckRunInput, RunArchiveManifest, RunnerCheckRunConfig,
            RunnerCheckRunExecutor,
        };
        use tsf_adapters::ledger::RunsLedger;

        let tmp = tempfile::TempDir::new().unwrap();
        let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
        let mut cfg = RunnerCheckRunConfig::new(
            tmp.path().join("state"),
            tmp.path().join("cache"),
            tsf_adapters::runner::DockerRunner::new(Default::default()),
        );
        cfg.ledger = Some(Arc::clone(&ledger));
        let exec = RunnerCheckRunExecutor::new(cfg);

        let run_id = tsf_policy::id::RunId::from_parts(1_798_000_000_000, 99);
        let input = ExecuteCheckRunInput {
            run_id,
            workitem_id: Some("workitem/acme/demo/issue/99".into()),
            project_id: "demo".into(),
            owner: "acme".into(),
            repo: "demo".into(),
            git_host: None,
            head_sha: "head999".into(),
            base_sha: Some("base888".into()),
            pr_number: Some(99),
            is_base_check: false,
            pool: tsf_policy::config::RunnerPool::LinuxStandard,
            timeout_minutes: None,
            extra_refspecs: Vec::new(),
            checkout_target: None,
            verification_contract: None,
            autonomy_mode: AutonomyMode::HumanMerge,
            climb_name: None,
            check_group_name: None,
            resolved_plan: None,
        };
        let manifest = RunArchiveManifest {
            run_id: run_id.to_string(),
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            task: "check".into(),
            head_sha: Some("head999".into()),
            base_sha: Some("base888".into()),
            passed: false,
            fault_code: None,
            duration_ms: 12_345,
            started_at_ms: 1_798_000_000_000,
            finished_at_ms: 1_798_000_012_345,
        };

        let archive_path = exec
            .archive_and_record_check_run(&input, b"FAIL: test_foo\n", &manifest, Some("FAIL: test_foo"))
            .expect("archive path written");
        assert!(std::path::Path::new(&archive_path).exists());

        let baseline = ledger
            .lock()
            .unwrap()
            .get_run(&run_id.to_string())
            .unwrap()
            .expect("baseline check row indexed")
            .run;
        assert_eq!(baseline.task, "check");
        assert_eq!(baseline.fault_code.as_deref(), Some("CheckFailed"));
        assert_eq!(baseline.failure_bucket.as_deref(), Some("TaskFailure"));
        assert_eq!(baseline.duration_ms, Some(12_345));

        // Downstream triage enrichment updates authoritative fault_code/epoch_id/sig_hash.
        let mut enriched = baseline;
        enriched.epoch_id = 3;
        enriched.fault_code = Some("Flake".into());
        enriched.failure_bucket = Some("Flake".into());
        enriched.failure_sig_hash = Some("sig-abc".into());
        ledger.lock().unwrap().upsert_run(&enriched, None).unwrap();

        let after = ledger
            .lock()
            .unwrap()
            .get_run(&run_id.to_string())
            .unwrap()
            .unwrap()
            .run;
        assert_eq!(after.epoch_id, 3);
        assert_eq!(after.fault_code.as_deref(), Some("Flake"));
        assert_eq!(after.failure_sig_hash.as_deref(), Some("sig-abc"));
        assert_eq!(after.duration_ms, Some(12_345));
    }

    #[test]
    fn self_heal_ticket_includes_failing_step_and_bounded_excerpt_for_check_failed_and_base_broken()
    {
        use super::{
            SELF_HEAL_EXCERPT_MAX_CHARS, bound_self_heal_diagnostic_excerpt,
            render_self_heal_repair_issue_with_diagnostics,
        };
        use tsf_policy::contract::parse_verification_contract;
        use tsf_policy::fault::FaultCode;
        use tsf_policy::self_healing::SelfHealRepairIssueInput;

        // 1. CheckFailed (step=governance, THIRD_PARTY_NOTICES.md SPDX errors).
        let gov_stderr = "=== TSF CHECK FAILURE SUMMARY ===\n\
                          step=governance exit_code=1\n\
                          governance: THIRD_PARTY_NOTICES.md missing SPDX-License-Identifier for `sdk-core` (expected MIT OR Apache-2.0)";
        let (title, body) = render_self_heal_repair_issue_with_diagnostics(
            &SelfHealRepairIssueInput {
                repo_slug: "mikeacjones/temporal-sdk-blood",
                cluster_key: "CheckFailed:deadbeef12345678",
                fault_code: FaultCode::CheckFailed,
                failing_step: Some("governance"),
                failure_summary: "Reproducible failure on `abcd1234` survived all 6 triage gates.",
                affected_workitems: &[
                    "workitem/mikeacjones/temporal-sdk-blood/issue/20".into(),
                    "workitem/mikeacjones/temporal-sdk-blood/issue/24".into(),
                ],
                base_branch: "main",
                base_sha: "abcd1234567890ef",
                allow_workflow_edit: false,
                ci_workflow_path: ".github/workflows/ci.yml",
            },
            &["`governance` (exit 1)".into()],
            Some(gov_stderr),
        );
        assert_eq!(
            title,
            "fix(ci): self-heal systemic CheckFailed failure in `governance`"
        );
        assert!(body.contains("### Failing Step\n`governance`"));
        assert!(body.contains("### Failing Step Output Excerpt"));
        assert!(body.contains("Failing step(s): `governance` (exit 1)"));
        assert!(body.contains("```text\n"));
        assert!(body.contains("THIRD_PARTY_NOTICES.md missing SPDX-License-Identifier"));
        assert!(
            parse_verification_contract(&body)
                .expect("contract marker must parse cleanly")
                .is_some(),
            "verification contract marker must remain intact after inserting excerpt section"
        );

        // 2. BaseBranchBroken (step=test-release-guard).
        let release_guard_stderr =
            "error[E0308]: mismatched types in release_guard.blood:42\nexpected i64, found str";
        let (bb_title, bb_body) = render_self_heal_repair_issue_with_diagnostics(
            &SelfHealRepairIssueInput {
                repo_slug: "mikeacjones/temporal-sdk-blood",
                cluster_key: "BaseBranchBroken:feedface00112233",
                fault_code: FaultCode::BaseBranchBroken,
                failing_step: Some("test-release-guard"),
                failure_summary: "Post-merge base check failed on main",
                affected_workitems: &["workitem/mikeacjones/temporal-sdk-blood/issue/29".into()],
                base_branch: "main",
                base_sha: "feedface00112233",
                allow_workflow_edit: false,
                ci_workflow_path: ".github/workflows/ci.yml",
            },
            &["`test-release-guard` (exit 101)".into()],
            Some(release_guard_stderr),
        );
        assert_eq!(
            bb_title,
            "fix(ci): self-heal systemic BaseBranchBroken failure in `test-release-guard`"
        );
        assert!(bb_body.contains("### Failing Step\n`test-release-guard`"));
        assert!(bb_body.contains("Failing step(s): `test-release-guard` (exit 101)"));
        assert!(bb_body.contains("```text\n"));
        assert!(bb_body.contains("mismatched types in release_guard.blood:42"));

        // 3. Empty / whitespace-only excerpt gracefully omits the excerpt section.
        let (_, empty_body) = render_self_heal_repair_issue_with_diagnostics(
            &SelfHealRepairIssueInput {
                repo_slug: "mikeacjones/temporal-sdk-blood",
                cluster_key: "BaseBranchBroken:11223344",
                fault_code: FaultCode::BaseBranchBroken,
                failing_step: Some("test-release-guard"),
                failure_summary: "Post-merge base check failed on main",
                affected_workitems: &[],
                base_branch: "main",
                base_sha: "112233445566",
                allow_workflow_edit: false,
                ci_workflow_path: ".github/workflows/ci.yml",
            },
            &["`test-release-guard`".into()],
            Some("   \n\t  "),
        );
        assert!(!empty_body.contains("### Failing Step Output Excerpt"));
        assert!(!empty_body.contains("```text"));

        // 4. Oversized excerpt is bounded <= 3_000 chars, preserves head & tail, and neutralizes ```.
        let huge = format!(
            "HEADER_START_SPDX_ERROR\n{}\n```nested```\n{}\nTAIL_END_ASSERTION_FAIL",
            "A".repeat(2_500),
            "B".repeat(2_500),
        );
        let bounded = bound_self_heal_diagnostic_excerpt(&huge, SELF_HEAL_EXCERPT_MAX_CHARS)
            .expect("non-empty excerpt");
        assert!(
            bounded.chars().count() <= SELF_HEAL_EXCERPT_MAX_CHARS,
            "bounded excerpt exceeded limit: {}",
            bounded.chars().count()
        );
        assert!(bounded.contains("HEADER_START_SPDX_ERROR"));
        assert!(bounded.contains("TAIL_END_ASSERTION_FAIL"));
        assert!(bounded.contains("... [truncated "));
        assert!(!bounded.contains("```"));
    }

    #[tokio::test]
    async fn live_check_effects_publisher_self_heal_tickets_wire_step_and_excerpt_for_check_failed_and_base_broken()
    {
        use crate::check::{CheckEffectsPublisher, LiveCheckEffectsPublisher};
        use tsf_adapters::github::{GitHubError, HumanSurface, OpsIssueSummary};
        use tsf_adapters::github_subissues::SubIssueSummary;
        use tsf_adapters::ledger::RunsLedger;
        use tsf_policy::config::RunnerPool;
        use tsf_policy::fault::{CheckRunConclusion, FaultCode};
        use tsf_policy::id::RunId;
        use tsf_workflows::activities::{
            CheckStepResult, CiHealthKind, PublishCheckEffectsInput,
        };

        #[derive(Default)]
        struct RecordingHumanSurface {
            created_tickets: Mutex<Vec<(String, String, Vec<String>)>>,
        }

        impl HumanSurface for RecordingHumanSurface {
            fn list_open_ops_issues<'a>(
                &'a self,
                _owner: &'a str,
                _repo: &'a str,
                _label: &'a str,
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<Vec<OpsIssueSummary>, GitHubError>>
                        + Send
                        + 'a,
                >,
            > {
                Box::pin(async { Ok(Vec::new()) })
            }

            fn create_issue<'a>(
                &'a self,
                _owner: &'a str,
                _repo: &'a str,
                _title: &'a str,
                _body: &'a str,
                _labels: &'a [String],
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<u64, GitHubError>> + Send + 'a>,
            > {
                Box::pin(async { Ok(1) })
            }

            fn create_issue_comment<'a>(
                &'a self,
                _owner: &'a str,
                _repo: &'a str,
                _issue_number: u64,
                _body: &'a str,
            ) -> std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<(), GitHubError>> + Send + 'a>,
            > {
                Box::pin(async { Ok(()) })
            }

            fn create_sub_issue_ticket<'a>(
                &'a self,
                _owner: &'a str,
                _repo: &'a str,
                title: &'a str,
                body: &'a str,
                labels: &'a [String],
            ) -> std::pin::Pin<
                Box<
                    dyn std::future::Future<Output = Result<SubIssueSummary, GitHubError>>
                        + Send
                        + 'a,
                >,
            > {
                let mut guard = self.created_tickets.lock().unwrap();
                let number = 100 + guard.len() as u64;
                let title_owned = title.to_string();
                let body_owned = body.to_string();
                let labels_owned = labels.to_vec();
                guard.push((
                    title_owned.clone(),
                    body_owned.clone(),
                    labels_owned.clone(),
                ));
                Box::pin(async move {
                    Ok(SubIssueSummary {
                        id: 10_000 + number,
                        number,
                        title: title_owned,
                        body: body_owned,
                        state: "open".into(),
                        labels: labels_owned,
                    })
                })
            }
        }

        let init_repo_with_self_heal = |state_dir: &std::path::Path, repo: &str| {
            let seed = state_dir.join(format!("seed-{repo}"));
            std::fs::create_dir_all(&seed).unwrap();
            let tsf_toml = r#"version = 2
[runner]
os = "linux"
arch = "arm64"
resources = "standard"
timeout_minutes = 15

[git]
base_branch = "main"

[self_healing]
enabled = true
cluster_threshold = 2
auto_open_repair_ticket = true

[[checks]]
name = "test-release-guard"
tier = "hermetic"
cmd = "true"
"#;
            assert!(
                tsf_policy::config::RepoConfig::from_toml_str(tsf_toml).is_ok(),
                "test .tsf.toml must parse cleanly"
            );
            std::fs::write(seed.join(".tsf.toml"), tsf_toml).unwrap();
            for args in [
                vec!["init", "-b", "main"],
                vec!["config", "user.name", "Test"],
                vec!["config", "user.email", "test@example.com"],
                vec!["config", "commit.gpgsign", "false"],
                vec!["add", ".tsf.toml"],
                vec!["commit", "-m", "init"],
            ] {
                let status = std::process::Command::new("git")
                    .current_dir(&seed)
                    .args(&args)
                    .status()
                    .unwrap();
                assert!(status.success(), "git {args:?} failed");
            }
            let mirror = BareMirrorStore::in_state_dir(state_dir)
                .repo_mirror_path("acme", repo)
                .unwrap();
            std::fs::create_dir_all(mirror.parent().unwrap()).unwrap();
            let status = std::process::Command::new("git")
                .args([
                    "clone",
                    "--bare",
                    seed.to_str().unwrap(),
                    mirror.to_str().unwrap(),
                ])
                .status()
                .unwrap();
            assert!(status.success(), "git clone --bare failed");
        };

        let make_input = |run_seq: u128,
                          project_id: &str,
                          repo: &str,
                          workitem_id: &str,
                          is_base_check: bool,
                          fault_code: FaultCode,
                          failing_step: Option<&str>,
                          sig: &str,
                          summary: &str,
                          excerpt: &str,
                          step_results: Vec<CheckStepResult>| {
            let now_ms = tsf_adapters::time::current_unix_ms();
            PublishCheckEffectsInput {
                run_id: RunId::from_parts(now_ms as u64, run_seq),
                workitem_id: workitem_id.into(),
                project_id: project_id.into(),
                owner: "acme".into(),
                repo: repo.into(),
                git_host: None,
                pr_number: Some(run_seq as u64),
                issue_number: Some(run_seq as u64),
                head_sha: format!("deadbeef{run_seq:08}"),
                base_sha: Some("0000111122223333".into()),
                epoch_id: 1,
                pool: RunnerPool::LinuxStandard,
                check_config_sha: "cfg-sha-1".into(),
                is_base_check,
                publish_github_check: false,
                conclusion: CheckRunConclusion::Failure,
                ci_health_kind: CiHealthKind::Fail,
                fault_code: Some(fault_code),
                failing_step: failing_step.map(str::to_string),
                failure_sig_hash: Some(sig.into()),
                title: "tsf/check failed".into(),
                summary: summary.into(),
                excerpt: excerpt.into(),
                duration_ms: 500,
                started_at_ms: now_ms - 500,
                finished_at_ms: now_ms,
                pinned_status_message: None,
                loud_escalation_message: None,
                add_labels: Vec::new(),
                trigger_global_ops: false,
                step_results,
                verified_companions: Vec::new(),
            }
        };

        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        init_repo_with_self_heal(&state_dir, "sdk-check");
        init_repo_with_self_heal(&state_dir, "sdk-base");
        init_repo_with_self_heal(&state_dir, "sdk-empty");

        let ledger = Arc::new(Mutex::new(
            RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap(),
        ));
        let gh = Arc::new(RecordingHumanSurface::default());
        let publisher = LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
            .with_state_dir(state_dir.clone())
            .with_human_surface(Arc::clone(&gh) as Arc<dyn HumanSurface>);

        // Case 1: Cross-ticket `CheckFailed` cluster (step=governance, 2 distinct workitems).
        // Even though `RunsLedger::query_recent_project_failures` returns `failing_step: None`,
        // the auto-filed self-heal ticket must name `governance` and include the SPDX stderr excerpt!
        let gov_excerpt = "=== TSF CHECK FAILURE SUMMARY ===\n\
                           step=governance exit_code=1\n\
                           THIRD_PARTY_NOTICES.md: invalid SPDX token 'Apache 2.0' (expected 'Apache-2.0')";
        publisher
            .publish_check_effects(make_input(
                1,
                "sdk-check",
                "sdk-check",
                "workitem/acme/sdk-check/issue/20",
                false,
                FaultCode::CheckFailed,
                Some("governance"),
                "sig-governance-spdx-001",
                "Reproducible failure on `deadbeef` survived all 6 triage gates.",
                gov_excerpt,
                Vec::new(),
            ))
            .await
            .unwrap();
        assert!(gh.created_tickets.lock().unwrap().is_empty());

        publisher
            .publish_check_effects(make_input(
                2,
                "sdk-check",
                "sdk-check",
                "workitem/acme/sdk-check/issue/21",
                false,
                FaultCode::CheckFailed,
                Some("governance"),
                "sig-governance-spdx-001",
                "Reproducible failure on `deadbeef` survived all 6 triage gates.",
                gov_excerpt,
                Vec::new(),
            ))
            .await
            .unwrap();

        {
            let tickets = gh.created_tickets.lock().unwrap();
            assert_eq!(tickets.len(), 1);
            let (title, body, labels) = &tickets[0];
            assert_eq!(
                title,
                "fix(ci): self-heal systemic CheckFailed failure in `governance`"
            );
            assert!(labels.iter().any(|l| l == "tsf:self-heal"));
            assert!(body.contains("### Failing Step\n`governance`"));
            assert!(body.contains("### Failing Step Output Excerpt"));
            assert!(body.contains("```text\n"));
            assert!(body.contains("THIRD_PARTY_NOTICES.md: invalid SPDX token 'Apache 2.0'"));
        }

        // Case 2: Immediate `BaseBranchBroken` (`step=test-release-guard`) includes failing step
        // name, exit code from `step_results`, and raw stderr excerpt.
        let guard_excerpt = "FAIL test-release-guard: version tag mismatch 0.2.0 != 0.3.0";
        publisher
            .publish_check_effects(make_input(
                3,
                "sdk-base",
                "sdk-base",
                "workitem/acme/sdk-base/issue/30",
                true,
                FaultCode::BaseBranchBroken,
                Some("test-release-guard"),
                "sig-release-guard-002",
                "Post-merge base check failed on main",
                guard_excerpt,
                vec![CheckStepResult {
                    name: "test-release-guard".into(),
                    passed: false,
                    exit_code: Some(2),
                    duration_ms: 420,
                }],
            ))
            .await
            .unwrap();

        {
            let tickets = gh.created_tickets.lock().unwrap();
            assert_eq!(tickets.len(), 2);
            let (title, body, _) = &tickets[1];
            assert_eq!(
                title,
                "fix(ci): self-heal systemic BaseBranchBroken failure in `test-release-guard`"
            );
            assert!(body.contains("### Failing Step\n`test-release-guard`"));
            assert!(body.contains("Failing step(s): `test-release-guard` (exit 2)"));
            assert!(body.contains("```text\n"));
            assert!(body.contains("FAIL test-release-guard: version tag mismatch 0.2.0 != 0.3.0"));
        }

        // Case 3: Empty excerpt gracefully falls back without emitting an empty ```text block.
        publisher
            .publish_check_effects(make_input(
                4,
                "sdk-empty",
                "sdk-empty",
                "workitem/acme/sdk-empty/issue/40",
                true,
                FaultCode::BaseBranchBroken,
                Some("test-release-guard"),
                "sig-empty-003",
                "Post-merge base check failed on main without captured stderr",
                "",
                Vec::new(),
            ))
            .await
            .unwrap();

        {
            let tickets = gh.created_tickets.lock().unwrap();
            assert_eq!(tickets.len(), 3);
            let (title, body, _) = &tickets[2];
            assert_eq!(
                title,
                "fix(ci): self-heal systemic BaseBranchBroken failure in `test-release-guard`"
            );
            assert!(!body.contains("### Failing Step Output Excerpt"));
            assert!(!body.contains("```text"));
        }
    }
}
