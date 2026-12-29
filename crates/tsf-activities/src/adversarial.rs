//! Live Stage-1 `0`-token `ExecuteAdversarialStage1Run` (`runner-linux` / `runner-macos`) and
//! retryable `PublishAdversarialEffects` (`orchestrator`) activity executors
//! (`#46` AC 2 & AC 4, Spec §2.1 #6, §2.3, ADR-0013).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::git_host::{BrakePublicationRequest, GitHost};
use tsf_adapters::git_mirror::{BareMirrorStore, CheckoutStreamRequest, git_commit_exists};
use tsf_adapters::github::{
    CheckPublishSurface, CreateCheckRunRequest, GitHubAppClient, HumanSurface, OpsFaultReport,
};
use tsf_adapters::host_checks::{GIB_BYTES, free_bytes_at};
use tsf_adapters::ledger::{
    EventInsert, ExecutedTestCountCacheRow, RunFtsEntry, RunRecord, RunsLedger,
};
use tsf_adapters::reaper::wipe_active_run_dir;
use tsf_adapters::runner::{
    RunArchiveManifest, Runner, RunnerContainerSpec, RunnerError, write_check_archive_zst,
};
use tsf_adapters::runner_backend::{RunnerBackend, RunnerBackendRegistry};
use tsf_adapters::tart_runner::{provision_and_boot_simulators, verify_macos_zero_apple_certs};
use tsf_adapters::ticket_tracker::{TicketTracker, TicketUpdate, TicketUpdateKind};
use tsf_adapters::time::{current_unix_ms, current_utc_rfc3339};
use tsf_policy::adversarial::{
    ADVERSARIAL_PROOF_BLOCK_SCHEMA, ADVERSARIAL_VERIFY_CHECK_NAME, DiffTamperingReport,
    ExpectFailOnBaseResult, RedOnBaseFailureKind, Stage1AdversarialEvaluationInput,
    Stage1AdversarialVerdict, Stage2AdversarialOrigin, Stage2AdversarialPromptInput,
    Stage2UiRuntimeToolGrant, TransplantExecutionResult, all_paths_allow_untested,
    apply_inline_test_addition, apply_root_module_test_import, build_adversarial_proof_payload,
    build_phase_c_verification_cmds, build_stage2_adversarial_prompt_packet,
    build_stage2_adversarial_proof_payload,
    build_stage2_adversarial_system_prompt, classify_red_on_base_failure,
    detect_stage2_ui_runtime_tools, evaluate_stage1_adversarial, extract_added_inline_test_blocks,
    extract_root_module_test_imports, is_test_only_change, parse_executed_test_count,
    partition_test_glob_paths, scan_diff_for_test_tampering, select_stage1_checks,
    should_run_stage2_adversarial_probe, should_treat_phase_c_base_oom_as_runner_fault,
    stage1_checks_hash,
};
use tsf_policy::capacity::runner_pool_as_str;
use tsf_policy::config::{
    AutonomyMode, CheckStepConfig, PreflightConfig, RepoConfig, RunnerPool,
};
use tsf_policy::contract::{evaluate_base_anchored_repo_config, prepend_greppable_error_summary};
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::id::RunId;
use tsf_policy::identity::{
    GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId,
};
use tsf_policy::trigger::{AuthorityContext, BrakePublicationPolicy};
use tsf_policy::implement::{
    CLARIFICATION_MARKER_PREFIX, PromptCommentInput, is_bot_status_comment,
};
use tsf_policy::macos::{SIMCTL_BOOTSTATUS_TIMEOUT_SECS, simulator_adhoc_signing_env};
use tsf_policy::mcp::{AdversarialProbeOutcome, AdversarialProbeProposal, ChangeKind};
use tsf_policy::triage::{PreflightFailure, RunnerFailureKind};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    AdversarialEffectKind, BrokerContextItemDto, BrokerContextSnapshot, DiskFloorRefusal,
    ExecuteAdversarialStage1Input, ExecuteAdversarialStage1Output,
    FetchAdversarialStage2ContextInput, FetchAdversarialStage2ContextOutput,
    PublishAdversarialEffectsInput, PublishAdversarialEffectsOutput,
};

use crate::check::{DEFAULT_FREE_SSD_FLOOR_GIB, RUNNER_HEARTBEAT_INTERVAL};
use crate::execution_plan::stale_execution_plan_activity_error;
use crate::implement::{
    ResolvedProjectProviderBindings, git_host_error_to_activity_error,
    resolve_project_provider_bindings, ticket_tracker_error_to_activity_error,
};
use crate::runner_common::{
    CancellableExecParams, CompanionMirrorState, EgressGuardPreflightError, MirrorRunSyncParams,
    ensure_egress_guard, exec_cancellable_params, load_companion_working_repos_excluding_host,
    read_reviewed_companion_shas, resolve_checkout_refspecs,
    resolve_companion_mirror_state_for_host, resolve_pr_head_refspecs,
    resolve_workitem_repo_git_host,
    sync_bare_mirror_for_run_with_host, write_initial_active_run_lease,
    write_reviewed_companion_shas_atomic,
};
use crate::{OpsAlertSink, github_error_to_activity_error};

const MAX_EXCERPT_BYTES: usize = 16 * 1024;

/// Injectable execution seam for `RunnerActivities::execute_adversarial_stage1_run`.
pub trait AdversarialStage1Executor: Send + Sync {
    fn execute_adversarial_stage1<'a>(
        &'a self,
        ctx: ActivityContext,
        input: ExecuteAdversarialStage1Input,
        drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<
        Box<dyn Future<Output = Result<ExecuteAdversarialStage1Output, ActivityError>> + Send + 'a>,
    >;
}

/// Injectable execution seam for `OrchestratorActivities::publish_adversarial_effects`.
pub trait AdversarialEffectsPublisher: Send + Sync {
    fn publish_adversarial_effects<'a>(
        &'a self,
        input: PublishAdversarialEffectsInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<PublishAdversarialEffectsOutput, ActivityError>> + Send + 'a,
        >,
    >;
}

/// Injectable execution seam for `OrchestratorActivities::fetch_adversarial_stage2_context` (`#52` AC 1).
pub trait AdversarialStage2ContextFetcher: Send + Sync {
    fn fetch_adversarial_stage2_context<'a>(
        &'a self,
        input: FetchAdversarialStage2ContextInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<FetchAdversarialStage2ContextOutput, ActivityError>>
                + Send
                + 'a,
        >,
    >;
}

/// Configuration for [`RunnerAdversarialStage1Executor`].
#[derive(Clone)]
pub struct RunnerAdversarialStage1Config {
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub runner: Arc<dyn Runner>,
    pub free_ssd_floor_gib: u64,
    pub heartbeat_interval: Duration,
    pub git_remote_base_url: Option<String>,
    pub github_client: Option<Arc<GitHubAppClient>>,
    pub verify_egress_guard: bool,
    pub sync_mirror_before_checkout: bool,
    pub simctl_boot_timeout: Duration,
    /// Optional shared `RunsLedger` handle for reading/writing `executed_test_count_cache` (`#84`).
    /// When `None`, falls back to opening `<state_dir>/runs-ledger.db`.
    pub ledger: Option<Arc<Mutex<RunsLedger>>>,
    /// Optional host-owned [`RunnerBackendRegistry`] for verifying admitted `ResolvedExecutionPlan`
    /// platform/image revisions and launching the exact admitted platform image (Fix #43).
    pub runner_backend_registry: Option<Arc<RunnerBackendRegistry>>,
}

impl RunnerAdversarialStage1Config {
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

    pub fn with_runner_backend_registry(
        mut self,
        registry: Arc<RunnerBackendRegistry>,
    ) -> Self {
        self.runner_backend_registry = Some(registry);
        self
    }
}

/// Production disposable Runner Stage-1 `0`-token `Adversarial verification` executor
/// (`tsf/adversarial-verify`, `#46` AC 2 & AC 4, Spec §2.1 #6, ADR-0013).
pub struct RunnerAdversarialStage1Executor {
    cfg: RunnerAdversarialStage1Config,
}

impl RunnerAdversarialStage1Executor {
    pub fn new(cfg: RunnerAdversarialStage1Config) -> Self {
        Self { cfg }
    }

    fn lookup_executed_test_count(&self, repo: &str, sha: &str, checks_hash: &str) -> Option<u64> {
        if let Some(ref ledger) = self.cfg.ledger {
            return ledger
                .lock()
                .ok()
                .and_then(|g| g.get_executed_test_count(repo, sha, checks_hash).ok().flatten())
                .and_then(|r| u64::try_from(r.executed_tests).ok());
        }
        RunsLedger::open(self.cfg.state_dir.join("runs-ledger.db"))
            .ok()
            .and_then(|l| l.get_executed_test_count(repo, sha, checks_hash).ok().flatten())
            .and_then(|r| u64::try_from(r.executed_tests).ok())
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

    /// Execute Stage-1 `0`-token `Adversarial verification` directly (used by both Temporal
    /// `AdversarialStage1Executor` and deterministic host integration tests).
    pub async fn run_without_temporal_ctx(
        &self,
        input: ExecuteAdversarialStage1Input,
        ctx_and_drain: Option<(ActivityContext, Arc<AtomicBool>)>,
    ) -> Result<ExecuteAdversarialStage1Output, ActivityError> {
        let started_at_ms = current_unix_ms();
        let mut hb_guard = crate::runner_common::ActivityHeartbeatGuard::spawn(
            ctx_and_drain.as_ref(),
            self.cfg.heartbeat_interval,
            "running-adversarial-stage1",
        );
        let evaluated_change_kind = input
            .verification_contract
            .as_ref()
            .map(|c| c.expected_change_kind)
            .or(input.change_kind_hint)
            .unwrap_or(ChangeKind::Bugfix);

        // 1. Check host free-SSD floor (`80 GiB` default) BEFORE starting any Runner.
        if let Ok(avail_bytes) = free_bytes_at(&self.cfg.state_dir) {
            let floor_bytes = self.cfg.free_ssd_floor_gib.saturating_mul(GIB_BYTES);
            if avail_bytes < floor_bytes {
                let avail_gib = avail_bytes / GIB_BYTES;
                let finished_at_ms = current_unix_ms();
                let msg = format!(
                    "DiskFloorRefused: {avail_gib} GiB free < {} GiB floor",
                    self.cfg.free_ssd_floor_gib
                );
                return Ok(ExecuteAdversarialStage1Output {
                    run_id: input.run_id,
                    passed: false,
                    evaluated_change_kind,
                    untested_exempt: false,
                    base_executed_tests: None,
                    head_executed_tests: None,
                    red_on_base_exit_code: None,
                    red_on_base_classification: None,
                    deleted_assertions: Vec::new(),
                    newly_added_skips: Vec::new(),
                    transplanted_test_paths: Vec::new(),
                    expect_fail_on_base_results: Vec::new(),
                    summary: msg.clone(),
                    failure_reasons: vec![msg.clone()],
                    raw_excerpt: msg,
                    force_human_merge: false,
                    policy_floor_relaxations: Vec::new(),
                    forbidden_path_failure: None,
                    preflight_failure: None,
                    runner_failure: None,
                    disk_floor_refused: Some(DiskFloorRefusal {
                        available_gib: avail_gib,
                        floor_gib: self.cfg.free_ssd_floor_gib,
                    }),
                    archive_path: None,
                    duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
                    started_at_ms,
                    finished_at_ms,
                    stage2_required: false,
                    stage2_ui_grant: Stage2UiRuntimeToolGrant::None,
                });
            }
        }

        // 1b. Fail-closed live revision verification against admitted `ResolvedExecutionPlan`
        //     BEFORE starting any Runner (Fix #43, matching `ExecuteCheckRun`).
        let admitted_backend: Option<Arc<dyn RunnerBackend>> = if let (Some(plan), Some(registry)) = (
            input.resolved_plan.as_ref(),
            self.cfg.runner_backend_registry.as_ref(),
        ) {
            let Some(backend) = registry.get(&plan.platform_id) else {
                hb_guard.stop();
                return Err(stale_execution_plan_activity_error(format!(
                    "admitted platform '{}' not found in RunnerBackendRegistry",
                    plan.platform_id
                )));
            };
            let live_caps = backend.inspect().await.map_err(|err| {
                hb_guard.stop();
                stale_execution_plan_activity_error(format!(
                    "failed to inspect admitted platform '{}': {err}",
                    plan.platform_id
                ))
            })?;
            if let Err(drift_err) = plan.verify_matches_live(&live_caps) {
                hb_guard.stop();
                return Err(stale_execution_plan_activity_error(drift_err.to_string()));
            }
            Some(Arc::clone(backend))
        } else {
            None
        };

        // 2. Gate-0 preflight: verify OrbStack `DOCKER-USER` `tsf-egress-guard` or macOS `softnet`
        //    SUID, reconciling volatile rules once if missing (`#77`).
        //    When an admitted `RunnerBackend` was verified above, `backend.inspect()` already
        //    verified egress guard isolation for that platform.
        if self.cfg.verify_egress_guard && admitted_backend.is_none() {
            match ensure_egress_guard(self.cfg.runner.as_ref()).await {
                Ok(()) => {}
                Err(EgressGuardPreflightError::SoftnetPermissionsInvalid(detail)) => {
                    return Ok(adv_preflight_failed(
                        input.run_id,
                        evaluated_change_kind,
                        PreflightFailure::SoftnetPermissionsInvalid,
                        detail,
                        started_at_ms,
                    ));
                }
                Err(EgressGuardPreflightError::Missing(detail)) => {
                    return Ok(adv_preflight_failed(
                        input.run_id,
                        evaluated_change_kind,
                        PreflightFailure::EgressGuardMissing,
                        detail,
                        started_at_ms,
                    ));
                }
            }
        }

        // 3. Sync provider-qualified bare mirror so both `base_sha` and `head_sha` are present locally.
        let repo_git_host_res = if let Some(raw_host) = input
            .git_host
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            GitHostId::new(raw_host).map_err(|e| {
                format!("invalid explicit git_host '{raw_host}' for ExecuteAdversarialStage1Run: {e}")
            })
        } else {
            resolve_workitem_repo_git_host(
                &self.cfg.state_dir,
                &input.workitem_id,
                &input.project_id,
                &input.owner,
                &input.repo,
            )
        };
        let repo_git_host = match repo_git_host_res {
            Ok(host) => host,
            Err(detail) => {
                return Ok(adv_runner_failed(
                    input.run_id,
                    evaluated_change_kind,
                    RunnerFailureKind::StartFailed,
                    detail,
                    started_at_ms,
                ));
            }
        };
        let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
        let effective_refspecs = resolve_checkout_refspecs(
            input.checkout_target.as_ref(),
            &input.extra_refspecs,
            self.cfg.git_remote_base_url.as_deref(),
        );
        if self.cfg.sync_mirror_before_checkout {
            for target_sha in [&input.head_sha, &input.base_sha] {
                let sync_res = sync_bare_mirror_for_run_with_host(
                    MirrorRunSyncParams {
                        state_dir: &self.cfg.state_dir,
                        github_client: self.cfg.github_client.as_ref(),
                        git_remote_base_url: self.cfg.git_remote_base_url.as_deref(),
                        owner: &input.owner,
                        repo: &input.repo,
                        target_sha,
                        extra_refspecs: &effective_refspecs,
                    },
                    Some(&repo_git_host),
                )
                .await?;
                if let Err(err) = sync_res {
                    return Ok(adv_runner_failed(
                        input.run_id,
                        evaluated_change_kind,
                        RunnerFailureKind::StartFailed,
                        format!("bare mirror sync failed: {err}"),
                        started_at_ms,
                    ));
                }
            }
        }

        let mirror_dir = mirrors
            .repo_mirror_path_for_host(&repo_git_host, &input.owner, &input.repo)
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "invalid repository identifier: {e}"
                ))))
            })?;

        // 4. Load `base_sha:.tsf.toml` and `head_sha:.tsf.toml` and evaluate base-anchored floors (`#46` AC 2).
        let base_repo_cfg = mirrors
            .read_blob_for_host(
                &repo_git_host,
                &input.owner,
                &input.repo,
                &input.base_sha,
                ".tsf.toml",
            )
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| RepoConfig::from_toml_str(&s).ok());

        let raw_head_toml = match mirrors.read_blob_for_host(
            &repo_git_host,
            &input.owner,
            &input.repo,
            &input.head_sha,
            ".tsf.toml",
        ) {
            Ok(Some(bytes)) => match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(err) => {
                    return Ok(adv_preflight_failed(
                        input.run_id,
                        evaluated_change_kind,
                        PreflightFailure::InvalidTsfToml(format!("non-UTF8 .tsf.toml: {err}")),
                        format!(".tsf.toml is not valid UTF-8: {err}"),
                        started_at_ms,
                    ));
                }
            },
            Ok(None) => {
                if base_repo_cfg.is_some() && input.autonomy_mode == AutonomyMode::AutonomousSquash
                {
                    let msg =
                        "ForbiddenPath: .tsf.toml deleted relative to base_sha under autonomous_squash"
                            .to_string();
                    return Ok(self.finish_forbidden_path(
                        &input,
                        evaluated_change_kind,
                        msg.clone(),
                        vec![msg],
                        started_at_ms,
                    ));
                }
                let mut out = adv_preflight_failed(
                    input.run_id,
                    evaluated_change_kind,
                    PreflightFailure::InvalidTsfToml(".tsf.toml not found at head_sha".into()),
                    format!(".tsf.toml missing at {}", input.head_sha),
                    started_at_ms,
                );
                if base_repo_cfg.is_some() {
                    out.force_human_merge = true;
                }
                return Ok(out);
            }
            Err(err) => {
                return Ok(adv_runner_failed(
                    input.run_id,
                    evaluated_change_kind,
                    RunnerFailureKind::StartFailed,
                    format!("failed to read .tsf.toml from bare mirror: {err}"),
                    started_at_ms,
                ));
            }
        };

        let head_cfg = match RepoConfig::from_toml_str(&raw_head_toml) {
            Ok(c) => c,
            Err(err) => {
                return Ok(adv_preflight_failed(
                    input.run_id,
                    evaluated_change_kind,
                    PreflightFailure::InvalidTsfToml(err.to_string()),
                    format!("invalid .tsf.toml: {err}"),
                    started_at_ms,
                ));
            }
        };

        let floor = evaluate_base_anchored_repo_config(
            base_repo_cfg.as_ref(),
            &head_cfg,
            input.autonomy_mode,
        );
        if floor.rejected_fault == Some(FaultCode::ForbiddenPath) {
            let msg = format!(
                "ForbiddenPath: .tsf.toml relaxes base_sha policy floor under autonomous_squash: {}",
                floor.relaxations.join("; ")
            );
            return Ok(self.finish_forbidden_path(
                &input,
                evaluated_change_kind,
                msg,
                floor.relaxations,
                started_at_ms,
            ));
        }

        let test_globs = floor
            .effective_adversarial
            .as_ref()
            .map(|a| a.test_globs.clone())
            .unwrap_or_default();
        let allow_untested_globs = floor
            .effective_adversarial
            .as_ref()
            .map(|a| a.allow_untested_globs.clone())
            .unwrap_or_default();

        // 5. Inspect `base_sha..head_sha` changed paths & unified diff directly from bare mirror.
        let changed_paths = read_git_changed_paths(&mirror_dir, &input.base_sha, &input.head_sha);
        let unified_diff = read_git_unified_diff(&mirror_dir, &input.base_sha, &input.head_sha);
        let pre_tamper = scan_diff_for_test_tampering(&unified_diff);
        let has_expect_fail_checks = input
            .verification_contract
            .as_ref()
            .is_some_and(|c| c.verifications.iter().any(|v| v.expect_fail_on_base));
        let pre_untested_exempt = all_paths_allow_untested(&changed_paths, &allow_untested_globs)
            && !has_expect_fail_checks;

        // Short-circuit at 0 container cost if static diff tampering is detected OR if every
        // modified path is exempt under `base_sha`-anchored `allow_untested_globs`!
        let mut effective_ui_globs = head_cfg
            .evidence
            .as_ref()
            .map(|e| e.require_pr_screenshots_on_globs.clone())
            .unwrap_or_default();
        if let Some(ref b_cfg) = base_repo_cfg
            && let Some(ref b_ev) = b_cfg.evidence
        {
            for g in &b_ev.require_pr_screenshots_on_globs {
                if !effective_ui_globs.contains(g) {
                    effective_ui_globs.push(g.clone());
                }
            }
        }
        let stage2_ui_grant = detect_stage2_ui_runtime_tools(
            &changed_paths,
            &effective_ui_globs,
            head_cfg.runner.pool,
        )
        .grant;

        if !pre_tamper.is_clean() || pre_untested_exempt {
            let verdict = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
                expected_change_kind: evaluated_change_kind,
                changed_paths,
                test_globs,
                allow_untested_globs,
                unified_diff,
                base_executed_tests: None,
                head_executed_tests: None,
                expect_fail_on_base_results: Vec::new(),
                transplant_result: None,
            });
            let stage2_required = should_run_stage2_adversarial_probe(
                floor.effective_adversarial.as_ref(),
                input.autonomy_mode,
                verdict.allow_untested_exempt,
            );
            return Ok(self.build_verdict_output(VerdictOutputParams {
                input: &input,
                evaluated_change_kind,
                verdict,
                base_executed_tests: None,
                head_executed_tests: None,
                red_on_base_exit_code: None,
                red_on_base_classification: None,
                transplanted_test_paths: Vec::new(),
                expect_fail_on_base_results: Vec::new(),
                full_log: String::new(),
                force_human_merge: floor.force_human_merge,
                policy_floor_relaxations: floor.relaxations,
                started_at_ms,
                stage2_required,
                stage2_ui_grant,
            }));
        }

        // 5b. Select Stage-1 checks, consult `executed_test_count_cache` (`#84`), and prepare
        //     Phase C root-module import & inline test overlays (`#82`) BEFORE starting any Runner
        //     so warm caches + Refactor/Chore take the zero-container fast path!
        let repo_slug = format!("{}/{}", input.owner, input.repo);
        let head_stage1_names: Vec<String> = floor
            .effective_adversarial
            .as_ref()
            .map(|a| a.stage1_checks.clone())
            .unwrap_or_default();
        let head_stage1_checks = select_stage1_checks(&floor.effective_checks, &head_stage1_names);
        let head_stage1_hash = stage1_checks_hash(&head_stage1_checks);

        let base_checks: &[CheckStepConfig] = base_repo_cfg
            .as_ref()
            .map(|c| c.checks.as_slice())
            .unwrap_or(&floor.effective_checks);
        let base_stage1_names: Vec<String> = base_repo_cfg
            .as_ref()
            .and_then(|c| c.adversarial.as_ref())
            .map(|a| a.stage1_checks.clone())
            .unwrap_or_else(|| head_stage1_names.clone());
        let base_stage1_checks = select_stage1_checks(base_checks, &base_stage1_names);
        let base_stage1_hash = stage1_checks_hash(&base_stage1_checks);

        let test_root_globs: Vec<String> = floor
            .effective_adversarial
            .as_ref()
            .map(|a| a.test_root_globs.clone())
            .unwrap_or_default();

        // Compare test counts, Phase B, and Phase C against the PR's actual merge-base with
        // `input.base_sha` so unrelated commits adding tests to `main` after the PR branched do
        // not falsely fail `head_executed_tests >= base_executed_tests` (while `.tsf.toml` policy
        // floors above remain anchored to live `input.base_sha`).
        let comparison_base_sha =
            resolve_merge_base_sha(&mirror_dir, &input.base_sha, &input.head_sha);

        let cached_head_tests =
            self.lookup_executed_test_count(&repo_slug, &input.head_sha, &head_stage1_hash);
        let cached_base_tests =
            self.lookup_executed_test_count(&repo_slug, &comparison_base_sha, &base_stage1_hash);

        let partition = partition_test_glob_paths(&changed_paths, &test_globs);
        let test_only_change =
            is_test_only_change(&changed_paths, &test_globs, &allow_untested_globs);
        let skip_phase_c = matches!(evaluated_change_kind, ChangeKind::Refactor | ChangeKind::Chore)
            || test_only_change;
        let checkout_from_head_paths: Vec<String> = if skip_phase_c {
            Vec::new()
        } else {
            partition.test_paths.clone()
        };
        let mut transplanted_test_paths = checkout_from_head_paths.clone();
        let mut phase_c_file_overlays: BTreeMap<String, String> = BTreeMap::new();

        if !skip_phase_c {
            if !checkout_from_head_paths.is_empty() {
                let root_overlays = extract_root_module_test_imports(
                    &unified_diff,
                    &checkout_from_head_paths,
                    &test_root_globs,
                );
                for ov in &root_overlays {
                    let current_text = if let Some(existing) =
                        phase_c_file_overlays.get(&ov.root_path)
                    {
                        existing.clone()
                    } else if let Ok(Some(bytes)) = mirrors.read_blob_for_host(
                        &repo_git_host,
                        &input.owner,
                        &input.repo,
                        &comparison_base_sha,
                        &ov.root_path,
                    ) && let Ok(text) = String::from_utf8(bytes)
                    {
                        text
                    } else {
                        continue;
                    };
                    let updated = apply_root_module_test_import(&current_text, ov);
                    phase_c_file_overlays.insert(ov.root_path.clone(), updated);
                }
            } else if matches!(
                evaluated_change_kind,
                ChangeKind::Bugfix | ChangeKind::NewFeature
            ) {
                let inline_additions = extract_added_inline_test_blocks(&unified_diff, &test_globs);
                for addition in &inline_additions {
                    let current_text = if let Some(existing) =
                        phase_c_file_overlays.get(&addition.path)
                    {
                        existing.clone()
                    } else if let Ok(Some(bytes)) = mirrors.read_blob_for_host(
                        &repo_git_host,
                        &input.owner,
                        &input.repo,
                        &comparison_base_sha,
                        &addition.path,
                    ) && let Ok(text) = String::from_utf8(bytes)
                    {
                        text
                    } else {
                        continue;
                    };
                    let updated = apply_inline_test_addition(&current_text, addition);
                    phase_c_file_overlays.insert(addition.path.clone(), updated);
                    if !transplanted_test_paths.contains(&addition.path) {
                        transplanted_test_paths.push(addition.path.clone());
                    }
                }
            }
        }

        let need_phase_a_checks = cached_head_tests.is_none();
        let need_phase_a = need_phase_a_checks || has_expect_fail_checks;
        let need_phase_b_checks = cached_base_tests.is_none();
        let need_phase_b = need_phase_b_checks || has_expect_fail_checks;
        let need_phase_c = !skip_phase_c && !transplanted_test_paths.is_empty();
        let need_container = need_phase_a || need_phase_b || need_phase_c;

        let mut head_executed_tests: Option<u64> = cached_head_tests;
        let mut base_executed_tests: Option<u64> = cached_base_tests;
        let mut head_checks_passed = true;
        let mut expect_fail_results: Vec<ExpectFailOnBaseResult> = Vec::new();
        let mut red_on_base_exit_code: Option<i32> = None;
        let mut red_on_base_classification: Option<RedOnBaseFailureKind> = None;
        let mut transplant_result: Option<TransplantExecutionResult> = None;
        let mut full_log = String::new();
        let mut preflight_failure: Option<PreflightFailure> = None;
        let mut runner_failure: Option<RunnerFailureKind> = None;
        let mut cancelled_err: Option<ActivityError> = None;

        if let Some(n) = cached_head_tests {
            full_log.push_str(&format!(
                "=== head executed_test_count_cache HIT: {n} tests (skipped Stage-1 head checks) ===\n"
            ));
        }
        if let Some(n) = cached_base_tests {
            full_log.push_str(&format!(
                "=== base executed_test_count_cache HIT: {n} tests (skipped Stage-1 base checks) ===\n"
            ));
        }

        if !need_container {
            full_log.push_str(
                "=== Stage-1 zero-container fast path (caches warm, no in-container phases needed) ===\n",
            );
            transplant_result = Some(TransplantExecutionResult {
                transplanted_paths: Vec::new(),
                failure_kind_on_base: RedOnBaseFailureKind::PassedUnexpectedly,
                passed_on_head: head_checks_passed,
                base_output_excerpt: String::new(),
            });
            hb_guard.stop();
        } else {
            // 6. Stream bare-mirror checkout tar containing BOTH `head_sha` and `base_sha` into a
            //    clean-room disposable Runner (`DockerRunner` or `TartRunner`).
            let checkout_req = CheckoutStreamRequest {
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                commit_sha: input.head_sha.clone(),
                extra_shas: vec![comparison_base_sha.clone()],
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
                    hb_guard.stop();
                    return Ok(adv_runner_failed(
                        input.run_id,
                        evaluated_change_kind,
                        RunnerFailureKind::StartFailed,
                        format!("checkout tar streaming failed: {err}"),
                        started_at_ms,
                    ));
                }
            };

            let container_name = input.run_id.runner_name();
            let active_lease = write_initial_active_run_lease(
                &self.cfg.cache_dir,
                input.run_id,
                self.cfg.runner.runner_kind(),
                &container_name,
                started_at_ms,
            );

            let mut container_env = vec![
                ("CI".into(), "true".into()),
                ("TSF_CHECK".into(), "1".into()),
                ("TSF_ADVERSARIAL_STAGE1".into(), "1".into()),
            ];
            if head_cfg.runner.pool == RunnerPool::MacosXcode {
                for (k, v) in simulator_adhoc_signing_env() {
                    container_env.push((k.to_string(), v.to_string()));
                }
            } else {
                let toolchain_env = crate::runner_common::prepare_branch_toolchain_env(
                    &self.cfg.state_dir,
                    &mirror_dir,
                    &input.head_sha,
                    &head_cfg.runner.toolchains,
                )
                .await;
                container_env.extend(toolchain_env);
            }

            let container_image = admitted_backend
                .as_ref()
                .and_then(|b| {
                    b.platform_config()
                        .image
                        .clone()
                        .or_else(|| b.platform_config().base_image.clone())
                })
                .unwrap_or_else(|| self.cfg.runner.image().to_string());

            let container_spec = RunnerContainerSpec {
                run_id: input.run_id,
                workitem_id: Some(input.workitem_id.clone()),
                pool: head_cfg.runner.pool,
                image: container_image,
                caches: head_cfg.runner.caches.clone(),
                env: container_env,
            };

            if let Err(err) = self.cfg.runner.start_container(&container_spec).await {
                hb_guard.stop();
                let _ = wipe_active_run_dir(&self.cfg.cache_dir, input.run_id);
                let kind = match err {
                    RunnerError::ExecReadinessTimeout { .. } => {
                        RunnerFailureKind::ExecReadinessTimeout
                    }
                    _ => RunnerFailureKind::StartFailed,
                };
                return Ok(adv_runner_failed(
                    input.run_id,
                    evaluated_change_kind,
                    kind,
                    format!("failed to start Runner: {err}"),
                    started_at_ms,
                ));
            }

            let workspace_root = self.cfg.runner.guest_workspace_root().to_string();
            let workdir = format!("{workspace_root}/{}", input.repo);

            if let Err(err) = self
                .cfg
                .runner
                .stream_tar_to_workspace(&container_name, &tar_bytes)
                .await
            {
                runner_failure = Some(RunnerFailureKind::StartFailed);
                full_log.push_str(&format!("stream_tar_to_workspace failed: {err}\n"));
            }

            // Gate-0 macOS Xcode codesign + simulator boot when running on `macos-xcode` / `tart`.
            if runner_failure.is_none()
                && (head_cfg.runner.pool == RunnerPool::MacosXcode
                    || self.cfg.runner.runner_kind() == "tart")
            {
                if let Err(pf_err) =
                    verify_macos_zero_apple_certs(self.cfg.runner.as_ref(), &container_name).await
                {
                    preflight_failure = Some(pf_err);
                } else if let Some(sim) = &head_cfg.simulator
                    && !sim.devices.is_empty()
                    && let Err(pf_err) = provision_and_boot_simulators(
                        self.cfg.runner.as_ref(),
                        &container_name,
                        &sim.devices,
                        self.cfg.simctl_boot_timeout,
                    )
                    .await
                {
                    preflight_failure = Some(pf_err);
                }
            }

            // 7a. Phase A — Measure `head_executed_tests` on clean `head_sha` (unless cache hit)
            //     and verify any `expect_fail_on_base = true` contract checks pass on `head_sha`.
            let mut head_expect_pass_by_idx: Vec<bool> = Vec::new();
            if need_phase_a
                && runner_failure.is_none()
                && preflight_failure.is_none()
                && cancelled_err.is_none()
            {
                let checkout_head = format!(
                    "set -e\ngit checkout --force {} && git clean -fd",
                    shell_single_quote(&input.head_sha)
                );
                match exec_cancellable_params(CancellableExecParams {
                    runner: &self.cfg.runner,
                    container_name: &container_name,
                    workdir: Some(&workdir),
                    script: &checkout_head,
                    cache_dir: &self.cfg.cache_dir,
                    active_lease: &active_lease,
                    ctx_and_drain: ctx_and_drain.as_ref(),
                })
                .await
                {
                    Ok(out) if out.exit_code == Some(0) => {}
                    Ok(out) => {
                        full_log.push_str(&format!(
                            "=== Phase A checkout head_sha failed (exit {:?}) ===\n{}\n",
                            out.exit_code, out.combined_output
                        ));
                        runner_failure = Some(RunnerFailureKind::StartFailed);
                    }
                    Err(act_err) => {
                        cancelled_err = Some(act_err);
                    }
                }

                if runner_failure.is_none()
                    && preflight_failure.is_none()
                    && cancelled_err.is_none()
                    && (need_phase_a_checks || has_expect_fail_checks)
                {
                    match run_stage1_preflight_commands(
                        head_cfg.preflight.as_ref(),
                        "head",
                        CancellableExecParams {
                            runner: &self.cfg.runner,
                            container_name: &container_name,
                            workdir: Some(&workdir),
                            script: "",
                            cache_dir: &self.cfg.cache_dir,
                            active_lease: &active_lease,
                            ctx_and_drain: ctx_and_drain.as_ref(),
                        },
                        &mut full_log,
                    )
                    .await
                    {
                        Ok(Some(pf_err)) => preflight_failure = Some(pf_err),
                        Ok(None) => {}
                        Err(act_err) => cancelled_err = Some(act_err),
                    }
                }

                if need_phase_a_checks
                    && runner_failure.is_none()
                    && preflight_failure.is_none()
                    && cancelled_err.is_none()
                {
                    match run_checks_and_count_tests(
                        &head_stage1_checks,
                        "head",
                        CancellableExecParams {
                            runner: &self.cfg.runner,
                            container_name: &container_name,
                            workdir: Some(&workdir),
                            script: "",
                            cache_dir: &self.cfg.cache_dir,
                            active_lease: &active_lease,
                            ctx_and_drain: ctx_and_drain.as_ref(),
                        },
                        &mut full_log,
                    )
                    .await
                    {
                        Ok((passed, count, oom)) => {
                            head_checks_passed = passed;
                            head_executed_tests = count;
                            if oom {
                                runner_failure = Some(RunnerFailureKind::RunnerOom);
                            } else if passed && let Some(n) = count {
                                self.store_executed_test_count(&ExecutedTestCountCacheRow {
                                    repo: repo_slug.clone(),
                                    sha: input.head_sha.clone(),
                                    checks_hash: head_stage1_hash.clone(),
                                    executed_tests: n as i64,
                                    run_ulid: input.run_id.to_string(),
                                    recorded_at_ms: current_unix_ms(),
                                });
                            }
                        }
                        Err(act_err) => cancelled_err = Some(act_err),
                    }
                }

                if need_phase_a
                    && has_expect_fail_checks
                    && runner_failure.is_none()
                    && preflight_failure.is_none()
                    && cancelled_err.is_none()
                    && let Some(ref contract) = input.verification_contract
                {
                    for c in &contract.verifications {
                        if !c.expect_fail_on_base {
                            head_expect_pass_by_idx.push(true);
                            continue;
                        }
                        match exec_cancellable_params(CancellableExecParams {
                            runner: &self.cfg.runner,
                            container_name: &container_name,
                            workdir: Some(&workdir),
                            script: &c.cmd,
                            cache_dir: &self.cfg.cache_dir,
                            active_lease: &active_lease,
                            ctx_and_drain: ctx_and_drain.as_ref(),
                        })
                        .await
                        {
                            Ok(out) => {
                                full_log.push_str(&format!(
                                    "=== head expect_fail_on_base check: {} (exit {:?}) ===\n{}\n",
                                    c.name, out.exit_code, out.combined_output
                                ));
                                let passed = out.exit_code == Some(0);
                                head_expect_pass_by_idx.push(passed);
                                if !passed {
                                    let oom_hit = out.exit_code == Some(137)
                                        || self
                                            .cfg
                                            .runner
                                            .inspect_oom(&container_name)
                                            .await
                                            .is_ok_and(|insp| insp.is_oom());
                                    if oom_hit {
                                        runner_failure = Some(RunnerFailureKind::RunnerOom);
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
                }
            }

            // 7b. Phase B — Measure `base_executed_tests` on clean `base_sha` (unless cache hit)
            //     and run every `expect_fail_on_base = true` contract check on clean `base_sha`.
            let base_preflight_cfg = base_repo_cfg
                .as_ref()
                .unwrap_or(&head_cfg)
                .preflight
                .as_ref();
            let mut ran_base_preflight = false;
            if need_phase_b
                && runner_failure.is_none()
                && preflight_failure.is_none()
                && cancelled_err.is_none()
            {
                let checkout_base = format!(
                    "set -e\ngit checkout --force {} && git clean -fd",
                    shell_single_quote(&comparison_base_sha)
                );
                match exec_cancellable_params(CancellableExecParams {
                    runner: &self.cfg.runner,
                    container_name: &container_name,
                    workdir: Some(&workdir),
                    script: &checkout_base,
                    cache_dir: &self.cfg.cache_dir,
                    active_lease: &active_lease,
                    ctx_and_drain: ctx_and_drain.as_ref(),
                })
                .await
                {
                    Ok(out) if out.exit_code == Some(0) => {}
                    Ok(out) => {
                        full_log.push_str(&format!(
                            "=== Phase B checkout base_sha failed (exit {:?}) ===\n{}\n",
                            out.exit_code, out.combined_output
                        ));
                        runner_failure = Some(RunnerFailureKind::StartFailed);
                    }
                    Err(act_err) => {
                        cancelled_err = Some(act_err);
                    }
                }

                if runner_failure.is_none()
                    && preflight_failure.is_none()
                    && cancelled_err.is_none()
                    && (need_phase_b_checks || has_expect_fail_checks)
                {
                    match run_stage1_preflight_commands(
                        base_preflight_cfg,
                        "base",
                        CancellableExecParams {
                            runner: &self.cfg.runner,
                            container_name: &container_name,
                            workdir: Some(&workdir),
                            script: "",
                            cache_dir: &self.cfg.cache_dir,
                            active_lease: &active_lease,
                            ctx_and_drain: ctx_and_drain.as_ref(),
                        },
                        &mut full_log,
                    )
                    .await
                    {
                        Ok(Some(pf_err)) => preflight_failure = Some(pf_err),
                        Ok(None) => ran_base_preflight = true,
                        Err(act_err) => cancelled_err = Some(act_err),
                    }
                }

                if need_phase_b_checks
                    && runner_failure.is_none()
                    && preflight_failure.is_none()
                    && cancelled_err.is_none()
                {
                    match run_checks_and_count_tests(
                        &base_stage1_checks,
                        "base",
                        CancellableExecParams {
                            runner: &self.cfg.runner,
                            container_name: &container_name,
                            workdir: Some(&workdir),
                            script: "",
                            cache_dir: &self.cfg.cache_dir,
                            active_lease: &active_lease,
                            ctx_and_drain: ctx_and_drain.as_ref(),
                        },
                        &mut full_log,
                    )
                    .await
                    {
                        Ok((passed, count, oom)) => {
                            base_executed_tests = count;
                            if oom {
                                runner_failure = Some(RunnerFailureKind::RunnerOom);
                            } else if passed && let Some(n) = count {
                                self.store_executed_test_count(&ExecutedTestCountCacheRow {
                                    repo: repo_slug.clone(),
                                    sha: comparison_base_sha.clone(),
                                    checks_hash: base_stage1_hash.clone(),
                                    executed_tests: n as i64,
                                    run_ulid: input.run_id.to_string(),
                                    recorded_at_ms: current_unix_ms(),
                                });
                            }
                        }
                        Err(act_err) => cancelled_err = Some(act_err),
                    }
                }

                if has_expect_fail_checks
                    && runner_failure.is_none()
                    && preflight_failure.is_none()
                    && cancelled_err.is_none()
                    && let Some(ref contract) = input.verification_contract
                {
                    for (idx, c) in contract.verifications.iter().enumerate() {
                        if !c.expect_fail_on_base {
                            continue;
                        }
                        let passed_on_head =
                            head_expect_pass_by_idx.get(idx).copied().unwrap_or(false);
                        match exec_cancellable_params(CancellableExecParams {
                            runner: &self.cfg.runner,
                            container_name: &container_name,
                            workdir: Some(&workdir),
                            script: &c.cmd,
                            cache_dir: &self.cfg.cache_dir,
                            active_lease: &active_lease,
                            ctx_and_drain: ctx_and_drain.as_ref(),
                        })
                        .await
                        {
                            Ok(out) => {
                                let eff_name = c.effective_name(idx);
                                full_log.push_str(&format!(
                                    "=== base expect_fail_on_base check: {eff_name} (exit {:?}) ===\n{}\n",
                                    out.exit_code, out.combined_output
                                ));
                                expect_fail_results.push(ExpectFailOnBaseResult {
                                    name: eff_name,
                                    cmd: c.cmd.clone(),
                                    failed_on_base: out.exit_code != Some(0),
                                    passed_on_head,
                                    base_output_excerpt: truncate_tail(&out.combined_output, 2048),
                                });
                            }
                            Err(act_err) => {
                                cancelled_err = Some(act_err);
                                break;
                            }
                        }
                    }
                }
            }

            // 7c. Phase C — Transplant `test_globs` paths (+ root-module import overlays) or
            //     grafted inline test blocks onto clean `base_sha` and run `base_stage1_checks`
            //     with immediate short-circuit on the first non-zero exit (`#84`, `#82`).
            //     Skipped completely for `Refactor` and `Chore`.
            if runner_failure.is_none() && preflight_failure.is_none() && cancelled_err.is_none() {
                if need_phase_c {
                    let mut overlay_script = format!(
                        "set -e\ngit checkout --force {} && git clean -fd\n",
                        shell_single_quote(&comparison_base_sha)
                    );
                    for tp in &checkout_from_head_paths {
                        let rev_path = format!("{}:{}", input.head_sha, tp);
                        overlay_script.push_str(&format!(
                            "if git cat-file -e {} 2>/dev/null; then git checkout {} -- {}; else rm -f {}; fi\n",
                            shell_single_quote(&rev_path),
                            shell_single_quote(&input.head_sha),
                            shell_single_quote(tp),
                            shell_single_quote(tp),
                        ));
                    }
                    match exec_cancellable_params(CancellableExecParams {
                        runner: &self.cfg.runner,
                        container_name: &container_name,
                        workdir: Some(&workdir),
                        script: &overlay_script,
                        cache_dir: &self.cfg.cache_dir,
                        active_lease: &active_lease,
                        ctx_and_drain: ctx_and_drain.as_ref(),
                    })
                    .await
                    {
                        Ok(out) if out.exit_code == Some(0) => {}
                        Ok(out) => {
                            full_log.push_str(&format!(
                                "=== Phase C checkout base_sha / transplant failed (exit {:?}) ===\n{}\n",
                                out.exit_code, out.combined_output
                            ));
                            runner_failure = Some(RunnerFailureKind::StartFailed);
                        }
                        Err(act_err) => {
                            cancelled_err = Some(act_err);
                        }
                    }

                    // Stream grafted file overlays over stdin (`stream_file_to_guest`) instead of
                    // embedding file contents into `sh -c` argv so large source files (>128 KiB
                    // Linux `MAX_ARG_STRLEN`) never fail with `E2BIG` or leave the tree on head.
                    if runner_failure.is_none() && cancelled_err.is_none() {
                        for (rel_path, overlaid_content) in &phase_c_file_overlays {
                            let guest_path =
                                format!("{}/{}", workdir.trim_end_matches('/'), rel_path);
                            if let Err(err) = self
                                .cfg
                                .runner
                                .stream_file_to_guest(
                                    &container_name,
                                    &guest_path,
                                    overlaid_content.as_bytes(),
                                    "0644",
                                    None,
                                )
                                .await
                            {
                                full_log.push_str(&format!(
                                    "=== Phase C stream_file_to_guest({rel_path}) failed: {err} ===\n"
                                ));
                                runner_failure = Some(RunnerFailureKind::StartFailed);
                                break;
                            }
                        }
                    }

                    let mut combined_red_out = String::new();
                    let mut first_fail_exit: Option<i32> = None;

                    let verification_cmds = build_phase_c_verification_cmds(
                        &base_stage1_checks,
                        input.verification_contract.as_ref(),
                    );

                    if !ran_base_preflight
                        && runner_failure.is_none()
                        && preflight_failure.is_none()
                        && cancelled_err.is_none()
                    {
                        match run_stage1_preflight_commands(
                            base_preflight_cfg,
                            "base-overlay",
                            CancellableExecParams {
                                runner: &self.cfg.runner,
                                container_name: &container_name,
                                workdir: Some(&workdir),
                                script: "",
                                cache_dir: &self.cfg.cache_dir,
                                active_lease: &active_lease,
                                ctx_and_drain: ctx_and_drain.as_ref(),
                            },
                            &mut full_log,
                        )
                        .await
                        {
                            Ok(Some(pf_err)) => preflight_failure = Some(pf_err),
                            Ok(None) => {}
                            Err(act_err) => cancelled_err = Some(act_err),
                        }
                    }

                    if runner_failure.is_none()
                        && preflight_failure.is_none()
                        && cancelled_err.is_none()
                    {
                        for (step_name, cmd) in &verification_cmds {
                            match exec_cancellable_params(CancellableExecParams {
                                runner: &self.cfg.runner,
                                container_name: &container_name,
                                workdir: Some(&workdir),
                                script: cmd,
                                cache_dir: &self.cfg.cache_dir,
                                active_lease: &active_lease,
                                ctx_and_drain: ctx_and_drain.as_ref(),
                            })
                            .await
                            {
                                Ok(out) => {
                                    full_log.push_str(&format!(
                                        "=== red-on-base step: {step_name} (exit {:?}) ===\n{}\n",
                                        out.exit_code, out.combined_output
                                    ));
                                    combined_red_out.push_str(&out.combined_output);
                                    if !combined_red_out.ends_with('\n') {
                                        combined_red_out.push('\n');
                                    }
                                    if out.exit_code != Some(0) {
                                        first_fail_exit = out.exit_code.or(Some(1));
                                        let head_passed_without_oom = head_checks_passed
                                            && head_expect_pass_by_idx.iter().all(|&p| p);
                                        let container_oom_killed = if head_passed_without_oom {
                                            false
                                        } else {
                                            self.cfg
                                                .runner
                                                .inspect_oom(&container_name)
                                                .await
                                                .is_ok_and(|insp| insp.is_oom())
                                        };
                                        if should_treat_phase_c_base_oom_as_runner_fault(
                                            head_passed_without_oom,
                                            out.exit_code,
                                            container_oom_killed,
                                        ) {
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

                    if runner_failure.is_none() && cancelled_err.is_none() {
                        let final_red_exit = first_fail_exit.unwrap_or(0);
                        red_on_base_exit_code = Some(final_red_exit);
                        let kind =
                            classify_red_on_base_failure(&combined_red_out, Some(final_red_exit));
                        red_on_base_classification = Some(kind);
                        transplant_result = Some(TransplantExecutionResult {
                            transplanted_paths: transplanted_test_paths.clone(),
                            failure_kind_on_base: kind,
                            passed_on_head: head_checks_passed,
                            base_output_excerpt: truncate_tail(&combined_red_out, 4096),
                        });
                    }
                } else {
                    if skip_phase_c {
                        full_log.push_str(&format!(
                            "=== Phase C skipped for {:?} (Red-on-Base transplant not required) ===\n",
                            evaluated_change_kind
                        ));
                    }
                    transplant_result = Some(TransplantExecutionResult {
                        transplanted_paths: Vec::new(),
                        failure_kind_on_base: RedOnBaseFailureKind::PassedUnexpectedly,
                        passed_on_head: head_checks_passed,
                        base_output_excerpt: String::new(),
                    });
                }
            }

            hb_guard.stop();

            // 8. ALWAYS destroy disposable Runner and wipe `active-runs/<ulid>/`!
            let _ = self.cfg.runner.remove_container(&container_name).await;
            let _ = wipe_active_run_dir(&self.cfg.cache_dir, input.run_id);
        }

        if let Some(act_err) = cancelled_err {
            return Err(act_err);
        }
        if let Some(pf) = preflight_failure {
            return Ok(adv_preflight_failed(
                input.run_id,
                evaluated_change_kind,
                pf,
                truncate_tail(&full_log, MAX_EXCERPT_BYTES),
                started_at_ms,
            ));
        }
        if let Some(rf) = runner_failure {
            return Ok(adv_runner_failed(
                input.run_id,
                evaluated_change_kind,
                rf,
                truncate_tail(&full_log, MAX_EXCERPT_BYTES),
                started_at_ms,
            ));
        }

        // 9. Pure-policy Stage-1 evaluation + zstd archive persistence.
        let verdict = evaluate_stage1_adversarial(&Stage1AdversarialEvaluationInput {
            expected_change_kind: evaluated_change_kind,
            changed_paths,
            test_globs,
            allow_untested_globs,
            unified_diff,
            base_executed_tests,
            head_executed_tests,
            expect_fail_on_base_results: expect_fail_results.clone(),
            transplant_result,
        });

        let stage2_required = should_run_stage2_adversarial_probe(
            floor.effective_adversarial.as_ref(),
            input.autonomy_mode,
            verdict.allow_untested_exempt,
        );

        Ok(self.build_verdict_output(VerdictOutputParams {
            input: &input,
            evaluated_change_kind,
            verdict,
            base_executed_tests,
            head_executed_tests,
            red_on_base_exit_code,
            red_on_base_classification,
            transplanted_test_paths,
            expect_fail_on_base_results: expect_fail_results,
            full_log,
            force_human_merge: floor.force_human_merge,
            policy_floor_relaxations: floor.relaxations,
            started_at_ms,
            stage2_required,
            stage2_ui_grant,
        }))
    }

    /// Persist an `adversarial_stage1` archive and record a matching baseline row in
    /// `runs-ledger.db` (when configured) so superseded or un-published stage-1 runs never leave
    /// unindexed orphan archives.
    fn archive_and_record_stage1_run(
        &self,
        input: &ExecuteAdversarialStage1Input,
        log_bytes: &[u8],
        manifest: &RunArchiveManifest,
        summary_text: &str,
        findings_text: &str,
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
                .or_else(|| (!manifest.passed).then_some(FaultCode::AdversarialFailed));
            let record = RunRecord {
                run_ulid: manifest.run_id.clone(),
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                repo: format!("{}/{}", input.owner, input.repo),
                task: "adversarial_stage1".into(),
                tier: "0-token".into(),
                runner_pool: runner_pool_as_str(input.pool).into(),
                harness: None,
                model: None,
                effort: None,
                epoch_id: 1,
                base_sha: Some(input.base_sha.clone()),
                head_sha: Some(input.head_sha.clone()),
                failure_bucket: parsed_fault.map(|f| f.bucket().as_str().to_string()),
                fault_code: parsed_fault.map(|f| f.as_str().to_string()),
                failure_sig_hash: None,
                duration_ms: Some(manifest.duration_ms as i64),
                turns: Some(0),
                input_tokens: Some(0),
                output_tokens: Some(0),
                cache_read_tokens: Some(0),
                thinking_tokens: Some(0),
                landed_at_ms: None,
                archive_pruned_stage: 0,
                started_at_ms: manifest.started_at_ms,
                finished_at_ms: Some(manifest.finished_at_ms),
            };
            let fts = RunFtsEntry {
                summary_text: summary_text.to_string(),
                findings_text: findings_text.to_string(),
                check_excerpt: excerpt_for_fts.unwrap_or_default().to_string(),
                tool_signatures: String::new(),
            };
            let _ = guard.upsert_run(&record, Some(&fts));
        }

        archive_path
    }

    fn finish_forbidden_path(
        &self,
        input: &ExecuteAdversarialStage1Input,
        evaluated_change_kind: ChangeKind,
        msg: String,
        relaxations: Vec<String>,
        started_at_ms: i64,
    ) -> ExecuteAdversarialStage1Output {
        let finished_at_ms = current_unix_ms();
        let duration_ms = finished_at_ms.saturating_sub(started_at_ms) as u64;
        let formatted =
            prepend_greppable_error_summary("adversarial-policy-floor", Some(1), 0, 1, &msg);
        let manifest = RunArchiveManifest {
            run_id: input.run_id.to_string(),
            workitem_id: Some(input.workitem_id.clone()),
            project_id: input.project_id.clone(),
            task: "adversarial_stage1".into(),
            head_sha: Some(input.head_sha.clone()),
            base_sha: Some(input.base_sha.clone()),
            passed: false,
            fault_code: Some(FaultCode::ForbiddenPath.as_str().into()),
            duration_ms,
            started_at_ms,
            finished_at_ms,
        };
        let archive_path = self.archive_and_record_stage1_run(
            input,
            formatted.as_bytes(),
            &manifest,
            &msg,
            &msg,
            Some(&formatted),
        );

        ExecuteAdversarialStage1Output {
            run_id: input.run_id,
            passed: false,
            evaluated_change_kind,
            untested_exempt: false,
            base_executed_tests: None,
            head_executed_tests: None,
            red_on_base_exit_code: None,
            red_on_base_classification: None,
            deleted_assertions: Vec::new(),
            newly_added_skips: Vec::new(),
            transplanted_test_paths: Vec::new(),
            expect_fail_on_base_results: Vec::new(),
            summary: msg.clone(),
            failure_reasons: vec![msg.clone()],
            raw_excerpt: formatted,
            force_human_merge: false,
            policy_floor_relaxations: relaxations,
            forbidden_path_failure: Some(msg),
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            archive_path,
            duration_ms,
            started_at_ms,
            finished_at_ms,
            stage2_required: false,
            stage2_ui_grant: Stage2UiRuntimeToolGrant::None,
        }
    }

    fn build_verdict_output(&self, p: VerdictOutputParams<'_>) -> ExecuteAdversarialStage1Output {
        let finished_at_ms = current_unix_ms();
        let duration_ms = finished_at_ms.saturating_sub(p.started_at_ms) as u64;
        let (archive_log, raw_excerpt) = if !p.verdict.passed {
            let reason_block = format!("{}\n{}", p.verdict.failure_reasons.join("\n"), p.full_log);
            let with_summary =
                prepend_greppable_error_summary("adversarial-stage1", Some(1), 0, 1, &reason_block);
            let tail = truncate_tail(&reason_block, MAX_EXCERPT_BYTES.saturating_sub(2048));
            let excerpt_summary =
                prepend_greppable_error_summary("adversarial-stage1", Some(1), 0, 1, &tail);
            (
                with_summary,
                truncate_head(&excerpt_summary, MAX_EXCERPT_BYTES),
            )
        } else {
            let log = if p.full_log.is_empty() {
                p.verdict.summary.clone()
            } else {
                p.full_log
            };
            let excerpt = truncate_tail(&log, MAX_EXCERPT_BYTES);
            (log, excerpt)
        };

        let manifest = RunArchiveManifest {
            run_id: p.input.run_id.to_string(),
            workitem_id: Some(p.input.workitem_id.clone()),
            project_id: p.input.project_id.clone(),
            task: "adversarial_stage1".into(),
            head_sha: Some(p.input.head_sha.clone()),
            base_sha: Some(p.input.base_sha.clone()),
            passed: p.verdict.passed,
            fault_code: (!p.verdict.passed).then(|| FaultCode::AdversarialFailed.as_str().into()),
            duration_ms,
            started_at_ms: p.started_at_ms,
            finished_at_ms,
        };
        let reasons_joined = p.verdict.failure_reasons.join("\n");
        let archive_path = self.archive_and_record_stage1_run(
            p.input,
            archive_log.as_bytes(),
            &manifest,
            &p.verdict.summary,
            &reasons_joined,
            Some(&raw_excerpt),
        );

        ExecuteAdversarialStage1Output {
            run_id: p.input.run_id,
            passed: p.verdict.passed,
            evaluated_change_kind: p.evaluated_change_kind,
            untested_exempt: p.verdict.allow_untested_exempt,
            base_executed_tests: p.base_executed_tests,
            head_executed_tests: p.head_executed_tests,
            red_on_base_exit_code: p.red_on_base_exit_code,
            red_on_base_classification: p.red_on_base_classification,
            deleted_assertions: p.verdict.tampering.deleted_assertions,
            newly_added_skips: p.verdict.tampering.added_skips,
            transplanted_test_paths: p.transplanted_test_paths,
            expect_fail_on_base_results: p.expect_fail_on_base_results,
            summary: p.verdict.summary,
            failure_reasons: p.verdict.failure_reasons,
            raw_excerpt,
            force_human_merge: p.force_human_merge,
            policy_floor_relaxations: p.policy_floor_relaxations,
            forbidden_path_failure: None,
            preflight_failure: None,
            runner_failure: None,
            disk_floor_refused: None,
            archive_path,
            duration_ms,
            started_at_ms: p.started_at_ms,
            finished_at_ms,
            stage2_required: p.stage2_required,
            stage2_ui_grant: p.stage2_ui_grant,
        }
    }
}

struct VerdictOutputParams<'a> {
    input: &'a ExecuteAdversarialStage1Input,
    evaluated_change_kind: ChangeKind,
    verdict: Stage1AdversarialVerdict,
    base_executed_tests: Option<u64>,
    head_executed_tests: Option<u64>,
    red_on_base_exit_code: Option<i32>,
    red_on_base_classification: Option<RedOnBaseFailureKind>,
    transplanted_test_paths: Vec<String>,
    expect_fail_on_base_results: Vec<ExpectFailOnBaseResult>,
    full_log: String,
    force_human_merge: bool,
    policy_floor_relaxations: Vec<String>,
    started_at_ms: i64,
    stage2_required: bool,
    stage2_ui_grant: Stage2UiRuntimeToolGrant,
}

impl AdversarialStage1Executor for RunnerAdversarialStage1Executor {
    fn execute_adversarial_stage1<'a>(
        &'a self,
        ctx: ActivityContext,
        input: ExecuteAdversarialStage1Input,
        drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<
        Box<dyn Future<Output = Result<ExecuteAdversarialStage1Output, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            self.run_without_temporal_ctx(input, Some((ctx, drain_deadline_expired)))
                .await
        })
    }
}

/// Production `FetchAdversarialStage2Context` executor enforcing the Rust cold read barrier
/// (`#52` AC 1, Spec §1.5, §2.1 #6, ADR-0013).
///
/// Physically holds ZERO `RunsLedger` handle: never reads `<project>/discoveries`, `<project>/ci-health`,
/// `prior_attempts`, prior PR review threads, or generator PR prose.
pub struct LiveAdversarialStage2ContextFetcher {
    state_dir: PathBuf,
    github: Option<Arc<dyn HumanSurface>>,
    github_app_client: Option<Arc<GitHubAppClient>>,
    git_remote_base_url: Option<String>,
    git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
    ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
}

impl LiveAdversarialStage2ContextFetcher {
    pub fn new(state_dir: PathBuf, github: Arc<dyn HumanSurface>) -> Self {
        Self {
            state_dir,
            github: Some(github),
            github_app_client: None,
            git_remote_base_url: None,
            git_hosts: BTreeMap::new(),
            ticket_trackers: BTreeMap::new(),
        }
    }

    /// Multi-provider [`LiveAdversarialStage2ContextFetcher`] supporting GitHub, Forgejo, and
    /// hybrid Projects independently (`P4H` P1-5, ADR-0020).
    pub fn new_multi_provider(
        state_dir: PathBuf,
        github: Option<Arc<dyn HumanSurface>>,
        git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
        ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
    ) -> Self {
        Self {
            state_dir,
            github,
            github_app_client: None,
            git_remote_base_url: None,
            git_hosts,
            ticket_trackers,
        }
    }

    pub fn with_github_app_client(mut self, client: Arc<GitHubAppClient>) -> Self {
        self.github_app_client = Some(client);
        self
    }

    pub fn with_git_remote_base_url(mut self, url: impl Into<String>) -> Self {
        self.git_remote_base_url = Some(url.into());
        self
    }
}

impl AdversarialStage2ContextFetcher for LiveAdversarialStage2ContextFetcher {
    fn fetch_adversarial_stage2_context<'a>(
        &'a self,
        input: FetchAdversarialStage2ContextInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<FetchAdversarialStage2ContextOutput, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let has_non_github = self.git_hosts.keys().any(|k| *k != GitHostId::github())
                || self
                    .ticket_trackers
                    .keys()
                    .any(|k| *k != TicketTrackerId::github());
            let bindings = resolve_project_provider_bindings(
                &self.state_dir,
                &input.project_id,
                &input.owner,
                &input.repo,
                has_non_github,
                self.github.is_some(),
            )?;
            let repo_git_host = if let Some(raw_host) = input
                .git_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                GitHostId::new(raw_host).map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!(
                            "invalid explicit git_host '{raw_host}' for FetchAdversarialStage2Context: {e}"
                        ),
                    )))
                })?
            } else {
                resolve_workitem_repo_git_host(
                    &self.state_dir,
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                )
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e)))
                })?
            };

            let (
                pr_number,
                pr_title,
                pr_state,
                pr_draft,
                pr_head_ref,
                pr_head_sha,
                pr_base_ref,
                pr_base_sha,
                pr_author_login,
                pr_author_is_bot,
                pr_body,
            ) = if repo_git_host != GitHostId::github() {
                let host = self.git_hosts.get(&repo_git_host).ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!(
                            "git host '{}' not configured for FetchAdversarialStage2Context on project '{}'",
                            repo_git_host, input.project_id
                        ),
                    )))
                })?;
                let repo_slug = format!("{}/{}", input.owner, input.repo);
                let pr_ref = PullRequestRef {
                    repository: RepositoryRef {
                        git_host: repo_git_host.clone(),
                        repository: repo_slug.clone(),
                        web_url: Some(host.repository_web_url(&repo_slug)),
                    },
                    pull_request_id: input.pr_number.to_string(),
                    display_key: format!("#{}", input.pr_number),
                    web_url: Some(
                        host.pull_request_web_url(&repo_slug, &input.pr_number.to_string()),
                    ),
                };
                let snap = host.get_pull_request(&pr_ref).await.map_err(|err| {
                    git_host_error_to_activity_error("get_pull_request(adversarial_stage2)", err)
                })?;
                (
                    input.pr_number,
                    snap.title,
                    snap.state,
                    snap.is_draft,
                    snap.head_branch,
                    snap.head_sha,
                    snap.base_branch,
                    snap.base_sha,
                    snap.author_login,
                    snap.author_is_bot,
                    snap.body,
                )
            } else {
                let gh = self.github.as_ref().ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        "GitHub client not configured for FetchAdversarialStage2Context",
                    )))
                })?;
                let pr = gh
                    .get_pull_request(&input.owner, &input.repo, input.pr_number)
                    .await
                    .map_err(|err| github_error_to_activity_error("get_pull_request", err))?;
                (
                    pr.number,
                    pr.title,
                    pr.state,
                    pr.draft,
                    pr.head_ref,
                    pr.head_sha,
                    pr.base_ref,
                    pr.base_sha,
                    pr.author_login,
                    pr.author_is_bot,
                    pr.body,
                )
            };

            let head_sha = input
                .head_sha_hint
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or(pr_head_sha);
            let base_sha = input
                .base_sha_hint
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or(pr_base_sha);

            let mirrors = BareMirrorStore::in_state_dir(&self.state_dir);
            let mirror_dir = mirrors
                .repo_mirror_path_for_host(&repo_git_host, &input.owner, &input.repo)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("invalid repository identifier: {e}"),
                    )))
                })?;

            let needs_sync = !mirror_dir.exists()
                || !git_commit_exists(&mirror_dir, &head_sha)
                || !git_commit_exists(&mirror_dir, &base_sha);
            if needs_sync
                && (self.github_app_client.is_some()
                    || self.git_remote_base_url.is_some()
                    || repo_git_host != tsf_policy::identity::GitHostId::github())
            {
                let extra = resolve_pr_head_refspecs(
                    &input.owner,
                    &input.repo,
                    pr_number,
                    Some(head_sha.clone()),
                    self.git_remote_base_url.as_deref(),
                );
                let _ = sync_bare_mirror_for_run_with_host(
                    MirrorRunSyncParams {
                        state_dir: &self.state_dir,
                        github_client: self.github_app_client.as_ref(),
                        git_remote_base_url: self.git_remote_base_url.as_deref(),
                        owner: &input.owner,
                        repo: &input.repo,
                        target_sha: &head_sha,
                        extra_refspecs: &extra,
                    },
                    Some(&repo_git_host),
                )
                .await;
            }

            let mut changed_paths = read_git_changed_paths(&mirror_dir, &base_sha, &head_sha);
            let tsf_toml_diff = read_git_file_diff(&mirror_dir, &base_sha, &head_sha, ".tsf.toml");

            // Union `require_pr_screenshots_on_globs` across `base_sha` and `head_sha` so an agent
            // cannot relax UI screenshot globs to evade Stage-2 runtime UI probing!
            let mut ui_globs = Vec::new();
            let mut effective_pool = input.pool;
            for rev in [&base_sha, &head_sha] {
                if let Ok(Some(bytes)) = mirrors.read_blob_for_host(
                    &repo_git_host,
                    &input.owner,
                    &input.repo,
                    rev,
                    ".tsf.toml",
                ) && let Ok(raw) = String::from_utf8(bytes)
                    && let Ok(cfg) = RepoConfig::from_toml_str(&raw)
                {
                    effective_pool = cfg.runner.pool;
                    if let Some(ev) = cfg.evidence {
                        for g in ev.require_pr_screenshots_on_globs {
                            if !ui_globs.contains(&g) {
                                ui_globs.push(g);
                            }
                        }
                    }
                }
            }

            let mut reviewed_companion_shas: BTreeMap<String, String> = BTreeMap::new();
            for comp in load_companion_working_repos_excluding_host(
                &self.state_dir,
                &input.project_id,
                &repo_git_host,
                &input.owner,
                &input.repo,
            ) {
                let comp_host = comp.effective_git_host_id();
                if self.github_app_client.is_some()
                    || self.git_remote_base_url.is_some()
                    || comp_host != tsf_policy::identity::GitHostId::github()
                {
                    let _ = sync_bare_mirror_for_run_with_host(
                        MirrorRunSyncParams {
                            state_dir: &self.state_dir,
                            github_client: self.github_app_client.as_ref(),
                            git_remote_base_url: self.git_remote_base_url.as_deref(),
                            owner: &comp.owner,
                            repo: &comp.name,
                            target_sha: "HEAD",
                            extra_refspecs: &["+refs/heads/*:refs/heads/*".into()],
                        },
                        Some(&comp_host),
                    )
                    .await;
                }
                if let Ok(CompanionMirrorState {
                    checkout_sha: comp_head,
                    base_sha: comp_base,
                    existing_delivery_tip: Some(_),
                    ..
                }) = resolve_companion_mirror_state_for_host(
                    &mirrors,
                    &comp_host,
                    &comp.owner,
                    &comp.name,
                    Some(&pr_head_ref),
                ) {
                    reviewed_companion_shas.insert(
                        format!("{}/{}/{}", comp_host.as_str(), comp.owner, comp.name),
                        comp_head.clone(),
                    );
                    if comp_head != comp_base
                        && let Ok(comp_mirror) =
                            mirrors.repo_mirror_path_for_host(&comp_host, &comp.owner, &comp.name)
                    {
                        for p in read_git_changed_paths(&comp_mirror, &comp_base, &comp_head) {
                            changed_paths.push(format!("{}/{p}", comp.name));
                        }
                    }
                }
            }
            // Always overwrite the persisted adversarial companion snapshot (even when empty)
            // and propagate write errors so prior runs against an unchanged primary head SHA can
            // never leak stale companion verification evidence (`P4H` Round-12 P1-1 / P2-1).
            write_reviewed_companion_shas_atomic(
                &self.state_dir,
                "adversarial",
                &input.workitem_id,
                &head_sha,
                &reviewed_companion_shas,
            )
            .map_err(|err| {
                ActivityError::Application(Box::new(ApplicationFailure::new(format!(
                    "failed to persist adversarial companion SHA snapshot: {err}"
                ))))
            })?;

            let (origin, broker_issue_comments) = match (input.kind, input.issue_number) {
                (WorkItemKind::Delivery | WorkItemKind::Planning, Some(issue_num)) => {
                    let (issue_title, issue_body, prompt_comments) =
                        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
                            let ticket_ref = TicketRef {
                                tracker: bindings.tracker_id.clone(),
                                ticket_id: format!("{}#{issue_num}", bindings.tracker_repo_slug),
                                display_key: format!("#{issue_num}"),
                                web_url: None,
                            };
                            let snap = tracker.read(&ticket_ref).await.map_err(|err| {
                                ticket_tracker_error_to_activity_error(
                                    "read(adversarial_stage2)",
                                    err,
                                )
                            })?;
                            let comments: Vec<PromptCommentInput> = snap
                                .comments
                                .into_iter()
                                .map(|c| PromptCommentInput {
                                    id: c.comment_id.parse::<u64>().unwrap_or(0),
                                    author: c.author,
                                    is_bot: c.is_bot,
                                    body: c.body,
                                })
                                .collect();
                            (snap.title, snap.body, comments)
                        } else if bindings.tracker_id == TicketTrackerId::github()
                            && let Some(gh) = &self.github
                        {
                            let issue = gh
                                .get_issue(&input.owner, &input.repo, issue_num)
                                .await
                                .map_err(|err| github_error_to_activity_error("get_issue", err))?;
                            let gh_comments = gh
                                .list_issue_comments(&input.owner, &input.repo, issue_num)
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error("list_issue_comments", err)
                                })?;
                            let comments: Vec<PromptCommentInput> = gh_comments
                                .into_iter()
                                .map(|c| PromptCommentInput {
                                    id: c.id,
                                    author: c.author,
                                    is_bot: c.is_bot,
                                    body: c.body,
                                })
                                .collect();
                            (issue.title, issue.body, comments)
                        } else {
                            return Err(ActivityError::Application(Box::new(
                                ApplicationFailure::non_retryable(format!(
                                    "ticket tracker '{}' is not configured for FetchAdversarialStage2Context on project '{}'",
                                    bindings.tracker_id, input.project_id
                                )),
                            )));
                        };

                    let human_broker_comments: Vec<BrokerContextItemDto> = prompt_comments
                        .iter()
                        .filter(|c| {
                            !c.is_bot
                                && !c.author.ends_with("[bot]")
                                && !is_bot_status_comment(&c.body)
                                && !c.body.contains(CLARIFICATION_MARKER_PREFIX)
                        })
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

                    (
                        Stage2AdversarialOrigin::Delivery {
                            issue_number: issue_num,
                            issue_title,
                            issue_body,
                            comments: prompt_comments,
                        },
                        human_broker_comments,
                    )
                }
                _ => (
                    Stage2AdversarialOrigin::StandalonePr {
                        pr_number,
                        pr_title: pr_title.clone(),
                        pr_author: pr_author_login,
                        pr_author_is_bot,
                        pr_body,
                    },
                    Vec::new(),
                ),
            };

            let packet = build_stage2_adversarial_prompt_packet(&Stage2AdversarialPromptInput {
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                pr_number,
                base_branch: pr_base_ref.clone(),
                base_sha: base_sha.clone(),
                head_branch: pr_head_ref.clone(),
                head_sha: head_sha.clone(),
                pool: effective_pool,
                origin,
                changed_paths: changed_paths.clone(),
                require_pr_screenshots_on_globs: ui_globs,
                tsf_toml_diff,
            });
            let system_prompt = build_stage2_adversarial_system_prompt(
                &input.owner,
                &input.repo,
                pr_number,
                &base_sha,
                &head_sha,
                packet.ui_probe.grant,
            );
            let ui_grant = packet.ui_probe.grant;

            Ok(FetchAdversarialStage2ContextOutput {
                pr_number,
                pr_title,
                pr_state,
                pr_is_draft: pr_draft,
                head_branch: pr_head_ref,
                head_sha,
                base_branch: pr_base_ref,
                base_sha,
                changed_paths,
                ui_grant,
                matched_ui_paths: packet.ui_probe.matched_ui_paths,
                system_prompt,
                prompt_packet_md: packet.markdown,
                broker_context: BrokerContextSnapshot {
                    issue_comments: broker_issue_comments,
                    stage2_ui_grant: ui_grant,
                    ..Default::default()
                },
                contract_sha256: packet.contract_sha256,
                verification_contract: packet.verification_contract,
            })
        })
    }
}

/// Configuration for [`LiveAdversarialEffectsPublisher`].
#[derive(Clone)]
pub struct AdversarialPublisherConfig {
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub github: Option<Arc<dyn CheckPublishSurface>>,
    pub ops_sink: Option<Arc<dyn OpsAlertSink>>,
}

/// Production retryable `PublishAdversarialEffects` implementation on `orchestrator` (`#46` AC 4, `#52` AC 1, `P4H` P1-5).
pub struct LiveAdversarialEffectsPublisher {
    cfg: AdversarialPublisherConfig,
    state_dir: Option<PathBuf>,
    git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>,
    ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
}

impl LiveAdversarialEffectsPublisher {
    pub fn new(cfg: AdversarialPublisherConfig) -> Self {
        Self {
            cfg,
            state_dir: None,
            git_hosts: BTreeMap::new(),
            ticket_trackers: BTreeMap::new(),
        }
    }

    pub fn with_state_dir(mut self, state_dir: PathBuf) -> Self {
        self.state_dir = Some(state_dir);
        self
    }

    pub fn with_git_hosts(mut self, git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>>) -> Self {
        self.git_hosts.extend(git_hosts);
        self
    }

    pub fn with_ticket_trackers(
        mut self,
        ticket_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>>,
    ) -> Self {
        self.ticket_trackers.extend(ticket_trackers);
        self
    }

    fn resolve_bindings(
        &self,
        input: &PublishAdversarialEffectsInput,
    ) -> Result<ResolvedProjectProviderBindings, ActivityError> {
        let has_non_github = self.git_hosts.keys().any(|k| *k != GitHostId::github())
            || self
                .ticket_trackers
                .keys()
                .any(|k| *k != TicketTrackerId::github());
        let mut bindings = if let Some(sd) = &self.state_dir {
            let mut b = resolve_project_provider_bindings(
                sd,
                &input.project_id,
                &input.owner,
                &input.repo,
                has_non_github,
                self.cfg.github.is_some(),
            )?;
            b.primary_git_host = if let Some(raw_host) = input
                .git_host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                GitHostId::new(raw_host).map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!(
                            "invalid explicit git_host '{raw_host}' for PublishAdversarialEffects: {e}"
                        ),
                    )))
                })?
            } else {
                resolve_workitem_repo_git_host(
                    sd,
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                )
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e)))
                })?
            };
            b
        } else {
            ResolvedProjectProviderBindings {
                tracker_id: TicketTrackerId::github(),
                tracker_repo_slug: format!("{}/{}", input.owner, input.repo),
                primary_git_host: GitHostId::github(),
                standalone_pr_mode: false,
            }
        };
        if input.issue_number.is_none() || input.workitem_id.contains("/pr/") {
            bindings.standalone_pr_mode = true;
        }
        Ok(bindings)
    }

    #[allow(clippy::too_many_arguments)]
    async fn publish_adversarial_brake_and_companions(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        input: &PublishAdversarialEffectsInput,
        run_id_str: &str,
        conclusion: CheckRunConclusion,
        title: &str,
        summary: &str,
        output_text: Option<String>,
        publish_companions: bool,
    ) -> Result<Option<u64>, ActivityError> {
        let now_ms = current_unix_ms();

        // STEP 1 (Round-14/16 P1-2, P1-3, P2-2):
        //  - Check whether durable `brake_publications` intents ALREADY exist for `run_id_str`
        //    from a prior attempt (P2-2: retries reconcile the persisted publication set so a
        //    closed companion PR can NEVER abandon a durable `Pending` companion intent!).
        //  - Otherwise, preflight ALL companion discovery, provider-first PR head-branch
        //    resolution, and snapshot validation STRICTLY BEFORE issuing any external mutation!
        let prior_run_intents = {
            let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
            guard
                .list_brake_publications_for_run(run_id_str)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::new(format!(
                        "RunsLedger::list_brake_publications_for_run(adv) failed: {e}"
                    ))))
                })?
        };
        let mut verified_companions: Vec<(GitHostId, String, String, String)> = Vec::new();
        if prior_run_intents.is_empty() && publish_companions && let Some(state_dir) = &self.state_dir {
            let companion_entries = load_companion_working_repos_excluding_host(
                state_dir,
                &input.project_id,
                &bindings.primary_git_host,
                &input.owner,
                &input.repo,
            );
            if !companion_entries.is_empty() {
                let mut branch: Option<String> = if bindings.primary_git_host != GitHostId::github()
                {
                    let host = self.git_hosts.get(&bindings.primary_git_host).ok_or_else(|| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!(
                                "git host '{}' not configured for primary PR branch lookup on {}/{}#{}",
                                bindings.primary_git_host,
                                input.owner,
                                input.repo,
                                input.pr_number
                            ),
                        )))
                    })?;
                    let primary_slug = format!("{}/{}", input.owner, input.repo);
                    let pr_ref = PullRequestRef {
                        repository: RepositoryRef {
                            git_host: bindings.primary_git_host.clone(),
                            repository: primary_slug.clone(),
                            web_url: Some(host.repository_web_url(&primary_slug)),
                        },
                        pull_request_id: input.pr_number.to_string(),
                        display_key: format!("#{}", input.pr_number),
                        web_url: Some(
                            host.pull_request_web_url(&primary_slug, &input.pr_number.to_string()),
                        ),
                    };
                    let state = host.get_pull_request(&pr_ref).await.map_err(|err| {
                        git_host_error_to_activity_error("get_pull_request(adv_companion)", err)
                    })?;
                    (!state.head_branch.is_empty()).then_some(state.head_branch)
                } else if let Some(gh) = &self.cfg.github {
                    gh.get_pull_request_head_ref(&input.owner, &input.repo, input.pr_number)
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error(
                                "get_pull_request_head_ref(adv_companion)",
                                err,
                            )
                        })?
                } else {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!(
                            "GitHub client not configured for primary PR branch lookup on {}/{}#{}",
                            input.owner, input.repo, input.pr_number
                        )),
                    )));
                };
                if branch.is_none() {
                    let mirrors = BareMirrorStore::in_state_dir(state_dir);
                    branch = mirrors
                        .repo_mirror_path_for_host(
                            &bindings.primary_git_host,
                            &input.owner,
                            &input.repo,
                        )
                        .ok()
                        .and_then(|mirror_dir| find_branch_at_sha(&mirror_dir, &input.head_sha));
                }
                let branch = branch.ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "unable to resolve head branch for primary PR {}/{}#{}; refusing to skip companion adversarial verification",
                        input.owner, input.repo, input.pr_number
                    ))))
                })?;

                let adv_snapshot = read_reviewed_companion_shas(
                    state_dir,
                    "adversarial",
                    &input.workitem_id,
                    &input.head_sha,
                );
                for comp in companion_entries {
                    let comp_host = comp.effective_git_host_id();
                    let comp_key = format!("{}/{}/{}", comp_host.as_str(), comp.owner, comp.name);
                    let maybe_comp_pr = if comp_host != GitHostId::github() {
                        let host = self.git_hosts.get(&comp_host).ok_or_else(|| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!(
                                    "git host '{}' not configured for companion adversarial publication on {}/{}",
                                    comp_host, comp.owner, comp.name
                                ),
                            )))
                        })?;
                        let comp_slug = format!("{}/{}", comp.owner, comp.name);
                        let comp_repo_ref = RepositoryRef {
                            git_host: comp_host.clone(),
                            repository: comp_slug,
                            web_url: Some(host.repository_web_url(&format!("{}/{}", comp.owner, comp.name))),
                        };
                        host.find_open_pr_for_branch(&comp_repo_ref, &branch)
                            .await
                            .map_err(|err| {
                                git_host_error_to_activity_error(
                                    "find_open_pr_for_branch(companion_adv)",
                                    err,
                                )
                            })?
                            .filter(|p| !p.head_sha.is_empty())
                            .map(|p| (p.pull_request.pull_request_id, p.head_sha))
                    } else if let Some(gh) = &self.cfg.github {
                        gh.find_open_pr_for_branch(&comp.owner, &comp.name, &branch)
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error(
                                    "find_open_pr_for_branch(companion_adv)",
                                    err,
                                )
                            })?
                            .filter(|p| !p.head_sha.is_empty())
                            .map(|p| (p.number.to_string(), p.head_sha))
                    } else {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "GitHub client not configured for companion adversarial publication on {}/{}",
                                comp.owner, comp.name
                            )),
                        )));
                    };

                    if let Some((comp_pr_id, comp_head_sha)) = maybe_comp_pr {
                        let expected_sha = adv_snapshot
                            .as_ref()
                            .and_then(|m| m.get(&comp_key))
                            .ok_or_else(|| {
                                ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "missing persisted verified companion SHA snapshot for {comp_key} (refusing to certify unverified companion PR #{comp_pr_id})"
                                    )),
                                ))
                            })?;
                        if *expected_sha != comp_head_sha {
                            return Err(ActivityError::Application(Box::new(
                                ApplicationFailure::non_retryable(format!(
                                    "companion PR {}/{}#{comp_pr_id} head SHA moved from verified '{}' to '{}' before adversarial publication",
                                    comp.owner, comp.name, expected_sha, comp_head_sha
                                )),
                            )));
                        }
                        verified_companions.push((comp_host, comp.owner, comp.name, comp_head_sha));
                    }
                }
            }
        }

        // STEP 2 (Round-15 P1-2, P1-3, P1-4):
        //  - Persist the COMPLETE verified publication set (primary + ALL verified companions)
        //    atomically in ONE SQLite `BEGIN IMMEDIATE` transaction STRICTLY BEFORE issuing the
        //    first external mutation (P1-4, Spec §2.6).
        //  - Route publication through reconciled `GitHost::publish_brake` (including GitHub when
        //    `GitHubGitHost` is registered in `self.git_hosts`, reconciling external_id even if a
        //    prior HTTP response was lost while the ledger row stayed `Pending`, P1-2).
        //  - Propagate EVERY receipt persistence failure (never discarding with `let _ =`, P1-3).
        let primary_slug = format!("{}/{}", input.owner, input.repo);
        let primary_ext_id = format!("tsf-adv-{run_id_str}-{}", input.head_sha);
        if !prior_run_intents.is_empty() {
            for row in &prior_run_intents {
                if row.external_id == primary_ext_id {
                    continue;
                }
                if let Some((comp_owner, comp_name)) = row.repository.repository.split_once('/') {
                    verified_companions.push((
                        row.repository.git_host.clone(),
                        comp_owner.to_string(),
                        comp_name.to_string(),
                        row.head_sha.clone(),
                    ));
                }
            }
        }
        let mut all_intents = Vec::with_capacity(1 + verified_companions.len());
        all_intents.push(tsf_policy::trigger::BrakePublicationIntent {
            external_id: primary_ext_id.clone(),
            project_id: input.project_id.clone(),
            workitem_id: input.workitem_id.clone(),
            run_id: run_id_str.to_string(),
            repository: RepositoryRef {
                git_host: bindings.primary_git_host.clone(),
                repository: primary_slug.clone(),
                web_url: None,
            },
            head_sha: input.head_sha.clone(),
            policy: BrakePublicationPolicy::PullRequest,
            conclusion,
            summary_title: title.to_string(),
            summary_markdown: summary.to_string(),
            created_at_ms: now_ms,
            pr_number: Some(input.pr_number),
            verification_target: Some(tsf_policy::identity::VerificationTarget::PullRequestHead),
            context_name: Some(ADVERSARIAL_VERIFY_CHECK_NAME.to_string()),
        });
        let companion_ext_ids: Vec<String> = verified_companions
            .iter()
            .map(|(comp_host, comp_owner, comp_name, comp_head_sha)| {
                let comp_slug = format!("{comp_owner}/{comp_name}");
                let comp_ext_id = format!(
                    "tsf-adv-{run_id_str}-{}-{comp_slug}-{comp_head_sha}",
                    comp_host.as_str()
                );
                all_intents.push(tsf_policy::trigger::BrakePublicationIntent {
                    external_id: comp_ext_id.clone(),
                    project_id: input.project_id.clone(),
                    workitem_id: input.workitem_id.clone(),
                    run_id: run_id_str.to_string(),
                    repository: RepositoryRef {
                        git_host: comp_host.clone(),
                        repository: comp_slug,
                        web_url: None,
                    },
                    head_sha: comp_head_sha.clone(),
                    policy: BrakePublicationPolicy::PullRequest,
                    conclusion,
                    summary_title: title.to_string(),
                    summary_markdown: summary.to_string(),
                    created_at_ms: now_ms,
                    pr_number: None,
                    verification_target: Some(
                        tsf_policy::identity::VerificationTarget::PullRequestHead,
                    ),
                    context_name: Some(ADVERSARIAL_VERIFY_CHECK_NAME.to_string()),
                });
                comp_ext_id
            })
            .collect();

        let existing_records = {
            let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
            guard
                .upsert_brake_publication_intents_atomic(&all_intents)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "RunsLedger::upsert_brake_publication_intents_atomic(adv) failed: {e}"
                    ))))
                })?
        };
        let primary_existing = &existing_records[0];

        let check_run_id = if primary_existing.status
            == tsf_policy::trigger::BrakePublicationStatus::Published
        {
            Some(
                primary_existing
                    .receipt
                    .as_ref()
                    .and_then(|r| r.external_check_id.as_deref())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0),
            )
        } else if let Some(host) = self.git_hosts.get(&bindings.primary_git_host) {
            let receipt = host
                .publish_brake(&BrakePublicationRequest {
                    external_id: primary_ext_id.clone(),
                    repository: RepositoryRef {
                        git_host: bindings.primary_git_host.clone(),
                        repository: primary_slug.clone(),
                        web_url: Some(host.repository_web_url(&primary_slug)),
                    },
                    head_sha: input.head_sha.clone(),
                    context_name: ADVERSARIAL_VERIFY_CHECK_NAME.into(),
                    conclusion,
                    summary_title: title.to_string(),
                    summary_markdown: summary.to_string(),
                    details_text: output_text.clone(),
                    policy: BrakePublicationPolicy::PullRequest,
                })
                .await
                .map_err(|err| {
                    git_host_error_to_activity_error("publish_brake(adversarial)", err)
                })?;
            {
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                guard
                    .record_brake_publication_attempt_result(
                        &primary_ext_id,
                        Ok(&receipt),
                        now_ms,
                        false,
                    )
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::new(format!(
                            "RunsLedger::record_brake_publication_attempt_result(primary_adv) failed: {e}"
                        ))))
                    })?;
            }
            Some(
                receipt
                    .external_check_id
                    .as_deref()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0),
            )
        } else if bindings.primary_git_host != GitHostId::github() {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "git host '{}' not configured for publish_brake(adversarial)",
                    bindings.primary_git_host
                )),
            )));
        } else if let Some(gh) = &self.cfg.github {
            let primary_req = CreateCheckRunRequest {
                name: ADVERSARIAL_VERIFY_CHECK_NAME.into(),
                head_sha: input.head_sha.clone(),
                status: "completed".into(),
                conclusion: Some(conclusion),
                external_id: Some(primary_ext_id.clone()),
                output_title: title.to_string(),
                output_summary: summary.to_string(),
                output_text: output_text.clone(),
            };
            let resp = gh
                .create_check_run(&input.owner, &input.repo, &primary_req)
                .await
                .map_err(|err| github_error_to_activity_error("create_check_run", err))?;
            let receipt = tsf_policy::trigger::PublicationReceipt {
                external_id: primary_ext_id.clone(),
                external_check_id: Some(resp.id.to_string()),
                published_sha: input.head_sha.clone(),
                context_name: ADVERSARIAL_VERIFY_CHECK_NAME.into(),
                published_at_ms: now_ms,
            };
            {
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                guard
                    .record_brake_publication_attempt_result(
                        &primary_ext_id,
                        Ok(&receipt),
                        now_ms,
                        false,
                    )
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::new(format!(
                            "RunsLedger::record_brake_publication_attempt_result(primary_adv_gh) failed: {e}"
                        ))))
                    })?;
            }
            Some(resp.id)
        } else {
            None
        };

        for (idx, (comp_host, comp_owner, comp_name, comp_head_sha)) in
            verified_companions.into_iter().enumerate()
        {
            let comp_slug = format!("{comp_owner}/{comp_name}");
            let comp_ext_id = &companion_ext_ids[idx];
            let comp_existing = &existing_records[idx + 1];
            if comp_existing.status == tsf_policy::trigger::BrakePublicationStatus::Published {
                continue;
            }
            if let Some(host) = self.git_hosts.get(&comp_host) {
                let comp_repo_ref = RepositoryRef {
                    git_host: comp_host.clone(),
                    repository: comp_slug.clone(),
                    web_url: Some(host.repository_web_url(&comp_slug)),
                };
                let receipt = host
                    .publish_brake(&BrakePublicationRequest {
                        external_id: comp_ext_id.clone(),
                        repository: comp_repo_ref,
                        head_sha: comp_head_sha,
                        context_name: ADVERSARIAL_VERIFY_CHECK_NAME.into(),
                        conclusion,
                        summary_title: title.to_string(),
                        summary_markdown: summary.to_string(),
                        details_text: output_text.clone(),
                        policy: BrakePublicationPolicy::PullRequest,
                    })
                    .await
                    .map_err(|err| {
                        git_host_error_to_activity_error(
                            "publish_brake(companion_adversarial)",
                            err,
                        )
                    })?;
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                guard
                    .record_brake_publication_attempt_result(
                        comp_ext_id,
                        Ok(&receipt),
                        now_ms,
                        false,
                    )
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::new(format!(
                            "RunsLedger::record_brake_publication_attempt_result(companion_adv) failed: {e}"
                        ))))
                    })?;
            } else if comp_host != GitHostId::github() {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "git host '{}' not configured for companion adversarial publication on {comp_slug}",
                        comp_host
                    )),
                )));
            } else if let Some(gh) = &self.cfg.github {
                let resp = gh
                    .create_check_run(
                        &comp_owner,
                        &comp_name,
                        &CreateCheckRunRequest {
                            name: ADVERSARIAL_VERIFY_CHECK_NAME.into(),
                            head_sha: comp_head_sha.clone(),
                            status: "completed".into(),
                            conclusion: Some(conclusion),
                            external_id: Some(comp_ext_id.clone()),
                            output_title: title.to_string(),
                            output_summary: summary.to_string(),
                            output_text: output_text.clone(),
                        },
                    )
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error(
                            "create_check_run(companion_adversarial)",
                            err,
                        )
                    })?;
                let receipt = tsf_policy::trigger::PublicationReceipt {
                    external_id: comp_ext_id.clone(),
                    external_check_id: Some(resp.id.to_string()),
                    published_sha: comp_head_sha,
                    context_name: ADVERSARIAL_VERIFY_CHECK_NAME.into(),
                    published_at_ms: now_ms,
                };
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                guard
                    .record_brake_publication_attempt_result(
                        comp_ext_id,
                        Ok(&receipt),
                        now_ms,
                        false,
                    )
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::new(format!(
                            "RunsLedger::record_brake_publication_attempt_result(companion_adv_gh) failed: {e}"
                        ))))
                    })?;
            }
        }

        Ok(check_run_id)
    }

    async fn publish_adversarial_discussion(
        &self,
        bindings: &ResolvedProjectProviderBindings,
        owner: &str,
        repo: &str,
        target_num: u64,
        kind: TicketUpdateKind,
    ) -> Result<Option<u64>, ActivityError> {
        if bindings.standalone_pr_mode {
            let host_id = &bindings.primary_git_host;
            if let Some(host) = self.git_hosts.get(host_id) {
                let repo_slug = format!("{owner}/{repo}");
                let pr_ref = PullRequestRef {
                    repository: RepositoryRef {
                        git_host: host_id.clone(),
                        repository: repo_slug.clone(),
                        web_url: Some(host.repository_web_url(&repo_slug)),
                    },
                    pull_request_id: target_num.to_string(),
                    display_key: format!("#{target_num}"),
                    web_url: Some(host.pull_request_web_url(&repo_slug, &target_num.to_string())),
                };
                let receipt = host
                    .publish_pr_discussion_update(&pr_ref, &kind, AuthorityContext::Factory)
                    .await
                    .map_err(|err| {
                        git_host_error_to_activity_error("publish_pr_discussion_update(adv)", err)
                    })?;
                return Ok(Some(
                    receipt
                        .external_check_id
                        .as_deref()
                        .and_then(|s| s.parse::<u64>().ok())
                        .or_else(|| receipt.external_id.parse::<u64>().ok())
                        .unwrap_or(0),
                ));
            }
            if *host_id == GitHostId::github()
                && let Some(gh) = &self.cfg.github
            {
                return self.publish_github_discussion(gh, owner, repo, target_num, kind).await;
            }
            return Ok(None);
        }

        if let Some(tracker) = self.ticket_trackers.get(&bindings.tracker_id) {
            let repository = RepositoryRef {
                git_host: GitHostId::new(bindings.tracker_id.as_str())
                    .unwrap_or_else(|_| bindings.primary_git_host.clone()),
                repository: bindings.tracker_repo_slug.clone(),
                web_url: None,
            };
            let ticket = TicketRef {
                tracker: bindings.tracker_id.clone(),
                ticket_id: format!("{}#{target_num}", bindings.tracker_repo_slug),
                display_key: format!("#{target_num}"),
                web_url: None,
            };
            let receipt = tracker
                .publish_update(&TicketUpdate {
                    repository,
                    ticket,
                    kind,
                    authority: AuthorityContext::Factory,
                })
                .await
                .map_err(|err| {
                    ticket_tracker_error_to_activity_error("publish_update(adversarial)", err)
                })?;
            return Ok(Some(
                receipt
                    .external_check_id
                    .as_deref()
                    .and_then(|s| s.parse::<u64>().ok())
                    .or_else(|| receipt.external_id.parse::<u64>().ok())
                    .unwrap_or(0),
            ));
        }

        if bindings.tracker_id == TicketTrackerId::github()
            && let Some(gh) = &self.cfg.github
        {
            return self.publish_github_discussion(gh, owner, repo, target_num, kind).await;
        }
        Ok(None)
    }

    async fn publish_github_discussion(
        &self,
        gh: &Arc<dyn CheckPublishSurface>,
        owner: &str,
        repo: &str,
        target_num: u64,
        kind: TicketUpdateKind,
    ) -> Result<Option<u64>, ActivityError> {
        match kind {
            TicketUpdateKind::AddLabels { labels } => {
                gh.add_labels(owner, repo, target_num, &labels)
                    .await
                    .map_err(|err| github_error_to_activity_error("add_labels", err))?;
                Ok(None)
            }
            TicketUpdateKind::PinnedStatusComment { workitem_id, body } => {
                let cid = gh
                    .upsert_pinned_status_comment(owner, repo, target_num, &workitem_id, &body)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("upsert_pinned_status_comment", err)
                    })?;
                Ok(Some(cid))
            }
            TicketUpdateKind::Comment { body } => {
                gh.create_escalation_comment(owner, repo, target_num, &body)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("create_escalation_comment", err)
                    })?;
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

impl AdversarialEffectsPublisher for LiveAdversarialEffectsPublisher {
    fn publish_adversarial_effects<'a>(
        &'a self,
        input: PublishAdversarialEffectsInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<PublishAdversarialEffectsOutput, ActivityError>> + Send + 'a,
        >,
    > {
        Box::pin(async move {
            let bindings = self.resolve_bindings(&input)?;
            let repo_slug = format!("{}/{}", input.owner, input.repo);
            let run_id_str = input.run_id.to_string();
            let comment_target = input.issue_number.unwrap_or(input.pr_number);

            match &input.effect {
                AdversarialEffectKind::Stage1Outcome {
                    outcome,
                    conclusion,
                    fault_code,
                    title,
                    summary,
                    pinned_status_message,
                    loud_escalation_message,
                    add_labels,
                    trigger_global_ops,
                } => {
                    let now_ms = if outcome.finished_at_ms > 0 {
                        outcome.finished_at_ms
                    } else {
                        current_unix_ms()
                    };
                    let started_at_ms = if outcome.started_at_ms > 0 {
                        outcome.started_at_ms
                    } else {
                        now_ms
                    };

                    // 1. Record `runs` + `runs_fts` + idempotent `adversarial-proof@1` event in `RunsLedger`.
                    let event_recorded;
                    {
                        let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                        let already_recorded_proof = guard
                            .get_run(&run_id_str)
                            .ok()
                            .flatten()
                            .is_some_and(|detail| {
                                detail
                                    .events
                                    .iter()
                                    .any(|e| e.block_schema == ADVERSARIAL_PROOF_BLOCK_SCHEMA)
                            });

                        let record = RunRecord {
                            run_ulid: run_id_str.clone(),
                            workitem_id: input.workitem_id.clone(),
                            project_id: input.project_id.clone(),
                            repo: repo_slug,
                            task: "adversarial_stage1".into(),
                            tier: "0-token".into(),
                            runner_pool: runner_pool_as_str(input.pool).into(),
                            harness: None,
                            model: None,
                            effort: None,
                            epoch_id: i64::from(input.epoch_id),
                            base_sha: Some(input.base_sha.clone()),
                            head_sha: Some(input.head_sha.clone()),
                            failure_bucket: fault_code.map(|f| f.bucket().as_str().to_string()),
                            fault_code: fault_code.map(|f| f.as_str().to_string()),
                            failure_sig_hash: None,
                            duration_ms: Some(outcome.duration_ms as i64),
                            turns: Some(0),
                            input_tokens: Some(0),
                            output_tokens: Some(0),
                            cache_read_tokens: Some(0),
                            thinking_tokens: Some(0),
                            landed_at_ms: None,
                            archive_pruned_stage: 0,
                            started_at_ms,
                            finished_at_ms: Some(now_ms),
                        };
                        let fts = RunFtsEntry {
                            summary_text: summary.clone(),
                            findings_text: outcome.failure_reasons.join("\n"),
                            check_excerpt: outcome.raw_excerpt.clone(),
                            tool_signatures: String::new(),
                        };
                        guard.upsert_run(&record, Some(&fts)).map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("RunsLedger::upsert_run failed: {e}"),
                            )))
                        })?;

                        if !already_recorded_proof {
                            let synth_verdict = Stage1AdversarialVerdict {
                                passed: outcome.passed,
                                summary: outcome.summary.clone(),
                                failure_reasons: outcome.failure_reasons.clone(),
                                tampering: DiffTamperingReport {
                                    deleted_assertions: outcome.deleted_assertions.clone(),
                                    added_skips: outcome.newly_added_skips.clone(),
                                    added_test_declarations: 0,
                                    removed_test_declarations: 0,
                                },
                                allow_untested_exempt: outcome.untested_exempt,
                            };
                            let mut payload = build_adversarial_proof_payload(
                                &input.base_sha,
                                &input.head_sha,
                                outcome.evaluated_change_kind,
                                &synth_verdict,
                            );
                            if let Some(obj) = payload.as_object_mut() {
                                obj.insert(
                                    "contract_sha256".into(),
                                    serde_json::json!(input.contract_sha256),
                                );
                                obj.insert(
                                    "base_executed_tests".into(),
                                    serde_json::json!(outcome.base_executed_tests),
                                );
                                obj.insert(
                                    "head_executed_tests".into(),
                                    serde_json::json!(outcome.head_executed_tests),
                                );
                                obj.insert(
                                    "red_on_base_classification".into(),
                                    serde_json::json!(outcome.red_on_base_classification),
                                );
                                obj.insert(
                                    "transplanted_test_paths".into(),
                                    serde_json::json!(outcome.transplanted_test_paths),
                                );
                            }
                            let _ = guard.append_event(&EventInsert {
                                project_id: input.project_id.clone(),
                                channel_path: format!("{}/prs", input.project_id),
                                thread_id: input.workitem_id.clone(),
                                workitem_id: Some(input.workitem_id.clone()),
                                run_ulid: Some(run_id_str.clone()),
                                block_schema: ADVERSARIAL_PROOF_BLOCK_SCHEMA.into(),
                                actionable: !outcome.passed,
                                prompt_rev: None,
                                issue_body_sha256: input.issue_body_sha256.clone(),
                                payload_json: payload.to_string(),
                                created_at_ms: now_ms,
                            });
                            event_recorded = true;
                        } else {
                            event_recorded = true;
                        }

                        if *trigger_global_ops && let Some(fc) = fault_code {
                            let _ = guard.append_event(&EventInsert {
                                project_id: input.project_id.clone(),
                                channel_path: "ops/".into(),
                                thread_id: input.workitem_id.clone(),
                                workitem_id: Some(input.workitem_id.clone()),
                                run_ulid: Some(run_id_str.clone()),
                                block_schema: "ops-fault@1".into(),
                                actionable: true,
                                prompt_rev: None,
                                issue_body_sha256: input.issue_body_sha256.clone(),
                                payload_json: serde_json::json!({
                                    "fault_code": fc.as_str(),
                                    "summary": summary,
                                })
                                .to_string(),
                                created_at_ms: now_ms,
                            });
                        }
                    }

                    // 2. Publish `tsf/adversarial-verify` Brake strictly on the verified primary
                    //    PR (`publish_companions = false`: Stage 1 does not evaluate companions).
                    let check_run_id = self
                        .publish_adversarial_brake_and_companions(
                            &bindings,
                            &input,
                            &run_id_str,
                            *conclusion,
                            title,
                            summary,
                            (!outcome.raw_excerpt.is_empty()).then(|| outcome.raw_excerpt.clone()),
                            false,
                        )
                        .await?;
                    if !add_labels.is_empty() {
                        self.publish_adversarial_discussion(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            TicketUpdateKind::AddLabels {
                                labels: add_labels.clone(),
                            },
                        )
                        .await?;
                    }
                    let pinned_comment_id = if let Some(pinned_msg) = pinned_status_message {
                        self.publish_adversarial_discussion(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            TicketUpdateKind::PinnedStatusComment {
                                workitem_id: input.workitem_id.clone(),
                                body: pinned_msg.clone(),
                            },
                        )
                        .await?
                    } else {
                        None
                    };
                    if let Some(loud_msg) = loud_escalation_message {
                        self.publish_adversarial_discussion(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            TicketUpdateKind::Comment {
                                body: loud_msg.clone(),
                            },
                        )
                        .await?;
                    }

                    if *trigger_global_ops
                        && let (Some(sink), Some(fc)) = (&self.cfg.ops_sink, fault_code)
                    {
                        let _ = sink
                            .report_ops_fault(OpsFaultReport {
                                fault_code: *fc,
                                summary: title.clone(),
                                detail: summary.clone(),
                                occurred_at_utc: current_utc_rfc3339(),
                            })
                            .await;
                    }

                    Ok(PublishAdversarialEffectsOutput {
                        run_id: input.run_id,
                        check_run_id,
                        ledger_recorded: true,
                        event_recorded,
                        pinned_comment_id,
                    })
                }

                AdversarialEffectKind::SkipVerifyNeutral {
                    reason,
                    actor,
                    operator_login: _,
                } => {
                    let now_ms = current_unix_ms();
                    let short_sha = &input.head_sha[..input.head_sha.len().min(12)];
                    let title = format!(
                        "{ADVERSARIAL_VERIFY_CHECK_NAME} skipped by @{actor} (human_merge neutral)"
                    );
                    let summary = format!(
                        "Operator `@{actor}` bypassed `{ADVERSARIAL_VERIFY_CHECK_NAME}` on PR #{} (`{short_sha}`) via `/tsf skip-verify`: {reason}",
                        input.pr_number
                    );

                    {
                        let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                        let record = RunRecord {
                            run_ulid: run_id_str.clone(),
                            workitem_id: input.workitem_id.clone(),
                            project_id: input.project_id.clone(),
                            repo: repo_slug,
                            task: "adversarial_stage1".into(),
                            tier: "0-token".into(),
                            runner_pool: runner_pool_as_str(input.pool).into(),
                            harness: None,
                            model: None,
                            effort: None,
                            epoch_id: i64::from(input.epoch_id),
                            base_sha: Some(input.base_sha.clone()),
                            head_sha: Some(input.head_sha.clone()),
                            failure_bucket: None,
                            fault_code: None,
                            failure_sig_hash: None,
                            duration_ms: Some(0),
                            turns: Some(0),
                            input_tokens: Some(0),
                            output_tokens: Some(0),
                            cache_read_tokens: Some(0),
                            thinking_tokens: Some(0),
                            landed_at_ms: None,
                            archive_pruned_stage: 0,
                            started_at_ms: now_ms,
                            finished_at_ms: Some(now_ms),
                        };
                        let fts = RunFtsEntry {
                            summary_text: summary.clone(),
                            findings_text: reason.clone(),
                            check_excerpt: String::new(),
                            tool_signatures: "/tsf skip-verify".into(),
                        };
                        guard.upsert_run(&record, Some(&fts)).map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("RunsLedger::upsert_run failed: {e}"),
                            )))
                        })?;
                        let _ = guard.append_event(&EventInsert {
                            project_id: input.project_id.clone(),
                            channel_path: format!("{}/prs", input.project_id),
                            thread_id: input.workitem_id.clone(),
                            workitem_id: Some(input.workitem_id.clone()),
                            run_ulid: Some(run_id_str.clone()),
                            block_schema: ADVERSARIAL_PROOF_BLOCK_SCHEMA.into(),
                            actionable: false,
                            prompt_rev: None,
                            issue_body_sha256: input.issue_body_sha256.clone(),
                            payload_json: serde_json::json!({
                                "schema": ADVERSARIAL_PROOF_BLOCK_SCHEMA,
                                "stage": "operator_skip_verify",
                                "base_sha": input.base_sha,
                                "head_sha": input.head_sha,
                                "contract_sha256": input.contract_sha256,
                                "skipped_by_operator": true,
                                "actor": actor,
                                "reason": reason,
                            })
                            .to_string(),
                            created_at_ms: now_ms,
                        });
                    }

                    let check_run_id = self
                        .publish_adversarial_brake_and_companions(
                            &bindings,
                            &input,
                            &run_id_str,
                            CheckRunConclusion::Neutral,
                            &title,
                            &summary,
                            None,
                            false,
                        )
                        .await?;
                    let pinned_comment_id = self
                        .publish_adversarial_discussion(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            TicketUpdateKind::PinnedStatusComment {
                                workitem_id: input.workitem_id.clone(),
                                body: format!(
                                    "`{ADVERSARIAL_VERIFY_CHECK_NAME}` marked `neutral` via `/tsf skip-verify` by `@{actor}` ({reason}); proceeding to `tsf/automated-review`."
                                ),
                            },
                        )
                        .await?;

                    Ok(PublishAdversarialEffectsOutput {
                        run_id: input.run_id,
                        check_run_id,
                        ledger_recorded: true,
                        event_recorded: true,
                        pinned_comment_id,
                    })
                }

                AdversarialEffectKind::Stage1PassedPendingStage2 { outcome, summary } => {
                    let now_ms = if outcome.finished_at_ms > 0 {
                        outcome.finished_at_ms
                    } else {
                        current_unix_ms()
                    };
                    let started_at_ms = if outcome.started_at_ms > 0 {
                        outcome.started_at_ms
                    } else {
                        now_ms
                    };

                    {
                        let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                        let already_recorded_proof = guard
                            .get_run(&run_id_str)
                            .ok()
                            .flatten()
                            .is_some_and(|detail| {
                                detail
                                    .events
                                    .iter()
                                    .any(|e| e.block_schema == ADVERSARIAL_PROOF_BLOCK_SCHEMA)
                            });

                        let record = RunRecord {
                            run_ulid: run_id_str.clone(),
                            workitem_id: input.workitem_id.clone(),
                            project_id: input.project_id.clone(),
                            repo: repo_slug,
                            task: "adversarial_stage1".into(),
                            tier: "0-token".into(),
                            runner_pool: runner_pool_as_str(input.pool).into(),
                            harness: None,
                            model: None,
                            effort: None,
                            epoch_id: i64::from(input.epoch_id),
                            base_sha: Some(input.base_sha.clone()),
                            head_sha: Some(input.head_sha.clone()),
                            failure_bucket: None,
                            fault_code: None,
                            failure_sig_hash: None,
                            duration_ms: Some(outcome.duration_ms as i64),
                            turns: Some(0),
                            input_tokens: Some(0),
                            output_tokens: Some(0),
                            cache_read_tokens: Some(0),
                            thinking_tokens: Some(0),
                            landed_at_ms: None,
                            archive_pruned_stage: 0,
                            started_at_ms,
                            finished_at_ms: Some(now_ms),
                        };
                        let fts = RunFtsEntry {
                            summary_text: summary.clone(),
                            findings_text: String::new(),
                            check_excerpt: outcome.raw_excerpt.clone(),
                            tool_signatures: String::new(),
                        };
                        guard.upsert_run(&record, Some(&fts)).map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("RunsLedger::upsert_run failed: {e}"),
                            )))
                        })?;

                        if !already_recorded_proof {
                            let synth_verdict = Stage1AdversarialVerdict {
                                passed: true,
                                summary: outcome.summary.clone(),
                                failure_reasons: Vec::new(),
                                tampering: DiffTamperingReport {
                                    deleted_assertions: outcome.deleted_assertions.clone(),
                                    added_skips: outcome.newly_added_skips.clone(),
                                    added_test_declarations: 0,
                                    removed_test_declarations: 0,
                                },
                                allow_untested_exempt: outcome.untested_exempt,
                            };
                            let mut payload = build_adversarial_proof_payload(
                                &input.base_sha,
                                &input.head_sha,
                                outcome.evaluated_change_kind,
                                &synth_verdict,
                            );
                            if let Some(obj) = payload.as_object_mut() {
                                obj.insert(
                                    "contract_sha256".into(),
                                    serde_json::json!(input.contract_sha256),
                                );
                                obj.insert("stage2_pending".into(), serde_json::Value::Bool(true));
                            }
                            let _ = guard.append_event(&EventInsert {
                                project_id: input.project_id.clone(),
                                channel_path: format!("{}/prs", input.project_id),
                                thread_id: input.workitem_id.clone(),
                                workitem_id: Some(input.workitem_id.clone()),
                                run_ulid: Some(run_id_str),
                                block_schema: ADVERSARIAL_PROOF_BLOCK_SCHEMA.into(),
                                actionable: false,
                                prompt_rev: None,
                                issue_body_sha256: input.issue_body_sha256.clone(),
                                payload_json: payload.to_string(),
                                created_at_ms: now_ms,
                            });
                        }
                    }

                    let pinned_comment_id = self
                        .publish_adversarial_discussion(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            TicketUpdateKind::PinnedStatusComment {
                                workitem_id: input.workitem_id.clone(),
                                body: summary.clone(),
                            },
                        )
                        .await
                        .ok()
                        .flatten();

                    Ok(PublishAdversarialEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: None,
                        ledger_recorded: true,
                        event_recorded: true,
                        pinned_comment_id,
                    })
                }

                AdversarialEffectKind::Stage2Outcome {
                    proposal,
                    ui_grant,
                    harness,
                    model,
                    duration_ms,
                    started_at_ms,
                    finished_at_ms,
                    usage,
                    conclusion,
                    fault_code,
                    title,
                    summary,
                    pinned_status_message,
                    loud_escalation_message,
                    add_labels,
                    trigger_global_ops,
                } => {
                    let now_ms = if *finished_at_ms > 0 {
                        *finished_at_ms
                    } else {
                        current_unix_ms()
                    };
                    let start_ms = if *started_at_ms > 0 {
                        *started_at_ms
                    } else {
                        now_ms
                    };
                    let excerpt_text = proposal
                        .as_ref()
                        .and_then(|p| p.failure_excerpt.clone())
                        .unwrap_or_default();
                    let diff_text = proposal
                        .as_ref()
                        .and_then(|p| p.test_diff.clone())
                        .unwrap_or_default();

                    {
                        let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                        let already_recorded_proof = guard
                            .get_run(&run_id_str)
                            .ok()
                            .flatten()
                            .is_some_and(|detail| {
                                detail
                                    .events
                                    .iter()
                                    .any(|e| e.block_schema == ADVERSARIAL_PROOF_BLOCK_SCHEMA)
                            });

                        let record = RunRecord {
                            run_ulid: run_id_str.clone(),
                            workitem_id: input.workitem_id.clone(),
                            project_id: input.project_id.clone(),
                            repo: repo_slug,
                            task: "adversarial_verify".into(),
                            tier: "cross-family-brake".into(),
                            runner_pool: runner_pool_as_str(input.pool).into(),
                            harness: harness.map(|h| h.as_str().to_string()),
                            model: model.clone(),
                            effort: Some(
                                tsf_policy::harness::infer_ledger_effort(
                                    *harness,
                                    model.as_deref(),
                                )
                                .into(),
                            ),
                            epoch_id: i64::from(input.epoch_id),
                            base_sha: Some(input.base_sha.clone()),
                            head_sha: Some(input.head_sha.clone()),
                            failure_bucket: fault_code.map(|f| f.bucket().as_str().to_string()),
                            fault_code: fault_code.map(|f| f.as_str().to_string()),
                            failure_sig_hash: None,
                            duration_ms: Some(*duration_ms as i64),
                            turns: None,
                            input_tokens: Some(usage.input_tokens as i64),
                            output_tokens: Some(usage.output_tokens as i64),
                            cache_read_tokens: Some(usage.cache_read_tokens as i64),
                            thinking_tokens: Some(usage.thinking_tokens as i64),
                            landed_at_ms: None,
                            archive_pruned_stage: 0,
                            started_at_ms: start_ms,
                            finished_at_ms: Some(now_ms),
                        };
                        let fts = RunFtsEntry {
                            summary_text: summary.clone(),
                            findings_text: diff_text.clone(),
                            check_excerpt: excerpt_text.clone(),
                            tool_signatures: ui_grant.as_str().into(),
                        };
                        guard.upsert_run(&record, Some(&fts)).map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("RunsLedger::upsert_run failed: {e}"),
                            )))
                        })?;

                        if !already_recorded_proof {
                            let synth_proposal =
                                proposal.clone().unwrap_or(AdversarialProbeProposal {
                                    outcome: if *conclusion == CheckRunConclusion::Success {
                                        AdversarialProbeOutcome::Survived
                                    } else {
                                        AdversarialProbeOutcome::CounterexampleFound
                                    },
                                    test_diff: None,
                                    failing_step: None,
                                    failure_excerpt: Some(summary.clone()),
                                });
                            let payload = build_stage2_adversarial_proof_payload(
                                &input.base_sha,
                                &input.head_sha,
                                input.contract_sha256.as_deref(),
                                *ui_grant,
                                &synth_proposal,
                            );
                            let _ = guard.append_event(&EventInsert {
                                project_id: input.project_id.clone(),
                                channel_path: format!("{}/prs", input.project_id),
                                thread_id: input.workitem_id.clone(),
                                workitem_id: Some(input.workitem_id.clone()),
                                run_ulid: Some(run_id_str.clone()),
                                block_schema: ADVERSARIAL_PROOF_BLOCK_SCHEMA.into(),
                                actionable: *conclusion != CheckRunConclusion::Success,
                                prompt_rev: None,
                                issue_body_sha256: input.issue_body_sha256.clone(),
                                payload_json: payload.to_string(),
                                created_at_ms: now_ms,
                            });
                        }

                        if *trigger_global_ops && let Some(fc) = fault_code {
                            let _ = guard.append_event(&EventInsert {
                                project_id: input.project_id.clone(),
                                channel_path: "ops/".into(),
                                thread_id: input.workitem_id.clone(),
                                workitem_id: Some(input.workitem_id.clone()),
                                run_ulid: Some(run_id_str.clone()),
                                block_schema: "ops-fault@1".into(),
                                actionable: true,
                                prompt_rev: None,
                                issue_body_sha256: input.issue_body_sha256.clone(),
                                payload_json: serde_json::json!({
                                    "fault_code": fc.as_str(),
                                    "summary": summary,
                                })
                                .to_string(),
                                created_at_ms: now_ms,
                            });
                        }
                    }

                    let combined_output_text = if !diff_text.is_empty() || !excerpt_text.is_empty()
                    {
                        Some(format!(
                            "### Counterexample Test Diff\n```diff\n{diff_text}\n```\n\n### Runtime Failure Excerpt\n```\n{excerpt_text}\n```"
                        ))
                    } else {
                        None
                    };
                    let check_run_id = self
                        .publish_adversarial_brake_and_companions(
                            &bindings,
                            &input,
                            &run_id_str,
                            *conclusion,
                            title,
                            summary,
                            combined_output_text,
                            true,
                        )
                        .await?;
                    if !add_labels.is_empty() {
                        self.publish_adversarial_discussion(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            TicketUpdateKind::AddLabels {
                                labels: add_labels.clone(),
                            },
                        )
                        .await?;
                    }
                    let pinned_comment_id = if let Some(pinned_msg) = pinned_status_message {
                        self.publish_adversarial_discussion(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            TicketUpdateKind::PinnedStatusComment {
                                workitem_id: input.workitem_id.clone(),
                                body: pinned_msg.clone(),
                            },
                        )
                        .await?
                    } else {
                        None
                    };
                    if let Some(loud_msg) = loud_escalation_message {
                        self.publish_adversarial_discussion(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            TicketUpdateKind::Comment {
                                body: loud_msg.clone(),
                            },
                        )
                        .await?;
                    }

                    if *trigger_global_ops
                        && let (Some(sink), Some(fc)) = (&self.cfg.ops_sink, fault_code)
                    {
                        let _ = sink
                            .report_ops_fault(OpsFaultReport {
                                fault_code: *fc,
                                summary: title.clone(),
                                detail: summary.clone(),
                                occurred_at_utc: current_utc_rfc3339(),
                            })
                            .await;
                    }

                    Ok(PublishAdversarialEffectsOutput {
                        run_id: input.run_id,
                        check_run_id,
                        ledger_recorded: true,
                        event_recorded: true,
                        pinned_comment_id,
                    })
                }

                AdversarialEffectKind::QuotaPaused {
                    resets_at_ms,
                    escalate_needs_human,
                    operator_login,
                    reason,
                } => {
                    let mut labels = vec!["tsf:paused-quota".to_string()];
                    if *escalate_needs_human {
                        labels.push("needs-human".to_string());
                    }
                    self.publish_adversarial_discussion(
                        &bindings,
                        &input.owner,
                        &input.repo,
                        comment_target,
                        TicketUpdateKind::AddLabels { labels },
                    )
                    .await?;

                    let reset_utc = tsf_policy::workitem::format_quota_reset_utc(*resets_at_ms);
                    let reset_note = if resets_at_ms.is_some() {
                        format!("`{reset_utc}`")
                    } else {
                        "unknown reset time".into()
                    };
                    let pinned_msg = format!(
                        "Stage-2 `{ADVERSARIAL_VERIFY_CHECK_NAME}` paused on `QuotaExhausted` (`tsf:paused-quota`, 0 strikes) until {reset_note}: {reason}"
                    );
                    let pinned_comment_id = self
                        .publish_adversarial_discussion(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            TicketUpdateKind::PinnedStatusComment {
                                workitem_id: input.workitem_id.clone(),
                                body: pinned_msg,
                            },
                        )
                        .await?;

                    if *escalate_needs_human {
                        self.publish_adversarial_discussion(
                            &bindings,
                            &input.owner,
                            &input.repo,
                            comment_target,
                            TicketUpdateKind::Comment {
                                body: format!(
                                    "@{operator_login} Stage-2 `{ADVERSARIAL_VERIFY_CHECK_NAME}` hit `QuotaExhausted` exceeding 24h ({reset_note}): {reason}"
                                ),
                            },
                        )
                        .await?;
                    }

                    Ok(PublishAdversarialEffectsOutput {
                        run_id: input.run_id,
                        check_run_id: None,
                        ledger_recorded: false,
                        event_recorded: false,
                        pinned_comment_id,
                    })
                }
            }
        })
    }
}

async fn run_stage1_preflight_commands(
    preflight: Option<&PreflightConfig>,
    phase_label: &str,
    base_params: CancellableExecParams<'_>,
    full_log: &mut String,
) -> Result<Option<PreflightFailure>, ActivityError> {
    let Some(pf) = preflight else {
        return Ok(None);
    };
    for pf_cmd in &pf.commands {
        if pf_cmd.trim().is_empty() {
            continue;
        }
        let out = exec_cancellable_params(CancellableExecParams {
            runner: base_params.runner,
            container_name: base_params.container_name,
            workdir: base_params.workdir,
            script: pf_cmd,
            cache_dir: base_params.cache_dir,
            active_lease: base_params.active_lease,
            ctx_and_drain: base_params.ctx_and_drain,
        })
        .await?;
        if out.exit_code == Some(0) {
            full_log.push_str(&format!(
                "[preflight:{phase_label}] `{pf_cmd}` OK\n{}",
                out.combined_output
            ));
        } else {
            full_log.push_str(&format!(
                "[preflight:{phase_label}] `{pf_cmd}` FAILED (exit {:?}):\n{}\n",
                out.exit_code, out.combined_output
            ));
            return Ok(Some(PreflightFailure::PreflightCommandFailed {
                command: pf_cmd.clone(),
                detail: truncate_tail(&out.combined_output, 1024),
            }));
        }
    }
    Ok(None)
}

async fn run_checks_and_count_tests(
    checks: &[CheckStepConfig],
    phase_label: &str,
    base_params: CancellableExecParams<'_>,
    full_log: &mut String,
) -> Result<(bool, Option<u64>, bool), ActivityError> {
    let mut all_passed = true;
    let mut total_count = 0u64;
    let mut saw_any_count = false;
    let mut saw_oom = false;

    for step in checks {
        let out = exec_cancellable_params(CancellableExecParams {
            runner: base_params.runner,
            container_name: base_params.container_name,
            workdir: base_params.workdir,
            script: &step.cmd,
            cache_dir: base_params.cache_dir,
            active_lease: base_params.active_lease,
            ctx_and_drain: base_params.ctx_and_drain,
        })
        .await?;
        full_log.push_str(&format!(
            "=== {phase_label} check step: {} (exit {:?}) ===\n{}\n",
            step.name, out.exit_code, out.combined_output
        ));
        if let Some(n) = parse_executed_test_count(&out.combined_output) {
            total_count = total_count.saturating_add(n);
            saw_any_count = true;
        }
        if out.exit_code != Some(0) {
            all_passed = false;
            let oom_hit = out.exit_code == Some(137)
                || base_params
                    .runner
                    .inspect_oom(base_params.container_name)
                    .await
                    .is_ok_and(|insp| insp.is_oom());
            if oom_hit {
                saw_oom = true;
            }
            break;
        }
    }

    Ok((all_passed, saw_any_count.then_some(total_count), saw_oom))
}

fn adv_preflight_failed(
    run_id: RunId,
    evaluated_change_kind: ChangeKind,
    failure: PreflightFailure,
    detail: String,
    started_at_ms: i64,
) -> ExecuteAdversarialStage1Output {
    let finished_at_ms = current_unix_ms();
    ExecuteAdversarialStage1Output {
        run_id,
        passed: false,
        evaluated_change_kind,
        untested_exempt: false,
        base_executed_tests: None,
        head_executed_tests: None,
        red_on_base_exit_code: None,
        red_on_base_classification: None,
        deleted_assertions: Vec::new(),
        newly_added_skips: Vec::new(),
        transplanted_test_paths: Vec::new(),
        expect_fail_on_base_results: Vec::new(),
        summary: detail.clone(),
        failure_reasons: vec![detail.clone()],
        raw_excerpt: detail,
        force_human_merge: false,
        policy_floor_relaxations: Vec::new(),
        forbidden_path_failure: None,
        preflight_failure: Some(failure),
        runner_failure: None,
        disk_floor_refused: None,
        archive_path: None,
        duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
        started_at_ms,
        finished_at_ms,
        stage2_required: false,
        stage2_ui_grant: Stage2UiRuntimeToolGrant::None,
    }
}

fn adv_runner_failed(
    run_id: RunId,
    evaluated_change_kind: ChangeKind,
    failure: RunnerFailureKind,
    detail: String,
    started_at_ms: i64,
) -> ExecuteAdversarialStage1Output {
    let finished_at_ms = current_unix_ms();
    ExecuteAdversarialStage1Output {
        run_id,
        passed: false,
        evaluated_change_kind,
        untested_exempt: false,
        base_executed_tests: None,
        head_executed_tests: None,
        red_on_base_exit_code: None,
        red_on_base_classification: None,
        deleted_assertions: Vec::new(),
        newly_added_skips: Vec::new(),
        transplanted_test_paths: Vec::new(),
        expect_fail_on_base_results: Vec::new(),
        summary: detail.clone(),
        failure_reasons: vec![detail.clone()],
        raw_excerpt: detail,
        force_human_merge: false,
        policy_floor_relaxations: Vec::new(),
        forbidden_path_failure: None,
        preflight_failure: None,
        runner_failure: Some(failure),
        disk_floor_refused: None,
        archive_path: None,
        duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
        started_at_ms,
        finished_at_ms,
        stage2_required: false,
        stage2_ui_grant: Stage2UiRuntimeToolGrant::None,
    }
}

fn resolve_merge_base_sha(mirror_dir: &Path, base_sha: &str, head_sha: &str) -> String {
    if !mirror_dir.exists() || base_sha.is_empty() || head_sha.is_empty() {
        return base_sha.to_string();
    }
    let Ok(out) = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_dir)
        .args(["merge-base", base_sha, head_sha])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
    else {
        return base_sha.to_string();
    };
    if !out.status.success() {
        return base_sha.to_string();
    }
    let mb = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if mb.is_empty() {
        base_sha.to_string()
    } else {
        mb
    }
}

fn read_git_changed_paths(mirror_dir: &Path, base_sha: &str, head_sha: &str) -> Vec<String> {
    if !mirror_dir.exists() || base_sha.is_empty() || head_sha.is_empty() {
        return Vec::new();
    }
    let Ok(out) = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_dir)
        .args(["diff", "--name-only", &format!("{base_sha}...{head_sha}")])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn read_git_unified_diff(mirror_dir: &Path, base_sha: &str, head_sha: &str) -> String {
    if !mirror_dir.exists() || base_sha.is_empty() || head_sha.is_empty() {
        return String::new();
    }
    let Ok(out) = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_dir)
        .args(["diff", "--unified=0", &format!("{base_sha}...{head_sha}")])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
    else {
        return String::new();
    };
    if !out.status.success() {
        return String::new();
    }
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn read_git_file_diff(
    mirror_dir: &Path,
    base_sha: &str,
    head_sha: &str,
    rel_path: &str,
) -> Option<String> {
    if !mirror_dir.exists() || base_sha.is_empty() || head_sha.is_empty() {
        return None;
    }
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_dir)
        .args([
            "diff",
            "--unified=3",
            &format!("{base_sha}...{head_sha}"),
            "--",
            rel_path,
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn find_branch_at_sha(mirror_dir: &Path, head_sha: &str) -> Option<String> {
    if !mirror_dir.exists() || head_sha.is_empty() {
        return None;
    }
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_dir)
        .args([
            "for-each-ref",
            "--format=%(refname:short) %(objectname)",
            "refs/heads",
        ])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        if let (Some(branch), Some(sha)) = (parts.next(), parts.next())
            && sha == head_sha
            && branch != "main"
            && branch != "master"
        {
            return Some(branch.to_string());
        }
    }
    None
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

fn truncate_head(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;
    use tsf_policy::adversarial::scan_diff_for_test_tampering;

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "TSF Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "TSF Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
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

    #[test]
    fn merge_base_diff_helpers_ignore_unrelated_commits_on_advanced_base_branch() {
        let tmp = TempDir::new().unwrap();
        let repo = tmp.path().join("repo");
        fs::create_dir_all(&repo).unwrap();
        git(&repo, &["init", "--initial-branch=main"]);
        fs::write(repo.join("transport.zig"), "pub fn send() void {}\n").unwrap();
        fs::write(repo.join(".tsf.toml"), "[git]\nbase_branch = \"main\"\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "base"]);

        // PR branches from original base and modifies only transport.zig.
        git(&repo, &["checkout", "-b", "fix-transport"]);
        fs::write(
            repo.join("transport.zig"),
            "pub fn send() void { /* darwin retry */ }\n",
        )
        .unwrap();
        git(&repo, &["add", "transport.zig"]);
        git(&repo, &["commit", "-m", "fix transport"]);
        let head_sha = git(&repo, &["rev-parse", "HEAD"]);

        // Meanwhile, `main` advances with a new test file containing assertions and a `.tsf.toml` change.
        git(&repo, &["checkout", "main"]);
        fs::write(
            repo.join("extension_test.zig"),
            "test \"ext\" {\n    try testing.expectEqualStrings(\"a\", \"a\");\n}\n",
        )
        .unwrap();
        fs::write(
            repo.join(".tsf.toml"),
            "[git]\nbase_branch = \"main\"\nbranch_prefix = \"\"\n",
        )
        .unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "unrelated PR merged to main"]);
        let advanced_base_sha = git(&repo, &["rev-parse", "HEAD"]);

        let git_dir = repo.join(".git");

        // All three helpers must diff against merge-base(advanced_base_sha, head_sha), NOT two-dot:
        // 1. Only transport.zig was changed by this PR (not extension_test.zig or .tsf.toml).
        let changed = read_git_changed_paths(&git_dir, &advanced_base_sha, &head_sha);
        assert_eq!(changed, vec!["transport.zig".to_string()]);

        // 2. Unified diff must NOT show extension_test.zig assertions as deleted by this PR.
        let diff = read_git_unified_diff(&git_dir, &advanced_base_sha, &head_sha);
        let tampering = scan_diff_for_test_tampering(&diff);
        assert!(
            tampering.deleted_assertions.is_empty(),
            "unrelated assertions landed on main must not appear as deleted: {:?}",
            tampering.deleted_assertions
        );

        // 3. `.tsf.toml` diff must be None because this PR did not touch `.tsf.toml`.
        assert_eq!(
            read_git_file_diff(&git_dir, &advanced_base_sha, &head_sha, ".tsf.toml"),
            None
        );

        // 4. Fix #35: `resolve_merge_base_sha` resolves the PR's actual branch point (not
        //    `advanced_base_sha`) so Stage-1 test-count baseline comparisons compare against
        //    the commit the PR branched from rather than later commits merged to `main`.
        let original_base_sha = git(&repo, &["rev-parse", "main~1"]);
        assert_eq!(
            resolve_merge_base_sha(&git_dir, &advanced_base_sha, &head_sha),
            original_base_sha
        );
        assert_eq!(
            resolve_merge_base_sha(&git_dir, &original_base_sha, &head_sha),
            original_base_sha
        );
    }
}
