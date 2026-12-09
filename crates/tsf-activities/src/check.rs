//! Live `ExecuteCheckRun`, `ReapAndClassifyOrphanRun`, `LookupBaseCheckCache`,
//! and `PublishCheckEffects` activity executors (Spec §2.1 #2, §2.3, §2.4, ADR-0005, ADR-0008).

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::git_mirror::{BareMirrorStore, CheckoutStreamRequest, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{
    CheckPublishSurface, CreateCheckRunRequest, GitHubAppClient, OpsFaultReport, TokenScope,
};
use tsf_adapters::host_checks::{GIB_BYTES, free_bytes_at};
use tsf_adapters::ledger::{
    BaseCheckCacheRow, CiHealthRow, EventInsert, RunFtsEntry, RunRecord, RunsLedger,
};
use tsf_adapters::reaper::{
    ActiveRunLease, current_boot_session_uuid, process_start_time_secs, wipe_active_run_dir,
    write_active_run_lease,
};
use tsf_adapters::runner::{
    DockerContainerSpec, DockerRunner, EgressGuardStatus, RunArchiveManifest,
    write_check_archive_zst,
};
use tsf_adapters::time::{current_unix_secs, current_utc_rfc3339};
use tsf_policy::capacity::runner_pool_as_str;
use tsf_policy::config::RepoConfig;
use tsf_policy::fault::{CheckRunConclusion, FaultCode};
use tsf_policy::triage::{BaseCheckResult, PreflightFailure, RunnerFailureKind};
use tsf_workflows::activities::{
    CheckStepResult, CiHealthKind, DiskFloorRefusal, ExecuteCheckRunInput, ExecuteCheckRunOutput,
    LookupBaseCheckCacheInput, PublishCheckEffectsInput, PublishCheckEffectsOutput,
    ReapOrphanRunInput, ReapOrphanRunOutput,
};

use crate::{OpsAlertSink, github_error_to_activity_error};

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

/// Injectable execution seam for `OrchestratorActivities::{lookup_base_check_cache, publish_check_effects}`.
pub trait CheckEffectsPublisher: Send + Sync {
    fn lookup_base_check_cache<'a>(
        &'a self,
        input: LookupBaseCheckCacheInput,
    ) -> Pin<Box<dyn Future<Output = Result<Option<BaseCheckResult>, ActivityError>> + Send + 'a>>;

    fn publish_check_effects<'a>(
        &'a self,
        input: PublishCheckEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishCheckEffectsOutput, ActivityError>> + Send + 'a>>;
}

/// Configuration for [`OrbStackCheckRunExecutor`].
#[derive(Clone)]
pub struct OrbStackCheckRunConfig {
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub docker: DockerRunner,
    pub free_ssd_floor_gib: u64,
    pub heartbeat_interval: Duration,
    /// Optional override remote URL base for local/test git mirrors (defaults to `https://github.com`).
    pub git_remote_base_url: Option<String>,
    /// Optional GitHub App client used to mint short-lived `contents: read` tokens for private mirror fetch.
    pub github_client: Option<Arc<GitHubAppClient>>,
    /// When `true` (default in production), verifies `DOCKER-USER` `tsf-egress-guard` in Gate-0 preflight.
    pub verify_egress_guard: bool,
    /// When `true` (default in production), syncs bare mirror from remote before streaming checkout.
    pub sync_mirror_before_checkout: bool,
}

impl OrbStackCheckRunConfig {
    pub fn new(state_dir: PathBuf, cache_dir: PathBuf, docker: DockerRunner) -> Self {
        Self {
            state_dir,
            cache_dir,
            docker,
            free_ssd_floor_gib: DEFAULT_FREE_SSD_FLOOR_GIB,
            heartbeat_interval: RUNNER_HEARTBEAT_INTERVAL,
            git_remote_base_url: None,
            github_client: None,
            verify_egress_guard: true,
            sync_mirror_before_checkout: true,
        }
    }
}

/// Production OrbStack Linux `Check` Brake executor (Spec §2.1 #2, ADR-0005, ADR-0008).
pub struct OrbStackCheckRunExecutor {
    cfg: OrbStackCheckRunConfig,
}

impl OrbStackCheckRunExecutor {
    pub fn new(cfg: OrbStackCheckRunConfig) -> Self {
        Self { cfg }
    }

    async fn resolve_git_auth(&self, owner: &str, repo: &str) -> GitAuth {
        let Some(gh) = &self.cfg.github_client else {
            return GitAuth::None;
        };
        let scope = TokenScope::for_repo(repo).with_permission("contents", "read");
        match gh
            .installation_token(owner, &scope, current_unix_secs())
            .await
        {
            Ok(tok) => GitAuth::HttpsBearerToken(tok),
            Err(err) => {
                tracing::warn!(owner, repo, error = %err, "failed to mint contents:read token for mirror sync; attempting unauthenticated fetch");
                GitAuth::None
            }
        }
    }
}

impl CheckRunExecutor for OrbStackCheckRunExecutor {
    fn execute_check<'a>(
        &'a self,
        ctx: ActivityContext,
        input: ExecuteCheckRunInput,
        drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteCheckRunOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let started_at_ms = now_unix_ms();

            // 1. Check host free-SSD floor (`80 GiB` default) BEFORE starting any Runner!
            if let Ok(avail_bytes) = free_bytes_at(&self.cfg.state_dir) {
                let floor_bytes = self.cfg.free_ssd_floor_gib.saturating_mul(GIB_BYTES);
                if avail_bytes < floor_bytes {
                    let avail_gib = avail_bytes / GIB_BYTES;
                    let finished_at_ms = now_unix_ms();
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
                    });
                }
            }

            // 2. Gate-0 preflight: verify OrbStack `DOCKER-USER` `tsf-egress-guard` sentinel!
            if self.cfg.verify_egress_guard {
                match self.cfg.docker.verify_egress_guard().await {
                    Ok(EgressGuardStatus::Verified) => {}
                    Ok(EgressGuardStatus::Missing { missing_rules }) => {
                        let finished_at_ms = now_unix_ms();
                        return Ok(preflight_failed_output(
                            input.run_id,
                            PreflightFailure::EgressGuardMissing,
                            format!(
                                "DOCKER-USER tsf-egress-guard missing: {}",
                                missing_rules.join("; ")
                            ),
                            started_at_ms,
                            finished_at_ms,
                        ));
                    }
                    Err(err) => {
                        let finished_at_ms = now_unix_ms();
                        return Ok(preflight_failed_output(
                            input.run_id,
                            PreflightFailure::EgressGuardMissing,
                            format!("failed to verify DOCKER-USER tsf-egress-guard: {err}"),
                            started_at_ms,
                            finished_at_ms,
                        ));
                    }
                }
            }

            // 3. Sync bare mirror (when configured) and read/validate `<head_sha>:.tsf.toml`.
            let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
            if self.cfg.sync_mirror_before_checkout {
                let remote_url = match &self.cfg.git_remote_base_url {
                    Some(base) => format!("{}/{}/{}.git", base.trim_end_matches('/'), input.owner, input.repo),
                    None => format!("https://github.com/{}/{}.git", input.owner, input.repo),
                };
                let auth = self.resolve_git_auth(&input.owner, &input.repo).await;
                let mut refspecs = input.extra_refspecs.clone();
                if !refspecs.iter().any(|r| r.contains(&input.head_sha)) {
                    refspecs.push(input.head_sha.clone());
                }
                let sync_req = MirrorSyncRequest {
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    remote_url,
                    auth,
                    extra_refspecs: refspecs,
                    target_rev: Some(input.head_sha.clone()),
                };
                let mirrors_clone = mirrors.clone();
                let sync_res = tokio::task::spawn_blocking(move || mirrors_clone.sync_repo(&sync_req))
                    .await
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("mirror sync task panicked: {e}"),
                        )))
                    })?;
                if let Err(err) = sync_res {
                    let finished_at_ms = now_unix_ms();
                    return Ok(runner_failed_output(
                        input.run_id,
                        RunnerFailureKind::StartFailed,
                        format!("bare mirror sync failed: {err}"),
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
            }

            let raw_tsf_toml = match mirrors.read_blob(
                &input.owner,
                &input.repo,
                &input.head_sha,
                ".tsf.toml",
            ) {
                Ok(Some(bytes)) => match String::from_utf8(bytes) {
                    Ok(s) => s,
                    Err(err) => {
                        let finished_at_ms = now_unix_ms();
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
                    let finished_at_ms = now_unix_ms();
                    return Ok(preflight_failed_output(
                        input.run_id,
                        PreflightFailure::InvalidTsfToml(".tsf.toml not found at head_sha".into()),
                        format!(".tsf.toml missing at {}", input.head_sha),
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
                Err(err) => {
                    let finished_at_ms = now_unix_ms();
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
                    let finished_at_ms = now_unix_ms();
                    return Ok(preflight_failed_output(
                        input.run_id,
                        PreflightFailure::InvalidTsfToml(err.to_string()),
                        format!("invalid .tsf.toml: {err}"),
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
            };

            // 4. Stream bare-mirror checkout tar archive (zero host git worktree, zero VirtioFS).
            let checkout_req = CheckoutStreamRequest {
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                commit_sha: input.head_sha.clone(),
                extra_shas: input.base_sha.iter().cloned().collect(),
                workspace_dir_name: Some(input.repo.clone()),
                remote_url: None,
            };
            let mirrors_clone = mirrors.clone();
            let tar_bytes = tokio::task::spawn_blocking(move || {
                let mut buf = Vec::new();
                mirrors_clone
                    .stream_checkout_tar(&checkout_req, &mut buf)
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
                    let finished_at_ms = now_unix_ms();
                    return Ok(runner_failed_output(
                        input.run_id,
                        RunnerFailureKind::StartFailed,
                        format!("checkout tar streaming failed: {err}"),
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
            };

            // 5. Write ephemeral `active-runs/<ulid>/lease.json` and start OrbStack container.
            let container_name = input.run_id.runner_name();
            let pid = std::process::id() as i32;
            let active_lease = ActiveRunLease {
                run_id: input.run_id,
                pgid: pid,
                boot_session_uuid: current_boot_session_uuid().unwrap_or_default(),
                pbi_start_tvsec: process_start_time_secs(pid).ok().flatten().unwrap_or(0),
                runner_kind: "docker".into(),
                runner_id: container_name.clone(),
                created_at_ms: started_at_ms as u64,
            };
            let _ = write_active_run_lease(&self.cfg.cache_dir, &active_lease);

            let container_spec = DockerContainerSpec {
                run_id: input.run_id,
                workitem_id: input.workitem_id.clone(),
                pool: repo_cfg.runner.pool,
                image: self.cfg.docker.config().image.clone(),
                caches: repo_cfg.runner.caches.clone(),
                env: vec![("CI".into(), "true".into()), ("TSF_CHECK".into(), "1".into())],
            };

            if let Err(err) = self.cfg.docker.start_container(&container_spec).await {
                let _ = wipe_active_run_dir(&self.cfg.cache_dir, input.run_id);
                let finished_at_ms = now_unix_ms();
                return Ok(runner_failed_output(
                    input.run_id,
                    RunnerFailureKind::StartFailed,
                    format!("failed to start OrbStack container: {err}"),
                    started_at_ms,
                    finished_at_ms,
                ));
            }

            // Spawn periodic 15s Temporal heartbeat task.
            let hb_ctx = ctx.clone();
            let hb_interval = self.cfg.heartbeat_interval;
            let hb_task = tokio::spawn(async move {
                let mut tick = tokio::time::interval(hb_interval);
                loop {
                    tick.tick().await;
                    let _ = hb_ctx.record_heartbeat("running-check").await;
                }
            });

            let workdir = format!("/workspace/{}", input.repo);
            let mut full_log = String::new();
            let mut step_results = Vec::new();
            let mut failing_step: Option<String> = None;
            let mut failing_exit: Option<i32> = None;
            let mut preflight_failure: Option<PreflightFailure> = None;
            let mut runner_failure: Option<RunnerFailureKind> = None;
            let mut cancelled_err: Option<ActivityError> = None;

            // 6. Stream checkout tar into `/workspace/<repo>` via `docker exec -i`.
            if let Err(err) = self
                .cfg
                .docker
                .stream_tar_to_workspace(&container_name, &tar_bytes)
                .await
            {
                runner_failure = Some(RunnerFailureKind::StartFailed);
                full_log.push_str(&format!("stream_tar_to_workspace failed: {err}\n"));
            }

            // 7. Gate-0 in-Runner `[preflight]` checks (`require_bins` & `commands`).
            if runner_failure.is_none()
                && let Some(pf) = &repo_cfg.preflight
            {
                for bin in &pf.require_bins {
                    let cmd = format!("command -v {}", shell_single_quote(bin));
                    match exec_cancellable(
                        &self.cfg.docker,
                        &container_name,
                        Some(&workdir),
                        &cmd,
                        &ctx,
                        &drain_deadline_expired,
                    )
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
                        match exec_cancellable(
                            &self.cfg.docker,
                            &container_name,
                            Some(&workdir),
                            pf_cmd,
                            &ctx,
                            &drain_deadline_expired,
                        )
                        .await
                        {
                            Ok(out) if out.exit_code == Some(0) => {
                                full_log.push_str(&format!(
                                    "[preflight:cmd] `{pf_cmd}` OK\n{}\n",
                                    out.combined_output
                                ));
                            }
                            Ok(out) => {
                                full_log.push_str(&format!(
                                    "[preflight:cmd] `{pf_cmd}` FAILED (exit {:?}):\n{}\n",
                                    out.exit_code, out.combined_output
                                ));
                                preflight_failure =
                                    Some(PreflightFailure::PreflightCommandFailed {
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

            // 8. Ordered `.tsf.toml` `[[checks]]` execution.
            if runner_failure.is_none() && preflight_failure.is_none() && cancelled_err.is_none() {
                for step in &repo_cfg.checks {
                    let step_start = now_unix_ms();
                    full_log.push_str(&format!("=== check step: {} ===\n$ {}\n", step.name, step.cmd));
                    match exec_cancellable(
                        &self.cfg.docker,
                        &container_name,
                        Some(&workdir),
                        &step.cmd,
                        &ctx,
                        &drain_deadline_expired,
                    )
                    .await
                    {
                        Ok(out) => {
                            let step_dur = now_unix_ms().saturating_sub(step_start) as u64;
                            full_log.push_str(&out.combined_output);
                            if !full_log.ends_with('\n') {
                                full_log.push('\n');
                            }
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
                                // Check OOM via docker inspect OR exit code 137.
                                let oom_hit = out.exit_code == Some(137)
                                    || self
                                        .cfg
                                        .docker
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

            hb_task.abort();

            // 9. Always destroy disposable container and wipe `active-runs/<ulid>/`!
            let _ = self.cfg.docker.remove_container(&container_name).await;
            let _ = wipe_active_run_dir(&self.cfg.cache_dir, input.run_id);

            if let Some(act_err) = cancelled_err {
                return Err(act_err);
            }

            let finished_at_ms = now_unix_ms();
            let duration_ms = finished_at_ms.saturating_sub(started_at_ms) as u64;
            let passed =
                preflight_failure.is_none() && runner_failure.is_none() && failing_step.is_none();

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
            let archive_path = write_check_archive_zst(
                &self.cfg.state_dir,
                input.run_id,
                full_log.as_bytes(),
                &manifest,
            )
            .ok()
            .map(|p| p.check_log_zst.display().to_string());

            Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed,
                check_config_sha,
                flaky_reruns_allowed: repo_cfg.triage.flaky_reruns,
                failing_step,
                exit_code: failing_exit,
                raw_excerpt: truncate_tail(&full_log, MAX_EXCERPT_BYTES),
                preflight_failure,
                runner_failure,
                disk_floor_refused: None,
                duration_ms,
                step_results,
                archive_path,
                started_at_ms,
                finished_at_ms,
            })
        })
    }
}

async fn exec_cancellable(
    docker: &DockerRunner,
    container_name: &str,
    workdir: Option<&str>,
    script: &str,
    ctx: &ActivityContext,
    drain_deadline_expired: &Arc<AtomicBool>,
) -> Result<tsf_adapters::runner::ContainerExecOutput, ActivityError> {
    tokio::select! {
        res = docker.exec_shell(container_name, workdir, script) => {
            res.map_err(|err| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!("docker exec failed: {err}"))
                        .type_name(FaultCode::RunnerReaped.as_str().to_string())
                        .non_retryable(true)
                        .build(),
                ))
            })
        }
        _ = ctx.cancelled() => {
            if drain_deadline_expired.load(Ordering::SeqCst) {
                Err(ActivityError::Application(Box::new(
                    ApplicationFailure::builder(
                        "DrainStalled: RunnerFault:RunnerReaped after Stage-A drain deadline expired",
                    )
                    .type_name(FaultCode::RunnerReaped.as_str().to_string())
                    .non_retryable(true)
                    .build(),
                )))
            } else {
                Err(ActivityError::Cancelled { details: None })
            }
        }
    }
}

/// Production `ReapAndClassifyOrphanRun` executor for OrbStack Linux containers (ADR-0008).
pub struct OrbStackReapOrphanExecutor {
    docker: DockerRunner,
    cache_dir: PathBuf,
}

impl OrbStackReapOrphanExecutor {
    pub fn new(docker: DockerRunner, cache_dir: PathBuf) -> Self {
        Self { docker, cache_dir }
    }
}

impl ReapOrphanRunExecutor for OrbStackReapOrphanExecutor {
    fn reap_and_classify<'a>(
        &'a self,
        input: ReapOrphanRunInput,
    ) -> Pin<Box<dyn Future<Output = Result<ReapOrphanRunOutput, ActivityError>> + Send + 'a>> {
        Box::pin(async move {
            let name = input.run_id.runner_name();
            let failure_kind = match self.docker.inspect_oom(&name).await {
                Ok(insp) if insp.is_oom() => RunnerFailureKind::RunnerOom,
                _ => RunnerFailureKind::RunnerReaped,
            };
            let removed = self.docker.remove_container(&name).await.is_ok();
            let _ = wipe_active_run_dir(&self.cache_dir, input.run_id);

            Ok(ReapOrphanRunOutput {
                run_id: input.run_id,
                failure_kind,
                container_removed: removed,
                detail: input.error_detail,
            })
        })
    }
}

/// Production retryable `PublishCheckEffects` + `LookupBaseCheckCache` implementation on `orchestrator`.
pub struct LiveCheckEffectsPublisher {
    ledger: Arc<Mutex<RunsLedger>>,
    github: Option<Arc<dyn CheckPublishSurface>>,
    ops_sink: Option<Arc<dyn OpsAlertSink>>,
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
            ops_sink,
        }
    }
}

impl CheckEffectsPublisher for LiveCheckEffectsPublisher {
    fn lookup_base_check_cache<'a>(
        &'a self,
        input: LookupBaseCheckCacheInput,
    ) -> Pin<Box<dyn Future<Output = Result<Option<BaseCheckResult>, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
            let row = guard
                .get_base_check_cache(&input.repo, &input.base_sha, &input.check_config_sha)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("base_check_cache lookup failed: {e}"),
                    )))
                })?;
            Ok(row.map(|r| {
                if r.passed {
                    BaseCheckResult::Passed
                } else {
                    BaseCheckResult::Failed {
                        failing_step: r.failing_step,
                        failure_sig_hash: r.failure_sig_hash,
                    }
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
                now_unix_ms()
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
                        output_text: (!input.excerpt.is_empty()).then(|| {
                            format!("```\n{}\n```", truncate_tail(&input.excerpt, 8192))
                        }),
                    };
                    let created = gh
                        .create_check_run(&input.owner, &input.repo, &req)
                        .await
                        .map_err(|err| github_error_to_activity_error("create_check_run", err))?;
                    check_run_id = Some(created.id);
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
            let base_cache_written = {
                let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
                let record = RunRecord {
                    run_ulid: input.run_id.to_string(),
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    repo: repo_slug.clone(),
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
                guard
                    .upsert_run(&record, Some(&fts))
                    .map_err(|e| ledger_activity_err("upsert_run", e))?;

                guard
                    .record_ci_health(&CiHealthRow {
                        sighting_id: 0,
                        project_id: input.project_id.clone(),
                        repo: repo_slug.clone(),
                        step_name: input
                            .failing_step
                            .clone()
                            .unwrap_or_else(|| "tsf/check".into()),
                        event_kind: input.ci_health_kind.as_str().into(),
                        duration_ms: input.duration_ms as i64,
                        failure_sig_hash: input.failure_sig_hash.clone(),
                        fault_code: input.fault_code.map(|c| c.as_str().into()),
                        run_ulid: input.run_id.to_string(),
                        recorded_at_ms: now_ms,
                    })
                    .map_err(|e| ledger_activity_err("record_ci_health", e))?;

                let wrote_base = if input.is_base_check {
                    guard
                        .put_base_check_cache(&BaseCheckCacheRow {
                            repo: repo_slug.clone(),
                            base_sha: input.head_sha.clone(),
                            check_config_sha: input.check_config_sha.clone(),
                            passed: input.conclusion == CheckRunConclusion::Success,
                            failing_step: input.failing_step.clone(),
                            failure_sig_hash: input.failure_sig_hash.clone(),
                            run_ulid: input.run_id.to_string(),
                            recorded_at_ms: now_ms,
                        })
                        .map_err(|e| ledger_activity_err("put_base_check_cache", e))?;
                    true
                } else {
                    false
                };

                // Record structured event (`flake-sighting@1` or `check-failure@1`).
                if matches!(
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
                        "failing_step": input.failing_step,
                        "failure_sig_hash": input.failure_sig_hash,
                        "summary": input.summary,
                    })
                    .to_string();
                    let _ = guard.append_event(&EventInsert {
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
                    });
                }

                wrote_base
            };

            // 3. Global `tsf:ops` alert + `terminal-notifier` when triggered (e.g., DiskFloorRefused / AutonomyDemoted).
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

            Ok(PublishCheckEffectsOutput {
                run_id: input.run_id,
                check_run_id,
                ledger_recorded: true,
                base_cache_written,
                pinned_comment_id,
            })
        })
    }
}

fn ledger_activity_err(op: &str, err: tsf_adapters::ledger::LedgerError) -> ActivityError {
    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
        "runs-ledger.db {op} failed: {err}"
    ))))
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
    }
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

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
