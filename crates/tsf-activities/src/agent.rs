//! Live `ExecuteAgentRun` activity executor (`maximum_attempts = 1`, `15s` heartbeat / `60s`
//! timeout, Gemini-first routing across `standard` & `heavy` tiers, two-stage deadline yield,
//! zero-port `tsf-mcp-relay` + 5-tool `HostMcpBroker`, and atomic host fsync before Runner
//! teardown — Spec §1.5, ADR-0006, ADR-0008, ADR-0011).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use tokio::io::AsyncReadExt as _;
use tokio::process::Command as TokioCommand;
use tokio::sync::mpsc;
use tsf_adapters::git_mirror::{BareMirrorStore, CheckoutStreamRequest, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{GitHubAppClient, TokenScope};
use tsf_adapters::harness::{
    AgyHarness, ClaudeHarness, Harness, HarnessRunOutput, extract_fallback_proposal,
};
use tsf_adapters::host_checks::{GIB_BYTES, free_bytes_at};
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::{QuotaSnapshotRow, RunsLedger};
use tsf_adapters::mcp_broker::{
    BrokerContextData, DockerGuestFileReader, DockerGuestProposalValidator, GUEST_RELAY_BIN_PATH,
    GUEST_RELAY_SOCK_PATH, HostMcpBroker, HostMcpBrokerConfig, McpRelaySession,
    locate_or_build_linux_musl_relay_binary,
};
use tsf_adapters::reaper::{
    ActiveRunLease, current_boot_session_uuid, process_start_time_secs, wipe_active_run_dir,
    write_active_run_lease,
};
use tsf_adapters::runner::{
    AgentArchiveInput, DockerContainerSpec, DockerRunner, EgressGuardStatus, RunArchiveManifest,
    write_agent_archive_atomic,
};
use tsf_adapters::stage_home::{
    AgyUsageRunner, GUEST_AGY_LOG_PATH, GUEST_CLAUDE_MCP_PATH, GUEST_CLAUDE_SETTINGS_PATH,
    GUEST_HOOKS_NDJSON_PATH, GUEST_RUNNER_HOME, GUEST_SYSTEM_PROMPT_PATH, HostAgyUsageRunner,
    StageRunnerHomeRequest, build_agy_workspace_hooks_json, build_agy_workspace_mcp_json,
    build_claude_mcp_json, build_claude_settings_json, preflight_agy_quota, stage_runner_home,
};
use tsf_adapters::time::current_unix_secs;
use tsf_policy::config::RepoConfig;
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::harness::{
    AgyInvocationSpec, ClaudeInvocationSpec, CommandSpec, HarnessAvailability, HarnessKind,
    HarnessOutcome, QuotaPool, QuotaReserves, QuotaSnapshot, RoutingError, UsageStats,
    build_agy_command, build_claude_command, select_harness,
};
use tsf_policy::id::RunId;
use tsf_policy::mcp::{
    DEFAULT_MAX_SCREENSHOTS, RunProposal, SubmitProposalParams, validate_proposal_structure,
};
use tsf_policy::triage::RunnerFailureKind;
use tsf_workflows::activities::{DiskFloorRefusal, ExecuteAgentRunInput, ExecuteAgentRunOutput};

/// Default Temporal heartbeat interval for `ExecuteAgentRun` (`15s`, Spec §1.5 / Issue #30).
pub const AGENT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// Default `SIGINT` grace period before escalating to `SIGTERM` at deadline `T` (`10s`, Spec §1.5).
pub const DEFAULT_SIGINT_GRACE: Duration = Duration::from_secs(10);

/// Default host free-SSD floor (`80 GiB`, Spec §1.4).
pub const DEFAULT_AGENT_FREE_SSD_FLOOR_GIB: u64 = 80;

/// Default agent Run wall-clock budget (`25m`, clamped to `<= 40m`).
pub const DEFAULT_AGENT_TIMEOUT_MINUTES: u32 = 25;

/// Maximum git bundle size streamed out of a Runner (`64 MiB`).
const MAX_BUNDLE_STREAM_BYTES: usize = 64 * 1024 * 1024;

/// Maximum `/run/hooks.ndjson` size streamed out of a Runner (`4 MiB`).
const MAX_HOOKS_LOG_BYTES: usize = 4 * 1024 * 1024;

/// Injectable execution seam for `RunnerActivities::execute_agent_run`.
pub trait AgentRunExecutor: Send + Sync {
    fn execute_agent<'a>(
        &'a self,
        ctx: ActivityContext,
        input: ExecuteAgentRunInput,
        drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteAgentRunOutput, ActivityError>> + Send + 'a>>;
}

/// Captured output & signal trace from [`run_child_with_deadline_yield`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadlineYieldOutcome {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<i32>,
    pub deadline_exceeded: bool,
    pub sent_sigint: bool,
    pub sent_sigterm: bool,
}

/// Execute `cmd` with a hard `deadline_budget`, sending `SIGINT` first and waiting `sigint_grace`
/// (`10s` in production) before escalating to `SIGTERM` (Spec §1.5, ADR-0006).
pub async fn run_child_with_deadline_yield(
    mut cmd: TokioCommand,
    deadline_budget: Duration,
    sigint_grace: Duration,
) -> Result<DeadlineYieldOutcome, std::io::Error> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut out) = stdout_pipe {
            let _ = out.read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(ref mut err) = stderr_pipe {
            let _ = err.read_to_end(&mut buf).await;
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let mut deadline_exceeded = false;
    let mut sent_sigint = false;
    let mut sent_sigterm = false;

    let status = match tokio::time::timeout(deadline_budget, child.wait()).await {
        Ok(res) => res?,
        Err(_) => {
            deadline_exceeded = true;
            if let Some(pid) = child.id() {
                sent_sigint = true;
                send_unix_signal(pid, libc::SIGINT);
            }
            match tokio::time::timeout(sigint_grace, child.wait()).await {
                Ok(res) => res?,
                Err(_) => {
                    if let Some(pid) = child.id() {
                        sent_sigterm = true;
                        send_unix_signal(pid, libc::SIGTERM);
                    }
                    match tokio::time::timeout(Duration::from_secs(2), child.wait()).await {
                        Ok(res) => res?,
                        Err(_) => {
                            let _ = child.kill().await;
                            child.wait().await?
                        }
                    }
                }
            }
        }
    };

    let stdout = stdout_task.await.unwrap_or_default();
    let stderr = stderr_task.await.unwrap_or_default();

    Ok(DeadlineYieldOutcome {
        stdout,
        stderr,
        exit_code: status.code(),
        deadline_exceeded,
        sent_sigint,
        sent_sigterm,
    })
}

fn send_unix_signal(pid: u32, sig: libc::c_int) {
    if let Ok(raw_pid) = i32::try_from(pid)
        && raw_pid > 0
    {
        // SAFETY: Sending SIGINT/SIGTERM to a direct child PID owned by this process.
        unsafe {
            libc::kill(raw_pid, sig);
        }
    }
}

/// Configuration for [`OrbStackAgentRunExecutor`].
#[derive(Clone)]
pub struct OrbStackAgentRunConfig {
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub host_home_dir: PathBuf,
    pub docker: DockerRunner,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub free_ssd_floor_gib: u64,
    pub heartbeat_interval: Duration,
    pub sigint_grace: Duration,
    pub max_concurrent_agy: u32,
    pub max_concurrent_claude: u32,
    pub quota_reserves: QuotaReserves,
    pub git_remote_base_url: Option<String>,
    pub github_client: Option<Arc<GitHubAppClient>>,
    pub secret_store: Option<Arc<dyn SecretStore>>,
    pub agy_usage_runner: Arc<dyn AgyUsageRunner>,
    pub verify_egress_guard: bool,
    pub sync_mirror_before_checkout: bool,
    /// Optional deterministic in-container shell script replacing the real `agy`/`claude` binary
    /// invocation (for deterministic OrbStack host integration testing without spending LLM tokens).
    pub override_guest_cli_script: Option<String>,
    /// Optional wall-clock deadline override in seconds (for fast tests).
    pub deadline_budget_override: Option<Duration>,
}

impl OrbStackAgentRunConfig {
    pub fn new(
        state_dir: PathBuf,
        cache_dir: PathBuf,
        host_home_dir: PathBuf,
        docker: DockerRunner,
        ledger: Arc<Mutex<RunsLedger>>,
    ) -> Self {
        Self {
            state_dir,
            cache_dir,
            host_home_dir,
            docker,
            ledger,
            free_ssd_floor_gib: DEFAULT_AGENT_FREE_SSD_FLOOR_GIB,
            heartbeat_interval: AGENT_HEARTBEAT_INTERVAL,
            sigint_grace: DEFAULT_SIGINT_GRACE,
            max_concurrent_agy: 2,
            max_concurrent_claude: 2,
            quota_reserves: QuotaReserves::default(),
            git_remote_base_url: None,
            github_client: None,
            secret_store: None,
            agy_usage_runner: Arc::new(HostAgyUsageRunner::default()),
            verify_egress_guard: true,
            sync_mirror_before_checkout: true,
            override_guest_cli_script: None,
            deadline_budget_override: None,
        }
    }
}

/// Production OrbStack Linux `ExecuteAgentRun` executor (Spec §1.5, ADR-0006, ADR-0011).
pub struct OrbStackAgentRunExecutor {
    cfg: OrbStackAgentRunConfig,
}

impl OrbStackAgentRunExecutor {
    pub fn new(cfg: OrbStackAgentRunConfig) -> Self {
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
                tracing::warn!(owner, repo, error = %err, "failed to mint contents:read token for mirror sync");
                GitAuth::None
            }
        }
    }

    async fn build_harness_availability(
        &self,
        input: &ExecuteAgentRunInput,
        now_ms: u64,
    ) -> HarnessAvailability {
        let mut quotas = BTreeMap::new();

        // 1. Mutex-serialized `agy usage --json` preflight + `runs-ledger.db` recording.
        match preflight_agy_quota(
            &self.cfg.state_dir,
            Some(input.run_id),
            self.cfg.agy_usage_runner.as_ref(),
            &self.cfg.ledger,
            now_ms,
        )
        .await
        {
            Ok(agy_snaps) => {
                for (pool, snap) in agy_snaps {
                    quotas.insert(pool, snap);
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "agy usage preflight unavailable; checking ledger snapshots");
                let guard = self.cfg.ledger.lock().expect("poisoned ledger lock");
                for pool in [QuotaPool::AgyGemini, QuotaPool::Agy3p] {
                    if let Ok(Some(row)) = guard.latest_quota_snapshot(pool.as_str()) {
                        quotas.insert(pool, ledger_row_to_snapshot(pool, row));
                    }
                }
            }
        }

        // 2. Check latest `claude:max` quota snapshot from `runs-ledger.db` (if present).
        {
            let guard = self.cfg.ledger.lock().expect("poisoned ledger lock");
            if let Ok(Some(row)) = guard.latest_quota_snapshot(QuotaPool::ClaudeMax.as_str()) {
                quotas.insert(
                    QuotaPool::ClaudeMax,
                    ledger_row_to_snapshot(QuotaPool::ClaudeMax, row),
                );
            }
        }

        HarnessAvailability {
            agy_in_flight: input.agy_in_flight,
            claude_in_flight: input.claude_in_flight,
            max_concurrent_agy: self.cfg.max_concurrent_agy,
            max_concurrent_claude: self.cfg.max_concurrent_claude,
            quotas,
            reserves: self.cfg.quota_reserves,
        }
    }

    /// Execute an Agent Run directly (used by both Temporal `AgentRunExecutor` and host integration tests).
    pub async fn run_without_temporal_ctx(
        &self,
        input: ExecuteAgentRunInput,
        ctx_and_drain: Option<(ActivityContext, Arc<AtomicBool>)>,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        let started_at_ms = now_unix_ms();

        // 1. Check host free-SSD floor (`80 GiB` default) BEFORE starting any Runner.
        if let Ok(avail_bytes) = free_bytes_at(&self.cfg.state_dir) {
            let floor_bytes = self.cfg.free_ssd_floor_gib.saturating_mul(GIB_BYTES);
            if avail_bytes < floor_bytes {
                let avail_gib = avail_bytes / GIB_BYTES;
                let finished_at_ms = now_unix_ms();
                return Ok(failed_agent_output(
                    input.run_id,
                    None,
                    None,
                    FailureBucket::RunnerFault,
                    FaultCode::DiskFloorRefused,
                    format!(
                        "DiskFloorRefused: {avail_gib} GiB free < {} GiB floor",
                        self.cfg.free_ssd_floor_gib
                    ),
                    None,
                    None,
                    Some(DiskFloorRefusal {
                        available_gib: avail_gib,
                        floor_gib: self.cfg.free_ssd_floor_gib,
                    }),
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        }

        // 2. Serialized quota preflight & Gemini-first routing across standard/heavy/cross-family tiers.
        let availability = self
            .build_harness_availability(&input, started_at_ms as u64)
            .await;
        let selected = match select_harness(input.tier, &availability) {
            Ok(candidate) => candidate,
            Err(RoutingError::QuotaExhausted { earliest_reset_ms }) => {
                let finished_at_ms = now_unix_ms();
                return Ok(failed_agent_output(
                    input.run_id,
                    None,
                    None,
                    FailureBucket::PolicyStop,
                    FaultCode::QuotaExhausted,
                    "all eligible harness quota pools are exhausted or below reserve".into(),
                    earliest_reset_ms,
                    None,
                    None,
                    started_at_ms,
                    finished_at_ms,
                ));
            }
            Err(RoutingError::ConcurrencySaturated) => {
                let finished_at_ms = now_unix_ms();
                return Ok(failed_agent_output(
                    input.run_id,
                    None,
                    None,
                    FailureBucket::TransientInfra,
                    FaultCode::UpstreamOverloaded,
                    "all eligible harnesses are currently at concurrency capacity".into(),
                    None,
                    None,
                    None,
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        };

        // 3. Gate-0 preflight: verify OrbStack `DOCKER-USER` `tsf-egress-guard` sentinel.
        if self.cfg.verify_egress_guard {
            match self.cfg.docker.verify_egress_guard().await {
                Ok(EgressGuardStatus::Verified) => {}
                Ok(EgressGuardStatus::Missing { missing_rules }) => {
                    let finished_at_ms = now_unix_ms();
                    return Ok(failed_agent_output(
                        input.run_id,
                        Some(selected.harness),
                        Some(selected.model),
                        FailureBucket::PolicyStop,
                        FaultCode::CiRefused,
                        format!(
                            "DOCKER-USER tsf-egress-guard missing: {}",
                            missing_rules.join("; ")
                        ),
                        None,
                        None,
                        None,
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
                Err(err) => {
                    let finished_at_ms = now_unix_ms();
                    return Ok(failed_agent_output(
                        input.run_id,
                        Some(selected.harness),
                        Some(selected.model),
                        FailureBucket::PolicyStop,
                        FaultCode::CiRefused,
                        format!("failed to verify DOCKER-USER tsf-egress-guard: {err}"),
                        None,
                        None,
                        None,
                        started_at_ms,
                        finished_at_ms,
                    ));
                }
            }
        }

        // 4. Sync bare mirror (when enabled), parse `.tsf.toml`, and stream checkout tar.
        let checkout_sha = input
            .head_sha
            .clone()
            .unwrap_or_else(|| input.base_sha.clone());
        let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
        if self.cfg.sync_mirror_before_checkout {
            let remote_url = match &self.cfg.git_remote_base_url {
                Some(base) => format!(
                    "{}/{}/{}.git",
                    base.trim_end_matches('/'),
                    input.owner,
                    input.repo
                ),
                None => format!("https://github.com/{}/{}.git", input.owner, input.repo),
            };
            let auth = self.resolve_git_auth(&input.owner, &input.repo).await;
            let mut refspecs = input.extra_refspecs.clone();
            if !refspecs.iter().any(|r| r.contains(&checkout_sha)) {
                refspecs.push(checkout_sha.clone());
            }
            let sync_req = MirrorSyncRequest {
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                remote_url,
                auth,
                extra_refspecs: refspecs,
                target_rev: Some(checkout_sha.clone()),
            };
            let mirrors_clone = mirrors.clone();
            let sync_res = tokio::task::spawn_blocking(move || mirrors_clone.sync_repo(&sync_req))
                .await
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("mirror sync panicked: {e}"),
                    )))
                })?;
            if let Err(err) = sync_res {
                let finished_at_ms = now_unix_ms();
                return Ok(failed_agent_output(
                    input.run_id,
                    Some(selected.harness),
                    Some(selected.model),
                    FailureBucket::RunnerFault,
                    FaultCode::StartFailed,
                    format!("bare mirror sync failed: {err}"),
                    None,
                    Some(RunnerFailureKind::StartFailed),
                    None,
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        }

        let repo_cfg = mirrors
            .read_blob(&input.owner, &input.repo, &checkout_sha, ".tsf.toml")
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| RepoConfig::from_toml_str(&s).ok());

        let caches = repo_cfg
            .as_ref()
            .map(|c| c.runner.caches.clone())
            .unwrap_or_default();
        let max_screenshots = input
            .max_screenshots
            .map(|v| v as usize)
            .or_else(|| {
                repo_cfg
                    .as_ref()
                    .and_then(|c| c.evidence.as_ref())
                    .map(|e| e.max_screenshots as usize)
            })
            .unwrap_or(DEFAULT_MAX_SCREENSHOTS);

        let checkout_req = CheckoutStreamRequest {
            owner: input.owner.clone(),
            repo: input.repo.clone(),
            commit_sha: checkout_sha.clone(),
            extra_shas: if checkout_sha != input.base_sha {
                vec![input.base_sha.clone()]
            } else {
                vec![]
            },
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
                "checkout tar panicked: {e}"
            ))))
        })?;
        let tar_bytes = match tar_bytes {
            Ok(b) => b,
            Err(err) => {
                let finished_at_ms = now_unix_ms();
                return Ok(failed_agent_output(
                    input.run_id,
                    Some(selected.harness),
                    Some(selected.model),
                    FailureBucket::RunnerFault,
                    FaultCode::StartFailed,
                    format!("checkout tar streaming failed: {err}"),
                    None,
                    Some(RunnerFailureKind::StartFailed),
                    None,
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        };

        // 5. Locate/cross-compile static `aarch64-unknown-linux-musl` `tsf-mcp-relay`.
        let relay_bin_bytes = match tokio::task::spawn_blocking(|| {
            let path = locate_or_build_linux_musl_relay_binary()?;
            std::fs::read(path).map_err(tsf_adapters::mcp_broker::RelayError::from)
        })
        .await
        .map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "relay build task panicked: {e}"
            ))))
        })? {
            Ok(b) => b,
            Err(err) => {
                let finished_at_ms = now_unix_ms();
                return Ok(failed_agent_output(
                    input.run_id,
                    Some(selected.harness),
                    Some(selected.model),
                    FailureBucket::RunnerFault,
                    FaultCode::StartFailed,
                    format!("failed to prepare linux-musl tsf-mcp-relay: {err}"),
                    None,
                    Some(RunnerFailureKind::StartFailed),
                    None,
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        };

        // 6. Stage dereferenced operator home & credentials (`StagedRunnerHome` wipes on Drop!).
        let staged_home = match stage_runner_home(&StageRunnerHomeRequest {
            run_id: input.run_id,
            harness: selected.harness,
            host_home_dir: self.cfg.host_home_dir.clone(),
            state_dir: self.cfg.state_dir.clone(),
            cache_dir: self.cfg.cache_dir.clone(),
            secret_store: self.cfg.secret_store.as_deref(),
            system_prompt: input.system_prompt.clone(),
        }) {
            Ok(s) => s,
            Err(err) => {
                let _ = wipe_active_run_dir(&self.cfg.cache_dir, input.run_id);
                let finished_at_ms = now_unix_ms();
                return Ok(failed_agent_output(
                    input.run_id,
                    Some(selected.harness),
                    Some(selected.model),
                    FailureBucket::PolicyStop,
                    FaultCode::AuthFailed,
                    format!("StageRunnerHome failed: {err}"),
                    None,
                    None,
                    None,
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        };

        let home_tar_bytes = match staged_home.create_home_tar_bytes() {
            Ok(b) => b,
            Err(err) => {
                drop(staged_home);
                let _ = wipe_active_run_dir(&self.cfg.cache_dir, input.run_id);
                let finished_at_ms = now_unix_ms();
                return Ok(failed_agent_output(
                    input.run_id,
                    Some(selected.harness),
                    Some(selected.model),
                    FailureBucket::RunnerFault,
                    FaultCode::StartFailed,
                    format!("failed to tar staged runner home: {err}"),
                    None,
                    Some(RunnerFailureKind::StartFailed),
                    None,
                    started_at_ms,
                    finished_at_ms,
                ));
            }
        };

        // 7. Write `active-runs/<ulid>/lease.json` and start OrbStack container.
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
            pool: input.pool,
            image: self.cfg.docker.config().image.clone(),
            caches,
            env: vec![],
        };
        if let Err(err) = self.cfg.docker.start_container(&container_spec).await {
            drop(staged_home);
            let _ = wipe_active_run_dir(&self.cfg.cache_dir, input.run_id);
            let finished_at_ms = now_unix_ms();
            return Ok(failed_agent_output(
                input.run_id,
                Some(selected.harness),
                Some(selected.model),
                FailureBucket::RunnerFault,
                FaultCode::StartFailed,
                format!("failed to start OrbStack container: {err}"),
                None,
                Some(RunnerFailureKind::StartFailed),
                None,
                started_at_ms,
                finished_at_ms,
            ));
        }

        // Channel so `record_discovery` triggers an immediate Temporal heartbeat alongside the 15s ticker.
        let (hb_tx, mut hb_rx) = mpsc::unbounded_channel::<String>();
        let hb_task = ctx_and_drain.as_ref().map(|(ctx, _)| {
            let hb_ctx = ctx.clone();
            let hb_interval = self.cfg.heartbeat_interval;
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(hb_interval);
                loop {
                    tokio::select! {
                        _ = tick.tick() => {
                            let _ = hb_ctx.record_heartbeat("running-agent").await;
                        }
                        msg = hb_rx.recv() => {
                            if let Some(detail) = msg {
                                let _ = hb_ctx.record_heartbeat(detail).await;
                            } else {
                                break;
                            }
                        }
                    }
                }
            })
        });

        let workdir = format!("/workspace/{}", input.repo);
        let run_result = self
            .execute_inside_container(
                &input,
                &selected,
                &staged_home,
                &container_name,
                &workdir,
                &tar_bytes,
                &home_tar_bytes,
                &relay_bin_bytes,
                max_screenshots,
                started_at_ms,
                hb_tx,
                ctx_and_drain.as_ref(),
            )
            .await;

        if let Some(t) = hb_task {
            t.abort();
        }

        // ALWAYS destroy container and immediately wipe staged credentials & active-runs/<ulid>/!
        let _ = self.cfg.docker.remove_container(&container_name).await;
        drop(staged_home);
        let _ = wipe_active_run_dir(&self.cfg.cache_dir, input.run_id);

        run_result
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_inside_container(
        &self,
        input: &ExecuteAgentRunInput,
        selected: &tsf_policy::harness::HarnessCandidate,
        staged_home: &tsf_adapters::stage_home::StagedRunnerHome,
        container_name: &str,
        workdir: &str,
        workspace_tar: &[u8],
        home_tar: &[u8],
        relay_bin_bytes: &[u8],
        max_screenshots: usize,
        started_at_ms: i64,
        hb_tx: mpsc::UnboundedSender<String>,
        ctx_and_drain: Option<&(ActivityContext, Arc<AtomicBool>)>,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        let start_fail = |detail: String| {
            let finished = now_unix_ms();
            Ok(failed_agent_output(
                input.run_id,
                Some(selected.harness),
                Some(selected.model.clone()),
                FailureBucket::RunnerFault,
                FaultCode::StartFailed,
                detail,
                None,
                Some(RunnerFailureKind::StartFailed),
                None,
                started_at_ms,
                finished,
            ))
        };

        // 1. Stream workspace checkout tar, static musl `tsf-mcp-relay`, and dereferenced `/home/runner` via `exec -i`.
        if let Err(err) = self
            .cfg
            .docker
            .stream_tar_to_workspace(container_name, workspace_tar)
            .await
        {
            return start_fail(format!("stream_tar_to_workspace failed: {err}"));
        }
        if let Err(err) = self
            .cfg
            .docker
            .stream_file_to_guest(
                container_name,
                GUEST_RELAY_BIN_PATH,
                relay_bin_bytes,
                "0755",
                None,
            )
            .await
        {
            return start_fail(format!("stream tsf-mcp-relay failed: {err}"));
        }
        if let Err(err) = self
            .cfg
            .docker
            .stream_tar_to_path(container_name, GUEST_RUNNER_HOME, home_tar, Some("runner:runner"))
            .await
        {
            return start_fail(format!("stream staged home failed: {err}"));
        }

        // 2. Stream synthesized `/run/{settings.json,mcp.json,system.md,hooks.ndjson,proposal-schema.json}`
        //    and `agy` `<workspace>/<repo>/.agents/{mcp_config.json,hooks.json}` (excluded via `.git/info/exclude`).
        let proposal_schema_json =
            serde_json::to_string(&schemars::schema_for!(SubmitProposalParams))
                .unwrap_or_else(|_| r#"{"type":"object"}"#.into());

        let context_md = input
            .context_markdown
            .clone()
            .unwrap_or_else(|| input.prompt.clone());

        for (path, content, mode) in [
            (
                GUEST_CLAUDE_SETTINGS_PATH,
                build_claude_settings_json(),
                "0644",
            ),
            (GUEST_CLAUDE_MCP_PATH, build_claude_mcp_json(), "0644"),
            (GUEST_SYSTEM_PROMPT_PATH, input.system_prompt.clone(), "0644"),
            ("/run/context/workitem.md", context_md, "0644"),
            (GUEST_HOOKS_NDJSON_PATH, String::new(), "0666"),
            (GUEST_AGY_LOG_PATH, String::new(), "0666"),
            ("/run/proposal-schema.json", proposal_schema_json.clone(), "0644"),
        ] {
            if let Err(err) = self
                .cfg
                .docker
                .stream_file_to_guest(container_name, path, content.as_bytes(), mode, Some("runner:runner"))
                .await
            {
                return start_fail(format!("stream {path} failed: {err}"));
            }
        }

        if selected.harness == HarnessKind::Agy || self.cfg.override_guest_cli_script.is_some() {
            let agents_mcp_path = format!("{workdir}/.agents/mcp_config.json");
            let agents_hooks_path = format!("{workdir}/.agents/hooks.json");
            let _ = self
                .cfg
                .docker
                .stream_file_to_guest(
                    container_name,
                    &agents_mcp_path,
                    build_agy_workspace_mcp_json().as_bytes(),
                    "0644",
                    Some("runner:runner"),
                )
                .await;
            let _ = self
                .cfg
                .docker
                .stream_file_to_guest(
                    container_name,
                    &agents_hooks_path,
                    build_agy_workspace_hooks_json(&input.system_prompt).as_bytes(),
                    "0644",
                    Some("runner:runner"),
                )
                .await;
            // Ensure `.agents/` is excluded from `git status` and never staged.
            let _ = self
                .cfg
                .docker
                .exec_shell(
                    container_name,
                    Some(workdir),
                    "mkdir -p .git/info && (grep -qxF '.agents/' .git/info/exclude 2>/dev/null || echo '.agents/' >> .git/info/exclude)",
                )
                .await;
        }

        // 3. Construct 5-tool `HostMcpBroker` and start zero-port `McpRelaySession` (`TSFMCP01`).
        let broker = HostMcpBroker::new(HostMcpBrokerConfig {
            run_id: input.run_id,
            project_id: input.project_id.clone(),
            role: input.role,
            state_dir: self.cfg.state_dir.clone(),
            max_screenshots,
            immutable_globs: input.immutable_globs.clone(),
            ledger: Arc::clone(&self.cfg.ledger),
            context_data: BrokerContextData::default(),
            guest_files: Arc::new(DockerGuestFileReader::new(
                self.cfg.docker.clone(),
                container_name,
            )),
            proposal_validator: Arc::new(DockerGuestProposalValidator::new(
                self.cfg.docker.clone(),
                container_name,
                workdir,
                &input.base_sha,
            )),
            on_heartbeat: Some(Arc::new(move |detail| {
                let _ = hb_tx.send(detail.to_string());
            })),
        });

        let relay_session = match McpRelaySession::spawn_docker_exec(
            &self.cfg.docker.config().docker_bin,
            container_name,
            Some("runner"),
            GUEST_RELAY_BIN_PATH,
            GUEST_RELAY_SOCK_PATH,
            broker.clone(),
        )
        .await
        {
            Ok(s) => s,
            Err(err) => return start_fail(format!("McpRelaySession startup failed: {err}")),
        };

        // 4. Build exact CLI CommandSpec (`claude -p` or `agy -p=<prompt>`, `--effort high`).
        let timeout_mins = input
            .timeout_minutes
            .unwrap_or(DEFAULT_AGENT_TIMEOUT_MINUTES)
            .clamp(1, 40);
        let budget_secs = u64::from(timeout_mins) * 60;
        let deadline_epoch = current_unix_secs().saturating_add(budget_secs);

        let cmd_spec = match selected.harness {
            HarnessKind::Claude => {
                let mut spec = ClaudeInvocationSpec::new(selected.model.clone(), input.prompt.clone());
                spec.effort = selected.effort;
                spec.append_system_prompt_file = Some(GUEST_SYSTEM_PROMPT_PATH.into());
                spec.mcp_config_path = Some(GUEST_CLAUDE_MCP_PATH.into());
                spec.strict_mcp_config = true;
                spec.settings_path = Some(GUEST_CLAUDE_SETTINGS_PATH.into());
                spec.json_schema = Some(proposal_schema_json);
                spec.plugin_dirs = staged_home.claude_plugin_dirs().to_vec();
                spec.run_deadline_epoch = Some(deadline_epoch);
                if let Some(tok) = staged_home.claude_oauth_token() {
                    spec.extra_env
                        .insert("CLAUDE_CODE_OAUTH_TOKEN".into(), tok.as_str().to_string());
                }
                build_claude_command(&spec)
            }
            HarnessKind::Agy => {
                let mut spec = AgyInvocationSpec::new(
                    selected.model.clone(),
                    budget_secs as u32,
                    input.prompt.clone(),
                );
                spec.effort = selected.effort;
                spec.log_file = Some(GUEST_AGY_LOG_PATH.into());
                spec.json_schema_path = Some("/run/proposal-schema.json".into());
                spec.run_deadline_epoch = Some(deadline_epoch);
                build_agy_command(&spec)
            }
        };

        // 5. Execute CLI inside container as `runner` with two-stage deadline yield (`SIGINT` + `10s` -> `SIGTERM`).
        let deadline_budget = self
            .cfg
            .deadline_budget_override
            .unwrap_or_else(|| Duration::from_secs(budget_secs));
        let cli_exec_res = self
            .run_cli_in_container(
                container_name,
                workdir,
                &cmd_spec,
                deadline_budget,
                ctx_and_drain,
            )
            .await;

        let cli_out = match cli_exec_res {
            Ok(o) => o,
            Err(act_err) => {
                relay_session.shutdown().await;
                return Err(act_err);
            }
        };

        // 6. BEFORE destroying the container:
        //    - Strip ephemeral `.agents/` so zero `.agents/*` ever leaks!
        //    - Extract `workspace-<repo>.bundle` if commits exist ahead of `base_sha`.
        //    - Read `/run/hooks.ndjson`.
        let _ = self
            .cfg
            .docker
            .exec_shell(container_name, Some(workdir), "rm -rf .agents")
            .await;

        let bundle_guest_path = format!("/tmp/workspace-{}.bundle", input.repo);
        let bundle_script = format!(
            "if [ \"$(git rev-list --count {}..HEAD 2>/dev/null || echo 0)\" -gt 0 ]; then git bundle create {} {}..HEAD; fi",
            shell_single_quote(&input.base_sha),
            shell_single_quote(&bundle_guest_path),
            shell_single_quote(&input.base_sha),
        );
        let _ = self
            .cfg
            .docker
            .exec_shell(container_name, Some(workdir), &bundle_script)
            .await;

        let bundle_bytes = self
            .cfg
            .docker
            .read_file_from_guest(container_name, &bundle_guest_path, MAX_BUNDLE_STREAM_BYTES)
            .await
            .ok()
            .filter(|b| !b.is_empty());

        let hooks_bytes = self
            .cfg
            .docker
            .read_file_from_guest(container_name, GUEST_HOOKS_NDJSON_PATH, MAX_HOOKS_LOG_BYTES)
            .await
            .unwrap_or_default();
        let hooks_str = String::from_utf8_lossy(&hooks_bytes).into_owned();

        // Check OOM via docker inspect if non-zero exit.
        let oom_hit = cli_out.exit_code == Some(137)
            || (cli_out.exit_code != Some(0)
                && self
                    .cfg
                    .docker
                    .inspect_oom(container_name)
                    .await
                    .is_ok_and(|insp| insp.is_oom()));

        // Done talking to MCP inside container.
        relay_session.shutdown().await;

        // 7. Parse CLI transcript & hooks via `ClaudeHarness` / `AgyHarness` and persist quota snapshots.
        let finished_at_ms = now_unix_ms();
        let duration_ms = finished_at_ms.saturating_sub(started_at_ms) as u64;

        let harness_input = HarnessRunOutput {
            stdout_ndjson: cli_out.stdout.clone(),
            hooks_ndjson: (!hooks_str.trim().is_empty()).then_some(hooks_str.clone()),
            stderr: cli_out.stderr.clone(),
            exit_code: cli_out.exit_code,
            deadline_exceeded: cli_out.deadline_exceeded,
            observed_at_ms: finished_at_ms as u64,
        };
        let harness_result = match selected.harness {
            HarnessKind::Claude => ClaudeHarness.parse_run(&harness_input),
            HarnessKind::Agy => AgyHarness.parse_run(&harness_input),
        };

        // Record any quota snapshots observed in stream (e.g., Claude `rate_limit_event`) to ledger.
        if !harness_result.quota_snapshots.is_empty() {
            let guard = self.cfg.ledger.lock().expect("poisoned ledger lock");
            for (idx, snap) in harness_result.quota_snapshots.iter().enumerate() {
                let frac = snap
                    .remaining_fraction
                    .unwrap_or(if snap.rejected { 0.0 } else { 1.0 });
                let _ = guard.insert_quota_snapshot(&QuotaSnapshotRow {
                    snapshot_id: format!(
                        "qs-run-{}-{}-{}",
                        input.run_id,
                        snap.pool.as_str().replace(':', "_"),
                        idx
                    ),
                    captured_at_ms: finished_at_ms,
                    pool: snap.pool.as_str().to_string(),
                    remaining_fraction: frac,
                    resets_at_ms: snap.resets_at_ms.map(|v| v as i64),
                    source_run_ulid: Some(input.run_id.to_string()),
                });
            }
        }

        // 8. Resolve final proposal: prefer live-validated HostMcpBroker proposal, else `--json-schema` fallback.
        let staged_artifacts = broker.staged_artifacts();
        let staged_ids_set = staged_artifacts
            .iter()
            .map(|a| a.artifact_id.clone())
            .collect();
        let staged_ids_vec: Vec<String> = staged_artifacts
            .iter()
            .map(|a| a.artifact_id.clone())
            .collect();
        let discoveries_recorded = broker.discoveries_recorded() as u32;

        let mut accepted_proposal = broker.accepted_proposal();
        let mut fallback_error: Option<String> = None;
        if accepted_proposal.is_none() && harness_result.is_success() {
            let parsed_fallback = extract_fallback_proposal::<SubmitProposalParams>(&harness_result)
                .map(|p| p.proposal)
                .or_else(|_| extract_fallback_proposal::<RunProposal>(&harness_result));
            match parsed_fallback {
                Ok(prop) => match validate_proposal_structure(input.role, &prop, &staged_ids_set) {
                    Ok(()) => accepted_proposal = Some(prop),
                    Err(errs) => {
                        fallback_error = Some(format!(
                            "fallback proposal failed validation: {}",
                            errs.join("; ")
                        ));
                    }
                },
                Err(err) => {
                    fallback_error = Some(err.message);
                }
            }
        }

        let (succeeded, failure_bucket, fault_code, error_detail, quota_reset_ms, runner_failure) =
            if oom_hit {
                (
                    false,
                    Some(FailureBucket::RunnerFault),
                    Some(FaultCode::RunnerOom),
                    Some("container killed by OOM (exit 137 / OOMKilled)".into()),
                    None,
                    Some(RunnerFailureKind::RunnerOom),
                )
            } else if let HarnessOutcome::Failure(f) = &harness_result.outcome {
                let detail = if cli_out.stderr.trim().is_empty() {
                    f.message.clone()
                } else {
                    format!("{} (stderr: {})", f.message, cli_out.stderr.trim())
                };
                (
                    false,
                    Some(f.bucket),
                    Some(f.fault_code),
                    Some(detail),
                    f.resets_at_ms,
                    None,
                )
            } else if accepted_proposal.is_some() {
                (true, None, None, None, None, None)
            } else {
                (
                    false,
                    Some(FailureBucket::TaskFailure),
                    Some(FaultCode::SchemaProposalInvalid),
                    fallback_error.or_else(|| {
                        Some("agent exited without submitting a valid proposal".into())
                    }),
                    None,
                    None,
                )
            };

        // 9. Atomically fsync transcript.ndjson.zst, hooks.ndjson, proposal.json,
        //    workspace-<repo>.bundle, and manifest.json on the host BEFORE returning to teardown!
        let proposal_bytes = accepted_proposal
            .as_ref()
            .and_then(|p| serde_json::to_vec_pretty(p).ok());
        let manifest = RunArchiveManifest {
            run_id: input.run_id.to_string(),
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            task: input.role.as_str().to_string(),
            head_sha: input.head_sha.clone(),
            base_sha: Some(input.base_sha.clone()),
            passed: succeeded,
            fault_code: fault_code.map(|c| c.as_str().to_string()),
            duration_ms,
            started_at_ms,
            finished_at_ms,
        };
        let archive_paths = write_agent_archive_atomic(
            &self.cfg.state_dir,
            &AgentArchiveInput {
                run_id: input.run_id,
                repo_name: &input.repo,
                transcript_ndjson: cli_out.stdout.as_bytes(),
                hooks_ndjson: &hooks_bytes,
                proposal_json: proposal_bytes.as_deref(),
                bundle_bytes: bundle_bytes.as_deref(),
                manifest: &manifest,
            },
        )
        .ok();

        Ok(ExecuteAgentRunOutput {
            run_id: input.run_id,
            succeeded,
            harness: Some(selected.harness),
            model: harness_result
                .model
                .or_else(|| Some(selected.model.clone())),
            proposal: accepted_proposal,
            failure_bucket,
            fault_code,
            error_detail,
            quota_exhausted_reset_ms: quota_reset_ms,
            runner_failure,
            disk_floor_refused: None,
            bundle_path: archive_paths
                .as_ref()
                .and_then(|p| p.bundle_path.as_ref())
                .map(|p| p.display().to_string()),
            proposal_path: archive_paths
                .as_ref()
                .and_then(|p| p.proposal_json.as_ref())
                .map(|p| p.display().to_string()),
            transcript_path: archive_paths
                .as_ref()
                .map(|p| p.transcript_zst.display().to_string()),
            hooks_path: archive_paths
                .as_ref()
                .map(|p| p.hooks_ndjson.display().to_string()),
            manifest_path: archive_paths
                .as_ref()
                .map(|p| p.manifest_json.display().to_string()),
            staged_artifact_ids: staged_ids_vec,
            discoveries_recorded,
            num_turns: harness_result.num_turns,
            usage: harness_result.usage,
            duration_ms,
            started_at_ms,
            finished_at_ms,
        })
    }

    async fn run_cli_in_container(
        &self,
        container_name: &str,
        workdir: &str,
        cmd_spec: &CommandSpec,
        deadline_budget: Duration,
        ctx_and_drain: Option<&(ActivityContext, Arc<AtomicBool>)>,
    ) -> Result<DeadlineYieldOutcome, ActivityError> {
        let mut docker_cmd = TokioCommand::new(&self.cfg.docker.config().docker_bin);
        docker_cmd
            .args(["exec", "-u", "runner", "-w", workdir])
            .args(["-e", &format!("HOME={GUEST_RUNNER_HOME}")]);

        for (k, v) in &cmd_spec.env_set {
            docker_cmd.args(["-e", &format!("{k}={v}")]);
        }

        // Build inner shell script recording `/run/cli.pid` and unsetting forbidden env vars
        // before exec'ing the target CLI binary (or test override script).
        let unset_prefix = if cmd_spec.env_unset.is_empty() {
            String::new()
        } else {
            let vars: Vec<&str> = cmd_spec.env_unset.iter().map(String::as_str).collect();
            format!("unset {}; ", vars.join(" "))
        };

        let inner_script = if let Some(override_script) = &self.cfg.override_guest_cli_script {
            format!("echo $$ > /tmp/tsf-cli.pid; {unset_prefix}{override_script}")
        } else {
            let mut argv = vec![shell_single_quote(&cmd_spec.program)];
            for arg in &cmd_spec.args {
                argv.push(shell_single_quote(arg));
            }
            format!(
                "echo $$ > /tmp/tsf-cli.pid; {unset_prefix}exec {}",
                argv.join(" ")
            )
        };

        docker_cmd
            .arg(container_name)
            .args(["bash", "-c", &inner_script]);

        let docker_for_sig = self.cfg.docker.clone();
        let cname_for_sig = container_name.to_string();
        let sigint_grace = self.cfg.sigint_grace;

        let run_future = async move {
            let mut child = docker_cmd
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .map_err(|e| {
                    ActivityError::Application(Box::new(
                        ApplicationFailure::builder(format!("failed to spawn docker exec CLI: {e}"))
                            .type_name(FaultCode::StartFailed.as_str().to_string())
                            .non_retryable(true)
                            .build(),
                    ))
                })?;

            let mut stdout_pipe = child.stdout.take();
            let mut stderr_pipe = child.stderr.take();
            let stdout_task = tokio::spawn(async move {
                let mut buf = Vec::new();
                if let Some(ref mut out) = stdout_pipe {
                    let _ = out.read_to_end(&mut buf).await;
                }
                String::from_utf8_lossy(&buf).into_owned()
            });
            let stderr_task = tokio::spawn(async move {
                let mut buf = Vec::new();
                if let Some(ref mut err) = stderr_pipe {
                    let _ = err.read_to_end(&mut buf).await;
                }
                String::from_utf8_lossy(&buf).into_owned()
            });

            let mut deadline_exceeded = false;
            let mut sent_sigint = false;
            let mut sent_sigterm = false;

            let status = match tokio::time::timeout(deadline_budget, child.wait()).await {
                Ok(res) => res,
                Err(_) => {
                    deadline_exceeded = true;
                    sent_sigint = true;
                    // Send SIGINT directly to the in-container CLI PID first so `claude` flushes SDKResultMessage!
                    let _ = docker_for_sig
                        .exec_shell(
                            &cname_for_sig,
                            None,
                            "if [ -f /tmp/tsf-cli.pid ]; then kill -INT \"$(cat /tmp/tsf-cli.pid)\" 2>/dev/null || true; fi",
                        )
                        .await;
                    match tokio::time::timeout(sigint_grace, child.wait()).await {
                        Ok(res) => res,
                        Err(_) => {
                            sent_sigterm = true;
                            let _ = docker_for_sig
                                .exec_shell(
                                    &cname_for_sig,
                                    None,
                                    "if [ -f /tmp/tsf-cli.pid ]; then kill -TERM \"$(cat /tmp/tsf-cli.pid)\" 2>/dev/null || true; fi",
                                )
                                .await;
                            match tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
                                Ok(res) => res,
                                Err(_) => {
                                    let _ = child.kill().await;
                                    child.wait().await
                                }
                            }
                        }
                    }
                }
            }
            .map_err(|e| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!("docker exec CLI wait failed: {e}"))
                        .type_name(FaultCode::RunnerReaped.as_str().to_string())
                        .non_retryable(true)
                        .build(),
                ))
            })?;

            Ok(DeadlineYieldOutcome {
                stdout: stdout_task.await.unwrap_or_default(),
                stderr: stderr_task.await.unwrap_or_default(),
                exit_code: status.code(),
                deadline_exceeded,
                sent_sigint,
                sent_sigterm,
            })
        };

        if let Some((ctx, drain_flag)) = ctx_and_drain {
            tokio::select! {
                res = run_future => res,
                _ = ctx.cancelled() => {
                    if drain_flag.load(Ordering::SeqCst) {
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
        } else {
            run_future.await
        }
    }
}

impl AgentRunExecutor for OrbStackAgentRunExecutor {
    fn execute_agent<'a>(
        &'a self,
        ctx: ActivityContext,
        input: ExecuteAgentRunInput,
        drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteAgentRunOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.run_without_temporal_ctx(input, Some((ctx, drain_deadline_expired)))
                .await
        })
    }
}

fn ledger_row_to_snapshot(pool: QuotaPool, row: QuotaSnapshotRow) -> QuotaSnapshot {
    QuotaSnapshot {
        pool,
        remaining_fraction: Some(row.remaining_fraction),
        windows: Vec::new(),
        rejected: row.remaining_fraction <= 0.0,
        resets_at_ms: row.resets_at_ms.and_then(|v| u64::try_from(v).ok()),
        observed_at_ms: row.captured_at_ms.max(0) as u64,
    }
}

#[allow(clippy::too_many_arguments)]
fn failed_agent_output(
    run_id: RunId,
    harness: Option<HarnessKind>,
    model: Option<String>,
    failure_bucket: FailureBucket,
    fault_code: FaultCode,
    detail: String,
    quota_exhausted_reset_ms: Option<u64>,
    runner_failure: Option<RunnerFailureKind>,
    disk_floor_refused: Option<DiskFloorRefusal>,
    started_at_ms: i64,
    finished_at_ms: i64,
) -> ExecuteAgentRunOutput {
    ExecuteAgentRunOutput {
        run_id,
        succeeded: false,
        harness,
        model,
        proposal: None,
        failure_bucket: Some(failure_bucket),
        fault_code: Some(fault_code),
        error_detail: Some(detail),
        quota_exhausted_reset_ms,
        runner_failure,
        disk_floor_refused,
        bundle_path: None,
        proposal_path: None,
        transcript_path: None,
        hooks_path: None,
        manifest_path: None,
        staged_artifact_ids: Vec::new(),
        discoveries_recorded: 0,
        num_turns: 0,
        usage: UsageStats::default(),
        duration_ms: finished_at_ms.saturating_sub(started_at_ms) as u64,
        started_at_ms,
        finished_at_ms,
    }
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
