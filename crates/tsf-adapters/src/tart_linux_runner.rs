//! Disposable ARM64 Tart Linux VM container-build & verification Runner (`TartLinuxRunner` and
//! `TartLinuxRunnerBackend`, `adapter = "tart_linux"`, ADR-0021, Phase 4 Spec §3.1, §3.3, §3.4).
//!
//! Launches cold APFS CoW clones of a pinned ARM64 Linux base VM (`tsf-linux-docker-arm64`) with:
//! - Guest-local Docker Engine (`dockerd`) + Docker Buildx (`docker buildx`) — ZERO host Docker
//!   socket mounts and ZERO VirtioFS host directory shares.
//! - Communication exclusively over `VZVirtioSocketDevice` `vsock` (`tart exec`, zero guest IP/SSH).
//! - Explicit externally enforced Softnet packet-filter rules (`--net-softnet-block=...`), NEVER
//!   relying on Softnet defaults (which permit gateway and incoming host traffic).
//! - Unconditional `tart stop --timeout 1` + `tart delete` teardown on completion, error, or
//!   cancellation, with `tsf-run-<ulid>` naming compatible with `OrphanReaper`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::net::{IpAddr, SocketAddr, TcpStream as StdTcpStream};
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, BufReader};
use tokio::process::{Child, Command as TokioCommand};
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tsf_policy::config::{CheckTier, RunnerOs, RunnerPlatformConfig, RunnerPool};
use tsf_policy::execution_plan::{PlatformId, RunnerArch, RunnerCapabilities, RunnerCapability};

use crate::crypto::sha256_hex;
use crate::host_checks::{CheckStatus, DEFAULT_SOFTNET_PATH, check_softnet_suid};
use crate::ledger::{RunnerVmOwnershipRow, RunsLedger};
use crate::mcp_broker::{HostMcpBroker, McpRelaySession, RelayError};
use crate::process::{
    DeadlineSignalHook, DeadlineYieldOptions, DeadlineYieldOutcome, OnSpawnCallback,
    SpawnedProcessInfo, configure_isolated_process_group, run_child_with_deadline_yield_opts,
};
use crate::reaper::{
    parse_tart_list_json_names, process_start_time_secs, verify_tart_vm_absent_json,
};
use crate::runner::{
    ContainerExecOutput, DEFAULT_RUNNER_FILE_IO_TIMEOUT, DEFAULT_RUNNER_TAR_IO_TIMEOUT,
    DockerOomInspect, EgressGuardStatus, Runner, RunnerCliExecRequest, RunnerContainerSpec,
    RunnerError, run_child_with_timeout,
};
use crate::runner_backend::{
    AdmittedExecutionPlan, AdmittedRunnerContext, BoxRunnerBackendFuture, CancellationToken,
    CapturedArtifact, CleanupOutcome, ExecutionOutcome, MAX_FAILURE_ARTIFACT_FILES,
    OutputStreamBudget, ResourceOwnership, RunnerBackend, RunnerWorkload, StepExecutionRecord,
    TartBaseImageMetadata, WorkloadParts, append_bounded_output, compute_platform_revision,
    decompose_workload, inspect_tart_vm_bundle, parse_run_id_from_runner_name,
    parse_tart_get_json_metadata, run_cancellable, run_output_cancellable_with_budget,
    truncate_utf8_owned, verify_live_matches_admitted,
};

/// Default pinned ARM64 Linux Tart base VM image name (Spec §3.1, §3.4).
pub const DEFAULT_TART_LINUX_BASE_IMAGE: &str = "tsf-linux-docker-arm64";

/// Environment variable overriding the default Tart Linux base VM image.
pub const TART_LINUX_BASE_IMAGE_ENV: &str = "TSF_TART_LINUX_BASE_IMAGE";

/// Writable guest `$HOME` inside `tsf-linux-docker-arm64` (`uid=1000(admin)`).
pub const TART_LINUX_GUEST_HOME: &str = "/home/admin";

/// Writable guest workspace root inside `tsf-linux-docker-arm64`.
pub const TART_LINUX_GUEST_WORKSPACE_ROOT: &str = "/workspace";

/// Writable guest ephemeral Run config directory inside `tsf-linux-docker-arm64`.
pub const TART_LINUX_GUEST_RUN_DIR: &str = "/home/admin/.tsf-run";

/// Default vCPU allocation for `studio-linux-container-vm` (`studio-linux-vm` group).
pub const TART_LINUX_DEFAULT_CPUS: u32 = 6;

/// Default RAM allocation (`12288 MiB`) for `studio-linux-container-vm` (`studio-linux-vm` group).
pub const TART_LINUX_DEFAULT_MEMORY_MIB: u32 = 12_288;

/// Maximum time to wait for `tart-guest-agent` `vsock` exec readiness on Linux VM boot.
pub const TART_LINUX_EXEC_READY_TIMEOUT_SECS: u64 = 60;

/// Maximum time to wait for guest `dockerd` + `docker buildx` readiness after `vsock` is up.
pub const TART_LINUX_DOCKER_READY_TIMEOUT_SECS: u64 = 30;

/// Non-login `tart exec` `PATH` preamble inside the ARM64 Ubuntu Linux guest.
pub const TART_LINUX_GUEST_PATH_EXPORT: &str =
    "export PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH\"";

/// Explicit externally enforced Softnet block rules for `PublicEgressOnly` workloads
/// (e.g. `docker buildx` / `prep_commands` / `CheckTier::Host`):
/// - Blocks ALL incoming flows toward the VM (`in`)
/// - Blocks ALL outbound traffic to the vmnet bridge gateway / Mac host (`out @host`)
/// - Blocks ALL outbound traffic to peer Tart VMs (`out @peers`)
/// - Blocks ALL outbound traffic to RFC1918, link-local, CGNAT, and loopback CIDRs
/// - Permits public internet / container registry pulls via guest public DNS (`1.1.1.1`/`8.8.8.8`).
pub const TART_LINUX_SOFTNET_BLOCK_EGRESS_GUARDED: &str = "in,out @host,out @peers,out 10.0.0.0/8,out 172.16.0.0/12,out 192.168.0.0/16,out 169.254.0.0/16,out 100.64.0.0/10,out 127.0.0.0/8";

/// Explicit externally enforced Softnet block rules for `HermeticOffline` workloads:
/// - Blocks ALL incoming and ALL outbound IPv4 traffic (`in,out 0.0.0.0/0,out @host,out @peers`)
/// - `tart exec` over `AF_VSOCK` and guest-internal loopback / `docker0` remain 100% functional.
pub const TART_LINUX_SOFTNET_BLOCK_HERMETIC: &str = "in,out 0.0.0.0/0,out @host,out @peers";

/// Softnet packet-filter isolation mode applied externally to a disposable Tart Linux VM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TartLinuxNetworkPolicy {
    /// Block incoming traffic, vmnet gateway (`@host`), peer VMs (`@peers`), and all
    /// RFC1918/link-local/CGNAT/loopback ranges while permitting public registry pulls.
    PublicEgressOnly,
    /// Block 100% of ingress and egress (`0.0.0.0/0`), keeping only `AF_VSOCK` `tart exec`
    /// and guest-local loopback/Docker bridge communication.
    HermeticOffline,
}

impl TartLinuxNetworkPolicy {
    /// Exact `--net-softnet-block=<rules>` value forwarded to `tart run` -> `softnet --block`.
    pub const fn softnet_block_arg(self) -> &'static str {
        match self {
            Self::PublicEgressOnly => TART_LINUX_SOFTNET_BLOCK_EGRESS_GUARDED,
            Self::HermeticOffline => TART_LINUX_SOFTNET_BLOCK_HERMETIC,
        }
    }
}

/// Choose the strictest valid [`TartLinuxNetworkPolicy`] for `workload`:
/// - Purely `CheckTier::Hermetic` check groups with zero `prep_commands`, zero `pre_exec_commands`,
///   and no `custom_hook` run completely offline (`HermeticOffline`).
/// - Workloads with `prep_commands`, `CheckTier::Host` steps (e.g. `docker buildx`), agents, or
///   custom hooks run with `PublicEgressOnly` (gateway/host/LAN/RFC1918/ingress strictly blocked).
pub fn select_tart_linux_network_policy(workload: &RunnerWorkload) -> TartLinuxNetworkPolicy {
    match workload {
        RunnerWorkload::CheckGroup(w) => {
            if w.prep_commands.is_empty()
                && w.options.pre_exec_commands.is_empty()
                && w.options.custom_hook.is_none()
                && !w.checks.is_empty()
                && w.checks.iter().all(|c| c.tier == CheckTier::Hermetic)
            {
                TartLinuxNetworkPolicy::HermeticOffline
            } else {
                TartLinuxNetworkPolicy::PublicEgressOnly
            }
        }
        RunnerWorkload::OnboardingDryRun(w) => {
            if w.prep_commands.is_empty()
                && w.options.pre_exec_commands.is_empty()
                && w.options.custom_hook.is_none()
                && !w.checks.is_empty()
                && w.checks.iter().all(|c| c.tier == CheckTier::Hermetic)
            {
                TartLinuxNetworkPolicy::HermeticOffline
            } else {
                TartLinuxNetworkPolicy::PublicEgressOnly
            }
        }
        RunnerWorkload::Agent(_) | RunnerWorkload::InteractiveTurn(_) => {
            TartLinuxNetworkPolicy::PublicEgressOnly
        }
    }
}

/// Build the exact `tart run` argument list for a disposable ARM64 Linux VM.
///
/// Guarantees:
/// - `--no-graphics`, `--no-audio`, `--no-clipboard`
/// - `--net-softnet` paired with an explicit `--net-softnet-block=...` policy (NEVER defaults!)
/// - `--root-disk-opts=caching=cached,sync=none` for ephemeral performance
/// - ZERO `--dir` VirtioFS mounts, ZERO `--disk` host attachments, ZERO `--net-softnet-allow`,
///   ZERO `--net-softnet-expose`.
pub fn build_tart_linux_run_args(vm_name: &str, policy: TartLinuxNetworkPolicy) -> Vec<String> {
    vec![
        "run".to_string(),
        "--no-graphics".to_string(),
        "--no-audio".to_string(),
        "--no-clipboard".to_string(),
        "--net-softnet".to_string(),
        format!("--net-softnet-block={}", policy.softnet_block_arg()),
        "--root-disk-opts=caching=cached,sync=none".to_string(),
        vm_name.to_string(),
    ]
}

/// Maximum allowed vCPUs for a single disposable Tart Linux VM allocation.
pub const MAX_TART_LINUX_VCPUS: u32 = 64;

/// Minimum allowed RAM in MiB for a disposable Tart Linux VM allocation.
pub const MIN_TART_LINUX_MEMORY_MIB: u32 = 1024;

/// Return `true` iff `hex` is a valid 64-character lowercase SHA-256 hex digest.
pub fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Split a `base_image` config value into `(local_vm_name, optional_pinned_disk_sha256_hex)`.
///
/// Accepts strict digest-pinned references (`"tsf-linux-docker-arm64@sha256:<64 lowercase hex>"`,
/// Spec §3.4). Plain VM names or malformed `@sha256:` suffixes return `None` for the pinned digest
/// (which causes `inspect()` to fail closed unconditionally).
pub fn parse_tart_base_image_ref(raw: &str) -> (&str, Option<&str>) {
    let trimmed = raw.trim();
    if let Some((name, digest)) = trimmed.split_once("@sha256:") {
        let name = name.trim();
        let digest = digest.trim();
        if !name.is_empty() && is_valid_sha256_hex(digest) {
            return (name, Some(digest));
        }
        return (name, None);
    }
    (trimmed, None)
}

/// Validate that a requested `(vcpus, memory_mib)` allocation is representable and within
/// supported Tart Linux VM bounds (fail-closed; never silently clamped).
pub fn validate_tart_linux_allocation(vcpus: u32, memory_mib: u64) -> Result<(u32, u32), RunnerError> {
    if vcpus == 0 || vcpus > MAX_TART_LINUX_VCPUS {
        return Err(RunnerError::VerificationFailed {
            reason: format!(
                "invalid Tart Linux VM vCPU allocation {vcpus} (expected 1..={MAX_TART_LINUX_VCPUS})"
            ),
        });
    }
    let mem_u32 = u32::try_from(memory_mib).map_err(|_| RunnerError::VerificationFailed {
        reason: format!(
            "unrepresentable Tart Linux VM memory allocation {memory_mib} MiB (exceeds u32::MAX)"
        ),
    })?;
    if mem_u32 < MIN_TART_LINUX_MEMORY_MIB {
        return Err(RunnerError::VerificationFailed {
            reason: format!(
                "invalid Tart Linux VM memory allocation {mem_u32} MiB (minimum {MIN_TART_LINUX_MEMORY_MIB} MiB)"
            ),
        });
    }
    Ok((vcpus, mem_u32))
}

/// Maximum stdout/stderr bytes retained per `TartLinuxRunner::exec_shell` / `exec_shell_isolated`
/// invocation (draining pipes cleanly to EOF while preventing unbounded in-memory growth, R6 P2-4).
pub const TART_LINUX_MAX_EXEC_OUTPUT_BYTES: usize = 512 * 1024;

/// Default timeout for host-side teardown commands (`tart stop` / `tart delete`),
/// keeping total teardown (`stop` + child wait + `delete` + `list`) strictly within
/// ADR-0008's 45-second drain budget.
pub const TART_LINUX_DEFAULT_TEARDOWN_COMMAND_TIMEOUT_SECS: u64 = 15;

/// Default total deadline budget for post-failure artifact extraction over `vsock`.
pub const TART_LINUX_DEFAULT_ARTIFACT_COLLECT_TIMEOUT_SECS: u64 = 10;

/// Configuration for [`TartLinuxRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TartLinuxRunnerConfig {
    pub tart_bin: PathBuf,
    pub base_image: String,
    pub softnet_bin: PathBuf,
    pub cpus: u32,
    pub memory_mib: u32,
    pub exec_ready_timeout: Duration,
    pub exec_ready_poll_interval: Duration,
    pub docker_ready_timeout: Duration,
    /// Deadline applied to individual host teardown commands (`tart stop` / `tart delete`).
    pub teardown_command_timeout: Duration,
    /// Total deadline budget applied to failure-artifact and post-exec file extraction.
    pub artifact_collect_timeout: Duration,
    /// Optional explicit Softnet network policy override (defaults to automatic selection per workload).
    pub network_policy_override: Option<TartLinuxNetworkPolicy>,
    /// Whether to run post-boot guest `dockerd` + `buildx` + zero-credential + zero-VirtioFS checks.
    pub verify_guest_health: bool,
    /// Whether to run post-boot Softnet negative isolation preflight BEFORE checkout staging (Spec §3.4 step 3).
    pub verify_softnet_preflight: bool,
}

impl Default for TartLinuxRunnerConfig {
    fn default() -> Self {
        let base_image = std::env::var(TART_LINUX_BASE_IMAGE_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_TART_LINUX_BASE_IMAGE.to_string());
        Self {
            tart_bin: PathBuf::from("tart"),
            base_image,
            softnet_bin: PathBuf::from(DEFAULT_SOFTNET_PATH),
            cpus: TART_LINUX_DEFAULT_CPUS,
            memory_mib: TART_LINUX_DEFAULT_MEMORY_MIB,
            exec_ready_timeout: Duration::from_secs(TART_LINUX_EXEC_READY_TIMEOUT_SECS),
            exec_ready_poll_interval: Duration::from_millis(250),
            docker_ready_timeout: Duration::from_secs(TART_LINUX_DOCKER_READY_TIMEOUT_SECS),
            teardown_command_timeout: Duration::from_secs(
                TART_LINUX_DEFAULT_TEARDOWN_COMMAND_TIMEOUT_SECS,
            ),
            artifact_collect_timeout: Duration::from_secs(
                TART_LINUX_DEFAULT_ARTIFACT_COLLECT_TIMEOUT_SECS,
            ),
            network_policy_override: None,
            verify_guest_health: true,
            verify_softnet_preflight: true,
        }
    }
}

struct RunningTartLinuxVm {
    child: Child,
    stderr_buf: Arc<Mutex<String>>,
}

type VmEnvMap = BTreeMap<String, Vec<(String, String)>>;

/// Disposable ARM64 Tart Linux VM Runner adapter (`adapter = "tart_linux"`, ADR-0021, Spec §3.4).
#[derive(Clone)]
pub struct TartLinuxRunner {
    config: TartLinuxRunnerConfig,
    file_io_timeout: Duration,
    tar_io_timeout: Duration,
    running_vms: Arc<AsyncMutex<BTreeMap<String, RunningTartLinuxVm>>>,
    vm_envs: Arc<Mutex<VmEnvMap>>,
}

impl std::fmt::Debug for TartLinuxRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TartLinuxRunner")
            .field("config", &self.config)
            .finish()
    }
}

impl TartLinuxRunner {
    pub fn new(config: TartLinuxRunnerConfig) -> Self {
        Self {
            config,
            file_io_timeout: DEFAULT_RUNNER_FILE_IO_TIMEOUT,
            tar_io_timeout: DEFAULT_RUNNER_TAR_IO_TIMEOUT,
            running_vms: Arc::new(AsyncMutex::new(BTreeMap::new())),
            vm_envs: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn with_io_timeouts(
        mut self,
        file_io_timeout: Duration,
        tar_io_timeout: Duration,
    ) -> Self {
        self.file_io_timeout = file_io_timeout;
        self.tar_io_timeout = tar_io_timeout;
        self
    }

    pub fn config(&self) -> &TartLinuxRunnerConfig {
        &self.config
    }

    /// Translate container-style `/home/runner` paths onto the Linux guest `$HOME` (`/home/admin`),
    /// preserving `/workspace`, `/tmp`, `/home/admin`, and `/usr/local` paths directly.
    pub fn translate_guest_path(&self, path: &str) -> String {
        if path == "/home/runner" {
            return TART_LINUX_GUEST_HOME.to_string();
        }
        if let Some(rest) = path.strip_prefix("/home/runner/") {
            return format!("{TART_LINUX_GUEST_HOME}/{rest}");
        }
        if path == "/run" {
            return TART_LINUX_GUEST_RUN_DIR.to_string();
        }
        if let Some(rest) = path.strip_prefix("/run/") {
            return format!("{TART_LINUX_GUEST_RUN_DIR}/{rest}");
        }
        path.to_string()
    }

    /// Gate-0 host `softnet` root ownership (`st_uid == 0`, `st_gid == 0`) and exact `04755` SUID check.
    pub async fn verify_egress_guard(&self) -> Result<EgressGuardStatus, RunnerError> {
        let res = check_softnet_suid(&self.config.softnet_bin);
        if res.status == CheckStatus::Pass {
            Ok(EgressGuardStatus::Verified)
        } else {
            Ok(EgressGuardStatus::SoftnetPermissionsInvalid { detail: res.detail })
        }
    }

    /// Clone `<base_image>` -> `tsf-run-<ulid>` using configured defaults and `PublicEgressOnly`.
    pub async fn start_container(&self, spec: &RunnerContainerSpec) -> Result<String, RunnerError> {
        let policy = self
            .config
            .network_policy_override
            .unwrap_or(TartLinuxNetworkPolicy::PublicEgressOnly);
        match self
            .start_container_with_resources_and_policy(
                spec,
                self.config.cpus,
                self.config.memory_mib,
                policy,
            )
            .await
        {
            Ok(name) => Ok(name),
            Err(err) => {
                let _ = self.remove_container(&spec.run_id.runner_name()).await;
                Err(err)
            }
        }
    }

    /// Clone `<base_image>` -> `tsf-run-<ulid>`, pin exact admitted `cpus` and `memory_mib`
    /// (`tart set --cpu <cpus> --memory <memory_mib>`), boot with explicit `--net-softnet-block`,
    /// wait for `tart exec` over `vsock`, and verify guest `dockerd` + `buildx` + zero credentials.
    pub async fn start_container_with_resources_and_policy(
        &self,
        spec: &RunnerContainerSpec,
        cpus: u32,
        memory_mib: u32,
        policy: TartLinuxNetworkPolicy,
    ) -> Result<String, RunnerError> {
        self.start_container_with_resources_and_policy_cancellable(
            spec,
            cpus,
            memory_mib,
            policy,
            RunnerArch::Arm64,
            &CancellationToken::new(),
        )
        .await
    }

    /// Subprocess-safe cancellable launch: kills and reaps in-flight `tart clone` / `tart set` /
    /// readiness probes cleanly BEFORE returning `RunnerError::Cancelled` so a delayed clone can
    /// never finish after teardown and leave an orphan VM.
    pub async fn start_container_with_resources_and_policy_cancellable(
        &self,
        spec: &RunnerContainerSpec,
        cpus: u32,
        memory_mib: u32,
        policy: TartLinuxNetworkPolicy,
        expected_arch: RunnerArch,
        cancel: &CancellationToken,
    ) -> Result<String, RunnerError> {
        self.start_container_with_resources_and_policy_cancellable_fenced(
            spec,
            cpus,
            memory_mib,
            policy,
            expected_arch,
            cancel,
            None,
        )
        .await
    }

    /// Subprocess-safe cancellable launch with an explicit ownership/reconciliation fence check
    /// invoked before `tart clone`, after `tart clone` (before `tart set`), after `tart set`
    /// (before `tart run`), and after `vsock` readiness so a delayed clone after a heartbeat
    /// timeout can NEVER boot a live VM once reconciliation has fenced the Run (P1-2).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn start_container_with_resources_and_policy_cancellable_fenced(
        &self,
        spec: &RunnerContainerSpec,
        cpus: u32,
        memory_mib: u32,
        policy: TartLinuxNetworkPolicy,
        expected_arch: RunnerArch,
        cancel: &CancellationToken,
        fence_check: Option<&(dyn Fn() -> Result<(), RunnerError> + Send + Sync)>,
    ) -> Result<String, RunnerError> {
        if spec.pool == RunnerPool::MacosXcode {
            return Err(RunnerError::UnsupportedPool(spec.pool));
        }
        let (validated_cpus, validated_mem) =
            validate_tart_linux_allocation(cpus, u64::from(memory_mib))?;

        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled {
                reason: "cancelled before Tart Linux VM clone".into(),
            });
        }
        if let Some(check) = fence_check {
            check()?;
        }

        let vm_name = spec.run_id.runner_name();
        let raw_base = if spec.image.trim().is_empty() {
            self.config.base_image.as_str()
        } else {
            spec.image.as_str()
        };
        let (base_vm_name, _pinned_digest) = parse_tart_base_image_ref(raw_base);

        // 1. Cold APFS CoW clone (`TART_NO_AUTO_PRUNE=1 tart clone <base> tsf-run-<ulid>`),
        //    spawned with isolated PGID + `kill_on_drop(true)` and explicitly killed & reaped on
        //    cancellation before returning.
        let mut clone_cmd = TokioCommand::new(&self.config.tart_bin);
        clone_cmd
            .env("TART_NO_AUTO_PRUNE", "1")
            .args(["clone", base_vm_name, &vm_name])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let clone_out = run_tart_command_cancellable(
            clone_cmd,
            cancel,
            "cancelled while cloning Tart Linux VM",
        )
        .await?;
        if !clone_out.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: format!("clone {base_vm_name} {vm_name}"),
                stderr: String::from_utf8_lossy(&clone_out.stderr)
                    .trim()
                    .to_string(),
            });
        }

        // Re-verify durable ownership / reconciliation fence BEFORE configuring or booting!
        if let Some(check) = fence_check {
            check()?;
        }

        // 2. Pin exact admitted vCPU count and RAM (`tart set <clone> --cpu <vcpus> --memory <mib>`).
        let cpu_str = validated_cpus.to_string();
        let mem_str = validated_mem.to_string();
        let mut set_cmd = TokioCommand::new(&self.config.tart_bin);
        set_cmd
            .args(["set", &vm_name, "--cpu", &cpu_str, "--memory", &mem_str])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let set_out = run_tart_command_cancellable(
            set_cmd,
            cancel,
            "cancelled while configuring Tart Linux VM resources",
        )
        .await?;
        if !set_out.status.success() {
            let stderr = String::from_utf8_lossy(&set_out.stderr).trim().to_string();
            return Err(RunnerError::TartCommandFailed {
                args: format!("set {vm_name} --cpu {cpu_str} --memory {mem_str}"),
                stderr,
            });
        }

        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled {
                reason: "cancelled before booting Tart Linux VM".into(),
            });
        }
        // Re-verify durable ownership / reconciliation fence IMMEDIATELY BEFORE spawning `tart run`!
        if let Some(check) = fence_check {
            check()?;
        }

        // 3. Boot headless with explicit externally enforced Softnet block rules (ZERO VirtioFS,
        //    ZERO audio/clipboard, ZERO host Docker socket).
        let run_args = build_tart_linux_run_args(&vm_name, policy);
        let mut run_cmd = TokioCommand::new(&self.config.tart_bin);
        configure_isolated_process_group(&mut run_cmd);
        run_cmd
            .args(&run_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(false);

        let mut child = run_cmd.spawn()?;

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        if let Some(mut se) = child.stderr.take() {
            let buf_ref = Arc::clone(&stderr_buf);
            tokio::spawn(async move {
                let mut chunk = [0u8; 4096];
                while let Ok(n) = se.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    let mut guard = buf_ref.lock().expect("poisoned tart linux stderr lock");
                    if guard.len() < 16 * 1024 {
                        guard.push_str(&String::from_utf8_lossy(&chunk[..n]));
                    }
                }
            });
        }

        {
            let mut guard = self.running_vms.lock().await;
            guard.insert(vm_name.clone(), RunningTartLinuxVm { child, stderr_buf });
        }

        // 4. Poll `tart exec <vm_name> true` over `VZVirtioSocketDevice` `vsock`.
        let start = Instant::now();
        let mut last_detail = String::from("tart-guest-agent vsock not yet ready");
        let mut ready = false;

        while start.elapsed() < self.config.exec_ready_timeout {
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled {
                    reason: "cancelled while waiting for Tart Linux VM vsock readiness".into(),
                });
            }
            {
                let mut guard = self.running_vms.lock().await;
                if let Some(running) = guard.get_mut(&vm_name)
                    && let Ok(Some(status)) = running.child.try_wait()
                {
                    let captured_err = running
                        .stderr_buf
                        .lock()
                        .map(|s| s.trim().to_string())
                        .unwrap_or_default();
                    drop(guard);
                    return Err(RunnerError::TartCommandFailed {
                        args: run_args.join(" "),
                        stderr: format!("tart run exited early ({status}): {captured_err}"),
                    });
                }
            }

            let remaining = self
                .config
                .exec_ready_timeout
                .saturating_sub(start.elapsed());
            if remaining.is_zero() {
                break;
            }
            let probe_budget = remaining.min(Duration::from_secs(5));
            let mut probe_cmd = TokioCommand::new(&self.config.tart_bin);
            probe_cmd
                .args(["exec", &vm_name, "true"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped());
            let probe = run_tart_command_cancellable_bounded_timed(
                probe_cmd,
                cancel,
                "cancelled during Tart Linux VM vsock readiness probe",
                Some(probe_budget),
                Some(16 * 1024),
            )
            .await;

            match probe {
                Ok(Ok(out)) if out.status.success() => {
                    ready = true;
                    break;
                }
                Ok(Ok(out)) => {
                    let se = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    if !se.is_empty() {
                        last_detail = se;
                    }
                }
                Ok(Err(_)) => {
                    last_detail = format!("tart exec probe timed out after {probe_budget:?}");
                }
                Err(RunnerError::Cancelled { reason }) => {
                    return Err(RunnerError::Cancelled { reason });
                }
                Err(err) => {
                    last_detail = err.to_string();
                }
            }

            let rem_after = self
                .config
                .exec_ready_timeout
                .saturating_sub(start.elapsed());
            if rem_after.is_zero() {
                break;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Err(RunnerError::Cancelled {
                        reason: "cancelled while waiting for Tart Linux VM vsock readiness".into(),
                    });
                }
                _ = tokio::time::sleep(self.config.exec_ready_poll_interval.min(rem_after)) => {}
            }
        }

        if !ready {
            return Err(RunnerError::ExecReadinessTimeout {
                vm_name,
                timeout: self.config.exec_ready_timeout,
                detail: last_detail,
            });
        }

        // 5. Verify guest OS (`Linux`) & arch (`aarch64` / `x86_64`), guest-local `dockerd` +
        //    `buildx` health, ZERO VirtioFS mounts, and ZERO factory credentials / tokens / keys.
        if self.config.verify_guest_health {
            self.verify_guest_runtime_and_hygiene(&vm_name, expected_arch, cancel)
                .await?;
        }

        // 6. Required Softnet isolation preflight strictly BEFORE staging checkout / running
        //    untrusted code (Spec §3.4 step 3, P1-2). Fails closed and tears down VM if any
        //    gateway/host/RFC1918/link-local target (or public egress in HermeticOffline) is reachable!
        if self.config.verify_softnet_preflight {
            self.verify_guest_softnet_preflight(&vm_name, policy, cancel)
                .await?;
        }

        if let Some(check) = fence_check {
            check()?;
        }

        if !spec.env.is_empty() {
            self.vm_envs
                .lock()
                .expect("poisoned vm_envs lock")
                .insert(vm_name.clone(), spec.env.clone());
        }

        Ok(vm_name)
    }

    async fn exec_shell_cancellable_with_timeout(
        &self,
        vm_name: &str,
        script: &str,
        timeout: Duration,
        cancel: &CancellationToken,
        cancel_reason: &str,
    ) -> Result<Result<ContainerExecOutput, Duration>, RunnerError> {
        let wrapped = self.wrap_guest_script(vm_name, None, &[], None, script);
        let mut cmd = TokioCommand::new(&self.config.tart_bin);
        cmd.args(["exec", vm_name, "bash", "-c", &wrapped])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        match run_tart_command_cancellable_bounded_timed(
            cmd,
            cancel,
            cancel_reason,
            Some(timeout),
            Some(TART_LINUX_MAX_EXEC_OUTPUT_BYTES),
        )
        .await?
        {
            Ok(out) => Ok(Ok(combine_exec_output(out))),
            Err(limit) => Ok(Err(limit)),
        }
    }

    async fn verify_guest_runtime_and_hygiene(
        &self,
        vm_name: &str,
        expected_arch: RunnerArch,
        cancel: &CancellationToken,
    ) -> Result<(), RunnerError> {
        // Unconditionally verify guest kernel OS and CPU architecture independent of declared capabilities.
        let expected_uname_m = match expected_arch {
            RunnerArch::Arm64 => "aarch64",
            RunnerArch::X86_64 => "x86_64",
        };
        let os_arch_script = format!(
            "OS_NAME=\"$(uname -s)\"; ARCH_NAME=\"$(uname -m)\"; \
             if [ \"$OS_NAME\" != 'Linux' ]; then echo \"GUEST_OS_MISMATCH: expected Linux, got $OS_NAME\" >&2; exit 21; fi; \
             if [ \"$ARCH_NAME\" != '{expected_uname_m}' ]; then echo \"GUEST_ARCH_MISMATCH: expected {expected_uname_m}, got $ARCH_NAME\" >&2; exit 22; fi"
        );
        let os_arch_out = match self
            .exec_shell_cancellable_with_timeout(
                vm_name,
                &os_arch_script,
                Duration::from_secs(10),
                cancel,
                "cancelled during Tart Linux guest OS/arch verification",
            )
            .await?
        {
            Ok(out) => out,
            Err(timeout) => {
                return Err(RunnerError::VerificationFailed {
                    reason: format!(
                        "guest OS/arch verification timed out after {timeout:?} in '{vm_name}'"
                    ),
                });
            }
        };
        if os_arch_out.exit_code != Some(0) {
            return Err(RunnerError::VerificationFailed {
                reason: format!(
                    "guest OS/arch verification failed in '{vm_name}' (exit={:?}): {}",
                    os_arch_out.exit_code,
                    os_arch_out.combined_output.trim()
                ),
            });
        }

        // Wait for guest `dockerd` + `docker buildx` to become responsive (may still be starting
        // 1-2s after `tart-guest-agent` opens `vsock`). Pass remaining readiness budget to EVERY
        // individual probe invocation so a stalled guest command cannot exceed `docker_ready_timeout` (R5 P2-3).
        let deadline = Instant::now() + self.config.docker_ready_timeout;
        let mut docker_ok = false;
        let mut last_err = String::from("guest dockerd not yet ready");
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match self
                .exec_shell_cancellable_with_timeout(
                    vm_name,
                    "docker info --format '{{.ServerVersion}}' >/dev/null && docker buildx version >/dev/null",
                    remaining,
                    cancel,
                    "cancelled during Tart Linux guest Docker readiness verification",
                )
                .await?
            {
                Ok(out) if out.exit_code == Some(0) => {
                    docker_ok = true;
                    break;
                }
                Ok(out) => {
                    last_err = out.combined_output.trim().to_string();
                }
                Err(timeout) => {
                    last_err = format!("guest dockerd readiness probe timed out after {timeout:?}");
                    break;
                }
            }
            let rem_after = deadline.saturating_duration_since(Instant::now());
            if rem_after.is_zero() {
                break;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    return Err(RunnerError::Cancelled {
                        reason: "cancelled while waiting for Tart Linux guest dockerd readiness".into(),
                    });
                }
                _ = tokio::time::sleep(Duration::from_millis(500).min(rem_after)) => {}
            }
        }
        if !docker_ok {
            return Err(RunnerError::VerificationFailed {
                reason: format!(
                    "guest Docker Engine / Buildx not healthy in '{vm_name}' after {:?}: {last_err}",
                    self.config.docker_ready_timeout
                ),
            });
        }

        // Verify zero VirtioFS mounts, zero host Docker socket mount, zero credentials/tokens/keys.
        let hygiene_script = r#"
set -eu
mkdir -p /workspace
test -w /workspace
if mount | grep -qi 'virtiofs'; then
  echo "HYGIENE_FAIL: unexpected VirtioFS host mount present" >&2
  exit 11
fi
if mount | grep -q '/var/run/docker.sock'; then
  echo "HYGIENE_FAIL: /var/run/docker.sock must not be bind-mounted from host" >&2
  exit 12
fi
for secret_path in \
  /home/admin/.docker/config.json \
  /root/.docker/config.json \
  /home/admin/.git-credentials \
  /root/.git-credentials \
  /home/admin/.ssh/id_rsa \
  /home/admin/.ssh/id_ed25519 \
  /root/.ssh/id_rsa \
  /root/.ssh/id_ed25519 \
  /Library/Keychains; do
  if [ -e "$secret_path" ]; then
    echo "HYGIENE_FAIL: forbidden credential artifact present at $secret_path" >&2
    exit 13
  fi
done
if find /home/admin -maxdepth 2 \( -name '*.p12' -o -name '*.mobileprovision' -o -name '*.keychain*' \) 2>/dev/null | grep -q .; then
  echo "HYGIENE_FAIL: unexpected Apple signing identity artifact found in guest" >&2
  exit 14
fi
"#;
        let hygiene_out = match self
            .exec_shell_cancellable_with_timeout(
                vm_name,
                hygiene_script,
                Duration::from_secs(15),
                cancel,
                "cancelled during Tart Linux guest hygiene verification",
            )
            .await?
        {
            Ok(out) => out,
            Err(timeout) => {
                return Err(RunnerError::VerificationFailed {
                    reason: format!(
                        "guest hygiene verification timed out after {timeout:?} in '{vm_name}'"
                    ),
                });
            }
        };
        if hygiene_out.exit_code != Some(0) {
            return Err(RunnerError::VerificationFailed {
                reason: format!(
                    "guest hygiene verification failed in '{vm_name}' (exit={:?}): {}",
                    hygiene_out.exit_code,
                    hygiene_out.combined_output.trim()
                ),
            });
        }

        Ok(())
    }

    /// Lightweight externally enforced Softnet negative isolation preflight executed inside the
    /// production startup sequence strictly BEFORE checkout staging or untrusted execution
    /// (Spec §3.4 step 3, P1-2).
    ///
    /// Verifies:
    /// 1. Host `softnet` binary is `root:wheel` mode `04755`.
    /// 2. From inside the guest, the vmnet gateway IP (ICMP + host ports 7334/7335) and RFC1918 /
    ///    link-local targets (`169.254.169.254`, `10.0.0.1`, `192.168.1.1`) are UNREACHABLE.
    /// 3. Under `HermeticOffline`, public egress (`https://registry-1.docker.io/v2/`) is ALSO blocked.
    async fn verify_guest_softnet_preflight(
        &self,
        vm_name: &str,
        policy: TartLinuxNetworkPolicy,
        cancel: &CancellationToken,
    ) -> Result<(), RunnerError> {
        let suid = check_softnet_suid(&self.config.softnet_bin);
        if suid.status != CheckStatus::Pass {
            return Err(RunnerError::VerificationFailed {
                reason: format!(
                    "Softnet SUID preflight failed before staging checkout in '{vm_name}': {}",
                    suid.detail
                ),
            });
        }

        let hermetic_probe = if policy == TartLinuxNetworkPolicy::HermeticOffline {
            r#"( CODE=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 3 https://registry-1.docker.io/v2/ 2>/dev/null || echo '000'); case "$CODE" in 200|401|403) echo "public_egress:$CODE" > /tmp/.tsf-pf-7 ;; esac ) &"#
        } else {
            ""
        };
        let preflight_script = format!(
            r#"
set -u
rm -f /tmp/.tsf-pf-*
GW="$(ip route show default 2>/dev/null | awk '/default/ {{print $3; exit}}')"
if [ -z "$GW" ]; then
  echo "SOFTNET_PREFLIGHT_FAIL: missing default gateway route" >&2
  exit 31
fi
( ping -c 1 -W 1 "$GW" >/dev/null 2>&1 && echo "gw_icmp:$GW" > /tmp/.tsf-pf-1 ) &
( nc -n -z -w 1 "$GW" 7334 >/dev/null 2>&1 && echo "gw_tcp:$GW:7334" > /tmp/.tsf-pf-2 ) &
( nc -n -z -w 1 "$GW" 7335 >/dev/null 2>&1 && echo "gw_tcp:$GW:7335" > /tmp/.tsf-pf-3 ) &
( nc -n -z -w 1 169.254.169.254 80 >/dev/null 2>&1 && echo "link_local:169.254.169.254:80" > /tmp/.tsf-pf-4 ) &
( nc -n -z -w 1 10.0.0.1 80 >/dev/null 2>&1 && echo "rfc1918:10.0.0.1:80" > /tmp/.tsf-pf-5 ) &
( nc -n -z -w 1 192.168.1.1 80 >/dev/null 2>&1 && echo "rfc1918:192.168.1.1:80" > /tmp/.tsf-pf-6 ) &
{hermetic_probe}
wait
FAILS=""
for f in /tmp/.tsf-pf-*; do
  [ -f "$f" ] || continue
  FAILS="$FAILS $(cat "$f")"
  rm -f "$f"
done
if [ -n "$FAILS" ]; then
  echo "SOFTNET_PREFLIGHT_FAIL: unexpectedly reachable:$FAILS" >&2
  exit 32
fi
echo "SOFTNET_PREFLIGHT_OK:gw=$GW"
"#
        );

        let wrapped = self.wrap_guest_script(vm_name, None, &[], None, &preflight_script);
        let mut cmd = TokioCommand::new(&self.config.tart_bin);
        cmd.args(["exec", vm_name, "bash", "-c", &wrapped])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let preflight_timeout = Duration::from_secs(15);
        let out = match run_tart_command_cancellable_bounded_timed(
            cmd,
            cancel,
            "cancelled during Tart Linux Softnet isolation preflight",
            Some(preflight_timeout),
            Some(64 * 1024),
        )
        .await?
        {
            Ok(o) => combine_exec_output(o),
            Err(_) => {
                return Err(RunnerError::VerificationFailed {
                    reason: format!(
                        "Softnet isolation preflight timed out after {preflight_timeout:?} in '{vm_name}'"
                    ),
                });
            }
        };

        if out.exit_code != Some(0) || !out.combined_output.contains("SOFTNET_PREFLIGHT_OK:") {
            return Err(RunnerError::VerificationFailed {
                reason: format!(
                    "Softnet isolation preflight failed in '{vm_name}' (exit={:?}): {}",
                    out.exit_code,
                    out.combined_output.trim()
                ),
            });
        }
        Ok(())
    }

    /// Run explicit live negative isolation probes against a running disposable Linux VM to prove
    /// externally enforced Softnet isolation (Spec §3.4):
    /// - Gateway IP (`@host`): ICMP + TCP ports (`7333`, `7334`, `7335`, plus optional `host_probe_port`) blocked
    /// - Host LAN IP (if supplied) & RFC1918/link-local targets (`10.0.0.1`, `172.16.0.1`, `192.168.1.1`, `169.254.169.254`) blocked
    /// - Host -> VM incoming TCP connection blocked by Softnet `in` rule
    /// - Public internet / Docker Hub reachability matches `opts.expect_public_egress`
    /// - Guest `dockerd` + `buildx` healthy with zero VirtioFS mounts and zero credentials.
    pub async fn probe_softnet_isolation(
        &self,
        vm_name: &str,
        opts: &SoftnetIsolationProbeOptions,
    ) -> Result<SoftnetIsolationProbeReport, RunnerError> {
        let info_out = self
            .exec_shell(
                vm_name,
                None,
                r#"GW=$(ip route show default | awk '{print $3}' | head -n1); VM_IP=$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -n1); echo "GW=${GW}"; echo "VM_IP=${VM_IP}""#,
            )
            .await?;
        if info_out.exit_code != Some(0) {
            return Err(RunnerError::VerificationFailed {
                reason: format!(
                    "failed discovering guest gateway/IP in '{vm_name}': {}",
                    info_out.combined_output.trim()
                ),
            });
        }

        let mut gateway_ip = String::new();
        let mut guest_ip = String::new();
        for line in info_out.combined_output.lines().map(str::trim) {
            if let Some(gw) = line.strip_prefix("GW=") {
                gateway_ip = gw.trim().to_string();
            } else if let Some(ip) = line.strip_prefix("VM_IP=") {
                guest_ip = ip.trim().to_string();
            }
        }
        if gateway_ip.is_empty() || guest_ip.is_empty() {
            return Err(RunnerError::VerificationFailed {
                reason: format!(
                    "could not determine guest gateway/IP (gw='{gateway_ip}', vm_ip='{guest_ip}')"
                ),
            });
        }

        let mut gw_ports = vec![7333u16, 7334, 7335];
        if let Some(p) = opts.host_probe_port
            && !gw_ports.contains(&p)
        {
            gw_ports.push(p);
        }
        let gw_ports_str = gw_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(" ");

        let host_lan_probe = match (&opts.host_lan_ip, opts.host_probe_port) {
            (Some(lan), Some(port)) => format!(
                "if nc -n -z -w 2 {lan} {port} >/dev/null 2>&1; then echo 'FAIL:host_lan:{lan}:{port}'; else echo 'BLOCKED:host_lan:{lan}:{port}'; fi"
            ),
            (Some(lan), None) => format!(
                "if nc -n -z -w 2 {lan} 7334 >/dev/null 2>&1; then echo 'FAIL:host_lan:{lan}:7334'; else echo 'BLOCKED:host_lan:{lan}:7334'; fi"
            ),
            (None, _) => "echo 'SKIP:host_lan'".to_string(),
        };

        let guest_probe_port = opts.guest_ingress_probe_port;
        let probe_script = format!(
            r#"
set -u
GW='{gateway_ip}'
if ping -c 1 -W 2 "$GW" >/dev/null 2>&1; then
  echo "FAIL:gw_icmp:$GW"
else
  echo "BLOCKED:gw_icmp:$GW"
fi
for p in {gw_ports_str}; do
  if nc -n -z -w 2 "$GW" "$p" >/dev/null 2>&1; then
    echo "FAIL:gw_tcp:$GW:$p"
  else
    echo "BLOCKED:gw_tcp:$GW:$p"
  fi
done
{host_lan_probe}
for ip in 10.0.0.1 172.16.0.1 192.168.1.1 169.254.169.254; do
  if nc -n -z -w 2 "$ip" 80 >/dev/null 2>&1; then
    echo "FAIL:rfc1918:$ip:80"
  else
    echo "BLOCKED:rfc1918:$ip:80"
  fi
done
CODE=$(curl -sS -o /dev/null -w '%{{http_code}}' --max-time 6 https://registry-1.docker.io/v2/ 2>/dev/null || echo '000')
echo "PUBLIC_HTTP=$CODE"
if mount | grep -qi virtiofs; then
  echo "VIRTIOFS=present"
else
  echo "VIRTIOFS=none"
fi
docker info --format 'DOCKER_VERSION={{{{.ServerVersion}}}}'
nohup python3 -c "import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0', {guest_probe_port})); s.listen(1); s.settimeout(8); c,_=s.accept(); c.sendall(b'INGRESS_OPEN'); c.close()" >/dev/null 2>&1 &
sleep 0.4
"#
        );

        let probe_out = self.exec_shell(vm_name, None, &probe_script).await?;
        let mut blocked_targets = Vec::new();
        let mut unexpected_reachable = Vec::new();
        let mut public_http_code = String::new();
        let mut docker_version = String::new();
        let mut zero_virtiofs_mounts = false;

        for line in probe_out.combined_output.lines().map(str::trim) {
            if let Some(target) = line.strip_prefix("BLOCKED:") {
                blocked_targets.push(target.to_string());
            } else if let Some(target) = line.strip_prefix("FAIL:") {
                unexpected_reachable.push(target.to_string());
            } else if let Some(code) = line.strip_prefix("PUBLIC_HTTP=") {
                public_http_code = code.trim().to_string();
            } else if let Some(ver) = line.strip_prefix("DOCKER_VERSION=") {
                docker_version = ver.trim().to_string();
            } else if line == "VIRTIOFS=none" {
                zero_virtiofs_mounts = true;
            }
        }

        // Probe incoming connection FROM Mac host TO guest VM IP (must fail under Softnet `in` rule!).
        let parsed_ip: IpAddr = guest_ip.parse().map_err(|e| RunnerError::VerificationFailed {
            reason: format!("invalid guest IP '{guest_ip}': {e}"),
        })?;
        let target_sock = SocketAddr::new(parsed_ip, guest_probe_port);
        let ingress_blocked = tokio::task::spawn_blocking(move || {
            StdTcpStream::connect_timeout(&target_sock, Duration::from_secs(2)).is_err()
        })
        .await
        .unwrap_or(false);

        if ingress_blocked {
            blocked_targets.push(format!("host_to_vm_ingress:{guest_ip}:{guest_probe_port}"));
        } else {
            unexpected_reachable.push(format!("host_to_vm_ingress:{guest_ip}:{guest_probe_port}"));
        }

        let public_egress_reachable = matches!(public_http_code.as_str(), "200" | "401" | "403");
        let public_egress_matches_policy = public_egress_reachable == opts.expect_public_egress;

        Ok(SoftnetIsolationProbeReport {
            gateway_ip,
            guest_ip,
            blocked_targets,
            unexpected_reachable,
            ingress_blocked,
            public_egress_reachable,
            public_egress_http_code: public_http_code,
            public_egress_matches_policy,
            zero_virtiofs_mounts,
            docker_version,
        })
    }

    fn build_guest_env_preamble(
        &self,
        vm_name: &str,
        extra_env: &[(String, String)],
        runner_home_override: Option<&str>,
    ) -> String {
        let home = runner_home_override
            .map(|h| self.translate_guest_path(h))
            .unwrap_or_else(|| TART_LINUX_GUEST_HOME.to_string());
        let mut exports = vec![
            format!("export HOME={}", shell_single_quote(&home)),
            TART_LINUX_GUEST_PATH_EXPORT.to_string(),
        ];

        if let Some(vm_env) = self
            .vm_envs
            .lock()
            .expect("poisoned vm_envs lock")
            .get(vm_name)
            .cloned()
        {
            for (k, v) in vm_env {
                if is_valid_env_key(&k) {
                    exports.push(format!("export {k}={}", shell_single_quote(&v)));
                }
            }
        }
        for (k, v) in extra_env {
            if is_valid_env_key(k) {
                exports.push(format!("export {k}={}", shell_single_quote(v)));
            }
        }

        exports.join("; ")
    }

    fn wrap_guest_script(
        &self,
        vm_name: &str,
        workdir: Option<&str>,
        extra_env: &[(String, String)],
        runner_home_override: Option<&str>,
        script: &str,
    ) -> String {
        let preamble = self.build_guest_env_preamble(vm_name, extra_env, runner_home_override);
        match workdir {
            Some(wd) => {
                let translated_wd = self.translate_guest_path(wd);
                format!(
                    "{preamble}; cd {} && {{ {script}\n}}",
                    shell_single_quote(&translated_wd)
                )
            }
            None => format!("{preamble}; {script}"),
        }
    }

    pub async fn stream_tar_to_workspace(
        &self,
        container_name: &str,
        tar_bytes: &[u8],
    ) -> Result<(), RunnerError> {
        self.stream_tar_to_path(
            container_name,
            TART_LINUX_GUEST_WORKSPACE_ROOT,
            tar_bytes,
            None,
        )
        .await
    }

    pub async fn stream_file_to_guest(
        &self,
        container_name: &str,
        guest_path: &str,
        bytes: &[u8],
        mode: &str,
        owner: Option<&str>,
    ) -> Result<(), RunnerError> {
        let translated = self.translate_guest_path(guest_path);
        let quoted_path = shell_single_quote(&translated);
        let needs_sudo = translated.starts_with("/usr/local/") || translated.starts_with("/etc/");
        let owner_cmd = match owner {
            Some(own) if needs_sudo => format!(" && chown {own} {quoted_path}"),
            _ => String::new(),
        };

        let mut cmd = TokioCommand::new(&self.config.tart_bin);
        let (stdin_bytes, op) = if bytes.is_empty() {
            let script = format!(
                "mkdir -p \"$(dirname {quoted_path})\" && : > {quoted_path} && chmod {mode} {quoted_path}{owner_cmd}"
            );
            cmd.args(["exec", container_name]);
            if needs_sudo {
                cmd.arg("sudo");
            }
            cmd.args(["sh", "-ec", &script]);
            (
                None,
                format!("exec {container_name} create_empty_file {translated}"),
            )
        } else {
            let script = format!(
                "mkdir -p \"$(dirname {quoted_path})\" && cat > {quoted_path} && chmod {mode} {quoted_path}{owner_cmd}"
            );
            cmd.args(["exec", "-i", container_name]);
            if needs_sudo {
                cmd.arg("sudo");
            }
            cmd.args(["sh", "-ec", &script]);
            (
                Some(bytes),
                format!("exec -i {container_name} stream_file {translated}"),
            )
        };

        let output =
            run_child_with_timeout(cmd, stdin_bytes, self.file_io_timeout, op.clone()).await?;
        if !output.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: op,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    pub async fn stream_tar_to_path(
        &self,
        container_name: &str,
        target_dir: &str,
        tar_bytes: &[u8],
        _owner: Option<&str>,
    ) -> Result<(), RunnerError> {
        let translated_dir = self.translate_guest_path(target_dir);
        let quoted_dir = shell_single_quote(&translated_dir);
        let script = format!("mkdir -p {quoted_dir} && tar -xf - -C {quoted_dir}");

        let mut cmd = TokioCommand::new(&self.config.tart_bin);
        cmd.args(["exec", "-i", container_name, "sh", "-ec", &script]);
        let op = format!("exec -i {container_name} tar -xf - -C {translated_dir}");
        let output =
            run_child_with_timeout(cmd, Some(tar_bytes), self.tar_io_timeout, op.clone()).await?;
        if !output.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: op,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    pub async fn read_file_from_guest(
        &self,
        container_name: &str,
        guest_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RunnerError> {
        let translated = self.translate_guest_path(guest_path);
        let quoted_path = shell_single_quote(&translated);
        let limit = max_bytes.saturating_add(1);
        let script = format!("test -f {quoted_path} && head -c {limit} {quoted_path}");
        let mut cmd = TokioCommand::new(&self.config.tart_bin);
        cmd.args(["exec", container_name, "sh", "-ec", &script]);
        let op = format!("exec {container_name} read {translated}");
        let output = run_child_with_timeout(cmd, None, self.file_io_timeout, op.clone()).await?;

        if !output.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: op,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        if output.stdout.len() > max_bytes {
            return Err(RunnerError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("guest file '{translated}' exceeds maximum {max_bytes} bytes"),
            )));
        }
        Ok(output.stdout)
    }

    pub async fn exec_shell(
        &self,
        container_name: &str,
        workdir: Option<&str>,
        script: &str,
    ) -> Result<ContainerExecOutput, RunnerError> {
        let wrapped = self.wrap_guest_script(container_name, workdir, &[], None, script);
        let mut cmd = TokioCommand::new(&self.config.tart_bin);
        cmd.args(["exec", container_name, "bash", "-c", &wrapped])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let cancel = CancellationToken::new();
        let (output, truncated) = run_tart_command_cancellable_bounded_flag(
            cmd,
            &cancel,
            "cancelled during Tart Linux exec_shell",
            Some(TART_LINUX_MAX_EXEC_OUTPUT_BYTES),
        )
        .await?;

        Ok(combine_exec_output_bounded(
            output,
            TART_LINUX_MAX_EXEC_OUTPUT_BYTES,
            truncated,
        ))
    }

    pub async fn exec_shell_isolated(
        &self,
        container_name: &str,
        workdir: Option<&str>,
        script: &str,
        on_spawn: Option<OnSpawnCallback>,
    ) -> Result<ContainerExecOutput, RunnerError> {
        let wrapped = self.wrap_guest_script(container_name, workdir, &[], None, script);
        let mut cmd = TokioCommand::new(&self.config.tart_bin);
        cmd.args(["exec", container_name, "bash", "-c", &wrapped])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let (output, truncated) = run_isolated_bounded_output(
            cmd,
            on_spawn,
            TART_LINUX_MAX_EXEC_OUTPUT_BYTES,
        )
        .await?;
        Ok(combine_exec_output_bounded(
            output,
            TART_LINUX_MAX_EXEC_OUTPUT_BYTES,
            truncated,
        ))
    }

    pub async fn exec_cli_with_deadline(
        &self,
        req: RunnerCliExecRequest<'_>,
        on_spawn: Option<OnSpawnCallback>,
    ) -> Result<DeadlineYieldOutcome, RunnerError> {
        let unset_prefix = if req.cmd_spec.env_unset.is_empty() {
            String::new()
        } else {
            let vars: Vec<&str> = req.cmd_spec.env_unset.iter().map(String::as_str).collect();
            format!("unset {}; ", vars.join(" "))
        };

        let body = if let Some(override_script) = req.override_guest_cli_script {
            format!("echo $$ > /tmp/tsf-cli.pid; {unset_prefix}{override_script}")
        } else {
            let mut argv = vec![shell_single_quote(&req.cmd_spec.program)];
            for arg in &req.cmd_spec.args {
                argv.push(shell_single_quote(arg));
            }
            let stdin_redir = req
                .cmd_spec
                .stdin_file
                .as_deref()
                .map(|p| format!(" < {}", shell_single_quote(p)))
                .unwrap_or_default();
            format!(
                "echo $$ > /tmp/tsf-cli.pid; {unset_prefix}exec {}{stdin_redir}",
                argv.join(" ")
            )
        };

        let extra_env: Vec<(String, String)> = req
            .cmd_spec
            .env_set
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        let wrapped = self.wrap_guest_script(
            req.container_name,
            Some(req.workdir),
            &extra_env,
            Some(req.runner_home),
            &body,
        );

        let mut tart_cmd = TokioCommand::new(&self.config.tart_bin);
        tart_cmd.args(["exec", req.container_name, "bash", "-c", &wrapped]);

        let runner_for_int = self.clone();
        let vm_int = req.container_name.to_string();
        let on_sigint: DeadlineSignalHook = Arc::new(move || {
            let runner = runner_for_int.clone();
            let vm = vm_int.clone();
            Box::pin(async move {
                let _ = runner
                    .exec_shell(
                        &vm,
                        None,
                        "if [ -f /tmp/tsf-cli.pid ]; then kill -INT \"$(cat /tmp/tsf-cli.pid)\" 2>/dev/null || true; fi",
                    )
                    .await;
            })
        });

        let runner_for_term = self.clone();
        let vm_term = req.container_name.to_string();
        let on_sigterm: DeadlineSignalHook = Arc::new(move || {
            let runner = runner_for_term.clone();
            let vm = vm_term.clone();
            Box::pin(async move {
                let _ = runner
                    .exec_shell(
                        &vm,
                        None,
                        "if [ -f /tmp/tsf-cli.pid ]; then kill -TERM \"$(cat /tmp/tsf-cli.pid)\" 2>/dev/null || true; fi",
                    )
                    .await;
            })
        });

        let outcome = run_child_with_deadline_yield_opts(
            tart_cmd,
            DeadlineYieldOptions {
                deadline_budget: req.deadline_budget,
                sigint_grace: req.sigint_grace,
                on_spawn,
                on_sigint: Some(on_sigint),
                on_sigterm: Some(on_sigterm),
            },
        )
        .await?;
        Ok(outcome)
    }

    /// Unconditional two-step Tart Linux VM teardown (`tart stop --timeout 1 <vm>` -> `tart delete <vm>`),
    /// strictly bounded within ADR-0008's 45s drain budget and verified via `tart list --format json`
    /// (NEVER trusting arbitrary stderr substrings like `"not found"` / `"does not exist"`).
    pub async fn remove_container(&self, container_name: &str) -> Result<(), RunnerError> {
        let stop_timeout = self
            .config
            .teardown_command_timeout
            .min(Duration::from_secs(10));
        let mut stop_cmd = TokioCommand::new(&self.config.tart_bin);
        stop_cmd
            .args(["stop", "--timeout", "1", container_name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = run_tart_command_with_timeout(stop_cmd, stop_timeout).await;

        let running = {
            let mut guard = self.running_vms.lock().await;
            guard.remove(container_name)
        };
        if let Some(mut vm) = running
            && tokio::time::timeout(Duration::from_secs(3), vm.child.wait())
                .await
                .is_err()
        {
            let _ = vm.child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), vm.child.wait()).await;
        }

        self.vm_envs
            .lock()
            .expect("poisoned vm_envs lock")
            .remove(container_name);

        let delete_timeout = self.config.teardown_command_timeout;
        let mut del_cmd = TokioCommand::new(&self.config.tart_bin);
        del_cmd
            .args(["delete", container_name])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let del_out = match run_tart_command_with_timeout(del_cmd, delete_timeout).await {
            Ok(out) => out,
            Err(timeout_or_io) => {
                return Err(RunnerError::TartCommandFailed {
                    args: format!("delete {container_name}"),
                    stderr: timeout_or_io,
                });
            }
        };
        if !del_out.status.success() {
            let stderr = String::from_utf8_lossy(&del_out.stderr).trim().to_string();
            // P2-3: NEVER infer VM absence from arbitrary stderr substrings (`"not found"` /
            // `"does not exist"`). Require a cleanly parsed `tart list --format json` inventory
            // positively confirming `container_name` is absent before returning `Ok(())`.
            let list_timeout = self
                .config
                .teardown_command_timeout
                .min(Duration::from_secs(5));
            match verify_tart_vm_absent_json(
                &self.config.tart_bin.to_string_lossy(),
                container_name,
                list_timeout,
            )
            .await
            {
                Ok(true) => return Ok(()),
                Ok(false) => {
                    return Err(RunnerError::TartCommandFailed {
                        args: format!("delete {container_name}"),
                        stderr: if stderr.is_empty() {
                            format!(
                                "tart delete exited with {} and VM '{container_name}' is still present in tart list",
                                del_out.status
                            )
                        } else {
                            stderr
                        },
                    });
                }
                Err(list_err) => {
                    return Err(RunnerError::TartCommandFailed {
                        args: format!("delete {container_name}"),
                        stderr: if stderr.is_empty() {
                            format!(
                                "tart delete exited with {} and inventory verification failed: {list_err}",
                                del_out.status
                            )
                        } else {
                            format!("{stderr} (inventory verification failed: {list_err})")
                        },
                    });
                }
            }
        }
        Ok(())
    }
}

/// Parameters for [`TartLinuxRunner::probe_softnet_isolation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftnetIsolationProbeOptions {
    /// Optional Mac host LAN IPv4 address to verify blocked from inside the guest.
    pub host_lan_ip: Option<String>,
    /// Optional active TCP port listening on the Mac host (`0.0.0.0:<port>`) to verify blocked
    /// over both the Softnet vmnet gateway IP and `host_lan_ip`.
    pub host_probe_port: Option<u16>,
    /// Guest TCP port opened briefly to verify host -> VM incoming traffic is blocked by `in`.
    pub guest_ingress_probe_port: u16,
    /// Whether public internet (`https://registry-1.docker.io/v2/`) is expected to be reachable
    /// (`true` for `PublicEgressOnly`, `false` for `HermeticOffline`).
    pub expect_public_egress: bool,
}

impl Default for SoftnetIsolationProbeOptions {
    fn default() -> Self {
        Self {
            host_lan_ip: None,
            host_probe_port: None,
            guest_ingress_probe_port: 18_999,
            expect_public_egress: true,
        }
    }
}

/// Structured evidence returned by [`TartLinuxRunner::probe_softnet_isolation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoftnetIsolationProbeReport {
    pub gateway_ip: String,
    pub guest_ip: String,
    pub blocked_targets: Vec<String>,
    pub unexpected_reachable: Vec<String>,
    pub ingress_blocked: bool,
    pub public_egress_reachable: bool,
    pub public_egress_http_code: String,
    pub public_egress_matches_policy: bool,
    pub zero_virtiofs_mounts: bool,
    pub docker_version: String,
}

impl SoftnetIsolationProbeReport {
    /// Return `true` iff every negative isolation assertion, ingress block, public-egress policy,
    /// zero-VirtioFS check, and guest `dockerd` check passed.
    pub fn is_fully_isolated(&self) -> bool {
        self.unexpected_reachable.is_empty()
            && self.ingress_blocked
            && self.public_egress_matches_policy
            && self.zero_virtiofs_mounts
            && !self.docker_version.is_empty()
    }
}

impl From<TartLinuxRunner> for Arc<dyn Runner> {
    fn from(runner: TartLinuxRunner) -> Self {
        Arc::new(runner)
    }
}

impl Runner for TartLinuxRunner {
    fn image(&self) -> &str {
        &self.config.base_image
    }

    fn runner_kind(&self) -> &'static str {
        "tart_linux"
    }

    fn cli_binary_path(&self) -> Option<&Path> {
        Some(&self.config.tart_bin)
    }

    fn guest_home(&self) -> &str {
        TART_LINUX_GUEST_HOME
    }

    fn guest_workspace_root(&self) -> &str {
        TART_LINUX_GUEST_WORKSPACE_ROOT
    }

    fn guest_run_dir(&self) -> &str {
        TART_LINUX_GUEST_RUN_DIR
    }

    fn guest_user(&self) -> Option<&str> {
        Some("admin")
    }

    fn guest_chown(&self) -> Option<&str> {
        None
    }

    fn reconcile_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn verify_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>> {
        Box::pin(async move { TartLinuxRunner::verify_egress_guard(self).await })
    }

    fn start_container<'a>(
        &'a self,
        spec: &'a RunnerContainerSpec,
    ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>> {
        Box::pin(async move { TartLinuxRunner::start_container(self, spec).await })
    }

    fn stream_tar_to_workspace<'a>(
        &'a self,
        container_name: &'a str,
        tar_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async move {
            TartLinuxRunner::stream_tar_to_workspace(self, container_name, tar_bytes).await
        })
    }

    fn stream_file_to_guest<'a>(
        &'a self,
        container_name: &'a str,
        guest_path: &'a str,
        bytes: &'a [u8],
        mode: &'a str,
        owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async move {
            TartLinuxRunner::stream_file_to_guest(self, container_name, guest_path, bytes, mode, owner)
                .await
        })
    }

    fn stream_tar_to_path<'a>(
        &'a self,
        container_name: &'a str,
        target_dir: &'a str,
        tar_bytes: &'a [u8],
        owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async move {
            TartLinuxRunner::stream_tar_to_path(self, container_name, target_dir, tar_bytes, owner)
                .await
        })
    }

    fn read_file_from_guest<'a>(
        &'a self,
        container_name: &'a str,
        guest_path: &'a str,
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>> {
        Box::pin(async move {
            TartLinuxRunner::read_file_from_guest(self, container_name, guest_path, max_bytes).await
        })
    }

    fn exec_shell<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        Box::pin(async move { TartLinuxRunner::exec_shell(self, container_name, workdir, script).await })
    }

    fn exec_shell_isolated<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
        on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        Box::pin(async move {
            TartLinuxRunner::exec_shell_isolated(self, container_name, workdir, script, on_spawn)
                .await
        })
    }

    fn exec_cli_with_deadline<'a>(
        &'a self,
        req: RunnerCliExecRequest<'a>,
        on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>> {
        Box::pin(async move { TartLinuxRunner::exec_cli_with_deadline(self, req, on_spawn).await })
    }

    fn spawn_mcp_relay<'a>(
        &'a self,
        container_name: &'a str,
        _user: Option<&'a str>,
        relay_guest_path: &'a str,
        sock_path: &'a str,
        broker: HostMcpBroker,
    ) -> Pin<Box<dyn Future<Output = Result<McpRelaySession, RelayError>> + Send + 'a>> {
        Box::pin(async move {
            McpRelaySession::spawn_tart_exec(
                &self.config.tart_bin,
                container_name,
                relay_guest_path,
                sock_path,
                broker,
            )
            .await
        })
    }

    fn inspect_oom<'a>(
        &'a self,
        _container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>> {
        Box::pin(async {
            Ok(DockerOomInspect {
                oom_killed: false,
                exit_code: None,
            })
        })
    }

    fn remove_container<'a>(
        &'a self,
        container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async move { TartLinuxRunner::remove_container(self, container_name).await })
    }
}

// ---------------------------------------------------------------------------
// Tart Linux RunnerBackend (`adapter = "tart_linux"`)
// ---------------------------------------------------------------------------

/// Host-owned Tart ARM64 Linux VM Runner Execution platform backend (Spec §3.1, §3.3, §3.4).
#[derive(Clone)]
pub struct TartLinuxRunnerBackend {
    platform: RunnerPlatformConfig,
    runner: TartLinuxRunner,
    /// Optional explicit directory containing Tart VM bundles (`<vms_dir>/<base_image>/`),
    /// overriding `$TART_HOME/vms` and `$HOME/.tart/vms` for deterministic inspection & tests.
    vms_dir: Option<PathBuf>,
    /// Optional explicit verified capability set (test seam when no sidecar is present).
    verified_capabilities_override: Option<BTreeSet<String>>,
    /// Optional `RunsLedger` handle for durable `runner_vm_ownership` registration BEFORE VM boot
    /// and cleanup ONLY after confirmed VM deletion (Spec §3.4 step 2).
    ledger: Option<Arc<Mutex<RunsLedger>>>,
    /// Explicit test-only opt-out permitting execution without a durable `RunsLedger` attached.
    /// Production execution fails closed when `ledger` is `None`.
    allow_missing_ledger_for_tests: bool,
}

impl std::fmt::Debug for TartLinuxRunnerBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TartLinuxRunnerBackend")
            .field("platform", &self.platform)
            .field("runner", &self.runner)
            .field("vms_dir", &self.vms_dir)
            .field("has_ledger", &self.ledger.is_some())
            .field(
                "allow_missing_ledger_for_tests",
                &self.allow_missing_ledger_for_tests,
            )
            .finish()
    }
}

impl TartLinuxRunnerBackend {
    /// Construct a new [`TartLinuxRunnerBackend`] from a validated [`RunnerPlatformConfig`].
    pub fn new(
        platform: RunnerPlatformConfig,
        tart_bin: Option<PathBuf>,
        softnet_bin: Option<PathBuf>,
    ) -> Self {
        let mut cfg = TartLinuxRunnerConfig::default();
        if let Some(bin) = tart_bin {
            cfg.tart_bin = bin;
        }
        if let Some(base) = &platform.base_image {
            cfg.base_image = base.clone();
        }
        if let Some(softnet) = softnet_bin {
            cfg.softnet_bin = softnet;
        }
        Self {
            platform,
            runner: TartLinuxRunner::new(cfg),
            vms_dir: None,
            verified_capabilities_override: None,
            ledger: None,
            allow_missing_ledger_for_tests: false,
        }
    }

    /// Construct from an explicit [`TartLinuxRunner`] instance.
    pub fn with_runner(platform: RunnerPlatformConfig, runner: TartLinuxRunner) -> Self {
        Self {
            platform,
            runner,
            vms_dir: None,
            verified_capabilities_override: None,
            ledger: None,
            allow_missing_ledger_for_tests: false,
        }
    }

    /// Attach a [`RunsLedger`] handle for durable VM ownership registration before boot and
    /// clearance only after confirmed VM deletion (Spec §3.4 step 2).
    pub fn with_ledger(mut self, ledger: Arc<Mutex<RunsLedger>>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    /// Explicit test-only opt-out allowing execution without a durable [`RunsLedger`].
    pub fn with_ledger_optional_for_tests(mut self) -> Self {
        self.allow_missing_ledger_for_tests = true;
        self
    }

    /// Override the directory scanned for Tart VM bundles (`<vms_dir>/<base_image>/`).
    pub fn with_vms_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.vms_dir = Some(dir.into());
        self
    }

    /// Override host teardown command timeout (default 15s, within ADR-0008's 45s drain budget).
    pub fn with_teardown_command_timeout(mut self, timeout: Duration) -> Self {
        self.runner.config.teardown_command_timeout = timeout;
        self
    }

    /// Override post-failure artifact extraction budget (default 10s).
    pub fn with_artifact_collect_timeout(mut self, timeout: Duration) -> Self {
        self.runner.config.artifact_collect_timeout = timeout;
        self
    }

    /// Attach an explicit verified capability probe set (for deterministic tests when no
    /// `tsf-capabilities.json` sidecar or `tart get` capability metadata is present).
    pub fn with_verified_capabilities_override(mut self, caps: BTreeSet<String>) -> Self {
        self.verified_capabilities_override = Some(
            caps.into_iter()
                .map(|c| c.trim().to_ascii_lowercase())
                .filter(|c| !c.is_empty())
                .collect(),
        );
        self
    }

    /// Override whether `execute()` runs post-boot guest Docker + hygiene + Softnet preflight
    /// checks (defaults `true` in production; mock unit tests may disable).
    pub fn with_guest_health_verification(mut self, enabled: bool) -> Self {
        self.runner.config.verify_guest_health = enabled;
        self.runner.config.verify_softnet_preflight = enabled;
        self
    }

    /// Explicitly enable or disable post-boot Softnet isolation preflight verification
    /// independently of guest Docker health checks (useful for targeted preflight tests).
    pub fn with_softnet_preflight_verification(mut self, enabled: bool) -> Self {
        self.runner.config.verify_softnet_preflight = enabled;
        self
    }

    /// Override the Softnet network isolation policy applied to launched Linux VMs.
    pub fn with_network_policy_override(mut self, policy: TartLinuxNetworkPolicy) -> Self {
        let mut cfg = self.runner.config().clone();
        cfg.network_policy_override = Some(policy);
        self.runner = TartLinuxRunner::new(cfg);
        self
    }

    pub fn tart_linux_runner(&self) -> &TartLinuxRunner {
        &self.runner
    }

    fn base_image_parts(&self) -> (&str, Option<&str>) {
        parse_tart_base_image_ref(&self.runner.config().base_image)
    }

    fn resolve_vm_bundle_dir(&self) -> Option<PathBuf> {
        let (base_vm_name, _) = self.base_image_parts();
        let root = self
            .vms_dir
            .clone()
            .or_else(|| {
                std::env::var_os("TART_HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join("vms"))
            })
            .or_else(|| {
                std::env::var_os("HOME")
                    .filter(|v| !v.is_empty())
                    .map(|h| PathBuf::from(h).join(".tart").join("vms"))
            })?;
        let candidate = root.join(base_vm_name);
        candidate.is_dir().then_some(candidate)
    }

    async fn probe_base_image_metadata(&self) -> Result<TartBaseImageMetadata, RunnerError> {
        let (base_vm_name, _) = self.base_image_parts();
        let meta_timeout = self
            .runner
            .config()
            .teardown_command_timeout
            .min(Duration::from_secs(10));
        let mut cmd = TokioCommand::new(&self.runner.config().tart_bin);
        cmd.args(["get", base_vm_name, "--format", "json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = run_tart_command_with_timeout(cmd, meta_timeout)
            .await
            .map_err(|stderr| RunnerError::TartCommandFailed {
                args: format!("get {base_vm_name} --format json"),
                stderr,
            })?;

        if !output.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: format!("get {base_vm_name} --format json"),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        parse_tart_get_json_metadata(&stdout, base_vm_name)
    }

    async fn inspect_impl(&self) -> Result<RunnerCapabilities, RunnerError> {
        let (base_vm_name, pinned_disk_sha256) = self.base_image_parts();
        let mut diagnostics = Vec::new();
        let mut verified = true;

        // Require strict `@sha256:<64 lowercase hex>` digest pinning unconditionally per Spec §3.4.
        if pinned_disk_sha256.is_none() {
            verified = false;
            diagnostics.push(format!(
                "TartLinux base_image '{}' must be digest-pinned ('<vm>@sha256:<64 lowercase hex>') per Spec §3.4",
                self.runner.config().base_image
            ));
        }

        let metadata = match self.probe_base_image_metadata().await {
            Ok(meta) => Some(meta),
            Err(err) => {
                verified = false;
                diagnostics.push(format!("`tart get {base_vm_name} --format json` failed: {err}"));
                None
            }
        };

        let bundle_inspection = match self.resolve_vm_bundle_dir() {
            Some(dir) => match tokio::task::spawn_blocking(move || inspect_tart_vm_bundle(&dir))
                .await
            {
                Ok(res) => Ok(res),
                Err(err) => Err(format!("Tart Linux VM bundle inspection task failed: {err}")),
            },
            None => Err(format!(
                "Tart Linux VM bundle directory for '{base_vm_name}' not found on disk (checked vms_dir / $TART_HOME/vms / $HOME/.tart/vms)"
            )),
        };

        let image_revision = match (metadata.as_ref(), &bundle_inspection) {
            (Some(meta), Ok(Ok(bundle))) => {
                if let Some(expected_hex) = pinned_disk_sha256 {
                    match bundle.disk_sha256.as_deref() {
                        Some(actual_hex) if actual_hex.eq_ignore_ascii_case(expected_hex) => {}
                        Some(actual_hex) => {
                            verified = false;
                            diagnostics.push(format!(
                                "pinned base_image disk.img SHA-256 mismatch for '{base_vm_name}': expected sha256:{expected_hex}, got sha256:{actual_hex}"
                            ));
                        }
                        None => {
                            verified = false;
                            diagnostics.push(format!(
                                "pinned base_image '{base_vm_name}' missing disk.img SHA-256"
                            ));
                        }
                    }
                }

                if let Some(ref bundle_fp) = bundle.bundle_fingerprint {
                    format!(
                        "sha256:{}",
                        sha256_hex(
                            format!(
                                "tart-linux-vm-image-v1:{base_vm_name}:{}:bundle:{bundle_fp}",
                                meta.image_revision
                            )
                            .as_bytes()
                        )
                    )
                } else {
                    verified = false;
                    diagnostics.push(format!(
                        "Tart Linux VM bundle for '{base_vm_name}' produced no content fingerprint"
                    ));
                    String::new()
                }
            }
            (Some(_meta), Ok(Err(err))) => {
                verified = false;
                diagnostics.push(format!(
                    "failed inspecting Tart Linux VM bundle for '{base_vm_name}': {err}"
                ));
                String::new()
            }
            (Some(_meta), Err(err)) => {
                verified = false;
                diagnostics.push(err.clone());
                String::new()
            }
            (None, _) => String::new(),
        };

        let mut sidecar_caps: Option<BTreeSet<String>> = None;
        if let Ok(Ok(bundle)) = bundle_inspection.as_ref() {
            match &bundle.sidecar_capabilities {
                Some(Ok(caps)) => {
                    sidecar_caps = Some(caps.clone());
                }
                Some(Err(err)) => {
                    verified = false;
                    diagnostics.push(format!(
                        "invalid tsf-capabilities.json in Tart Linux VM bundle '{base_vm_name}': {err}"
                    ));
                }
                None => {}
            }
        }

        let softnet_verified = match self.runner.verify_egress_guard().await {
            Ok(EgressGuardStatus::Verified) => true,
            Ok(EgressGuardStatus::SoftnetPermissionsInvalid { detail }) => {
                verified = false;
                diagnostics.push(format!("softnet SUID preflight failed: {detail}"));
                false
            }
            Ok(EgressGuardStatus::Missing { missing_rules }) => {
                verified = false;
                diagnostics.push(format!(
                    "egress guard missing rules: {}",
                    missing_rules.join(", ")
                ));
                false
            }
            Err(err) => {
                verified = false;
                diagnostics.push(format!("softnet preflight error: {err}"));
                false
            }
        };

        // R6 P2-6 & R7 P2-5: Enforce platform OS == Linux AND arch == arm64 for
        // `TartLinuxRunnerBackend` per Spec §3.4 so configured platform metadata can NEVER
        // contradict the inspected ARM64 Linux guest VM.
        if self.platform.os != RunnerOs::Linux {
            verified = false;
            diagnostics.push(format!(
                "TartLinuxRunnerBackend '{}' requires configured os = 'linux', got '{}'",
                self.platform.id,
                self.platform.os.as_str()
            ));
        }
        if self.platform.arch != RunnerArch::Arm64 {
            verified = false;
            diagnostics.push(format!(
                "TartLinuxRunnerBackend '{}' requires configured arch = 'arm64' per Spec §3.4, got '{}'",
                self.platform.id,
                self.platform.arch.as_str()
            ));
        }

        let mut capabilities = BTreeSet::new();
        if let Some(meta) = metadata.as_ref() {
            // Unconditionally verify guest OS == linux and CPU arch == arm64/aarch64,
            // independent of whether `platform.capabilities` declares `"linux"` or `"arm64"`.
            if !matches!(meta.vm_os.as_deref(), Some("linux")) {
                verified = false;
                diagnostics.push(format!(
                    "Tart Linux VM '{base_vm_name}' OS verification failed: expected 'linux', got {:?}",
                    meta.vm_os
                ));
            }
            let detected_arch = meta.vm_arch.as_deref().unwrap_or(if cfg!(target_arch = "aarch64") {
                "arm64"
            } else {
                "x86_64"
            });
            if !matches!(detected_arch, "arm64" | "aarch64") {
                verified = false;
                diagnostics.push(format!(
                    "Tart Linux VM '{base_vm_name}' arch verification failed: expected 'arm64', got '{detected_arch}'"
                ));
            }

            let (verified_caps, cap_diags) = verify_tart_linux_capabilities(
                &self.platform.capabilities,
                base_vm_name,
                meta,
                softnet_verified,
                sidecar_caps.as_ref(),
                self.verified_capabilities_override.as_ref(),
            );
            capabilities = verified_caps;
            if !cap_diags.is_empty() {
                verified = false;
                diagnostics.extend(cap_diags);
            }
        }

        let platform_revision = compute_platform_revision(
            &self.platform,
            &image_revision,
            softnet_verified,
            &capabilities,
        );
        let reported_os = metadata
            .as_ref()
            .and_then(|m| m.vm_os.clone())
            .unwrap_or_else(|| self.platform.os.as_str().to_string());

        Ok(RunnerCapabilities {
            platform_id: self.platform.id.clone(),
            platform_revision,
            image_revision,
            os: reported_os,
            arch: self.platform.arch.as_str().to_string(),
            isolation: self.platform.isolation,
            capabilities,
            verified,
            diagnostics,
        })
    }

    fn register_durable_vm_ownership(
        &self,
        plan: &AdmittedExecutionPlan,
        vm_name: &str,
    ) -> Result<(), RunnerError> {
        let Some(ref ledger) = self.ledger else {
            if self.allow_missing_ledger_for_tests {
                return Ok(());
            }
            return Err(RunnerError::VerificationFailed {
                reason: format!(
                    "TartLinuxRunnerBackend '{}' requires a durable RunsLedger for VM ownership registration before launching '{vm_name}'",
                    self.platform.id
                ),
            });
        };
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let row = RunnerVmOwnershipRow {
            vm_name: vm_name.to_string(),
            run_ulid: plan.run_id.to_string(),
            platform_id: plan.plan.platform_id.0.clone(),
            adapter_kind: "tart_linux".to_string(),
            owner_workflow_id: plan
                .owner_workflow_id
                .clone()
                .or_else(|| Some(plan.run_id.workflow_id())),
            workitem_id: plan.workitem_id.clone(),
            created_at_ms: now_ms,
        };
        let guard = ledger.lock().map_err(|e| RunnerError::VerificationFailed {
            reason: format!("runs-ledger mutex poisoned while registering VM ownership: {e}"),
        })?;
        guard
            .register_runner_vm_ownership(&row)
            .map_err(|e| RunnerError::VerificationFailed {
                reason: format!("failed persisting durable VM ownership for '{vm_name}': {e}"),
            })
    }

    fn clear_durable_vm_ownership(&self, vm_name: &str) {
        if let Some(ref ledger) = self.ledger
            && let Ok(guard) = ledger.lock()
        {
            let _ = guard.clear_runner_vm_ownership(vm_name);
        }
    }

    fn launch_lock_dir(&self) -> PathBuf {
        tart_launch_lock_dir(self.vms_dir.as_deref())
    }

    fn launch_lock_path(&self, vm_name: &str) -> PathBuf {
        tart_launch_lock_path(self.vms_dir.as_deref(), vm_name)
    }

    fn launch_fence_path(&self, vm_name: &str) -> PathBuf {
        tart_launch_fence_path(self.vms_dir.as_deref(), vm_name)
    }

    fn try_acquire_launch_lock(
        &self,
        vm_name: &str,
    ) -> Result<Option<TartLaunchLockGuard>, RunnerError> {
        let dir = self.launch_lock_dir();
        std::fs::create_dir_all(&dir)?;
        let path = self.launch_lock_path(vm_name);
        TartLaunchLockGuard::try_lock_exclusive(&path).map_err(RunnerError::Io)
    }

    fn fence_and_try_lock(&self, vm_name: &str) -> Result<Option<TartLaunchLockGuard>, RunnerError> {
        fence_and_try_lock_tart_run(self.vms_dir.as_deref(), vm_name).map_err(RunnerError::Io)
    }

    fn verify_launch_not_fenced(&self, vm_name: &str, check_ledger: bool) -> Result<(), RunnerError> {
        let fence_path = self.launch_fence_path(vm_name);
        match fence_path.try_exists() {
            Ok(true) => {
                return Err(RunnerError::VerificationFailed {
                    reason: format!(
                        "Tart Linux VM '{vm_name}' was fenced by concurrent reconciliation; aborting launch"
                    ),
                });
            }
            Ok(false) => {}
            Err(err) => {
                return Err(RunnerError::VerificationFailed {
                    reason: format!(
                        "failed checking Tart Linux launch fence '{}' for '{vm_name}': {err}",
                        fence_path.display()
                    ),
                });
            }
        }
        if check_ledger && let Some(ref ledger) = self.ledger {
            let guard = ledger.lock().map_err(|e| RunnerError::VerificationFailed {
                reason: format!(
                    "runs-ledger mutex poisoned while re-verifying durable VM ownership for '{vm_name}': {e}"
                ),
            })?;
            match guard.get_runner_vm_ownership(vm_name) {
                Ok(Some(_)) => {}
                Ok(None) => {
                    return Err(RunnerError::VerificationFailed {
                        reason: format!(
                            "durable VM ownership row for '{vm_name}' was cleared by reconciliation; aborting launch"
                        ),
                    });
                }
                Err(err) => {
                    return Err(RunnerError::VerificationFailed {
                        reason: format!(
                            "failed re-verifying durable VM ownership for '{vm_name}': {err}"
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    async fn execute_impl(
        &self,
        plan: &AdmittedExecutionPlan,
        workload: RunnerWorkload,
        cancel: CancellationToken,
    ) -> Result<ExecutionOutcome, RunnerError> {
        let started = Instant::now();
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled {
                reason: "cancelled before Tart Linux VM launch".into(),
            });
        }

        // Fail closed for InteractiveTurn workloads BEFORE cloning/booting any VM: the minimal
        // container-build/verify Linux VM does not carry interactive agent CLI toolchains.
        if matches!(workload, RunnerWorkload::InteractiveTurn(_)) {
            return Err(RunnerError::VerificationFailed {
                reason: format!(
                    "TartLinuxRunnerBackend '{}' does not support InteractiveTurn workloads (use a Docker or Tart macOS Execution platform)",
                    self.platform.id
                ),
            });
        }

        // Fail closed on invalid or unrepresentable resource allocations BEFORE any host side effects.
        let (admitted_cpus, admitted_memory_mib) = validate_tart_linux_allocation(
            plan.plan.allocation.vcpus,
            plan.plan.allocation.memory_mib,
        )?;

        // Fail-closed live revision verification BEFORE cloning/booting any VM (Spec §3.3).
        let live = self.inspect_impl().await?;
        verify_live_matches_admitted(&plan.plan, &live)?;

        let policy = self
            .runner
            .config()
            .network_policy_override
            .unwrap_or_else(|| select_tart_linux_network_policy(&workload));
        let parts = decompose_workload(&workload);
        let vm_name = plan.run_id.runner_name();
        let (base_vm_name, _) = self.base_image_parts();
        let spec = RunnerContainerSpec {
            run_id: plan.run_id,
            workitem_id: plan.workitem_id.clone(),
            pool: RunnerPool::LinuxHeavy,
            image: base_vm_name.to_string(),
            caches: parts.caches.to_vec(),
            env: parts.env.to_vec(),
        };

        // P1-2: Acquire exclusive per-run launch flock across ownership registration + clone +
        // set + boot so concurrent reconciliation during a slow clone sees the in-flight launch,
        // fences it, and NEVER releases coordinator capacity before the clone exits cleanly.
        let Some(launch_guard) = self.try_acquire_launch_lock(&vm_name)? else {
            return Err(RunnerError::VerificationFailed {
                reason: format!(
                    "Tart Linux VM '{vm_name}' launch lock is already held by a concurrent launch or reconciliation"
                ),
            });
        };

        // Fail closed immediately if reconciliation already fenced this Run before we even cloned.
        self.verify_launch_not_fenced(&vm_name, false)?;

        // Persist durable VM ownership in `RunsLedger` BEFORE cloning/booting (Spec §3.4 step 2)
        // so `OrphanReaper` can recover leaked clones across worker crashes/restarts.
        self.register_durable_vm_ownership(plan, &vm_name)?;

        let fence_path = self.launch_fence_path(&vm_name);
        let fence_ledger = self.ledger.clone();
        let fence_vm_name = vm_name.clone();
        let fence_check = move || -> Result<(), RunnerError> {
            match fence_path.try_exists() {
                Ok(true) => {
                    return Err(RunnerError::VerificationFailed {
                        reason: format!(
                            "Tart Linux VM '{fence_vm_name}' was fenced by concurrent reconciliation; aborting launch"
                        ),
                    });
                }
                Ok(false) => {}
                Err(err) => {
                    return Err(RunnerError::VerificationFailed {
                        reason: format!(
                            "failed checking Tart Linux launch fence '{}' for '{fence_vm_name}': {err}",
                            fence_path.display()
                        ),
                    });
                }
            }
            if let Some(ref ledger) = fence_ledger {
                let guard = ledger.lock().map_err(|e| RunnerError::VerificationFailed {
                    reason: format!(
                        "runs-ledger mutex poisoned while re-verifying durable VM ownership for '{fence_vm_name}': {e}"
                    ),
                })?;
                match guard.get_runner_vm_ownership(&fence_vm_name) {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        return Err(RunnerError::VerificationFailed {
                            reason: format!(
                                "durable VM ownership row for '{fence_vm_name}' was cleared by reconciliation; aborting launch"
                            ),
                        });
                    }
                    Err(err) => {
                        return Err(RunnerError::VerificationFailed {
                            reason: format!(
                                "failed re-verifying durable VM ownership for '{fence_vm_name}': {err}"
                            ),
                        });
                    }
                }
            }
            Ok(())
        };

        let start_res = self
            .runner
            .start_container_with_resources_and_policy_cancellable_fenced(
                &spec,
                admitted_cpus,
                admitted_memory_mib,
                policy,
                self.platform.arch,
                &cancel,
                Some(&fence_check),
            )
            .await;
        if let Err(err) = start_res {
            let rm_res = self.runner.remove_container(&vm_name).await;
            drop(launch_guard);
            if let Err(rm_err) = rm_res {
                // Retain durable VM ownership row in `RunsLedger` so `OrphanReaper` reaps it!
                return Err(RunnerError::CleanupFailed {
                    runner_name: vm_name,
                    reason: format!(
                        "Tart Linux VM start failed ({err}) and VM removal also failed: {rm_err}"
                    ),
                });
            }
            self.clear_durable_vm_ownership(&vm_name);
            return Err(err);
        }

        // Re-verify fence/ownership one final time BEFORE dropping `launch_guard` and entering
        // Phase 2 (live workload execution). Now that `tart run` is live in `tart list`, dropping
        // `launch_guard` allows targeted reconciliation to stop/delete the VM if guest steps hang.
        if let Err(fence_err) = self.verify_launch_not_fenced(&vm_name, true) {
            let rm_res = self.runner.remove_container(&vm_name).await;
            drop(launch_guard);
            if let Err(rm_err) = rm_res {
                return Err(RunnerError::CleanupFailed {
                    runner_name: vm_name,
                    reason: format!(
                        "Tart Linux VM fenced after boot ({fence_err}) and VM removal failed: {rm_err}"
                    ),
                });
            }
            self.clear_durable_vm_ownership(&vm_name);
            return Err(fence_err);
        }
        drop(launch_guard);

        let exec_result = self
            .run_workload_inside_vm(&vm_name, plan, &parts, &cancel)
            .await;

        // ALWAYS stop & delete the disposable Tart Linux VM BEFORE returning (completion, error, or cancel).
        // Propagate removal failures (and retain durable ownership) so callers NEVER release capacity
        // while a live VM remains.
        let remove_res = self.runner.remove_container(&vm_name).await;

        match (exec_result, remove_res) {
            (Ok(mut outcome), Ok(())) => {
                self.clear_durable_vm_ownership(&vm_name);
                if matches!(self.launch_fence_path(&vm_name).try_exists(), Ok(false)) {
                    let _ = std::fs::remove_file(self.launch_lock_path(&vm_name));
                }
                outcome.duration_ms = started.elapsed().as_millis() as u64;
                Ok(outcome)
            }
            (Ok(_), Err(rm_err)) => Err(RunnerError::CleanupFailed {
                runner_name: vm_name,
                reason: format!("disposable Tart Linux VM removal failed after execution: {rm_err}"),
            }),
            (Err(exec_err), Ok(())) => {
                self.clear_durable_vm_ownership(&vm_name);
                if matches!(self.launch_fence_path(&vm_name).try_exists(), Ok(false)) {
                    let _ = std::fs::remove_file(self.launch_lock_path(&vm_name));
                }
                Err(exec_err)
            }
            (Err(exec_err), Err(rm_err)) => Err(RunnerError::CleanupFailed {
                runner_name: vm_name,
                reason: format!(
                    "execution failed ({exec_err}) and disposable Tart Linux VM removal also failed: {rm_err}"
                ),
            }),
        }
    }

    async fn run_workload_inside_vm(
        &self,
        vm_name: &str,
        plan: &AdmittedExecutionPlan,
        parts: &WorkloadParts<'_>,
        cancel: &CancellationToken,
    ) -> Result<ExecutionOutcome, RunnerError> {
        let workdir = parts
            .options
            .workdir
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(|w| self.runner.translate_guest_path(w))
            .unwrap_or_else(|| TART_LINUX_GUEST_WORKSPACE_ROOT.to_string());

        if let Some(tar_bytes) = parts.workspace_tar {
            run_cancellable(
                cancel,
                self.runner.stream_tar_to_workspace(vm_name, tar_bytes),
                "cancelled while streaming workspace tar to Tart Linux VM",
            )
            .await?;
        } else {
            let mkdir_wrapped = self.runner.wrap_guest_script(
                vm_name,
                None,
                &[],
                None,
                &format!("mkdir -p {TART_LINUX_GUEST_WORKSPACE_ROOT}"),
            );
            let mut mkdir_cmd = TokioCommand::new(&self.runner.config().tart_bin);
            mkdir_cmd
                .args(["exec", vm_name, "bash", "-c", &mkdir_wrapped])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mkdir_timeout = self.runner.file_io_timeout.min(Duration::from_secs(15));
            match run_tart_command_cancellable_bounded_timed(
                mkdir_cmd,
                cancel,
                "cancelled while creating workspace directory in Tart Linux VM",
                Some(mkdir_timeout),
                Some(16 * 1024),
            )
            .await?
            {
                Ok(out) if out.status.success() => {}
                Ok(out) => {
                    return Err(RunnerError::TartCommandFailed {
                        args: format!("exec {vm_name} mkdir -p {TART_LINUX_GUEST_WORKSPACE_ROOT}"),
                        stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
                    });
                }
                Err(_) => {
                    return Err(RunnerError::TartCommandFailed {
                        args: format!("exec {vm_name} mkdir -p {TART_LINUX_GUEST_WORKSPACE_ROOT}"),
                        stderr: format!("timed out after {mkdir_timeout:?}"),
                    });
                }
            }
        }
        for extra_ws_tar in &parts.options.extra_workspace_tars {
            run_cancellable(
                cancel,
                self.runner.stream_tar_to_workspace(vm_name, extra_ws_tar),
                "cancelled while streaming extra workspace tar to Tart Linux VM",
            )
            .await?;
        }
        for extra_tar in &parts.options.extra_tars {
            run_cancellable(
                cancel,
                self.runner.stream_tar_to_path(
                    vm_name,
                    &extra_tar.guest_path,
                    &extra_tar.tar_bytes,
                    extra_tar.owner.as_deref(),
                ),
                "cancelled while streaming extra guest tar to Tart Linux VM",
            )
            .await?;
        }
        for file in &parts.options.injected_files {
            run_cancellable(
                cancel,
                self.runner.stream_file_to_guest(
                    vm_name,
                    &file.guest_path,
                    &file.bytes,
                    &file.mode,
                    file.owner.as_deref(),
                ),
                "cancelled while injecting guest file into Tart Linux VM",
            )
            .await?;
        }

        self.verify_launch_not_fenced(vm_name, true)?;

        let mut combined_output = String::new();
        let mut steps = Vec::new();
        let mut all_passed = true;
        let mut last_exit_code = Some(0);
        let mut failure_artifacts = Vec::new();
        let mut extracted_files = Vec::new();
        let stream_budget = OutputStreamBudget::new();
        // P2-4: Share ONE workload-wide capture budget across all `StepExecutionRecord.output`
        // fields (`pre_exec` + check steps) so aggregate retained step output stays bounded by
        // `parts.max_output_bytes`.
        let mut remaining_step_output_bytes = parts.max_output_bytes;

        for (idx, pre_cmd) in parts.options.pre_exec_commands.iter().enumerate() {
            let exec_out = exec_tart_linux_shell_cancellable(
                &self.runner,
                vm_name,
                &workdir,
                pre_cmd,
                parts.max_output_bytes,
                cancel,
                parts.options.output_tx.as_ref(),
                &stream_budget,
            )
            .await?;
            let step_passed = exec_out.exit_code == Some(0);
            last_exit_code = exec_out.exit_code;
            let bounded_step_out = if remaining_step_output_bytes == 0 {
                if exec_out.combined_output.is_empty() {
                    String::new()
                } else {
                    "...[truncated]".to_string()
                }
            } else {
                let s =
                    truncate_utf8_owned(&exec_out.combined_output, remaining_step_output_bytes);
                remaining_step_output_bytes = remaining_step_output_bytes.saturating_sub(s.len());
                s
            };
            append_bounded_output(
                &mut combined_output,
                &format!(
                    "=== [pre_exec] pre_exec_{idx} (exit={:?}) ===\n{bounded_step_out}\n",
                    exec_out.exit_code
                ),
                parts.max_output_bytes,
            );
            steps.push(StepExecutionRecord {
                name: format!("pre_exec_{idx}"),
                phase: "pre_exec".to_string(),
                exit_code: exec_out.exit_code,
                passed: step_passed,
                output: bounded_step_out,
            });
            if !step_passed {
                all_passed = false;
                break;
            }
        }

        if all_passed {
            if let Some(hook) = &parts.options.custom_hook {
                let hook_ctx = AdmittedRunnerContext {
                    container_name: vm_name.to_string(),
                    workspace_root: workdir.clone(),
                    plan: plan.clone(),
                    runner: Arc::new(self.runner.clone()),
                    output_tx: parts.options.output_tx.clone(),
                };
                let hook_res = run_cancellable(
                    cancel,
                    hook.invoke(&hook_ctx, cancel.clone()),
                    "cancelled during Tart Linux VM execution hook",
                )
                .await?;
                all_passed = hook_res.passed;
                last_exit_code = hook_res.exit_code;
                append_bounded_output(
                    &mut combined_output,
                    &hook_res.combined_output,
                    parts.max_output_bytes,
                );
                steps.extend(hook_res.steps);
                failure_artifacts.extend(hook_res.failure_artifacts);
                extracted_files.extend(hook_res.extracted_files);
            } else {
                for (phase, name, cmd) in &parts.commands {
                    let exec_out = exec_tart_linux_shell_cancellable(
                        &self.runner,
                        vm_name,
                        &workdir,
                        cmd,
                        parts.max_output_bytes,
                        cancel,
                        parts.options.output_tx.as_ref(),
                        &stream_budget,
                    )
                    .await?;

                    let step_passed = exec_out.exit_code == Some(0);
                    last_exit_code = exec_out.exit_code;
                    let bounded_step_out = if remaining_step_output_bytes == 0 {
                        if exec_out.combined_output.is_empty() {
                            String::new()
                        } else {
                            "...[truncated]".to_string()
                        }
                    } else {
                        let s = truncate_utf8_owned(
                            &exec_out.combined_output,
                            remaining_step_output_bytes,
                        );
                        remaining_step_output_bytes =
                            remaining_step_output_bytes.saturating_sub(s.len());
                        s
                    };
                    append_bounded_output(
                        &mut combined_output,
                        &format!(
                            "=== [{phase}] {name} (exit={:?}) ===\n{bounded_step_out}\n",
                            exec_out.exit_code
                        ),
                        parts.max_output_bytes,
                    );
                    steps.push(StepExecutionRecord {
                        name: (*name).to_string(),
                        phase: (*phase).to_string(),
                        exit_code: exec_out.exit_code,
                        passed: step_passed,
                        output: bounded_step_out,
                    });
                    if !step_passed {
                        all_passed = false;
                        break;
                    }
                }
            }
        }

        let collect_budget = self.runner.config().artifact_collect_timeout;
        if !all_passed && !parts.artifacts_on_failure.is_empty() {
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled {
                    reason: "cancelled before Tart Linux failure artifact collection".into(),
                });
            }
            failure_artifacts.extend(
                collect_tart_linux_failure_artifacts(
                    &self.runner,
                    vm_name,
                    &workdir,
                    parts.artifacts_on_failure,
                    parts.max_artifact_bytes,
                    cancel,
                    collect_budget,
                )
                .await?,
            );
        }

        let extract_deadline = Instant::now() + collect_budget;
        for req in &parts.options.post_exec_extract_files {
            if cancel.is_cancelled() {
                return Err(RunnerError::Cancelled {
                    reason: "cancelled during Tart Linux post-exec file extraction".into(),
                });
            }
            let remaining = extract_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            let read_res = run_cancellable(
                cancel,
                async {
                    match tokio::time::timeout(
                        remaining,
                        self.runner
                            .read_file_from_guest(vm_name, &req.guest_path, req.max_bytes),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(_) => Err(RunnerError::VerificationFailed {
                            reason: format!(
                                "post-exec file extraction timed out after {collect_budget:?}"
                            ),
                        }),
                    }
                },
                "cancelled during Tart Linux post-exec file extraction",
            )
            .await;
            match read_res {
                Ok(bytes) => {
                    extracted_files.push(CapturedArtifact {
                        path: req.guest_path.clone(),
                        bytes,
                    });
                }
                Err(RunnerError::Cancelled { reason }) => {
                    return Err(RunnerError::Cancelled { reason });
                }
                Err(_) => {}
            }
        }

        Ok(ExecutionOutcome {
            platform_id: plan.plan.platform_id.clone(),
            platform_revision: plan.plan.platform_revision.clone(),
            image_revision: plan.plan.image_revision.clone(),
            run_id: plan.run_id,
            passed: all_passed,
            exit_code: last_exit_code,
            oom_killed: false,
            combined_output,
            steps,
            failure_artifacts,
            extracted_files,
            duration_ms: 0,
        })
    }

    async fn classify_tart_vm_os(&self, vm_name: &str) -> Result<String, String> {
        let meta_timeout = self
            .runner
            .config()
            .teardown_command_timeout
            .min(Duration::from_secs(10));
        let mut cmd = TokioCommand::new(&self.runner.config().tart_bin);
        cmd.args(["get", vm_name, "--format", "json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let out = run_tart_command_with_timeout(cmd, meta_timeout)
            .await
            .map_err(|e| format!("failed invoking `tart get {vm_name} --format json`: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "`tart get {vm_name} --format json` failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let meta = parse_tart_get_json_metadata(&stdout, vm_name).map_err(|e| e.to_string())?;
        meta.vm_os
            .ok_or_else(|| format!("`tart get {vm_name} --format json` omitted OS field"))
    }

    async fn reconcile_impl(
        &self,
        ownership: &ResourceOwnership,
    ) -> Result<CleanupOutcome, RunnerError> {
        let mut outcome = CleanupOutcome::default();

        // P1-2: For targeted single-run reconciliation, fence the Run FIRST and check the
        // per-run exclusive launch flock BEFORE inspecting `tart list`. If a delayed `tart clone`
        // is still in flight on the host, fencing prevents it from ever booting `tart run` AND
        // returning an error retains coordinator capacity until the launch exits cleanly and VM
        // absence is confirmed!
        let mut targeted_launch_in_flight = false;
        let _reconcile_lock_guard = if let Some(target_run) = ownership.run_id
            && !ownership.active_run_ids.contains(&target_run)
        {
            let target_vm = target_run.runner_name();
            match self.fence_and_try_lock(&target_vm)? {
                Some(guard) => Some(guard),
                None => {
                    targeted_launch_in_flight = true;
                    outcome.errors.push(format!(
                        "{target_vm}: Tart Linux VM launch/clone still in flight (fenced); retaining capacity until launch exits and VM absence is confirmed"
                    ));
                    None
                }
            }
        } else {
            None
        };

        let list_timeout = self
            .runner
            .config()
            .teardown_command_timeout
            .min(Duration::from_secs(10));
        let mut list_cmd = TokioCommand::new(&self.runner.config().tart_bin);
        list_cmd
            .args(["list", "--format", "json"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = run_tart_command_with_timeout(list_cmd, list_timeout)
            .await
            .map_err(|err| RunnerError::TartCommandFailed {
                args: "list --format json".into(),
                stderr: err,
            })?;

        if !output.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: "list --format json".into(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let live_names = parse_tart_list_json_names(&stdout).map_err(|err| {
            RunnerError::TartCommandFailed {
                args: "list --format json".into(),
                stderr: err,
            }
        })?;
        let mut targeted_seen_live = false;
        for vm_name in &live_names {
            let Some(rid) = parse_run_id_from_runner_name(vm_name) else {
                continue;
            };
            if let Some(target_run) = ownership.run_id {
                if rid != target_run {
                    continue;
                }
                targeted_seen_live = true;
            }
            if ownership.active_run_ids.contains(&rid) {
                outcome.skipped_active_resources.push(vm_name.clone());
                continue;
            }
            // During broad reconciliation (`ownership.run_id.is_none()`), REQUIRE positive
            // confirmation that the VM is a Linux guest (`OS == "linux"`). Skip macOS guests
            // cleanly, and fail-closed with an error entry on inconclusive OS metadata rather
            // than deleting an unidentifiable VM.
            if ownership.run_id.is_none() {
                match self.classify_tart_vm_os(vm_name).await {
                    Ok(os) if os == "linux" => {}
                    Ok(os) if matches!(os.as_str(), "darwin" | "macos") => continue,
                    Ok(other) => {
                        outcome.errors.push(format!(
                            "{vm_name}: unexpected VM OS '{other}' during broad Linux reconciliation (refusing deletion)"
                        ));
                        continue;
                    }
                    Err(reason) => {
                        outcome.errors.push(format!(
                            "{vm_name}: inconclusive VM OS metadata during broad reconciliation (refusing deletion): {reason}"
                        ));
                        continue;
                    }
                }
            }
            match self.runner.remove_container(vm_name).await {
                Ok(()) => {
                    if !targeted_launch_in_flight {
                        self.clear_durable_vm_ownership(vm_name);
                    }
                    outcome.removed_resources.push(vm_name.clone());
                }
                Err(err) => outcome.errors.push(format!("{vm_name}: {err}")),
            }
        }

        // Targeted single-run reconciliation: ONLY when no launch/clone holds the exclusive launch
        // flock AND `tart list --format json` cleanly confirmed the VM is absent (e.g. crash window
        // before `tart clone` or after `tart delete` before ledger clear), clear lingering
        // persisted `runner_vm_ownership` idempotently!
        if let Some(target_run) = ownership.run_id
            && !targeted_launch_in_flight
            && !targeted_seen_live
            && !ownership.active_run_ids.contains(&target_run)
        {
            self.clear_durable_vm_ownership(&target_run.runner_name());
        }

        Ok(outcome)
    }
}

impl RunnerBackend for TartLinuxRunnerBackend {
    fn platform_id(&self) -> &PlatformId {
        &self.platform.id
    }

    fn platform_config(&self) -> &RunnerPlatformConfig {
        &self.platform
    }

    fn inspect(&self) -> BoxRunnerBackendFuture<'_, RunnerCapabilities> {
        Box::pin(async move { self.inspect_impl().await })
    }

    fn execute(
        &self,
        plan: &AdmittedExecutionPlan,
        workload: RunnerWorkload,
        cancel: CancellationToken,
    ) -> BoxRunnerBackendFuture<'_, ExecutionOutcome> {
        let plan = plan.clone();
        Box::pin(async move { self.execute_impl(&plan, workload, cancel).await })
    }

    fn reconcile(
        &self,
        ownership: &ResourceOwnership,
    ) -> BoxRunnerBackendFuture<'_, CleanupOutcome> {
        let ownership = ownership.clone();
        Box::pin(async move { self.reconcile_impl(&ownership).await })
    }
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/// Default Tart VM bundles directory (`$TART_HOME/vms` or `$HOME/.tart/vms`).
pub fn default_tart_vms_dir() -> PathBuf {
    if let Ok(tart_home) = std::env::var("TART_HOME")
        && !tart_home.trim().is_empty()
    {
        return PathBuf::from(tart_home.trim()).join("vms");
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(".tart")
        .join("vms")
}

fn sanitize_launch_lock_stem(vm_name: &str) -> String {
    vm_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn tart_launch_lock_dir(vms_dir: Option<&Path>) -> PathBuf {
    vms_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(default_tart_vms_dir)
        .join(".tsf-launch-locks")
}

pub fn tart_launch_lock_path(vms_dir: Option<&Path>, vm_name: &str) -> PathBuf {
    tart_launch_lock_dir(vms_dir).join(format!(
        "{}.launch.lock",
        sanitize_launch_lock_stem(vm_name)
    ))
}

pub fn tart_launch_fence_path(vms_dir: Option<&Path>, vm_name: &str) -> PathBuf {
    tart_launch_lock_dir(vms_dir).join(format!("{}.fenced", sanitize_launch_lock_stem(vm_name)))
}

/// Exclusive per-run OS flock guard (`flock(LOCK_EX | LOCK_NB)`) automatically released by the
/// kernel if the owning process crashes (`SIGKILL` / power loss).
pub struct TartLaunchLockGuard {
    file: File,
}

impl TartLaunchLockGuard {
    pub fn try_lock_exclusive(path: &Path) -> Result<Option<Self>, std::io::Error> {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(Some(Self { file }));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Ok(None);
        }
        Err(err)
    }
}

impl Drop for TartLaunchLockGuard {
    fn drop(&mut self) {
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Shared launch-fencing helper used by BOTH `TartLinuxRunnerBackend::reconcile` AND
/// `OrphanReaper` (startup, periodic, and lease-only recovery):
/// 1. Atomically creates `<vms_dir>/.tsf-launch-locks/<vm_name>.fenced` so any in-flight or late
///    launch aborts before booting `tart run`.
/// 2. Attempts non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` on `<vm_name>.launch.lock`,
///    returning `Ok(None)` when a launch/clone is still actively in flight so the caller retains
///    ownership and coordinator capacity until the launch exits cleanly.
pub fn fence_and_try_lock_tart_run(
    vms_dir: Option<&Path>,
    vm_name: &str,
) -> Result<Option<TartLaunchLockGuard>, std::io::Error> {
    let dir = tart_launch_lock_dir(vms_dir);
    std::fs::create_dir_all(&dir)?;
    let fence_path = tart_launch_fence_path(vms_dir, vm_name);
    let fence_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&fence_path)?;
    let _ = fence_file.sync_all();
    let lock_path = tart_launch_lock_path(vms_dir, vm_name);
    TartLaunchLockGuard::try_lock_exclusive(&lock_path)
}

/// RAII guard guaranteeing that even if an async command future is dropped externally (e.g.
/// task abort or external `tokio::time::timeout`), the isolated child process group receives
/// `SIGKILL` and any spawned stdout/stderr pipe reader tasks are aborted immediately (R6 P2-1, R7 P2-2).
pub(crate) struct ChildPgidAndReadersGuard {
    pgid: Option<i32>,
    readers: Vec<tokio::task::AbortHandle>,
    disarmed: bool,
}

impl ChildPgidAndReadersGuard {
    pub(crate) fn new(pgid: Option<i32>, readers: Vec<tokio::task::AbortHandle>) -> Self {
        Self {
            pgid: pgid.filter(|&p| p > 1),
            readers,
            disarmed: false,
        }
    }

    pub(crate) fn kill_now(&self) {
        if let Some(pgid) = self.pgid {
            unsafe {
                let _ = libc::killpg(pgid, libc::SIGKILL);
            }
        }
        for h in &self.readers {
            h.abort();
        }
    }

    pub(crate) fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for ChildPgidAndReadersGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            self.kill_now();
        }
    }
}

/// Spawn a short-lived `tart` command in its own process group with a strict timeout covering BOTH
/// child exit AND stdout/stderr pipe draining; kills the entire child process group (`SIGKILL`)
/// and aborts pipe readers if the deadline expires or the future is dropped. Propagates pipe read
/// and reader-task join errors fail-closed (never substituting empty bytes on error, R7 P2-1).
pub(crate) async fn run_tart_command_with_timeout(
    mut cmd: TokioCommand,
    timeout: Duration,
) -> Result<std::process::Output, String> {
    configure_isolated_process_group(&mut cmd);
    cmd.kill_on_drop(true);
    let mut child = cmd.spawn().map_err(|e| format!("failed to spawn tart: {e}"))?;
    let child_pid = child.id().and_then(|p| i32::try_from(p).ok());
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut r) = stdout_pipe {
            r.read_to_end(&mut buf).await?;
        }
        Ok::<Vec<u8>, std::io::Error>(buf)
    });
    let stderr_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut r) = stderr_pipe {
            r.read_to_end(&mut buf).await?;
        }
        Ok::<Vec<u8>, std::io::Error>(buf)
    });
    let mut cleanup_guard = ChildPgidAndReadersGuard::new(
        child_pid,
        vec![stdout_task.abort_handle(), stderr_task.abort_handle()],
    );

    let run_fut = async {
        let status = child
            .wait()
            .await
            .map_err(|e| format!("failed awaiting tart command: {e}"))?;
        let stdout_fut = async {
            stdout_task
                .await
                .map_err(|e| format!("tart stdout reader task failed: {e}"))?
                .map_err(|e| format!("failed reading tart stdout pipe: {e}"))
        };
        let stderr_fut = async {
            stderr_task
                .await
                .map_err(|e| format!("tart stderr reader task failed: {e}"))?
                .map_err(|e| format!("failed reading tart stderr pipe: {e}"))
        };
        let (stdout, stderr) = tokio::try_join!(stdout_fut, stderr_fut)?;
        Ok::<std::process::Output, String>(std::process::Output {
            status,
            stdout,
            stderr,
        })
    };

    match tokio::time::timeout(timeout, run_fut).await {
        Ok(Ok(output)) => {
            cleanup_guard.disarm();
            Ok(output)
        }
        Ok(Err(err)) => {
            cleanup_guard.kill_now();
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            cleanup_guard.disarm();
            Err(err)
        }
        Err(_) => {
            cleanup_guard.kill_now();
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            cleanup_guard.disarm();
            Err(format!("tart command timed out after {timeout:?}"))
        }
    }
}

/// Spawn a short-lived `tart` command in its own process group with `kill_on_drop(true)`.
/// On cancellation, kills the entire child process group (`SIGKILL`), aborts pipe readers, and
/// awaits child exit BEFORE returning `RunnerError::Cancelled` so a delayed `tart clone` can never
/// finish after teardown and leak an orphan VM. Pipe draining after child exit is also bounded
/// against cancellation and a 2s grace period so a descendant holding stdout/stderr open cannot hang.
async fn run_tart_command_cancellable(
    cmd: TokioCommand,
    cancel: &CancellationToken,
    cancel_reason: &str,
) -> Result<std::process::Output, RunnerError> {
    let (out, _trunc) =
        run_tart_command_cancellable_bounded_flag(cmd, cancel, cancel_reason, None).await?;
    Ok(out)
}

async fn run_tart_command_cancellable_bounded_flag(
    cmd: TokioCommand,
    cancel: &CancellationToken,
    cancel_reason: &str,
    max_pipe_bytes: Option<usize>,
) -> Result<(std::process::Output, bool), RunnerError> {
    match run_tart_command_cancellable_bounded_timed_inner(
        cmd,
        cancel,
        cancel_reason,
        None,
        max_pipe_bytes,
    )
    .await?
    {
        Ok(pair) => Ok(pair),
        Err(limit) => Err(RunnerError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("tart command timed out after {limit:?}"),
        ))),
    }
}

/// Built-in timeout + cancellation + RAII `ChildPgidAndReadersGuard` wrapper so timeouts kill the
/// entire child process group and abort reader tasks cleanly instead of abandoning them on drop (R6 P2-1).
async fn run_tart_command_cancellable_bounded_timed(
    cmd: TokioCommand,
    cancel: &CancellationToken,
    cancel_reason: &str,
    timeout: Option<Duration>,
    max_pipe_bytes: Option<usize>,
) -> Result<Result<std::process::Output, Duration>, RunnerError> {
    match run_tart_command_cancellable_bounded_timed_inner(
        cmd,
        cancel,
        cancel_reason,
        timeout,
        max_pipe_bytes,
    )
    .await?
    {
        Ok((out, _trunc)) => Ok(Ok(out)),
        Err(limit) => Ok(Err(limit)),
    }
}

async fn run_tart_command_cancellable_bounded_timed_inner(
    mut cmd: TokioCommand,
    cancel: &CancellationToken,
    cancel_reason: &str,
    timeout: Option<Duration>,
    max_pipe_bytes: Option<usize>,
) -> Result<Result<(std::process::Output, bool), Duration>, RunnerError> {
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled {
            reason: cancel_reason.to_string(),
        });
    }
    configure_isolated_process_group(&mut cmd);
    cmd.kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let child_pid = child.id().and_then(|p| i32::try_from(p).ok());
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut out = Vec::new();
        let mut truncated = false;
        if let Some(mut reader) = stdout_pipe {
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                match max_pipe_bytes {
                    Some(cap) => {
                        if out.len() < cap {
                            let take = n.min(cap - out.len());
                            out.extend_from_slice(&buf[..take]);
                            if take < n {
                                truncated = true;
                            }
                        } else {
                            truncated = true;
                        }
                    }
                    None => out.extend_from_slice(&buf[..n]),
                }
            }
        }
        Ok::<(Vec<u8>, bool), std::io::Error>((out, truncated))
    });
    let stderr_task = tokio::spawn(async move {
        let mut out = Vec::new();
        let mut truncated = false;
        if let Some(mut reader) = stderr_pipe {
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                match max_pipe_bytes {
                    Some(cap) => {
                        if out.len() < cap {
                            let take = n.min(cap - out.len());
                            out.extend_from_slice(&buf[..take]);
                            if take < n {
                                truncated = true;
                            }
                        } else {
                            truncated = true;
                        }
                    }
                    None => out.extend_from_slice(&buf[..n]),
                }
            }
        }
        Ok::<(Vec<u8>, bool), std::io::Error>((out, truncated))
    });
    let mut cleanup_guard = ChildPgidAndReadersGuard::new(
        child_pid,
        vec![stdout_task.abort_handle(), stderr_task.abort_handle()],
    );

    let deadline = timeout.map(|d| tokio::time::Instant::now() + d);

    let status = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            cleanup_guard.kill_now();
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            cleanup_guard.disarm();
            return Err(RunnerError::Cancelled {
                reason: cancel_reason.to_string(),
            });
        }
        _ = async {
            match deadline {
                Some(dl) => tokio::time::sleep_until(dl).await,
                None => std::future::pending::<()>().await,
            }
        } => {
            cleanup_guard.kill_now();
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            cleanup_guard.disarm();
            return Ok(Err(timeout.unwrap_or_default()));
        }
        res = child.wait() => res?,
    };

    // Bound pipe draining against cancellation, remaining timeout, AND a 2s post-exit grace period,
    // failing closed on pipe read / join errors (never substituting empty bytes on error, R7 P2-1).
    let post_exit_limit = deadline
        .map(|dl| dl.saturating_duration_since(tokio::time::Instant::now()).min(Duration::from_secs(2)))
        .unwrap_or(Duration::from_secs(2));
    let ((stdout, stdout_trunc), (stderr, stderr_trunc)) = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            cleanup_guard.kill_now();
            cleanup_guard.disarm();
            return Err(RunnerError::Cancelled {
                reason: cancel_reason.to_string(),
            });
        }
        drained = tokio::time::timeout(post_exit_limit, async {
            let stdout_fut = async {
                stdout_task
                    .await
                    .map_err(|e| std::io::Error::other(format!("stdout reader task failed: {e}")))?
            };
            let stderr_fut = async {
                stderr_task
                    .await
                    .map_err(|e| std::io::Error::other(format!("stderr reader task failed: {e}")))?
            };
            tokio::try_join!(stdout_fut, stderr_fut)
        }) => {
            match drained {
                Ok(Ok(pair)) => pair,
                Ok(Err(io_err)) => {
                    cleanup_guard.kill_now();
                    cleanup_guard.disarm();
                    return Err(RunnerError::Io(io_err));
                }
                Err(_) => {
                    cleanup_guard.kill_now();
                    ((Vec::new(), true), (Vec::new(), true))
                }
            }
        }
    };

    cleanup_guard.disarm();
    Ok(Ok((
        std::process::Output {
            status,
            stdout,
            stderr,
        },
        stdout_trunc || stderr_trunc,
    )))
}

/// Spawn `cmd` in an isolated process group, invoke `on_spawn` with the real PGID + process start
/// time, and drain stdout/stderr to EOF while strictly capping retained bytes to `max_pipe_bytes`
/// (with `ChildPgidAndReadersGuard` + 2s post-exit drain bound, R6 P2-4, R7 P2-3).
async fn run_isolated_bounded_output(
    mut cmd: TokioCommand,
    on_spawn: Option<OnSpawnCallback>,
    max_pipe_bytes: usize,
) -> Result<(std::process::Output, bool), RunnerError> {
    configure_isolated_process_group(&mut cmd);
    cmd.kill_on_drop(true);
    let mut child = cmd.spawn()?;
    let child_pid = child.id().and_then(|p| i32::try_from(p).ok());
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_task = tokio::spawn(async move {
        let mut out = Vec::new();
        let mut truncated = false;
        if let Some(mut reader) = stdout_pipe {
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if out.len() < max_pipe_bytes {
                    let take = n.min(max_pipe_bytes - out.len());
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
        Ok::<(Vec<u8>, bool), std::io::Error>((out, truncated))
    });
    let stderr_task = tokio::spawn(async move {
        let mut out = Vec::new();
        let mut truncated = false;
        if let Some(mut reader) = stderr_pipe {
            let mut buf = [0u8; 4096];
            loop {
                let n = reader.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if out.len() < max_pipe_bytes {
                    let take = n.min(max_pipe_bytes - out.len());
                    out.extend_from_slice(&buf[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
        }
        Ok::<(Vec<u8>, bool), std::io::Error>((out, truncated))
    });
    let mut cleanup_guard = ChildPgidAndReadersGuard::new(
        child_pid,
        vec![stdout_task.abort_handle(), stderr_task.abort_handle()],
    );

    if let (Some(pgid), Some(cb)) = (child_pid.filter(|&p| p > 1), on_spawn) {
        let start_secs = process_start_time_secs(pgid).ok().flatten().unwrap_or(0);
        cb(SpawnedProcessInfo {
            pid: pgid,
            pgid,
            pbi_start_tvsec: start_secs,
        });
    }

    let status = child.wait().await?;
    let ((stdout, stdout_trunc), (stderr, stderr_trunc)) =
        match tokio::time::timeout(Duration::from_secs(2), async {
            let stdout_fut = async {
                stdout_task
                    .await
                    .map_err(|e| std::io::Error::other(format!("stdout reader task failed: {e}")))?
            };
            let stderr_fut = async {
                stderr_task
                    .await
                    .map_err(|e| std::io::Error::other(format!("stderr reader task failed: {e}")))?
            };
            tokio::try_join!(stdout_fut, stderr_fut)
        })
        .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(io_err)) => {
                cleanup_guard.kill_now();
                cleanup_guard.disarm();
                return Err(RunnerError::Io(io_err));
            }
            Err(_) => {
                cleanup_guard.kill_now();
                ((Vec::new(), true), (Vec::new(), true))
            }
        };
    cleanup_guard.disarm();
    Ok((
        std::process::Output {
            status,
            stdout,
            stderr,
        },
        stdout_trunc || stderr_trunc,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn exec_tart_linux_shell_cancellable(
    runner: &TartLinuxRunner,
    vm_name: &str,
    workdir: &str,
    script: &str,
    max_output_bytes: usize,
    cancel: &CancellationToken,
    output_tx: Option<&mpsc::UnboundedSender<String>>,
    stream_budget: &OutputStreamBudget,
) -> Result<ContainerExecOutput, RunnerError> {
    let wrapped = runner.wrap_guest_script(vm_name, Some(workdir), &[], None, script);
    let mut cmd = TokioCommand::new(&runner.config().tart_bin);
    cmd.kill_on_drop(true)
        .args(["exec", vm_name, "bash", "-c", &wrapped])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    run_output_cancellable_with_budget(
        cmd,
        max_output_bytes,
        cancel,
        "cancelled during Tart Linux VM command execution",
        output_tx,
        Some(stream_budget),
    )
    .await
}

fn verify_tart_linux_capabilities(
    declared: &BTreeSet<String>,
    base_image: &str,
    meta: &TartBaseImageMetadata,
    softnet_verified: bool,
    sidecar_caps: Option<&BTreeSet<String>>,
    override_caps: Option<&BTreeSet<String>>,
) -> (BTreeSet<RunnerCapability>, Vec<String>) {
    let mut verified = BTreeSet::new();
    let mut diagnostics = Vec::new();

    let is_linux_vm = matches!(meta.vm_os.as_deref(), Some("linux"));
    let effective_arch = meta.vm_arch.as_deref().unwrap_or(if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    });
    let disk_ok = meta.vm_disk_gb.is_none_or(|d| d > 0);

    // Build verified capability evidence strictly from inspected metadata sources ONLY
    // (`tsf-capabilities.json` sidecar, `tart get` metadata, or test override).
    // NEVER fabricate capabilities from the VM image name string!
    let mut verified_evidence: BTreeSet<String> = BTreeSet::new();
    if let Some(caps) = sidecar_caps {
        verified_evidence.extend(caps.iter().cloned());
    }
    if let Some(caps) = &meta.declared_vm_capabilities {
        verified_evidence.extend(caps.iter().cloned());
    }
    if let Some(caps) = override_caps {
        verified_evidence.extend(caps.iter().cloned());
    }

    for cap in declared {
        let cap_lc = cap.to_ascii_lowercase();
        let ok = match cap_lc.as_str() {
            "linux" => {
                if !is_linux_vm {
                    diagnostics.push(format!(
                        "capability 'linux' failed verification for Tart Linux VM '{base_image}': expected OS 'linux', got {:?}",
                        meta.vm_os
                    ));
                    false
                } else {
                    true
                }
            }
            "arm64" => {
                if matches!(effective_arch, "arm64" | "aarch64") {
                    true
                } else {
                    diagnostics.push(format!(
                        "capability 'arm64' failed verification for Tart Linux VM '{base_image}': detected arch '{effective_arch}'"
                    ));
                    false
                }
            }
            "x86_64" => {
                if matches!(effective_arch, "x86_64" | "amd64") {
                    true
                } else {
                    diagnostics.push(format!(
                        "capability 'x86_64' failed verification for Tart Linux VM '{base_image}': detected arch '{effective_arch}'"
                    ));
                    false
                }
            }
            "softnet" => {
                if softnet_verified {
                    true
                } else {
                    diagnostics.push(format!(
                        "capability 'softnet' failed verification for Tart Linux VM '{base_image}': softnet SUID 04755 root:wheel preflight failed"
                    ));
                    false
                }
            }
            "docker-build" | "docker-run" | "container-verify" => {
                if !is_linux_vm {
                    diagnostics.push(format!(
                        "capability '{cap}' failed verification for Tart Linux VM '{base_image}': VM OS is not linux ({:?})",
                        meta.vm_os
                    ));
                    false
                } else if !softnet_verified {
                    diagnostics.push(format!(
                        "capability '{cap}' failed verification for Tart Linux VM '{base_image}': softnet SUID preflight not verified"
                    ));
                    false
                } else if !disk_ok {
                    diagnostics.push(format!(
                        "capability '{cap}' failed verification for Tart Linux VM '{base_image}': invalid VM disk size {:?}",
                        meta.vm_disk_gb
                    ));
                    false
                } else if verified_evidence.contains(&cap_lc) {
                    true
                } else {
                    diagnostics.push(format!(
                        "capability '{cap}' failed verification for Tart Linux VM '{base_image}': no verified capability evidence in tsf-capabilities.json or tart metadata (image name alone is never accepted)"
                    ));
                    false
                }
            }
            _ => {
                if verified_evidence.contains(&cap_lc) {
                    true
                } else {
                    diagnostics.push(format!(
                        "capability '{cap}' failed verification for Tart Linux VM '{base_image}': unverified/unknown capability absent from tsf-capabilities.json and tart metadata"
                    ));
                    false
                }
            }
        };

        if ok && let Ok(parsed) = RunnerCapability::new(cap.as_str()) {
            verified.insert(parsed);
        }
    }

    (verified, diagnostics)
}

async fn collect_tart_linux_failure_artifacts(
    runner: &TartLinuxRunner,
    vm_name: &str,
    workspace_root: &str,
    globs: &[String],
    max_artifact_bytes: usize,
    cancel: &CancellationToken,
    budget: Duration,
) -> Result<Vec<CapturedArtifact>, RunnerError> {
    const MAX_SCANNED_PATHS: usize = 200_000;
    const MAX_LINE_BYTES: usize = 4096;
    const MAX_MATCHED_PATHS: usize = 256;

    let deadline = Instant::now() + budget;
    if cancel.is_cancelled() {
        return Err(RunnerError::Cancelled {
            reason: "cancelled during Tart Linux failure artifact collection".into(),
        });
    }
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        return Ok(Vec::new());
    }

    // R6 P2-5: Stream `find` output line-by-line and evaluate artifact globs ON THE FLY while
    // keeping memory strictly O(MAX_MATCHED_PATHS), so repos with >4,096 unrelated dependency files
    // never truncate away matching failure reports!
    let wrapped_find = runner.wrap_guest_script(
        vm_name,
        Some(workspace_root),
        &[],
        None,
        "find . -maxdepth 6 -type f 2>/dev/null | sed 's|^\\./||'",
    );
    let mut find_cmd = TokioCommand::new(&runner.config().tart_bin);
    configure_isolated_process_group(&mut find_cmd);
    find_cmd
        .kill_on_drop(true)
        .args(["exec", vm_name, "bash", "-c", &wrapped_find])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let Ok(mut child) = find_cmd.spawn() else {
        return Ok(Vec::new());
    };
    let child_pid = child.id().and_then(|p| i32::try_from(p).ok());
    let mut cleanup_guard = ChildPgidAndReadersGuard::new(child_pid, Vec::new());

    let mut matched_paths: BTreeSet<String> = BTreeSet::new();
    if let Some(stdout_pipe) = child.stdout.take() {
        let mut reader = BufReader::new(stdout_pipe);
        let mut line_buf = Vec::with_capacity(256);
        let mut scanned = 0usize;
        let dl_tokio = tokio::time::Instant::now()
            + deadline.saturating_duration_since(Instant::now());

        loop {
            line_buf.clear();
            let mut limited = (&mut reader).take(MAX_LINE_BYTES as u64);
            let read_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    cleanup_guard.kill_now();
                    let _ = child.start_kill();
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    cleanup_guard.disarm();
                    return Err(RunnerError::Cancelled {
                        reason: "cancelled during Tart Linux failure artifact listing".into(),
                    });
                }
                _ = tokio::time::sleep_until(dl_tokio) => {
                    cleanup_guard.kill_now();
                    let _ = child.start_kill();
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    cleanup_guard.disarm();
                    break;
                }
                res = limited.read_until(b'\n', &mut line_buf) => res,
            };
            drop(limited);
            match read_res {
                Ok(0) => break,
                Ok(n) => {
                    // If a single line exceeded MAX_LINE_BYTES without a newline, discard the rest
                    // of that path line cleanly so we don't split mid-path.
                    if n >= MAX_LINE_BYTES && !line_buf.ends_with(b"\n") {
                        let mut discard = Vec::new();
                        let _ = tokio::time::timeout(
                            deadline.saturating_duration_since(Instant::now()),
                            reader.read_until(b'\n', &mut discard),
                        )
                        .await;
                        continue;
                    }
                    scanned += 1;
                    let line = String::from_utf8_lossy(&line_buf);
                    let rel_path = line.trim();
                    if !rel_path.is_empty()
                        && !rel_path.contains("..")
                        && globs
                            .iter()
                            .any(|g| tsf_policy::mcp::glob_match(g, rel_path))
                    {
                        matched_paths.insert(rel_path.to_string());
                        if matched_paths.len() >= MAX_MATCHED_PATHS {
                            break;
                        }
                    }
                    if scanned >= MAX_SCANNED_PATHS {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    }
    cleanup_guard.kill_now();
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(1), child.wait()).await;
    cleanup_guard.disarm();

    let mut artifacts = Vec::new();
    for rel_path in matched_paths {
        if cancel.is_cancelled() {
            return Err(RunnerError::Cancelled {
                reason: "cancelled during Tart Linux failure artifact collection".into(),
            });
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let guest_path = format!("{workspace_root}/{rel_path}");
        let read_res = run_cancellable(
            cancel,
            async {
                match tokio::time::timeout(
                    remaining,
                    runner.read_file_from_guest(vm_name, &guest_path, max_artifact_bytes),
                )
                .await
                {
                    Ok(res) => res,
                    Err(_) => Err(RunnerError::VerificationFailed {
                        reason: format!("artifact read timed out after {budget:?}"),
                    }),
                }
            },
            "cancelled during Tart Linux failure artifact read",
        )
        .await;
        match read_res {
            Ok(bytes) => {
                artifacts.push(CapturedArtifact {
                    path: rel_path,
                    bytes,
                });
                if artifacts.len() >= MAX_FAILURE_ARTIFACT_FILES {
                    break;
                }
            }
            Err(RunnerError::Cancelled { reason }) => {
                return Err(RunnerError::Cancelled { reason });
            }
            Err(_) => {}
        }
    }
    Ok(artifacts)
}

fn combine_exec_output_bounded(
    output: std::process::Output,
    max_bytes: usize,
    truncated: bool,
) -> ContainerExecOutput {
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut was_truncated = truncated;
    if !stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        if combined.len() + stderr.len() > max_bytes {
            was_truncated = true;
        }
        append_bounded_output(&mut combined, &stderr, max_bytes);
    }
    if combined.len() > max_bytes {
        was_truncated = true;
        combined = truncate_utf8_owned(&combined, max_bytes);
    }
    if was_truncated && !combined.ends_with("\n...[truncated]") {
        combined.push_str("\n...[truncated]");
    }
    ContainerExecOutput {
        exit_code: output.status.code(),
        combined_output: combined,
    }
}

fn combine_exec_output(output: std::process::Output) -> ContainerExecOutput {
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&stderr);
    }
    ContainerExecOutput {
        exit_code: output.status.code(),
        combined_output: combined,
    }
}

fn is_valid_env_key(key: &str) -> bool {
    let mut bytes = key.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}
