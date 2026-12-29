//! OrbStack Linux `DockerRunner`, `DOCKER-USER` LAN/host-loopback egress guard,
//! concurrency-safe named package caches, zstd `check.log.zst` archive writer,
//! and ephemeral `active-runs/<ulid>/` scratch lifecycle (Spec §1.4, §2.1, ADR-0005, ADR-0008).

use std::collections::BTreeSet;
use std::fs;
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::Command as TokioCommand;
use tsf_policy::config::{RunnerCache, RunnerPool};
use tsf_policy::harness::CommandSpec;
use tsf_policy::id::RunId;

use crate::mcp_broker::{HostMcpBroker, McpRelaySession, RelayError};
use crate::process::{
    DeadlineSignalHook, DeadlineYieldOptions, DeadlineYieldOutcome, OnSpawnCallback,
    run_child_in_isolated_pgid, run_child_with_deadline_yield_opts,
};

/// Default OrbStack Linux Runner container image (built from `docker/tsf-linux-runner.Dockerfile`).
pub const DEFAULT_LINUX_RUNNER_IMAGE: &str = "tsf-linux-runner:spike";

/// Internal host-only env key recognized by [`build_docker_run_args`]: stripped from guest `-e`
/// flags and translated into a read-only `-v <host_dir>:/opt/tsf-toolchains:ro` bind mount
/// (ADR-0028, Fix #72).
pub const HOST_TOOLCHAINS_MOUNT_ENV_KEY: &str = "TSF_INTERNAL_HOST_TOOLCHAINS_DIR";

/// Environment variable overriding the default Linux Runner container image.
pub const LINUX_RUNNER_IMAGE_ENV: &str = "TSF_LINUX_RUNNER_IMAGE";

/// Sentinel iptables/ip6tables comment verifying OrbStack `DOCKER-USER` egress rules survived VM restarts.
pub const EGRESS_GUARD_COMMENT: &str = "tsf-egress-guard";

/// Container label marking disposable factory-managed containers for `ReconcileOrphanResources`.
pub const TSF_MANAGED_LABEL: &str = "tsf.managed=true";

/// Default bounded timeout for single-file guest setup/read I/O (`stream_file_to_guest`,
/// `read_file_from_guest`, `#69`).
pub const DEFAULT_RUNNER_FILE_IO_TIMEOUT: Duration = Duration::from_secs(60);

/// Default bounded timeout for archive guest setup I/O (`stream_tar_to_workspace`,
/// `stream_tar_to_path`, `#69`).
pub const DEFAULT_RUNNER_TAR_IO_TIMEOUT: Duration = Duration::from_secs(180);

/// Exact `iptables` + `ip6tables` reconciliation script executed in the OrbStack Linux VM namespace
/// (ADR-0005, verified in spike #16).
pub const DOCKER_USER_EGRESS_RECONCILE_SCRIPT: &str = r#"
iptables -N DOCKER-USER 2>/dev/null || true
iptables -F DOCKER-USER
iptables -A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
iptables -A DOCKER-USER ! -i eth0 -d 0.250.250.200/32 -p udp --dport 53 -j RETURN
iptables -A DOCKER-USER ! -i eth0 -d 0.250.250.200/32 -p tcp --dport 53 -j RETURN
iptables -A DOCKER-USER ! -i eth0 -d 0.250.250.254/32 -m comment --comment "tsf-egress-guard" -j REJECT
iptables -A DOCKER-USER ! -i eth0 -d 192.168.0.0/16 -m comment --comment "tsf-egress-guard" -j REJECT
iptables -A DOCKER-USER ! -i eth0 -d 10.0.0.0/8 -m comment --comment "tsf-egress-guard" -j REJECT
iptables -A DOCKER-USER ! -i eth0 -d 172.16.0.0/12 -m comment --comment "tsf-egress-guard" -j REJECT
iptables -A DOCKER-USER -j RETURN

ip6tables -N DOCKER-USER 2>/dev/null || true
ip6tables -F DOCKER-USER
ip6tables -A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
ip6tables -A DOCKER-USER ! -i eth0 -d fd07:b51a:cc66::/48 -m comment --comment "tsf-egress-guard" -j REJECT
ip6tables -A DOCKER-USER -j RETURN
"#;

#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("unsupported pool '{0:?}' for Runner adapter")]
    UnsupportedPool(RunnerPool),

    #[error("docker command failed (`docker {args}`): {stderr}")]
    DockerCommandFailed { args: String, stderr: String },

    #[error("tart command failed (`tart {args}`): {stderr}")]
    TartCommandFailed { args: String, stderr: String },

    #[error("tart exec readiness timed out after {timeout:?} on VM '{vm_name}': {detail}")]
    ExecReadinessTimeout {
        vm_name: String,
        timeout: Duration,
        detail: String,
    },

    #[error("runner setup I/O timed out after {timeout:?} (`{operation}`)")]
    SetupIoTimeout {
        operation: String,
        timeout: Duration,
    },

    #[error(
        "stale execution plan: platform_revision expected '{expected_platform_rev}' got '{live_platform_rev}', image_revision expected '{expected_image_rev}' got '{live_image_rev}'"
    )]
    StaleExecutionPlan {
        expected_platform_rev: String,
        live_platform_rev: String,
        expected_image_rev: String,
        live_image_rev: String,
    },

    #[error("runner execution cancelled: {reason}")]
    Cancelled { reason: String },

    #[error("runner preflight verification failed: {reason}")]
    VerificationFailed { reason: String },

    #[error("disposable runner cleanup failed for '{runner_name}': {reason}")]
    CleanupFailed { runner_name: String, reason: String },

    #[error("runner I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Configuration for [`DockerRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerRunnerConfig {
    pub docker_bin: PathBuf,
    pub image: String,
}

impl Default for DockerRunnerConfig {
    fn default() -> Self {
        let image = std::env::var(LINUX_RUNNER_IMAGE_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_LINUX_RUNNER_IMAGE.to_string());
        Self {
            docker_bin: crate::host_checks::resolve_docker_bin(),
            image,
        }
    }
}

/// Specification for launching one disposable OrbStack Linux Runner container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerContainerSpec {
    pub run_id: RunId,
    pub workitem_id: Option<String>,
    pub pool: RunnerPool,
    pub image: String,
    pub caches: Vec<RunnerCache>,
    pub env: Vec<(String, String)>,
}

/// Result of verifying Gate-0 Runner egress isolation (`DOCKER-USER` `tsf-egress-guard` on
/// OrbStack Linux or `04755` `root:wheel` SUID `softnet` on macOS Tart).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressGuardStatus {
    Verified,
    Missing { missing_rules: Vec<String> },
    SoftnetPermissionsInvalid { detail: String },
}

/// Result of executing a command inside a running disposable container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerExecOutput {
    pub exit_code: Option<i32>,
    pub combined_output: String,
}

/// Parsed output of `docker inspect --format '{{.State.OOMKilled}} {{.State.ExitCode}}' <name>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DockerOomInspect {
    pub oom_killed: bool,
    pub exit_code: Option<i32>,
}

impl DockerOomInspect {
    /// Return `true` when Docker flagged `OOMKilled` OR the process terminated with SIGKILL (`137`).
    pub const fn is_oom(self) -> bool {
        self.oom_killed || matches!(self.exit_code, Some(137))
    }
}

/// Parse `docker inspect --format '{{.State.OOMKilled}} {{.State.ExitCode}}'` output.
pub fn parse_docker_oom_inspect(raw: &str) -> DockerOomInspect {
    let mut parts = raw.split_whitespace();
    let oom_killed = parts.next().is_some_and(|s| s.eq_ignore_ascii_case("true"));
    let exit_code = parts.next().and_then(|s| s.parse::<i32>().ok());
    DockerOomInspect {
        oom_killed,
        exit_code,
    }
}

/// Map a whitelisted `.tsf.toml` `[runner].caches` entry to concurrency-safe Linux Docker
/// named volume mounts (ADR-0005 — never mounts mutable `target/` or `DerivedData`).
pub fn linux_cache_volume_mounts(cache: RunnerCache) -> &'static [(&'static str, &'static str)] {
    match cache {
        RunnerCache::Cargo => &[
            ("tsf-cache-cargo", "/home/runner/.cargo/registry"),
            ("tsf-cache-cargo-git", "/home/runner/.cargo/git"),
        ],
        RunnerCache::Sccache => &[("tsf-cache-sccache", "/home/runner/.cache/sccache")],
        RunnerCache::Zig => &[("tsf-cache-zig", "/home/runner/.cache/zig")],
        // Fix #45 + #62a (ADR-0005): NEVER mount `~/.cache/blood` as a shared cross-container volume —
        // Blood stores mutable per-workspace incremental DBs under `~/.cache/blood/v1/ws/<hash>/`
        // with PID-based staging dirs (`k2.init.<pid>`) that collide with ENOENT when concurrent
        // containers compile `/workspace/<repo>`. Share only Blood 0.0.25's content-addressed
        // downloaded package cache (`~/.cache/blood/v1/pkgs`), keeping `~/.cache/blood/v1/ws/`
        // isolated per container (just like Cargo never mounts `target/`).
        RunnerCache::Blood => &[("tsf-cache-blood-pkg", "/home/runner/.cache/blood/v1/pkgs")],
        RunnerCache::Gomod => &[("tsf-cache-gomod", "/home/runner/go/pkg/mod")],
        RunnerCache::Pnpm => &[("tsf-cache-pnpm", "/home/runner/.local/share/pnpm/store")],
        RunnerCache::Npm => &[("tsf-cache-npm", "/home/runner/.npm")],
        RunnerCache::Uv => &[("tsf-cache-uv", "/home/runner/.cache/uv")],
        RunnerCache::Bundler => &[("tsf-cache-bundler", "/home/runner/.bundle/cache")],
        // SwiftPM cache is macOS/Tart-only.
        RunnerCache::Swiftpm => &[],
    }
}

/// Build the exact `docker run -d ...` argv for a disposable OrbStack Linux Runner container.
///
/// Enforces ULID naming/labels, hard cgroup v2 memory/swap/CPU/PIDs caps, `--tmpfs /tmp:rw,exec,size=2g`,
/// and strictly concurrency-safe named package caches (ADR-0005, ADR-0008).
pub fn build_docker_run_args(spec: &RunnerContainerSpec) -> Result<Vec<String>, RunnerError> {
    let (memory_flag, cpus_flag) = match spec.pool {
        RunnerPool::LinuxStandard => ("8g", "4"),
        RunnerPool::LinuxHeavy => ("16g", "8"),
        RunnerPool::MacosXcode => return Err(RunnerError::UnsupportedPool(spec.pool)),
    };

    let mut args = vec![
        "run".to_string(),
        "-d".to_string(),
        "--init".to_string(),
        "--name".to_string(),
        spec.run_id.runner_name(),
        "--label".to_string(),
        TSF_MANAGED_LABEL.to_string(),
        "--label".to_string(),
        format!("tsf.run_id={}", spec.run_id),
    ];

    if let Some(wi) = &spec.workitem_id {
        args.push("--label".to_string());
        args.push(format!("tsf.workitem={wi}"));
    }

    args.extend([
        format!("--memory={memory_flag}"),
        format!("--memory-swap={memory_flag}"),
        format!("--cpus={cpus_flag}"),
        "--pids-limit=1024".to_string(),
        "--tmpfs".to_string(),
        "/tmp:rw,exec,size=2g".to_string(),
    ]);

    let mut mounted = BTreeSet::new();
    for cache in &spec.caches {
        for &(vol_name, guest_path) in linux_cache_volume_mounts(*cache) {
            if mounted.insert(vol_name) {
                args.push("-v".to_string());
                args.push(format!("{vol_name}:{guest_path}"));
            }
        }
    }

    for (k, v) in &spec.env {
        if k == HOST_TOOLCHAINS_MOUNT_ENV_KEY {
            let trimmed = v.trim();
            if !trimmed.is_empty() && Path::new(trimmed).is_dir() {
                args.push("-v".to_string());
                args.push(format!(
                    "{trimmed}:{}:ro",
                    tsf_policy::toolchain::GUEST_TOOLCHAINS_MOUNT_PATH
                ));
            }
            continue;
        }
        args.push("-e".to_string());
        args.push(format!("{k}={v}"));
    }

    args.push(spec.image.clone());
    args.push("sleep".to_string());
    args.push("infinity".to_string());

    Ok(args)
}

/// Pure Gate-0 verification of `iptables -S DOCKER-USER` and `ip6tables -S DOCKER-USER` rules.
///
/// Asserts that `0.250.250.200:53` (UDP/TCP) DNS is allowed and that `host.docker.internal`
/// (`0.250.250.254/32`), RFC1918 LAN ranges (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`),
/// and OrbStack IPv6 bridges (`fd07:b51a:cc66::/48`) are actively REJECTed with the
/// `tsf-egress-guard` sentinel comment.
pub fn verify_egress_guard_rules(ipv4_rules: &str, ipv6_rules: &str) -> EgressGuardStatus {
    let mut missing = Vec::new();

    let v4_lines: Vec<&str> = ipv4_rules.lines().map(str::trim).collect();
    let v6_lines: Vec<&str> = ipv6_rules.lines().map(str::trim).collect();

    let has_v4_dns_udp = v4_lines.iter().any(|l| {
        l.contains("-A DOCKER-USER")
            && l.contains("! -i eth0")
            && l.contains("0.250.250.200/32")
            && l.contains("-p udp")
            && l.contains("--dport 53")
            && l.contains("-j RETURN")
    });
    if !has_v4_dns_udp {
        missing.push("ipv4 DNS allow 0.250.250.200/32 udp:53".into());
    }

    let has_v4_dns_tcp = v4_lines.iter().any(|l| {
        l.contains("-A DOCKER-USER")
            && l.contains("! -i eth0")
            && l.contains("0.250.250.200/32")
            && l.contains("-p tcp")
            && l.contains("--dport 53")
            && l.contains("-j RETURN")
    });
    if !has_v4_dns_tcp {
        missing.push("ipv4 DNS allow 0.250.250.200/32 tcp:53".into());
    }

    for cidr in [
        "0.250.250.254/32",
        "192.168.0.0/16",
        "10.0.0.0/8",
        "172.16.0.0/12",
    ] {
        let present = v4_lines.iter().any(|l| {
            l.contains("-A DOCKER-USER")
                && l.contains("! -i eth0")
                && l.contains(cidr)
                && l.contains(EGRESS_GUARD_COMMENT)
                && l.contains("-j REJECT")
        });
        if !present {
            missing.push(format!("ipv4 REJECT {cidr} ({EGRESS_GUARD_COMMENT})"));
        }
    }

    let has_v6_reject = v6_lines.iter().any(|l| {
        l.contains("-A DOCKER-USER")
            && l.contains("! -i eth0")
            && l.contains("fd07:b51a:cc66::/48")
            && l.contains(EGRESS_GUARD_COMMENT)
            && l.contains("-j REJECT")
    });
    if !has_v6_reject {
        missing.push(format!(
            "ipv6 REJECT fd07:b51a:cc66::/48 ({EGRESS_GUARD_COMMENT})"
        ));
    }

    if missing.is_empty() {
        EgressGuardStatus::Verified
    } else {
        EgressGuardStatus::Missing {
            missing_rules: missing,
        }
    }
}

/// Specification for executing an agent CLI command inside a running disposable Runner
/// with two-stage graceful deadline yield (`SIGINT` + grace -> `SIGTERM`, ADR-0006).
#[derive(Debug, Clone)]
pub struct RunnerCliExecRequest<'a> {
    pub container_name: &'a str,
    pub workdir: &'a str,
    pub runner_home: &'a str,
    pub cmd_spec: &'a CommandSpec,
    pub override_guest_cli_script: Option<&'a str>,
    pub deadline_budget: Duration,
    pub sigint_grace: Duration,
}

/// Object-safe disposable Runner lifecycle seam (`DockerRunner` for OrbStack Linux,
/// `TartRunner` for macOS/Xcode — ADR-0005, ADR-0010).
///
/// `tsf-activities` programs exclusively against this trait rather than coupling directly
/// to concrete Docker/Tart CLI invocations or Unix process syscalls.
pub trait Runner: Send + Sync {
    /// Default image / base VM identifier configured on this Runner adapter.
    fn image(&self) -> &str;

    /// Canonical Runner backend identifier (`"docker"` or `"tart"`).
    fn runner_kind(&self) -> &'static str {
        "docker"
    }

    /// Optional configured CLI binary path (`docker_bin` or `tart_bin`) backing this Runner.
    fn cli_binary_path(&self) -> Option<&Path> {
        None
    }

    /// Writable guest `$HOME` path (`"/home/runner"` on Linux Docker, `"/Users/admin"` on macOS Tart).
    fn guest_home(&self) -> &str {
        "/home/runner"
    }

    /// Writable guest workspace root (`"/workspace"` on Linux Docker, `"/Users/admin/workspace"` on macOS Tart).
    fn guest_workspace_root(&self) -> &str {
        "/workspace"
    }

    /// Writable guest ephemeral Run config/telemetry directory (`"/run"` on Linux Docker, `"/Users/admin/.tsf-run"` on macOS Tart).
    fn guest_run_dir(&self) -> &str {
        "/run"
    }

    /// Optional non-root guest user name passed when launching CLI commands or `tsf-mcp-relay`.
    fn guest_user(&self) -> Option<&str> {
        Some("runner")
    }

    /// Optional `owner:group` applied when streaming files into guest `$HOME` / workspace.
    fn guest_chown(&self) -> Option<&str> {
        Some("runner:runner")
    }

    /// Reconcile host/VM egress isolation rules idempotently (Gate-0).
    fn reconcile_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>>;

    /// Verify Gate-0 egress isolation rules before starting a Run.
    fn verify_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>>;

    /// Start a detached disposable Runner matching `spec` and return its canonical `tsf-run-<ulid>` ID.
    fn start_container<'a>(
        &'a self,
        spec: &'a RunnerContainerSpec,
    ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>>;

    /// Stream a bare-mirror checkout tar archive directly into `/workspace`.
    fn stream_tar_to_workspace<'a>(
        &'a self,
        container_name: &'a str,
        tar_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>>;

    /// Stream raw file bytes into `guest_path`, setting exact mode and optional `owner:group`.
    fn stream_file_to_guest<'a>(
        &'a self,
        container_name: &'a str,
        guest_path: &'a str,
        bytes: &'a [u8],
        mode: &'a str,
        owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>>;

    /// Stream a tar archive into an arbitrary guest directory.
    fn stream_tar_to_path<'a>(
        &'a self,
        container_name: &'a str,
        target_dir: &'a str,
        tar_bytes: &'a [u8],
        owner: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>>;

    /// Read a file out of a running Runner, enforcing a hard `max_bytes` cap.
    fn read_file_from_guest<'a>(
        &'a self,
        container_name: &'a str,
        guest_path: &'a str,
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>>;

    /// Execute a shell command inside `container_name`, returning combined stdout+stderr and exit code.
    fn exec_shell<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>>;

    /// Execute a shell command in an isolated host process group (`process_group(0)`),
    /// invoking `on_spawn` with the child's real `pgid` + `pbi_start_tvsec` for `lease.json`.
    fn exec_shell_isolated<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
        on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>>;

    /// Execute an agent CLI command inside the Runner in an isolated host process group
    /// with two-stage graceful deadline yield (`SIGINT` + grace -> `SIGTERM`).
    fn exec_cli_with_deadline<'a>(
        &'a self,
        req: RunnerCliExecRequest<'a>,
        on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>>;

    /// Spawn the zero-port reverse-pipe `tsf-mcp-relay` session into the running Runner.
    fn spawn_mcp_relay<'a>(
        &'a self,
        container_name: &'a str,
        user: Option<&'a str>,
        relay_guest_path: &'a str,
        sock_path: &'a str,
        broker: HostMcpBroker,
    ) -> Pin<Box<dyn Future<Output = Result<McpRelaySession, RelayError>> + Send + 'a>>;

    /// Inspect a Runner's `OOMKilled` flag and exit code.
    fn inspect_oom<'a>(
        &'a self,
        container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>>;

    /// Force-remove a disposable Runner (`docker rm -f`), ignoring "No such container".
    fn remove_container<'a>(
        &'a self,
        container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>>;
}

/// OrbStack / Docker disposable Linux Runner adapter (ADR-0005).
#[derive(Debug, Clone)]
pub struct DockerRunner {
    config: DockerRunnerConfig,
    file_io_timeout: Duration,
    tar_io_timeout: Duration,
}

impl DockerRunner {
    pub fn new(config: DockerRunnerConfig) -> Self {
        Self {
            config,
            file_io_timeout: DEFAULT_RUNNER_FILE_IO_TIMEOUT,
            tar_io_timeout: DEFAULT_RUNNER_TAR_IO_TIMEOUT,
        }
    }

    /// Override bounded timeouts applied to guest file and tar setup I/O operations (`#69`).
    pub fn with_io_timeouts(
        mut self,
        file_io_timeout: Duration,
        tar_io_timeout: Duration,
    ) -> Self {
        self.file_io_timeout = file_io_timeout;
        self.tar_io_timeout = tar_io_timeout;
        self
    }

    pub fn config(&self) -> &DockerRunnerConfig {
        &self.config
    }

    /// Reconcile the OrbStack Linux VM `DOCKER-USER` IPv4/IPv6 `tsf-egress-guard` chain
    /// idempotently via `nsenter` into the OrbStack Linux VM root namespace.
    pub async fn reconcile_egress_guard(&self) -> Result<(), RunnerError> {
        let output = TokioCommand::new(&self.config.docker_bin)
            .args([
                "run",
                "--rm",
                "--privileged",
                "--pid=host",
                "--net=host",
                "-u",
                "root",
                &self.config.image,
                "nsenter",
                "-t",
                "1",
                "-m",
                "-u",
                "-n",
                "-i",
                "--",
                "sh",
                "-ec",
                DOCKER_USER_EGRESS_RECONCILE_SCRIPT,
            ])
            .output()
            .await?;

        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: "reconcile DOCKER-USER tsf-egress-guard".into(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    /// Inspect OrbStack `DOCKER-USER` IPv4 and IPv6 chains and assert `tsf-egress-guard` is intact.
    pub async fn verify_egress_guard(&self) -> Result<EgressGuardStatus, RunnerError> {
        let inspect_script =
            "iptables -S DOCKER-USER; echo '---TSF-IPV6---'; ip6tables -S DOCKER-USER";
        let output = TokioCommand::new(&self.config.docker_bin)
            .args([
                "run",
                "--rm",
                "--privileged",
                "--pid=host",
                "--net=host",
                "-u",
                "root",
                &self.config.image,
                "nsenter",
                "-t",
                "1",
                "-m",
                "-u",
                "-n",
                "-i",
                "--",
                "sh",
                "-ec",
                inspect_script,
            ])
            .output()
            .await?;

        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: "inspect DOCKER-USER tsf-egress-guard".into(),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let (v4, v6) = stdout
            .split_once("---TSF-IPV6---")
            .unwrap_or((stdout.as_ref(), ""));
        Ok(verify_egress_guard_rules(v4, v6))
    }

    /// Start a detached disposable container matching `spec` and return its canonical `tsf-run-<ulid>` name.
    pub async fn start_container(&self, spec: &RunnerContainerSpec) -> Result<String, RunnerError> {
        let args = build_docker_run_args(spec)?;
        let output = TokioCommand::new(&self.config.docker_bin)
            .args(&args)
            .output()
            .await?;

        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: format!("run {}", spec.run_id.runner_name()),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(spec.run_id.runner_name())
    }

    /// Stream a bare-mirror checkout tar archive directly into `/workspace` over `docker exec -i`
    /// (never uses VirtioFS mounts or `docker cp` into `--tmpfs /tmp`).
    pub async fn stream_tar_to_workspace(
        &self,
        container_name: &str,
        tar_bytes: &[u8],
    ) -> Result<(), RunnerError> {
        let mut cmd = TokioCommand::new(&self.config.docker_bin);
        cmd.args([
            "exec",
            "-i",
            "-u",
            "root",
            container_name,
            "sh",
            "-ec",
            "mkdir -p /workspace && tar -xf - -C /workspace && if id -u runner >/dev/null 2>&1; then chown -R runner:runner /workspace; fi",
        ]);
        let op = format!("exec -i {container_name} tar -xf - -C /workspace");
        let output =
            run_child_with_timeout(cmd, Some(tar_bytes), self.tar_io_timeout, op.clone()).await?;
        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: op,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    /// Stream raw file bytes into `guest_path` over `docker exec -u root` (NEVER `docker cp`
    /// into `--tmpfs /tmp`), setting exact file mode and optional `owner:group`.
    ///
    /// Fast path (`#69`): when `bytes.is_empty()`, omits `-i` and `cat >` (using `: > <path>` with
    /// `Stdio::null()`) so closing an empty host stdin pipe before `docker exec -i` attaches can
    /// never drop EOF and wedge the guest `cat` process.
    pub async fn stream_file_to_guest(
        &self,
        container_name: &str,
        guest_path: &str,
        bytes: &[u8],
        mode: &str,
        owner: Option<&str>,
    ) -> Result<(), RunnerError> {
        let quoted_path = format!("'{}'", guest_path.replace('\'', "'\\''"));
        let owner_cmd = match owner {
            Some(own) => format!(" && chown {own} {quoted_path}"),
            None => String::new(),
        };

        let mut cmd = TokioCommand::new(&self.config.docker_bin);
        let (stdin_bytes, op) = if bytes.is_empty() {
            let script = format!(
                "mkdir -p \"$(dirname {quoted_path})\" && : > {quoted_path} && chmod {mode} {quoted_path}{owner_cmd}"
            );
            cmd.args(["exec", "-u", "root", container_name, "sh", "-ec", &script]);
            (None, format!("exec {container_name} create_empty_file {guest_path}"))
        } else {
            let script = format!(
                "mkdir -p \"$(dirname {quoted_path})\" && cat > {quoted_path} && chmod {mode} {quoted_path}{owner_cmd}"
            );
            cmd.args(["exec", "-i", "-u", "root", container_name, "sh", "-ec", &script]);
            (
                Some(bytes),
                format!("exec -i {container_name} stream_file {guest_path}"),
            )
        };

        let output =
            run_child_with_timeout(cmd, stdin_bytes, self.file_io_timeout, op.clone()).await?;
        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: op,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    /// Stream a tar archive into an arbitrary guest directory over `docker exec -i -u root`.
    pub async fn stream_tar_to_path(
        &self,
        container_name: &str,
        target_dir: &str,
        tar_bytes: &[u8],
        owner: Option<&str>,
    ) -> Result<(), RunnerError> {
        let quoted_dir = format!("'{}'", target_dir.replace('\'', "'\\''"));
        let owner_cmd = match owner {
            Some(own) => format!(" && chown -R {own} {quoted_dir}"),
            None => String::new(),
        };
        let script = format!("mkdir -p {quoted_dir} && tar -xf - -C {quoted_dir}{owner_cmd}");

        let mut cmd = TokioCommand::new(&self.config.docker_bin);
        cmd.args(["exec", "-i", "-u", "root", container_name, "sh", "-ec", &script]);
        let op = format!("exec -i {container_name} tar -xf - -C {target_dir}");
        let output =
            run_child_with_timeout(cmd, Some(tar_bytes), self.tar_io_timeout, op.clone()).await?;
        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: op,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    /// Read a file out of a running container over `docker exec`, enforcing a hard `max_bytes` cap.
    pub async fn read_file_from_guest(
        &self,
        container_name: &str,
        guest_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, RunnerError> {
        let quoted_path = format!("'{}'", guest_path.replace('\'', "'\\''"));
        // Read at most `max_bytes + 1` bytes so oversized files fail closed without OOMing host.
        let limit = max_bytes.saturating_add(1);
        let script = format!("test -f {quoted_path} && head -c {limit} {quoted_path}");
        let mut cmd = TokioCommand::new(&self.config.docker_bin);
        cmd.args(["exec", container_name, "sh", "-ec", &script]);
        let op = format!("exec {container_name} read {guest_path}");
        let output = run_child_with_timeout(cmd, None, self.file_io_timeout, op.clone()).await?;

        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: op,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        if output.stdout.len() > max_bytes {
            return Err(RunnerError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("guest file '{guest_path}' exceeds maximum {max_bytes} bytes"),
            )));
        }
        Ok(output.stdout)
    }

    /// Execute a shell command inside `container_name`, returning combined stdout+stderr and exit code.
    pub async fn exec_shell(
        &self,
        container_name: &str,
        workdir: Option<&str>,
        script: &str,
    ) -> Result<ContainerExecOutput, RunnerError> {
        let mut cmd = TokioCommand::new(&self.config.docker_bin);
        cmd.arg("exec");
        if let Some(wd) = workdir {
            cmd.arg("-w").arg(wd);
        }
        cmd.arg(container_name)
            .args(["sh", "-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let output = cmd.output().await?;
        let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&stderr);
        }

        Ok(ContainerExecOutput {
            exit_code: output.status.code(),
            combined_output: combined,
        })
    }

    /// Inspect a container's `OOMKilled` flag and exit code via `docker inspect`.
    pub async fn inspect_oom(&self, container_name: &str) -> Result<DockerOomInspect, RunnerError> {
        let output = TokioCommand::new(&self.config.docker_bin)
            .args([
                "inspect",
                "--format",
                "{{.State.OOMKilled}} {{.State.ExitCode}}",
                container_name,
            ])
            .output()
            .await?;

        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: format!("inspect {container_name}"),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(parse_docker_oom_inspect(&String::from_utf8_lossy(
            &output.stdout,
        )))
    }

    /// Execute a shell command inside `container_name` in an isolated host process group
    /// (`CommandExt::process_group(0)`), notifying `on_spawn` with the child's real PGID.
    pub async fn exec_shell_isolated(
        &self,
        container_name: &str,
        workdir: Option<&str>,
        script: &str,
        on_spawn: Option<OnSpawnCallback>,
    ) -> Result<ContainerExecOutput, RunnerError> {
        let mut cmd = TokioCommand::new(&self.config.docker_bin);
        cmd.arg("exec");
        if let Some(wd) = workdir {
            cmd.arg("-w").arg(wd);
        }
        cmd.arg(container_name).args(["sh", "-c", script]);

        let output = run_child_in_isolated_pgid(cmd, on_spawn).await?;
        let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.is_empty() {
            if !combined.is_empty() && !combined.ends_with('\n') {
                combined.push('\n');
            }
            combined.push_str(&stderr);
        }

        Ok(ContainerExecOutput {
            exit_code: output.status.code(),
            combined_output: combined,
        })
    }

    /// Execute an agent CLI inside `container_name` as non-root `runner` in an isolated host
    /// process group with two-stage graceful deadline yield (`SIGINT` + grace -> `SIGTERM`).
    pub async fn exec_cli_with_deadline(
        &self,
        req: RunnerCliExecRequest<'_>,
        on_spawn: Option<OnSpawnCallback>,
    ) -> Result<DeadlineYieldOutcome, RunnerError> {
        let mut docker_cmd = TokioCommand::new(&self.config.docker_bin);
        docker_cmd
            .args(["exec", "-u", "runner", "-w", req.workdir])
            .args(["-e", &format!("HOME={}", req.runner_home)]);

        for (k, v) in &req.cmd_spec.env_set {
            docker_cmd.args(["-e", &format!("{k}={v}")]);
        }

        let unset_prefix = if req.cmd_spec.env_unset.is_empty() {
            String::new()
        } else {
            let vars: Vec<&str> = req.cmd_spec.env_unset.iter().map(String::as_str).collect();
            format!("unset {}; ", vars.join(" "))
        };

        let inner_script = if let Some(override_script) = req.override_guest_cli_script {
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

        docker_cmd
            .arg(req.container_name)
            .args(["bash", "-c", &inner_script]);

        let docker_for_int = self.clone();
        let cname_int = req.container_name.to_string();
        let on_sigint: DeadlineSignalHook = Arc::new(move || {
            let docker = docker_for_int.clone();
            let cname = cname_int.clone();
            Box::pin(async move {
                let _ = docker
                    .exec_shell(
                        &cname,
                        None,
                        "if [ -f /tmp/tsf-cli.pid ]; then kill -INT \"$(cat /tmp/tsf-cli.pid)\" 2>/dev/null || true; fi",
                    )
                    .await;
            })
        });

        let docker_for_term = self.clone();
        let cname_term = req.container_name.to_string();
        let on_sigterm: DeadlineSignalHook = Arc::new(move || {
            let docker = docker_for_term.clone();
            let cname = cname_term.clone();
            Box::pin(async move {
                let _ = docker
                    .exec_shell(
                        &cname,
                        None,
                        "if [ -f /tmp/tsf-cli.pid ]; then kill -TERM \"$(cat /tmp/tsf-cli.pid)\" 2>/dev/null || true; fi",
                    )
                    .await;
            })
        });

        let outcome = run_child_with_deadline_yield_opts(
            docker_cmd,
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

    /// Force-remove a disposable container (`docker rm -f <name>`), ignoring "No such container".
    pub async fn remove_container(&self, container_name: &str) -> Result<(), RunnerError> {
        let output = TokioCommand::new(&self.config.docker_bin)
            .args(["rm", "-f", container_name])
            .output()
            .await?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            if stderr.contains("No such container") {
                return Ok(());
            }
            return Err(RunnerError::DockerCommandFailed {
                args: format!("rm -f {container_name}"),
                stderr: stderr.trim().to_string(),
            });
        }
        Ok(())
    }
}

impl From<DockerRunner> for Arc<dyn Runner> {
    fn from(runner: DockerRunner) -> Self {
        Arc::new(runner)
    }
}

impl Runner for DockerRunner {
    fn image(&self) -> &str {
        &self.config.image
    }

    fn cli_binary_path(&self) -> Option<&Path> {
        Some(&self.config.docker_bin)
    }

    fn reconcile_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async move { DockerRunner::reconcile_egress_guard(self).await })
    }

    fn verify_egress_guard<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<EgressGuardStatus, RunnerError>> + Send + 'a>> {
        Box::pin(async move { DockerRunner::verify_egress_guard(self).await })
    }

    fn start_container<'a>(
        &'a self,
        spec: &'a RunnerContainerSpec,
    ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>> {
        Box::pin(async move { DockerRunner::start_container(self, spec).await })
    }

    fn stream_tar_to_workspace<'a>(
        &'a self,
        container_name: &'a str,
        tar_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async move {
            DockerRunner::stream_tar_to_workspace(self, container_name, tar_bytes).await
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
            DockerRunner::stream_file_to_guest(self, container_name, guest_path, bytes, mode, owner)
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
            DockerRunner::stream_tar_to_path(self, container_name, target_dir, tar_bytes, owner)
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
            DockerRunner::read_file_from_guest(self, container_name, guest_path, max_bytes).await
        })
    }

    fn exec_shell<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        Box::pin(async move { DockerRunner::exec_shell(self, container_name, workdir, script).await })
    }

    fn exec_shell_isolated<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
        on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        Box::pin(async move {
            DockerRunner::exec_shell_isolated(self, container_name, workdir, script, on_spawn).await
        })
    }

    fn exec_cli_with_deadline<'a>(
        &'a self,
        req: RunnerCliExecRequest<'a>,
        on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>> {
        Box::pin(async move { DockerRunner::exec_cli_with_deadline(self, req, on_spawn).await })
    }

    fn spawn_mcp_relay<'a>(
        &'a self,
        container_name: &'a str,
        user: Option<&'a str>,
        relay_guest_path: &'a str,
        sock_path: &'a str,
        broker: HostMcpBroker,
    ) -> Pin<Box<dyn Future<Output = Result<McpRelaySession, RelayError>> + Send + 'a>> {
        Box::pin(async move {
            McpRelaySession::spawn_docker_exec(
                &self.config.docker_bin,
                container_name,
                user,
                relay_guest_path,
                sock_path,
                broker,
            )
            .await
        })
    }

    fn inspect_oom<'a>(
        &'a self,
        container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<DockerOomInspect, RunnerError>> + Send + 'a>> {
        Box::pin(async move { DockerRunner::inspect_oom(self, container_name).await })
    }

    fn remove_container<'a>(
        &'a self,
        container_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async move { DockerRunner::remove_container(self, container_name).await })
    }
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

/// Maximum single `tart exec -i` stdin payload size before splitting into chunked guest appends.
///
/// `tart exec -i` over `AF_VSOCK` (`grpc-swift` -> `tart-guest-agent`) drops the transport with
/// `Error: unavailable (14): Transport became inactive` on single stdin streams exceeding ~32 MiB.
/// Chunking at 8 MiB stays 4x below that cliff while keeping small payloads (`<= 8 MiB`) single-shot.
pub const TART_EXEC_STDIN_CHUNK_BYTES: usize = 8 * 1024 * 1024;

static TART_STREAM_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Stream `tar_bytes` into `translated_dir` inside a Tart VM (`tart_linux` or `tart_macos`),
/// chunking payloads larger than [`TART_EXEC_STDIN_CHUNK_BYTES`] across bounded `tart exec -i`
/// appends to avoid `tart`'s per-stream `AF_VSOCK` transport limit.
pub(crate) async fn stream_tart_exec_tar(
    tart_bin: &Path,
    vm_name: &str,
    translated_dir: &str,
    tar_bytes: &[u8],
    timeout: Duration,
) -> Result<(), RunnerError> {
    let quoted_dir = shell_single_quote(translated_dir);
    if tar_bytes.len() <= TART_EXEC_STDIN_CHUNK_BYTES {
        let script = format!("mkdir -p {quoted_dir} && tar -xf - -C {quoted_dir}");
        let mut cmd = TokioCommand::new(tart_bin);
        cmd.args(["exec", "-i", vm_name, "sh", "-ec", &script]);
        let op = format!("exec -i {vm_name} tar -xf - -C {translated_dir}");
        let output = run_child_with_timeout(cmd, Some(tar_bytes), timeout, op.clone()).await?;
        if !output.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: op,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        return Ok(());
    }

    let seq = TART_STREAM_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = format!("/tmp/tsf-stream-{}-{seq}.tar", std::process::id());
    let quoted_tmp = shell_single_quote(&tmp_path);

    let total_chunks = tar_bytes.len().div_ceil(TART_EXEC_STDIN_CHUNK_BYTES);
    for (idx, chunk) in tar_bytes.chunks(TART_EXEC_STDIN_CHUNK_BYTES).enumerate() {
        let redir = if idx == 0 { ">" } else { ">>" };
        let script = format!("cat {redir} {quoted_tmp}");
        let mut cmd = TokioCommand::new(tart_bin);
        cmd.args(["exec", "-i", vm_name, "sh", "-ec", &script]);
        let op = format!(
            "exec -i {vm_name} tar-chunk {}/{total_chunks} -> {tmp_path}",
            idx + 1
        );
        let res = run_child_with_timeout(cmd, Some(chunk), timeout, op.clone()).await;
        match res {
            Ok(output) if output.status.success() => {}
            Ok(output) => {
                let mut rm_cmd = TokioCommand::new(tart_bin);
                rm_cmd.args(["exec", vm_name, "rm", "-f", &tmp_path]);
                let _ = run_child_with_timeout(
                    rm_cmd,
                    None,
                    Duration::from_secs(10),
                    format!("exec {vm_name} rm -f {tmp_path}"),
                )
                .await;
                return Err(RunnerError::TartCommandFailed {
                    args: op,
                    stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
                });
            }
            Err(err) => {
                let mut rm_cmd = TokioCommand::new(tart_bin);
                rm_cmd.args(["exec", vm_name, "rm", "-f", &tmp_path]);
                let _ = run_child_with_timeout(
                    rm_cmd,
                    None,
                    Duration::from_secs(10),
                    format!("exec {vm_name} rm -f {tmp_path}"),
                )
                .await;
                return Err(err);
            }
        }
    }

    let extract_script = format!(
        "mkdir -p {quoted_dir} && tar -xf {quoted_tmp} -C {quoted_dir}; rc=$?; rm -f {quoted_tmp}; exit $rc"
    );
    let mut cmd = TokioCommand::new(tart_bin);
    cmd.args(["exec", vm_name, "sh", "-ec", &extract_script]);
    let op = format!("exec {vm_name} tar -xf {tmp_path} -C {translated_dir}");
    let output = run_child_with_timeout(cmd, None, timeout, op.clone()).await?;
    if !output.status.success() {
        return Err(RunnerError::TartCommandFailed {
            args: op,
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// Stream a single file into `translated_path` inside a Tart VM (`tart_linux` or `tart_macos`),
/// chunking payloads larger than [`TART_EXEC_STDIN_CHUNK_BYTES`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn stream_tart_exec_file(
    tart_bin: &Path,
    vm_name: &str,
    translated_path: &str,
    bytes: &[u8],
    mode: &str,
    owner: Option<&str>,
    needs_sudo: bool,
    timeout: Duration,
) -> Result<(), RunnerError> {
    let quoted_path = shell_single_quote(translated_path);
    let owner_cmd = match owner {
        Some(own) if needs_sudo => format!(" && chown {own} {quoted_path}"),
        _ => String::new(),
    };

    if bytes.is_empty() {
        let script = format!(
            "mkdir -p \"$(dirname {quoted_path})\" && : > {quoted_path} && chmod {mode} {quoted_path}{owner_cmd}"
        );
        let mut cmd = TokioCommand::new(tart_bin);
        cmd.args(["exec", vm_name]);
        if needs_sudo {
            cmd.arg("sudo");
        }
        cmd.args(["sh", "-ec", &script]);
        let op = format!("exec {vm_name} create_empty_file {translated_path}");
        let output = run_child_with_timeout(cmd, None, timeout, op.clone()).await?;
        if !output.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: op,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        return Ok(());
    }

    if bytes.len() <= TART_EXEC_STDIN_CHUNK_BYTES {
        let script = format!(
            "mkdir -p \"$(dirname {quoted_path})\" && cat > {quoted_path} && chmod {mode} {quoted_path}{owner_cmd}"
        );
        let mut cmd = TokioCommand::new(tart_bin);
        cmd.args(["exec", "-i", vm_name]);
        if needs_sudo {
            cmd.arg("sudo");
        }
        cmd.args(["sh", "-ec", &script]);
        let op = format!("exec -i {vm_name} stream_file {translated_path}");
        let output = run_child_with_timeout(cmd, Some(bytes), timeout, op.clone()).await?;
        if !output.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: op,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        return Ok(());
    }

    let total_chunks = bytes.len().div_ceil(TART_EXEC_STDIN_CHUNK_BYTES);
    for (idx, chunk) in bytes.chunks(TART_EXEC_STDIN_CHUNK_BYTES).enumerate() {
        let script = if idx == 0 {
            format!("mkdir -p \"$(dirname {quoted_path})\" && cat > {quoted_path}")
        } else {
            format!("cat >> {quoted_path}")
        };
        let mut cmd = TokioCommand::new(tart_bin);
        cmd.args(["exec", "-i", vm_name]);
        if needs_sudo {
            cmd.arg("sudo");
        }
        cmd.args(["sh", "-ec", &script]);
        let op = format!(
            "exec -i {vm_name} stream_file {translated_path} chunk {}/{total_chunks}",
            idx + 1
        );
        let output = run_child_with_timeout(cmd, Some(chunk), timeout, op.clone()).await?;
        if !output.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: op,
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
    }

    let finalize_script = format!("chmod {mode} {quoted_path}{owner_cmd}");
    let mut cmd = TokioCommand::new(tart_bin);
    cmd.args(["exec", vm_name]);
    if needs_sudo {
        cmd.arg("sudo");
    }
    cmd.args(["sh", "-ec", &finalize_script]);
    let op = format!("exec {vm_name} chmod {translated_path}");
    let output = run_child_with_timeout(cmd, None, timeout, op.clone()).await?;
    if !output.status.success() {
        return Err(RunnerError::TartCommandFailed {
            args: op,
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// Spawn `cmd` with optional stdin bytes and bounded `timeout`, concurrently draining stdout/stderr
/// and killing + reaping the child process if the timeout expires (`#69`).
pub(crate) async fn run_child_with_timeout(
    mut cmd: TokioCommand,
    stdin_bytes: Option<&[u8]>,
    timeout: Duration,
    operation: String,
) -> Result<std::process::Output, RunnerError> {
    cmd.kill_on_drop(true);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn()?;
    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let child_stderr = child.stderr.take();

    let io_fut = async {
        let write_fut = async {
            if let (Some(mut stdin), Some(bytes)) = (child_stdin, stdin_bytes) {
                if let Err(err) = stdin.write_all(bytes).await
                    && err.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(err);
                }
                let _ = stdin.shutdown().await;
            }
            Ok::<(), std::io::Error>(())
        };
        let read_stdout_fut = async {
            let mut buf = Vec::new();
            if let Some(mut out) = child_stdout {
                out.read_to_end(&mut buf).await?;
            }
            Ok::<Vec<u8>, std::io::Error>(buf)
        };
        let read_stderr_fut = async {
            let mut buf = Vec::new();
            if let Some(mut err_r) = child_stderr {
                err_r.read_to_end(&mut buf).await?;
            }
            Ok::<Vec<u8>, std::io::Error>(buf)
        };

        let (write_res, stdout_res, stderr_res) =
            tokio::join!(write_fut, read_stdout_fut, read_stderr_fut);
        let status = child.wait().await?;
        write_res?;
        Ok::<std::process::Output, std::io::Error>(std::process::Output {
            status,
            stdout: stdout_res?,
            stderr: stderr_res?,
        })
    };

    match tokio::time::timeout(timeout, io_fut).await {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(io_err)) => Err(RunnerError::Io(io_err)),
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(RunnerError::SetupIoTimeout { operation, timeout })
        }
    }
}

/// Persisted `runs/<ulid>/manifest.json` summary written atomically alongside `check.log.zst` (Spec §1.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunArchiveManifest {
    pub run_id: String,
    pub workitem_id: Option<String>,
    pub project_id: String,
    pub task: String,
    pub head_sha: Option<String>,
    pub base_sha: Option<String>,
    pub passed: bool,
    pub fault_code: Option<String>,
    pub duration_ms: u64,
    pub started_at_ms: i64,
    pub finished_at_ms: i64,
}

/// Paths of persisted Run archive artifacts under `<state_dir>/runs/<ulid>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckArchivePaths {
    pub run_dir: PathBuf,
    pub check_log_zst: PathBuf,
    pub manifest_json: PathBuf,
}

/// Compress `raw_log` with `zstd` into `<state_dir>/runs/<ulid>/check.log.zst` and write
/// `manifest.json` atomically (`0600`, fsynced) (Spec §1.4).
pub fn write_check_archive_zst(
    state_dir: &Path,
    run_id: RunId,
    raw_log: &[u8],
    manifest: &RunArchiveManifest,
) -> Result<CheckArchivePaths, RunnerError> {
    let run_dir = state_dir.join("runs").join(run_id.to_string());
    fs::create_dir_all(&run_dir)?;
    let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700));

    let check_log_zst = run_dir.join("check.log.zst");
    let compressed = zstd::encode_all(raw_log, 3)?;
    atomic_write_0600(&check_log_zst, &compressed)?;

    let manifest_json = run_dir.join("manifest.json");
    let manifest_bytes = serde_json::to_vec_pretty(manifest)?;
    atomic_write_0600(&manifest_json, &manifest_bytes)?;

    Ok(CheckArchivePaths {
        run_dir,
        check_log_zst,
        manifest_json,
    })
}

/// Paths of persisted Agent Run archive artifacts under `<state_dir>/runs/<ulid>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentArchivePaths {
    pub run_dir: PathBuf,
    pub transcript_zst: PathBuf,
    pub hooks_ndjson: PathBuf,
    pub proposal_json: Option<PathBuf>,
    pub bundle_path: Option<PathBuf>,
    pub manifest_json: PathBuf,
}

/// Payloads to atomically persist and fsync on the host BEFORE destroying an Agent Runner (Spec §1.5, ADR-0006).
pub struct AgentArchiveInput<'a> {
    pub run_id: RunId,
    pub repo_name: &'a str,
    pub transcript_ndjson: &'a [u8],
    pub hooks_ndjson: &'a [u8],
    pub proposal_json: Option<&'a [u8]>,
    pub bundle_bytes: Option<&'a [u8]>,
    pub manifest: &'a RunArchiveManifest,
}

/// Atomically compress and fsync `transcript.ndjson.zst`, `hooks.ndjson`, optional `proposal.json`,
/// optional `workspace-<repo>.bundle`, and `manifest.json` (`0600`) under `<state_dir>/runs/<ulid>/`.
pub fn write_agent_archive_atomic(
    state_dir: &Path,
    input: &AgentArchiveInput<'_>,
) -> Result<AgentArchivePaths, RunnerError> {
    let run_dir = state_dir.join("runs").join(input.run_id.to_string());
    fs::create_dir_all(&run_dir)?;
    let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700));

    let transcript_zst = run_dir.join("transcript.ndjson.zst");
    let compressed = zstd::encode_all(input.transcript_ndjson, 3)?;
    atomic_write_0600(&transcript_zst, &compressed)?;

    let hooks_ndjson = run_dir.join("hooks.ndjson");
    atomic_write_0600(&hooks_ndjson, input.hooks_ndjson)?;

    let proposal_json = if let Some(bytes) = input.proposal_json {
        let p = run_dir.join("proposal.json");
        atomic_write_0600(&p, bytes)?;
        Some(p)
    } else {
        None
    };

    let bundle_path = if let Some(bytes) = input.bundle_bytes {
        let p = run_dir.join(format!("workspace-{}.bundle", input.repo_name));
        atomic_write_0600(&p, bytes)?;
        Some(p)
    } else {
        None
    };

    let manifest_json = run_dir.join("manifest.json");
    let manifest_bytes = serde_json::to_vec_pretty(input.manifest)?;
    atomic_write_0600(&manifest_json, &manifest_bytes)?;

    Ok(AgentArchivePaths {
        run_dir,
        transcript_zst,
        hooks_ndjson,
        proposal_json,
        bundle_path,
        manifest_json,
    })
}

/// Decompress a `zstd`-compressed Run archive file (`transcript.ndjson.zst` / `check.log.zst`).
pub fn decode_zstd_bytes(compressed: &[u8]) -> Result<Vec<u8>, RunnerError> {
    Ok(zstd::decode_all(compressed)?)
}

/// Return the default ephemeral cache directory `~/Library/Caches/tsf` (Spec §1.4).
pub fn default_cache_dir() -> Result<PathBuf, RunnerError> {
    let home = std::env::var_os("HOME").ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "HOME environment variable is not set",
        )
    })?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("Caches")
        .join("tsf"))
}

fn atomic_write_0600(dest: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let tmp = dest.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dest)?;
    Ok(())
}

#[cfg(test)]
mod tart_chunked_streaming_tests {
    use super::*;

    fn write_fake_tart_with_stdin_cap(dir: &Path, max_stdin_bytes: usize) -> PathBuf {
        let script_path = dir.join("fake-tart");
        let log_path = dir.join("invocations.log");
        let guest_root = dir.join("guest");
        fs::create_dir_all(guest_root.join("tmp")).unwrap();
        fs::create_dir_all(guest_root.join("workspace")).unwrap();

        // Fake `tart`: enforces `max_stdin_bytes` on every `exec -i` invocation (simulating
        // `tart`'s AF_VSOCK transport cliff) and executes the guest shell command rewriting
        // `/tmp` and `/workspace` into `guest_root`.
        let script = format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
GUEST_ROOT="{guest_root}"
MAX_BYTES={max_stdin_bytes}
LOG_FILE="{log_path}"

if [ "$1" = "exec" ]; then
  shift
  HAS_STDIN=0
  if [ "$1" = "-i" ]; then
    HAS_STDIN=1
    shift
  fi
  VM="$1"
  shift
  if [ "$1" = "sh" ] && [ "$2" = "-ec" ]; then
    CMD="$3"
    CMD="${{CMD//\/tmp/$GUEST_ROOT/tmp}}"
    CMD="${{CMD//\/workspace/$GUEST_ROOT/workspace}}"
    if [ "$HAS_STDIN" -eq 1 ]; then
      TMP_IN="$(mktemp)"
      cat > "$TMP_IN"
      SZ=$(wc -c < "$TMP_IN" | tr -d ' ')
      echo "exec-i $VM bytes=$SZ" >> "$LOG_FILE"
      if [ "$SZ" -gt "$MAX_BYTES" ]; then
        rm -f "$TMP_IN"
        echo "Error: unavailable (14): Transport became inactive" >&2
        exit 1
      fi
      sh -ec "$CMD" < "$TMP_IN"
      RC=$?
      rm -f "$TMP_IN"
      exit $RC
    else
      echo "exec $VM" >> "$LOG_FILE"
      exec sh -ec "$CMD"
    fi
  else
    ARGS=()
    for a in "$@"; do
      a="${{a//\/tmp/$GUEST_ROOT/tmp}}"
      a="${{a//\/workspace/$GUEST_ROOT/workspace}}"
      ARGS+=("$a")
    done
    echo "exec-direct $VM ${{ARGS[*]}}" >> "$LOG_FILE"
    exec "${{ARGS[@]}}"
  fi
fi
exit 2
"#,
            guest_root = guest_root.display(),
            log_path = log_path.display(),
        );
        fs::write(&script_path, script).unwrap();
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
        script_path
    }

    #[tokio::test]
    async fn stream_tart_exec_tar_and_file_chunk_large_payloads_under_vsock_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_tart = write_fake_tart_with_stdin_cap(tmp.path(), TART_EXEC_STDIN_CHUNK_BYTES);

        // Build a >16 MiB tar (3 chunks at 8 MiB) containing a large payload file.
        let payload_len = (TART_EXEC_STDIN_CHUNK_BYTES * 2) + 123_456;
        let payload: Vec<u8> = (0..payload_len).map(|i| (i % 251) as u8).collect();
        let src_dir = tmp.path().join("src");
        fs::create_dir_all(src_dir.join("big-repo")).unwrap();
        fs::write(src_dir.join("big-repo/blob.bin"), &payload).unwrap();
        let tar_out = std::process::Command::new("tar")
            .args(["-cf", "-", "-C"])
            .arg(&src_dir)
            .arg("big-repo")
            .output()
            .unwrap();
        assert!(tar_out.status.success(), "tar create failed");
        let tar_buf = tar_out.stdout;
        assert!(tar_buf.len() > TART_EXEC_STDIN_CHUNK_BYTES * 2);

        stream_tart_exec_tar(
            &fake_tart,
            "tsf-test-vm",
            "/workspace",
            &tar_buf,
            Duration::from_secs(30),
        )
        .await
        .expect("chunked tar stream should succeed within 8 MiB per-invocation cap");

        let extracted = fs::read(tmp.path().join("guest/workspace/big-repo/blob.bin")).unwrap();
        assert_eq!(extracted, payload);

        // Verify temporary guest staging tar was cleaned up.
        let leftover: Vec<_> = fs::read_dir(tmp.path().join("guest/tmp"))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert!(
            leftover.is_empty(),
            "temporary tar staging file must be deleted after extraction: {leftover:?}"
        );

        // Also test `stream_tart_exec_file` with >16 MiB payload.
        stream_tart_exec_file(
            &fake_tart,
            "tsf-test-vm",
            "/workspace/large-file.bin",
            &payload,
            "0644",
            None,
            false,
            Duration::from_secs(30),
        )
        .await
        .expect("chunked file stream should succeed within 8 MiB per-invocation cap");

        let written = fs::read(tmp.path().join("guest/workspace/large-file.bin")).unwrap();
        assert_eq!(written, payload);

        let log = fs::read_to_string(tmp.path().join("invocations.log")).unwrap();
        let exec_i_count = log.lines().filter(|l| l.starts_with("exec-i ")).count();
        assert_eq!(
            exec_i_count, 6,
            "expected 3 tar chunks + 3 file chunks, got log:\n{log}"
        );
    }
}
