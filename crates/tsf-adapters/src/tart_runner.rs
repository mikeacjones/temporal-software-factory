//! macOS/Xcode/Simulator `TartRunner` (`openai/tools/tart` APFS CoW VM clones over `softnet`
//! and `VZVirtioSocketDevice` `vsock`), Gate-0 `04755` `root:wheel` `softnet` verification,
//! `60s` `tart exec` and `90s` `xcrun simctl bootstatus -b` readiness bounds, default Simulator
//! ad-hoc code signing, zero-Apple-Developer-certificate check, and `[[simulator.devices]]`
//! provisioning (`#34`, Spec §1.4, §1.5, §2.1, ADR-0005, ADR-0008).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::process::{Child, Command as TokioCommand};
use tokio::sync::Mutex as AsyncMutex;
use tsf_policy::config::{RunnerCache, RunnerPool, SimulatorDeviceConfig};
use tsf_policy::macos::{
    SIMCTL_BOOTSTATUS_TIMEOUT_SECS, SimulatorDeviceSource, TART_EXEC_READY_TIMEOUT_SECS,
    TART_MACOS_CPUS, TART_MACOS_MEMORY_MIB, mobilebuildmcp_telemetry_disabled_env,
    plan_simulator_provisioning, simulator_adhoc_signing_env, verify_zero_codesign_identities,
};
use tsf_policy::triage::PreflightFailure;

use crate::host_checks::{CheckStatus, DEFAULT_SOFTNET_PATH, check_softnet_suid};
use crate::mcp_broker::{HostMcpBroker, McpRelaySession, RelayError};
use crate::process::{
    DeadlineSignalHook, DeadlineYieldOptions, DeadlineYieldOutcome, OnSpawnCallback,
    configure_isolated_process_group, run_child_in_isolated_pgid,
    run_child_with_deadline_yield_opts,
};
use crate::runner::{
    ContainerExecOutput, DEFAULT_RUNNER_FILE_IO_TIMEOUT, DEFAULT_RUNNER_TAR_IO_TIMEOUT,
    DockerOomInspect, EgressGuardStatus, Runner, RunnerCliExecRequest, RunnerContainerSpec,
    RunnerError, run_child_with_timeout,
};

/// Default pre-migrated golden Tart VM base image (`macOS 27.2` + `Xcode 27.2` + `iOS 27.2` + `AXe` + `MobileBuildMCP`).
pub const DEFAULT_TART_BASE_IMAGE: &str = "tsf-macos-xcode-27.2";

/// Environment variable overriding the default Tart macOS base VM image.
pub const TART_BASE_IMAGE_ENV: &str = "TSF_TART_BASE_IMAGE";

/// Writable guest `$HOME` inside `tsf-macos-xcode-27.2` (`uid=501(admin)`).
pub const TART_GUEST_HOME: &str = "/Users/admin";

/// Writable guest workspace root on the APFS Data volume (`/` is a read-only Signed System Volume on macOS 27.2).
pub const TART_GUEST_WORKSPACE_ROOT: &str = "/Users/admin/workspace";

/// Writable guest ephemeral Run config & hook telemetry directory on the APFS Data volume.
pub const TART_GUEST_RUN_DIR: &str = "/Users/admin/.tsf-run";

/// Non-login `tart exec` `PATH` preamble exposing native `claude`, `agy`, Homebrew `axe`/`mobilebuildmcp`, and `/usr/local/bin/tsf-mcp-relay`.
pub const TART_GUEST_PATH_EXPORT: &str =
    "export PATH=\"/Users/admin/.local/bin:/opt/homebrew/bin:/usr/local/bin:$PATH\"";

/// Map a whitelisted `.tsf.toml` `[runner].caches` entry to concurrency-safe macOS guest
/// package/compiler cache paths under `/Users/admin` (Spec §1.4, ADR-0005 — never shares mutable
/// Cargo `target/` or Xcode `DerivedData`).
pub fn macos_cache_guest_paths(cache: RunnerCache) -> &'static [(&'static str, &'static str)] {
    match cache {
        RunnerCache::Cargo => &[
            ("registry", "/Users/admin/.cargo/registry"),
            ("git", "/Users/admin/.cargo/git"),
        ],
        RunnerCache::Sccache => &[("sccache", "/Users/admin/.cache/sccache")],
        RunnerCache::Zig => &[("zig", "/Users/admin/.cache/zig")],
        RunnerCache::Gomod => &[("gomod", "/Users/admin/go/pkg/mod")],
        RunnerCache::Pnpm => &[("pnpm", "/Users/admin/Library/pnpm/store")],
        RunnerCache::Npm => &[("npm", "/Users/admin/.npm")],
        RunnerCache::Uv => &[("uv", "/Users/admin/.cache/uv")],
        RunnerCache::Swiftpm => &[("swiftpm", "/Users/admin/Library/Caches/org.swift.swiftpm")],
        RunnerCache::Bundler => &[("bundler", "/Users/admin/.bundle/cache")],
    }
}

/// Configuration for [`TartRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TartRunnerConfig {
    pub tart_bin: PathBuf,
    pub base_image: String,
    pub softnet_bin: PathBuf,
    /// Optional host `runner-caches` directory (`~/Library/Caches/tsf/runner-caches`) for
    /// hydrating and persisting `.tsf.toml` `[runner].caches` across cold-cloned macOS Runs.
    pub runner_caches_dir: Option<PathBuf>,
    pub cpus: u32,
    pub memory_mib: u32,
    pub exec_ready_timeout: Duration,
    pub exec_ready_poll_interval: Duration,
    pub simctl_boot_timeout: Duration,
}

impl Default for TartRunnerConfig {
    fn default() -> Self {
        let base_image = std::env::var(TART_BASE_IMAGE_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_TART_BASE_IMAGE.to_string());
        Self {
            tart_bin: PathBuf::from("tart"),
            base_image,
            softnet_bin: PathBuf::from(DEFAULT_SOFTNET_PATH),
            runner_caches_dir: None,
            cpus: TART_MACOS_CPUS,
            memory_mib: TART_MACOS_MEMORY_MIB,
            exec_ready_timeout: Duration::from_secs(TART_EXEC_READY_TIMEOUT_SECS),
            exec_ready_poll_interval: Duration::from_millis(250),
            simctl_boot_timeout: Duration::from_secs(SIMCTL_BOOTSTATUS_TIMEOUT_SECS),
        }
    }
}

struct RunningTartVm {
    child: Child,
    stderr_buf: Arc<Mutex<String>>,
}

type VmEnvMap = BTreeMap<String, Vec<(String, String)>>;
type VmCacheMap = BTreeMap<String, Vec<RunnerCache>>;

/// Disposable macOS/Xcode/Simulator Tart VM Runner adapter (`macos-xcode`, ADR-0005, ADR-0008).
#[derive(Clone)]
pub struct TartRunner {
    config: TartRunnerConfig,
    file_io_timeout: Duration,
    tar_io_timeout: Duration,
    running_vms: Arc<AsyncMutex<BTreeMap<String, RunningTartVm>>>,
    vm_envs: Arc<Mutex<VmEnvMap>>,
    vm_caches: Arc<Mutex<VmCacheMap>>,
}

impl std::fmt::Debug for TartRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TartRunner")
            .field("config", &self.config)
            .finish()
    }
}

impl TartRunner {
    pub fn new(config: TartRunnerConfig) -> Self {
        Self {
            config,
            file_io_timeout: DEFAULT_RUNNER_FILE_IO_TIMEOUT,
            tar_io_timeout: DEFAULT_RUNNER_TAR_IO_TIMEOUT,
            running_vms: Arc::new(AsyncMutex::new(BTreeMap::new())),
            vm_envs: Arc::new(Mutex::new(BTreeMap::new())),
            vm_caches: Arc::new(Mutex::new(BTreeMap::new())),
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

    pub fn config(&self) -> &TartRunnerConfig {
        &self.config
    }

    /// Translate Linux-style root paths (`/workspace`, `/run`, `/home/runner`) onto the writable
    /// macOS APFS Data volume (`/Users/admin/workspace`, `/Users/admin/.tsf-run`, `/Users/admin`),
    /// leaving already-translated `/Users/admin/...`, `/tmp/...`, and `/usr/local/...` untouched.
    pub fn translate_guest_path(&self, path: &str) -> String {
        if path == "/workspace" {
            return TART_GUEST_WORKSPACE_ROOT.to_string();
        }
        if let Some(rest) = path.strip_prefix("/workspace/") {
            return format!("{TART_GUEST_WORKSPACE_ROOT}/{rest}");
        }
        if path == "/run" {
            return TART_GUEST_RUN_DIR.to_string();
        }
        if let Some(rest) = path.strip_prefix("/run/") {
            return format!("{TART_GUEST_RUN_DIR}/{rest}");
        }
        if path == "/home/runner" {
            return TART_GUEST_HOME.to_string();
        }
        if let Some(rest) = path.strip_prefix("/home/runner/") {
            return format!("{TART_GUEST_HOME}/{rest}");
        }
        path.to_string()
    }

    /// Gate-0 host `softnet` root ownership (`st_uid == 0`) and `04755` SUID check.
    pub async fn verify_egress_guard(&self) -> Result<EgressGuardStatus, RunnerError> {
        let res = check_softnet_suid(&self.config.softnet_bin);
        if res.status == CheckStatus::Pass {
            Ok(EgressGuardStatus::Verified)
        } else {
            Ok(EgressGuardStatus::SoftnetPermissionsInvalid { detail: res.detail })
        }
    }

    /// Clone `<base_image>` -> `tsf-run-<ulid>`, configure `6 vCPU` / `24576 MiB` RAM, launch
    /// `tart run --no-graphics --net-softnet --root-disk-opts=caching=cached,sync=none`, and wait
    /// up to `60s` for `tart exec <vm> true` over `vsock`.
    pub async fn start_container(&self, spec: &RunnerContainerSpec) -> Result<String, RunnerError> {
        self.start_container_with_resources(spec, self.config.cpus, self.config.memory_mib)
            .await
    }

    /// Clone `<base_image>` -> `tsf-run-<ulid>` with explicit admitted `cpus` and `memory_mib`
    /// (`tart set --cpu <cpus> --memory <memory_mib>`), launch `tart run`, and await `vsock` exec
    /// readiness (Spec §3.3, ADR-0021).
    pub async fn start_container_with_resources(
        &self,
        spec: &RunnerContainerSpec,
        cpus: u32,
        memory_mib: u32,
    ) -> Result<String, RunnerError> {
        if spec.pool != RunnerPool::MacosXcode {
            return Err(RunnerError::UnsupportedPool(spec.pool));
        }

        let vm_name = spec.run_id.runner_name();
        let base_image = if spec.image.trim().is_empty() {
            self.config.base_image.as_str()
        } else {
            spec.image.as_str()
        };

        // 1. Cold APFS CoW clone (`tart clone <base_image> tsf-run-<ulid>`).
        let clone_out = TokioCommand::new(&self.config.tart_bin)
            .args(["clone", base_image, &vm_name])
            .stdin(Stdio::null())
            .output()
            .await?;
        if !clone_out.status.success() {
            return Err(RunnerError::TartCommandFailed {
                args: format!("clone {base_image} {vm_name}"),
                stderr: String::from_utf8_lossy(&clone_out.stderr)
                    .trim()
                    .to_string(),
            });
        }

        // 2. Pin admitted vCPU count and Unified Memory (`tart set --cpu` singular).
        let cpu_str = cpus.max(1).to_string();
        let mem_str = memory_mib.max(1024).to_string();
        let set_out = TokioCommand::new(&self.config.tart_bin)
            .args(["set", &vm_name, "--cpu", &cpu_str, "--memory", &mem_str])
            .stdin(Stdio::null())
            .output()
            .await?;
        if !set_out.status.success() {
            let stderr = String::from_utf8_lossy(&set_out.stderr).trim().to_string();
            let _ = self.remove_container(&vm_name).await;
            return Err(RunnerError::TartCommandFailed {
                args: format!("set {vm_name} --cpu {cpu_str} --memory {mem_str}"),
                stderr,
            });
        }

        // 3. Launch detached `tart run --no-graphics --net-softnet --root-disk-opts=caching=cached,sync=none <vm>`.
        let mut run_cmd = TokioCommand::new(&self.config.tart_bin);
        configure_isolated_process_group(&mut run_cmd);
        run_cmd
            .args([
                "run",
                "--no-graphics",
                "--net-softnet",
                "--root-disk-opts=caching=cached,sync=none",
                &vm_name,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(false);

        let mut child = match run_cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                let _ = self.remove_container(&vm_name).await;
                return Err(RunnerError::Io(err));
            }
        };

        let stderr_buf = Arc::new(Mutex::new(String::new()));
        if let Some(mut se) = child.stderr.take() {
            let buf_ref = Arc::clone(&stderr_buf);
            tokio::spawn(async move {
                let mut chunk = [0u8; 4096];
                while let Ok(n) = se.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    let mut guard = buf_ref.lock().expect("poisoned tart stderr lock");
                    if guard.len() < 16 * 1024 {
                        guard.push_str(&String::from_utf8_lossy(&chunk[..n]));
                    }
                }
            });
        }

        {
            let mut guard = self.running_vms.lock().await;
            guard.insert(vm_name.clone(), RunningTartVm { child, stderr_buf });
        }

        // 4. Poll `tart exec <vm_name> true` over `VZVirtioSocketDevice` `vsock` within `60s` bound.
        let start = Instant::now();
        let mut last_detail = String::from("tart-guest-agent vsock not yet ready");
        let mut ready = false;

        while start.elapsed() < self.config.exec_ready_timeout {
            // Detect immediate `tart run` crash without waiting the full 60s.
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
                    let _ = self.remove_container(&vm_name).await;
                    return Err(RunnerError::TartCommandFailed {
                        args: format!("run --no-graphics --net-softnet {vm_name}"),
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
            let probe = tokio::time::timeout(
                probe_budget,
                TokioCommand::new(&self.config.tart_bin)
                    .args(["exec", &vm_name, "true"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .output(),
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
                Ok(Err(err)) => {
                    last_detail = err.to_string();
                }
                Err(_) => {
                    last_detail = format!("tart exec probe timed out after {probe_budget:?}");
                }
            }

            let rem_after = self
                .config
                .exec_ready_timeout
                .saturating_sub(start.elapsed());
            if rem_after.is_zero() {
                break;
            }
            tokio::time::sleep(self.config.exec_ready_poll_interval.min(rem_after)).await;
        }

        if !ready {
            let _ = self.remove_container(&vm_name).await;
            return Err(RunnerError::ExecReadinessTimeout {
                vm_name,
                timeout: self.config.exec_ready_timeout,
                detail: last_detail,
            });
        }

        let mut vm_env = spec.env.clone();
        if spec.caches.contains(&RunnerCache::Sccache)
            && !vm_env.iter().any(|(k, _)| k == "SCCACHE_DIR")
        {
            vm_env.push((
                "SCCACHE_DIR".into(),
                "/Users/admin/.cache/sccache".into(),
            ));
        }
        if !vm_env.is_empty() {
            self.vm_envs
                .lock()
                .expect("poisoned vm_envs lock")
                .insert(vm_name.clone(), vm_env);
        }

        if !spec.caches.is_empty() {
            let mut deduped = Vec::new();
            let mut seen = BTreeSet::new();
            for &cache in &spec.caches {
                if seen.insert(cache) {
                    deduped.push(cache);
                }
            }
            self.vm_caches
                .lock()
                .expect("poisoned vm_caches lock")
                .insert(vm_name.clone(), deduped.clone());
            self.hydrate_vm_caches(&vm_name, &deduped).await;
        }

        Ok(vm_name)
    }

    async fn hydrate_vm_caches(&self, vm_name: &str, caches: &[RunnerCache]) {
        let Some(cache_root) = &self.config.runner_caches_dir else {
            return;
        };
        if fs::create_dir_all(cache_root).is_ok() {
            let _ = fs::set_permissions(cache_root, fs::Permissions::from_mode(0o700));
        }

        for &cache in caches {
            let host_cache_dir = cache_root.join(cache.as_str());
            if fs::create_dir_all(&host_cache_dir).is_ok() {
                let _ = fs::set_permissions(&host_cache_dir, fs::Permissions::from_mode(0o700));
            }
            for &(slot, guest_path) in macos_cache_guest_paths(cache) {
                let archive_path = host_cache_dir.join(format!("{slot}.tar"));
                let Ok(tar_bytes) = fs::read(&archive_path) else {
                    continue;
                };
                if tar_bytes.is_empty() {
                    continue;
                }
                let script = format!(
                    "target=\"${{TSF_FAKE_GUEST_ROOT:-}}{guest_path}\" && mkdir -p \"$target\" && tar -xf - -C \"$target\""
                );
                if let Ok(mut child) = TokioCommand::new(&self.config.tart_bin)
                    .args(["exec", "-i", vm_name, "sh", "-ec", &script])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                {
                    if let Some(mut stdin) = child.stdin.take() {
                        let _ = stdin.write_all(&tar_bytes).await;
                        let _ = stdin.shutdown().await;
                    }
                    let _ = child.wait().await;
                }
            }
        }
    }

    async fn persist_vm_caches(&self, vm_name: &str, caches: &[RunnerCache]) {
        let Some(cache_root) = &self.config.runner_caches_dir else {
            return;
        };
        for &cache in caches {
            let host_cache_dir = cache_root.join(cache.as_str());
            if fs::create_dir_all(&host_cache_dir).is_err() {
                continue;
            }
            let _ = fs::set_permissions(&host_cache_dir, fs::Permissions::from_mode(0o700));
            for &(slot, guest_path) in macos_cache_guest_paths(cache) {
                let script = format!(
                    "target=\"${{TSF_FAKE_GUEST_ROOT:-}}{guest_path}\" && test -d \"$target\" && tar -cf - -C \"$target\" ."
                );
                let Ok(out) = TokioCommand::new(&self.config.tart_bin)
                    .args(["exec", vm_name, "sh", "-ec", &script])
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .output()
                    .await
                else {
                    continue;
                };
                if !out.status.success() || out.stdout.is_empty() {
                    continue;
                }
                let archive_path = host_cache_dir.join(format!("{slot}.tar"));
                let tmp_path = host_cache_dir.join(format!(".{slot}.tar.tmp.{vm_name}"));
                if let Ok(mut f) = fs::File::create(&tmp_path) {
                    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
                    if f.write_all(&out.stdout).is_ok() && f.sync_all().is_ok() {
                        drop(f);
                        let _ = fs::rename(&tmp_path, &archive_path);
                    } else {
                        let _ = fs::remove_file(&tmp_path);
                    }
                }
            }
        }
    }

    fn build_guest_env_preamble(
        &self,
        vm_name: &str,
        extra_env: &[(String, String)],
        runner_home_override: Option<&str>,
    ) -> String {
        let home = runner_home_override
            .map(|h| self.translate_guest_path(h))
            .unwrap_or_else(|| TART_GUEST_HOME.to_string());
        let mut exports = vec![
            format!("export HOME={}", shell_single_quote(&home)),
            TART_GUEST_PATH_EXPORT.to_string(),
        ];

        for (k, v) in simulator_adhoc_signing_env() {
            exports.push(format!("export {k}={}", shell_single_quote(v)));
        }
        for (k, v) in mobilebuildmcp_telemetry_disabled_env() {
            exports.push(format!("export {k}={}", shell_single_quote(v)));
        }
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
        self.stream_tar_to_path(container_name, TART_GUEST_WORKSPACE_ROOT, tar_bytes, None)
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
        let needs_sudo = translated.starts_with("/usr/local/");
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
        let output = TokioCommand::new(&self.config.tart_bin)
            .args(["exec", container_name, "bash", "-c", &wrapped])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await?;

        Ok(combine_exec_output(output))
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
        cmd.args(["exec", container_name, "bash", "-c", &wrapped]);
        let output = run_child_in_isolated_pgid(cmd, on_spawn).await?;
        Ok(combine_exec_output(output))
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

    /// Strict two-step Tart VM teardown (`tart stop --timeout 1 <vm>` -> `tart delete <vm>`, ADR-0008).
    pub async fn remove_container(&self, container_name: &str) -> Result<(), RunnerError> {
        let caches = self
            .vm_caches
            .lock()
            .expect("poisoned vm_caches lock")
            .remove(container_name);
        if let Some(ref vm_caches) = caches {
            self.persist_vm_caches(container_name, vm_caches).await;
        }

        let _ = TokioCommand::new(&self.config.tart_bin)
            .args(["stop", "--timeout", "1", container_name])
            .stdin(Stdio::null())
            .output()
            .await;

        let running = {
            let mut guard = self.running_vms.lock().await;
            guard.remove(container_name)
        };
        if let Some(mut vm) = running
            && tokio::time::timeout(Duration::from_secs(3), vm.child.wait())
                .await
                .is_err()
        {
            let _ = vm.child.kill().await;
            let _ = vm.child.wait().await;
        }

        self.vm_envs
            .lock()
            .expect("poisoned vm_envs lock")
            .remove(container_name);

        let del_out = TokioCommand::new(&self.config.tart_bin)
            .args(["delete", container_name])
            .stdin(Stdio::null())
            .output()
            .await?;
        if !del_out.status.success() {
            let stderr = String::from_utf8_lossy(&del_out.stderr);
            let lower = stderr.to_ascii_lowercase();
            if lower.contains("does not exist") || lower.contains("not found") {
                return Ok(());
            }
            return Err(RunnerError::TartCommandFailed {
                args: format!("delete {container_name}"),
                stderr: stderr.trim().to_string(),
            });
        }
        Ok(())
    }
}

impl From<TartRunner> for Arc<dyn Runner> {
    fn from(runner: TartRunner) -> Self {
        Arc::new(runner)
    }
}

impl Runner for TartRunner {
    fn image(&self) -> &str {
        &self.config.base_image
    }

    fn runner_kind(&self) -> &'static str {
        "tart"
    }

    fn cli_binary_path(&self) -> Option<&Path> {
        Some(&self.config.tart_bin)
    }

    fn guest_home(&self) -> &str {
        TART_GUEST_HOME
    }

    fn guest_workspace_root(&self) -> &str {
        TART_GUEST_WORKSPACE_ROOT
    }

    fn guest_run_dir(&self) -> &str {
        TART_GUEST_RUN_DIR
    }

    fn guest_user(&self) -> Option<&str> {
        None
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
        Box::pin(async move { TartRunner::verify_egress_guard(self).await })
    }

    fn start_container<'a>(
        &'a self,
        spec: &'a RunnerContainerSpec,
    ) -> Pin<Box<dyn Future<Output = Result<String, RunnerError>> + Send + 'a>> {
        Box::pin(async move { TartRunner::start_container(self, spec).await })
    }

    fn stream_tar_to_workspace<'a>(
        &'a self,
        container_name: &'a str,
        tar_bytes: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), RunnerError>> + Send + 'a>> {
        Box::pin(async move {
            TartRunner::stream_tar_to_workspace(self, container_name, tar_bytes).await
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
            TartRunner::stream_file_to_guest(self, container_name, guest_path, bytes, mode, owner)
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
            TartRunner::stream_tar_to_path(self, container_name, target_dir, tar_bytes, owner).await
        })
    }

    fn read_file_from_guest<'a>(
        &'a self,
        container_name: &'a str,
        guest_path: &'a str,
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, RunnerError>> + Send + 'a>> {
        Box::pin(async move {
            TartRunner::read_file_from_guest(self, container_name, guest_path, max_bytes).await
        })
    }

    fn exec_shell<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        Box::pin(async move { TartRunner::exec_shell(self, container_name, workdir, script).await })
    }

    fn exec_shell_isolated<'a>(
        &'a self,
        container_name: &'a str,
        workdir: Option<&'a str>,
        script: &'a str,
        on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<ContainerExecOutput, RunnerError>> + Send + 'a>> {
        Box::pin(async move {
            TartRunner::exec_shell_isolated(self, container_name, workdir, script, on_spawn).await
        })
    }

    fn exec_cli_with_deadline<'a>(
        &'a self,
        req: RunnerCliExecRequest<'a>,
        on_spawn: Option<OnSpawnCallback>,
    ) -> Pin<Box<dyn Future<Output = Result<DeadlineYieldOutcome, RunnerError>> + Send + 'a>> {
        Box::pin(async move { TartRunner::exec_cli_with_deadline(self, req, on_spawn).await })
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
        Box::pin(async move { TartRunner::remove_container(self, container_name).await })
    }
}

/// Summary of one Simulator device provisioned/booted inside a disposable `macos-xcode` Runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProvisionedSimulatorDevice {
    pub name: String,
    pub runtime: String,
    pub device_type: String,
    pub udid: String,
    pub paired: bool,
    pub booted: bool,
    pub created: bool,
}

/// Gate-0 check verifying zero Apple Developer / Distribution signing certificates exist inside
/// the disposable `macos-xcode` Runner (`security find-identity -v -p codesigning`).
pub async fn verify_macos_zero_apple_certs(
    runner: &dyn Runner,
    container_name: &str,
) -> Result<(), PreflightFailure> {
    let cmd = "security find-identity -v -p codesigning";
    let out = runner
        .exec_shell(container_name, None, cmd)
        .await
        .map_err(|e| PreflightFailure::PreflightCommandFailed {
            command: cmd.into(),
            detail: e.to_string(),
        })?;
    if out.exit_code != Some(0) {
        return Err(PreflightFailure::PreflightCommandFailed {
            command: cmd.into(),
            detail: out.combined_output.trim().to_string(),
        });
    }
    verify_zero_codesign_identities(&out.combined_output).map_err(|detail| {
        PreflightFailure::PreflightCommandFailed {
            command: cmd.into(),
            detail,
        }
    })
}

/// Provision and boot `.tsf.toml` `[[simulator.devices]]` inside a disposable `macos-xcode` Runner,
/// reusing pre-migrated UDIDs when available, creating missing unpaired or paired watchOS + iOS
/// devices via `xcrun simctl create`, and enforcing the `90s` `xcrun simctl bootstatus <udid> -b`
/// readiness bound (`#34` AC 1, ADR-0005).
pub async fn provision_and_boot_simulators(
    runner: &dyn Runner,
    container_name: &str,
    devices: &[SimulatorDeviceConfig],
    boot_timeout: Duration,
) -> Result<Vec<ProvisionedSimulatorDevice>, PreflightFailure> {
    if devices.is_empty() {
        return Ok(Vec::new());
    }

    let list_out = runner
        .exec_shell(container_name, None, "xcrun simctl list devices -j")
        .await
        .map_err(|e| {
            PreflightFailure::SimulatorBootFailed(format!(
                "failed to run `xcrun simctl list devices -j`: {e}"
            ))
        })?;
    if list_out.exit_code != Some(0) {
        return Err(PreflightFailure::SimulatorBootFailed(format!(
            "`xcrun simctl list devices -j` exited {:?}: {}",
            list_out.exit_code,
            list_out.combined_output.trim()
        )));
    }

    let raw_json = match list_out.combined_output.find('{') {
        Some(idx) => &list_out.combined_output[idx..],
        None => list_out.combined_output.as_str(),
    };
    let steps =
        plan_simulator_provisioning(raw_json, devices).map_err(PreflightFailure::SimulatorBootFailed)?;

    let mut resolved = Vec::with_capacity(steps.len());
    for step in steps {
        let (udid, already_booted, created) = match step.source {
            SimulatorDeviceSource::Existing {
                udid,
                already_booted,
            } => (udid, already_booted, false),
            SimulatorDeviceSource::Create {
                name,
                device_type,
                runtime,
            } => {
                let create_cmd = format!(
                    "xcrun simctl create {} {} {}",
                    shell_single_quote(&name),
                    shell_single_quote(&device_type),
                    shell_single_quote(&runtime),
                );
                let out = runner
                    .exec_shell(container_name, None, &create_cmd)
                    .await
                    .map_err(|e| {
                        PreflightFailure::SimulatorBootFailed(format!(
                            "`{create_cmd}` failed: {e}"
                        ))
                    })?;
                if out.exit_code != Some(0) {
                    return Err(PreflightFailure::SimulatorBootFailed(format!(
                        "`{create_cmd}` exited {:?}: {}",
                        out.exit_code,
                        out.combined_output.trim()
                    )));
                }
                let created_udid = out
                    .combined_output
                    .lines()
                    .map(str::trim)
                    .rfind(|l| !l.is_empty())
                    .unwrap_or("")
                    .to_string();
                if created_udid.is_empty() {
                    return Err(PreflightFailure::SimulatorBootFailed(format!(
                        "`{create_cmd}` returned an empty Simulator UDID"
                    )));
                }
                (created_udid, false, true)
            }
        };

        resolved.push((step.name, step.runtime, step.device_type, udid, step.paired, step.boot, already_booted, created));
    }

    // Only invoke `xcrun simctl pair` when `.tsf.toml` explicitly requested `paired = true`
    // on both a watchOS and iOS Simulator device; keep unpaired devices (`paired = false`) unpaired!
    let paired_watch = resolved
        .iter()
        .find(|(_, rt, _, _, paired, _, _, _)| *paired && rt.contains("watchOS"))
        .map(|(_, _, _, udid, _, _, _, _)| udid.clone());
    let paired_ios = resolved
        .iter()
        .find(|(_, rt, _, _, paired, _, _, _)| *paired && rt.contains("iOS"))
        .map(|(_, _, _, udid, _, _, _, _)| udid.clone());
    if let (Some(watch_udid), Some(ios_udid)) = (paired_watch, paired_ios) {
        let pair_cmd = format!(
            "xcrun simctl pair {} {} || true",
            shell_single_quote(&watch_udid),
            shell_single_quote(&ios_udid),
        );
        let _ = runner.exec_shell(container_name, None, &pair_cmd).await;
    }

    let mut out_devices = Vec::with_capacity(resolved.len());
    for (name, runtime, device_type, udid, paired, should_boot, already_booted, created) in resolved
    {
        if should_boot {
            if !already_booted {
                let boot_cmd = format!("xcrun simctl boot {}", shell_single_quote(&udid));
                let boot_out = runner
                    .exec_shell(container_name, None, &boot_cmd)
                    .await
                    .map_err(|e| {
                        PreflightFailure::SimulatorBootFailed(format!("`{boot_cmd}` failed: {e}"))
                    })?;
                if boot_out.exit_code != Some(0)
                    && !boot_out
                        .combined_output
                        .contains("Unable to boot device in current state: Booted")
                {
                    return Err(PreflightFailure::SimulatorBootFailed(format!(
                        "`{boot_cmd}` for '{name}' exited {:?}: {}",
                        boot_out.exit_code,
                        boot_out.combined_output.trim()
                    )));
                }
            }

            let bootstatus_cmd =
                format!("xcrun simctl bootstatus {} -b", shell_single_quote(&udid));
            let wait_res = tokio::time::timeout(
                boot_timeout,
                runner.exec_shell(container_name, None, &bootstatus_cmd),
            )
            .await;

            match wait_res {
                Ok(Ok(status_out)) if status_out.exit_code == Some(0) => {}
                Ok(Ok(status_out)) => {
                    return Err(PreflightFailure::SimulatorBootFailed(format!(
                        "`{bootstatus_cmd}` for '{name}' exited {:?}: {}",
                        status_out.exit_code,
                        status_out.combined_output.trim()
                    )));
                }
                Ok(Err(err)) => {
                    return Err(PreflightFailure::SimulatorBootFailed(format!(
                        "`{bootstatus_cmd}` for '{name}' failed: {err}"
                    )));
                }
                Err(_) => {
                    return Err(PreflightFailure::SimulatorBootFailed(format!(
                        "timed out after {boot_timeout:?} waiting for `{bootstatus_cmd}` ('{name}')"
                    )));
                }
            }
        }

        out_devices.push(ProvisionedSimulatorDevice {
            name,
            runtime,
            device_type,
            udid,
            paired,
            booted: should_boot || already_booted,
            created,
        });
    }

    Ok(out_devices)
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
