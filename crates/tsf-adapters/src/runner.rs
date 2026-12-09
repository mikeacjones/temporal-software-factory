//! OrbStack Linux `DockerRunner`, `DOCKER-USER` LAN/host-loopback egress guard,
//! concurrency-safe named package caches, zstd `check.log.zst` archive writer,
//! and ephemeral `active-runs/<ulid>/` scratch lifecycle (Spec §1.4, §2.1, ADR-0005, ADR-0008).

use std::collections::BTreeSet;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::AsyncWriteExt as _;
use tokio::process::Command as TokioCommand;
use tsf_policy::config::{RunnerCache, RunnerPool};
use tsf_policy::id::RunId;

/// Default OrbStack Linux Runner container image (built from `docker/tsf-linux-runner.Dockerfile`).
pub const DEFAULT_LINUX_RUNNER_IMAGE: &str = "tsf-linux-runner:spike";

/// Environment variable overriding the default Linux Runner container image.
pub const LINUX_RUNNER_IMAGE_ENV: &str = "TSF_LINUX_RUNNER_IMAGE";

/// Sentinel iptables/ip6tables comment verifying OrbStack `DOCKER-USER` egress rules survived VM restarts.
pub const EGRESS_GUARD_COMMENT: &str = "tsf-egress-guard";

/// Container label marking disposable factory-managed containers for `ReconcileOrphanResources`.
pub const TSF_MANAGED_LABEL: &str = "tsf.managed=true";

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
    #[error("unsupported pool '{0:?}' for DockerRunner (expected linux-standard or linux-heavy)")]
    UnsupportedPool(RunnerPool),

    #[error("docker command failed (`docker {args}`): {stderr}")]
    DockerCommandFailed { args: String, stderr: String },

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
            docker_bin: PathBuf::from("docker"),
            image,
        }
    }
}

/// Specification for launching one disposable OrbStack Linux Runner container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerContainerSpec {
    pub run_id: RunId,
    pub workitem_id: Option<String>,
    pub pool: RunnerPool,
    pub image: String,
    pub caches: Vec<RunnerCache>,
    pub env: Vec<(String, String)>,
}

/// Result of verifying the OrbStack `DOCKER-USER` `tsf-egress-guard` sentinel rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EgressGuardStatus {
    Verified,
    Missing { missing_rules: Vec<String> },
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
/// Enforces ULID naming/labels, hard cgroup v2 memory/swap/CPU/PIDs caps, `--tmpfs /tmp:rw,size=2g`,
/// and strictly concurrency-safe named package caches (ADR-0005, ADR-0008).
pub fn build_docker_run_args(spec: &DockerContainerSpec) -> Result<Vec<String>, RunnerError> {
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
        "/tmp:rw,size=2g".to_string(),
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

/// OrbStack / Docker disposable Linux Runner adapter (ADR-0005).
#[derive(Debug, Clone)]
pub struct DockerRunner {
    config: DockerRunnerConfig,
}

impl DockerRunner {
    pub fn new(config: DockerRunnerConfig) -> Self {
        Self { config }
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
    pub async fn start_container(&self, spec: &DockerContainerSpec) -> Result<String, RunnerError> {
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
        let mut child = TokioCommand::new(&self.config.docker_bin)
            .args([
                "exec",
                "-i",
                "-u",
                "root",
                container_name,
                "sh",
                "-ec",
                "mkdir -p /workspace && tar -xf - -C /workspace && if id -u runner >/dev/null 2>&1; then chown -R runner:runner /workspace; fi",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(tar_bytes).await?;
            stdin.shutdown().await?;
        }

        let output = child.wait_with_output().await?;
        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: format!("exec -i {container_name} tar -xf - -C /workspace"),
                stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    /// Stream raw file bytes into `guest_path` over `docker exec -i -u root` (NEVER `docker cp`
    /// into `--tmpfs /tmp`), setting exact file mode and optional `owner:group`.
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
        let script = format!(
            "mkdir -p \"$(dirname {quoted_path})\" && cat > {quoted_path} && chmod {mode} {quoted_path}{owner_cmd}"
        );

        let mut child = TokioCommand::new(&self.config.docker_bin)
            .args(["exec", "-i", "-u", "root", container_name, "sh", "-ec", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(bytes).await?;
            stdin.shutdown().await?;
        }

        let output = child.wait_with_output().await?;
        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: format!("exec -i {container_name} stream_file {guest_path}"),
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

        let mut child = TokioCommand::new(&self.config.docker_bin)
            .args(["exec", "-i", "-u", "root", container_name, "sh", "-ec", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(tar_bytes).await?;
            stdin.shutdown().await?;
        }

        let output = child.wait_with_output().await?;
        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: format!("exec -i {container_name} tar -xf - -C {target_dir}"),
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
        let output = TokioCommand::new(&self.config.docker_bin)
            .args(["exec", container_name, "sh", "-ec", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await?;

        if !output.status.success() {
            return Err(RunnerError::DockerCommandFailed {
                args: format!("exec {container_name} read {guest_path}"),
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
