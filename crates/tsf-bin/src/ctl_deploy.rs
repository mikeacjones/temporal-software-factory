//! Zero-overlap fresh-inode `tsf ctl deploy` (`cargo build --release` → fresh temp inode →
//! `codesign` against `tsf.keychain-db` → `<tmp-bin> worker --verify-replay` against golden & live
//! `Running` histories → atomic `rename` → `launchctl kickstart -k` for `worker` and, when loaded,
//! `ingress`) and `tsf ctl drain` (`launchctl bootout`) (ADR-0008, Spec §1.2, §3.1).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::Args;
use thiserror::Error;
use tsf_adapters::keychain::{CODESIGN_IDENTIFIER, KEYCHAIN_FILENAME, default_state_dir};
use tsf_adapters::launchd::{INGRESS_AGENT_LABEL, WORKER_AGENT_LABEL};
use tsf_policy::config::HostConfig;

pub const CODESIGN_BIN: &str = "/usr/bin/codesign";
pub const LAUNCHCTL_BIN: &str = "/bin/launchctl";

#[derive(Debug, Error)]
pub enum DeployError {
    #[error("unable to resolve host state directory: {0}")]
    StateDir(String),

    #[error("failed to read or parse '{path}': {message}")]
    HostConfig { path: PathBuf, message: String },

    #[error("codesign_cert_sha1 is empty in host.toml; run `tsf auth bootstrap --init-keychain` first")]
    MissingCodesignCertSha1,

    #[error("build failed (exit {exit_code:?}): {stderr}")]
    BuildFailed {
        exit_code: Option<i32>,
        stderr: String,
    },

    #[error("codesign failed (exit {exit_code:?}): {stderr}")]
    CodesignFailed {
        exit_code: Option<i32>,
        stderr: String,
    },

    #[error("pre-cutover --verify-replay gate aborted deploy (exit {exit_code:?}): {stderr}")]
    ReplayGateFailed {
        exit_code: Option<i32>,
        stderr: String,
    },

    #[error("launchctl '{action}' failed for '{target}' (exit {exit_code:?}): {stderr}")]
    LaunchctlFailed {
        action: String,
        target: String,
        exit_code: Option<i32>,
        stderr: String,
    },

    #[error("filesystem or command I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Captured subprocess execution outcome for [`CommandRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub success: bool,
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/// Injectable subprocess execution seam so deploy/drain integration tests never touch
/// live user LaunchAgents or host binaries.
pub trait CommandRunner: Send + Sync {
    fn run(
        &self,
        program: &str,
        args: &[String],
        cwd: Option<&Path>,
    ) -> Result<CommandOutput, std::io::Error>;
}

/// Real host subprocess runner backed by `std::process::Command`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCommandRunner;

impl CommandRunner for SystemCommandRunner {
    fn run(
        &self,
        program: &str,
        args: &[String],
        cwd: Option<&Path>,
    ) -> Result<CommandOutput, std::io::Error> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        }
        let out = cmd.output()?;
        Ok(CommandOutput {
            success: out.status.success(),
            exit_code: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).to_string(),
            stderr: String::from_utf8_lossy(&out.stderr).to_string(),
        })
    }
}

/// CLI arguments for `tsf ctl deploy`.
#[derive(Debug, Args)]
pub struct DeployArgs {
    /// Workspace root containing `Cargo.toml` (defaults to current directory).
    #[arg(long)]
    pub workspace_root: Option<PathBuf>,

    /// Optional prebuilt binary to deploy instead of invoking `cargo build --release --bin tsf`.
    #[arg(long)]
    pub prebuilt_bin: Option<PathBuf>,

    /// Destination executable path to replace atomically on a fresh Mach-O inode
    /// (defaults to the currently running `tsf` binary path).
    #[arg(long)]
    pub target_bin: Option<PathBuf>,

    /// Host state directory containing `host.toml` and `tsf.keychain-db`
    /// (defaults to `~/Library/Application Support/tsf`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Directory of golden `WorkflowHistory` JSON fixtures verified before cutover.
    #[arg(long, default_value = "testdata/histories")]
    pub histories_dir: PathBuf,

    /// Temporal envconfig profile name (default: `factory`).
    #[arg(long, default_value = "factory")]
    pub profile: String,

    /// Explicit Temporal gRPC server address (overrides `--profile`).
    #[arg(long)]
    pub address: Option<String>,

    /// Explicit Temporal namespace (defaults to profile namespace or `factory`).
    #[arg(long)]
    pub namespace: Option<String>,

    /// Skip fetching live `Running` workflows during `--verify-replay` (golden fixtures only).
    #[arg(long)]
    pub skip_live_replay: bool,

    /// Skip `codesign` (only for non-macOS or isolated harnesses).
    #[arg(long)]
    pub skip_codesign: bool,
}

/// CLI arguments for `tsf ctl drain`.
#[derive(Debug, Args)]
pub struct DrainArgs {
    /// LaunchAgent label to bootout (defaults to `com.mikeacjones.tsf.worker`).
    #[arg(long, default_value = WORKER_AGENT_LABEL)]
    pub label: String,
}

/// Resolved options for [`execute_deploy`].
#[derive(Debug, Clone)]
pub struct DeployOptions {
    pub workspace_root: PathBuf,
    pub prebuilt_bin: Option<PathBuf>,
    pub target_bin: PathBuf,
    pub state_dir: PathBuf,
    pub histories_dir: PathBuf,
    pub profile: String,
    pub address: Option<String>,
    pub namespace: Option<String>,
    pub skip_live_replay: bool,
    pub skip_codesign: bool,
    pub uid: u32,
    pub worker_label: String,
    /// Optional ingress LaunchAgent label to kickstart when loaded on this host.
    /// When `None`, derived from `worker_label` via [`derive_ingress_label`].
    pub ingress_label: Option<String>,
}

/// LaunchAgent service target managed during `tsf ctl deploy` cutover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployServiceTarget {
    pub label: String,
    pub service_target: String,
    /// When `true`, kickstart + post-kickstart `launchctl print` health check must succeed.
    /// When `false` (e.g., `com.mikeacjones.tsf.ingress` on non-ingress hosts), an unloaded
    /// service is skipped cleanly with a log instead of failing deploy.
    pub required: bool,
}

/// Derive the companion ingress LaunchAgent label from `worker_label` using the
/// `com.mikeacjones.tsf.{worker,ingress}` naming convention.
pub fn derive_ingress_label(worker_label: &str) -> String {
    if let Some(prefix) = worker_label.strip_suffix(".worker") {
        format!("{prefix}.ingress")
    } else {
        INGRESS_AGENT_LABEL.to_string()
    }
}

/// Build the ordered list of LaunchAgent services restarted by `tsf ctl deploy`:
/// 1. `worker` (required — always kickstarted and verified).
/// 2. `ingress` (optional — kickstarted and verified whenever loaded on this host).
pub fn deploy_service_targets(
    uid: u32,
    worker_label: &str,
    ingress_label: Option<&str>,
) -> Vec<DeployServiceTarget> {
    let resolved_ingress = ingress_label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_ingress_label(worker_label));

    let mut targets = vec![DeployServiceTarget {
        label: worker_label.to_string(),
        service_target: format!("gui/{uid}/{worker_label}"),
        required: true,
    }];
    if resolved_ingress != worker_label {
        targets.push(DeployServiceTarget {
            label: resolved_ingress.clone(),
            service_target: format!("gui/{uid}/{resolved_ingress}"),
            required: false,
        });
    }
    targets
}

/// Resolved options for [`execute_drain`].
#[derive(Debug, Clone)]
pub struct DrainOptions {
    pub uid: u32,
    pub worker_label: String,
}

/// Summary returned after a successful `tsf ctl deploy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployReport {
    pub temp_bin: PathBuf,
    pub target_bin: PathBuf,
    pub codesigned: bool,
    pub replay_stdout: String,
    pub kickstarted: bool,
    pub service_target: String,
    pub ingress_kickstarted: bool,
    pub ingress_service_target: Option<String>,
    pub kickstarted_services: Vec<String>,
}

/// Summary returned after a successful `tsf ctl drain`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainReport {
    pub service_target: String,
}

/// Return current effective Unix UID for `launchctl gui/<uid>/<label>`.
pub fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` is a thread-safe POSIX syscall with no memory invariants.
        unsafe { libc::geteuid() }
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Execute `tsf ctl deploy` from CLI arguments using [`SystemCommandRunner`].
pub fn run_ctl_deploy(args: DeployArgs) -> Result<DeployReport, DeployError> {
    let workspace_root = match args.workspace_root {
        Some(dir) => dir,
        None => std::env::current_dir()?,
    };
    let target_bin = match args.target_bin {
        Some(p) => p,
        None => std::env::current_exe()?,
    };
    let state_dir = match args.state_dir {
        Some(dir) => dir,
        None => default_state_dir().map_err(|e| DeployError::StateDir(e.to_string()))?,
    };
    let opts = DeployOptions {
        workspace_root,
        prebuilt_bin: args.prebuilt_bin,
        target_bin,
        state_dir,
        histories_dir: args.histories_dir,
        profile: args.profile,
        address: args.address,
        namespace: args.namespace,
        skip_live_replay: args.skip_live_replay,
        skip_codesign: args.skip_codesign,
        uid: current_uid(),
        worker_label: WORKER_AGENT_LABEL.to_string(),
        ingress_label: Some(INGRESS_AGENT_LABEL.to_string()),
    };
    execute_deploy(&opts, &SystemCommandRunner)
}

/// Execute `tsf ctl drain` from CLI arguments using [`SystemCommandRunner`].
pub fn run_ctl_drain(args: DrainArgs) -> Result<DrainReport, DeployError> {
    let opts = DrainOptions {
        uid: current_uid(),
        worker_label: args.label,
    };
    execute_drain(&opts, &SystemCommandRunner)
}

/// Execute the full zero-overlap fresh-inode deploy sequence using `runner`:
/// 1. Compile release binary (or use `prebuilt_bin`) onto fresh `<bin-dir>/.tsf.tmp.<pid>`.
/// 2. `codesign -f --keychain <tsf.keychain-db> -s <CERT_SHA1> -i com.mikeacjones.tsf <tmp-bin>`.
/// 3. Execute `<tmp-bin> worker --verify-replay` against golden + live `Running` workflows.
/// 4. Atomically `std::fs::rename(&tmp_bin, &target_bin)`.
/// 5. Trigger `launchctl kickstart -k gui/<uid>/<worker_label>` and verify worker health.
/// 6. If the companion ingress LaunchAgent (`gui/<uid>/<ingress_label>`) is loaded, kickstart
///    and verify it too; skip with a log on non-ingress hosts without failing deploy.
pub fn execute_deploy(
    opts: &DeployOptions,
    runner: &dyn CommandRunner,
) -> Result<DeployReport, DeployError> {
    // 1. Resolve codesign SHA-1 from host.toml up front (fail fast before building).
    let cert_sha1 = if !opts.skip_codesign {
        let host_toml = opts.state_dir.join("host.toml");
        let raw = fs::read_to_string(&host_toml).map_err(|e| DeployError::HostConfig {
            path: host_toml.clone(),
            message: e.to_string(),
        })?;
        let host_cfg = HostConfig::from_toml_str(&raw).map_err(|e| DeployError::HostConfig {
            path: host_toml.clone(),
            message: e.to_string(),
        })?;
        let sha1 = host_cfg.signing.codesign_cert_sha1.trim().to_string();
        if sha1.is_empty() {
            return Err(DeployError::MissingCodesignCertSha1);
        }
        Some(sha1)
    } else {
        None
    };

    // 2. Build release binary if no prebuilt binary was provided.
    let source_bin = match &opts.prebuilt_bin {
        Some(p) => p.clone(),
        None => {
            let build_args = vec![
                "build".to_string(),
                "--release".to_string(),
                "--bin".to_string(),
                "tsf".to_string(),
            ];
            let out = runner.run("cargo", &build_args, Some(&opts.workspace_root))?;
            if !out.success {
                return Err(DeployError::BuildFailed {
                    exit_code: out.exit_code,
                    stderr: out.stderr,
                });
            }
            opts.workspace_root.join("target/release/tsf")
        }
    };

    // 3. Copy onto a fresh temporary Mach-O inode in the target binary's directory.
    let bin_dir = opts.target_bin.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("target binary '{}' has no parent dir", opts.target_bin.display()),
        )
    })?;
    fs::create_dir_all(bin_dir)?;
    let temp_bin = bin_dir.join(format!(".tsf.tmp.{}", std::process::id()));
    if temp_bin.exists() {
        let _ = fs::remove_file(&temp_bin);
    }
    fs::copy(&source_bin, &temp_bin)?;
    fs::set_permissions(&temp_bin, fs::Permissions::from_mode(0o755))?;

    // Helper closure to remove temp_bin on any error before atomic rename.
    let cleanup_tmp = |path: &Path| {
        let _ = fs::remove_file(path);
    };

    // 4. Codesign fresh temp inode against dedicated factory Keychain.
    let mut codesigned = false;
    if let Some(sha1) = &cert_sha1 {
        let keychain_path = opts.state_dir.join(KEYCHAIN_FILENAME);
        let sign_args = vec![
            "-f".to_string(),
            "--keychain".to_string(),
            keychain_path.display().to_string(),
            "-s".to_string(),
            sha1.clone(),
            "-i".to_string(),
            CODESIGN_IDENTIFIER.to_string(),
            temp_bin.display().to_string(),
        ];
        let out = runner.run(CODESIGN_BIN, &sign_args, None).inspect_err(|_| {
            cleanup_tmp(&temp_bin);
        })?;
        if !out.success {
            cleanup_tmp(&temp_bin);
            return Err(DeployError::CodesignFailed {
                exit_code: out.exit_code,
                stderr: out.stderr,
            });
        }
        codesigned = true;
    }

    // 5. Run `<tmp-bin> worker --verify-replay` against golden AND live `Running` histories.
    let mut replay_args = vec![
        "worker".to_string(),
        "--verify-replay".to_string(),
        "--histories-dir".to_string(),
        opts.histories_dir.display().to_string(),
    ];
    if !opts.skip_live_replay {
        replay_args.push("--live".to_string());
        if let Some(addr) = &opts.address {
            replay_args.push("--address".to_string());
            replay_args.push(addr.clone());
        } else {
            replay_args.push("--profile".to_string());
            replay_args.push(opts.profile.clone());
        }
        if let Some(ns) = &opts.namespace {
            replay_args.push("--namespace".to_string());
            replay_args.push(ns.clone());
        }
    }

    let temp_bin_str = temp_bin.display().to_string();
    let replay_out = runner.run(&temp_bin_str, &replay_args, None).inspect_err(|_| {
        cleanup_tmp(&temp_bin);
    })?;
    if !replay_out.success {
        cleanup_tmp(&temp_bin);
        let detail = if replay_out.stderr.trim().is_empty() {
            replay_out.stdout
        } else {
            replay_out.stderr
        };
        return Err(DeployError::ReplayGateFailed {
            exit_code: replay_out.exit_code,
            stderr: detail,
        });
    }

    // 6. Atomically swap the freshly signed & replay-verified Mach-O inode into place.
    fs::rename(&temp_bin, &opts.target_bin).inspect_err(|_| {
        cleanup_tmp(&temp_bin);
    })?;

    // 7. Trigger LaunchAgent cutover for `worker` (required) and `ingress` (when loaded).
    let services = deploy_service_targets(
        opts.uid,
        &opts.worker_label,
        opts.ingress_label.as_deref(),
    );
    let mut service_target = format!("gui/{}/{}", opts.uid, opts.worker_label);
    let mut ingress_kickstarted = false;
    let mut ingress_service_target = None;
    let mut kickstarted_services = Vec::new();

    for svc in services {
        if !svc.required {
            // Probe whether optional companion LaunchAgent (e.g. `com.mikeacjones.tsf.ingress`)
            // is loaded on this host before kickstarting. Non-ingress hosts skip cleanly.
            let probe_args = vec!["print".to_string(), svc.service_target.clone()];
            let probe_out = runner.run(LAUNCHCTL_BIN, &probe_args, None)?;
            if !probe_out.success {
                tracing::info!(
                    service = %svc.service_target,
                    exit_code = ?probe_out.exit_code,
                    "companion LaunchAgent not loaded; skipping kickstart (non-ingress host)"
                );
                continue;
            }
        }

        let kickstart_args = vec![
            "kickstart".to_string(),
            "-k".to_string(),
            svc.service_target.clone(),
        ];
        let kick_out = runner.run(LAUNCHCTL_BIN, &kickstart_args, None)?;
        if !kick_out.success {
            return Err(DeployError::LaunchctlFailed {
                action: "kickstart -k".into(),
                target: svc.service_target,
                exit_code: kick_out.exit_code,
                stderr: kick_out.stderr,
            });
        }

        let health_args = vec!["print".to_string(), svc.service_target.clone()];
        let health_out = runner.run(LAUNCHCTL_BIN, &health_args, None)?;
        if !health_out.success {
            return Err(DeployError::LaunchctlFailed {
                action: "print (post-kickstart health check)".into(),
                target: svc.service_target,
                exit_code: health_out.exit_code,
                stderr: health_out.stderr,
            });
        }

        if svc.required {
            service_target = svc.service_target.clone();
        } else {
            ingress_kickstarted = true;
            ingress_service_target = Some(svc.service_target.clone());
        }
        kickstarted_services.push(svc.service_target);
    }

    Ok(DeployReport {
        temp_bin,
        target_bin: opts.target_bin.clone(),
        codesigned,
        replay_stdout: replay_out.stdout,
        kickstarted: true,
        service_target,
        ingress_kickstarted,
        ingress_service_target,
        kickstarted_services,
    })
}

/// Cleanly quiesce `tsf worker` via `launchctl bootout gui/<uid>/com.mikeacjones.tsf.worker`
/// for Temporal SQLite maintenance or machine migration (ADR-0008).
pub fn execute_drain(
    opts: &DrainOptions,
    runner: &dyn CommandRunner,
) -> Result<DrainReport, DeployError> {
    let service_target = format!("gui/{}/{}", opts.uid, opts.worker_label);
    let args = vec!["bootout".to_string(), service_target.clone()];
    let out = runner.run(LAUNCHCTL_BIN, &args, None)?;
    if !out.success {
        return Err(DeployError::LaunchctlFailed {
            action: "bootout".into(),
            target: service_target,
            exit_code: out.exit_code,
            stderr: out.stderr,
        });
    }
    Ok(DrainReport { service_target })
}
