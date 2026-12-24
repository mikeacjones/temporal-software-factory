//! Deterministic macOS `launchd` LaunchAgent plist generation and installation
//! for `com.mikeacjones.tsf.{temporal,worker,ingress}` (ADR-0002, ADR-0008, Spec §1.2).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use thiserror::Error;

pub const TEMPORAL_AGENT_LABEL: &str = "com.mikeacjones.tsf.temporal";
pub const WORKER_AGENT_LABEL: &str = "com.mikeacjones.tsf.worker";
pub const INGRESS_AGENT_LABEL: &str = "com.mikeacjones.tsf.ingress";

pub const DEFAULT_TEMPORAL_BIN: &str = "/opt/homebrew/bin/temporal";
pub const TEMPORAL_BIND_IP: &str = "127.0.0.1";
pub const TEMPORAL_GRPC_PORT: u16 = 7333;
pub const TEMPORAL_UI_PORT: u16 = 8333;
pub const TEMPORAL_METRICS_PORT: u16 = 9333;
pub const TEMPORAL_NAMESPACE: &str = "factory";

pub const TEMPORAL_EXIT_TIMEOUT_SECS: u64 = 30;
pub const INGRESS_EXIT_TIMEOUT_SECS: u64 = 15;
pub const WORKER_EXIT_TIMEOUT_SECS: u64 = 2700;

#[derive(Debug, Error)]
pub enum LaunchdError {
    #[error("unable to determine HOME directory for ~/Library/LaunchAgents")]
    HomeDirUnavailable,

    #[error("launchd filesystem error for '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Host paths and binary locations used to render all three factory LaunchAgents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchAgentConfig {
    pub tsf_bin: PathBuf,
    pub temporal_bin: PathBuf,
    pub state_dir: PathBuf,
    pub logs_dir: PathBuf,
    /// When `true`, passes `--state-dir <state_dir>` to `tsf worker` and `tsf ingress`.
    pub include_state_dir_arg: bool,
    /// Explicit Temporal CLI config file propagated into `TEMPORAL_CONFIG_FILE` for `tsf worker`
    /// and `tsf ingress` LaunchAgents (defaults to `~/.config/temporalio/temporal.toml`).
    pub temporal_config_file: Option<PathBuf>,
    /// Temporal envconfig profile passed via `--profile <temporal_profile>` to `tsf worker`
    /// and `tsf ingress` LaunchAgents when non-empty.
    pub temporal_profile: Option<String>,
}

impl LaunchAgentConfig {
    pub fn default_logs_dir() -> Result<PathBuf, LaunchdError> {
        let home = std::env::var_os("HOME").ok_or(LaunchdError::HomeDirUnavailable)?;
        Ok(PathBuf::from(home).join("Library/Logs/tsf"))
    }
}

/// Resolve the default macOS user LaunchAgents directory (`~/Library/LaunchAgents`).
pub fn default_launch_agents_dir() -> Result<PathBuf, LaunchdError> {
    let home = std::env::var_os("HOME").ok_or(LaunchdError::HomeDirUnavailable)?;
    Ok(PathBuf::from(home).join("Library/LaunchAgents"))
}

/// Canonical specification for a single macOS user LaunchAgent `.plist`.
///
/// Intentionally omits `EnableTransactions` across all agents so macOS `launchd`
/// never sends immediate `SIGKILL` to non-XPC Rust/Go CLI daemons (ADR-0008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchAgentSpec {
    pub label: String,
    pub program_arguments: Vec<String>,
    pub process_type: String,
    pub exit_timeout_secs: u64,
    pub keep_alive: bool,
    pub run_at_load: bool,
    pub abandon_process_group: Option<bool>,
    pub standard_out_path: PathBuf,
    pub standard_error_path: PathBuf,
    pub environment_variables: BTreeMap<String, String>,
}

fn default_daemon_env(temporal_config_file: Option<&Path>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    let mut path_parts = Vec::new();
    if let Some(home) = std::env::var_os("HOME") {
        let home_path = PathBuf::from(home);
        path_parts.push(home_path.join(".local/bin").display().to_string());
        path_parts.push(home_path.join(".orbstack/bin").display().to_string());
    }
    // P2 #8: Honor single unified precedence (`explicit_override` > `TEMPORAL_CONFIG_FILE` >
    // `$HOME/.config/temporalio/temporal.toml`) via `resolve_temporal_config_file_path`.
    if let Some(resolved_cfg) =
        crate::host_checks::resolve_temporal_config_file_path(temporal_config_file)
    {
        env.insert(
            "TEMPORAL_CONFIG_FILE".to_string(),
            resolved_cfg.display().to_string(),
        );
    }
    path_parts.extend([
        "/opt/homebrew/bin".to_string(),
        "/usr/local/bin".to_string(),
        "/usr/bin".to_string(),
        "/bin".to_string(),
    ]);
    env.insert("PATH".to_string(), path_parts.join(":"));
    env
}

impl LaunchAgentSpec {
    /// Local `temporal server start-dev` LaunchAgent with SQLite WAL/`FULL`/`fullfsync`
    /// durability and isolated `127.0.0.1:7333` / `:8333` / `:9333` ports (ADR-0002).
    pub fn temporal(cfg: &LaunchAgentConfig) -> Self {
        let db_path = cfg.state_dir.join("temporal.db");
        let args = vec![
            cfg.temporal_bin.display().to_string(),
            "server".to_string(),
            "start-dev".to_string(),
            "--ip".to_string(),
            TEMPORAL_BIND_IP.to_string(),
            "--port".to_string(),
            TEMPORAL_GRPC_PORT.to_string(),
            "--ui-port".to_string(),
            TEMPORAL_UI_PORT.to_string(),
            "--metrics-port".to_string(),
            TEMPORAL_METRICS_PORT.to_string(),
            "--namespace".to_string(),
            TEMPORAL_NAMESPACE.to_string(),
            "--db-filename".to_string(),
            db_path.display().to_string(),
            "--sqlite-pragma".to_string(),
            "journal_mode=WAL".to_string(),
            "--sqlite-pragma".to_string(),
            "synchronous=FULL".to_string(),
            "--sqlite-pragma".to_string(),
            "fullfsync=ON".to_string(),
            "--sqlite-pragma".to_string(),
            "busy_timeout=5000".to_string(),
        ];

        Self {
            label: TEMPORAL_AGENT_LABEL.to_string(),
            program_arguments: args,
            process_type: "Standard".to_string(),
            exit_timeout_secs: TEMPORAL_EXIT_TIMEOUT_SECS,
            keep_alive: true,
            run_at_load: true,
            abandon_process_group: None,
            standard_out_path: cfg.logs_dir.join("temporal.out.log"),
            standard_error_path: cfg.logs_dir.join("temporal.err.log"),
            environment_variables: BTreeMap::new(),
        }
    }

    /// Single-process `LocalSet` multi-worker `tsf worker` LaunchAgent (`ProcessType=Interactive`,
    /// `ExitTimeOut=2700`, `AbandonProcessGroup=false`, `EnableTransactions` omitted) (ADR-0008).
    pub fn worker(cfg: &LaunchAgentConfig) -> Self {
        let mut args = vec![cfg.tsf_bin.display().to_string(), "worker".to_string()];
        if cfg.include_state_dir_arg {
            args.push("--state-dir".to_string());
            args.push(cfg.state_dir.display().to_string());
        }
        if let Some(profile) = cfg
            .temporal_profile
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            args.push("--profile".to_string());
            args.push(profile.to_string());
        }

        Self {
            label: WORKER_AGENT_LABEL.to_string(),
            program_arguments: args,
            process_type: "Interactive".to_string(),
            exit_timeout_secs: WORKER_EXIT_TIMEOUT_SECS,
            keep_alive: true,
            run_at_load: true,
            abandon_process_group: Some(false),
            standard_out_path: cfg.logs_dir.join("worker.out.log"),
            standard_error_path: cfg.logs_dir.join("worker.err.log"),
            environment_variables: default_daemon_env(cfg.temporal_config_file.as_deref()),
        }
    }

    /// Always-up dual-listener `tsf ingress` LaunchAgent (`ProcessType=Standard`,
    /// `ExitTimeOut=15`, reusable seam for ticket #27) (Spec §1.2).
    pub fn ingress(cfg: &LaunchAgentConfig) -> Self {
        let mut args = vec![cfg.tsf_bin.display().to_string(), "ingress".to_string()];
        if cfg.include_state_dir_arg {
            args.push("--state-dir".to_string());
            args.push(cfg.state_dir.display().to_string());
        }
        if let Some(profile) = cfg
            .temporal_profile
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            args.push("--profile".to_string());
            args.push(profile.to_string());
        }

        Self {
            label: INGRESS_AGENT_LABEL.to_string(),
            program_arguments: args,
            process_type: "Standard".to_string(),
            exit_timeout_secs: INGRESS_EXIT_TIMEOUT_SECS,
            keep_alive: true,
            run_at_load: true,
            abandon_process_group: None,
            standard_out_path: cfg.logs_dir.join("ingress.out.log"),
            standard_error_path: cfg.logs_dir.join("ingress.err.log"),
            environment_variables: default_daemon_env(cfg.temporal_config_file.as_deref()),
        }
    }

    /// Plist filename `<label>.plist`.
    pub fn plist_filename(&self) -> String {
        format!("{}.plist", self.label)
    }
}

/// Return all three canonical factory LaunchAgent specifications in startup order.
pub fn all_factory_launch_agents(cfg: &LaunchAgentConfig) -> Vec<LaunchAgentSpec> {
    vec![
        LaunchAgentSpec::temporal(cfg),
        LaunchAgentSpec::worker(cfg),
        LaunchAgentSpec::ingress(cfg),
    ]
}

/// Render a [`LaunchAgentSpec`] into deterministic Apple Property List XML (`plist` 1.0).
pub fn render_plist_xml(spec: &LaunchAgentSpec) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(
        "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
    );
    out.push_str("<plist version=\"1.0\">\n");
    out.push_str("<dict>\n");

    push_string(&mut out, "Label", &spec.label);

    out.push_str("    <key>ProgramArguments</key>\n");
    out.push_str("    <array>\n");
    for arg in &spec.program_arguments {
        out.push_str("        <string>");
        out.push_str(&xml_escape(arg));
        out.push_str("</string>\n");
    }
    out.push_str("    </array>\n");

    push_string(&mut out, "ProcessType", &spec.process_type);
    push_integer(&mut out, "ExitTimeOut", spec.exit_timeout_secs);
    push_bool(&mut out, "KeepAlive", spec.keep_alive);
    push_bool(&mut out, "RunAtLoad", spec.run_at_load);

    if let Some(abandon) = spec.abandon_process_group {
        push_bool(&mut out, "AbandonProcessGroup", abandon);
    }

    if !spec.environment_variables.is_empty() {
        out.push_str("    <key>EnvironmentVariables</key>\n");
        out.push_str("    <dict>\n");
        for (k, v) in &spec.environment_variables {
            out.push_str("        <key>");
            out.push_str(&xml_escape(k));
            out.push_str("</key>\n");
            out.push_str("        <string>");
            out.push_str(&xml_escape(v));
            out.push_str("</string>\n");
        }
        out.push_str("    </dict>\n");
    }

    push_string(
        &mut out,
        "StandardOutPath",
        &spec.standard_out_path.display().to_string(),
    );
    push_string(
        &mut out,
        "StandardErrorPath",
        &spec.standard_error_path.display().to_string(),
    );

    out.push_str("</dict>\n");
    out.push_str("</plist>\n");
    out
}

/// Atomically install `.plist` files for `specs` into `target_dir` (`0644`),
/// ensuring log directories exist without touching live `launchd` state.
pub fn install_launch_agents(
    target_dir: &Path,
    specs: &[LaunchAgentSpec],
) -> Result<Vec<PathBuf>, LaunchdError> {
    fs::create_dir_all(target_dir).map_err(|source| LaunchdError::Io {
        path: target_dir.to_path_buf(),
        source,
    })?;

    let mut installed = Vec::with_capacity(specs.len());
    for spec in specs {
        if let Some(log_dir) = spec.standard_out_path.parent() {
            fs::create_dir_all(log_dir).map_err(|source| LaunchdError::Io {
                path: log_dir.to_path_buf(),
                source,
            })?;
        }
        let xml = render_plist_xml(spec);
        let dest = target_dir.join(spec.plist_filename());
        let tmp = target_dir.join(format!(
            ".{}.tmp.{}",
            spec.plist_filename(),
            std::process::id()
        ));

        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .open(&tmp)
            .map_err(|source| LaunchdError::Io {
                path: tmp.clone(),
                source,
            })?;
        file.write_all(xml.as_bytes())
            .map_err(|source| LaunchdError::Io {
                path: tmp.clone(),
                source,
            })?;
        file.sync_all().map_err(|source| LaunchdError::Io {
            path: tmp.clone(),
            source,
        })?;
        drop(file);

        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644)).map_err(|source| {
            LaunchdError::Io {
                path: tmp.clone(),
                source,
            }
        })?;
        fs::rename(&tmp, &dest).map_err(|source| LaunchdError::Io {
            path: dest.clone(),
            source,
        })?;
        installed.push(dest);
    }

    Ok(installed)
}

fn push_string(out: &mut String, key: &str, value: &str) {
    out.push_str("    <key>");
    out.push_str(&xml_escape(key));
    out.push_str("</key>\n    <string>");
    out.push_str(&xml_escape(value));
    out.push_str("</string>\n");
}

fn push_integer(out: &mut String, key: &str, value: u64) {
    out.push_str("    <key>");
    out.push_str(&xml_escape(key));
    out.push_str("</key>\n    <integer>");
    out.push_str(&value.to_string());
    out.push_str("</integer>\n");
}

fn push_bool(out: &mut String, key: &str, value: bool) {
    out.push_str("    <key>");
    out.push_str(&xml_escape(key));
    out.push_str("</key>\n    ");
    out.push_str(if value { "<true/>\n" } else { "<false/>\n" });
}

fn xml_escape(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            other => escaped.push(other),
        }
    }
    escaped
}
