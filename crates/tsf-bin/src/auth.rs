//! `tsf auth bootstrap` implementation (spec §1.4, §3.1, §3.2).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Args, Subcommand};
use serde::Serialize;
use thiserror::Error;
use tsf_adapters::app_store_connect::{
    ASC_JWT_DEFAULT_TTL_SECS, AppStoreConnectClient, StoredAscKey, asc_keychain_account,
    mint_asc_jwt,
};
use tsf_adapters::host_checks::{HostConfigFlockGuard, resolve_temporal_config_file_path};
use tsf_adapters::keychain::{
    FactoryKeychain, KeychainError, default_state_dir, random_hex,
};
use tsf_adapters::launchd::{
    DEFAULT_TEMPORAL_BIN, LaunchAgentConfig, LaunchdError, all_factory_launch_agents,
    default_launch_agents_dir, install_launch_agents,
};
use tsf_adapters::ledger::{LedgerError, RunsLedger};
use tsf_adapters::signing::{SshCommitSigner, SigningError, generate_ed25519_signing_key};
use tsf_policy::config::{
    CapacityHostConfig, ConfigError, GitHubAppConfig, GitHubHostConfig, HostConfig,
    IngressHostConfig, ObservabilityHostConfig, ProjectsConfig, SigningHostConfig,
    TemporalHostConfig,
};
use temporalio_client::NamespacedClient as _;
use zeroize::Zeroizing;

use crate::temporal::{TemporalConnectError, connect_temporal_client_with_config_path};
use crate::worker::{
    FACTORY_NAMESPACE_RETENTION, WorkerSupervisorError, reconcile_namespace_retention,
    register_tsf_search_attributes,
};

pub const DEFAULT_SSH_SIGNING_ACCOUNT: &str = "github-ssh-signing-ed25519";
pub const DEFAULT_CLAUDE_TOKEN_ACCOUNT: &str = "claude-code-oauth-token";
pub const DEFAULT_UI_SECRET_ACCOUNT: &str = "tsf-ui-operator-secret";
pub const DEFAULT_AGY_BIN: &str = "agy";
pub const DEFAULT_CODEX_BIN: &str = "codex";

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("specify at least one action: --init-keychain, --init-ledger, --import-github-app, --import-claude-token, --capture-agy, --login-codex, --import-asc-key, --write-temporal-profile, --install-launch-agents, or --reconcile-temporal")]
    NoActionSpecified,

    #[error("missing required argument: {0}")]
    MissingArgument(String),

    #[error("keychain error: {0}")]
    Keychain(#[from] KeychainError),

    #[error("runs-ledger.db error: {0}")]
    Ledger(#[from] LedgerError),

    #[error("launchd error: {0}")]
    Launchd(#[from] LaunchdError),

    #[error("temporal connect error: {0}")]
    TemporalConnect(#[from] TemporalConnectError),

    #[error("temporal reconciliation error: {0}")]
    TemporalReconcile(#[from] WorkerSupervisorError),

    #[error("SSH signing key error: {0}")]
    Signing(#[from] SigningError),

    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),

    #[error("TOML serialization/parsing error: {0}")]
    Toml(String),

    #[error("agy usage probe failed: {0}")]
    AgyProbeFailed(String),

    #[error("codex auth bootstrap failed: {0}")]
    CodexAuthFailed(String),

    #[error("App Store Connect key bootstrap failed: {0}")]
    AscKeyBootstrapFailed(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Subcommand)]
pub enum AuthCommands {
    /// Provision isolated `tsf.keychain-db`, local codesign identity, SSH signing key,
    /// GitHub App credentials, subscription CLI tokens, and Temporal profile.
    Bootstrap(AuthBootstrapArgs),
}

#[derive(Debug, Args)]
pub struct AuthBootstrapArgs {
    /// Override host state directory (defaults to `~/Library/Application Support/tsf`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Override `tsf` binary path stamped into Keychain `-T` ACLs and codesigned.
    #[arg(long)]
    pub bin_path: Option<PathBuf>,

    /// Idempotently initialize `tsf.keychain-db`, `tsf-local-codesign`, SSH signing key, and `host.toml`.
    #[arg(long)]
    pub init_keychain: bool,

    /// Idempotently initialize `runs-ledger.db` (WAL + schema + FTS5) inside `--state-dir`.
    #[arg(long)]
    pub init_ledger: bool,

    /// Skip codesigning `--bin-path` (useful in isolated test harnesses).
    #[arg(long)]
    pub skip_codesign: bool,

    /// Import a per-owner GitHub App private key (.pem) and webhook secret into `tsf.keychain-db`.
    #[arg(long)]
    pub import_github_app: bool,

    /// GitHub account/org owner key for `[github.apps.<owner>]`.
    #[arg(long, default_value = "mikeacjones")]
    pub owner: String,

    /// GitHub App URL slug.
    #[arg(long, default_value = "tsf-factory")]
    pub app_slug: String,

    /// Numeric GitHub App ID.
    #[arg(long)]
    pub app_id: Option<u64>,

    /// Numeric GitHub App Installation ID.
    #[arg(long)]
    pub installation_id: Option<u64>,

    /// Path to downloaded GitHub App `.pem` private key file.
    #[arg(long)]
    pub pem_file: Option<PathBuf>,

    /// Securely overwrite with zeros and delete `--pem-file` after Keychain import.
    #[arg(long)]
    pub delete_pem: bool,

    /// GitHub App webhook HMAC secret (prefer `--webhook-secret-stdin` or `TSF_WEBHOOK_SECRET` env).
    #[arg(long)]
    pub webhook_secret: Option<String>,

    /// Read GitHub App webhook secret from stdin.
    #[arg(long)]
    pub webhook_secret_stdin: bool,

    /// Import `CLAUDE_CODE_OAUTH_TOKEN` into `tsf.keychain-db` (`claude-code-oauth-token`).
    #[arg(long)]
    pub import_claude_token: bool,

    /// Claude OAuth token value (prefer `--claude-token-stdin` or `TSF_CLAUDE_TOKEN` env).
    #[arg(long)]
    pub claude_token: Option<String>,

    /// Read `CLAUDE_CODE_OAUTH_TOKEN` from stdin.
    #[arg(long)]
    pub claude_token_stdin: bool,

    /// Capture factory-isolated `agy` OAuth credentials into `<state-dir>/auth/agy-runner/` (`0600`)
    /// and probe `agy usage --json` with `DBUS_SESSION_BUS_ADDRESS` unset.
    #[arg(long)]
    pub capture_agy: bool,

    /// Override source path for `antigravity-oauth-token`.
    #[arg(long)]
    pub agy_token_src: Option<PathBuf>,

    /// Override source path for `credential-user-scope`.
    #[arg(long)]
    pub agy_scope_src: Option<PathBuf>,

    /// Skip live `agy usage --json` probe (useful in offline/hermetic tests).
    #[arg(long)]
    pub skip_agy_probe: bool,

    /// Provision an independent factory-owned Codex ChatGPT OAuth session inside
    /// `<state-dir>/auth/codex-runner/` (`0600`) via `codex login` (`#93`).
    #[arg(long)]
    pub login_codex: bool,

    /// Use `--device-auth` when running `codex login` under `--login-codex`.
    #[arg(long)]
    pub codex_device_auth: bool,

    /// Override `codex` CLI executable path used by `--login-codex`.
    #[arg(long, default_value = DEFAULT_CODEX_BIN)]
    pub codex_bin: String,

    /// Skip live Codex `/backend-api/wham/usage` verification probe after `--login-codex`.
    #[arg(long)]
    pub skip_codex_probe: bool,

    /// Import an App Store Connect `App Manager` `.p8` API key into `tsf.keychain-db`
    /// (`tsf-asc-key-<project>`, ADR-0015, Spec §4.6).
    #[arg(long)]
    pub import_asc_key: bool,

    /// Enrolled Project ID for `--import-asc-key` (e.g. `audiobookshelf-ios`).
    #[arg(long)]
    pub project: Option<String>,

    /// App Store Connect API Key ID (`kid`, e.g. `ABC1234DEF`) for `--import-asc-key`.
    #[arg(long)]
    pub key_id: Option<String>,

    /// App Store Connect Issuer ID (`iss` UUID) for `--import-asc-key`.
    #[arg(long)]
    pub issuer_id: Option<String>,

    /// Path to downloaded App Store Connect `.p8` ECDSA P-256 private key file.
    #[arg(long, alias = "asc-key-file")]
    pub p8_path: Option<PathBuf>,

    /// Read App Store Connect `.p8` ECDSA P-256 private key PEM from stdin.
    #[arg(long)]
    pub asc_key_stdin: bool,

    /// Securely overwrite with zeros and delete `--p8-path` / `--asc-key-file` after Keychain import.
    #[arg(long, alias = "delete-asc-key")]
    pub shred_source: bool,

    /// Optional numeric App Store Connect App ID to verify via `GET /v1/apps/{id}` during `--import-asc-key`.
    #[arg(long)]
    pub asc_app_id: Option<String>,

    /// Skip live App Store Connect `GET /v1/apps/{id}` probe during `--import-asc-key`.
    #[arg(long)]
    pub skip_asc_probe: bool,

    /// Optional App Store Connect API base URL override (primarily for tests).
    #[arg(long, hide = true)]
    pub asc_api_base_url: Option<String>,

    /// Write `[profile.factory]` to `~/.config/temporalio/temporal.toml`.
    #[arg(long)]
    pub write_temporal_profile: bool,

    /// Override path for `temporal.toml` (defaults to `~/.config/temporalio/temporal.toml`).
    #[arg(long)]
    pub temporal_config_path: Option<PathBuf>,

    /// Install deterministic macOS LaunchAgent plists (`com.mikeacjones.tsf.{temporal,worker,ingress}`).
    #[arg(long)]
    pub install_launch_agents: bool,

    /// Override LaunchAgents target directory (defaults to `~/Library/LaunchAgents`).
    #[arg(long)]
    pub launch_agents_dir: Option<PathBuf>,

    /// Override `temporal` CLI binary path embedded in `com.mikeacjones.tsf.temporal`.
    #[arg(long, default_value = DEFAULT_TEMPORAL_BIN)]
    pub temporal_bin: PathBuf,

    /// Override LaunchAgent stdout/stderr logs directory (defaults to `~/Library/Logs/tsf`).
    #[arg(long)]
    pub logs_dir: Option<PathBuf>,

    /// Reconcile Temporal `factory` namespace `30d` retention and register `Tsf*` Search Attributes.
    #[arg(long)]
    pub reconcile_temporal: bool,

    /// Temporal envconfig profile name for `--reconcile-temporal` (default: `factory`).
    #[arg(long, default_value = "factory")]
    pub temporal_profile: String,

    /// Explicit Temporal gRPC address for `--reconcile-temporal` (overrides `--temporal-profile`).
    #[arg(long)]
    pub temporal_address: Option<String>,

    /// Explicit Temporal namespace for `--reconcile-temporal` (defaults to `factory`).
    #[arg(long)]
    pub temporal_namespace: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct BootstrapReport {
    pub state_dir: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub codesign_cert_sha1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_signing_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub github_app_owner: Option<String>,
    pub pem_deleted: bool,
    pub claude_token_imported: bool,
    pub agy_credentials_captured: bool,
    pub agy_probe_ok: bool,
    pub codex_credentials_provisioned: bool,
    pub codex_probe_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asc_key_project: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asc_key_account: Option<String>,
    pub asc_key_deleted: bool,
    pub asc_probe_ok: bool,
    pub runs_ledger_initialized: bool,
    pub temporal_profile_written: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub launch_agents_installed: Vec<PathBuf>,
    pub temporal_reconciled: bool,
}

pub async fn run_auth_bootstrap(args: AuthBootstrapArgs) -> Result<(), AuthError> {
    if !args.init_keychain
        && !args.init_ledger
        && !args.import_github_app
        && !args.import_claude_token
        && !args.capture_agy
        && !args.login_codex
        && !args.import_asc_key
        && !args.write_temporal_profile
        && !args.install_launch_agents
        && !args.reconcile_temporal
    {
        return Err(AuthError::NoActionSpecified);
    }

    let state_dir = match args.state_dir {
        Some(dir) => dir,
        None => default_state_dir()?,
    };
    fs::create_dir_all(&state_dir)?;
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))?;

    let bin_path = match args.bin_path {
        Some(p) => p,
        None => std::env::current_exe()?,
    };

    let kc = FactoryKeychain::in_dir(&state_dir);
    let mut report = BootstrapReport {
        state_dir: state_dir.clone(),
        ..Default::default()
    };

    if args.init_keychain {
        // P1 #5: Acquire `.host.toml.lock` (`HostConfigFlockGuard`) BEFORE initializing Keychain,
        // generating/reading the Ed25519 SSH signing key, writing `ssh-signing.pub`, or updating
        // `host.toml` (matching B4 `init_keychain_and_signing`) so concurrent CLI and B4 runs can
        // never split the private key in Keychain from `ssh-signing.pub` or `host.toml`.
        let (cert_sha1, ssh_pub) = {
            let host_lock = HostConfigFlockGuard::acquire(&state_dir)
                .map_err(|e| AuthError::Io(std::io::Error::other(e)))?;
            kc.init()?;
            let cert_sha1 = kc.ensure_codesign_identity()?;

            if !args.skip_codesign {
                codesign_fresh_inode(&kc, &cert_sha1, &bin_path)?;
            }

            let ssh_pub = ensure_ssh_signing_key(&kc, &bin_path)?;
            write_ssh_signing_pub_atomic_0644(&state_dir, &ssh_pub)?;

            ensure_ui_operator_secret(&kc, &bin_path)?;

            update_host_config_unlocked(&state_dir, &host_lock, |host_cfg| {
                host_cfg.signing.codesign_cert_sha1 = cert_sha1.clone();
            })?;
            ensure_projects_config(&state_dir)?;
            (cert_sha1, ssh_pub)
        };

        report.codesign_cert_sha1 = Some(cert_sha1);
        report.ssh_signing_public_key = Some(ssh_pub);
    }

    if args.import_github_app {
        let app_id = args
            .app_id
            .ok_or_else(|| AuthError::MissingArgument("--app-id".into()))?;
        let installation_id = args
            .installation_id
            .ok_or_else(|| AuthError::MissingArgument("--installation-id".into()))?;
        let pem_file = args
            .pem_file
            .as_deref()
            .ok_or_else(|| AuthError::MissingArgument("--pem-file".into()))?;

        let webhook_secret = resolve_secret(
            args.webhook_secret.as_deref(),
            args.webhook_secret_stdin,
            "TSF_WEBHOOK_SECRET",
            "--webhook-secret / --webhook-secret-stdin / TSF_WEBHOOK_SECRET",
        )?;

        let owner_key = args.owner.trim().to_ascii_lowercase();
        if owner_key.is_empty()
            || owner_key.contains('/')
            || owner_key.chars().any(char::is_whitespace)
        {
            return Err(AuthError::MissingArgument(
                "valid --owner (non-empty GitHub account or org login)".into(),
            ));
        }

        let pem_bytes = Zeroizing::new(fs::read(pem_file)?);
        let pem_account = format!("github-app-pem-{owner_key}");
        let webhook_account = format!("github-webhook-secret-{owner_key}");

        // P1 #1: Acquire `.host.toml.lock` (`HostConfigFlockGuard`) BEFORE mutating Keychain
        // items or `host.toml` (matching `bootstrap_ops.rs`) so concurrent same-owner imports can
        // never split Keychain credentials from `host.toml` app metadata.
        {
            let host_lock = HostConfigFlockGuard::acquire(&state_dir)
                .map_err(|e| AuthError::Io(std::io::Error::other(e)))?;
            kc.init()?;
            kc.set_generic_password(&pem_account, pem_bytes.as_slice(), &[bin_path.as_path()])?;
            kc.set_generic_password(
                &webhook_account,
                webhook_secret.as_bytes(),
                &[bin_path.as_path()],
            )?;

            update_host_config_unlocked(&state_dir, &host_lock, |host_cfg| {
                host_cfg
                    .github
                    .apps
                    .retain(|existing, _| !existing.trim().eq_ignore_ascii_case(&owner_key));
                host_cfg.github.apps.insert(
                    owner_key.clone(),
                    GitHubAppConfig {
                        app_slug: args.app_slug.clone(),
                        app_id,
                        installation_id,
                        private_key_keychain_account: pem_account,
                        webhook_secret_keychain_account: webhook_account,
                    },
                );
            })?;
        }

        if args.delete_pem {
            shred_and_remove_file(pem_file)?;
            report.pem_deleted = true;
        }
        report.github_app_owner = Some(owner_key);
    }

    if args.import_claude_token {
        let token = resolve_secret(
            args.claude_token.as_deref(),
            args.claude_token_stdin,
            "TSF_CLAUDE_TOKEN",
            "--claude-token / --claude-token-stdin / TSF_CLAUDE_TOKEN",
        )?;
        kc.init()?;
        kc.set_generic_password(
            DEFAULT_CLAUDE_TOKEN_ACCOUNT,
            token.as_bytes(),
            &[bin_path.as_path()],
        )?;
        report.claude_token_imported = true;
    }

    if args.capture_agy {
        capture_agy_credentials(
            &state_dir,
            args.agy_token_src.as_deref(),
            args.agy_scope_src.as_deref(),
        )?;
        report.agy_credentials_captured = true;

        if !args.skip_agy_probe {
            probe_agy_usage_json()?;
            report.agy_probe_ok = true;
        }
    }

    if args.login_codex {
        let auth_dir = tsf_adapters::codex_auth::codex_runner_auth_dir(&state_dir);
        fs::create_dir_all(&auth_dir)?;
        fs::set_permissions(&auth_dir, fs::Permissions::from_mode(0o700))?;
        let cfg_path = auth_dir.join("config.toml");
        if !cfg_path.exists() {
            fs::write(&cfg_path, "cli_auth_credentials_store = \"file\"\n")?;
            fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600))?;
        }
        let mut cmd = Command::new(&args.codex_bin);
        cmd.arg("login");
        if args.codex_device_auth {
            cmd.arg("--device-auth");
        }
        cmd.env("CODEX_HOME", &auth_dir)
            .env_remove("OPENAI_API_KEY")
            .env_remove("CODEX_API_KEY");
        let status = cmd
            .status()
            .map_err(|e| AuthError::CodexAuthFailed(format!("failed to launch codex login: {e}")))?;
        if !status.success() {
            return Err(AuthError::CodexAuthFailed(format!(
                "codex login exited with status {:?}",
                status.code()
            )));
        }
        let summary = tsf_adapters::codex_auth::inspect_codex_auth_summary(&state_dir)
            .map_err(|e| AuthError::CodexAuthFailed(e.to_string()))?;
        if !summary.has_access_token || !summary.has_refresh_token {
            return Err(AuthError::CodexAuthFailed(
                "codex login completed without both access_token and refresh_token in auth.json"
                    .into(),
            ));
        }
        report.codex_credentials_provisioned = true;
        if !args.skip_codex_probe {
            let ledger = std::sync::Arc::new(std::sync::Mutex::new(
                RunsLedger::open_in_memory()?,
            ));
            let now_ms = tsf_adapters::time::current_unix_ms() as u64;
            let snap = tsf_adapters::codex_auth::preflight_codex_quota(
                &state_dir, None, &ledger, now_ms,
            )
            .await
            .map_err(|e| AuthError::CodexAuthFailed(e.to_string()))?;
            report.codex_probe_ok = snap.is_some();
        }
    }

    if args.init_ledger {
        let ledger_path = state_dir.join("runs-ledger.db");
        let _ledger = RunsLedger::open(&ledger_path)?;
        fs::set_permissions(&ledger_path, fs::Permissions::from_mode(0o600))?;
        report.runs_ledger_initialized = true;
    }

    let temporal_profile = {
        let trimmed = args.temporal_profile.trim();
        if trimmed.is_empty() {
            "factory"
        } else {
            trimmed
        }
    };

    // P2 #8: Resolve the single authoritative Temporal config path ONCE using
    // `resolve_temporal_config_file_path` (`--temporal-config-path` > `TEMPORAL_CONFIG_FILE` >
    // `$HOME/.config/temporalio/temporal.toml`) and pass that exact resolved path across
    // `--write-temporal-profile`, `LaunchAgentConfig.temporal_config_file`, and `--reconcile-temporal`.
    let resolved_temporal_config_path =
        resolve_temporal_config_file_path(args.temporal_config_path.as_deref());

    if args.write_temporal_profile {
        let cfg_path = resolved_temporal_config_path
            .clone()
            .ok_or(KeychainError::HomeDirUnavailable)?;
        let address = args
            .temporal_address
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("127.0.0.1:7333");
        let namespace = args
            .temporal_namespace
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("factory");
        write_temporal_profile(&cfg_path, temporal_profile, address, namespace)?;
        report.temporal_profile_written = true;
    }

    if args.install_launch_agents {
        let agents_dir = match args.launch_agents_dir {
            Some(p) => p,
            None => default_launch_agents_dir()?,
        };
        let logs_dir = match args.logs_dir {
            Some(p) => p,
            None => LaunchAgentConfig::default_logs_dir()?,
        };
        let cfg = LaunchAgentConfig {
            tsf_bin: bin_path.clone(),
            temporal_bin: args.temporal_bin.clone(),
            state_dir: state_dir.clone(),
            logs_dir,
            include_state_dir_arg: true,
            temporal_config_file: resolved_temporal_config_path.clone(),
            temporal_profile: Some(temporal_profile.to_string()),
        };
        let specs = all_factory_launch_agents(&cfg);
        let installed = install_launch_agents(&agents_dir, &specs)?;
        report.launch_agents_installed = installed;
    }

    if args.reconcile_temporal {
        let client = connect_temporal_client_with_config_path(
            args.temporal_address.as_deref(),
            args.temporal_namespace.as_deref(),
            temporal_profile,
            resolved_temporal_config_path.as_deref(),
        )
        .await?;
        let ns = client.namespace();
        reconcile_namespace_retention(&client, &ns, FACTORY_NAMESPACE_RETENTION).await?;
        register_tsf_search_attributes(&client, &ns).await?;
        report.temporal_reconciled = true;
    }

    if args.import_asc_key {
        let project = args
            .project
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.contains('/') && !s.chars().any(char::is_whitespace))
            .ok_or_else(|| {
                AuthError::MissingArgument(
                    "valid --project is required with --import-asc-key".into(),
                )
            })?;
        let key_id = args
            .key_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AuthError::MissingArgument("--key-id is required with --import-asc-key".into())
            })?;
        let issuer_id = args
            .issuer_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                AuthError::MissingArgument("--issuer-id is required with --import-asc-key".into())
            })?;

        let pem_raw: Zeroizing<String> = if let Some(p8_path) = args.p8_path.as_deref() {
            let bytes = Zeroizing::new(fs::read(p8_path)?);
            let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
                AuthError::AscKeyBootstrapFailed(
                    "App Store Connect .p8 file is not valid UTF-8 PEM".into(),
                )
            })?;
            Zeroizing::new(text)
        } else if args.asc_key_stdin {
            let mut buf = Zeroizing::new(String::new());
            std::io::stdin().read_to_string(&mut buf)?;
            if buf.trim().is_empty() {
                return Err(AuthError::MissingArgument(
                    "empty stdin provided for --asc-key-stdin".into(),
                ));
            }
            buf
        } else {
            return Err(AuthError::MissingArgument(
                "--p8-path / --asc-key-file or --asc-key-stdin is required with --import-asc-key"
                    .into(),
            ));
        };

        // Strictly validate ES256 PKCS#8 private key parse & verify ES256 JWT minting in memory
        // without ever logging private key bytes or the minted JWT.
        let stored_key = StoredAscKey::new(key_id, issuer_id, pem_raw)
            .map_err(|e| AuthError::AscKeyBootstrapFailed(e.to_string()))?;
        let now_secs = tsf_adapters::time::current_unix_secs();
        let _probe_jwt = mint_asc_jwt(
            &stored_key.key_id,
            &stored_key.issuer_id,
            stored_key.private_key_pem.as_bytes(),
            now_secs,
            ASC_JWT_DEFAULT_TTL_SECS,
        )
        .map_err(|e| AuthError::AscKeyBootstrapFailed(e.to_string()))?;

        // Resolve optional numeric asc_app_id from CLI flag or projects.toml for live verification.
        let configured_app_id = args
            .asc_app_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| resolve_project_asc_app_id(&state_dir, project));

        if !args.skip_asc_probe
            && let Some(asc_app_id) = configured_app_id.as_deref()
        {
            let mut client = AppStoreConnectClient::from_stored_key(stored_key.clone())
                .map_err(|e| AuthError::AscKeyBootstrapFailed(e.to_string()))?;
            if let Some(base_url) = args
                .asc_api_base_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                client = client.with_api_base_url(base_url);
            }
            client
                .verify_app_access(asc_app_id, now_secs)
                .await
                .map_err(|e| {
                    AuthError::AscKeyBootstrapFailed(format!(
                        "live App Store Connect verification for asc_app_id '{asc_app_id}' failed: {e}"
                    ))
                })?;
            report.asc_probe_ok = true;
        }

        let payload = stored_key
            .to_keychain_bytes()
            .map_err(|e| AuthError::AscKeyBootstrapFailed(e.to_string()))?;
        let account = asc_keychain_account(project);

        kc.init()?;
        kc.set_generic_password(&account, payload.as_slice(), &[bin_path.as_path()])?;

        if args.shred_source
            && let Some(p8_path) = args.p8_path.as_deref()
        {
            shred_and_remove_file(p8_path)?;
            report.asc_key_deleted = true;
        }

        report.asc_key_project = Some(project.to_string());
        report.asc_key_account = Some(account);
    }

    if args.json {
        let rendered = serde_json::to_string_pretty(&report)
            .expect("BootstrapReport serialization cannot fail");
        println!("{rendered}");
    } else {
        println!("state_dir={}", report.state_dir.display());
        if let Some(sha1) = &report.codesign_cert_sha1 {
            println!("codesign_cert_sha1={sha1}");
        }
        if let Some(pubkey) = &report.ssh_signing_public_key {
            println!("ssh_signing_public_key={pubkey}");
        }
        if let Some(owner) = &report.github_app_owner {
            println!("github_app_imported={owner} pem_deleted={}", report.pem_deleted);
        }
        if report.claude_token_imported {
            println!("claude_token_imported=true");
        }
        if report.agy_credentials_captured {
            println!(
                "agy_credentials_captured=true agy_probe_ok={}",
                report.agy_probe_ok
            );
        }
        if report.runs_ledger_initialized {
            println!("runs_ledger_initialized=true");
        }
        if report.temporal_profile_written {
            println!("temporal_profile_written=true");
        }
        if !report.launch_agents_installed.is_empty() {
            println!(
                "launch_agents_installed={}",
                report.launch_agents_installed.len()
            );
        }
        if report.temporal_reconciled {
            println!("temporal_reconciled=true");
        }
        if let Some(project) = &report.asc_key_project {
            println!(
                "asc_key_imported={project} account={} asc_key_deleted={} asc_probe_ok={}",
                report.asc_key_account.as_deref().unwrap_or(""),
                report.asc_key_deleted,
                report.asc_probe_ok
            );
        }
    }

    Ok(())
}

/// Sign `bin_path` on a fresh Mach-O inode and atomically rename into place (ADR-0008).
fn codesign_fresh_inode(
    kc: &FactoryKeychain,
    cert_sha1: &str,
    bin_path: &Path,
) -> Result<(), AuthError> {
    let parent = bin_path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("binary path '{}' has no parent directory", bin_path.display()),
        )
    })?;
    let file_name = bin_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("tsf");
    let tmp_path = parent.join(format!(".{file_name}.codesign.tmp.{}", std::process::id()));

    fs::copy(bin_path, &tmp_path)?;
    let sign_res = kc.codesign_binary(cert_sha1, &tmp_path);
    if let Err(err) = sign_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    fs::rename(&tmp_path, bin_path)?;
    Ok(())
}

fn ensure_ssh_signing_key(kc: &FactoryKeychain, bin_path: &Path) -> Result<String, AuthError> {
    match kc.read_generic_password(DEFAULT_SSH_SIGNING_ACCOUNT) {
        Ok(existing_bytes) => {
            let pem = Zeroizing::new(String::from_utf8(existing_bytes.to_vec()).map_err(|_| {
                AuthError::Toml("stored SSH signing key is not valid UTF-8".into())
            })?);
            let signer = SshCommitSigner::from_openssh_pem(&pem)?;
            Ok(signer.public_key_openssh()?)
        }
        Err(KeychainError::NotFound(_)) => {
            let generated = generate_ed25519_signing_key("tsf-mac-studio-signing")?;
            kc.set_generic_password(
                DEFAULT_SSH_SIGNING_ACCOUNT,
                generated.private_key_openssh_pem.as_bytes(),
                &[bin_path],
            )?;
            Ok(generated.public_key_openssh)
        }
        Err(err) => Err(err.into()),
    }
}

fn ensure_ui_operator_secret(kc: &FactoryKeychain, bin_path: &Path) -> Result<(), AuthError> {
    match kc.read_generic_password(DEFAULT_UI_SECRET_ACCOUNT) {
        Ok(_) => Ok(()),
        Err(KeychainError::NotFound(_)) => {
            let secret = random_hex(32)?;
            kc.set_generic_password(DEFAULT_UI_SECRET_ACCOUNT, secret.as_bytes(), &[bin_path])?;
            Ok(())
        }
        Err(err) => Err(err.into()),
    }
}

fn resolve_secret(
    flag_value: Option<&str>,
    from_stdin: bool,
    env_var: &str,
    hint: &str,
) -> Result<Zeroizing<String>, AuthError> {
    if let Some(val) = flag_value {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Ok(Zeroizing::new(trimmed.to_string()));
        }
    }
    if let Ok(env_val) = std::env::var(env_var) {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return Ok(Zeroizing::new(trimmed.to_string()));
        }
    }
    if from_stdin {
        let mut buf = Zeroizing::new(String::new());
        std::io::stdin().read_to_string(&mut buf)?;
        let trimmed = buf.trim();
        if !trimmed.is_empty() {
            return Ok(Zeroizing::new(trimmed.to_string()));
        }
    }
    Err(AuthError::MissingArgument(hint.to_string()))
}

/// Overwrite file contents with zeros, fsync, and unlink (spec §3.2 Stage 6).
fn shred_and_remove_file(path: &Path) -> Result<(), std::io::Error> {
    let len = fs::metadata(path)?.len() as usize;
    if len > 0 {
        let mut file = OpenOptions::new().write(true).open(path)?;
        let zeros = vec![0u8; len];
        file.write_all(&zeros)?;
        file.sync_all()?;
    }
    fs::remove_file(path)?;
    Ok(())
}

fn capture_agy_credentials(
    state_dir: &Path,
    token_src: Option<&Path>,
    scope_src: Option<&Path>,
) -> Result<(), AuthError> {
    let home = std::env::var_os("HOME").ok_or(KeychainError::HomeDirUnavailable)?;
    let home = PathBuf::from(home);

    let default_token_src = home
        .join(".gemini")
        .join("antigravity-cli")
        .join("antigravity-oauth-token");
    let xdg_scope_src = home
        .join(".config")
        .join("antigravity")
        .join("credential-user-scope");
    let macos_scope_src = home
        .join("Library")
        .join("Application Support")
        .join("antigravity")
        .join("credential-user-scope");
    let default_scope_src = if xdg_scope_src.is_file() || !macos_scope_src.is_file() {
        xdg_scope_src
    } else {
        macos_scope_src
    };

    let token_src = token_src.unwrap_or(&default_token_src);
    let scope_src = scope_src.unwrap_or(&default_scope_src);

    let dest_dir = state_dir.join("auth").join("agy-runner");
    fs::create_dir_all(&dest_dir)?;
    fs::set_permissions(&dest_dir, fs::Permissions::from_mode(0o700))?;

    copy_secret_file_0600(token_src, &dest_dir.join("antigravity-oauth-token"))?;
    copy_secret_file_0600(scope_src, &dest_dir.join("credential-user-scope"))?;
    Ok(())
}

fn copy_secret_file_0600(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    let bytes = Zeroizing::new(fs::read(src)?);
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(dst)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(dst, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

/// Probe `agy usage --json` with `DBUS_SESSION_BUS_ADDRESS` unset (spec §1.4, §3.2).
fn probe_agy_usage_json() -> Result<(), AuthError> {
    let agy_bin = std::env::var("TSF_AGY_BIN").unwrap_or_else(|_| DEFAULT_AGY_BIN.to_string());
    let output = Command::new(&agy_bin)
        .args(["usage", "--json"])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .map_err(|e| AuthError::AgyProbeFailed(format!("failed to spawn '{agy_bin}': {e}")))?;

    if !output.status.success() {
        return Err(AuthError::AgyProbeFailed(format!(
            "exit {}: {}",
            output.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }

    let val: serde_json::Value = serde_json::from_slice(&output.stdout).map_err(|e| {
        AuthError::AgyProbeFailed(format!("invalid JSON from `agy usage --json`: {e}"))
    })?;
    if val.get("status").and_then(|s| s.as_str()) != Some("SUCCESS") {
        return Err(AuthError::AgyProbeFailed(format!(
            "unexpected status in `agy usage --json`: {val}"
        )));
    }
    Ok(())
}

fn write_ssh_signing_pub_atomic_0644(state_dir: &Path, ssh_pub: &str) -> Result<(), AuthError> {
    let pub_file = state_dir.join("ssh-signing.pub");
    let nonce = random_hex(6)
        .map(|z| z.to_string())
        .unwrap_or_else(|_| "0".into());
    let tmp = state_dir.join(format!(".ssh-signing.pub.tmp.{}.{nonce}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .open(&tmp)?;
    f.write_all(format!("{ssh_pub}\n").as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644))?;
    fs::rename(&tmp, &pub_file)?;
    Ok(())
}

fn write_temporal_profile(
    path: &Path,
    profile_name: &str,
    address: &str,
    namespace: &str,
) -> Result<(), AuthError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut root: toml::Table = if path.exists() {
        let raw = fs::read_to_string(path)?;
        toml::from_str(&raw).map_err(|e| AuthError::Toml(e.to_string()))?
    } else {
        toml::Table::new()
    };

    let profiles = root
        .entry("profile")
        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
    let profiles_table = profiles
        .as_table_mut()
        .ok_or_else(|| AuthError::Toml("'profile' in temporal.toml is not a table".into()))?;

    let profile_key = {
        let trimmed = profile_name.trim();
        if trimmed.is_empty() {
            "factory"
        } else {
            trimmed
        }
    };
    let mut profile_tbl = toml::Table::new();
    profile_tbl.insert("address".into(), toml::Value::String(address.to_string()));
    profile_tbl.insert(
        "namespace".into(),
        toml::Value::String(namespace.to_string()),
    );
    profiles_table.insert(profile_key.to_string(), toml::Value::Table(profile_tbl));

    let rendered = toml::to_string_pretty(&root).map_err(|e| AuthError::Toml(e.to_string()))?;
    fs::write(path, rendered)?;
    Ok(())
}

pub fn default_host_config() -> HostConfig {
    HostConfig {
        version: 1,
        temporal: TemporalHostConfig {
            profile: "factory".into(),
        },
        ingress: IngressHostConfig {
            webhook_bind: "0.0.0.0:7335".into(),
            ui_bind: "0.0.0.0:7334".into(),
            trusted_webhook_proxies: vec!["127.0.0.1".into(), "192.168.1.240".into()],
            ui_allowed_cidrs: vec![
                "127.0.0.0/8".into(),
                "192.168.3.0/24".into(),
                "192.168.1.0/24".into(),
            ],
            lan_ip: None,
            webhook_url: None,
        },
        capacity: CapacityHostConfig {
            total_ram_gib: 128,
            host_reserve_gib: 32,
            linux_pool_gib: 48,
            macos_slot_gib: 24,
            macos_slots: 1,
            tart_base_image: "tsf-macos-xcode-27.2".into(),
            runner_cache_ceiling_gib: 40,
            run_archive_ceiling_gib: 10,
            free_ssd_floor_gib: 80,
            max_concurrent_agy: 2,
            max_concurrent_claude: 2,
            max_concurrent_codex: 2,
            reserve_pct_agy_gemini: 15,
            reserve_pct_claude_max: 0,
            reserve_pct_agy_3p: 0,
            reserve_pct_codex_chatgpt: 0,
        },
        signing: SigningHostConfig {
            committer_name: "Michael Jones".into(),
            committer_email: "25686778+mikeacjones@users.noreply.github.com".into(),
            ssh_signing_keychain_account: DEFAULT_SSH_SIGNING_ACCOUNT.into(),
            codesign_cert_sha1: String::new(),
        },
        github: GitHubHostConfig {
            apps: BTreeMap::new(),
        },
        git_hosts: BTreeMap::new(),
        ticket_trackers: BTreeMap::new(),
        capacity_groups: Vec::new(),
        runner_platforms: Vec::new(),
        observability: ObservabilityHostConfig {
            ops_repo: "mikeacjones/temporal-software-factory".into(),
            desktop_notifications: true,
            otlp_endpoint: None,
        },
        lsp_plugins: None,
        repo_configs_dir: None,
    }
}

/// Serialize CLI `host.toml` read-modify-write under `<state_dir>/.host.toml.lock`
/// (`HostConfigFlockGuard`) so concurrent CLI commands and approved console host operations
/// can never clobber each other (P1 #1).
pub fn update_host_config_locked<F>(state_dir: &Path, mutate: F) -> Result<(), AuthError>
where
    F: FnOnce(&mut HostConfig),
{
    let host_lock = HostConfigFlockGuard::acquire(state_dir)
        .map_err(|e| AuthError::Io(std::io::Error::other(e)))?;
    update_host_config_unlocked(state_dir, &host_lock, mutate)
}

/// Perform `host.toml` read-modify-write while the caller already holds [`HostConfigFlockGuard`].
fn update_host_config_unlocked<F>(
    state_dir: &Path,
    _host_lock: &HostConfigFlockGuard,
    mutate: F,
) -> Result<(), AuthError>
where
    F: FnOnce(&mut HostConfig),
{
    let mut host_cfg = load_or_default_host_config(state_dir)?;
    mutate(&mut host_cfg);
    write_host_config(state_dir, &host_cfg)
}

fn load_or_default_host_config(state_dir: &Path) -> Result<HostConfig, AuthError> {
    let path = state_dir.join("host.toml");
    if path.exists() {
        let raw = fs::read_to_string(&path)?;
        Ok(HostConfig::from_toml_str(&raw)?)
    } else {
        Ok(default_host_config())
    }
}

fn write_host_config(state_dir: &Path, cfg: &HostConfig) -> Result<(), AuthError> {
    cfg.validate()?;
    let path = state_dir.join("host.toml");
    let rendered = toml::to_string_pretty(cfg).map_err(|e| AuthError::Toml(e.to_string()))?;
    let nonce = random_hex(6)
        .map(|z| z.to_string())
        .unwrap_or_else(|_| "0".into());
    let tmp = state_dir.join(format!(".host.toml.tmp.{}.{nonce}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(rendered.as_bytes())?;
    f.sync_all()?;
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

fn ensure_projects_config(state_dir: &Path) -> Result<(), AuthError> {
    let path = state_dir.join("projects.toml");
    if path.exists() {
        return Ok(());
    }
    let cfg = ProjectsConfig {
        version: 1,
        projects: Vec::new(),
    };
    cfg.validate()?;
    let rendered = toml::to_string_pretty(&cfg).map_err(|e| AuthError::Toml(e.to_string()))?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    f.write_all(rendered.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

fn resolve_project_asc_app_id(state_dir: &Path, project_id: &str) -> Option<String> {
    let path = state_dir.join("projects.toml");
    let raw = fs::read_to_string(path).ok()?;
    let cfg = ProjectsConfig::from_toml_str(&raw).ok()?;
    cfg.projects
        .iter()
        .find(|p| p.project_id == project_id)
        .and_then(|p| p.testflight.as_ref())
        .map(|tf| tf.asc_app_id.trim())
        .filter(|id| !id.is_empty())
        .map(str::to_string)
}
