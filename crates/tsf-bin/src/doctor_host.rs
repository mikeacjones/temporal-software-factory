//! Host readiness doctor checks (`tsf doctor`) separated cleanly from CLI contract
//! verification (`--verify-contracts`, ticket #24).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Args;
use thiserror::Error;
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::host_checks::{
    CheckStatus, DEFAULT_GH_BIN, DEFAULT_SOFTNET_PATH, DEFAULT_SSD_FLOOR_GIB, HostCheckResult,
    check_agy_credentials, check_free_ssd_floor, check_gh_auth_status, check_github_app_health,
    check_keychain_read, check_softnet_suid,
};
use tsf_adapters::keychain::{FactoryKeychain, KeychainError, default_state_dir};
use tsf_policy::config::{ConfigError, HostConfig};

use crate::auth::DEFAULT_SSH_SIGNING_ACCOUNT;

#[derive(Debug, Error)]
pub enum DoctorHostError {
    #[error("keychain error: {0}")]
    Keychain(#[from] KeychainError),

    #[error("host.toml configuration error: {0}")]
    Config(#[from] ConfigError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("{failed} host doctor check(s) failed")]
    ChecksFailed { failed: usize },
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Override host state directory (defaults to `~/Library/Application Support/tsf`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Path to Homebrew `softnet` binary (defaults to `/opt/homebrew/opt/softnet/bin/softnet`).
    #[arg(long)]
    pub softnet_path: Option<PathBuf>,

    /// Path to `gh` CLI executable (defaults to `/opt/homebrew/bin/gh`).
    #[arg(long)]
    pub gh_bin: Option<PathBuf>,

    /// Override minimum free SSD floor in GiB (defaults to `host.toml` or `80`).
    #[arg(long)]
    pub ssd_floor_gib: Option<u64>,

    /// Also run live network probes (GitHub App JWT + installation health).
    #[arg(long)]
    pub verify_live: bool,

    /// Optional GitHub API base URL override (primarily for tests).
    #[arg(long, hide = true)]
    pub github_api_base_url: Option<String>,

    /// Emit machine-readable JSON array of check results.
    #[arg(long)]
    pub json: bool,
}

/// Run host readiness checks and print either JSON or a human-readable summary.
pub async fn run_host_doctor(args: DoctorArgs) -> Result<(), DoctorHostError> {
    let checks = collect_host_checks(&args).await?;

    if args.json {
        let rendered = serde_json::to_string_pretty(&checks)
            .expect("HostCheckResult JSON serialization cannot fail");
        println!("{rendered}");
    } else {
        for check in &checks {
            let badge = match check.status {
                CheckStatus::Pass => "PASS",
                CheckStatus::Fail => "FAIL",
                CheckStatus::Warn => "WARN",
                CheckStatus::Skip => "SKIP",
            };
            println!("[{badge}] {:<24} {}", check.name, check.detail);
        }
    }

    let failed = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    if failed > 0 {
        return Err(DoctorHostError::ChecksFailed { failed });
    }
    Ok(())
}

/// Execute all host readiness checks and return structured results.
pub async fn collect_host_checks(args: &DoctorArgs) -> Result<Vec<HostCheckResult>, DoctorHostError> {
    let state_dir = match &args.state_dir {
        Some(dir) => dir.clone(),
        None => default_state_dir()?,
    };

    let host_cfg = load_host_config_if_present(&state_dir)?;
    let ssh_account = host_cfg
        .as_ref()
        .map(|c| c.signing.ssh_signing_keychain_account.as_str())
        .unwrap_or(DEFAULT_SSH_SIGNING_ACCOUNT);
    let ssd_floor_gib = args.ssd_floor_gib.unwrap_or_else(|| {
        host_cfg
            .as_ref()
            .map(|c| u64::from(c.capacity.free_ssd_floor_gib))
            .unwrap_or(DEFAULT_SSD_FLOOR_GIB)
    });

    let kc = FactoryKeychain::in_dir(&state_dir);
    let softnet_path = args
        .softnet_path
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOFTNET_PATH));
    let gh_bin = args
        .gh_bin
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_GH_BIN));
    let ssd_probe_path: &Path = if state_dir.exists() {
        &state_dir
    } else {
        Path::new("/")
    };

    let mut results = vec![
        check_keychain_read(&kc, ssh_account),
        check_softnet_suid(&softnet_path),
        check_free_ssd_floor(ssd_probe_path, ssd_floor_gib),
        check_agy_credentials(&state_dir),
        check_gh_auth_status(&gh_bin),
    ];

    if args.verify_live {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        match &host_cfg {
            Some(cfg) if !cfg.github.apps.is_empty() => {
                let mut configured_any = false;
                let store = Arc::new(kc.clone());
                match GitHubAppClient::new(cfg.github.apps.clone(), store) {
                    Ok(mut client) => {
                        if let Some(base_url) = &args.github_api_base_url {
                            client = client.with_api_base_url(base_url.clone());
                        }
                        for (owner, app) in &cfg.github.apps {
                            if app.app_id == 0 || app.installation_id == 0 {
                                results.push(HostCheckResult {
                                    name: format!("github_app:{owner}"),
                                    status: CheckStatus::Fail,
                                    detail: format!(
                                        "github.apps.{owner} has placeholder app_id={} or installation_id={}",
                                        app.app_id, app.installation_id
                                    ),
                                });
                            } else {
                                configured_any = true;
                                results.push(check_github_app_health(&client, owner, now_secs).await);
                            }
                        }
                        if !configured_any && results.iter().all(|r| !r.name.starts_with("github_app:")) {
                            results.push(HostCheckResult {
                                name: "github_app".into(),
                                status: CheckStatus::Fail,
                                detail: "no GitHub Apps configured with non-zero app_id/installation_id".into(),
                            });
                        }
                    }
                    Err(err) => results.push(HostCheckResult {
                        name: "github_app".into(),
                        status: CheckStatus::Fail,
                        detail: format!("failed to construct GitHubAppClient: {err}"),
                    }),
                }
            }
            _ => results.push(HostCheckResult {
                name: "github_app".into(),
                status: CheckStatus::Fail,
                detail: format!(
                    "no [github.apps.<owner>] entries found in '{}'",
                    state_dir.join("host.toml").display()
                ),
            }),
        }
    }

    Ok(results)
}

fn load_host_config_if_present(state_dir: &Path) -> Result<Option<HostConfig>, DoctorHostError> {
    let path = state_dir.join("host.toml");
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)?;
    Ok(Some(HostConfig::from_toml_str(&raw)?))
}
