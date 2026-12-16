//! `tsf doctor` subcommand — dual-CLI contract verification, live 1-turn probes,
//! and verified CLI binary version drift checks (spec §1.5, §3.1).

use std::path::PathBuf;

use clap::Args;
use thiserror::Error;
use tsf_adapters::harness::contracts::{
    CliVersionDriftStatus, ContractCheckResult, ContractVerificationReport, LiveProbeOptions,
    VerifiedCliVersions, check_cli_version_drift_tri, detect_cli_version,
    save_verified_cli_versions, verify_golden_contracts_from_opt_dir, verify_live_contracts,
};
use tsf_adapters::host_checks::{CheckStatus, DEFAULT_SWAG_WEBHOOK_URL};
use tsf_adapters::keychain::default_state_dir;
use tsf_adapters::time::current_unix_secs;
use tsf_policy::fault::FaultCode;

use crate::doctor_host::{
    DoctorHostError, HostDoctorOptions, collect_host_checks, run_host_doctor,
};

#[derive(Debug, Error)]
pub enum DoctorError {
    #[error("failed to read/write doctor state: {0}")]
    StateIo(#[from] std::io::Error),

    #[error("contract verification failed ({failed} check(s) failed)")]
    ContractFailed { failed: usize },

    #[error("{0}")]
    Host(#[from] DoctorHostError),
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Verify dual-CLI (`claude` & `agy`) golden wire contracts and invariants.
    #[arg(long)]
    pub verify_contracts: bool,

    /// Explicitly run host readiness checks (Keychain, softnet SUID, SSD floor, GitHub App, gh CLI)
    /// alongside contract verification. Enabled by default when neither `--verify-contracts` nor
    /// `--check-upgrade` is passed.
    #[arg(long)]
    pub verify_host: bool,

    /// Run opt-in live probes (1-turn `claude`/`agy` probes when `--verify-contracts` is set,
    /// and GitHub App JWT/installation health when host checks run).
    #[arg(long = "verify-live", alias = "live")]
    pub verify_live: bool,

    /// Check whether installed CLI binary versions drifted since last contract verification.
    #[arg(long)]
    pub check_upgrade: bool,

    /// Optional path to on-disk golden CLI contract fixtures directory
    /// (defaults to built-in compile-time embedded fixtures when omitted).
    #[arg(long)]
    pub contracts_dir: Option<PathBuf>,

    /// State directory for `tsf.keychain-db`, `host.toml`, `temporal.db`, and `verified-cli-versions.json`
    /// (defaults to `~/Library/Application Support/tsf`).
    #[arg(long)]
    pub state_dir: Option<PathBuf>,

    /// Explicit Temporal gRPC endpoint address to probe (defaults to `temporal.toml` `[profile.factory]` or `127.0.0.1:7333`).
    #[arg(long)]
    pub temporal_address: Option<String>,

    /// Override path to `temporal.toml` for resolving `[profile.factory]` address.
    #[arg(long)]
    pub temporal_config_path: Option<PathBuf>,

    /// Path to Homebrew `softnet` binary (defaults to `/opt/homebrew/opt/softnet/bin/softnet`).
    #[arg(long)]
    pub softnet_path: Option<PathBuf>,

    /// Path to `gh` CLI executable (defaults to `/opt/homebrew/bin/gh`).
    #[arg(long)]
    pub gh_bin: Option<PathBuf>,

    /// Path to `tart` CLI executable (defaults to `/opt/homebrew/bin/tart`).
    #[arg(long)]
    pub tart_bin: Option<PathBuf>,

    /// Expected macOS Tart base VM image name (defaults to `host.toml` or `tsf-macos-xcode-27.2`).
    #[arg(long)]
    pub tart_base_image: Option<String>,

    /// Override minimum free SSD floor in GiB (defaults to `host.toml` or `80`).
    #[arg(long)]
    pub ssd_floor_gib: Option<u64>,

    /// Optional GitHub API base URL override (primarily for tests).
    #[arg(long, hide = true)]
    pub github_api_base_url: Option<String>,

    /// SWAG webhook endpoint URL probed under `--verify-live`
    /// (`GET <origin>/` -> 404, unsigned `POST <url>` -> 401).
    #[arg(long, default_value = DEFAULT_SWAG_WEBHOOK_URL)]
    pub swag_webhook_url: String,

    /// Path or executable name for `claude` CLI.
    #[arg(long, default_value = "claude")]
    pub claude_bin: String,

    /// Path or executable name for `agy` CLI.
    #[arg(long, default_value = "agy")]
    pub agy_bin: String,

    /// Path or executable name for `codex` CLI.
    #[arg(long, default_value = "codex")]
    pub codex_bin: String,

    /// Model name used for opt-in live 1-turn `claude` probe.
    #[arg(long, default_value = "sonnet")]
    pub claude_model: String,

    /// Model name used for opt-in live 1-turn `agy` probe.
    #[arg(long, default_value = "gemini-4-neon-high")]
    pub agy_model: String,

    /// Model name used for opt-in live 1-turn `codex` probe.
    #[arg(long, default_value = "gpt-6.3-astra")]
    pub codex_model: String,

    /// Per-probe timeout in seconds for `--verify-live`.
    #[arg(long, default_value_t = 90)]
    pub live_timeout_secs: u64,

    /// Emit machine-readable JSON verification report to stdout.
    #[arg(long)]
    pub json: bool,
}

/// Execute `tsf doctor` checks and emit a human-readable or JSON report.
pub async fn run_doctor(args: DoctorArgs) -> Result<(), DoctorError> {
    let run_contracts = args.verify_contracts || args.check_upgrade;
    let run_host = args.verify_host || args.verify_live || !run_contracts;

    let host_opts = HostDoctorOptions {
        state_dir: args.state_dir.clone(),
        softnet_path: args.softnet_path.clone(),
        gh_bin: args.gh_bin.clone(),
        tart_bin: args.tart_bin.clone(),
        tart_base_image: args.tart_base_image.clone(),
        ssd_floor_gib: args.ssd_floor_gib,
        temporal_address: args.temporal_address.clone(),
        temporal_config_path: args.temporal_config_path.clone(),
        verify_live: args.verify_live,
        github_api_base_url: args.github_api_base_url.clone(),
        swag_webhook_url: args.swag_webhook_url.clone(),
        json: args.json,
    };

    if run_host && !run_contracts {
        return Ok(run_host_doctor(host_opts).await?);
    }

    let state_dir = args.state_dir.clone().or_else(|| default_state_dir().ok());

    let mut report = ContractVerificationReport {
        checks: Vec::new(),
        verified_versions: None,
    };

    if args.verify_contracts {
        let golden = verify_golden_contracts_from_opt_dir(args.contracts_dir.as_deref());
        let golden_passed = golden.passed();
        report.merge(golden);

        let mut detected_claude: Option<String> = None;
        let mut detected_agy: Option<String> = None;
        let mut detected_codex: Option<String> = None;
        let mut live_verified = false;

        if args.verify_live {
            let live = verify_live_contracts(&LiveProbeOptions {
                claude_bin: args.claude_bin.clone(),
                agy_bin: args.agy_bin.clone(),
                codex_bin: args.codex_bin.clone(),
                claude_model: args.claude_model.clone(),
                agy_model: args.agy_model.clone(),
                codex_model: args.codex_model.clone(),
                require_claude: false,
                timeout_secs: args.live_timeout_secs,
                workdir: None,
            })
            .await;
            live_verified = live.passed();
            if let Some(vers) = &live.verified_versions {
                detected_claude = vers.claude_version.clone();
                detected_agy = vers.agy_version.clone();
                detected_codex = vers.codex_version.clone();
            }
            report.merge(live);
        } else if golden_passed {
            // Best-effort binary version detection so startup checks detect CLI upgrades.
            detected_claude = detect_cli_version(&args.claude_bin).await.ok();
            detected_agy = detect_cli_version(&args.agy_bin).await.ok();
            detected_codex = detect_cli_version(&args.codex_bin).await.ok();
        }

        if report.passed() {
            let state = VerifiedCliVersions {
                claude_version: detected_claude,
                agy_version: detected_agy,
                codex_version: detected_codex,
                verified_at_epoch_secs: current_unix_secs(),
                golden_passed,
                live_verified,
            };
            if let Some(dir) = &state_dir {
                save_verified_cli_versions(dir, &state)?;
            }
            report.verified_versions = Some(state);
        }
    }

    if args.check_upgrade {
        let current_claude = detect_cli_version(&args.claude_bin).await.ok();
        let current_agy = detect_cli_version(&args.agy_bin).await.ok();
        let current_codex = detect_cli_version(&args.codex_bin).await.ok();
        let check = match &state_dir {
            Some(dir) => match check_cli_version_drift_tri(
                dir,
                current_claude.as_deref(),
                current_agy.as_deref(),
                current_codex.as_deref(),
            )? {
                CliVersionDriftStatus::UpToDate { recorded } => ContractCheckResult::pass(
                    "cli/version-drift",
                    format!(
                        "CLI versions match verified state (claude={:?}, agy={:?}, codex={:?})",
                        recorded.claude_version, recorded.agy_version, recorded.codex_version
                    ),
                ),
                CliVersionDriftStatus::NotVerified => ContractCheckResult::fail(
                    "cli/version-drift",
                    FaultCode::DoctorContractFailed,
                    "no verified CLI contract state found; run `tsf doctor --verify-contracts`",
                ),
                CliVersionDriftStatus::UpgradeDetected { changes, .. } => {
                    let summary = changes
                        .iter()
                        .map(|c| format!("{}: {:?} -> {:?}", c.harness, c.recorded, c.current))
                        .collect::<Vec<_>>()
                        .join(", ");
                    ContractCheckResult::fail(
                        "cli/version-drift",
                        FaultCode::DoctorContractFailed,
                        format!(
                            "CLI binary upgrade detected ({summary}); re-run `tsf doctor --verify-contracts`"
                        ),
                    )
                }
            },
            None => ContractCheckResult::fail(
                "cli/version-drift",
                FaultCode::DoctorContractFailed,
                "cannot resolve state directory (pass --state-dir or set HOME)",
            ),
        };
        report.checks.push(check);
    }

    if run_host {
        let host_checks = collect_host_checks(&host_opts).await?;
        for hc in host_checks {
            if hc.status == CheckStatus::Fail {
                report.checks.push(ContractCheckResult::fail(
                    hc.name,
                    FaultCode::DoctorContractFailed,
                    hc.detail,
                ));
            } else {
                report.checks.push(ContractCheckResult::pass(hc.name, hc.detail));
            }
        }
    }

    if args.json {
        let rendered =
            serde_json::to_string_pretty(&report).expect("doctor report serialization cannot fail");
        println!("{rendered}");
    } else {
        for check in &report.checks {
            let status = if check.passed { "PASS" } else { "FAIL" };
            if let Some(fault) = check.fault {
                println!("[{status}] {} ({fault}): {}", check.name, check.detail);
            } else {
                println!("[{status}] {}: {}", check.name, check.detail);
            }
        }
        if let Some(vers) = &report.verified_versions {
            println!(
                "verified CLI versions recorded: claude={:?} agy={:?} live_verified={}",
                vers.claude_version, vers.agy_version, vers.live_verified
            );
        }
    }

    if report.passed() {
        Ok(())
    } else {
        Err(DoctorError::ContractFailed {
            failed: report.failed_count(),
        })
    }
}
