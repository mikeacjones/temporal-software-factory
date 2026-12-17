//! Operator CLI subcommands for explicit pre-tag iOS / `SpokenShelf` release staging
//! (`tsf ctl release {stage, status, restage}`, Spec §4.2, ADR-0015).
//!
//! Ticket 6 (`#111`) replaces the stub execution bodies with live Temporal workflow dispatch
//! and `runs-ledger.db` release-candidate status reporting.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReleaseCliError {
    #[error("release staging CLI error: {0}")]
    Unsupported(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

#[derive(Debug, Args)]
pub struct ReleaseArgs {
    /// Override host state directory (defaults to `~/Library/Application Support/tsf`).
    #[arg(long, global = true)]
    pub state_dir: Option<PathBuf>,

    /// Temporal envconfig profile name (default: `factory`).
    #[arg(long, global = true, default_value = "factory")]
    pub profile: String,

    /// Explicit Temporal gRPC server address (overrides `--profile`).
    #[arg(long, global = true)]
    pub address: Option<String>,

    /// Explicit Temporal namespace (defaults to profile namespace or `factory`).
    #[arg(long, global = true)]
    pub namespace: Option<String>,

    #[command(subcommand)]
    pub command: ReleaseCommands,
}

#[derive(Debug, Subcommand)]
pub enum ReleaseCommands {
    /// Explicitly trigger pre-tag `ReleaseStagingWorkflow` (`--bump patch|minor|major` or `--version X.Y.Z`).
    Stage(ReleaseStageArgs),

    /// Show current release staging candidate records for an enrolled Project.
    Status(ReleaseStatusArgs),

    /// Restage an existing release version (`generation += 1`) after `main` advances.
    Restage(ReleaseRestageArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ReleaseStageArgs {
    /// Enrolled Project ID (e.g. `audiobookshelf-ios`).
    pub project: String,

    /// SemVer bump kind (`patch`, `minor`, `major`). Mutually exclusive with `--version`.
    #[arg(long, conflicts_with = "version")]
    pub bump: Option<String>,

    /// Explicit target SemVer version (`X.Y.Z` or `vX.Y.Z`). Mutually exclusive with `--bump`.
    #[arg(long, conflicts_with = "bump")]
    pub version: Option<String>,

    /// Skip trusted host-side TestFlight archive/upload (stage Draft PRs only).
    #[arg(long)]
    pub skip_testflight: bool,

    /// Skip paired `public_release` (`SpokenShelf`) Draft PR staging.
    #[arg(long)]
    pub skip_public_pr: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ReleaseStatusArgs {
    /// Enrolled Project ID.
    pub project: String,

    /// Optional version filter (`X.Y.Z`).
    #[arg(long)]
    pub version: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ReleaseRestageArgs {
    /// Enrolled Project ID.
    pub project: String,

    /// Target release version (`X.Y.Z`) to restage.
    pub version: String,

    /// Skip trusted host-side TestFlight archive/upload.
    #[arg(long)]
    pub skip_testflight: bool,

    /// Skip paired `public_release` Draft PR staging.
    #[arg(long)]
    pub skip_public_pr: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Dispatch `tsf ctl release {stage, status, restage}`.
pub async fn run_ctl_release(args: ReleaseArgs) -> Result<(), ReleaseCliError> {
    match args.command {
        ReleaseCommands::Stage(stage) => {
            if let Some(ref bump) = stage.bump
                && !matches!(bump.as_str(), "patch" | "minor" | "major")
            {
                return Err(ReleaseCliError::InvalidArgument(format!(
                    "--bump '{bump}' must be 'patch', 'minor', or 'major'"
                )));
            }
            Err(ReleaseCliError::Unsupported(format!(
                "tsf ctl release stage '{}' pending live implementation (Ticket #111)",
                stage.project
            )))
        }
        ReleaseCommands::Status(status) => Err(ReleaseCliError::Unsupported(format!(
            "tsf ctl release status '{}' pending live implementation (Ticket #111)",
            status.project
        ))),
        ReleaseCommands::Restage(restage) => Err(ReleaseCliError::Unsupported(format!(
            "tsf ctl release restage '{}' '{}' pending live implementation (Ticket #111)",
            restage.project, restage.version
        ))),
    }
}
