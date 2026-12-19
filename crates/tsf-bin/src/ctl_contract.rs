//! `tsf ctl schema [--target repo-config|console-api]` and
//! `tsf ctl contract export-fixtures --out <dir>` CLI handlers (Spec §7.3).

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use thiserror::Error;
use tsf_policy::config::repo_config_json_schema;
use tsf_policy::console_contracts::console_api_json_schema;

use crate::ui::contract_fixtures::export_golden_console_fixtures;

#[derive(Debug, Error)]
pub enum ContractCliError {
    #[error("contract export I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Target schema emitted by `tsf ctl schema`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum SchemaTarget {
    /// `.tsf.toml` v1 repository configuration JSON Schema (default for backward compatibility).
    #[default]
    #[value(name = "repo-config")]
    RepoConfig,
    /// `:7334` `/api/v1/*` and `/local/v1/*` Console API JSON Schema (Spec §7.3).
    #[value(name = "console-api")]
    ConsoleApi,
}

#[derive(Debug, Clone, Args, Default)]
pub struct SchemaArgs {
    /// Schema target to print (`repo-config` default, or `console-api`).
    #[arg(long, value_enum, default_value_t = SchemaTarget::RepoConfig)]
    pub target: SchemaTarget,
}

#[derive(Debug, Args)]
pub struct ContractArgs {
    #[command(subcommand)]
    pub command: ContractCommands,
}

#[derive(Debug, Subcommand)]
pub enum ContractCommands {
    /// Export deterministic golden JSON fixtures and `manifest.json` for Swift/Rust lockstep CI.
    ExportFixtures(ExportFixturesArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ExportFixturesArgs {
    /// Target directory to write `manifest.json` and golden `*.json` fixtures.
    #[arg(long)]
    pub out: PathBuf,
}

/// Render the requested schema JSON string.
pub fn render_schema_json(target: SchemaTarget) -> String {
    let schema = match target {
        SchemaTarget::RepoConfig => repo_config_json_schema(),
        SchemaTarget::ConsoleApi => {
            serde_json::to_value(console_api_json_schema()).expect("console API schema to Value")
        }
    };
    serde_json::to_string_pretty(&schema).expect("JSON schema serialization cannot fail")
}

/// Execute `tsf ctl schema [--target ...]`.
pub fn run_ctl_schema(args: SchemaArgs) -> Result<(), ContractCliError> {
    println!("{}", render_schema_json(args.target));
    Ok(())
}

/// Execute `tsf ctl contract ...`.
pub fn run_ctl_contract(args: ContractArgs) -> Result<(), ContractCliError> {
    match args.command {
        ContractCommands::ExportFixtures(export_args) => {
            let manifest = export_golden_console_fixtures(&export_args.out)?;
            println!(
                "exported {} console contract fixture(s) (version={}, schema_sha256={}) -> {}",
                manifest.fixtures.len(),
                manifest.contract_version,
                manifest.schema_sha256,
                export_args.out.display()
            );
            Ok(())
        }
    }
}
