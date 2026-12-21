//! `tsf ctl schema [--target repo-config|console-api|console-api-v2]` and
//! `tsf ctl contract export-fixtures --out <dir> [--contract-version 1|2]` CLI handlers
//! (Spec §5, §7.3).

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use thiserror::Error;
use tsf_policy::config::repo_config_json_schema;
use tsf_policy::console_contracts::console_api_json_schema;
use tsf_policy::console_contracts_v2::console_api_v2_json_schema;

use crate::ui::contract_fixtures::{
    export_golden_console_fixtures, export_golden_console_v2_fixtures,
};

#[derive(Debug, Error)]
pub enum ContractCliError {
    #[error("contract export I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("unsupported console contract version {0} (expected 1 or 2)")]
    UnsupportedContractVersion(u32),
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
    /// `:7334` `/api/v2/*` and `/local/v2/*` Console API v2 JSON Schema (Phase 4 Spec §5).
    #[value(name = "console-api-v2")]
    ConsoleApiV2,
}

#[derive(Debug, Clone, Args, Default)]
pub struct SchemaArgs {
    /// Schema target to print (`repo-config` default, `console-api`, or `console-api-v2`).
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
    /// Console API contract version to export (`1` default for frozen v1, or `2` for Phase 4 v2).
    #[arg(long, default_value_t = 1)]
    pub contract_version: u32,
}

/// Render the requested schema JSON string.
pub fn render_schema_json(target: SchemaTarget) -> String {
    match target {
        SchemaTarget::RepoConfig => serde_json::to_string_pretty(&repo_config_json_schema())
            .expect("JSON schema serialization cannot fail"),
        SchemaTarget::ConsoleApi => {
            let schema = serde_json::to_value(console_api_json_schema())
                .expect("console API schema to Value");
            serde_json::to_string_pretty(&schema).expect("JSON schema serialization cannot fail")
        }
        SchemaTarget::ConsoleApiV2 => serde_json::to_string_pretty(&console_api_v2_json_schema())
            .expect("JSON schema serialization cannot fail"),
    }
}

/// Execute `tsf ctl schema [--target ...]`.
pub fn run_ctl_schema(args: SchemaArgs) -> Result<(), ContractCliError> {
    println!("{}", render_schema_json(args.target));
    Ok(())
}

/// Execute `tsf ctl contract ...`.
pub fn run_ctl_contract(args: ContractArgs) -> Result<(), ContractCliError> {
    match args.command {
        ContractCommands::ExportFixtures(export_args) => match export_args.contract_version {
            1 => {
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
            2 => {
                let manifest = export_golden_console_v2_fixtures(&export_args.out)?;
                println!(
                    "exported {} console contract v2 fixture(s) (version={}, schema_sha256={}) -> {}",
                    manifest.fixtures.len(),
                    manifest.contract_version,
                    manifest.schema_sha256,
                    export_args.out.display()
                );
                Ok(())
            }
            other => Err(ContractCliError::UnsupportedContractVersion(other)),
        },
    }
}
