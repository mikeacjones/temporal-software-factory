//! `tsf ctl runs {list,show,search}` implementation backed by `runs-ledger.db` (Spec §1.6).

use std::path::PathBuf;

use clap::{Args, Subcommand};
use thiserror::Error;
use tsf_adapters::ledger::{LedgerError, RunListFilter, RunSearchFilter, RunsLedger};
use tsf_policy::fault::FailureBucket;

#[derive(Debug, Error)]
pub enum RunsCliError {
    #[error("{0}")]
    Ledger(#[from] LedgerError),

    #[error("run '{0}' not found in runs-ledger.db")]
    NotFound(String),

    #[error("failed to serialize JSON output: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Args)]
pub struct RunsArgs {
    /// Override path to `runs-ledger.db` (defaults to `~/Library/Application Support/tsf/runs-ledger.db`).
    #[arg(long, global = true)]
    pub db: Option<PathBuf>,

    #[command(subcommand)]
    pub command: RunsCommands,
}

#[derive(Debug, Subcommand)]
pub enum RunsCommands {
    /// List persisted Runs from `runs-ledger.db` newest-first.
    List(RunsListArgs),

    /// Inspect a single persisted Run (metadata, bounded FTS excerpt, and events).
    Show(RunsShowArgs),

    /// Full-text search Runs via SQLite `FTS5` (`runs_fts`).
    Search(RunsSearchArgs),
}

#[derive(Debug, Args)]
pub struct RunsListArgs {
    /// Filter by Project ID.
    #[arg(long)]
    pub project: Option<String>,

    /// Filter by `<owner>/<repo>`.
    #[arg(long)]
    pub repo: Option<String>,

    /// Filter by Task name (e.g., `implement`, `check`, `automated_review`, `rework`).
    #[arg(long)]
    pub task: Option<String>,

    /// Filter by Work item ID.
    #[arg(long)]
    pub workitem: Option<String>,

    /// Filter by `FailureBucket` (e.g. `PolicyStop`) or `FaultCode` (e.g. `CIRefused`).
    #[arg(long)]
    pub fault: Option<String>,

    /// Maximum number of Runs to return.
    #[arg(long, default_value_t = 50)]
    pub limit: usize,

    /// Emit machine-readable JSON instead of human-readable rows.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunsShowArgs {
    /// Run ULID to inspect.
    pub run_ulid: String,

    /// Emit machine-readable JSON instead of human-readable output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct RunsSearchArgs {
    /// SQLite FTS5 query string.
    pub query: String,

    /// Filter by Project ID.
    #[arg(long)]
    pub project: Option<String>,

    /// Filter by `<owner>/<repo>`.
    #[arg(long)]
    pub repo: Option<String>,

    /// Maximum number of search hits to return.
    #[arg(long, default_value_t = 25)]
    pub limit: usize,

    /// Emit machine-readable JSON instead of human-readable search hits.
    #[arg(long)]
    pub json: bool,
}

fn open_ledger(db_override: Option<&PathBuf>) -> Result<RunsLedger, RunsCliError> {
    let path = match db_override {
        Some(p) => p.clone(),
        None => RunsLedger::default_host_path()?,
    };
    Ok(RunsLedger::open(path)?)
}

/// Dispatch `tsf ctl runs {list,show,search}`.
pub fn run_ctl_runs(args: RunsArgs) -> Result<(), RunsCliError> {
    let ledger = open_ledger(args.db.as_ref())?;

    match args.command {
        RunsCommands::List(list_args) => {
            let (failure_bucket, fault_code) = match list_args.fault {
                Some(ref raw) if raw.parse::<FailureBucket>().is_ok() => (Some(raw.clone()), None),
                Some(raw) => (None, Some(raw)),
                None => (None, None),
            };
            let filter = RunListFilter {
                project_id: list_args.project,
                repo: list_args.repo,
                task: list_args.task,
                workitem_id: list_args.workitem,
                failure_bucket,
                fault_code,
                limit: Some(list_args.limit),
            };
            let runs = ledger.list_runs(&filter)?;
            if list_args.json {
                println!("{}", serde_json::to_string_pretty(&runs)?);
            } else if runs.is_empty() {
                println!("no runs found");
            } else {
                println!(
                    "{:<26}  {:<14}  {:<16}  {:<14}  FAULT",
                    "RUN_ULID", "PROJECT", "TASK", "POOL"
                );
                for run in runs {
                    let fault = match (&run.failure_bucket, &run.fault_code) {
                        (Some(b), Some(c)) => format!("{b}:{c}"),
                        (None, Some(c)) => c.clone(),
                        (Some(b), None) => b.clone(),
                        (None, None) => "ok".into(),
                    };
                    println!(
                        "{:<26}  {:<14}  {:<16}  {:<14}  {}",
                        run.run_ulid, run.project_id, run.task, run.runner_pool, fault
                    );
                }
            }
        }

        RunsCommands::Show(show_args) => {
            let detail = ledger
                .get_run(&show_args.run_ulid)?
                .ok_or_else(|| RunsCliError::NotFound(show_args.run_ulid.clone()))?;
            if show_args.json {
                println!("{}", serde_json::to_string_pretty(&detail)?);
            } else {
                let run = &detail.run;
                println!("run_ulid:    {}", run.run_ulid);
                println!("workitem_id: {}", run.workitem_id);
                println!("project_id:  {}", run.project_id);
                println!("repo:        {}", run.repo);
                println!(
                    "task:        {} (tier={}, pool={})",
                    run.task, run.tier, run.runner_pool
                );
                println!("epoch_id:    {}", run.epoch_id);
                if let (Some(b), Some(c)) = (&run.failure_bucket, &run.fault_code) {
                    println!("fault:       {b}:{c}");
                }
                if let Some(dur) = run.duration_ms {
                    println!("duration_ms: {dur}");
                }
                if let Some(fts) = &detail.fts {
                    if !fts.summary_text.is_empty() {
                        println!("summary:     {}", fts.summary_text);
                    }
                    if !fts.findings_text.is_empty() {
                        println!("findings:    {}", fts.findings_text);
                    }
                    if !fts.check_excerpt.is_empty() {
                        println!("check:       {}", fts.check_excerpt);
                    }
                }
                println!("events:      {}", detail.events.len());
            }
        }

        RunsCommands::Search(search_args) => {
            let filter = RunSearchFilter {
                project_id: search_args.project,
                repo: search_args.repo,
                limit: Some(search_args.limit),
            };
            let hits = ledger.search_runs(&search_args.query, &filter)?;
            if search_args.json {
                println!("{}", serde_json::to_string_pretty(&hits)?);
            } else if hits.is_empty() {
                println!("no matching runs found");
            } else {
                for hit in hits {
                    println!(
                        "{}  {}  {}  {}",
                        hit.run.run_ulid, hit.run.project_id, hit.run.task, hit.snippet
                    );
                }
            }
        }
    }

    Ok(())
}
