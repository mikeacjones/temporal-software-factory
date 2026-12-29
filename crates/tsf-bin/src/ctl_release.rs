//! Operator CLI subcommands for explicit pre-tag iOS / `SpokenShelf` release staging
//! (`tsf ctl release {stage, status, restage}`, Spec §4.2, ADR-0015).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use clap::{Args, Subcommand};
use futures::StreamExt as _;
use serde::{Deserialize, Serialize};
use temporalio_client::{
    Client, WorkflowListOptions, WorkflowQueryOptions, WorkflowStartOptions,
};
use thiserror::Error;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::git_mirror::{BareMirrorStore, MirrorSyncRequest};
use tsf_adapters::keychain::default_state_dir;
use tsf_adapters::ledger::{ReleaseStagingRecordRow, RunsLedger};
use tsf_policy::config::{ConfigError, ProjectEntry, ProjectsConfig, RepoConfig};
use tsf_policy::public_release::SemverReleaseTag;
use tsf_policy::release_staging::{
    ReleaseStagingState, release_staging_workflow_id, resolve_target_release_version,
};
use tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN;
use tsf_workflows::release_staging::{
    ReleaseStagingStatusSnapshot, ReleaseStagingWorkflow, ReleaseStagingWorkflowInput,
};
use tsf_workflows::{ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

use crate::temporal::{TemporalConnectError, connect_temporal_client};

#[derive(Debug, Error)]
pub enum ReleaseCliError {
    #[error("release staging CLI error: {0}")]
    Unsupported(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("state-dir error: {0}")]
    StateDir(String),

    #[error("{0}")]
    Config(#[from] ConfigError),

    #[error("{0}")]
    TemporalConnect(#[from] TemporalConnectError),

    #[error("Temporal RPC failed for '{workflow_id}': {message}")]
    TemporalRpc {
        workflow_id: String,
        message: String,
    },

    #[error("{0}")]
    PolicyRefused(String),

    #[error("ledger error: {0}")]
    Ledger(String),

    #[error("failed to serialize JSON: {0}")]
    Serialize(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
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

    /// Execute the generic per-project `[release]` pipeline (eligibility gates, pre-tag smoke,
    /// prebuilt artifacts + SHA256SUMS, SSH-signed tag, GitHub Release, post-tag smoke, ADR-0026).
    Cut(ReleaseCutArgs),

    /// List durable library/SDK release records persisted in `runs-ledger.db` (ADR-0026).
    History(ReleaseHistoryArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ReleaseCutArgs {
    /// Enrolled Project ID (e.g. `temporal-sdk-blood`).
    pub project: String,

    /// SemVer bump kind (`patch`, `minor`, `major`, `prerelease`).
    #[arg(long, default_value = "minor")]
    pub bump: String,

    /// Optional prerelease channel (`rc`, `alpha`, `beta`) when `--bump prerelease`.
    #[arg(long)]
    pub prerelease: Option<String>,

    /// Human-readable release rationale.
    #[arg(long, default_value = "Cut release via generic [release] pipeline")]
    pub rationale: String,

    /// Markdown release notes body.
    #[arg(long)]
    pub notes: Option<String>,

    /// Explicit human approval for human-gated channels (e.g. `major` / `v1.0.0`).
    #[arg(long)]
    pub approve: bool,

    /// Evaluate all eligibility gates without tagging or publishing.
    #[arg(long)]
    pub dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ReleaseHistoryArgs {
    /// Enrolled Project ID.
    pub project: String,

    /// Maximum rows to return.
    #[arg(long, default_value_t = 20)]
    pub limit: usize,

    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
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

/// Structured dispatch summary returned by `tsf ctl release stage` and `tsf ctl release restage`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseDispatchReport {
    pub action: String,
    pub workflow_id: String,
    pub run_id: Option<String>,
    pub project_id: String,
    pub version: String,
    pub generation: u32,
    pub source_sha: String,
    pub skip_testflight: bool,
    pub skip_public_pr: bool,
}

/// One candidate status row returned by `tsf ctl release status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseStatusEntry {
    pub workflow_id: String,
    pub candidate_id: String,
    pub version: String,
    pub generation: u32,
    pub source_sha: String,
    pub state: String,
    pub phase_label: String,
    pub private_pr_number: Option<u64>,
    pub private_pr_url: Option<String>,
    pub public_pr_number: Option<u64>,
    pub public_pr_url: Option<String>,
    pub build_number: Option<u64>,
    pub asc_build_id: Option<String>,
    pub capacity_lease_held: bool,
    pub poll_attempts: u32,
    pub summary: String,
}

/// Aggregate status report returned by `tsf ctl release status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseStatusReport {
    pub project_id: String,
    pub entries: Vec<ReleaseStatusEntry>,
}

/// Dispatch `tsf ctl release {stage, status, restage, cut, history}`.
pub async fn run_ctl_release(args: ReleaseArgs) -> Result<(), ReleaseCliError> {
    let state_dir = match args.state_dir {
        Some(dir) => dir,
        None => default_state_dir().map_err(|e| ReleaseCliError::StateDir(e.to_string()))?,
    };
    match &args.command {
        ReleaseCommands::Cut(cut) => return run_ctl_release_cut(&state_dir, cut).await,
        ReleaseCommands::History(hist) => return run_ctl_release_history(&state_dir, hist),
        _ => {}
    }
    let client = connect_temporal_client(
        args.address.as_deref(),
        args.namespace.as_deref(),
        &args.profile,
    )
    .await?;

    match args.command {
        ReleaseCommands::Stage(stage) => {
            let report = dispatch_release_stage(&client, &state_dir, &stage).await?;
            emit_dispatch_report(&report, stage.json)
        }
        ReleaseCommands::Status(status) => {
            let report = query_release_status(&client, &state_dir, &status).await?;
            emit_status_report(&report, status.json)
        }
        ReleaseCommands::Restage(restage) => {
            let report = dispatch_release_restage(&client, &state_dir, &restage).await?;
            emit_dispatch_report(&report, restage.json)
        }
        ReleaseCommands::Cut(_) | ReleaseCommands::History(_) => unreachable!(),
    }
}

async fn run_ctl_release_cut(
    state_dir: &Path,
    args: &ReleaseCutArgs,
) -> Result<(), ReleaseCliError> {
    use std::sync::{Arc, Mutex};
    use tsf_activities::release_pipeline::{
        ExecuteLibraryReleaseInput, LiveLibraryReleaseConfig, LiveLibraryReleaseExecutor,
        ScratchCheckoutReleaseRunner,
    };
    use tsf_adapters::github::GitHubAppClient;
    use tsf_adapters::keychain::{FactoryKeychain, SecretStore};
    use tsf_policy::config::HostConfig;
    use tsf_policy::release_pipeline::{
        ReleaseBumpKind, ReleaseProposal, ReleaseStewardAction,
    };

    let bump = match args.bump.trim().to_ascii_lowercase().as_str() {
        "patch" => ReleaseBumpKind::Patch,
        "minor" => ReleaseBumpKind::Minor,
        "major" => ReleaseBumpKind::Major,
        "prerelease" => ReleaseBumpKind::Prerelease,
        other => {
            return Err(ReleaseCliError::InvalidArgument(format!(
                "--bump '{other}' must be 'patch', 'minor', 'major', or 'prerelease'"
            )));
        }
    };

    let host_raw = fs::read_to_string(state_dir.join("host.toml"))?;
    let host_cfg = HostConfig::from_toml_str(&host_raw)?;
    let proj_raw = fs::read_to_string(state_dir.join("projects.toml"))?;
    let projects_cfg = ProjectsConfig::from_toml_str(&proj_raw)?;
    let project = projects_cfg
        .projects
        .iter()
        .find(|p| p.project_id == args.project)
        .ok_or_else(|| {
            ReleaseCliError::InvalidArgument(format!(
                "project '{}' is not enrolled in projects.toml",
                args.project
            ))
        })?;
    let primary = project
        .repos
        .iter()
        .find(|r| r.role == tsf_policy::config::RepoRole::Primary)
        .ok_or_else(|| {
            ReleaseCliError::PolicyRefused(format!(
                "project '{}' has no primary repository",
                args.project
            ))
        })?;

    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs-ledger.db"))
            .map_err(|e| ReleaseCliError::Ledger(e.to_string()))?,
    ));
    let kc: Arc<dyn SecretStore> = Arc::new(FactoryKeychain::in_dir(state_dir));
    let gh = Arc::new(
        GitHubAppClient::new(host_cfg.github.apps.clone(), Arc::clone(&kc))
            .map_err(|e| ReleaseCliError::Unsupported(format!("GitHubAppClient init: {e}")))?,
    );
    let linux_image = host_cfg
        .runner_platforms
        .iter()
        .find(|p| p.adapter == tsf_policy::config::RunnerAdapterKind::Docker)
        .and_then(|p| p.image.clone());
    let exec = LiveLibraryReleaseExecutor::new(LiveLibraryReleaseConfig {
        state_dir: state_dir.to_path_buf(),
        ledger,
        secret_store: kc,
        signing_key_account: host_cfg.signing.ssh_signing_keychain_account.clone(),
        committer_name: host_cfg.signing.committer_name.clone(),
        committer_email: host_cfg.signing.committer_email.clone(),
        github: gh,
        step_runner: Arc::new(ScratchCheckoutReleaseRunner::new(linux_image)),
    });

    let notes = args
        .notes
        .clone()
        .unwrap_or_else(|| format!("Automated release cut for `{}`.", args.project));
    let outcome = exec
        .execute(ExecuteLibraryReleaseInput {
            project_id: project.project_id.clone(),
            owner: primary.owner.clone(),
            repo: primary.name.clone(),
            proposal: ReleaseProposal {
                action: ReleaseStewardAction::CutRelease,
                bump: Some(bump),
                prerelease_channel: args.prerelease.clone(),
                rationale: args.rationale.clone(),
                release_notes_md: Some(notes),
                blocker_title: None,
                blocker_dedupe_key: None,
                blocker_details_md: None,
            },
            human_approved: args.approve,
            dry_run: args.dry_run,
            remote_url_override: None,
            skip_mirror_sync: false,
        })
        .await
        .map_err(ReleaseCliError::PolicyRefused)?;

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&outcome)
                .map_err(|e| ReleaseCliError::Serialize(e.to_string()))?
        );
    } else {
        println!("{outcome:#?}");
    }
    Ok(())
}

fn run_ctl_release_history(
    state_dir: &Path,
    args: &ReleaseHistoryArgs,
) -> Result<(), ReleaseCliError> {
    let ledger = RunsLedger::open(state_dir.join("runs-ledger.db"))
        .map_err(|e| ReleaseCliError::Ledger(e.to_string()))?;
    let rows = ledger
        .list_library_releases(&args.project, args.limit)
        .map_err(|e| ReleaseCliError::Ledger(e.to_string()))?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&rows)
                .map_err(|e| ReleaseCliError::Serialize(e.to_string()))?
        );
    } else if rows.is_empty() {
        println!("No library releases recorded for '{}'.", args.project);
    } else {
        for r in rows {
            println!(
                "{} {} status={} sha={} assets={} url={}",
                r.tag_name,
                r.repo,
                r.status,
                &r.target_sha[..r.target_sha.len().min(12)],
                r.artifacts.len(),
                r.release_url.as_deref().unwrap_or("-")
            );
        }
    }
    Ok(())
}

/// Validate preconditions and start `ReleaseStagingWorkflow` on `ORCHESTRATOR_TASK_QUEUE`.
pub async fn dispatch_release_stage(
    client: &Client,
    state_dir: &Path,
    args: &ReleaseStageArgs,
) -> Result<ReleaseDispatchReport, ReleaseCliError> {
    if let Some(ref bump) = args.bump
        && !matches!(bump.as_str(), "patch" | "minor" | "major")
    {
        return Err(ReleaseCliError::InvalidArgument(format!(
            "--bump '{bump}' must be 'patch', 'minor', or 'major'"
        )));
    }

    let project = load_enabled_project(state_dir, &args.project)?;
    validate_testflight_precondition(&project, args.skip_testflight)?;
    let primary = project.primary_repo().ok_or_else(|| {
        ReleaseCliError::PolicyRefused(format!(
            "project '{}' has no primary repository configured",
            project.project_id
        ))
    })?;

    let (source_sha, base_branch, latest_tag, existing_tags) =
        inspect_primary_mirror(state_dir, &primary.owner, &primary.name)?;
    let version_spec = args.version.as_deref().or(args.bump.as_deref());
    let target_tag = resolve_target_release_version(latest_tag.as_ref(), version_spec)
        .map_err(ReleaseCliError::InvalidArgument)?;

    verify_tag_absent(state_dir, &project, &existing_tags, &target_tag)?;

    let generation = next_generation(state_dir, &project.project_id, target_tag.version(), None)?;
    let workflow_id =
        release_staging_workflow_id(&primary.owner, &primary.name, target_tag.version());
    let operator_login = resolve_operator_login(&primary.owner);

    let wf_input = ReleaseStagingWorkflowInput {
        project_id: project.project_id.clone(),
        owner: primary.owner.clone(),
        repo: primary.name.clone(),
        version: target_tag.version().to_string(),
        source_sha: source_sha.clone(),
        base_branch,
        operator_login,
        generation,
        skip_testflight: args.skip_testflight,
        skip_public_pr: args.skip_public_pr,
        timing: WorkflowTimingConfig::production(),
    };

    let handle = client
        .start_workflow(
            ReleaseStagingWorkflow::run,
            wf_input,
            WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &workflow_id).build(),
        )
        .await
        .map_err(|e| ReleaseCliError::TemporalRpc {
            workflow_id: workflow_id.clone(),
            message: e.to_string(),
        })?;

    Ok(ReleaseDispatchReport {
        action: "staged".into(),
        workflow_id,
        run_id: handle.run_id().map(str::to_string),
        project_id: project.project_id,
        version: target_tag.version().to_string(),
        generation,
        source_sha,
        skip_testflight: args.skip_testflight,
        skip_public_pr: args.skip_public_pr,
    })
}

/// Restage an existing release version (`generation += 1`) against the latest primary `main` SHA.
pub async fn dispatch_release_restage(
    client: &Client,
    state_dir: &Path,
    args: &ReleaseRestageArgs,
) -> Result<ReleaseDispatchReport, ReleaseCliError> {
    let raw_tag = if args.version.trim().starts_with('v') {
        args.version.trim().to_string()
    } else {
        format!("v{}", args.version.trim())
    };
    let target_tag = SemverReleaseTag::parse(&raw_tag).ok_or_else(|| {
        ReleaseCliError::InvalidArgument(format!(
            "invalid release version '{}'; expected strict SemVer 'X.Y.Z'",
            args.version
        ))
    })?;

    let project = load_enabled_project(state_dir, &args.project)?;
    validate_testflight_precondition(&project, args.skip_testflight)?;
    let primary = project.primary_repo().ok_or_else(|| {
        ReleaseCliError::PolicyRefused(format!(
            "project '{}' has no primary repository configured",
            project.project_id
        ))
    })?;

    let (source_sha, base_branch, _latest_tag, existing_tags) =
        inspect_primary_mirror(state_dir, &primary.owner, &primary.name)?;
    verify_tag_absent(state_dir, &project, &existing_tags, &target_tag)?;

    let workflow_id =
        release_staging_workflow_id(&primary.owner, &primary.name, target_tag.version());
    let live_gen = client
        .get_workflow_handle::<ReleaseStagingWorkflow>(&workflow_id)
        .query(
            ReleaseStagingWorkflow::status,
            (),
            WorkflowQueryOptions::default(),
        )
        .await
        .ok()
        .map(|s| s.generation);
    let generation =
        next_generation(state_dir, &project.project_id, target_tag.version(), live_gen)?;
    let operator_login = resolve_operator_login(&primary.owner);

    let wf_input = ReleaseStagingWorkflowInput {
        project_id: project.project_id.clone(),
        owner: primary.owner.clone(),
        repo: primary.name.clone(),
        version: target_tag.version().to_string(),
        source_sha: source_sha.clone(),
        base_branch,
        operator_login,
        generation,
        skip_testflight: args.skip_testflight,
        skip_public_pr: args.skip_public_pr,
        timing: WorkflowTimingConfig::production(),
    };

    let handle = client
        .start_workflow(
            ReleaseStagingWorkflow::run,
            wf_input,
            WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &workflow_id).build(),
        )
        .await
        .map_err(|e| ReleaseCliError::TemporalRpc {
            workflow_id: workflow_id.clone(),
            message: e.to_string(),
        })?;

    Ok(ReleaseDispatchReport {
        action: "restaged".into(),
        workflow_id,
        run_id: handle.run_id().map(str::to_string),
        project_id: project.project_id,
        version: target_tag.version().to_string(),
        generation,
        source_sha,
        skip_testflight: args.skip_testflight,
        skip_public_pr: args.skip_public_pr,
    })
}

/// Query live Temporal `ReleaseStagingWorkflow` state and `runs-ledger.db` release-candidate records.
pub async fn query_release_status(
    client: &Client,
    state_dir: &Path,
    args: &ReleaseStatusArgs,
) -> Result<ReleaseStatusReport, ReleaseCliError> {
    let project = load_project_any_enabled(state_dir, &args.project)?;
    let primary = project.primary_repo().ok_or_else(|| {
        ReleaseCliError::PolicyRefused(format!(
            "project '{}' has no primary repository configured",
            project.project_id
        ))
    })?;

    let mut entries = Vec::new();
    let ledger_path = state_dir.join("runs-ledger.db");
    let ledger = if ledger_path.exists() {
        Some(RunsLedger::open(&ledger_path).map_err(|e| ReleaseCliError::Ledger(e.to_string()))?)
    } else {
        None
    };

    if let Some(raw_ver) = &args.version {
        let clean_ver = raw_ver.trim().trim_start_matches('v');
        let workflow_id = release_staging_workflow_id(&primary.owner, &primary.name, clean_ver);
        let live_snap = client
            .get_workflow_handle::<ReleaseStagingWorkflow>(&workflow_id)
            .query(
                ReleaseStagingWorkflow::status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
            .ok();
        let ledger_row = ledger
            .as_ref()
            .and_then(|l| l.latest_release_staging_record(&project.project_id, clean_ver).ok())
            .flatten();

        if let Some(entry) = merge_status_entry(&workflow_id, live_snap, ledger_row) {
            entries.push(entry);
        }
    } else {
        let prefix = format!("release-stage/{}/{}/", primary.owner, primary.name);
        let mut stream = client.list_workflows(
            "WorkflowType = 'ReleaseStagingWorkflow'".to_string(),
            WorkflowListOptions::default(),
        );
        let mut seen_wf_ids = std::collections::BTreeSet::new();
        while let Some(item) = stream.next().await {
            let info = item.map_err(|e| ReleaseCliError::TemporalRpc {
                workflow_id: format!("{prefix}*"),
                message: e.to_string(),
            })?;
            let wf_id = info.id().to_string();
            if !wf_id.starts_with(&prefix) || !seen_wf_ids.insert(wf_id.clone()) {
                continue;
            }
            let ver = wf_id.strip_prefix(&prefix).unwrap_or("");
            let live_snap = client
                .get_workflow_handle::<ReleaseStagingWorkflow>(&wf_id)
                .query(
                    ReleaseStagingWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .ok();
            let ledger_row = ledger
                .as_ref()
                .and_then(|l| l.latest_release_staging_record(&project.project_id, ver).ok())
                .flatten();
            if let Some(entry) = merge_status_entry(&wf_id, live_snap, ledger_row) {
                entries.push(entry);
            }
        }
    }

    Ok(ReleaseStatusReport {
        project_id: project.project_id,
        entries,
    })
}

fn merge_status_entry(
    workflow_id: &str,
    live: Option<ReleaseStagingStatusSnapshot>,
    ledger: Option<ReleaseStagingRecordRow>,
) -> Option<ReleaseStatusEntry> {
    match (live, ledger) {
        (Some(snap), ledger_opt) => Some(ReleaseStatusEntry {
            workflow_id: workflow_id.to_string(),
            candidate_id: snap.candidate_id,
            version: snap.version,
            generation: snap.generation,
            source_sha: snap.source_sha,
            state: snap.state.as_str().to_string(),
            phase_label: snap.phase_label,
            private_pr_number: snap
                .private_pr_number
                .or_else(|| ledger_opt.as_ref().and_then(|r| r.private_pr_number.map(|n| n as u64))),
            private_pr_url: snap.private_pr_url,
            public_pr_number: snap
                .public_pr_number
                .or_else(|| ledger_opt.as_ref().and_then(|r| r.public_pr_number.map(|n| n as u64))),
            public_pr_url: snap.public_pr_url,
            build_number: snap
                .build_number
                .or_else(|| ledger_opt.as_ref().and_then(|r| r.build_number.map(|n| n as u64))),
            asc_build_id: snap
                .asc_build_id
                .or_else(|| ledger_opt.and_then(|r| r.asc_build_id)),
            capacity_lease_held: snap.capacity_lease_held,
            poll_attempts: snap.poll_attempts,
            summary: snap.summary,
        }),
        (None, Some(row)) => Some(ReleaseStatusEntry {
            workflow_id: workflow_id.to_string(),
            candidate_id: row.candidate_id,
            version: row.version,
            generation: row.generation.max(1) as u32,
            source_sha: row.source_sha,
            state: row.state.clone(),
            phase_label: row.state,
            private_pr_number: row.private_pr_number.map(|n| n as u64),
            private_pr_url: None,
            public_pr_number: row.public_pr_number.map(|n| n as u64),
            public_pr_url: None,
            build_number: row.build_number.map(|n| n as u64),
            asc_build_id: row.asc_build_id,
            capacity_lease_held: false,
            poll_attempts: 0,
            summary: format!("Ledger record ({})", ReleaseStagingState::Staged.as_str()),
        }),
        (None, None) => None,
    }
}

fn load_project_any_enabled(
    state_dir: &Path,
    project_id: &str,
) -> Result<ProjectEntry, ReleaseCliError> {
    let path = state_dir.join("projects.toml");
    let raw = fs::read_to_string(&path)?;
    let cfg = ProjectsConfig::from_toml_str(&raw)?;
    cfg.projects
        .into_iter()
        .find(|p| p.project_id == project_id)
        .ok_or_else(|| {
            ReleaseCliError::PolicyRefused(format!(
                "project '{project_id}' is not enrolled in '{}'",
                path.display()
            ))
        })
}

fn load_enabled_project(
    state_dir: &Path,
    project_id: &str,
) -> Result<ProjectEntry, ReleaseCliError> {
    let project = load_project_any_enabled(state_dir, project_id)?;
    if !project.enabled {
        return Err(ReleaseCliError::PolicyRefused(format!(
            "project '{}' is disabled in projects.toml; enable it before staging a release",
            project.project_id
        )));
    }
    Ok(project)
}

fn validate_testflight_precondition(
    project: &ProjectEntry,
    skip_testflight: bool,
) -> Result<(), ReleaseCliError> {
    if skip_testflight {
        return Ok(());
    }
    let enabled = project.testflight.as_ref().is_some_and(|tf| tf.enabled);
    if !enabled {
        return Err(ReleaseCliError::PolicyRefused(format!(
            "project '{}' does not have [projects.testflight].enabled = true; pass --skip-testflight to stage Draft PRs only",
            project.project_id
        )));
    }
    Ok(())
}

fn read_mirror_origin_url(mirror_path: &Path) -> Option<String> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["config", "--get", "remote.origin.url"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let url = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!url.is_empty()).then_some(url)
}

fn sync_mirror_fresh_if_remote(
    state_dir: &Path,
    owner: &str,
    repo: &str,
) -> Result<PathBuf, ReleaseCliError> {
    let mirrors = BareMirrorStore::in_state_dir(state_dir);
    let mirror_path = mirrors
        .repo_mirror_path(owner, repo)
        .map_err(|e| ReleaseCliError::PolicyRefused(e.to_string()))?;

    let remote_url = if mirror_path.exists() {
        read_mirror_origin_url(&mirror_path)
    } else if state_dir.join("host.toml").is_file() {
        Some(crate::project::github_clone_url(owner, repo))
    } else {
        return Err(ReleaseCliError::PolicyRefused(format!(
            "bare mirror for '{owner}/{repo}' not found at '{}'; sync mirror first",
            mirror_path.display()
        )));
    };

    let Some(remote_url) = remote_url else {
        // Local offline bare mirror without a configured `remote.origin.url` (hermetic tests).
        return Ok(mirror_path);
    };

    let auth = crate::project::resolve_onboard_git_auth(state_dir, &remote_url, owner, repo, None);
    let sync = mirrors
        .sync_repo(&MirrorSyncRequest {
            owner: owner.to_string(),
            repo: repo.to_string(),
            remote_url,
            auth,
            extra_refspecs: vec![
                "+refs/heads/*:refs/heads/*".into(),
                "+refs/tags/*:refs/tags/*".into(),
            ],
            target_rev: None,
        })
        .map_err(|e| {
            ReleaseCliError::PolicyRefused(format!(
                "failed to sync bare mirror '{owner}/{repo}' with authoritative remote: {e}"
            ))
        })?;
    Ok(sync.mirror_path)
}

fn resolve_base_branch(mirrors: &BareMirrorStore, owner: &str, repo: &str) -> String {
    if let Ok(Some(bytes)) = mirrors.read_blob(owner, repo, "HEAD", ".tsf.toml")
        && let Ok(raw) = String::from_utf8(bytes)
        && let Ok(cfg) = RepoConfig::from_toml_str(&raw)
        && !cfg.git.base_branch.trim().is_empty()
    {
        return cfg.git.base_branch;
    }
    "main".to_string()
}

fn inspect_primary_mirror(
    state_dir: &Path,
    owner: &str,
    repo: &str,
) -> Result<(String, String, Option<SemverReleaseTag>, Vec<SemverReleaseTag>), ReleaseCliError> {
    let mirror_path = sync_mirror_fresh_if_remote(state_dir, owner, repo)?;
    let mirrors = BareMirrorStore::in_state_dir(state_dir);
    let base_branch = resolve_base_branch(&mirrors, owner, repo);

    let head_sha = mirrors
        .resolve_commit_sha(owner, repo, &format!("refs/heads/{base_branch}"))
        .or_else(|_| mirrors.resolve_commit_sha(owner, repo, "refs/heads/main"))
        .or_else(|_| mirrors.resolve_commit_sha(owner, repo, "HEAD"))
        .map_err(|e| {
            ReleaseCliError::PolicyRefused(format!(
                "failed to resolve primary '{base_branch}' HEAD SHA for '{owner}/{repo}': {e}"
            ))
        })?;

    // Fail closed if `runs-ledger.db` records a failing base Check for `head_sha`.
    let ledger_path = state_dir.join("runs-ledger.db");
    if ledger_path.exists()
        && let Ok(Some(tsf_toml_bytes)) = mirrors.read_blob(owner, repo, &head_sha, ".tsf.toml")
    {
        let cfg_sha = sha256_hex(&tsf_toml_bytes);
        let ledger =
            RunsLedger::open(&ledger_path).map_err(|e| ReleaseCliError::Ledger(e.to_string()))?;
        let repo_slug = format!("{owner}/{repo}");
        if let Some(row) = ledger
            .get_base_check_cache(&repo_slug, &head_sha, &cfg_sha)
            .map_err(|e| ReleaseCliError::Ledger(e.to_string()))?
            && !row.passed
        {
            let step = row.failing_step.as_deref().unwrap_or("unknown");
            return Err(ReleaseCliError::PolicyRefused(format!(
                "base branch '{base_branch}' HEAD {} has a failing cached base Check (step '{step}'); fix base branch before staging a release",
                &head_sha[..head_sha.len().min(12)]
            )));
        }
    }

    let tags = list_semver_tags_in_mirror(&mirror_path)?;
    let latest_tag = tags.iter().max().cloned();
    Ok((head_sha, base_branch, latest_tag, tags))
}

fn list_semver_tags_in_mirror(mirror_path: &Path) -> Result<Vec<SemverReleaseTag>, ReleaseCliError> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["for-each-ref", "--format=%(refname:short)", "refs/tags"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| {
            ReleaseCliError::PolicyRefused(format!(
                "failed to execute git for-each-ref in '{}': {e}",
                mirror_path.display()
            ))
        })?;
    if !out.status.success() {
        return Err(ReleaseCliError::PolicyRefused(format!(
            "git for-each-ref refs/tags failed in '{}': {}",
            mirror_path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(SemverReleaseTag::parse)
        .collect())
}

fn verify_tag_absent(
    state_dir: &Path,
    project: &ProjectEntry,
    primary_tags: &[SemverReleaseTag],
    target: &SemverReleaseTag,
) -> Result<(), ReleaseCliError> {
    if primary_tags.iter().any(|t| t == target) {
        return Err(ReleaseCliError::PolicyRefused(format!(
            "tag '{}' already exists on primary repository for project '{}'",
            target.tag(),
            project.project_id
        )));
    }
    if let Some(pub_repo) = project.public_release_repo() {
        let pub_path = sync_mirror_fresh_if_remote(state_dir, &pub_repo.owner, &pub_repo.name)?;
        let pub_tags = list_semver_tags_in_mirror(&pub_path)?;
        if pub_tags.iter().any(|t| t == target) {
            return Err(ReleaseCliError::PolicyRefused(format!(
                "tag '{}' already exists on public_release repository '{}/{}'",
                target.tag(),
                pub_repo.owner,
                pub_repo.name
            )));
        }
    }
    Ok(())
}

fn next_generation(
    state_dir: &Path,
    project_id: &str,
    version: &str,
    live_generation: Option<u32>,
) -> Result<u32, ReleaseCliError> {
    let ledger_path = state_dir.join("runs-ledger.db");
    let ledger_gen = if ledger_path.exists() {
        let ledger =
            RunsLedger::open(&ledger_path).map_err(|e| ReleaseCliError::Ledger(e.to_string()))?;
        ledger
            .latest_release_staging_record(project_id, version)
            .map_err(|e| ReleaseCliError::Ledger(e.to_string()))?
            .map(|r| r.generation.max(0) as u32)
    } else {
        None
    };

    let max_seen = match (ledger_gen, live_generation) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    Ok(max_seen.map_or(1, |g| g.saturating_add(1)))
}

fn resolve_operator_login(primary_owner: &str) -> String {
    if let Ok(val) = std::env::var("TSF_OPERATOR_LOGIN") {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if !primary_owner.trim().is_empty() {
        primary_owner.trim().to_string()
    } else {
        DEFAULT_OPERATOR_LOGIN.to_string()
    }
}

fn emit_dispatch_report(
    report: &ReleaseDispatchReport,
    as_json: bool,
) -> Result<(), ReleaseCliError> {
    if as_json {
        let rendered = serde_json::to_string_pretty(report)
            .map_err(|e| ReleaseCliError::Serialize(e.to_string()))?;
        println!("{rendered}");
    } else {
        println!(
            "{} {} v{} (gen {}, sha {}) -> workflow {}",
            report.action,
            report.project_id,
            report.version,
            report.generation,
            &report.source_sha[..report.source_sha.len().min(12)],
            report.workflow_id
        );
    }
    Ok(())
}

fn emit_status_report(
    report: &ReleaseStatusReport,
    as_json: bool,
) -> Result<(), ReleaseCliError> {
    if as_json {
        let rendered = serde_json::to_string_pretty(report)
            .map_err(|e| ReleaseCliError::Serialize(e.to_string()))?;
        println!("{rendered}");
    } else if report.entries.is_empty() {
        println!("no release staging candidates found for '{}'", report.project_id);
    } else {
        println!(
            "{:<12}  {:<4}  {:<10}  {:<14}  {:<8}  {:<8}  {:<8}  WORKFLOW_ID",
            "VERSION", "GEN", "STATE", "SHA", "PRIV_PR", "PUB_PR", "BUILD"
        );
        for e in &report.entries {
            println!(
                "{:<12}  {:<4}  {:<10}  {:<14}  {:<8}  {:<8}  {:<8}  {}",
                e.version,
                e.generation,
                e.state,
                &e.source_sha[..e.source_sha.len().min(12)],
                e.private_pr_number
                    .map(|n| format!("#{n}"))
                    .unwrap_or_else(|| "-".into()),
                e.public_pr_number
                    .map(|n| format!("#{n}"))
                    .unwrap_or_else(|| "-".into()),
                e.build_number
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "-".into()),
                e.workflow_id
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use tempfile::TempDir;
    use temporalio_client::ClientOptions;
    use temporalio_sdk::activities::{ActivityContext, ActivityError};
    use temporalio_sdk::testing::{
        EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
    };
    use temporalio_sdk::{Runtime, Worker, WorkerOptions};
    use tokio::task::LocalSet;
    use tsf_activities::{OrchestratorActivitiesImpl, ReleaseStagingExecutor};
    use tsf_workflows::activities::{
        ArchiveAndUploadTestFlightInput, ArchiveAndUploadTestFlightOutput,
        PollTestFlightProcessingInput, PollTestFlightProcessingOutput, StageReleaseMetadataInput,
        StageReleaseMetadataOutput, StageSpokenShelfDraftPrInput, StageSpokenShelfDraftPrOutput,
        TestFlightProcessingStatus, UpsertTestFlightWhatToTestInput,
        UpsertTestFlightWhatToTestOutput,
    };

    #[derive(Clone, Default)]
    struct MinimalStagingExecutor;

    impl ReleaseStagingExecutor for MinimalStagingExecutor {
        fn stage_release_metadata<'a>(
            &'a self,
            input: StageReleaseMetadataInput,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<StageReleaseMetadataOutput, ActivityError>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                Ok(StageReleaseMetadataOutput {
                    candidate_id: input.candidate_id,
                    skipped_empty_diff: false,
                    private_pr_number: Some(11),
                    private_pr_url: Some("https://github.com/mikeacjones/demo-ios/pull/11".into()),
                    private_pr_head_sha: Some(input.source_sha),
                    branch_name: Some(format!("tsf/stage-release-v{}", input.version)),
                    qa_test_plan_md: "## QA Plan".into(),
                    what_to_test_en_us: "Test plan".into(),
                    summary: "ok".into(),
                })
            })
        }

        fn archive_and_upload_testflight<'a>(
            &'a self,
            _ctx: ActivityContext,
            input: ArchiveAndUploadTestFlightInput,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<ArchiveAndUploadTestFlightOutput, ActivityError>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                Ok(ArchiveAndUploadTestFlightOutput {
                    candidate_id: input.candidate_id,
                    build_number: 1,
                    asc_build_id: Some("asc-1".into()),
                    upload_outcome_unknown: false,
                    succeeded: true,
                    fault_code: None,
                    summary: "ok".into(),
                })
            })
        }

        fn poll_testflight_processing<'a>(
            &'a self,
            _input: PollTestFlightProcessingInput,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<PollTestFlightProcessingOutput, ActivityError>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async {
                Ok(PollTestFlightProcessingOutput {
                    status: TestFlightProcessingStatus::Valid,
                    asc_build_id: Some("asc-1".into()),
                    detail: "valid".into(),
                })
            })
        }

        fn upsert_testflight_what_to_test<'a>(
            &'a self,
            input: UpsertTestFlightWhatToTestInput,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<UpsertTestFlightWhatToTestOutput, ActivityError>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                Ok(UpsertTestFlightWhatToTestOutput {
                    asc_build_id: input.asc_build_id,
                    localization_updated: true,
                    attached_internal_groups: vec!["g1".into()],
                    summary: "ok".into(),
                })
            })
        }

        fn stage_spokenshelf_draft_pr<'a>(
            &'a self,
            input: StageSpokenShelfDraftPrInput,
        ) -> Pin<
            Box<
                dyn Future<Output = Result<StageSpokenShelfDraftPrOutput, ActivityError>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                Ok(StageSpokenShelfDraftPrOutput {
                    candidate_id: input.candidate_id,
                    public_owner: input.primary_owner,
                    public_repo: "SpokenShelf".into(),
                    public_pr_number: 22,
                    public_pr_url: "https://github.com/mikeacjones/SpokenShelf/pull/22".into(),
                    public_head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                    public_tree_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                    branch_name: format!("release/v{}", input.version),
                    summary: "ok".into(),
                })
            })
        }
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgSign=false"])
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Operator")
            .env("GIT_AUTHOR_EMAIL", "mikeacjones@users.noreply.github.com")
            .env("GIT_COMMITTER_NAME", "Operator")
            .env("GIT_COMMITTER_EMAIL", "mikeacjones@users.noreply.github.com")
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    #[tokio::test]
    async fn ctl_release_stage_status_and_restage_dispatch_and_query_live_temporal_workflow() {
        let temp = TempDir::new().unwrap();
        let state_dir = temp.path().join("state");
        fs::create_dir_all(&state_dir).unwrap();

        let mirrors = BareMirrorStore::in_state_dir(&state_dir);
        let mirror_path = mirrors.repo_mirror_path("mikeacjones", "demo-ios").unwrap();
        fs::create_dir_all(&mirror_path).unwrap();
        git(&mirror_path, &["init", "--bare", "--initial-branch=main"]);

        let work = temp.path().join("work");
        fs::create_dir_all(&work).unwrap();
        git(&work, &["init", "--quiet", "--initial-branch=main"]);
        fs::write(work.join("README.md"), "demo\n").unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-m", "v1.0.0"]);
        git(&work, &["tag", "v1.0.0"]);
        fs::write(work.join("README.md"), "demo v1.0.1\n").unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-m", "next patch"]);
        let head_sha = git(&work, &["rev-parse", "HEAD"]);
        git(&work, &["remote", "add", "origin", mirror_path.to_str().unwrap()]);
        git(&work, &["push", "origin", "main", "refs/tags/v1.0.0"]);

        let projects_toml = r#"
version = 1

[[projects]]
project_id = "demo-ios"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-ios"
role = "primary"
"#;
        fs::write(state_dir.join("projects.toml"), projects_toml).unwrap();

        let env = WorkflowEnvironment::start_local(
            LocalWorkflowEnvironmentOptions::builder()
                .client_options(ClientOptions::new("factory").build())
                .server_executable(EphemeralExe::ExistingPath(
                    "/opt/homebrew/bin/temporal".into(),
                ))
                .build(),
        )
        .await
        .unwrap();
        let client = env.client().clone();
        let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

        let orch_impl = OrchestratorActivitiesImpl::default()
            .with_release_staging_executor(Arc::new(MinimalStagingExecutor));
        let opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .register_workflow::<ReleaseStagingWorkflow>()
            .unwrap()
            .register_activities(orch_impl)
            .build();
        let mut worker = Worker::new(&runtime, client.clone(), opts).unwrap();
        let sd = worker.shutdown_handle();

        let local = LocalSet::new();
        local
            .run_until(async move {
                let h = tokio::task::spawn_local(async move { worker.run().await });

                // 1. `stage --bump patch --skip-testflight` resolves `1.0.1` from `v1.0.0`!
                let stage_report = dispatch_release_stage(
                    &client,
                    &state_dir,
                    &ReleaseStageArgs {
                        project: "demo-ios".into(),
                        bump: Some("patch".into()),
                        version: None,
                        skip_testflight: true,
                        skip_public_pr: false,
                        json: true,
                    },
                )
                .await
                .unwrap();
                assert_eq!(stage_report.version, "1.0.1");
                assert_eq!(stage_report.generation, 1);
                assert_eq!(stage_report.source_sha, head_sha);
                assert_eq!(
                    stage_report.workflow_id,
                    "release-stage/mikeacjones/demo-ios/1.0.1"
                );

                let out = client
                    .get_workflow_handle::<ReleaseStagingWorkflow>(&stage_report.workflow_id)
                    .get_result(Default::default())
                    .await
                    .unwrap();
                assert_eq!(out.state, ReleaseStagingState::Staged);
                assert_eq!(out.private_pr_number, Some(11));
                assert_eq!(out.public_pr_number, Some(22));

                // 2. `status --version 1.0.1` queries live Temporal workflow status!
                let status_report = query_release_status(
                    &client,
                    &state_dir,
                    &ReleaseStatusArgs {
                        project: "demo-ios".into(),
                        version: Some("1.0.1".into()),
                        json: true,
                    },
                )
                .await
                .unwrap();
                assert_eq!(status_report.entries.len(), 1);
                assert_eq!(status_report.entries[0].state, "staged");
                assert_eq!(status_report.entries[0].private_pr_number, Some(11));
                assert_eq!(status_report.entries[0].public_pr_number, Some(22));

                // 3. `restage 1.0.1 --skip-testflight` increments generation to 2!
                let restage_report = dispatch_release_restage(
                    &client,
                    &state_dir,
                    &ReleaseRestageArgs {
                        project: "demo-ios".into(),
                        version: "1.0.1".into(),
                        skip_testflight: true,
                        skip_public_pr: false,
                        json: true,
                    },
                )
                .await
                .unwrap();
                assert_eq!(restage_report.generation, 2);
                let out2 = client
                    .get_workflow_handle::<ReleaseStagingWorkflow>(&restage_report.workflow_id)
                    .get_result(Default::default())
                    .await
                    .unwrap();
                assert_eq!(out2.generation, 2);
                assert_eq!(out2.state, ReleaseStagingState::Staged);

                sd();
                let _ = h.await;
            })
            .await;

        env.shutdown().await.unwrap();
    }

    #[test]
    fn inspect_primary_mirror_and_verify_tag_absent_sync_fresh_and_fail_closed() {
        use tsf_adapters::git_mirror::GitAuth;
        use tsf_adapters::ledger::BaseCheckCacheRow;

        let temp = TempDir::new().unwrap();
        let state_dir = temp.path().join("state");
        let remotes_dir = temp.path().join("remotes");
        let primary_remote = remotes_dir.join("primary.git");
        let public_remote = remotes_dir.join("public.git");
        fs::create_dir_all(&primary_remote).unwrap();
        fs::create_dir_all(&public_remote).unwrap();
        git(&primary_remote, &["init", "--bare", "--initial-branch=main"]);
        git(&public_remote, &["init", "--bare", "--initial-branch=main"]);

        let tsf_toml = "[git]\nbase_branch = \"main\"\n";
        let work_pri = temp.path().join("work_pri");
        fs::create_dir_all(&work_pri).unwrap();
        git(&work_pri, &["init", "--quiet", "--initial-branch=main"]);
        fs::write(work_pri.join(".tsf.toml"), tsf_toml).unwrap();
        fs::write(work_pri.join("README.md"), "v1.0.0\n").unwrap();
        git(&work_pri, &["add", "."]);
        git(&work_pri, &["commit", "-m", "v1.0.0"]);
        git(&work_pri, &["tag", "v1.0.0"]);
        git(&work_pri, &["remote", "add", "origin", primary_remote.to_str().unwrap()]);
        git(&work_pri, &["push", "origin", "main", "--tags"]);

        let work_pub = temp.path().join("work_pub");
        fs::create_dir_all(&work_pub).unwrap();
        git(&work_pub, &["init", "--quiet", "--initial-branch=main"]);
        fs::write(work_pub.join("README.md"), "public v1.0.0\n").unwrap();
        git(&work_pub, &["add", "."]);
        git(&work_pub, &["commit", "-m", "public v1.0.0"]);
        git(&work_pub, &["tag", "v1.0.0"]);
        git(&work_pub, &["remote", "add", "origin", public_remote.to_str().unwrap()]);
        git(&work_pub, &["push", "origin", "main", "--tags"]);

        // Warm both mirrors at v1.0.0.
        let mirrors = BareMirrorStore::in_state_dir(&state_dir);
        mirrors
            .sync_repo(&MirrorSyncRequest {
                owner: "mikeacjones".into(),
                repo: "demo-ios".into(),
                remote_url: primary_remote.to_str().unwrap().into(),
                auth: GitAuth::None,
                extra_refspecs: vec!["+refs/tags/*:refs/tags/*".into()],
                target_rev: None,
            })
            .unwrap();
        mirrors
            .sync_repo(&MirrorSyncRequest {
                owner: "mikeacjones".into(),
                repo: "demo-public".into(),
                remote_url: public_remote.to_str().unwrap().into(),
                auth: GitAuth::None,
                extra_refspecs: vec!["+refs/tags/*:refs/tags/*".into()],
                target_rev: None,
            })
            .unwrap();

        // Advance primary remote AND tag v1.1.0, and tag v1.1.1 on public_release remote!
        fs::write(work_pri.join("README.md"), "v1.1.0\n").unwrap();
        git(&work_pri, &["add", "."]);
        git(&work_pri, &["commit", "-m", "v1.1.0"]);
        git(&work_pri, &["tag", "v1.1.0"]);
        fs::write(work_pri.join("README.md"), "v1.1.1-dev\n").unwrap();
        git(&work_pri, &["add", "."]);
        git(&work_pri, &["commit", "-m", "next"]);
        let fresh_sha = git(&work_pri, &["rev-parse", "HEAD"]);
        git(&work_pri, &["push", "origin", "main", "--tags"]);

        git(&work_pub, &["tag", "v1.1.1"]);
        git(&work_pub, &["push", "origin", "--tags"]);

        // 1. inspect_primary_mirror fetches fresh commit SHA and fresh v1.1.0 tag!
        let (resolved_sha, base_branch, latest_tag, tags) =
            inspect_primary_mirror(&state_dir, "mikeacjones", "demo-ios").unwrap();
        assert_eq!(resolved_sha, fresh_sha);
        assert_eq!(base_branch, "main");
        assert_eq!(latest_tag.as_ref().map(SemverReleaseTag::tag), Some("v1.1.0"));

        let project = ProjectsConfig::from_toml_str(
            r#"
version = 1

[[projects]]
project_id = "demo-ios"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-ios"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-public"
role = "public_release"

[projects.public_sanitization]
include_paths = ["SpokenShelf/**"]
public_owned_paths = ["LICENSE", "README.md"]
forbidden_patterns = ["audiobookshelf-ios", ".tsf.toml"]
public_pages_urls = []
ingest_public_issues = false
"#,
        )
        .unwrap()
        .projects
        .remove(0);

        // 2. verify_tag_absent syncs public_release mirror fresh and catches existing v1.1.1 tag!
        let v111 = SemverReleaseTag::parse("v1.1.1").unwrap();
        let err = verify_tag_absent(&state_dir, &project, &tags, &v111)
            .expect_err("must catch freshly fetched public_release tag v1.1.1");
        assert!(err.to_string().contains("already exists on public_release"));

        // 3. list_semver_tags_in_mirror fails closed on a non-git directory!
        let bogus = temp.path().join("not-a-git-repo");
        fs::create_dir_all(&bogus).unwrap();
        assert!(list_semver_tags_in_mirror(&bogus).is_err());

        // 4. Missing public_release mirror fails closed (never silently assumes zero tags)!
        let pub_mirror = mirrors.repo_mirror_path("mikeacjones", "demo-public").unwrap();
        fs::remove_dir_all(&pub_mirror).unwrap();
        let v120 = SemverReleaseTag::parse("v1.2.0").unwrap();
        let missing_err = verify_tag_absent(&state_dir, &project, &tags, &v120)
            .expect_err("missing public_release mirror MUST fail closed");
        assert!(missing_err.to_string().contains("not found"));

        // 5. Failing base_check_cache entry in runs-ledger.db fails closed!
        let ledger = RunsLedger::open(state_dir.join("runs-ledger.db")).unwrap();
        ledger
            .put_base_check_cache(&BaseCheckCacheRow {
                repo: "mikeacjones/demo-ios".into(),
                base_sha: fresh_sha,
                check_config_sha: sha256_hex(tsf_toml.as_bytes()),
                passed: false,
                failing_step: Some("xcodebuild-test".into()),
                failure_sig_hash: Some("cafebabe".into()),
                run_ulid: "01BASEFAIL".into(),
                recorded_at_ms: 1_796_920_000_000,
                platform_fingerprint: None,
            })
            .unwrap();
        let base_err = inspect_primary_mirror(&state_dir, "mikeacjones", "demo-ios")
            .expect_err("failing cached base Check MUST fail closed");
        assert!(base_err.to_string().contains("xcodebuild-test"));
    }
}
