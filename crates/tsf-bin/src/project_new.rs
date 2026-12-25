//! Two-stage zero-repository greenfield Project inception CLI (`tsf ctl project new`,
//! Spec §2.1 #5, ADR-0011, `#35`).

use std::io::{self, BufRead, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::fill as random_fill;
use clap::Args;
use serde::{Deserialize, Serialize};
use temporalio_client::{
    Client, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use tsf_policy::config::RunnerPool;
use tsf_policy::id::RunId;
use tsf_policy::inception::{
    InceptionOwner, InceptionVisibility, resolve_inception_slug_choice,
    workitem_inception_workflow_id,
};
use tsf_policy::mcp::SlugOption;
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::workitem::{
    InceptionWorkflowSpec, PickInceptionSlugSignal, WorkItemWorkflow, WorkItemWorkflowInput,
    WorkItemWorkflowSnapshot,
};
use tsf_workflows::{COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

use crate::project::ProjectCliError;
use crate::temporal::connect_temporal_client;

/// Arguments for `tsf ctl project new "<idea>" [--owner mikeacjones|temporal-sa] [--visibility private|public] [--pool linux-standard|linux-heavy|macos-xcode] [--yes]`.
#[derive(Debug, Clone, Args)]
pub struct ProjectNewArgs {
    /// Raw project idea / prompt describing what to bootstrap.
    pub idea: String,

    /// Target GitHub owner (`mikeacjones` or `temporal-sa`).
    #[arg(long, default_value = "mikeacjones")]
    pub owner: InceptionOwner,

    /// Repository visibility (`private` or `public`).
    #[arg(long, default_value = "private")]
    pub visibility: InceptionVisibility,

    /// Default Runner pool seeded in `.tsf.toml` (`linux-standard`, `linux-heavy`, or `macos-xcode`).
    #[arg(long, default_value = "linux-standard")]
    pub pool: RunnerPool,

    /// Automatically pick candidate `#1` without interactive prompt confirmation.
    #[arg(long)]
    pub yes: bool,

    /// Emit structured JSON instead of human-readable status output.
    #[arg(long)]
    pub json: bool,

    /// Temporal envconfig profile name (default: `factory`).
    #[arg(long, default_value = "factory")]
    pub profile: String,

    /// Explicit Temporal gRPC server address (overrides `--profile`).
    #[arg(long)]
    pub address: Option<String>,

    /// Explicit Temporal namespace (defaults to profile namespace or `factory`).
    #[arg(long)]
    pub namespace: Option<String>,

    /// Optional explicit ULID/ID for `workitem/inception/<id>` (auto-generated when omitted).
    #[arg(long)]
    pub inception_id: Option<String>,
}

/// Final structured report returned by `tsf ctl project new`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewProjectReport {
    pub inception_id: String,
    pub workflow_id: String,
    pub owner: InceptionOwner,
    pub visibility: InceptionVisibility,
    #[serde(default)]
    pub pool: RunnerPool,
    pub auto_accepted: bool,
    pub candidates: Vec<SlugOption>,
    pub selected_slug: String,
    pub selected_rationale: String,
    pub project_id: String,
    pub repo_url: String,
    pub seed_commit_sha: String,
    pub mirror_path: String,
    pub wayfinder_issue_number: u64,
    pub wayfinder_issue_url: String,
}

fn mint_inception_ulid() -> Result<String, ProjectCliError> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut rand_bytes = [0u8; 10];
    random_fill(&mut rand_bytes)
        .map_err(|_| ProjectCliError::Inception("CSPRNG failure minting inception ULID".into()))?;
    let mut random_80: u128 = 0;
    for b in rand_bytes {
        random_80 = (random_80 << 8) | u128::from(b);
    }
    Ok(RunId::from_parts(now_ms, random_80).to_string())
}

/// Connect to Temporal and execute `tsf ctl project new` end-to-end.
pub async fn execute_project_new(args: ProjectNewArgs) -> Result<(), ProjectCliError> {
    let client = connect_temporal_client(
        args.address.as_deref(),
        args.namespace.as_deref(),
        &args.profile,
    )
    .await
    .map_err(|e| ProjectCliError::Temporal(e.to_string()))?;

    let emit_json = args.json;
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let report = if emit_json {
        // Keep stdout purely structured JSON by writing interactive prompts to stderr.
        let mut err_out = io::stderr();
        run_project_new_with_io(
            &client,
            &args,
            WorkflowTimingConfig::default(),
            &mut reader,
            &mut err_out,
        )
        .await?
    } else {
        let mut std_out = io::stdout();
        run_project_new_with_io(
            &client,
            &args,
            WorkflowTimingConfig::default(),
            &mut reader,
            &mut std_out,
        )
        .await?
    };

    if emit_json {
        let rendered = serde_json::to_string_pretty(&report)
            .map_err(|e| ProjectCliError::Serialize(e.to_string()))?;
        println!("{rendered}");
    } else {
        print_new_project_report(&report);
    }
    Ok(())
}

/// Testable two-stage greenfield inception driver accepting arbitrary reader/writer streams.
pub async fn run_project_new_with_io<R: BufRead, W: Write>(
    client: &Client,
    args: &ProjectNewArgs,
    timing: WorkflowTimingConfig,
    input_reader: &mut R,
    prompt_writer: &mut W,
) -> Result<NewProjectReport, ProjectCliError> {
    if args.idea.trim().is_empty() {
        return Err(ProjectCliError::Inception(
            "project idea must not be empty".into(),
        ));
    }

    let inception_id = match &args.inception_id {
        Some(explicit) if !explicit.trim().is_empty() => explicit.trim().to_string(),
        _ => mint_inception_ulid()?,
    };
    let workflow_id = workitem_inception_workflow_id(&inception_id);

    let wf_input = WorkItemWorkflowInput {
        workitem_id: workflow_id.clone(),
        project_id: "_inception".into(),
        owner: args.owner.as_str().to_string(),
        repo: "_inception".into(),
        kind: WorkItemKind::Inception,
        timing,
        coordinator_workflow_id: Some(COORDINATOR_WORKFLOW_ID.into()),
        enable_check_execution: false,
        enable_implement_execution: false,
        enable_rework_execution: false,
        autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
        default_pool: args.pool,
        max_project_workitems: 2,
        operator_login: "mikeacjones".into(),
        base_branch: "main".into(),
        branch_prefix: String::new(),
        continue_as_new_event_threshold: None,
        carried_state: None,
        inception: Some(InceptionWorkflowSpec {
            inception_id: inception_id.clone(),
            idea: args.idea.clone(),
            owner: args.owner,
            visibility: args.visibility,
            auto_accept_first: args.yes,
            pool: args.pool,
        }),
        enable_explore_execution: false,
        explore_auto_ready: false,
    };

    let handle = client
        .start_workflow(
            WorkItemWorkflow::run,
            wf_input,
            WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, workflow_id.clone()).build(),
        )
        .await
        .map_err(|e| {
            ProjectCliError::Temporal(format!("failed to start '{workflow_id}': {e}"))
        })?;

    if !args.yes {
        writeln!(
            prompt_writer,
            "Started {workflow_id} — running Stage 1 live slug discovery..."
        )?;
        prompt_writer.flush()?;

        let parked_snap = loop {
            let snap: WorkItemWorkflowSnapshot = handle
                .query(
                    WorkItemWorkflow::snapshot,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .map_err(|e| {
                    ProjectCliError::Temporal(format!("failed to query '{workflow_id}': {e}"))
                })?;

            if snap.phase_label == "awaiting_slug_choice" || snap.halted || snap.closed {
                break snap;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };

        if parked_snap.halted || parked_snap.closed {
            let detail = parked_snap
                .inception
                .and_then(|st| st.error_detail)
                .unwrap_or_else(|| {
                    format!(
                        "workflow terminated early in phase '{}'",
                        parked_snap.phase_label
                    )
                });
            return Err(ProjectCliError::Inception(format!(
                "{workflow_id} failed during Stage 1: {detail}"
            )));
        }

        let inc_snap = parked_snap.inception.ok_or_else(|| {
            ProjectCliError::Inception(format!("{workflow_id} missing Stage 1 inception snapshot"))
        })?;

        writeln!(
            prompt_writer,
            "\nProposed available repository slugs for {} ({}):",
            args.owner, args.visibility
        )?;
        for (idx, opt) in inc_snap.candidates.iter().enumerate() {
            writeln!(
                prompt_writer,
                "  [{}] {}/{} — {}",
                idx + 1,
                args.owner,
                opt.slug,
                opt.rationale
            )?;
        }
        write!(prompt_writer, "Select slug [1/2/3 or exact slug]: ")?;
        prompt_writer.flush()?;

        let picked = loop {
            let mut line = String::new();
            let bytes_read = input_reader.read_line(&mut line)?;
            if bytes_read == 0 {
                let _ = handle
                    .signal(
                        WorkItemWorkflow::close,
                        (),
                        WorkflowSignalOptions::default(),
                    )
                    .await;
                return Err(ProjectCliError::Inception(format!(
                    "aborted '{workflow_id}' (EOF while awaiting slug selection)"
                )));
            }

            match resolve_inception_slug_choice(line.trim(), &inc_snap.candidates) {
                Ok(chosen) => break chosen,
                Err(msg) => {
                    write!(
                        prompt_writer,
                        "Invalid selection ({msg}). Select slug [1/2/3 or exact slug]: "
                    )?;
                    prompt_writer.flush()?;
                }
            }
        };

        handle
            .signal(
                WorkItemWorkflow::pick_inception_slug,
                PickInceptionSlugSignal {
                    choice: picked.slug,
                },
                WorkflowSignalOptions::default(),
            )
            .await
            .map_err(|e| {
                ProjectCliError::Temporal(format!(
                    "failed to send slug selection to '{workflow_id}': {e}"
                ))
            })?;
    }

    let final_snap: WorkItemWorkflowSnapshot =
        handle.get_result(Default::default()).await.map_err(|e| {
            ProjectCliError::Temporal(format!("'{workflow_id}' execution error: {e}"))
        })?;

    let inc_final = final_snap.inception.ok_or_else(|| {
        ProjectCliError::Inception(format!("{workflow_id} completed without inception state"))
    })?;

    if final_snap.halted {
        let detail = inc_final
            .error_detail
            .unwrap_or_else(|| "ProvisionRepository halted".into());
        return Err(ProjectCliError::Inception(format!(
            "{workflow_id} failed during Stage 2 ProvisionRepository: {detail}"
        )));
    }

    let prov = inc_final.provisioned.ok_or_else(|| {
        let detail = inc_final
            .error_detail
            .unwrap_or_else(|| format!("phase='{}'", final_snap.phase_label));
        ProjectCliError::Inception(format!(
            "{workflow_id} finished without provisioned repository output ({detail})"
        ))
    })?;

    Ok(NewProjectReport {
        inception_id,
        workflow_id,
        owner: args.owner,
        visibility: args.visibility,
        pool: args.pool,
        auto_accepted: args.yes,
        candidates: inc_final.candidates,
        selected_slug: prov.slug.clone(),
        selected_rationale: inc_final.selected_rationale.unwrap_or_default(),
        project_id: prov.project_id,
        repo_url: prov.repo_url,
        seed_commit_sha: prov.seed_commit_sha,
        mirror_path: prov.mirror_path,
        wayfinder_issue_number: prov.wayfinder_issue_number,
        wayfinder_issue_url: prov.wayfinder_issue_url,
    })
}

fn print_new_project_report(report: &NewProjectReport) {
    println!(
        "provisioned project '{}' ({}/{}, visibility={})",
        report.project_id, report.owner, report.selected_slug, report.visibility
    );
    println!("  workflow:   {}", report.workflow_id);
    println!("  repository: {}", report.repo_url);
    println!("  seed_sha:   {}", report.seed_commit_sha);
    println!("  mirror:     {}", report.mirror_path);
    println!(
        "  issue #1:   {} (wayfinder:map)",
        report.wayfinder_issue_url
    );
}
