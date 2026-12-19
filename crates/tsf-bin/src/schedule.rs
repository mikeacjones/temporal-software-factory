//! Atomic Temporal Schedule reconciler (`WorkflowService::create_schedule` / `update_schedule` with
//! `catchup_window = 2h`, `ScheduleOverlapPolicy::Skip`, `15m` jitter, `paused = !schedules_enabled`)
//! and `tsf ctl schedule {list,trigger,pause,resume}` operator subcommands
//! (`#50` AC 2, Spec §1.2, §1.4, §3.1, ADR-0012).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Subcommand};
use futures::TryStreamExt as _;
use serde::{Deserialize, Serialize};
use temporalio_client::grpc::WorkflowService;
use temporalio_client::schedules::{
    ListSchedulesOptions, ScheduleError, ScheduleOverlapPolicy,
};
use temporalio_client::tonic::{Code, Request};
use temporalio_client::{Client, NamespacedClient as _, WorkflowStartOptions};
use temporalio_common::WorkflowDefinition as _;
use temporalio_common::data_converters::{
    SerializationContextData, WorkflowSerializationContext,
};
use temporalio_common::protos::temporal::api::{
    common::v1 as common_proto,
    schedule::v1 as schedule_proto,
    taskqueue::v1 as taskqueue_proto,
    workflow::v1 as workflow_proto,
    workflowservice::v1::{CreateScheduleRequest, UpdateScheduleRequest},
};
use thiserror::Error;
use tsf_activities::webhook::ProjectScheduleReconciler;
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{GitHubAppClient, TokenScope};
use tsf_adapters::keychain::{KeychainError, default_state_dir};
use tsf_adapters::time::{current_unix_ms, current_unix_secs};
use tsf_policy::config::{
    ConfigError, ProjectsConfig, RepoConfig, RepoRole, ScheduleTask, ScheduledTicketPolicy,
};
use tsf_policy::readiness::{
    DesiredProjectSchedule, parse_project_schedule_id, plan_project_schedule_reconciliation,
    project_schedule_id,
};
use tsf_workflows::scheduled::{
    ScheduledExploreInput, ScheduledRatchetInput, ScheduledRetroInput, ScheduledScoutInput,
    ScheduledTaskKind, ScheduledTriggerInput, ScheduledTriggerWorkflow,
    ScheduledUpstreamWatchInput,
};
use tsf_workflows::{ORCHESTRATOR_TASK_QUEUE, WorkflowTimingConfig};

use crate::temporal::{TemporalConnectError, connect_temporal_client};

#[derive(Debug, Error)]
pub enum ScheduleCliError {
    #[error("{0}")]
    Config(#[from] ConfigError),

    #[error("state-dir error: {0}")]
    StateDir(#[from] KeychainError),

    #[error("{0}")]
    TemporalConnect(#[from] TemporalConnectError),

    #[error("Temporal schedule RPC failed for '{schedule_id}': {message}")]
    TemporalRpc {
        schedule_id: String,
        message: String,
    },

    #[error("schedule '{0}' not found")]
    NotFound(String),

    #[error("ambiguous schedule '{schedule_name}' in project '{project_id}': matches {matches:?}; specify `<project> <repo> <name>` or full `tsf-sched/<project>/<repo>/<name>`")]
    AmbiguousTarget {
        project_id: String,
        schedule_name: String,
        matches: Vec<String>,
    },

    #[error("{0}")]
    PolicyRefused(String),

    #[error("failed to serialize JSON: {0}")]
    Serialize(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Args)]
pub struct ScheduleArgs {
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
    pub command: ScheduleCommands,
}

#[derive(Debug, Subcommand)]
pub enum ScheduleCommands {
    /// List Temporal Schedules (`tsf-sched/<project>/<repo>/<name>` and `sched/_factory/*`).
    List(ScheduleListArgs),

    /// Immediately trigger one execution of a Temporal Schedule (`tsf-sched/...` or `<project> <name>`).
    Trigger(ScheduleTriggerArgs),

    /// Force a one-shot reassessment of an `upstream_watch` schedule against the current or specified release version.
    Reassess(ScheduleReassessArgs),

    /// Drain/resume any `retryable` or unpublished `assessed` upstream watch row without re-polling upstream.
    Retry(ScheduleRetryArgs),

    /// Pause a Temporal Schedule (`tsf-sched/...` or `<project> <name>`).
    Pause(SchedulePauseArgs),

    /// Resume a paused Temporal Schedule (`tsf-sched/...` or `<project> <name>`).
    Resume(ScheduleResumeArgs),
}

#[derive(Debug, Clone, Args)]
pub struct ScheduleListArgs {
    /// Filter schedules to a single enrolled Project ID.
    #[arg(long)]
    pub project: Option<String>,

    /// Reconcile `projects.toml` + `.tsf.toml` `[[schedules]]` into Temporal before listing.
    #[arg(long)]
    pub reconcile: bool,

    /// Emit structured JSON instead of a human-readable table.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ScheduleTriggerArgs {
    /// Schedule identifier: `<schedule_id>` (`tsf-sched/<project>/<repo>/<name>`),
    /// `<project> <name>`, or `<project> <repo> <name>`.
    #[arg(required = true, num_args = 1..=3)]
    pub target: Vec<String>,

    /// Emit structured JSON instead of human-readable status.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ScheduleReassessArgs {
    /// Schedule identifier: `<schedule_id>` (`tsf-sched/<project>/<repo>/<name>`),
    /// `<project> <name>`, or `<project> <repo> <name>`.
    #[arg(required = true, num_args = 1..=3)]
    pub target: Vec<String>,

    /// Optional explicit upstream version/tag to reassess (defaults to latest recorded release).
    #[arg(long)]
    pub version: Option<String>,

    /// Emit structured JSON instead of human-readable status.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ScheduleRetryArgs {
    /// Schedule identifier: `<schedule_id>` (`tsf-sched/<project>/<repo>/<name>`),
    /// `<project> <name>`, or `<project> <repo> <name>`.
    #[arg(required = true, num_args = 1..=3)]
    pub target: Vec<String>,

    /// Emit structured JSON instead of human-readable status.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct SchedulePauseArgs {
    /// Schedule identifier: `<schedule_id>` (`tsf-sched/<project>/<repo>/<name>`),
    /// `<project> <name>`, or `<project> <repo> <name>`.
    #[arg(required = true, num_args = 1..=3)]
    pub target: Vec<String>,

    /// Optional operator note recorded in Temporal Schedule state.
    #[arg(long)]
    pub note: Option<String>,

    /// Emit structured JSON instead of human-readable status.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct ScheduleResumeArgs {
    /// Schedule identifier: `<schedule_id>` (`tsf-sched/<project>/<repo>/<name>`),
    /// `<project> <name>`, or `<project> <repo> <name>`.
    #[arg(required = true, num_args = 1..=3)]
    pub target: Vec<String>,

    /// Optional operator note recorded in Temporal Schedule state.
    #[arg(long)]
    pub note: Option<String>,

    /// Bypass `projects.toml` `schedules_enabled = false` check (operator override).
    #[arg(long)]
    pub force: bool,

    /// Emit structured JSON instead of human-readable status.
    #[arg(long)]
    pub json: bool,
}

/// Live [`ProjectScheduleReconciler`] refreshing the repository's bare git mirror and
/// atomically reconciling `.tsf.toml` `[[schedules]]` into Temporal Schedules whenever a
/// `base_branch` push touches `.tsf.toml`.
pub struct TemporalProjectScheduleReconciler {
    client: Client,
    state_dir: PathBuf,
    github: Option<Arc<GitHubAppClient>>,
    git_remote_base_url: Option<String>,
}

impl TemporalProjectScheduleReconciler {
    pub fn new(client: Client, state_dir: PathBuf) -> Self {
        Self {
            client,
            state_dir,
            github: None,
            git_remote_base_url: None,
        }
    }

    pub fn with_github(mut self, github: Arc<GitHubAppClient>) -> Self {
        self.github = Some(github);
        self
    }

    pub fn with_git_remote_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.git_remote_base_url = Some(base_url.into());
        self
    }
}

impl ProjectScheduleReconciler for TemporalProjectScheduleReconciler {
    fn reconcile_for_base_push<'a>(
        &'a self,
        project_id: &'a str,
        owner: &'a str,
        repo: &'a str,
        after_sha: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let (remote_url, auth) = if let Some(base) = &self.git_remote_base_url {
                (
                    format!("{}/{owner}/{repo}.git", base.trim_end_matches('/')),
                    GitAuth::None,
                )
            } else if let Some(gh) = &self.github {
                let scope = TokenScope::for_repo(repo).with_permission("contents", "read");
                let git_auth = match gh
                    .installation_token(owner, &scope, current_unix_secs())
                    .await
                {
                    Ok(tok) => GitAuth::https_bearer_token(&*tok),
                    Err(_) => GitAuth::None,
                };
                (
                    format!("https://github.com/{owner}/{repo}.git"),
                    git_auth,
                )
            } else {
                (
                    format!("https://github.com/{owner}/{repo}.git"),
                    GitAuth::None,
                )
            };

            let state_dir_cl = self.state_dir.clone();
            let owner_cl = owner.to_string();
            let repo_cl = repo.to_string();
            let target_rev = after_sha
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.chars().all(|c| c == '0'))
                .map(str::to_string);
            let _ = tokio::task::spawn_blocking(move || {
                let mirrors = BareMirrorStore::in_state_dir(&state_dir_cl);
                mirrors.sync_repo(&MirrorSyncRequest {
                    owner: owner_cl,
                    repo: repo_cl,
                    remote_url,
                    auth,
                    extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
                    target_rev,
                })
            })
            .await;

            reconcile_project_schedules(&self.client, &self.state_dir, Some(project_id))
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }
}

/// Summary report returned by [`reconcile_project_schedules`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleReconcileReport {
    pub created: Vec<String>,
    pub updated: Vec<String>,
    pub deleted: Vec<String>,
    pub skipped_unsupported: Vec<String>,
}

/// Listed Temporal Schedule summary returned by `tsf ctl schedule list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedScheduleEntry {
    pub schedule_id: String,
    pub project_id: Option<String>,
    pub repo_name: Option<String>,
    pub schedule_name: Option<String>,
    pub workflow_type: Option<String>,
    pub paused: bool,
    pub note: Option<String>,
    pub recent_actions: usize,
}

/// Outcome report emitted by `tsf ctl schedule {trigger,reassess,retry,pause,resume}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleMutationReport {
    pub schedule_id: String,
    pub action: String,
    pub paused: Option<bool>,
}

/// Atomically reconcile `.tsf.toml` `[[schedules]]` across enrolled Projects in `<state_dir>/projects.toml`
/// into Temporal Schedules (`tsf-sched/<project>/<repo>/<name>`) via `WorkflowService::create_schedule`
/// / `WorkflowService::update_schedule` so `catchup_window = 2h` (`7200s`), `ScheduleOverlapPolicy::Skip`,
/// `15m` jitter (`900s`), `timezone`, and `paused = !project.enabled || !project.schedules_enabled`
/// are applied atomically in a single gRPC request (ADR-0012, `#50` AC 2).
///
/// If `<state_dir>/projects.toml` does not exist yet, returns an empty report without touching
/// `_factory` maintenance schedules.
pub async fn reconcile_project_schedules(
    client: &Client,
    state_dir: &Path,
    project_filter: Option<&str>,
) -> Result<ScheduleReconcileReport, ScheduleCliError> {
    let projects_path = state_dir.join("projects.toml");
    if !projects_path.exists() {
        return Ok(ScheduleReconcileReport::default());
    }
    let raw_projects = fs::read_to_string(&projects_path)?;
    let projects_cfg = ProjectsConfig::from_toml_str(&raw_projects)?;
    let mirror_store = BareMirrorStore::in_state_dir(state_dir);

    let mut desired: Vec<DesiredProjectSchedule> = Vec::new();
    let mut ticket_policy_overrides: BTreeMap<String, Option<ScheduledTicketPolicy>> =
        BTreeMap::new();
    let mut all_watch_configs: BTreeMap<String, tsf_policy::config::UpstreamWatchConfig> =
        BTreeMap::new();
    let skipped_unsupported: Vec<String> = Vec::new();
    let mut missing_mirror_projects: Vec<(String, String)> = Vec::new();

    for project in &projects_cfg.projects {
        if let Some(filter) = project_filter
            && project.project_id != filter
        {
            continue;
        }
        for repo in &project.repos {
            if !matches!(repo.role, RepoRole::Primary | RepoRole::CompanionWorking) {
                continue;
            }
            let Some(bytes) = mirror_store
                .read_blob(&repo.owner, &repo.name, "HEAD", ".tsf.toml")
                .ok()
                .flatten()
            else {
                tracing::warn!(
                    project_id = %project.project_id,
                    repo = %repo.full_name(),
                    "skipping schedule reconciliation for working repo without synced bare mirror"
                );
                missing_mirror_projects.push((project.project_id.clone(), repo.name.clone()));
                continue;
            };
            let Ok(raw_toml) = String::from_utf8(bytes) else {
                tracing::warn!(
                    project_id = %project.project_id,
                    repo = %repo.full_name(),
                    "skipping schedule reconciliation for non-UTF-8 .tsf.toml"
                );
                missing_mirror_projects.push((project.project_id.clone(), repo.name.clone()));
                continue;
            };
            let repo_cfg = RepoConfig::from_toml_str(&raw_toml)?;
            repo_cfg.validate_against_project(project)?;

            let mut watch_configs: BTreeMap<String, tsf_policy::config::UpstreamWatchConfig> =
                BTreeMap::new();
            for sched in &repo_cfg.schedules {
                let d =
                    DesiredProjectSchedule::from_configs(project, &repo.owner, &repo.name, sched);
                match sched.task {
                    ScheduleTask::Scout
                    | ScheduleTask::Explore
                    | ScheduleTask::Retro
                    | ScheduleTask::Ratchet => {
                        ticket_policy_overrides.insert(d.schedule_id.clone(), sched.ticket_policy);
                        desired.push(d);
                    }
                    ScheduleTask::UpstreamWatch => {
                        if let Some(watch_cfg) = sched.watch.clone() {
                            ticket_policy_overrides
                                .insert(d.schedule_id.clone(), sched.ticket_policy);
                            watch_configs.insert(d.schedule_id.clone(), watch_cfg);
                            desired.push(d);
                        }
                    }
                }
            }
            all_watch_configs.extend(watch_configs);
        }
    }

    let summaries = client
        .list_schedules(ListSchedulesOptions::default())
        .try_collect::<Vec<_>>()
        .await
        .map_err(|e| ScheduleCliError::TemporalRpc {
            schedule_id: "*".into(),
            message: e.to_string(),
        })?;

    let existing_ids: BTreeSet<String> = summaries
        .into_iter()
        .map(|s| s.schedule_id().to_string())
        .filter(|id| {
            let Some(parsed) = parse_project_schedule_id(id) else {
                // Keep non-project IDs in the set so `plan_project_schedule_reconciliation`
                // proves it ignores `_factory` schedules (`sched/_factory/*`).
                return true;
            };
            if skipped_unsupported.contains(id) {
                return false;
            }
            if missing_mirror_projects
                .iter()
                .any(|(p, r)| p == &parsed.project_id && r == &parsed.repo_name)
            {
                return false;
            }
            true
        })
        .collect();

    let plan = plan_project_schedule_reconciliation(&desired, &existing_ids, project_filter);
    let mut report = ScheduleReconcileReport {
        skipped_unsupported,
        ..Default::default()
    };

    for del_id in plan.to_delete {
        match client
            .get_schedule_handle(&del_id)
            .delete(Default::default())
            .await
        {
            Ok(()) => report.deleted.push(del_id),
            Err(ScheduleError::Rpc(status)) if status.code() == Code::NotFound => {}
            Err(err) => {
                return Err(ScheduleCliError::TemporalRpc {
                    schedule_id: del_id,
                    message: err.to_string(),
                });
            }
        }
    }

    for item in plan.to_create.into_iter().chain(plan.to_update) {
        let raw_override = ticket_policy_overrides
            .get(&item.schedule_id)
            .copied()
            .flatten();
        let watch_cfg = all_watch_configs.get(&item.schedule_id).cloned();
        let trigger_input = build_scheduled_trigger_input(&item, raw_override, watch_cfg)?;
        let proto_sched = build_atomic_schedule_proto(client, &item, &trigger_input).await?;
        let mut svc_client = client.clone();

        let create_req = CreateScheduleRequest {
            namespace: client.namespace(),
            schedule_id: item.schedule_id.clone(),
            schedule: Some(proto_sched.clone()),
            initial_patch: None,
            identity: client.identity(),
            request_id: format!("tsf-sched-create-{}-{}", item.schedule_id, current_unix_ms()),
            ..Default::default()
        };

        match WorkflowService::create_schedule(&mut svc_client, Request::new(create_req)).await {
            Ok(_) => {
                report.created.push(item.schedule_id);
            }
            Err(status) if status.code() == Code::AlreadyExists => {
                let update_req = UpdateScheduleRequest {
                    namespace: client.namespace(),
                    schedule_id: item.schedule_id.clone(),
                    schedule: Some(proto_sched),
                    identity: client.identity(),
                    request_id: format!(
                        "tsf-sched-update-{}-{}",
                        item.schedule_id,
                        current_unix_ms()
                    ),
                    ..Default::default()
                };
                WorkflowService::update_schedule(&mut svc_client, Request::new(update_req))
                    .await
                    .map_err(|err| ScheduleCliError::TemporalRpc {
                        schedule_id: item.schedule_id.clone(),
                        message: err.to_string(),
                    })?;
                report.updated.push(item.schedule_id);
            }
            Err(status) => {
                return Err(ScheduleCliError::TemporalRpc {
                    schedule_id: item.schedule_id,
                    message: status.to_string(),
                });
            }
        }
    }

    Ok(report)
}

fn build_scheduled_trigger_input(
    item: &DesiredProjectSchedule,
    schedule_ticket_policy_override: Option<ScheduledTicketPolicy>,
    watch_cfg: Option<tsf_policy::config::UpstreamWatchConfig>,
) -> Result<ScheduledTriggerInput, ScheduleCliError> {
    let task_kind = match item.task {
        ScheduleTask::Scout => ScheduledTaskKind::Scout(ScheduledScoutInput {
            owner: item.owner.clone(),
            repo: item.repo_name.clone(),
            prompt_file: item.prompt_file.clone(),
            pool: item.pool,
            ticket_policy: schedule_ticket_policy_override,
            manual_trigger: false,
        }),
        ScheduleTask::Explore => ScheduledTaskKind::Explore(ScheduledExploreInput {
            owner: item.owner.clone(),
            repo: item.repo_name.clone(),
            prompt_file: item.prompt_file.clone(),
            pool: item.pool,
            ticket_policy: schedule_ticket_policy_override,
            manual_trigger: false,
        }),
        ScheduleTask::Retro => ScheduledTaskKind::Retro(ScheduledRetroInput {
            owner: item.owner.clone(),
            repo: item.repo_name.clone(),
            trigger_label: format!("schedule:{}", item.schedule_name),
            prompt_file: (!item.prompt_file.is_empty()).then(|| item.prompt_file.clone()),
            pool: Some(item.pool),
            is_scheduled_tick: true,
            manual_trigger: false,
        }),
        ScheduleTask::Ratchet => ScheduledTaskKind::Ratchet(ScheduledRatchetInput {
            owner: item.owner.clone(),
            repo: item.repo_name.clone(),
            climb_name: if item.climb.trim().is_empty() {
                item.schedule_name.clone()
            } else {
                item.climb.clone()
            },
            prompt_file: (!item.prompt_file.is_empty()).then(|| item.prompt_file.clone()),
            pool: Some(item.pool),
            manual_trigger: false,
        }),
        ScheduleTask::UpstreamWatch => {
            let watch = watch_cfg.ok_or_else(|| {
                ScheduleCliError::PolicyRefused(format!(
                    "upstream_watch schedule '{}' missing [schedules.watch] configuration",
                    item.schedule_id
                ))
            })?;
            ScheduledTaskKind::UpstreamWatch(ScheduledUpstreamWatchInput {
                owner: item.owner.clone(),
                repo: item.repo_name.clone(),
                prompt_file: item.prompt_file.clone(),
                pool: item.pool,
                ticket_policy: schedule_ticket_policy_override,
                watch,
                manual_trigger: false,
                force_reassess: false,
                target_version: None,
                retry_only: false,
            })
        }
    };

    Ok(ScheduledTriggerInput {
        schedule_name: item.schedule_name.clone(),
        project_id: item.project_id.clone(),
        task_kind,
        timing: WorkflowTimingConfig::production(),
    })
}

async fn build_atomic_schedule_proto(
    client: &Client,
    item: &DesiredProjectSchedule,
    trigger_input: &ScheduledTriggerInput,
) -> Result<schedule_proto::Schedule, ScheduleCliError> {
    let payloads = client
        .data_converter()
        .to_payloads(
            &SerializationContextData::Workflow(WorkflowSerializationContext::new()),
            trigger_input,
        )
        .await
        .map_err(|e| ScheduleCliError::TemporalRpc {
            schedule_id: item.schedule_id.clone(),
            message: format!("payload encoding failed: {e}"),
        })?;

    let spec = schedule_proto::ScheduleSpec {
        cron_string: vec![item.cron.clone()],
        timezone_name: item.timezone.clone(),
        jitter: Duration::from_secs(item.jitter_secs).try_into().ok(),
        ..Default::default()
    };

    let action = schedule_proto::ScheduleAction {
        action: Some(schedule_proto::schedule_action::Action::StartWorkflow(
            workflow_proto::NewWorkflowExecutionInfo {
                workflow_id: item.workflow_id_prefix.clone(),
                workflow_type: Some(common_proto::WorkflowType {
                    name: ScheduledTriggerWorkflow::run.name().to_string(),
                }),
                task_queue: Some(taskqueue_proto::TaskQueue {
                    name: ORCHESTRATOR_TASK_QUEUE.to_string(),
                    ..Default::default()
                }),
                input: Some(common_proto::Payloads { payloads }),
                ..Default::default()
            },
        )),
    };

    let policies = schedule_proto::SchedulePolicies {
        overlap_policy: ScheduleOverlapPolicy::Skip as i32,
        catchup_window: Duration::from_secs(item.catchup_window_secs)
            .try_into()
            .ok(),
        pause_on_failure: false,
        keep_original_workflow_id: false,
    };

    let state = schedule_proto::ScheduleState {
        paused: item.paused,
        notes: item.note.clone(),
        ..Default::default()
    };

    Ok(schedule_proto::Schedule {
        spec: Some(spec),
        action: Some(action),
        policies: Some(policies),
        state: Some(state),
    })
}

/// Dispatch `tsf ctl schedule {list,trigger,pause,resume}`.
pub async fn run_ctl_schedule(args: ScheduleArgs) -> Result<(), ScheduleCliError> {
    let state_dir = match args.state_dir {
        Some(dir) => dir,
        None => default_state_dir()?,
    };
    let client = connect_temporal_client(
        args.address.as_deref(),
        args.namespace.as_deref(),
        &args.profile,
    )
    .await?;

    match args.command {
        ScheduleCommands::List(list_args) => {
            if list_args.reconcile {
                reconcile_project_schedules(&client, &state_dir, list_args.project.as_deref())
                    .await?;
            }
            let entries = list_schedules_entries(&client, list_args.project.as_deref()).await?;
            if list_args.json {
                let rendered = serde_json::to_string_pretty(&entries)
                    .map_err(|e| ScheduleCliError::Serialize(e.to_string()))?;
                println!("{rendered}");
            } else if entries.is_empty() {
                println!("no schedules found");
            } else {
                println!(
                    "{:<60}  {:<7}  {:<18}  NOTE",
                    "SCHEDULE_ID", "PAUSED", "PROJECT"
                );
                for entry in &entries {
                    println!(
                        "{:<60}  {:<7}  {:<18}  {}",
                        entry.schedule_id,
                        entry.paused,
                        entry.project_id.as_deref().unwrap_or("_factory"),
                        entry.note.as_deref().unwrap_or("")
                    );
                }
            }
            Ok(())
        }
        ScheduleCommands::Trigger(trig_args) => {
            let schedule_id =
                resolve_schedule_target(&client, &state_dir, &trig_args.target).await?;
            // Temporal's `trigger_schedule` fires the stored schedule action with `manual_trigger: false`,
            // which would silently skip when `project.schedules_enabled = false` (dry-run before enabling).
            // When the project schedule is paused/disabled (`item.paused`), launch a one-shot workflow
            // with `manual_trigger: true`; otherwise trigger the Temporal Schedule directly so
            // `describe().info.recent_actions` records the operator trigger.
            if let Some((item, mut trigger_input)) =
                load_project_schedule_trigger_input(&state_dir, &schedule_id)?
                && item.paused
            {
                set_manual_trigger(&mut trigger_input, true);
                let workflow_id = format!("{}-manual-{}", item.workflow_id_prefix, current_unix_ms());
                start_oneshot_scheduled_workflow(&client, &schedule_id, &workflow_id, trigger_input)
                    .await?;
                let report = ScheduleMutationReport {
                    schedule_id,
                    action: format!("triggered (workflow_id={workflow_id})"),
                    paused: None,
                };
                emit_mutation_report(&report, trig_args.json)
            } else {
                client
                    .get_schedule_handle(&schedule_id)
                    .trigger(ScheduleOverlapPolicy::Skip, Default::default())
                    .await
                    .map_err(|e| map_schedule_rpc_error(&schedule_id, e))?;
                let report = ScheduleMutationReport {
                    schedule_id,
                    action: "triggered".into(),
                    paused: None,
                };
                emit_mutation_report(&report, trig_args.json)
            }
        }
        ScheduleCommands::Reassess(reassess_args) => {
            let schedule_id =
                resolve_schedule_target(&client, &state_dir, &reassess_args.target).await?;
            let (item, trigger_input) = build_upstream_watch_oneshot_input(
                &state_dir,
                &schedule_id,
                UpstreamWatchOneshotMode::Reassess {
                    target_version: reassess_args.version.clone(),
                },
            )?;
            let workflow_id = format!("{}-reassess-{}", item.workflow_id_prefix, current_unix_ms());
            start_oneshot_scheduled_workflow(&client, &schedule_id, &workflow_id, trigger_input)
                .await?;
            let report = ScheduleMutationReport {
                schedule_id,
                action: format!("reassess_started (workflow_id={workflow_id})"),
                paused: None,
            };
            emit_mutation_report(&report, reassess_args.json)
        }
        ScheduleCommands::Retry(retry_args) => {
            let schedule_id =
                resolve_schedule_target(&client, &state_dir, &retry_args.target).await?;
            let (item, trigger_input) = build_upstream_watch_oneshot_input(
                &state_dir,
                &schedule_id,
                UpstreamWatchOneshotMode::RetryOnly,
            )?;
            let workflow_id = format!("{}-retry-{}", item.workflow_id_prefix, current_unix_ms());
            start_oneshot_scheduled_workflow(&client, &schedule_id, &workflow_id, trigger_input)
                .await?;
            let report = ScheduleMutationReport {
                schedule_id,
                action: format!("retry_started (workflow_id={workflow_id})"),
                paused: None,
            };
            emit_mutation_report(&report, retry_args.json)
        }
        ScheduleCommands::Pause(pause_args) => {
            let schedule_id =
                resolve_schedule_target(&client, &state_dir, &pause_args.target).await?;
            let note = pause_args
                .note
                .unwrap_or_else(|| "Paused by operator via tsf ctl schedule pause".into());
            client
                .get_schedule_handle(&schedule_id)
                .pause(Some(note), Default::default())
                .await
                .map_err(|e| map_schedule_rpc_error(&schedule_id, e))?;
            let report = ScheduleMutationReport {
                schedule_id,
                action: "paused".into(),
                paused: Some(true),
            };
            emit_mutation_report(&report, pause_args.json)
        }
        ScheduleCommands::Resume(resume_args) => {
            let schedule_id =
                resolve_schedule_target(&client, &state_dir, &resume_args.target).await?;
            if !resume_args.force
                && let Some(parsed) = parse_project_schedule_id(&schedule_id)
            {
                verify_project_allows_schedule_resume(&state_dir, &parsed.project_id, &schedule_id)?;
            }
            let note = resume_args
                .note
                .unwrap_or_else(|| "Resumed by operator via tsf ctl schedule resume".into());
            client
                .get_schedule_handle(&schedule_id)
                .unpause(Some(note), Default::default())
                .await
                .map_err(|e| map_schedule_rpc_error(&schedule_id, e))?;
            let report = ScheduleMutationReport {
                schedule_id,
                action: "resumed".into(),
                paused: Some(false),
            };
            emit_mutation_report(&report, resume_args.json)
        }
    }
}

pub async fn list_schedules_entries(
    client: &Client,
    project_filter: Option<&str>,
) -> Result<Vec<ListedScheduleEntry>, ScheduleCliError> {
    let summaries = client
        .list_schedules(ListSchedulesOptions::default())
        .try_collect::<Vec<_>>()
        .await
        .map_err(|e| ScheduleCliError::TemporalRpc {
            schedule_id: "*".into(),
            message: e.to_string(),
        })?;

    let mut entries = Vec::with_capacity(summaries.len());
    for summary in summaries {
        let schedule_id = summary.schedule_id().to_string();
        let parsed = parse_project_schedule_id(&schedule_id);
        let (project_id, repo_name, schedule_name) = if let Some(p) = &parsed {
            (
                Some(p.project_id.clone()),
                Some(p.repo_name.clone()),
                Some(p.schedule_name.clone()),
            )
        } else if let Some(factory_name) = schedule_id
            .strip_prefix("sched/_factory/")
            .filter(|name| !name.is_empty())
        {
            (Some("_factory".into()), None, Some(factory_name.into()))
        } else {
            (None, None, None)
        };
        if let Some(filter) = project_filter
            && project_id.as_deref() != Some(filter)
        {
            continue;
        }
        // `list_schedules` visibility lag can briefly return stale `paused` right after update;
        // fetch authoritative state via `describe` when available.
        let (paused, note, recent_actions) = match client
            .get_schedule_handle(&schedule_id)
            .describe(Default::default())
            .await
        {
            Ok(desc) => {
                let st = desc.raw().schedule.as_ref().and_then(|s| s.state.as_ref());
                let paused = st.is_some_and(|s| s.paused);
                let note = st
                    .map(|s| s.notes.clone())
                    .filter(|s| !s.trim().is_empty());
                let recent = desc
                    .raw()
                    .info
                    .as_ref()
                    .map(|i| i.recent_actions.len())
                    .unwrap_or(0);
                (paused, note, recent)
            }
            Err(_) => (
                summary.paused(),
                summary.note().map(ToOwned::to_owned),
                summary.recent_actions().len(),
            ),
        };
        entries.push(ListedScheduleEntry {
            schedule_id,
            project_id,
            repo_name,
            schedule_name,
            workflow_type: summary.workflow_type().map(ToOwned::to_owned),
            paused,
            note,
            recent_actions,
        });
    }
    entries.sort_by(|a, b| a.schedule_id.cmp(&b.schedule_id));
    Ok(entries)
}

pub(crate) async fn resolve_schedule_target(
    client: &Client,
    state_dir: &Path,
    target: &[String],
) -> Result<String, ScheduleCliError> {
    match target {
        [single] => Ok(single.trim().to_string()),
        [project_id, repo_name, schedule_name] => {
            Ok(project_schedule_id(project_id, repo_name, schedule_name))
        }
        [project_id, schedule_name] => {
            if project_id.trim() == "_factory" {
                let candidate = format!("sched/_factory/{}", schedule_name.trim());
                let summaries = client
                    .list_schedules(ListSchedulesOptions::default())
                    .try_collect::<Vec<_>>()
                    .await
                    .map_err(|e| ScheduleCliError::TemporalRpc {
                        schedule_id: candidate.clone(),
                        message: e.to_string(),
                    })?;
                if summaries.iter().any(|s| s.schedule_id() == candidate) {
                    return Ok(candidate);
                }
                return Err(ScheduleCliError::NotFound(candidate));
            }
            let summaries = client
                .list_schedules(ListSchedulesOptions::default())
                .try_collect::<Vec<_>>()
                .await
                .map_err(|e| ScheduleCliError::TemporalRpc {
                    schedule_id: format!("{project_id}/{schedule_name}"),
                    message: e.to_string(),
                })?;
            let mut matches: Vec<String> = summaries
                .into_iter()
                .map(|s| s.schedule_id().to_string())
                .filter(|id| {
                    parse_project_schedule_id(id).is_some_and(|p| {
                        p.project_id == project_id.trim()
                            && p.schedule_name == schedule_name.trim()
                    })
                })
                .collect();
            matches.sort();
            matches.dedup();
            if matches.len() == 1 {
                return Ok(matches.remove(0));
            }
            if matches.len() > 1 {
                return Err(ScheduleCliError::AmbiguousTarget {
                    project_id: project_id.clone(),
                    schedule_name: schedule_name.clone(),
                    matches,
                });
            }

            // Fall back to primary repository in `projects.toml` when visibility hasn't indexed yet.
            let projects_path = state_dir.join("projects.toml");
            if projects_path.exists()
                && let Ok(raw) = fs::read_to_string(&projects_path)
                && let Ok(cfg) = ProjectsConfig::from_toml_str(&raw)
                && let Some(proj) = cfg
                    .projects
                    .iter()
                    .find(|p| p.project_id == project_id.trim())
                && let Some(primary) = proj.primary_repo()
            {
                return Ok(project_schedule_id(
                    &proj.project_id,
                    &primary.name,
                    schedule_name,
                ));
            }

            Err(ScheduleCliError::NotFound(format!(
                "{project_id}/{schedule_name}"
            )))
        }
        _ => Err(ScheduleCliError::PolicyRefused(
            "expected `<schedule_id>`, `<project> <name>`, or `<project> <repo> <name>`".into(),
        )),
    }
}

pub(crate) fn verify_project_allows_schedule_resume(
    state_dir: &Path,
    project_id: &str,
    schedule_id: &str,
) -> Result<(), ScheduleCliError> {
    let projects_path = state_dir.join("projects.toml");
    if !projects_path.exists() {
        return Ok(());
    }
    let raw = fs::read_to_string(&projects_path)?;
    let cfg = ProjectsConfig::from_toml_str(&raw)?;
    if let Some(project) = cfg.projects.iter().find(|p| p.project_id == project_id) {
        if !project.enabled {
            return Err(ScheduleCliError::PolicyRefused(format!(
                "cannot resume '{schedule_id}': project '{project_id}' is paused (`enabled = false` in projects.toml)"
            )));
        }
        if !project.schedules_enabled {
            return Err(ScheduleCliError::PolicyRefused(format!(
                "cannot resume '{schedule_id}': project '{project_id}' has `schedules_enabled = false` in projects.toml (verify Rung 1 via `tsf ctl project readiness {project_id}` first, or pass `--force`)"
            )));
        }
    }
    Ok(())
}

pub(crate) fn map_schedule_rpc_error(schedule_id: &str, err: ScheduleError) -> ScheduleCliError {
    match err {
        ScheduleError::Rpc(status) if status.code() == Code::NotFound => {
            ScheduleCliError::NotFound(schedule_id.to_string())
        }
        other => ScheduleCliError::TemporalRpc {
            schedule_id: schedule_id.to_string(),
            message: other.to_string(),
        },
    }
}

fn emit_mutation_report(
    report: &ScheduleMutationReport,
    json: bool,
) -> Result<(), ScheduleCliError> {
    if json {
        let rendered = serde_json::to_string_pretty(report)
            .map_err(|e| ScheduleCliError::Serialize(e.to_string()))?;
        println!("{rendered}");
    } else {
        println!("schedule '{}' {}", report.schedule_id, report.action);
    }
    Ok(())
}

/// Operator one-shot override mode for `upstream_watch` schedules (`Spec §2.6`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamWatchOneshotMode {
    Reassess { target_version: Option<String> },
    RetryOnly,
}

/// Set `manual_trigger` across all project `ScheduledTaskKind` variants so `tsf ctl schedule trigger`
/// bypasses `schedules_enabled = false` during operator dry-runs without altering stored schedule actions.
pub fn set_manual_trigger(input: &mut ScheduledTriggerInput, manual: bool) {
    match &mut input.task_kind {
        ScheduledTaskKind::Scout(s) => s.manual_trigger = manual,
        ScheduledTaskKind::Explore(e) => e.manual_trigger = manual,
        ScheduledTaskKind::Retro(r) => r.manual_trigger = manual,
        ScheduledTaskKind::Ratchet(r) => r.manual_trigger = manual,
        ScheduledTaskKind::UpstreamWatch(w) => w.manual_trigger = manual,
        ScheduledTaskKind::HotBackups(_)
        | ScheduledTaskKind::WebhookReplay(_)
        | ScheduledTaskKind::ReconcileOrphans(_)
        | ScheduledTaskKind::PruneCachesAndArchives(_)
        | ScheduledTaskKind::PostMergeBaseCheck(_) => {}
    }
}

/// Load a project schedule's [`DesiredProjectSchedule`] and [`ScheduledTriggerInput`] from
/// `<state_dir>/projects.toml` and the repository bare mirror's `.tsf.toml`.
///
/// Returns `Ok(None)` when `schedule_id` is not a project schedule (`tsf-sched/...`) or when
/// `projects.toml` / bare mirror metadata is unavailable.
pub fn load_project_schedule_trigger_input(
    state_dir: &Path,
    schedule_id: &str,
) -> Result<Option<(DesiredProjectSchedule, ScheduledTriggerInput)>, ScheduleCliError> {
    let Some(parsed) = parse_project_schedule_id(schedule_id) else {
        return Ok(None);
    };
    let projects_path = state_dir.join("projects.toml");
    if !projects_path.exists() {
        return Ok(None);
    }
    let raw_projects = fs::read_to_string(&projects_path)?;
    let projects_cfg = ProjectsConfig::from_toml_str(&raw_projects)?;
    let Some(project) = projects_cfg
        .projects
        .iter()
        .find(|p| p.project_id == parsed.project_id)
    else {
        return Ok(None);
    };
    let Some(repo) = project.repos.iter().find(|r| {
        r.name == parsed.repo_name && matches!(r.role, RepoRole::Primary | RepoRole::CompanionWorking)
    }) else {
        return Ok(None);
    };

    let mirror_store = BareMirrorStore::in_state_dir(state_dir);
    let Some(bytes) = mirror_store
        .read_blob(&repo.owner, &repo.name, "HEAD", ".tsf.toml")
        .ok()
        .flatten()
    else {
        return Ok(None);
    };
    let raw_toml = String::from_utf8(bytes).map_err(|e| {
        ScheduleCliError::PolicyRefused(format!(
            "non-UTF-8 .tsf.toml for '{}': {e}",
            repo.full_name()
        ))
    })?;
    let repo_cfg = RepoConfig::from_toml_str(&raw_toml)?;
    repo_cfg.validate_against_project(project)?;

    let Some(sched) = repo_cfg
        .schedules
        .iter()
        .find(|s| s.name == parsed.schedule_name)
    else {
        return Err(ScheduleCliError::NotFound(schedule_id.to_string()));
    };

    let desired = DesiredProjectSchedule::from_configs(project, &repo.owner, &repo.name, sched);
    let trigger_input =
        build_scheduled_trigger_input(&desired, sched.ticket_policy, sched.watch.clone())?;
    Ok(Some((desired, trigger_input)))
}

/// Build a one-shot `ScheduledTriggerInput` for `tsf ctl schedule reassess` or `retry` (Spec §2.6).
pub fn build_upstream_watch_oneshot_input(
    state_dir: &Path,
    schedule_id: &str,
    mode: UpstreamWatchOneshotMode,
) -> Result<(DesiredProjectSchedule, ScheduledTriggerInput), ScheduleCliError> {
    build_upstream_watch_oneshot_input_with_policy(state_dir, schedule_id, mode, true)
}

/// Build a one-shot `ScheduledTriggerInput` for upstream watch `reassess`/`retry` with explicit
/// `manual_trigger` policy control (HTTP console routes set `manual_trigger = false` so backoff
/// and policy gates remain enforced per Spec §3.4).
pub fn build_upstream_watch_oneshot_input_with_policy(
    state_dir: &Path,
    schedule_id: &str,
    mode: UpstreamWatchOneshotMode,
    manual_trigger: bool,
) -> Result<(DesiredProjectSchedule, ScheduledTriggerInput), ScheduleCliError> {
    let Some((item, mut trigger_input)) =
        load_project_schedule_trigger_input(state_dir, schedule_id)?
    else {
        return Err(ScheduleCliError::NotFound(schedule_id.to_string()));
    };
    match &mut trigger_input.task_kind {
        ScheduledTaskKind::UpstreamWatch(watch) => {
            watch.manual_trigger = manual_trigger;
            match mode {
                UpstreamWatchOneshotMode::Reassess { target_version } => {
                    watch.force_reassess = true;
                    watch.target_version = target_version;
                    watch.retry_only = false;
                }
                UpstreamWatchOneshotMode::RetryOnly => {
                    watch.force_reassess = false;
                    watch.target_version = None;
                    watch.retry_only = true;
                }
            }
            Ok((item, trigger_input))
        }
        _ => Err(ScheduleCliError::PolicyRefused(format!(
            "schedule '{schedule_id}' is not an `upstream_watch` schedule"
        ))),
    }
}

pub(crate) async fn start_oneshot_scheduled_workflow(
    client: &Client,
    schedule_id: &str,
    workflow_id: &str,
    trigger_input: ScheduledTriggerInput,
) -> Result<(), ScheduleCliError> {
    client
        .start_workflow(
            ScheduledTriggerWorkflow::run,
            trigger_input,
            WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, workflow_id.to_string()).build(),
        )
        .await
        .map_err(|e| ScheduleCliError::TemporalRpc {
            schedule_id: schedule_id.to_string(),
            message: format!("start_workflow('{workflow_id}') failed: {e}"),
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use tempfile::TempDir;

    fn seed_mirror_with_upstream_watch(state_dir: &Path) {
        let src_dir = state_dir.join("seed-src");
        fs::create_dir_all(&src_dir).unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&src_dir)
                .args(args)
                .env("GIT_AUTHOR_NAME", "TSF")
                .env("GIT_AUTHOR_EMAIL", "tsf@example.com")
                .env("GIT_COMMITTER_NAME", "TSF")
                .env("GIT_COMMITTER_EMAIL", "tsf@example.com")
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed: {:?}", out.stderr);
        };
        git(&["init", "-b", "main"]);
        fs::write(
            src_dir.join(".tsf.toml"),
            r#"version = 1
[git]
base_branch = "main"
branch_prefix = "tsf/"
[runner]
pool = "linux-standard"
timeout_minutes = 20
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"
[[schedules]]
name = "abs-releases"
task = "upstream_watch"
cron = "0 7 * * *"
timezone = "America/New_York"
prompt_file = ".tsf/watches/abs.md"
pool = "linux-standard"
ticket_policy = "intake"
[schedules.watch]
bootstrap_mode = "record_latest"
[schedules.watch.source]
kind = "github_releases"
repo = "advplyr/audiobookshelf"
tag_prefix = "v"
include_prereleases = false
min_bump = "patch"
"#,
        )
        .unwrap();
        git(&["add", "."]);
        git(&["commit", "-m", "init"]);

        let mirrors = BareMirrorStore::in_state_dir(state_dir);
        mirrors
            .sync_repo(&MirrorSyncRequest {
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                remote_url: format!("file://{}", src_dir.display()),
                auth: GitAuth::None,
                extra_refspecs: vec!["+refs/heads/*:refs/heads/*".into()],
                target_rev: None,
            })
            .unwrap();

        fs::write(
            state_dir.join("projects.toml"),
            r#"version = 1
[[projects]]
project_id = "abs-ios"
enabled = true
schedules_enabled = false
scheduled_ticket_policy = "intake"
explore_auto_ready = false
max_scheduled_runs_per_day = 5
max_timeout_minutes = 30
max_concurrent_workitems = 2
autonomy_mode = "human_merge"
[[projects.repos]]
owner = "mikeacjones"
name = "audiobookshelf-ios"
role = "primary"
"#,
        )
        .unwrap();
    }

    #[test]
    fn manual_trigger_reassess_and_retry_build_distinct_inputs() {
        let tmp = TempDir::new().unwrap();
        seed_mirror_with_upstream_watch(tmp.path());
        let sched_id = project_schedule_id("abs-ios", "audiobookshelf-ios", "abs-releases");

        let (_item, mut trigger_in) =
            load_project_schedule_trigger_input(tmp.path(), &sched_id)
                .unwrap()
                .expect("project schedule found");
        match &trigger_in.task_kind {
            ScheduledTaskKind::UpstreamWatch(w) => {
                assert!(!w.manual_trigger);
                assert!(!w.force_reassess);
                assert!(!w.retry_only);
            }
            other => panic!("expected UpstreamWatch, got {other:?}"),
        }

        set_manual_trigger(&mut trigger_in, true);
        match &trigger_in.task_kind {
            ScheduledTaskKind::UpstreamWatch(w) => {
                assert!(w.manual_trigger, "manual trigger must set manual_trigger=true");
                assert!(!w.force_reassess);
                assert!(!w.retry_only);
            }
            other => panic!("expected UpstreamWatch, got {other:?}"),
        }

        let (_, reassess_in) = build_upstream_watch_oneshot_input(
            tmp.path(),
            &sched_id,
            UpstreamWatchOneshotMode::Reassess {
                target_version: Some("2.39.0".into()),
            },
        )
        .unwrap();
        match &reassess_in.task_kind {
            ScheduledTaskKind::UpstreamWatch(w) => {
                assert!(w.manual_trigger);
                assert!(w.force_reassess);
                assert_eq!(w.target_version.as_deref(), Some("2.39.0"));
                assert!(!w.retry_only);
            }
            other => panic!("expected UpstreamWatch, got {other:?}"),
        }

        let (_, retry_in) = build_upstream_watch_oneshot_input(
            tmp.path(),
            &sched_id,
            UpstreamWatchOneshotMode::RetryOnly,
        )
        .unwrap();
        match &retry_in.task_kind {
            ScheduledTaskKind::UpstreamWatch(w) => {
                assert!(w.manual_trigger);
                assert!(!w.force_reassess);
                assert!(w.target_version.is_none());
                assert!(w.retry_only);
            }
            other => panic!("expected UpstreamWatch, got {other:?}"),
        }
    }
}
