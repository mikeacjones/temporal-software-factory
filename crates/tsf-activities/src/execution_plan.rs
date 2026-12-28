//! Phase 4C `ResolveExecutionPlan` activity implementation & fail-closed drift helpers
//! (Spec §3.2–§3.3, ADR-0021).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::runner_backend::RunnerBackendRegistry;
use tsf_policy::capacity::{CapacityBudget, CapacityGroupBudget};
use tsf_policy::config::{
    AutonomyMode, HOST_MAX_TIMEOUT_MINUTES, HostConfig, ProjectsConfig, RepoConfig, RunnerPool,
};
use tsf_policy::contract::evaluate_base_anchored_repo_config;
use tsf_policy::execution_plan::{
    CapacityGroupId, PlatformId, ResolvedExecutionPlan, ResourceAllocation, RunnerCapability,
    RunnerIsolationProfile, portable_requirements_from_v1_pool, resolve_execution_plan,
};
use tsf_workflows::activities::{
    ExecutionPlanTaskKind, ResolveExecutionPlanInput, ResolveExecutionPlanOutput,
    ResolvedCheckGroupPlan,
};
use tsf_workflows::run::STALE_EXECUTION_PLAN_ERROR_TYPE;

use crate::runner_common::{
    MirrorRunSyncParams, resolve_workitem_repo_git_host_opt, sync_bare_mirror_for_run_with_host,
};

/// Build a typed non-retryable `StaleExecutionPlan` [`ActivityError`] so `RunWorkflow` and
/// `InteractiveTurnWorkflow` release their capacity lease and cleanly re-resolve + re-admit
/// (Spec §3.3).
pub fn stale_execution_plan_activity_error(reason: impl Into<String>) -> ActivityError {
    ActivityError::Application(Box::new(
        ApplicationFailure::builder(reason.into())
            .type_name(STALE_EXECUTION_PLAN_ERROR_TYPE.to_string())
            .non_retryable(true)
            .build(),
    ))
}

/// Injectable execution seam for `OrchestratorActivities::resolve_execution_plan`.
pub trait ExecutionPlanResolver: Send + Sync {
    fn resolve_execution_plan<'a>(
        &'a self,
        input: ResolveExecutionPlanInput,
    ) -> Pin<Box<dyn Future<Output = Result<ResolveExecutionPlanOutput, ActivityError>> + Send + 'a>>;
}

/// Production [`ExecutionPlanResolver`] matching pinned repository `.tsf.toml` v1/v2 requirements
/// against live inspected host-owned [`RunnerBackendRegistry`] platforms and configured
/// [`CapacityGroupBudget`] ceilings (Spec §3.1–§3.3, ADR-0021).
pub struct LiveExecutionPlanResolver {
    state_dir: PathBuf,
    registry: Arc<RunnerBackendRegistry>,
    capacity_groups: BTreeMap<String, CapacityGroupBudget>,
    projects_path: PathBuf,
    git_remote_base_url: Option<String>,
    github_client: Option<Arc<GitHubAppClient>>,
    sync_mirror_if_missing: bool,
}

impl LiveExecutionPlanResolver {
    pub fn new(
        state_dir: PathBuf,
        registry: Arc<RunnerBackendRegistry>,
        host_config: &HostConfig,
    ) -> Self {
        let budget = CapacityBudget::from(host_config);
        Self::with_capacity_groups(state_dir, registry, budget.capacity_groups)
    }

    pub fn with_capacity_groups(
        state_dir: PathBuf,
        registry: Arc<RunnerBackendRegistry>,
        capacity_groups: BTreeMap<String, CapacityGroupBudget>,
    ) -> Self {
        let projects_path = state_dir.join("projects.toml");
        Self {
            state_dir,
            registry,
            capacity_groups,
            projects_path,
            git_remote_base_url: None,
            github_client: None,
            sync_mirror_if_missing: false,
        }
    }

    pub fn with_projects_path(mut self, path: PathBuf) -> Self {
        self.projects_path = path;
        self
    }

    pub fn with_git_remote_base_url(mut self, base: Option<String>) -> Self {
        self.git_remote_base_url = base;
        self
    }

    pub fn with_github_client(mut self, gh: Option<Arc<GitHubAppClient>>) -> Self {
        self.github_client = gh;
        self
    }

    pub fn with_sync_mirror_if_missing(mut self, enabled: bool) -> Self {
        self.sync_mirror_if_missing = enabled;
        self
    }

    fn resolve_project_max_timeout_minutes(&self, project_id: &str) -> u32 {
        let Ok(raw) = std::fs::read_to_string(&self.projects_path) else {
            return HOST_MAX_TIMEOUT_MINUTES;
        };
        let Ok(cfg) = ProjectsConfig::from_toml_str(&raw) else {
            return HOST_MAX_TIMEOUT_MINUTES;
        };
        cfg.projects
            .iter()
            .find(|p| p.project_id == project_id)
            .map(|p| p.max_timeout_minutes.clamp(1, HOST_MAX_TIMEOUT_MINUTES))
            .unwrap_or(HOST_MAX_TIMEOUT_MINUTES)
    }

    fn resolve_project_models_override(
        &self,
        project_id: &str,
    ) -> Option<tsf_policy::harness::StageModelsConfig> {
        let raw = std::fs::read_to_string(&self.projects_path).ok()?;
        let cfg = ProjectsConfig::from_toml_str(&raw).ok()?;
        cfg.projects
            .into_iter()
            .find(|p| p.project_id == project_id)
            .and_then(|p| p.models)
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_pinned_repo_config(
        &self,
        workitem_id: Option<&str>,
        project_id: Option<&str>,
        owner: Option<&str>,
        repo: Option<&str>,
        explicit_git_host: Option<&str>,
        commit_sha: Option<&str>,
        fail_closed_on_unreadable: bool,
    ) -> Result<Option<RepoConfig>, ActivityError> {
        let (Some(owner), Some(repo), Some(commit_sha)) = (
            owner.map(str::trim).filter(|s| !s.is_empty()),
            repo.map(str::trim).filter(|s| !s.is_empty()),
            commit_sha.map(str::trim).filter(|s| !s.is_empty()),
        ) else {
            return Ok(None);
        };

        let repo_git_host = if let Some(raw_host) =
            explicit_git_host.map(str::trim).filter(|s| !s.is_empty())
        {
            tsf_policy::identity::GitHostId::new(raw_host).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "invalid explicit git_host '{raw_host}': {e}"
                ))))
            })?
        } else {
            resolve_workitem_repo_git_host_opt(
                &self.state_dir,
                workitem_id,
                project_id,
                owner,
                repo,
            )
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(e)))
            })?
        };
        let mirrors = BareMirrorStore::in_state_dir(&self.state_dir);
        let mut blob = mirrors.read_blob_at_verified_commit_for_host(
            &repo_git_host,
            owner,
            repo,
            commit_sha,
            ".tsf.toml",
        );
        if blob.is_err() && self.sync_mirror_if_missing {
            let sync_res = sync_bare_mirror_for_run_with_host(
                MirrorRunSyncParams {
                    state_dir: &self.state_dir,
                    github_client: self.github_client.as_ref(),
                    git_remote_base_url: self.git_remote_base_url.as_deref(),
                    owner,
                    repo,
                    target_sha: commit_sha,
                    extra_refspecs: &[],
                },
                Some(&repo_git_host),
            )
            .await?;
            if let Err(sync_err) = sync_res {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "failed to sync bare mirror for {owner}/{repo}@{commit_sha}: {sync_err}"
                    )),
                )));
            }
            blob = mirrors.read_blob_at_verified_commit_for_host(
                &repo_git_host,
                owner,
                repo,
                commit_sha,
                ".tsf.toml",
            );
        }

        match blob {
            Ok(Some(bytes)) => {
                let text = String::from_utf8(bytes).map_err(|err| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!(".tsf.toml at {owner}/{repo}@{commit_sha} is not valid UTF-8: {err}"),
                    )))
                })?;
                let parsed = RepoConfig::from_toml_str(&text).map_err(|err| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("invalid .tsf.toml at {owner}/{repo}@{commit_sha}: {err}"),
                    )))
                })?;
                Ok(Some(parsed))
            }
            Ok(None) => Ok(None),
            Err(err) if fail_closed_on_unreadable => Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "cannot read pinned repository config {owner}/{repo}@{commit_sha}: {err}"
                )),
            ))),
            Err(_) => Ok(None),
        }
    }

    fn resolve_primary_repo_coordinates(&self, project_id: &str) -> Option<(String, String)> {
        let raw = std::fs::read_to_string(&self.projects_path).ok()?;
        let cfg = ProjectsConfig::from_toml_str(&raw).ok()?;
        let proj = cfg.projects.iter().find(|p| p.project_id == project_id)?;
        let primary = proj.primary_repo()?;
        if !primary.owner.trim().is_empty() && !primary.name.trim().is_empty() {
            return Some((primary.owner.trim().to_string(), primary.name.trim().to_string()));
        }
        primary
            .repository
            .as_deref()
            .and_then(|slug| slug.trim().split_once('/'))
            .filter(|(o, r)| !o.trim().is_empty() && !r.trim().is_empty())
            .map(|(o, r)| (o.trim().to_string(), r.trim().to_string()))
    }

    fn resolve_interactive_repo_coordinates(
        &self,
        input: &ResolveExecutionPlanInput,
    ) -> (Option<String>, Option<String>, Option<String>) {
        let mut owner = input
            .owner
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let mut repo = input
            .repo
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let mut commit_sha = input
            .commit_sha
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let mut effective_project_id = Some(input.project_id.trim())
            .filter(|s| !s.is_empty() && !s.starts_with("_session/"))
            .map(ToOwned::to_owned);

        // 1. Hydrate pinned `(repo, pinned_sha, project_id)` from `interactive_sessions` in
        //    `runs-ledger.db` when `workitem_id` carries `session-turn/<session_id>/<turn_id>`.
        if (owner.is_none() || repo.is_none() || commit_sha.is_none())
            && let Some(wf_id) = input.workitem_id.as_deref()
            && let Some(rest) = wf_id.strip_prefix("session-turn/")
            && let Some((session_id, _turn_id)) = rest.split_once('/')
            && !session_id.is_empty()
        {
            let ledger_path = self.state_dir.join("runs-ledger.db");
            if ledger_path.is_file()
                && let Ok(ledger) = RunsLedger::open(&ledger_path)
                && let Ok(Some(session)) = ledger.get_interactive_session(session_id)
            {
                if (owner.is_none() || repo.is_none())
                    && let Some(ref slug) = session.repo
                    && let Some((o, r)) = slug.trim().split_once('/')
                    && !o.trim().is_empty()
                    && !r.trim().is_empty()
                {
                    owner = Some(o.trim().to_string());
                    repo = Some(r.trim().to_string());
                }
                if commit_sha.is_none()
                    && let Some(ref sha) = session.pinned_sha
                    && !sha.trim().is_empty()
                {
                    commit_sha = Some(sha.trim().to_string());
                }
                if effective_project_id.is_none()
                    && let Some(ref pid) = session.project_id
                    && !pid.trim().is_empty()
                {
                    effective_project_id = Some(pid.trim().to_string());
                }
            }
        }

        // 2. Fall back to `projects.toml` primary repo coordinates when `project_id` is enrolled.
        if (owner.is_none() || repo.is_none())
            && let Some(ref pid) = effective_project_id
            && let Ok(raw) = std::fs::read_to_string(&self.projects_path)
            && let Ok(cfg) = ProjectsConfig::from_toml_str(&raw)
            && let Some(proj) = cfg.projects.iter().find(|p| p.project_id == *pid)
            && let Some(primary) = proj.primary_repo()
        {
            if !primary.owner.trim().is_empty() && !primary.name.trim().is_empty() {
                owner = Some(primary.owner.trim().to_string());
                repo = Some(primary.name.trim().to_string());
            } else if let Some(ref slug) = primary.repository
                && let Some((o, r)) = slug.trim().split_once('/')
                && !o.trim().is_empty()
                && !r.trim().is_empty()
            {
                owner = Some(o.trim().to_string());
                repo = Some(r.trim().to_string());
            }
        }

        // 3. If `(owner, repo)` are known but `commit_sha` is not explicitly pinned, resolve `HEAD`
        //    from the local bare mirror so interactive turns inherit repo `.tsf.toml` requirements.
        if commit_sha.is_none()
            && let (Some(o), Some(r)) = (&owner, &repo)
        {
            let repo_git_host = resolve_workitem_repo_git_host_opt(
                &self.state_dir,
                input.workitem_id.as_deref(),
                effective_project_id.as_deref(),
                o,
                r,
            )
            .unwrap_or_else(|_| tsf_policy::identity::GitHostId::github());
            let mirrors = BareMirrorStore::in_state_dir(&self.state_dir);
            if let Ok(head_sha) = mirrors.resolve_commit_sha_for_host(&repo_git_host, o, r, "HEAD")
            {
                commit_sha = Some(head_sha);
            }
        }

        (owner, repo, commit_sha)
    }

    /// Resolve a [`ResolveExecutionPlanInput`] directly (used by Temporal and unit/integration tests).
    pub async fn resolve_direct(
        &self,
        input: ResolveExecutionPlanInput,
    ) -> Result<ResolveExecutionPlanOutput, ActivityError> {
        let project_max_timeout = self.resolve_project_max_timeout_minutes(&input.project_id);
        let (eff_owner, eff_repo, eff_commit_sha) =
            if input.task_kind == ExecutionPlanTaskKind::InteractiveTurn {
                self.resolve_interactive_repo_coordinates(&input)
            } else {
                (
                    input.owner.clone(),
                    input.repo.clone(),
                    input.commit_sha.clone(),
                )
            };
        let mut repo_cfg = self
            .read_pinned_repo_config(
                input.workitem_id.as_deref(),
                Some(input.project_id.as_str()),
                eff_owner.as_deref(),
                eff_repo.as_deref(),
                input.git_host.as_deref(),
                eff_commit_sha.as_deref(),
                false,
            )
            .await?;
        if repo_cfg.is_none()
            && input.task_kind == ExecutionPlanTaskKind::Check
            && let Some(primary_rev) = input
                .task_name
                .as_deref()
                .and_then(|t| t.strip_prefix("tsf-primary-config:"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && let Some((primary_owner, primary_repo)) =
                self.resolve_primary_repo_coordinates(&input.project_id)
        {
            repo_cfg = self
                .read_pinned_repo_config(
                    input.workitem_id.as_deref(),
                    Some(input.project_id.as_str()),
                    Some(primary_owner.as_str()),
                    Some(primary_repo.as_str()),
                    None,
                    Some(primary_rev),
                    true,
                )
                .await?;
        }
        let all_descriptors = self.registry.inspect_descriptors().await;
        // Exclude `tart_linux` container-verification VMs when resolving InteractiveTurn plans
        // so unsupported workload/platform combinations fail cleanly BEFORE capacity admission.
        let descriptors = if input.task_kind == ExecutionPlanTaskKind::InteractiveTurn {
            all_descriptors
                .into_iter()
                .filter(|d| d.adapter != tsf_policy::config::RunnerAdapterKind::TartLinux.as_str())
                .collect()
        } else {
            all_descriptors
        };

        if let Some(ref explicit_req) = input.explicit_requirements {
            let plan = resolve_execution_plan(
                explicit_req,
                &descriptors,
                &self.capacity_groups,
                project_max_timeout,
                input.requested_timeout_minutes,
            )
            .map_err(|err| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    err.to_string(),
                )))
            })?;
            return Ok(ResolveExecutionPlanOutput {
                plan,
                check_groups: Vec::new(),
            });
        }

        match input.task_kind {
            ExecutionPlanTaskKind::Check => {
                let base_cfg = if input.base_sha.is_some() {
                    self.read_pinned_repo_config(
                        input.workitem_id.as_deref(),
                        Some(input.project_id.as_str()),
                        eff_owner.as_deref(),
                        eff_repo.as_deref(),
                        input.git_host.as_deref(),
                        input.base_sha.as_deref(),
                        true,
                    )
                    .await?
                } else {
                    None
                };

                let effective_plan_source = match (base_cfg.as_ref(), repo_cfg.as_ref()) {
                    (Some(b_cfg), Some(h_cfg)) => {
                        let floor = evaluate_base_anchored_repo_config(
                            Some(b_cfg),
                            h_cfg,
                            AutonomyMode::HumanMerge,
                        );
                        let is_pure_v1 = h_cfg.version == 1
                            && h_cfg.check_groups.is_empty()
                            && b_cfg.version == 1
                            && b_cfg.check_groups.is_empty();
                        Some((floor.effective_check_groups, &h_cfg.runner, is_pure_v1))
                    }
                    (None, Some(h_cfg)) => {
                        let is_pure_v1 = h_cfg.version == 1 && h_cfg.check_groups.is_empty();
                        Some((h_cfg.effective_check_groups(), &h_cfg.runner, is_pure_v1))
                    }
                    (Some(b_cfg), None) => {
                        let is_pure_v1 = b_cfg.version == 1 && b_cfg.check_groups.is_empty();
                        Some((b_cfg.effective_check_groups(), &b_cfg.runner, is_pure_v1))
                    }
                    (None, None) => None,
                };

                if let Some((groups, base_runner, is_pure_v1)) = effective_plan_source {
                    if let Some(ref target_name) = input.check_group_name {
                        let Some(group) = groups.into_iter().find(|g| g.name == *target_name)
                        else {
                            return Err(ActivityError::Application(Box::new(
                                ApplicationFailure::non_retryable(format!(
                                    "check group '{target_name}' not found in .tsf.toml"
                                )),
                            )));
                        };
                        let req = group.effective_requirements(base_runner);
                        let plan = resolve_execution_plan(
                            &req,
                            &descriptors,
                            &self.capacity_groups,
                            project_max_timeout,
                            input.requested_timeout_minutes,
                        )
                        .map_err(|err| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("check group '{}': {err}", group.name),
                            )))
                        })?;
                        return Ok(ResolveExecutionPlanOutput {
                            plan: plan.clone(),
                            check_groups: vec![ResolvedCheckGroupPlan {
                                name: group.name,
                                plan,
                                artifacts_on_failure: group.artifacts_on_failure,
                            }],
                        });
                    }

                    let mut resolved_groups = Vec::with_capacity(groups.len());
                    for group in groups {
                        let req = group.effective_requirements(base_runner);
                        let plan = resolve_execution_plan(
                            &req,
                            &descriptors,
                            &self.capacity_groups,
                            project_max_timeout,
                            input.requested_timeout_minutes,
                        )
                        .map_err(|err| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("check group '{}': {err}", group.name),
                            )))
                        })?;
                        resolved_groups.push(ResolvedCheckGroupPlan {
                            name: group.name,
                            plan,
                            artifacts_on_failure: group.artifacts_on_failure,
                        });
                    }

                    let primary_plan = resolved_groups
                        .first()
                        .map(|g| g.plan.clone())
                        .ok_or_else(|| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                "repository .tsf.toml defines zero effective check groups",
                            )))
                        })?;

                    // Preserve v1 single-Run behavior when both base and head are v1 with no check_groups.
                    let out_groups = if is_pure_v1 {
                        Vec::new()
                    } else {
                        resolved_groups
                    };

                    Ok(ResolveExecutionPlanOutput {
                        plan: primary_plan,
                        check_groups: out_groups,
                    })
                } else {
                    if let Some(ref target_name) = input.check_group_name {
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "check group '{target_name}' requested, but no .tsf.toml was resolved for {}/{}",
                                eff_owner.as_deref().unwrap_or("<unknown>"),
                                eff_repo.as_deref().unwrap_or("<unknown>"),
                            )),
                        )));
                    }
                    let req = portable_requirements_from_v1_pool(input.fallback_pool);
                    let plan = resolve_execution_plan(
                        &req,
                        &descriptors,
                        &self.capacity_groups,
                        project_max_timeout,
                        input.requested_timeout_minutes,
                    )
                    .map_err(|err| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            err.to_string(),
                        )))
                    })?;
                    Ok(ResolveExecutionPlanOutput {
                        plan,
                        check_groups: Vec::new(),
                    })
                }
            }
            ExecutionPlanTaskKind::Agent | ExecutionPlanTaskKind::InteractiveTurn => {
                // Read `[models]` strictly from trusted `base_sha` when provided (never from an
                // unmerged PR `head_sha`) so unreviewed PRs cannot downgrade their own cold brakes.
                let trusted_base_cfg = if input
                    .base_sha
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
                    && input.base_sha.as_deref() != input.commit_sha.as_deref()
                {
                    self.read_pinned_repo_config(
                        input.workitem_id.as_deref(),
                        Some(input.project_id.as_str()),
                        eff_owner.as_deref(),
                        eff_repo.as_deref(),
                        input.git_host.as_deref(),
                        input.base_sha.as_deref(),
                        false,
                    )
                    .await?
                } else {
                    None
                };
                let trusted_repo_models = trusted_base_cfg
                    .as_ref()
                    .or(repo_cfg.as_ref())
                    .and_then(|c| c.models.as_ref());
                let host_models = self.resolve_project_models_override(&input.project_id);
                let model_candidates = tsf_policy::harness::StageModelsConfig::resolve_layered(
                    host_models.as_ref(),
                    trusted_repo_models,
                    input.task_name.as_deref(),
                );

                let req = match repo_cfg {
                    Some(cfg) => cfg.effective_runner_requirements(input.task_name.as_deref()),
                    None => portable_requirements_from_v1_pool(input.fallback_pool),
                };
                let mut plan = resolve_execution_plan(
                    &req,
                    &descriptors,
                    &self.capacity_groups,
                    project_max_timeout,
                    input.requested_timeout_minutes,
                )
                .map_err(|err| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        err.to_string(),
                    )))
                })?;
                plan.model_candidates = model_candidates;
                Ok(ResolveExecutionPlanOutput {
                    plan,
                    check_groups: Vec::new(),
                })
            }
        }
    }
}

impl ExecutionPlanResolver for LiveExecutionPlanResolver {
    fn resolve_execution_plan<'a>(
        &'a self,
        input: ResolveExecutionPlanInput,
    ) -> Pin<Box<dyn Future<Output = Result<ResolveExecutionPlanOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move { self.resolve_direct(input).await })
    }
}

/// Deterministic fallback plan synthesized when `OrchestratorActivitiesImpl` runs in legacy
/// test harnesses that did not attach a [`LiveExecutionPlanResolver`].
pub fn default_fallback_execution_plan(
    input: &ResolveExecutionPlanInput,
) -> ResolveExecutionPlanOutput {
    let timeout = input
        .requested_timeout_minutes
        .map(|t| t.clamp(1, HOST_MAX_TIMEOUT_MINUTES));
    let plan = match input.fallback_pool {
        RunnerPool::LinuxStandard => ResolvedExecutionPlan {
            platform_id: PlatformId("studio-linux-base".to_string()),
            platform_revision: "fallback-v1".to_string(),
            image_revision: "fallback-linux".to_string(),
            capabilities: BTreeSet::from([RunnerCapability("linux".to_string())]),
            allocation: ResourceAllocation {
                memory_mib: 8 * 1024,
                vcpus: 4,
                ephemeral_disk_gib: None,
            },
            capacity_group: CapacityGroupId("studio-linux".to_string()),
            task_queue: "runner-linux".to_string(),
            isolation: RunnerIsolationProfile::ContainerEgressGuarded,
            timeout_minutes: timeout,
            model_candidates: Vec::new(),
        },
        RunnerPool::LinuxHeavy => ResolvedExecutionPlan {
            platform_id: PlatformId("studio-linux-base".to_string()),
            platform_revision: "fallback-v1".to_string(),
            image_revision: "fallback-linux".to_string(),
            capabilities: BTreeSet::from([RunnerCapability("linux".to_string())]),
            allocation: ResourceAllocation {
                memory_mib: 16 * 1024,
                vcpus: 8,
                ephemeral_disk_gib: None,
            },
            capacity_group: CapacityGroupId("studio-linux".to_string()),
            task_queue: "runner-linux".to_string(),
            isolation: RunnerIsolationProfile::ContainerEgressGuarded,
            timeout_minutes: timeout,
            model_candidates: Vec::new(),
        },
        RunnerPool::MacosXcode => ResolvedExecutionPlan {
            platform_id: PlatformId("studio-macos-xcode".to_string()),
            platform_revision: "fallback-v1".to_string(),
            image_revision: "fallback-macos".to_string(),
            capabilities: BTreeSet::from([
                RunnerCapability("macos".to_string()),
                RunnerCapability("xcode".to_string()),
            ]),
            allocation: ResourceAllocation {
                memory_mib: 24 * 1024,
                vcpus: 6,
                ephemeral_disk_gib: None,
            },
            capacity_group: CapacityGroupId("studio-macos".to_string()),
            task_queue: "runner-macos".to_string(),
            isolation: RunnerIsolationProfile::DisposableVmSoftnet,
            timeout_minutes: timeout,
            model_candidates: Vec::new(),
        },
    };
    ResolveExecutionPlanOutput {
        plan,
        check_groups: Vec::new(),
    }
}

/// Safely persist bounded failure artifacts captured by a [`RunnerBackend`] into
/// `<state_dir>/runs/<run_id>/failure-artifacts/` without allowing path traversal.
pub fn persist_captured_failure_artifacts(
    state_dir: &Path,
    run_id: tsf_policy::id::RunId,
    artifacts: &[tsf_adapters::runner_backend::CapturedArtifact],
) -> Vec<String> {
    if artifacts.is_empty() {
        return Vec::new();
    }
    let root = state_dir
        .join("runs")
        .join(run_id.to_string())
        .join("failure-artifacts");
    if std::fs::create_dir_all(&root).is_err() {
        return Vec::new();
    }
    let mut persisted = Vec::new();
    for art in artifacts {
        let rel = Path::new(&art.path);
        let mut clean = PathBuf::new();
        for comp in rel.components() {
            if let std::path::Component::Normal(part) = comp {
                clean.push(part);
            }
        }
        if clean.as_os_str().is_empty() {
            continue;
        }
        let dest = root.join(&clean);
        if let Some(parent) = dest.parent()
            && std::fs::create_dir_all(parent).is_err()
        {
            continue;
        }
        if std::fs::write(&dest, &art.bytes).is_ok() {
            persisted.push(clean.to_string_lossy().into_owned());
        }
    }
    persisted
}
