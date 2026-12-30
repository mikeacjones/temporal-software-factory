//! Synchronous Rung-3 `autonomous_squash` pull request handoff & squash merge
//! (`ExecuteAutonomousMerge`) and the three instant auto-demotion circuit-breakers
//! (`AutonomyCircuitBreakerController`) (`#52` AC 3 & AC 4, Spec §2.1 #3, §2.3, §3.4).

use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use serde_json::json;
use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::gh_rulesets::{
    GhCliRulesetClient, ReconcileRepoProtectionsRequest, ReconcileRequiredChecksOutcome,
    RepoProtectionReport,
};
use tsf_policy::console_contracts_v2::RequiredStatusChecksSnapshot;
use tsf_adapters::git_host::{ConditionalMergeRequest, GitHost};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth};
use tsf_adapters::git_publish::{
    CleanHostRebaseOutcome, CleanHostRebaseRequest, CleanHostSquashOutcome, CleanHostSquashRequest,
    GitPublishError, rebase_clean_signed_branch_in_mirror, squash_clean_signed_branch_in_mirror,
    validate_mirror_workflow_diff,
};
use tsf_adapters::github::{GitHubAppClient, HumanSurface, OpsFaultReport, TokenScope};
use tsf_adapters::github_automerge::{
    SquashMergePullRequestOutcome, SquashMergePullRequestRequest,
};
use tsf_adapters::github_inception::{RegistryFlockGuard, write_projects_toml_unlocked};
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::{EventInsert, RunsLedger};
use tsf_adapters::signing::SshCommitSigner;
use tsf_adapters::time::{current_unix_ms, current_unix_secs, current_utc_rfc3339};
use tsf_policy::config::{
    AutonomyMode, GitHostAdapterKind, HostConfig, MergeMethod, ProjectsConfig, RepoConfig, RepoRole,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::identity::{GitHostId, PullRequestRef, RepositoryRef};
use tsf_policy::readiness::{
    AUTONOMY_CIRCUIT_BREAKER_WINDOW, AutonomyCircuitBreakerInput, AutonomyCircuitBreakerReason,
    ProjectAutonomyDemotionDiff, apply_autonomy_demotion_to_project,
    evaluate_autonomy_circuit_breaker, is_retro_branch_or_pr, should_trigger_watermark_retro,
};
use tsf_policy::trigger::AuthorityContext;
use tsf_workflows::WorkflowTimingConfig;
use tsf_workflows::activities::{
    AutonomousMergeDisposition, CleanRebaseCarryForward, ExecuteAutonomousMergeInput,
    ExecuteAutonomousMergeOutput,
};
use tsf_workflows::scheduled::{ScheduledRetroInput, ScheduledTaskKind, ScheduledTriggerInput};

use crate::webhook::WebhookTriggerClient;
use crate::{OpsAlertSink, git_host_error_to_activity_error, github_error_to_activity_error};

/// Injectable GitHub Ruleset reconciler seam so `AutonomyCircuitBreakerController` uses
/// `GhCliRulesetClient` in production and hermetic recorders in tests (`#52` AC 4).
pub trait RulesetProtectionReconciler: Send + Sync {
    fn reconcile_protections(
        &self,
        req: &ReconcileRepoProtectionsRequest,
    ) -> Result<RepoProtectionReport, String>;

    /// Return a handle pinned to a specific GitHub hostname (e.g. `"github.com"`) when supported
    /// by the underlying CLI client so ambient `GH_HOST` cannot redirect ruleset reconciliation.
    fn pinned_to_hostname(&self, _hostname: &str) -> Option<Arc<dyn RulesetProtectionReconciler>> {
        None
    }

    /// Inspect live default-branch required status checks across classic branch protection and
    /// GitHub Repository Rulesets. Fail-closed default returns an error unless implemented.
    fn inspect_required_status_checks(
        &self,
        _owner: &str,
        _repo: &str,
        _default_branch: &str,
    ) -> Result<RequiredStatusChecksSnapshot, String> {
        Err("required status check inspection is not supported by this reconciler".to_string())
    }

    /// Remove explicitly authorized retired CI check contexts from default-branch protections
    /// while preserving `tsf/*` and returning a recoverable pre-change snapshot. When
    /// `expected_pre_snapshot` is provided, fails closed on concurrent drift and verifies live
    /// post-write state.
    fn remove_required_status_checks(
        &self,
        _owner: &str,
        _repo: &str,
        _default_branch: &str,
        _expected_head_sha: &str,
        _contexts_to_remove: &[String],
        _expected_pre_snapshot: Option<&RequiredStatusChecksSnapshot>,
    ) -> Result<ReconcileRequiredChecksOutcome, String> {
        Err("required status check reconciliation is not supported by this reconciler".to_string())
    }
}

/// Production [`RulesetProtectionReconciler`] backed by [`GhCliRulesetClient`].
#[derive(Debug, Clone)]
pub struct LiveGhRulesetProtectionReconciler {
    client: GhCliRulesetClient,
}

impl Default for LiveGhRulesetProtectionReconciler {
    fn default() -> Self {
        Self {
            client: GhCliRulesetClient::resolve_default(),
        }
    }
}

impl LiveGhRulesetProtectionReconciler {
    pub fn new(client: GhCliRulesetClient) -> Self {
        Self { client }
    }
}

impl RulesetProtectionReconciler for LiveGhRulesetProtectionReconciler {
    fn reconcile_protections(
        &self,
        req: &ReconcileRepoProtectionsRequest,
    ) -> Result<RepoProtectionReport, String> {
        self.client
            .reconcile_repo_protections(req)
            .map_err(|e| e.to_string())
    }

    fn pinned_to_hostname(&self, hostname: &str) -> Option<Arc<dyn RulesetProtectionReconciler>> {
        Some(Arc::new(LiveGhRulesetProtectionReconciler::new(
            self.client.clone().with_hostname(hostname),
        )))
    }

    fn inspect_required_status_checks(
        &self,
        owner: &str,
        repo: &str,
        default_branch: &str,
    ) -> Result<RequiredStatusChecksSnapshot, String> {
        self.client
            .inspect_default_branch_required_status_checks(owner, repo, default_branch)
            .map_err(|e| e.to_string())
    }

    fn remove_required_status_checks(
        &self,
        owner: &str,
        repo: &str,
        default_branch: &str,
        expected_head_sha: &str,
        contexts_to_remove: &[String],
        expected_pre_snapshot: Option<&RequiredStatusChecksSnapshot>,
    ) -> Result<ReconcileRequiredChecksOutcome, String> {
        self.client
            .remove_default_branch_required_status_checks(
                owner,
                repo,
                default_branch,
                expected_head_sha,
                contexts_to_remove,
                expected_pre_snapshot,
            )
            .map_err(|e| e.to_string())
    }
}

/// Summary returned when [`AutonomyCircuitBreakerController`] trips and auto-demotes a Project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutonomyDemotionOutcome {
    pub project_id: String,
    pub reason: AutonomyCircuitBreakerReason,
    pub diff: ProjectAutonomyDemotionDiff,
    pub rulesets_reconciled: usize,
}

/// Shared host controller enforcing the three Spec §2.3 `autonomous_squash` instant auto-demotion
/// circuit-breakers (`#52` AC 4):
/// 1. Post-merge `base_branch` `Check` failure or `PolicyStop:BaseBranchBroken`,
/// 2. Human `Revert` of a factory commit on `base_branch`, or
/// 3. `>= 2` Work items in a rolling window of `5` hitting `ReworkCapReached` or post-eligibility failure.
///
/// Tripping any breaker immediately:
/// - Demotes `projects.toml` to `autonomy_mode = "human_merge"`,
/// - Pauses `"auto_ready"` promotions (`scheduled_ticket_policy = "intake"`, `explore_auto_ready = false`),
/// - Reconciles `tsf-default-branch` back to `required_approving_review_count: 1`, and
/// - Fires `AutonomyDemoted` (`ops-fault@1` + `tsf:ops` issue + `terminal-notifier` desktop alert).
pub struct AutonomyCircuitBreakerController {
    state_dir: PathBuf,
    ledger: Arc<Mutex<RunsLedger>>,
    rulesets: Arc<dyn RulesetProtectionReconciler>,
    ops_sink: Option<Arc<dyn OpsAlertSink>>,
    app_ids_by_owner: BTreeMap<String, u64>,
    registry_write_lock: Mutex<()>,
}

impl AutonomyCircuitBreakerController {
    pub fn new(
        state_dir: PathBuf,
        ledger: Arc<Mutex<RunsLedger>>,
        rulesets: Arc<dyn RulesetProtectionReconciler>,
        ops_sink: Option<Arc<dyn OpsAlertSink>>,
        app_ids_by_owner: BTreeMap<String, u64>,
    ) -> Self {
        Self {
            state_dir,
            ledger,
            rulesets,
            ops_sink,
            app_ids_by_owner,
            registry_write_lock: Mutex::new(()),
        }
    }

    /// Record a Work-item `ReworkCapReached` or post-eligibility failure in `RunsLedger` and
    /// immediately evaluate Circuit-Breaker #3 across the trailing `5` Work items (`#52` AC 4).
    pub async fn record_workitem_failure_and_trip_if_needed(
        &self,
        project_id: &str,
        workitem_id: &str,
        epoch_id: u32,
        fault_code: FaultCode,
        detail: &str,
        occurred_at_ms: i64,
    ) -> Result<Option<AutonomyDemotionOutcome>, String> {
        {
            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
            guard
                .record_autonomy_workitem_failure(
                    project_id,
                    workitem_id,
                    epoch_id,
                    fault_code.as_str(),
                    detail,
                    occurred_at_ms,
                )
                .map_err(|e| format!("record_autonomy_workitem_failure failed: {e}"))?;
        }
        self.evaluate_and_trip_if_needed(project_id, None, None, Some(workitem_id.to_string()))
            .await
    }

    /// Evaluate all three circuit-breakers for `project_id` and execute instant auto-demotion if
    /// `project_id` is currently in `autonomous_squash` and any breaker tripped.
    pub async fn evaluate_and_trip_if_needed(
        &self,
        project_id: &str,
        post_merge_base_broken_detail: Option<String>,
        human_revert_commit: Option<String>,
        triggering_workitem_id: Option<String>,
    ) -> Result<Option<AutonomyDemotionOutcome>, String> {
        let rolling_outcomes = {
            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
            guard
                .query_trailing_autonomy_workitem_outcomes(
                    project_id,
                    AUTONOMY_CIRCUIT_BREAKER_WINDOW,
                )
                .map_err(|e| format!("query_trailing_autonomy_workitem_outcomes failed: {e}"))?
        };

        let (reason, diff, repos_to_reconcile) = {
            let _guard = self
                .registry_write_lock
                .lock()
                .expect("poisoned registry_write_lock");
            let flock = RegistryFlockGuard::acquire(&self.state_dir)?;
            let projects_path = self.state_dir.join("projects.toml");
            if !projects_path.exists() {
                return Ok(None);
            }
            let raw = fs::read_to_string(&projects_path)
                .map_err(|e| format!("failed to read projects.toml: {e}"))?;
            let mut cfg = ProjectsConfig::from_toml_str(&raw)
                .map_err(|e| format!("invalid projects.toml: {e}"))?;
            let Some(project) = cfg.projects.iter_mut().find(|p| p.project_id == project_id) else {
                return Ok(None);
            };

            let Some(reason) = evaluate_autonomy_circuit_breaker(&AutonomyCircuitBreakerInput {
                autonomy_mode: project.autonomy_mode,
                post_merge_base_broken_detail,
                human_revert_commit,
                rolling_workitem_outcomes: &rolling_outcomes,
                triggering_workitem_id: triggering_workitem_id.clone(),
            }) else {
                return Ok(None);
            };

            let diff = apply_autonomy_demotion_to_project(project);
            let repos_snapshot = project.repos.clone();
            write_projects_toml_unlocked(&self.state_dir, &cfg, &flock)?;
            (reason, diff, repos_snapshot)
        };

        let mut rulesets_reconciled = 0usize;
        let mut ruleset_errors = Vec::new();
        for repo_entry in &repos_to_reconcile {
            let app_id = self
                .app_ids_by_owner
                .get(&repo_entry.owner.to_ascii_lowercase())
                .copied();
            let merge_method = BareMirrorStore::in_state_dir(&self.state_dir)
                .read_repo_merge_method(&repo_entry.owner, &repo_entry.name, None)
                .unwrap_or_default();
            match self
                .rulesets
                .reconcile_protections(&ReconcileRepoProtectionsRequest {
                    owner: repo_entry.owner.clone(),
                    repo: repo_entry.name.clone(),
                    role: repo_entry.role,
                    autonomy_mode: AutonomyMode::HumanMerge,
                    app_integration_id: app_id,
                    merge_method,
                    dry_run: false,
                }) {
                Ok(_) => rulesets_reconciled += 1,
                Err(err) => {
                    tracing::warn!(
                        project_id = project_id,
                        repo = %repo_entry.full_name(),
                        error = %err,
                        "failed to reconcile GitHub Ruleset back to human_merge during AutonomyDemoted"
                    );
                    ruleset_errors.push(format!("{}: {err}", repo_entry.full_name()));
                }
            }
        }

        let summary = reason.summary(project_id);
        let detail = format!(
            "{summary}\n- projects.toml demoted to `autonomy_mode = \"human_merge\"`\n- paused_scheduled_auto_ready = {}\n- paused_explore_auto_ready = {}\n- rulesets_reconciled = {rulesets_reconciled}{}",
            diff.paused_scheduled_auto_ready,
            diff.paused_explore_auto_ready,
            if ruleset_errors.is_empty() {
                String::new()
            } else {
                format!("\n- ruleset_warnings = {}", ruleset_errors.join("; "))
            }
        );

        let now_ms = current_unix_ms();
        {
            let guard = self.ledger.lock().expect("poisoned RunsLedger mutex");
            let payload_json = json!({
                "fault_code": FaultCode::AutonomyDemoted.as_str(),
                "project_id": project_id,
                "reason": &reason,
                "summary": &summary,
                "detail": &detail,
                "paused_scheduled_auto_ready": diff.paused_scheduled_auto_ready,
                "paused_explore_auto_ready": diff.paused_explore_auto_ready,
                "rulesets_reconciled": rulesets_reconciled,
            })
            .to_string();
            let thread_id = triggering_workitem_id
                .clone()
                .unwrap_or_else(|| format!("ops/{project_id}/autonomy-demoted/{now_ms}"));
            let _ = guard.append_event(&EventInsert {
                project_id: project_id.to_string(),
                channel_path: "ops/".into(),
                thread_id,
                workitem_id: triggering_workitem_id,
                run_ulid: None,
                block_schema: "ops-fault@1".into(),
                actionable: true,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json,
                created_at_ms: now_ms,
            });
        }

        if let Some(sink) = &self.ops_sink
            && let Err(err) = sink
                .report_ops_fault(OpsFaultReport {
                    fault_code: FaultCode::AutonomyDemoted,
                    summary: summary.clone(),
                    detail,
                    occurred_at_utc: current_utc_rfc3339(),
                })
                .await
        {
            tracing::warn!(
                project_id = project_id,
                error = %err,
                "failed to deliver AutonomyDemoted tsf:ops alert"
            );
        }

        Ok(Some(AutonomyDemotionOutcome {
            project_id: project_id.to_string(),
            reason,
            diff,
            rulesets_reconciled,
        }))
    }
}

/// Injectable execution seam for `OrchestratorActivities::execute_autonomous_merge` (`#52` AC 3).
pub trait AutonomousMergeExecutor: Send + Sync {
    fn execute_autonomous_merge<'a>(
        &'a self,
        input: ExecuteAutonomousMergeInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<ExecuteAutonomousMergeOutput, ActivityError>> + Send + 'a>,
    >;
}

/// Configuration for [`LiveAutonomousMergeExecutor`].
#[derive(Clone)]
pub struct LiveAutonomousMergeExecutorConfig {
    pub state_dir: PathBuf,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub github: Arc<dyn HumanSurface>,
    pub trigger_client: Option<Arc<dyn WebhookTriggerClient>>,
}

/// Optional signing & auth config enabling zero-token host clean rebase when
/// `merge_method = "rebase"` encounters a stale-base HTTP 422 `"not a fast forward"` (Fix #50).
#[derive(Clone)]
pub struct CleanRebaseSigningConfig {
    pub secret_store: Arc<dyn SecretStore>,
    pub signing_key_account: String,
    pub committer_name: String,
    pub committer_email: String,
    pub github_app_client: Arc<GitHubAppClient>,
    pub git_remote_base_url: Option<String>,
}

/// Production retryable `ExecuteAutonomousMerge` implementation on `orchestrator` (`#52` AC 3).
pub struct LiveAutonomousMergeExecutor {
    cfg: LiveAutonomousMergeExecutorConfig,
    git_host: Option<Arc<dyn GitHost>>,
    clean_rebase: Option<CleanRebaseSigningConfig>,
}

enum AutomergePrecheck {
    Demoted(AutonomousMergeDisposition),
    Authorized {
        primary_git_host: GitHostId,
        companions: Vec<(String, String, GitHostId)>,
    },
}

impl LiveAutonomousMergeExecutor {
    pub fn new(cfg: LiveAutonomousMergeExecutorConfig) -> Self {
        Self {
            cfg,
            git_host: None,
            clean_rebase: None,
        }
    }

    pub fn with_git_host(mut self, git_host: Arc<dyn GitHost>) -> Self {
        self.git_host = Some(git_host);
        self
    }

    pub fn with_clean_rebase_signer(mut self, clean_rebase: CleanRebaseSigningConfig) -> Self {
        self.clean_rebase = Some(clean_rebase);
        self
    }

    fn validate_repo_host_binding(
        &self,
        owner: &str,
        repo: &str,
        configured_host: &GitHostId,
        host_cfg: Option<&HostConfig>,
    ) -> Result<(), ActivityError> {
        let adapter_kind = if let Some(hcfg) = host_cfg {
            let hosts = hcfg.effective_git_hosts();
            let entry = hosts.get(configured_host).ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Automerge repository '{owner}/{repo}' references git_host '{configured_host}' which is not configured in host.toml"
                ))))
            })?;
            Some(entry.adapter)
        } else {
            None
        };

        if let Some(host) = &self.git_host {
            if host.host_id() != configured_host {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "Automerge GitHost adapter '{}' does not match repository '{owner}/{repo}' git_host '{configured_host}'",
                        host.host_id()
                    )),
                )));
            }
        } else if configured_host.as_str() != "github"
            || adapter_kind.is_some_and(|k| k != GitHostAdapterKind::Github)
        {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "Automerge repository '{owner}/{repo}' uses non-GitHub git_host '{configured_host}' without a matching GitHost adapter"
                )),
            )));
        }

        // PR inspection (`get_pull_request`) and undraft (`mark_pull_request_ready_for_review`)
        // currently execute against `self.cfg.github`, so non-GitHub providers must fail closed
        // BEFORE any GitHub API call is issued.
        if configured_host.as_str() != "github"
            || adapter_kind.is_some_and(|k| k != GitHostAdapterKind::Github)
        {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "Automerge PR inspection/undraft for '{owner}/{repo}' cannot execute against non-GitHub git_host '{configured_host}'"
                )),
            )));
        }

        Ok(())
    }

    /// Upfront fail-closed authority & provider validation run BEFORE any PR inspection, undraft,
    /// or companion PR call (`#129` R2 P1 #5).
    fn validate_automerge_authority(
        &self,
        project_id: &str,
        owner: &str,
        repo: &str,
    ) -> Result<AutomergePrecheck, ActivityError> {
        let projects_path = self.cfg.state_dir.join("projects.toml");
        let raw = fs::read_to_string(&projects_path).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "Automerge cannot load '{}' to verify project/repo authority (failing closed): {e}",
                projects_path.display()
            ))))
        })?;
        let projects_cfg = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "invalid projects.toml '{}': {e}",
                projects_path.display()
            ))))
        })?;

        let Some(proj) = projects_cfg
            .projects
            .iter()
            .find(|p| p.project_id == project_id)
        else {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "Automerge project '{project_id}' is not enrolled in '{}' (failing closed)",
                    projects_path.display()
                )),
            )));
        };

        if !proj.enabled {
            return Ok(AutomergePrecheck::Demoted(
                AutonomousMergeDisposition::DemotedToHumanMerge {
                    reason: format!("project '{project_id}' is paused (`enabled = false`)"),
                },
            ));
        }

        if proj.autonomy_mode != AutonomyMode::AutonomousSquash {
            return Ok(AutomergePrecheck::Demoted(
                AutonomousMergeDisposition::DemotedToHumanMerge {
                    reason: format!("project '{project_id}' is currently in `human_merge` mode"),
                },
            ));
        }

        let primary_entry = match proj.resolve_repo_for_host(None, owner, repo) {
            Ok(Some(entry)) => entry,
            Err(ambig) => {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!("Automerge {ambig}")),
                )));
            }
            Ok(None) => {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "Automerge repository '{owner}/{repo}' is not enrolled in project '{project_id}' (failing closed)"
                    )),
                )));
            }
        };

        if !matches!(
            primary_entry.role,
            RepoRole::Primary | RepoRole::CompanionWorking
        ) {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "Automerge refused for non-working repository '{owner}/{repo}' (role = {:?})",
                    primary_entry.role
                )),
            )));
        }

        let host_toml_path = self.cfg.state_dir.join("host.toml");
        let host_cfg = if host_toml_path.exists() {
            let host_raw = fs::read_to_string(&host_toml_path).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Automerge cannot load '{}' to verify git_host adapter (failing closed): {e}",
                    host_toml_path.display()
                ))))
            })?;
            Some(HostConfig::from_toml_str(&host_raw).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Automerge invalid host.toml '{}': {e}",
                    host_toml_path.display()
                ))))
            })?)
        } else {
            None
        };

        let primary_git_host = primary_entry.effective_git_host_id();
        self.validate_repo_host_binding(owner, repo, &primary_git_host, host_cfg.as_ref())?;

        let mut companions = Vec::new();
        for comp in &proj.repos {
            if comp.role != RepoRole::CompanionWorking {
                continue;
            }
            let comp_host = comp.effective_git_host_id();
            let (comp_owner, comp_name) = comp.effective_owner_and_name().ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Automerge companion repository '{}' in project '{project_id}' does not have valid <owner>/<name> coordinates",
                    comp.canonical_repository()
                ))))
            })?;
            let is_primary = comp_host == primary_git_host
                && comp_owner.eq_ignore_ascii_case(owner)
                && comp_name.eq_ignore_ascii_case(repo);
            if is_primary {
                continue;
            }
            self.validate_repo_host_binding(
                comp_owner,
                comp_name,
                &comp_host,
                host_cfg.as_ref(),
            )?;
            companions.push((comp_owner.to_string(), comp_name.to_string(), comp_host));
        }

        Ok(AutomergePrecheck::Authorized {
            primary_git_host,
            companions,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_conditional_merge(
        &self,
        owner: &str,
        repo: &str,
        configured_host: &GitHostId,
        pr_number: u64,
        expected_head_sha: String,
        merge_method: MergeMethod,
        include_workflows_write: bool,
    ) -> Result<SquashMergePullRequestOutcome, ActivityError> {
        if let Some(host) = &self.git_host {
            if host.host_id() != configured_host {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "Automerge GitHost adapter '{}' does not match repository '{owner}/{repo}' git_host '{configured_host}'",
                        host.host_id()
                    )),
                )));
            }
            let repo_slug = format!("{owner}/{repo}");
            let pr_id = pr_number.to_string();
            let repo_ref = RepositoryRef {
                git_host: host.host_id().clone(),
                repository: repo_slug.clone(),
                web_url: Some(host.repository_web_url(&repo_slug)),
            };
            let pr_ref = PullRequestRef {
                repository: repo_ref,
                pull_request_id: pr_id.clone(),
                display_key: format!("#{pr_number}"),
                web_url: Some(host.pull_request_web_url(&repo_slug, &pr_id)),
            };
            let receipt = host
                .merge_pr(&ConditionalMergeRequest {
                    pull_request: pr_ref,
                    expected_head_sha,
                    merge_method,
                    commit_title: None,
                    commit_message: None,
                    authority: AuthorityContext::Factory,
                    include_workflows_write,
                })
                .await
                .map_err(|err| git_host_error_to_activity_error("merge_pr", err))?;

            if receipt.merged {
                Ok(SquashMergePullRequestOutcome::Merged {
                    sha: receipt.merge_commit_sha.unwrap_or_default(),
                    message: receipt.message,
                })
            } else if receipt.head_sha_mismatch {
                Ok(SquashMergePullRequestOutcome::HeadShaMismatch {
                    status: 409,
                    message: receipt.message,
                })
            } else {
                Ok(SquashMergePullRequestOutcome::NotMergeable {
                    status: 405,
                    message: receipt.message,
                })
            }
        } else {
            if configured_host.as_str() != "github" {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "Automerge repository '{owner}/{repo}' uses non-GitHub git_host '{configured_host}' without a matching GitHost adapter"
                    )),
                )));
            }
            self.cfg
                .github
                .merge_pull_request_squash(
                    owner,
                    repo,
                    pr_number,
                    &SquashMergePullRequestRequest {
                        sha: expected_head_sha,
                        commit_title: None,
                        commit_message: None,
                        merge_method: Some(merge_method),
                        include_workflows_write,
                    },
                )
                .await
                .map_err(|err| github_error_to_activity_error("merge_pull_request_squash", err))
        }
    }

    /// Resolve base-anchored `.tsf.toml` / host-owned `tsf.toml` from the host bare mirror.
    fn resolve_repo_config(&self, owner: &str, repo: &str, base_sha: &str) -> Option<RepoConfig> {
        let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
        let blob = if !base_sha.trim().is_empty() {
            mirrors
                .read_blob(owner, repo, base_sha, ".tsf.toml")
                .ok()
                .flatten()
        } else {
            None
        }
        .or_else(|| mirrors.read_blob(owner, repo, "HEAD", ".tsf.toml").ok().flatten());
        blob.and_then(|bytes| String::from_utf8(bytes).ok())
            .and_then(|raw| RepoConfig::from_toml_str(&raw).ok())
    }

    fn resolve_repo_merge_method(&self, owner: &str, repo: &str, base_sha: &str) -> MergeMethod {
        self.resolve_repo_config(owner, repo, base_sha)
            .map(|c| c.git.merge_method)
            .unwrap_or_default()
    }

    /// Re-verify any `.github/workflows/**` files modified by `head_sha` in the local bare mirror
    /// against `ci_automation` policy BEFORE minting `workflows: write` or merging (ADR-0023).
    /// Returns `Ok(true)` when policy-verified workflow changes are present, `Ok(false)` when no
    /// workflow files are touched (or mirror has no local copy in unit tests), or `Err(reason)` to
    /// fail closed into `ForceHumanMerge`.
    #[allow(clippy::too_many_arguments)]
    fn inspect_pr_workflow_policy_for_merge(
        &self,
        owner: &str,
        repo: &str,
        base_ref: &str,
        pr_base_sha: &str,
        fallback_base_sha: &str,
        head_sha: &str,
        ci_cfg: &tsf_policy::config::CiAutomationConfig,
    ) -> Result<bool, String> {
        let Ok(mirror_path) =
            BareMirrorStore::in_state_dir(&self.cfg.state_dir).repo_mirror_path(owner, repo)
        else {
            return Ok(false);
        };
        if !mirror_path.exists() {
            return Ok(false);
        }
        let has_commit = |rev: &str| -> bool {
            !rev.trim().is_empty()
                && std::process::Command::new("git")
                    .arg("--git-dir")
                    .arg(&mirror_path)
                    .args(["rev-parse", "--verify", "--quiet", &format!("{rev}^{{commit}}")])
                    .env("GIT_TERMINAL_PROMPT", "0")
                    .output()
                    .is_ok_and(|o| o.status.success())
        };
        if !has_commit(head_sha) {
            return Ok(false);
        }
        let origin_ref = format!("refs/remotes/origin/{base_ref}");
        let local_ref = format!("refs/heads/{base_ref}");
        let base_rev = if has_commit(pr_base_sha) {
            pr_base_sha.to_string()
        } else if !base_ref.is_empty() && has_commit(&origin_ref) {
            origin_ref
        } else if !base_ref.is_empty() && has_commit(&local_ref) {
            local_ref
        } else if has_commit(fallback_base_sha) {
            fallback_base_sha.to_string()
        } else {
            return Ok(false);
        };
        match validate_mirror_workflow_diff(&mirror_path, &base_rev, head_sha, ci_cfg) {
            Ok(wf_paths) => Ok(!wf_paths.is_empty()),
            Err(GitPublishError::ForbiddenPath(errs)) => Err(format!(
                "CI workflow policy violation before autonomous merge: {}",
                errs.join("; ")
            )),
            Err(err) => Err(format!(
                "failed to verify CI workflow policy before autonomous merge: {err}"
            )),
        }
    }
}

impl AutonomousMergeExecutor for LiveAutonomousMergeExecutor {
    fn execute_autonomous_merge<'a>(
        &'a self,
        input: ExecuteAutonomousMergeInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<ExecuteAutonomousMergeOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let comment_target = input.issue_number.unwrap_or(input.pr_number);

            // 1. Honor explicit `force_human_merge` (`Retro` PRs and `.tsf.toml` floor relaxations).
            if input.force_human_merge {
                return Ok(ExecuteAutonomousMergeOutput {
                    run_id: input.run_id,
                    disposition: AutonomousMergeDisposition::ForceHumanMerge {
                        reason: "force_human_merge = true requires human merge approval".into(),
                    },
                    pinned_comment_id: None,
                });
            }

            // 2. Upfront fail-closed authority, enrollment, role, and git_host validation
            //    BEFORE any PR inspection, undraft, or companion PR call!
            let (primary_git_host, validated_companions) = match self.validate_automerge_authority(
                &input.project_id,
                &input.owner,
                &input.repo,
            )? {
                AutomergePrecheck::Demoted(disposition) => {
                    return Ok(ExecuteAutonomousMergeOutput {
                        run_id: input.run_id,
                        disposition,
                        pinned_comment_id: None,
                    });
                }
                AutomergePrecheck::Authorized {
                    primary_git_host,
                    companions,
                } => (primary_git_host, companions),
            };

            // 3. Inspect live pull request state, SHA match, Retro marker, and `mergeable`.
            let pr = self
                .cfg
                .github
                .get_pull_request(&input.owner, &input.repo, input.pr_number)
                .await
                .map_err(|err| github_error_to_activity_error("get_pull_request", err))?;

            if pr.state.eq_ignore_ascii_case("closed") {
                return Ok(ExecuteAutonomousMergeOutput {
                    run_id: input.run_id,
                    disposition: AutonomousMergeDisposition::AlreadyMerged,
                    pinned_comment_id: None,
                });
            }

            if is_retro_branch_or_pr(Some(&pr.head_ref), Some(&pr.body)) {
                return Ok(ExecuteAutonomousMergeOutput {
                    run_id: input.run_id,
                    disposition: AutonomousMergeDisposition::ForceHumanMerge {
                        reason: "Retro PRs (`tsf/retro-*`) always require human merge".into(),
                    },
                    pinned_comment_id: None,
                });
            }

            if !pr.head_sha.is_empty() && pr.head_sha != input.head_sha {
                return Ok(ExecuteAutonomousMergeOutput {
                    run_id: input.run_id,
                    disposition: AutonomousMergeDisposition::SupersededHeadSha {
                        observed_head_sha: pr.head_sha,
                        new_base_sha: None,
                        clean_rebase_carry_forward: None,
                    },
                    pinned_comment_id: None,
                });
            }

            if pr.mergeable == Some(false) {
                return Ok(ExecuteAutonomousMergeOutput {
                    run_id: input.run_id,
                    disposition: AutonomousMergeDisposition::MergeConflict {
                        base_branch: pr.base_ref,
                        base_sha: pr.base_sha,
                        detail:
                            "GitHub reported `pull_request.mergeable == false` against base_branch"
                                .into(),
                    },
                    pinned_comment_id: None,
                });
            }

            // 4. Undraft via GraphQL `markPullRequestReadyForReview` with ZERO `requested_reviewers`
            //    calls so operators never receive unnecessary human review notifications (`#52` AC 3).
            let mut undrafted = false;
            if pr.draft && !pr.node_id.is_empty() {
                self.cfg
                    .github
                    .mark_pull_request_ready_for_review(&input.owner, &input.repo, &pr.node_id)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("mark_pull_request_ready_for_review", err)
                    })?;
                undrafted = true;
            }

            // 5. Synchronous conditional merge with base-anchored `[git].merge_method`
            //    (`"rebase"` default, `"merge"`, or `"squash"`) and `expected_head_sha` (`#76`, `#129` P1 #8).
            //
            // Fix #61: When `[git].merge_method = "squash"` and host SSH signing is configured,
            // squash the PR branch locally into a single PR-linked (`(#<pr_number>)`) Ed25519
            // SSH-signed human commit (`Author = human`, `Committer = human`, zero
            // `tsf-factory[bot]` authorship, portable across git hosts), verify deterministically
            // with zero-token Stage-2 carry-forward, and fast-forward `base_branch` via
            // `MergeMethod::Rebase` (`PATCH /git/refs/heads/<base>`, `force: false`).
            let repo_cfg =
                self.resolve_repo_config(&input.owner, &input.repo, &input.base_sha);
            let merge_method = repo_cfg
                .as_ref()
                .map(|c| c.git.merge_method)
                .unwrap_or_default();
            let ci_automation = repo_cfg
                .as_ref()
                .map(|c| c.ci_automation.clone())
                .unwrap_or_default();
            let touches_workflows = match self.inspect_pr_workflow_policy_for_merge(
                &input.owner,
                &input.repo,
                &pr.base_ref,
                &pr.base_sha,
                &input.base_sha,
                &input.head_sha,
                &ci_automation,
            ) {
                Ok(v) => v,
                Err(reason) => {
                    return Ok(ExecuteAutonomousMergeOutput {
                        run_id: input.run_id,
                        disposition: AutonomousMergeDisposition::ForceHumanMerge { reason },
                        pinned_comment_id: None,
                    });
                }
            };
            let mut api_merge_method = merge_method;
            if merge_method == MergeMethod::Squash
                && !pr.head_ref.is_empty()
                && !pr.base_ref.is_empty()
                && let Some(ref cr) = self.clean_rebase
            {
                let mirror_path_res = BareMirrorStore::in_state_dir(&self.cfg.state_dir)
                    .repo_mirror_path(&input.owner, &input.repo);
                let now_secs = current_unix_secs();
                let mut scope =
                    TokenScope::for_repo(&input.repo).with_permission("contents", "write");
                if touches_workflows {
                    scope = scope.with_permission("workflows", "write");
                }
                match (
                    mirror_path_res,
                    cr.secret_store.read_secret(&cr.signing_key_account),
                ) {
                    (Ok(mirror_path), Ok(pem_bytes)) if mirror_path.exists() => {
                        if let Ok(pem_str) = std::str::from_utf8(&pem_bytes)
                            && let Ok(signer) = SshCommitSigner::from_openssh_pem(pem_str)
                            && let Ok(tok) = cr
                                .github_app_client
                                .installation_token(&input.owner, &scope, now_secs)
                                .await
                        {
                            let remote_url = match &cr.git_remote_base_url {
                                Some(base) => format!(
                                    "{}/{}/{}.git",
                                    base.trim_end_matches('/'),
                                    input.owner,
                                    input.repo
                                ),
                                None => format!(
                                    "https://github.com/{}/{}.git",
                                    input.owner, input.repo
                                ),
                            };
                            let squash_req = CleanHostSquashRequest {
                                mirror_path,
                                remote_url,
                                auth: GitAuth::HttpsBearerToken(tok.as_str().to_string().into()),
                                branch_name: pr.head_ref.clone(),
                                base_branch: pr.base_ref.clone(),
                                expected_head_sha: input.head_sha.clone(),
                                committer_name: cr.committer_name.clone(),
                                committer_email: cr.committer_email.clone(),
                                timestamp_secs: now_secs as i64,
                                pr_number: input.pr_number,
                                pr_title: pr.title.clone(),
                                issue_number: input.issue_number,
                            };
                            match squash_clean_signed_branch_in_mirror(&squash_req, &signer) {
                                Ok(CleanHostSquashOutcome::Squashed {
                                    new_head_sha,
                                    new_base_sha,
                                    identical_diff_sha256,
                                    ..
                                }) => {
                                    let carry_forward =
                                        identical_diff_sha256.map(|diff_sha| {
                                            CleanRebaseCarryForward {
                                                prior_head_sha: input.head_sha.clone(),
                                                new_base_sha: new_base_sha.clone(),
                                                identical_diff_sha256: diff_sha,
                                            }
                                        });
                                    return Ok(ExecuteAutonomousMergeOutput {
                                        run_id: input.run_id,
                                        disposition:
                                            AutonomousMergeDisposition::SupersededHeadSha {
                                                observed_head_sha: new_head_sha,
                                                new_base_sha: Some(new_base_sha),
                                                clean_rebase_carry_forward: carry_forward,
                                            },
                                        pinned_comment_id: None,
                                    });
                                }
                                Ok(CleanHostSquashOutcome::AlreadySquashedAndUpToDate) => {
                                    // Already a single PR-linked SSH-signed commit directly on top
                                    // of live base_branch: fast-forward verbatim (zero bot author).
                                    api_merge_method = MergeMethod::Rebase;
                                }
                                Ok(CleanHostSquashOutcome::HeadMoved { observed_head_sha }) => {
                                    return Ok(ExecuteAutonomousMergeOutput {
                                        run_id: input.run_id,
                                        disposition:
                                            AutonomousMergeDisposition::SupersededHeadSha {
                                                observed_head_sha,
                                                new_base_sha: None,
                                                clean_rebase_carry_forward: None,
                                            },
                                        pinned_comment_id: None,
                                    });
                                }
                                Ok(CleanHostSquashOutcome::HasConflicts { detail }) => {
                                    tracing::info!(
                                        owner = %input.owner,
                                        repo = %input.repo,
                                        pr_number = input.pr_number,
                                        detail = %detail,
                                        "clean host squash had conflicts; falling back to Rework"
                                    );
                                    return Ok(ExecuteAutonomousMergeOutput {
                                        run_id: input.run_id,
                                        disposition: AutonomousMergeDisposition::MergeConflict {
                                            base_branch: pr.base_ref,
                                            base_sha: pr.base_sha,
                                            detail,
                                        },
                                        pinned_comment_id: None,
                                    });
                                }
                                Err(err) => {
                                    let err_str = err.to_string();
                                    let lower = err_str.to_ascii_lowercase();
                                    let is_transient_net = lower.contains("unable to access")
                                        || lower.contains("timed out")
                                        || lower.contains("could not resolve")
                                        || lower.contains("connection reset")
                                        || lower.contains("early eof")
                                        || lower.contains("502")
                                        || lower.contains("503")
                                        || lower.contains("504");
                                    if is_transient_net {
                                        tracing::warn!(
                                            owner = %input.owner,
                                            repo = %input.repo,
                                            pr_number = input.pr_number,
                                            error = %err_str,
                                            "clean host squash hit transient network error; retrying via Temporal (Fix #63c)"
                                        );
                                        return Err(ActivityError::Application(Box::new(
                                            ApplicationFailure::builder(format!(
                                                "transient network error during clean host squash: {err_str}"
                                            ))
                                            .type_name(FaultCode::NetworkBlip.as_str().to_string())
                                            .build(),
                                        )));
                                    }
                                    tracing::warn!(
                                        owner = %input.owner,
                                        repo = %input.repo,
                                        pr_number = input.pr_number,
                                        error = %err_str,
                                        "clean host squash failed; falling back to Rework"
                                    );
                                    return Ok(ExecuteAutonomousMergeOutput {
                                        run_id: input.run_id,
                                        disposition: AutonomousMergeDisposition::MergeConflict {
                                            base_branch: pr.base_ref,
                                            base_sha: pr.base_sha,
                                            detail: format!("host squash error: {err_str}"),
                                        },
                                        pinned_comment_id: None,
                                    });
                                }
                            }
                        }
                    }
                    (mirror_res, secret_res) => {
                        tracing::warn!(
                            owner = %input.owner,
                            repo = %input.repo,
                            pr_number = input.pr_number,
                            mirror_ok = mirror_res.is_ok(),
                            secret_ok = secret_res.is_ok(),
                            "clean host squash prerequisites unavailable; falling back to git host merge"
                        );
                    }
                }
            }

            let merge_outcome = self
                .execute_conditional_merge(
                    &input.owner,
                    &input.repo,
                    &primary_git_host,
                    input.pr_number,
                    input.head_sha.clone(),
                    api_merge_method,
                    touches_workflows,
                )
                .await?;

            match merge_outcome {
                SquashMergePullRequestOutcome::Merged { sha, .. } => {
                    let mut companion_merged_prs = Vec::new();
                    if !pr.head_ref.is_empty() {
                        for (comp_owner, comp_name, comp_host) in &validated_companions {
                            if let Ok(Some(comp_pr)) = self
                                .cfg
                                .github
                                .find_open_pr_for_branch(comp_owner, comp_name, &pr.head_ref)
                                .await
                            {
                                if comp_pr.draft
                                    && let Ok(comp_detail) = self
                                        .cfg
                                        .github
                                        .get_pull_request(comp_owner, comp_name, comp_pr.number)
                                        .await
                                    && !comp_detail.node_id.is_empty()
                                {
                                    let _ = self
                                        .cfg
                                        .github
                                        .mark_pull_request_ready_for_review(
                                            comp_owner,
                                            comp_name,
                                            &comp_detail.node_id,
                                        )
                                        .await;
                                }
                                let comp_merge_method = self.resolve_repo_merge_method(
                                    comp_owner,
                                    comp_name,
                                    "",
                                );
                                if !comp_pr.head_sha.is_empty()
                                    && let Ok(SquashMergePullRequestOutcome::Merged { .. }) = self
                                        .execute_conditional_merge(
                                            comp_owner,
                                            comp_name,
                                            comp_host,
                                            comp_pr.number,
                                            comp_pr.head_sha,
                                            comp_merge_method,
                                            false,
                                        )
                                        .await
                                {
                                    companion_merged_prs.push(comp_pr.number);
                                }
                            }
                        }
                    }

                    let short_merge = &sha[..sha.len().min(12)];
                    let merge_verb = match merge_method {
                        MergeMethod::Rebase => "rebase-merged",
                        MergeMethod::Merge => "merge-committed",
                        MergeMethod::Squash => "squash-merged",
                    };
                    let pinned_id = self
                        .cfg
                        .github
                        .upsert_pinned_status_comment(
                            &input.owner,
                            &input.repo,
                            comment_target,
                            &input.workitem_id,
                            &format!(
                                "All 3 automated Brakes passed (`tsf/check`, `tsf/adversarial-verify`, `tsf/automated-review`); PR #{} {merge_verb} autonomously at `{short_merge}` (`autonomous_squash`, `merge_method={}`).",
                                input.pr_number,
                                merge_method.as_str(),
                            ),
                        )
                        .await
                        .ok();

                    let had_gh_changes_requested = self
                        .cfg
                        .github
                        .list_pull_request_reviews(&input.owner, &input.repo, input.pr_number)
                        .await
                        .ok()
                        .is_some_and(|revs| {
                            revs.iter()
                                .any(|r| r.state.eq_ignore_ascii_case("CHANGES_REQUESTED"))
                        });
                    let now_ms = current_unix_ms();
                    let mut retro_watermark_dispatched = None;
                    {
                        let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                        // ADR-0025 (Fix #66): Resolve any active project quarantine tied to this
                        // merged self-heal ticket immediately so parked feature work unblocks even
                        // before GitHub delivers the `issues.closed` webhook.
                        if let Some(issue_num) = input.issue_number {
                            let _ = guard.resolve_project_quarantine_by_repair_issue(
                                &input.project_id,
                                issue_num,
                                now_ms,
                                &format!(
                                    "self-heal PR #{} merged autonomously at {short_merge}",
                                    input.pr_number
                                ),
                            );
                        }
                        let clean_merge = !had_gh_changes_requested
                            && !guard
                                .has_unclean_human_merge_signals(
                                    &input.project_id,
                                    &input.workitem_id,
                                    Some(&input.head_sha),
                                )
                                .unwrap_or(false);
                        if let Ok(rollup) = guard.record_merged_delivery_pr(
                            &input.project_id,
                            &input.workitem_id,
                            input.pr_number,
                            clean_merge,
                            now_ms,
                        ) && should_trigger_watermark_retro(
                            rollup.merged_delivery_prs,
                            rollup.retro_watermark_pr_count,
                            false,
                        ) {
                            retro_watermark_dispatched = Some(rollup.merged_delivery_prs);
                        }
                    }

                    if let (Some(merged_count), Some(trigger)) =
                        (retro_watermark_dispatched, &self.cfg.trigger_client)
                    {
                        let retro_wf_id =
                            format!("sched/{}/retro-watermark-{merged_count}", input.project_id);
                        let retro_input = ScheduledTriggerInput {
                            schedule_name: format!("retro-watermark-{merged_count}"),
                            project_id: input.project_id.clone(),
                            task_kind: ScheduledTaskKind::Retro(ScheduledRetroInput {
                                owner: input.owner.clone(),
                                repo: input.repo.clone(),
                                trigger_label: format!("watermark-{merged_count}"),
                                prompt_file: None,
                                pool: None,
                                is_scheduled_tick: false,
                                manual_trigger: false,
                            }),
                            timing: WorkflowTimingConfig::default(),
                        };
                        let _ = trigger
                            .start_watermark_retro(retro_wf_id, retro_input)
                            .await;
                    }

                    Ok(ExecuteAutonomousMergeOutput {
                        run_id: input.run_id,
                        disposition: AutonomousMergeDisposition::Merged {
                            merge_commit_sha: sha,
                            undrafted,
                            companion_merged_prs,
                            retro_watermark_dispatched,
                        },
                        pinned_comment_id: pinned_id,
                    })
                }

                SquashMergePullRequestOutcome::HeadShaMismatch { .. } => {
                    let observed = self
                        .cfg
                        .github
                        .get_pull_request(&input.owner, &input.repo, input.pr_number)
                        .await
                        .map(|p| p.head_sha)
                        .unwrap_or_else(|_| pr.head_sha);
                    Ok(ExecuteAutonomousMergeOutput {
                        run_id: input.run_id,
                        disposition: AutonomousMergeDisposition::SupersededHeadSha {
                            observed_head_sha: observed,
                            new_base_sha: None,
                            clean_rebase_carry_forward: None,
                        },
                        pinned_comment_id: None,
                    })
                }

                SquashMergePullRequestOutcome::NotMergeable { status, message } => {
                    let lower_msg = message.to_ascii_lowercase();

                    // Fix C: GitHub returns HTTP 405 with "<Method> merges are not allowed on
                    // this repository." when the repository's merge-method policy disallows the
                    // configured merge method (`allow_rebase_merge`, `allow_squash_merge`, or
                    // `allow_merge_commit`). This is a repository configuration error, NOT a git
                    // merge conflict — never misclassify it as `MergeConflict` or wake a useless
                    // code-rework container.
                    if is_repo_merge_method_policy_refusal(status, &lower_msg) {
                        let required_setting =
                            required_repo_merge_method_setting(&lower_msg, api_merge_method);
                        tracing::error!(
                            owner = %input.owner,
                            repo = %input.repo,
                            pr_number = input.pr_number,
                            merge_method = api_merge_method.as_str(),
                            required_setting,
                            http_status = status,
                            message = %message,
                            "autonomous merge refused by repository merge-method policy (not a merge conflict)"
                        );
                        return Err(ActivityError::Application(Box::new(
                            ApplicationFailure::non_retryable(format!(
                                "Repository '{}/{}' disallows `{}` merges (HTTP {status}: {message}). \
                                 This is a GitHub repository configuration error, not a merge conflict: \
                                 enable `{required_setting}` on '{}/{}' (Settings -> Pull Requests, or \
                                 `gh api -X PATCH repos/{}/{} -f {required_setting}=true`) or align `[git].merge_method` in `.tsf.toml`.",
                                input.owner,
                                input.repo,
                                api_merge_method.as_str(),
                                input.owner,
                                input.repo,
                                input.owner,
                                input.repo,
                            )),
                        )));
                    }

                    // Fix #50 / #50b: When `merge_method = "rebase"` hits a non-fast-forward
                    // refusal (HTTP 422 directly or mapped to HTTP 405 through `GitHubGitHost`)
                    // because a sibling PR advanced `base_branch` while this PR was verifying,
                    // attempt a zero-token, zero-worktree host clean rebase with in-memory SSH
                    // signing and strict CAS `--force-with-lease` before falling back to LLM Rework.
                    let is_stale_base_nff = lower_msg.contains("not a fast forward")
                        || lower_msg.contains("not fast forward")
                        || lower_msg.contains("behind the base branch")
                        || lower_msg.contains("base branch was modified");
                    if matches!(status, 405 | 409 | 422)
                        && api_merge_method == MergeMethod::Rebase
                        && is_stale_base_nff
                        && !pr.head_ref.is_empty()
                        && !pr.base_ref.is_empty()
                        && let Some(ref cr) = self.clean_rebase
                    {
                        let mirror_path_res = BareMirrorStore::in_state_dir(&self.cfg.state_dir)
                            .repo_mirror_path(&input.owner, &input.repo);
                        let now_secs = current_unix_secs();
                        let mut scope = TokenScope::for_repo(&input.repo)
                            .with_permission("contents", "write");
                        if touches_workflows {
                            scope = scope.with_permission("workflows", "write");
                        }
                        match (
                            mirror_path_res,
                            cr.secret_store.read_secret(&cr.signing_key_account),
                        ) {
                            (Ok(mirror_path), Ok(pem_bytes)) if mirror_path.exists() => {
                                if let Ok(pem_str) = std::str::from_utf8(&pem_bytes)
                                    && let Ok(signer) = SshCommitSigner::from_openssh_pem(pem_str)
                                    && let Ok(tok) = cr
                                        .github_app_client
                                        .installation_token(&input.owner, &scope, now_secs)
                                        .await
                                {
                                    let remote_url = match &cr.git_remote_base_url {
                                        Some(base) => format!(
                                            "{}/{}/{}.git",
                                            base.trim_end_matches('/'),
                                            input.owner,
                                            input.repo
                                        ),
                                        None => format!(
                                            "https://github.com/{}/{}.git",
                                            input.owner, input.repo
                                        ),
                                    };
                                    if merge_method == MergeMethod::Squash {
                                        let squash_req = CleanHostSquashRequest {
                                            mirror_path,
                                            remote_url,
                                            auth: GitAuth::HttpsBearerToken(
                                                tok.as_str().to_string().into(),
                                            ),
                                            branch_name: pr.head_ref.clone(),
                                            base_branch: pr.base_ref.clone(),
                                            expected_head_sha: input.head_sha.clone(),
                                            committer_name: cr.committer_name.clone(),
                                            committer_email: cr.committer_email.clone(),
                                            timestamp_secs: now_secs as i64,
                                            pr_number: input.pr_number,
                                            pr_title: pr.title.clone(),
                                            issue_number: input.issue_number,
                                        };
                                        match squash_clean_signed_branch_in_mirror(
                                            &squash_req,
                                            &signer,
                                        ) {
                                            Ok(CleanHostSquashOutcome::Squashed {
                                                new_head_sha,
                                                new_base_sha,
                                                identical_diff_sha256,
                                                ..
                                            }) => {
                                                let carry_forward =
                                                    identical_diff_sha256.map(|diff_sha| {
                                                        CleanRebaseCarryForward {
                                                            prior_head_sha: input.head_sha.clone(),
                                                            new_base_sha: new_base_sha.clone(),
                                                            identical_diff_sha256: diff_sha,
                                                        }
                                                    });
                                                return Ok(ExecuteAutonomousMergeOutput {
                                                    run_id: input.run_id,
                                                    disposition: AutonomousMergeDisposition::SupersededHeadSha {
                                                        observed_head_sha: new_head_sha,
                                                        new_base_sha: Some(new_base_sha),
                                                        clean_rebase_carry_forward: carry_forward,
                                                    },
                                                    pinned_comment_id: None,
                                                });
                                            }
                                            Ok(CleanHostSquashOutcome::HeadMoved {
                                                observed_head_sha,
                                            }) => {
                                                return Ok(ExecuteAutonomousMergeOutput {
                                                    run_id: input.run_id,
                                                    disposition: AutonomousMergeDisposition::SupersededHeadSha {
                                                        observed_head_sha,
                                                        new_base_sha: None,
                                                        clean_rebase_carry_forward: None,
                                                    },
                                                    pinned_comment_id: None,
                                                });
                                            }
                                            Ok(CleanHostSquashOutcome::HasConflicts { detail }) => {
                                                tracing::info!(
                                                    owner = %input.owner,
                                                    repo = %input.repo,
                                                    pr_number = input.pr_number,
                                                    detail = %detail,
                                                    "post-race clean host squash had conflicts; falling back to Rework"
                                                );
                                            }
                                            Ok(CleanHostSquashOutcome::AlreadySquashedAndUpToDate) => {}
                                            Err(err) => {
                                                tracing::warn!(
                                                    owner = %input.owner,
                                                    repo = %input.repo,
                                                    pr_number = input.pr_number,
                                                    error = %err,
                                                    "post-race clean host squash failed; falling back to Rework"
                                                );
                                            }
                                        }
                                    } else {
                                        let rebase_req = CleanHostRebaseRequest {
                                            mirror_path,
                                            remote_url,
                                            auth: GitAuth::HttpsBearerToken(
                                                tok.as_str().to_string().into(),
                                            ),
                                            branch_name: pr.head_ref.clone(),
                                            base_branch: pr.base_ref.clone(),
                                            expected_head_sha: input.head_sha.clone(),
                                            committer_name: cr.committer_name.clone(),
                                            committer_email: cr.committer_email.clone(),
                                            timestamp_secs: now_secs as i64,
                                        };
                                        match rebase_clean_signed_branch_in_mirror(&rebase_req, &signer)
                                        {
                                            Ok(CleanHostRebaseOutcome::Rebased {
                                                new_head_sha,
                                                new_base_sha,
                                                identical_diff_sha256,
                                                ..
                                            }) => {
                                                let carry_forward = identical_diff_sha256.map(|diff_sha| {
                                                    CleanRebaseCarryForward {
                                                        prior_head_sha: input.head_sha.clone(),
                                                        new_base_sha: new_base_sha.clone(),
                                                        identical_diff_sha256: diff_sha,
                                                    }
                                                });
                                                return Ok(ExecuteAutonomousMergeOutput {
                                                    run_id: input.run_id,
                                                    disposition:
                                                        AutonomousMergeDisposition::SupersededHeadSha {
                                                            observed_head_sha: new_head_sha,
                                                            new_base_sha: Some(new_base_sha),
                                                            clean_rebase_carry_forward: carry_forward,
                                                        },
                                                    pinned_comment_id: None,
                                                });
                                            }
                                            Ok(CleanHostRebaseOutcome::HeadMoved {
                                                observed_head_sha,
                                            }) => {
                                                return Ok(ExecuteAutonomousMergeOutput {
                                                    run_id: input.run_id,
                                                    disposition:
                                                        AutonomousMergeDisposition::SupersededHeadSha {
                                                            observed_head_sha,
                                                            new_base_sha: None,
                                                            clean_rebase_carry_forward: None,
                                                        },
                                                    pinned_comment_id: None,
                                                });
                                            }
                                            Ok(CleanHostRebaseOutcome::HasConflicts { detail }) => {
                                                tracing::info!(
                                                    owner = %input.owner,
                                                    repo = %input.repo,
                                                    pr_number = input.pr_number,
                                                    detail = %detail,
                                                    "clean host rebase had conflicts; falling back to Rework"
                                                );
                                            }
                                            Ok(CleanHostRebaseOutcome::AlreadyUpToDate) => {}
                                            Err(err) => {
                                                tracing::warn!(
                                                    owner = %input.owner,
                                                    repo = %input.repo,
                                                    pr_number = input.pr_number,
                                                    error = %err,
                                                    "clean host rebase failed; falling back to Rework"
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            (mirror_res, secret_res) => {
                                tracing::warn!(
                                    owner = %input.owner,
                                    repo = %input.repo,
                                    pr_number = input.pr_number,
                                    mirror_ok = mirror_res.is_ok(),
                                    secret_ok = secret_res.is_ok(),
                                    "clean host rebase prerequisites unavailable; falling back to Rework"
                                );
                            }
                        }
                    }

                    Ok(ExecuteAutonomousMergeOutput {
                        run_id: input.run_id,
                        disposition: AutonomousMergeDisposition::MergeConflict {
                            base_branch: pr.base_ref,
                            base_sha: pr.base_sha,
                            detail: format!("HTTP {status}: {message}"),
                        },
                        pinned_comment_id: None,
                    })
                }
            }
        })
    }
}

/// Returns `true` when an HTTP 405 merge refusal indicates a repository merge-method policy
/// restriction (rebase, squash, or merge commits disallowed) rather than a PR merge conflict.
fn is_repo_merge_method_policy_refusal(status: u16, lower_msg: &str) -> bool {
    status == 405 && lower_msg.contains("not allowed on this repository")
}

/// Map a lowercased GitHub HTTP 405 merge-method policy refusal message (or fallback
/// [`MergeMethod`]) to the exact GitHub repository setting required to allow it.
fn required_repo_merge_method_setting(
    lower_msg: &str,
    api_merge_method: MergeMethod,
) -> &'static str {
    if lower_msg.contains("rebase") {
        "allow_rebase_merge"
    } else if lower_msg.contains("squash") {
        "allow_squash_merge"
    } else if lower_msg.contains("merge commit") {
        "allow_merge_commit"
    } else {
        match api_merge_method {
            MergeMethod::Rebase => "allow_rebase_merge",
            MergeMethod::Squash => "allow_squash_merge",
            MergeMethod::Merge => "allow_merge_commit",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_merge_method_policy_refusal_matches_405_policy_messages_only() {
        assert!(is_repo_merge_method_policy_refusal(
            405,
            "rebase merges are not allowed on this repository."
        ));
        assert!(is_repo_merge_method_policy_refusal(
            405,
            "squash merges are not allowed on this repository."
        ));
        assert!(is_repo_merge_method_policy_refusal(
            405,
            "merge commits are not allowed on this repository."
        ));
        assert!(!is_repo_merge_method_policy_refusal(
            405,
            "pull request is not mergeable"
        ));
        assert!(!is_repo_merge_method_policy_refusal(
            409,
            "rebase merges are not allowed on this repository."
        ));
        assert!(!is_repo_merge_method_policy_refusal(
            422,
            "update is not a fast forward"
        ));
    }

    #[test]
    fn required_repo_merge_method_setting_maps_each_method() {
        assert_eq!(
            required_repo_merge_method_setting(
                "rebase merges are not allowed on this repository.",
                MergeMethod::Squash
            ),
            "allow_rebase_merge"
        );
        assert_eq!(
            required_repo_merge_method_setting(
                "squash merges are not allowed on this repository.",
                MergeMethod::Rebase
            ),
            "allow_squash_merge"
        );
        assert_eq!(
            required_repo_merge_method_setting(
                "merge commits are not allowed on this repository.",
                MergeMethod::Rebase
            ),
            "allow_merge_commit"
        );
        assert_eq!(
            required_repo_merge_method_setting(
                "merges are not allowed on this repository.",
                MergeMethod::Rebase
            ),
            "allow_rebase_merge"
        );
    }
}
