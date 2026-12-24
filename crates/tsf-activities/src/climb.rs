//! Orchestrator-side context assembly, candidate PR publication, clean-room baseline score
//! caching, Pareto gate finalization, and `dead_end` blackboard recording for Hill-Climbing
//! (`[[climbs]]` / `Ratchet`, `#51`, Spec §2.1 #10, §3.4 `P2C`, ADR-0012).

use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use serde_json::json;
use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::git_host::{BrakePublicationRequest, GitHost};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::git_publish::{
    BundlePublishRequest, GitPublishError, inspect_bundle_against_base,
    publish_bundle_signed_and_guarded,
};
use tsf_adapters::github::{CreateCheckRunRequest, CreatePullRequestRequest, HumanSurface};
use tsf_adapters::github_webhook::DEFAULT_GITHUB_WEB_BASE_URL;
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::{
    CheckOutcomePersistence, CiHealthRow, ClimbScoreCacheRow, DiscoveryRow, EventInsert,
    RunFtsEntry, RunRecord, RunsLedger,
};
use tsf_adapters::signing::SshCommitSigner;
use tsf_policy::climb::{
    ClimbParetoInput, ClimbPromptInput, build_climb_prompt_packet, climb_branch_name,
    climb_branch_prefix, effective_climb_immutable_globs, evaluate_climb_pareto_gate,
    render_climb_pr_marker, validate_climb_immutable_coverage,
};
use tsf_policy::config::{
    AdversarialProbeMode, GitHostAdapterKind, HostConfig, ProjectsConfig, RepoConfig, RepoRole,
    RunnerPool,
};
use tsf_policy::evidence::EvidenceBlackboardInput;
use tsf_policy::fault::{CheckRunConclusion, FailureBucket, FaultCode};
use tsf_policy::id::RunId;
use tsf_policy::identity::{GitHostId, RepositoryRef};
use tsf_policy::implement::PromptDiscoveryInput;
use tsf_policy::mcp::{
    ChangeKind, ClimbOutcomeProposal, ClimbStatus, RunProposal, validate_changed_paths,
};
use tsf_policy::readiness::evaluate_project_readiness;
use tsf_policy::trigger::{
    BrakePublicationIntent, BrakePublicationPolicy, BrakePublicationStatus, PublicationReceipt,
    deterministic_brake_external_id, resolve_brake_publication_policy,
};
use tsf_policy::ui::CLIMB_RESULT_BLOCK_SCHEMA;
use tsf_workflows::activities::{
    ClimbBaseScoreSnapshot, ExecuteAgentRunOutput, FetchClimbContextInput, FetchClimbContextOutput,
    FinalizeClimbCheckOutcomeInput, FinalizeClimbCheckOutcomeOutput, LookupClimbBaseScoreInput,
    PublishClimbEffectsInput, PublishClimbEffectsOutput, RecordClimbBaseScoreInput,
};

use crate::{git_host_error_to_activity_error, github_error_to_activity_error};

const DAY_MS: i64 = 24 * 60 * 60 * 1_000;
const DEAD_END_TTL_MS: i64 = 30 * DAY_MS;

/// Injectable Orchestrator execution seam for Hill-Climbing (`[[climbs]]` / `Ratchet`, `#51`).
pub trait ClimbExecutor: Send + Sync {
    fn fetch_climb_context<'a>(
        &'a self,
        input: FetchClimbContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchClimbContextOutput, ActivityError>> + Send + 'a>>;

    fn publish_climb_effects<'a>(
        &'a self,
        input: PublishClimbEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishClimbEffectsOutput, ActivityError>> + Send + 'a>>;

    fn lookup_climb_base_score<'a>(
        &'a self,
        input: LookupClimbBaseScoreInput,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ClimbBaseScoreSnapshot>, ActivityError>> + Send + 'a>>;

    fn record_climb_base_score<'a>(
        &'a self,
        input: RecordClimbBaseScoreInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), ActivityError>> + Send + 'a>>;

    fn finalize_climb_check_outcome<'a>(
        &'a self,
        input: FinalizeClimbCheckOutcomeInput,
    ) -> Pin<Box<dyn Future<Output = Result<FinalizeClimbCheckOutcomeOutput, ActivityError>> + Send + 'a>>;
}

/// Host dependencies for [`LiveClimbExecutor`].
pub struct LiveClimbConfig {
    pub state_dir: PathBuf,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub github: Arc<dyn HumanSurface>,
    pub secret_store: Arc<dyn SecretStore>,
    pub signing_key_account: String,
    pub committer_name: String,
    pub committer_email: String,
    pub git_remote_base_url: Option<String>,
}

/// Production Orchestrator executor for Hill-Climbing (`[[climbs]]` / `Ratchet`, `#51`).
pub struct LiveClimbExecutor {
    cfg: LiveClimbConfig,
    git_host: Option<Arc<dyn GitHost>>,
}

impl LiveClimbExecutor {
    pub fn new(cfg: LiveClimbConfig) -> Self {
        Self {
            cfg,
            git_host: None,
        }
    }

    pub fn with_git_host(mut self, git_host: Arc<dyn GitHost>) -> Self {
        self.git_host = Some(git_host);
        self
    }

    fn load_projects_config_strict(&self) -> Result<ProjectsConfig, ActivityError> {
        let path = self.cfg.state_dir.join("projects.toml");
        let raw = fs::read_to_string(&path).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "Climb cannot load '{}' to verify repository enrollment/role (failing closed): {e}",
                path.display()
            ))))
        })?;
        ProjectsConfig::from_toml_str(&raw).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "invalid projects.toml '{}': {e}",
                path.display()
            ))))
        })
    }

    fn resolve_enrolled_climb_repo(
        &self,
        project_id: &str,
        owner: &str,
        repo: &str,
    ) -> Result<(RepoRole, GitHostId, Option<GitHostAdapterKind>), ActivityError> {
        let repo_slug = format!("{owner}/{repo}");
        let projects_cfg = self.load_projects_config_strict()?;
        let Some(project) = projects_cfg
            .projects
            .iter()
            .find(|p| p.project_id == project_id)
        else {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "Climb project '{project_id}' is not enrolled in projects.toml (failing closed for '{repo_slug}')"
                )),
            )));
        };
        if !project.enabled {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!(
                    "Climb project '{project_id}' is disabled (`enabled = false`); refusing external Climb operations for '{repo_slug}'"
                ))
                .type_name(tsf_policy::fault::PROJECT_DISABLED_ERROR_TYPE.to_string())
                .non_retryable(true)
                .build(),
            )));
        }
        let repo_entry = match project.resolve_repo_for_host(None, owner, repo) {
            Ok(Some(entry)) => entry,
            Err(ambig) => {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!("Climb {ambig}")),
                )));
            }
            Ok(None) => {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "Climb repository '{repo_slug}' is not enrolled in project '{project_id}' (failing closed)"
                    )),
                )));
            }
        };

        let resolved_host_id = repo_entry.effective_git_host_id();
        let host_toml_path = self.cfg.state_dir.join("host.toml");
        let adapter_kind = if host_toml_path.exists() {
            let host_raw = fs::read_to_string(&host_toml_path).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Climb cannot load '{}' to verify git_host adapter for '{repo_slug}' (failing closed): {e}",
                    host_toml_path.display()
                ))))
            })?;
            let host_cfg = HostConfig::from_toml_str(&host_raw).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Climb invalid host.toml '{}' for '{repo_slug}' (failing closed): {e}",
                    host_toml_path.display()
                ))))
            })?;
            let hosts = host_cfg.effective_git_hosts();
            let host_entry = hosts.get(&resolved_host_id).ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "Climb repository '{repo_slug}' references git_host '{resolved_host_id}' which is not configured in '{}'",
                    host_toml_path.display()
                ))))
            })?;
            Some(host_entry.adapter)
        } else {
            None
        };

        if let Some(host) = &self.git_host
            && host.host_id() != &resolved_host_id
        {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "Climb GitHost adapter '{}' does not match repository '{repo_slug}' git_host '{resolved_host_id}'",
                    host.host_id()
                )),
            )));
        }

        // Climb's candidate push, draft PR creation, PR closure, and branch deletion paths
        // currently execute against GitHub (`self.cfg.github` / `github.com`), so non-GitHub
        // providers must fail closed BEFORE obtaining credentials, signing, pushing, or PR calls
        // (even if an injected `GitHost` matches the non-GitHub host ID), matching Automerge (`#129` R3 P1 #4).
        if resolved_host_id.as_str() != "github"
            || adapter_kind.is_some_and(|k| k != GitHostAdapterKind::Github)
        {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(format!(
                    "Climb GitHub-backed candidate push / draft PR / cleanup for '{repo_slug}' cannot execute against non-GitHub git_host '{resolved_host_id}'"
                )),
            )));
        }

        Ok((repo_entry.role, resolved_host_id, adapter_kind))
    }

    fn load_projects_config(&self) -> Result<ProjectsConfig, ActivityError> {
        let path = self.cfg.state_dir.join("projects.toml");
        if !path.exists() {
            return Ok(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            });
        }
        let raw = fs::read_to_string(&path).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "failed to read '{}': {e}",
                path.display()
            ))))
        })?;
        ProjectsConfig::from_toml_str(&raw).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "invalid projects.toml '{}': {e}",
                path.display()
            ))))
        })
    }

    fn resolve_remote_url(&self, owner: &str, repo: &str) -> (String, bool) {
        if let Some(override_url) = &self.cfg.git_remote_base_url {
            let trimmed = override_url.trim_end_matches('/');
            let is_local =
                trimmed.starts_with("file://") || PathBuf::from(trimmed).is_absolute();
            if trimmed.ends_with(".git") {
                return (trimmed.to_string(), is_local);
            }
            return (format!("{trimmed}/{owner}/{repo}.git"), is_local);
        }
        (format!("https://github.com/{owner}/{repo}.git"), false)
    }

    async fn sync_and_read_repo_metadata(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<(PathBuf, String, Option<String>, Option<RepoConfig>), ActivityError> {
        let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
        let mirror_path = mirrors.repo_mirror_path(owner, repo).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "invalid mirror path for {owner}/{repo}: {e}"
            ))))
        })?;

        let (remote_url, is_local) = self.resolve_remote_url(owner, repo);
        if is_local || !mirror_path.exists() {
            let auth = if is_local {
                GitAuth::None
            } else {
                match self.cfg.github.mint_contents_write_token(owner, repo).await {
                    Ok(tok) => GitAuth::HttpsBearerToken(tok),
                    Err(_) => GitAuth::None,
                }
            };
            let _ = mirrors.sync_repo(&MirrorSyncRequest {
                owner: owner.to_string(),
                repo: repo.to_string(),
                remote_url,
                auth,
                extra_refspecs: Vec::new(),
                target_rev: None,
            });
        }

        let raw_toml = mirrors
            .read_blob(owner, repo, "HEAD", ".tsf.toml")
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok());
        let repo_cfg = raw_toml
            .as_deref()
            .and_then(|s| RepoConfig::from_toml_str(s).ok());
        let check_config_sha = raw_toml.as_deref().map(|s| sha256_hex(s.as_bytes()));

        let base_branch = repo_cfg
            .as_ref()
            .map(|c| c.git.base_branch.clone())
            .unwrap_or_else(|| "main".into());

        let base_sha = mirrors
            .resolve_commit_sha(owner, repo, &format!("refs/heads/{base_branch}"))
            .or_else(|_| mirrors.resolve_commit_sha(owner, repo, "HEAD"))
            .unwrap_or_else(|_| "HEAD".into());

        Ok((mirror_path, base_sha, check_config_sha, repo_cfg))
    }

    fn load_evidence_blackboard(&self, project_id: &str, now_ms: i64) -> EvidenceBlackboardInput {
        let Ok(guard) = self.cfg.ledger.lock() else {
            return EvidenceBlackboardInput::default();
        };
        let discoveries = guard
            .list_active_discoveries(project_id, now_ms, 50)
            .unwrap_or_default()
            .into_iter()
            .map(|d| PromptDiscoveryInput {
                kind: d.kind,
                repo: d.repo,
                paths: serde_json::from_str(&d.paths_json).unwrap_or_default(),
                symbol: d.symbol,
                summary: d.summary,
            })
            .collect();
        let ci_health = guard
            .summarize_rolling_ci_health(project_id, None, now_ms)
            .unwrap_or_default();
        EvidenceBlackboardInput {
            discoveries,
            ci_health,
        }
    }

    fn evaluate_rung1_readiness(
        &self,
        project: &tsf_policy::config::ProjectEntry,
    ) -> Result<(bool, Vec<String>), ActivityError> {
        let working_repos: Vec<_> = project
            .repos
            .iter()
            .filter(|r| matches!(r.role, RepoRole::Primary | RepoRole::CompanionWorking))
            .collect();
        let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
        let mut has_non_empty_checks = !working_repos.is_empty();
        let mut adversarial_stage1_enabled = !working_repos.is_empty();
        let mut adversarial_stage2_enabled = !working_repos.is_empty();

        for repo in working_repos {
            match mirrors.read_blob(&repo.owner, &repo.name, "HEAD", ".tsf.toml") {
                Ok(Some(bytes)) => {
                    if let Ok(raw) = String::from_utf8(bytes)
                        && let Ok(cfg) = RepoConfig::from_toml_str(&raw)
                    {
                        has_non_empty_checks &= !cfg.checks.is_empty();
                        let s1 = cfg.adversarial.as_ref().is_some_and(|a| a.enabled);
                        let s2 = cfg.adversarial.as_ref().is_some_and(|a| {
                            a.enabled
                                && matches!(
                                    a.probe,
                                    AdversarialProbeMode::AutonomousOnly
                                        | AdversarialProbeMode::Always
                                )
                        });
                        adversarial_stage1_enabled &= s1;
                        adversarial_stage2_enabled &= s2;
                    } else {
                        has_non_empty_checks = false;
                        adversarial_stage1_enabled = false;
                        adversarial_stage2_enabled = false;
                    }
                }
                _ => {
                    has_non_empty_checks = false;
                    adversarial_stage1_enabled = false;
                    adversarial_stage2_enabled = false;
                }
            }
        }

        let guard = self.cfg.ledger.lock().map_err(|_| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                "poisoned RunsLedger mutex",
            )))
        })?;
        let metrics = guard
            .query_project_readiness_metrics(
                &project.project_id,
                has_non_empty_checks,
                adversarial_stage1_enabled,
                adversarial_stage2_enabled,
            )
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "query_project_readiness_metrics failed: {e}"
                ))))
            })?;
        let report = evaluate_project_readiness(&metrics);
        let failed_reasons: Vec<String> = report
            .rung1
            .criteria
            .into_iter()
            .filter(|c| !c.passed)
            .map(|c| format!("{}: observed {} (required {})", c.name, c.observed, c.required))
            .collect();
        Ok((report.rung1.passed, failed_reasons))
    }

    #[allow(clippy::too_many_arguments)]
    fn record_climb_agent_run(
        &self,
        run_id: RunId,
        workitem_id: &str,
        project_id: &str,
        owner: &str,
        repo: &str,
        pool: RunnerPool,
        base_sha: &str,
        head_sha: Option<&str>,
        agent_out: Option<&ExecuteAgentRunOutput>,
        fault_code: Option<FaultCode>,
        summary: &str,
        now_ms: i64,
    ) -> Result<(), ActivityError> {
        let guard = self.cfg.ledger.lock().map_err(|_| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                "poisoned RunsLedger mutex",
            )))
        })?;
        let effective_fault = fault_code.or_else(|| agent_out.and_then(|a| a.fault_code));
        let bucket = effective_fault
            .map(|f| f.bucket())
            .or_else(|| agent_out.and_then(|a| a.failure_bucket));
        let started_ms = agent_out
            .map(|a| a.started_at_ms)
            .filter(|&v| v > 0)
            .unwrap_or(now_ms);
        let finished_ms = agent_out
            .map(|a| a.finished_at_ms)
            .filter(|&v| v > 0)
            .unwrap_or(now_ms);

        let record = RunRecord {
            run_ulid: run_id.to_string(),
            workitem_id: workitem_id.to_string(),
            project_id: project_id.to_string(),
            repo: format!("{owner}/{repo}"),
            task: "ratchet".into(),
            tier: "standard".into(),
            runner_pool: pool.as_str().to_string(),
            harness: agent_out.and_then(|a| a.harness.map(|h| h.as_str().to_string())),
            model: agent_out.and_then(|a| a.model.clone()),
            effort: Some(
                tsf_policy::harness::infer_ledger_effort(
                    agent_out.and_then(|a| a.harness),
                    agent_out.and_then(|a| a.model.as_deref()),
                )
                .into(),
            ),
            epoch_id: 1,
            base_sha: (!base_sha.is_empty()).then(|| base_sha.to_string()),
            head_sha: head_sha.map(str::to_string),
            failure_bucket: bucket.map(|b| b.as_str().to_string()),
            fault_code: effective_fault.map(|f| f.as_str().to_string()),
            failure_sig_hash: None,
            duration_ms: agent_out.map(|a| a.duration_ms as i64),
            turns: agent_out.map(|a| i64::from(a.num_turns)),
            input_tokens: agent_out.map(|a| a.usage.input_tokens as i64),
            output_tokens: agent_out.map(|a| a.usage.output_tokens as i64),
            cache_read_tokens: agent_out.map(|a| a.usage.cache_read_tokens as i64),
            thinking_tokens: agent_out.map(|a| a.usage.thinking_tokens as i64),
            landed_at_ms: None,
            archive_pruned_stage: 0,
            started_at_ms: started_ms,
            finished_at_ms: Some(finished_ms),
        };
        let fts = RunFtsEntry {
            summary_text: summary.to_string(),
            findings_text: agent_out
                .and_then(|a| a.error_detail.clone())
                .unwrap_or_default(),
            check_excerpt: String::new(),
            tool_signatures: String::new(),
        };
        guard.upsert_run(&record, Some(&fts)).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "RunsLedger::upsert_run failed: {e}"
            ))))
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn append_climb_result_event(
        &self,
        project_id: &str,
        workitem_id: Option<&str>,
        run_id: RunId,
        climb_name: &str,
        disposition: &str,
        hypothesis: Option<&str>,
        base_score: Option<f64>,
        candidate_score: Option<f64>,
        improvement: Option<f64>,
        unit: Option<&str>,
        pr_number: Option<u64>,
        head_sha: Option<&str>,
        base_sha: Option<&str>,
        dead_end_recorded: bool,
        summary: &str,
        now_ms: i64,
    ) -> Result<i64, ActivityError> {
        let guard = self.cfg.ledger.lock().map_err(|_| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                "poisoned RunsLedger mutex",
            )))
        })?;
        guard
            .append_event(&EventInsert {
                project_id: project_id.to_string(),
                channel_path: format!("{project_id}/climbs"),
                thread_id: format!("{project_id}/climbs/{climb_name}/{run_id}"),
                workitem_id: workitem_id.map(str::to_string),
                run_ulid: Some(run_id.to_string()),
                block_schema: CLIMB_RESULT_BLOCK_SCHEMA.to_string(),
                actionable: false,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: json!({
                    "climb_name": climb_name,
                    "disposition": disposition,
                    "hypothesis": hypothesis,
                    "base_score": base_score,
                    "candidate_score": candidate_score,
                    "improvement": improvement,
                    "unit": unit,
                    "pr_number": pr_number,
                    "head_sha": head_sha,
                    "base_sha": base_sha,
                    "dead_end_recorded": dead_end_recorded,
                    "summary": summary,
                })
                .to_string(),
                created_at_ms: now_ms,
            })
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "append_event (climb-result@1) failed: {e}"
                ))))
            })
    }
}

impl ClimbExecutor for LiveClimbExecutor {
    fn fetch_climb_context<'a>(
        &'a self,
        input: FetchClimbContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchClimbContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let projects = self.load_projects_config()?;
            let Some(project) = projects
                .projects
                .iter()
                .find(|p| p.project_id == input.project_id)
            else {
                return Ok(FetchClimbContextOutput {
                    skip_reason: Some(format!(
                        "project '{}' is not enrolled in projects.toml",
                        input.project_id
                    )),
                    refusal_fault: None,
                    rung1_passed: false,
                    base_branch: "main".into(),
                    base_sha: String::new(),
                    branch_prefix: "tsf/".into(),
                    pool: input.pool.unwrap_or(RunnerPool::LinuxStandard),
                    timeout_minutes: 25,
                    max_project_workitems: 2,
                    autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                    immutable_globs: Vec::new(),
                    cached_base_score: None,
                    cached_base_unit: None,
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            };

            let default_pool = input.pool.unwrap_or(RunnerPool::LinuxStandard);
            if !project.enabled {
                return Ok(FetchClimbContextOutput {
                    skip_reason: Some(format!(
                        "project '{}' is paused (enabled = false)",
                        project.project_id
                    )),
                    refusal_fault: None,
                    rung1_passed: false,
                    base_branch: "main".into(),
                    base_sha: String::new(),
                    branch_prefix: "tsf/".into(),
                    pool: default_pool,
                    timeout_minutes: project.max_timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    autonomy_mode: project.autonomy_mode,
                    immutable_globs: Vec::new(),
                    cached_base_score: None,
                    cached_base_unit: None,
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            if input.is_scheduled_tick && !input.manual_trigger {
                if !project.schedules_enabled {
                    return Ok(FetchClimbContextOutput {
                        skip_reason: Some(format!(
                            "project '{}' schedules_enabled = false",
                            project.project_id
                        )),
                        refusal_fault: None,
                        rung1_passed: false,
                        base_branch: "main".into(),
                        base_sha: String::new(),
                        branch_prefix: "tsf/".into(),
                        pool: default_pool,
                        timeout_minutes: project.max_timeout_minutes,
                        max_project_workitems: project.max_concurrent_workitems,
                        autonomy_mode: project.autonomy_mode,
                        immutable_globs: Vec::new(),
                        cached_base_score: None,
                        cached_base_unit: None,
                        system_prompt: String::new(),
                        prompt_packet_md: String::new(),
                    });
                }
                let daily_runs = {
                    let guard = self.cfg.ledger.lock().map_err(|_| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            "poisoned RunsLedger mutex",
                        )))
                    })?;
                    guard
                        .count_scheduled_runs_since(
                            &input.project_id,
                            input.now_ms.saturating_sub(DAY_MS),
                        )
                        .map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("count_scheduled_runs_since failed: {e}"),
                            )))
                        })?
                };
                if daily_runs >= project.max_scheduled_runs_per_day {
                    return Ok(FetchClimbContextOutput {
                        skip_reason: Some(format!(
                            "max_scheduled_runs_per_day={} reached ({daily_runs} scheduled Run(s) in trailing 24h)",
                            project.max_scheduled_runs_per_day
                        )),
                        refusal_fault: None,
                        rung1_passed: true,
                        base_branch: "main".into(),
                        base_sha: String::new(),
                        branch_prefix: "tsf/".into(),
                        pool: default_pool,
                        timeout_minutes: project.max_timeout_minutes,
                        max_project_workitems: project.max_concurrent_workitems,
                        autonomy_mode: project.autonomy_mode,
                        immutable_globs: Vec::new(),
                        cached_base_score: None,
                        cached_base_unit: None,
                        system_prompt: String::new(),
                        prompt_packet_md: String::new(),
                    });
                }
            }

            let (_mirror_path, base_sha, check_config_sha, repo_cfg) = self
                .sync_and_read_repo_metadata(&input.owner, &input.repo)
                .await?;
            let base_branch = repo_cfg
                .as_ref()
                .map(|c| c.git.base_branch.clone())
                .unwrap_or_else(|| "main".into());
            let branch_prefix = repo_cfg
                .as_ref()
                .map(|c| c.git.branch_prefix.clone())
                .unwrap_or_else(|| "tsf/".into());
            let pool = input.pool.unwrap_or_else(|| {
                repo_cfg
                    .as_ref()
                    .and_then(|c| c.runner.task_pools.get("ratchet").copied())
                    .or_else(|| repo_cfg.as_ref().map(|c| c.runner.pool))
                    .unwrap_or(RunnerPool::LinuxStandard)
            });
            let timeout_minutes = repo_cfg
                .as_ref()
                .map(|c| c.runner.timeout_minutes.min(project.max_timeout_minutes))
                .unwrap_or(project.max_timeout_minutes);
            let workitem_id_ref = input
                .issue_number
                .map(|n| format!("{}/{}/{}/issue/{n}", input.project_id, input.owner, input.repo))
                .or_else(|| {
                    input
                        .schedule_name
                        .as_ref()
                        .map(|s| format!("sched/{}/{s}", input.project_id))
                });

            // 1. Enforce Rung-1 SQL readiness gate before launching Ratchet (Spec §3.4 P2C, #51 AC 1).
            let (rung1_passed, rung1_reasons) = self.evaluate_rung1_readiness(project)?;
            if !rung1_passed {
                let reason = format!(
                    "Rung 1 readiness gate not satisfied for Ratchet '{}': {}",
                    input.climb_name,
                    rung1_reasons.join("; ")
                );
                let _ = self.append_climb_result_event(
                    &input.project_id,
                    workitem_id_ref.as_deref(),
                    input.run_id,
                    &input.climb_name,
                    "skipped_rung1",
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&base_sha),
                    false,
                    &reason,
                    input.now_ms,
                );
                return Ok(FetchClimbContextOutput {
                    skip_reason: Some(reason),
                    refusal_fault: None,
                    rung1_passed: false,
                    base_branch,
                    base_sha,
                    branch_prefix,
                    pool,
                    timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    autonomy_mode: project.autonomy_mode,
                    immutable_globs: Vec::new(),
                    cached_base_score: None,
                    cached_base_unit: None,
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            // 2. Look up [[climbs]] objective and validate non-empty immutable_globs covering
            //    `metric_cmd` + `.tsf.toml` (`PolicyStop:ForbiddenPath` on any violation, #51 AC 1).
            let climb_cfg = repo_cfg
                .as_ref()
                .and_then(|c| c.climbs.iter().find(|cl| cl.name == input.climb_name))
                .cloned();
            let Some(climb) = climb_cfg else {
                let reason = format!(
                    "PolicyStop:ForbiddenPath: [[climbs]] entry '{}' missing from {}.tsf.toml",
                    input.climb_name, ""
                );
                let wi = workitem_id_ref
                    .clone()
                    .unwrap_or_else(|| format!("climb/{}/{}", input.project_id, input.climb_name));
                let _ = self.record_climb_agent_run(
                    input.run_id,
                    &wi,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    pool,
                    &base_sha,
                    None,
                    None,
                    Some(FaultCode::ForbiddenPath),
                    &reason,
                    input.now_ms,
                );
                let _ = self.append_climb_result_event(
                    &input.project_id,
                    Some(&wi),
                    input.run_id,
                    &input.climb_name,
                    "refused_forbidden_path",
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&base_sha),
                    false,
                    &reason,
                    input.now_ms,
                );
                return Ok(FetchClimbContextOutput {
                    skip_reason: Some(reason),
                    refusal_fault: Some(FaultCode::ForbiddenPath),
                    rung1_passed: true,
                    base_branch,
                    base_sha,
                    branch_prefix,
                    pool,
                    timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    autonomy_mode: project.autonomy_mode,
                    immutable_globs: Vec::new(),
                    cached_base_score: None,
                    cached_base_unit: None,
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            };

            if let Err(reason) = validate_climb_immutable_coverage(&climb) {
                let wi = workitem_id_ref
                    .clone()
                    .unwrap_or_else(|| format!("climb/{}/{}", input.project_id, input.climb_name));
                let _ = self.record_climb_agent_run(
                    input.run_id,
                    &wi,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    pool,
                    &base_sha,
                    None,
                    None,
                    Some(FaultCode::ForbiddenPath),
                    &reason,
                    input.now_ms,
                );
                let _ = self.append_climb_result_event(
                    &input.project_id,
                    Some(&wi),
                    input.run_id,
                    &input.climb_name,
                    "refused_forbidden_path",
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&base_sha),
                    false,
                    &reason,
                    input.now_ms,
                );
                return Ok(FetchClimbContextOutput {
                    skip_reason: Some(reason),
                    refusal_fault: Some(FaultCode::ForbiddenPath),
                    rung1_passed: true,
                    base_branch,
                    base_sha,
                    branch_prefix,
                    pool,
                    timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    autonomy_mode: project.autonomy_mode,
                    immutable_globs: Vec::new(),
                    cached_base_score: None,
                    cached_base_unit: None,
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            // 3. Enforce single open PR overlap guard (`tsf/climb-<name>-*`, #51 AC 1).
            let climb_prefix = climb_branch_prefix(&branch_prefix, &climb.name);
            let open_prs = self
                .cfg
                .github
                .list_open_prs_matching_branch_prefix(&input.owner, &input.repo, &climb_prefix)
                .await
                .map_err(|e| {
                    github_error_to_activity_error("Climb list_open_prs_matching_branch_prefix", e)
                })?;
            if let Some(first_open) = open_prs.first() {
                let reason = format!(
                    "open climb PR #{} (`{}`) already exists for '{}'",
                    first_open.number, first_open.head_ref, climb.name
                );
                let _ = self.append_climb_result_event(
                    &input.project_id,
                    workitem_id_ref.as_deref(),
                    input.run_id,
                    &input.climb_name,
                    "skipped_open_pr",
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(first_open.number),
                    Some(&first_open.head_sha),
                    Some(&base_sha),
                    false,
                    &reason,
                    input.now_ms,
                );
                return Ok(FetchClimbContextOutput {
                    skip_reason: Some(reason),
                    refusal_fault: None,
                    rung1_passed: true,
                    base_branch,
                    base_sha,
                    branch_prefix,
                    pool,
                    timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    autonomy_mode: project.autonomy_mode,
                    immutable_globs: Vec::new(),
                    cached_base_score: None,
                    cached_base_unit: None,
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            // 4. Assemble prompt packet injecting cached score(base_sha) & prior `dead_end`s.
            let immutable_globs = effective_climb_immutable_globs(&climb, &[]);
            let repo_slug = format!("{}/{}", input.owner, input.repo);
            let cached_base = if let Some(ref cfg_sha) = check_config_sha {
                let guard = self.cfg.ledger.lock().map_err(|_| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        "poisoned RunsLedger mutex",
                    )))
                })?;
                guard
                    .get_climb_score_cache(&repo_slug, &base_sha, &climb.name, cfg_sha)
                    .ok()
                    .flatten()
                    .map(|row| (row.median_score, row.unit))
            } else {
                None
            };

            let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
            let custom_prompt_md = input.prompt_file.as_ref().and_then(|path| {
                mirrors
                    .read_blob(&input.owner, &input.repo, &base_sha, path)
                    .ok()
                    .flatten()
                    .and_then(|b| String::from_utf8(b).ok())
            });
            let issue_context_md = if let Some(issue_num) = input.issue_number {
                self.cfg
                    .github
                    .get_issue(&input.owner, &input.repo, issue_num)
                    .await
                    .ok()
                    .map(|iss| format!("### Issue #{}: {}\n\n{}", iss.number, iss.title, iss.body))
            } else {
                None
            };
            let blackboard = self.load_evidence_blackboard(&input.project_id, input.now_ms);
            let prompt_packet_md = build_climb_prompt_packet(&ClimbPromptInput {
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                climb: climb.clone(),
                base_sha: base_sha.clone(),
                cached_base_score: cached_base.clone(),
                custom_prompt_md,
                issue_context_md,
                blackboard,
            });
            let system_prompt = format!(
                "You are executing `Ratchet` hill-climbing objective `{}` for `{}/{}` at `{base_sha}`. \
                 Do NOT modify immutable paths (`{}`), `.tsf.toml`, or `metric_cmd` scripts. \
                 Either commit ONE focused hypothesis and call `submit_proposal(ClimbOutcome)` with \
                 `status = \"candidate\"`, or call `submit_proposal(ClimbOutcome)` with `status = \"noop\"`.",
                climb.name,
                input.owner,
                input.repo,
                immutable_globs.join(", ")
            );

            Ok(FetchClimbContextOutput {
                skip_reason: None,
                refusal_fault: None,
                rung1_passed: true,
                base_branch,
                base_sha,
                branch_prefix,
                pool,
                timeout_minutes,
                max_project_workitems: project.max_concurrent_workitems,
                autonomy_mode: project.autonomy_mode,
                immutable_globs,
                cached_base_score: cached_base.as_ref().map(|(s, _)| *s),
                cached_base_unit: cached_base.map(|(_, u)| u),
                system_prompt,
                prompt_packet_md,
            })
        })
    }

    fn publish_climb_effects<'a>(
        &'a self,
        input: PublishClimbEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishClimbEffectsOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let agent_out = &input.agent_outcome;
            let Some(RunProposal::ClimbOutcome(ClimbOutcomeProposal {
                status,
                hypothesis,
                reason,
                code_change,
            })) = agent_out.proposal.clone().filter(|_| agent_out.succeeded)
            else {
                let fault = agent_out
                    .fault_code
                    .unwrap_or(FaultCode::SchemaProposalInvalid);
                let summary = agent_out
                    .error_detail
                    .clone()
                    .unwrap_or_else(|| "Ratchet Run exited without a valid ClimbOutcome".into());
                self.record_climb_agent_run(
                    input.run_id,
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    input.pool,
                    &input.base_sha,
                    None,
                    Some(agent_out),
                    Some(fault),
                    &summary,
                    input.now_ms,
                )?;
                let _ = self.append_climb_result_event(
                    &input.project_id,
                    Some(&input.workitem_id),
                    input.run_id,
                    &input.climb_name,
                    "failed",
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&input.base_sha),
                    false,
                    &summary,
                    input.now_ms,
                );
                return Ok(PublishClimbEffectsOutput {
                    run_id: input.run_id,
                    outcome: "failed".into(),
                    pr_number: None,
                    pr_url: None,
                    branch_name: None,
                    head_sha: None,
                    hypothesis: None,
                    changed_paths: Vec::new(),
                    change_kind: None,
                    fault_code: Some(fault),
                    summary,
                });
            };

            if status == ClimbStatus::Noop {
                let hyp_opt = (!hypothesis.trim().is_empty()).then(|| hypothesis.clone());
                let summary = format!(
                    "Ratchet '{}' NoOp: {}",
                    input.climb_name,
                    reason
                        .as_deref()
                        .or(hyp_opt.as_deref())
                        .unwrap_or("no safe uphill hypothesis available")
                );
                self.record_climb_agent_run(
                    input.run_id,
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    input.pool,
                    &input.base_sha,
                    None,
                    Some(agent_out),
                    None,
                    &summary,
                    input.now_ms,
                )?;
                let _ = self.append_climb_result_event(
                    &input.project_id,
                    Some(&input.workitem_id),
                    input.run_id,
                    &input.climb_name,
                    "noop",
                    hyp_opt.as_deref(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&input.base_sha),
                    false,
                    &summary,
                    input.now_ms,
                );
                return Ok(PublishClimbEffectsOutput {
                    run_id: input.run_id,
                    outcome: "noop".into(),
                    pr_number: None,
                    pr_url: None,
                    branch_name: None,
                    head_sha: None,
                    hypothesis: hyp_opt,
                    changed_paths: Vec::new(),
                    change_kind: None,
                    fault_code: None,
                    summary,
                });
            }

            // Candidate branch/bundle inspection and ForbiddenPath enforcement.
            let bundle_path = match &agent_out.bundle_path {
                Some(p) => PathBuf::from(p),
                None => self
                    .cfg
                    .state_dir
                    .join("runs")
                    .join(input.run_id.to_string())
                    .join(format!("workspace-{}.bundle", input.repo)),
            };
            let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
            let mirror_path = mirrors
                .repo_mirror_path(&input.owner, &input.repo)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "invalid mirror path for {}/{}: {e}",
                        input.owner, input.repo
                    ))))
                })?;

            let inspection = inspect_bundle_against_base(
                &mirror_path,
                &bundle_path,
                input.run_id,
                &input.base_sha,
                None,
            )
            .map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "inspect_bundle_against_base failed: {e}"
                ))))
            })?;

            let hyp_opt = (!hypothesis.trim().is_empty()).then(|| hypothesis.clone());
            if inspection.cumulative_changed_paths.is_empty() {
                let summary = format!(
                    "Ratchet '{}' produced 0 repository changes; treating as zero-noise noop.",
                    input.climb_name
                );
                self.record_climb_agent_run(
                    input.run_id,
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    input.pool,
                    &input.base_sha,
                    None,
                    Some(agent_out),
                    None,
                    &summary,
                    input.now_ms,
                )?;
                let _ = self.append_climb_result_event(
                    &input.project_id,
                    Some(&input.workitem_id),
                    input.run_id,
                    &input.climb_name,
                    "noop",
                    hyp_opt.as_deref(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&input.base_sha),
                    false,
                    &summary,
                    input.now_ms,
                );
                return Ok(PublishClimbEffectsOutput {
                    run_id: input.run_id,
                    outcome: "noop".into(),
                    pr_number: None,
                    pr_url: None,
                    branch_name: None,
                    head_sha: None,
                    hypothesis: hyp_opt,
                    changed_paths: Vec::new(),
                    change_kind: None,
                    fault_code: None,
                    summary,
                });
            }

            if let Err(path_errs) =
                validate_changed_paths(&inspection.cumulative_changed_paths, &input.immutable_globs)
            {
                let summary = path_errs.join("; ");
                self.record_climb_agent_run(
                    input.run_id,
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    input.pool,
                    &input.base_sha,
                    None,
                    Some(agent_out),
                    Some(FaultCode::ForbiddenPath),
                    &summary,
                    input.now_ms,
                )?;
                let _ = self.append_climb_result_event(
                    &input.project_id,
                    Some(&input.workitem_id),
                    input.run_id,
                    &input.climb_name,
                    "refused_forbidden_path",
                    hyp_opt.as_deref(),
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    Some(&input.base_sha),
                    false,
                    &summary,
                    input.now_ms,
                );
                return Ok(PublishClimbEffectsOutput {
                    run_id: input.run_id,
                    outcome: "failed".into(),
                    pr_number: None,
                    pr_url: None,
                    branch_name: None,
                    head_sha: None,
                    hypothesis: hyp_opt,
                    changed_paths: inspection.cumulative_changed_paths,
                    change_kind: None,
                    fault_code: Some(FaultCode::ForbiddenPath),
                    summary,
                });
            }

            let (climb_role, _climb_host_id, _climb_adapter_kind) =
                self.resolve_enrolled_climb_repo(&input.project_id, &input.owner, &input.repo)?;
            if climb_role == RepoRole::PublicRelease {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "Climb external mutations (branch push / draft PR creation) are forbidden on public_release repository '{}/{}'",
                        input.owner, input.repo
                    )),
                )));
            }

            let pem_bytes = self
                .cfg
                .secret_store
                .read_secret(&self.cfg.signing_key_account)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "SecretStore signing key lookup failed: {e}"
                    ))))
                })?;
            let pem_str = std::str::from_utf8(pem_bytes.as_slice()).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "invalid UTF-8 SSH signing key PEM: {e}"
                ))))
            })?;
            let signer = SshCommitSigner::from_openssh_pem(pem_str).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "invalid Ed25519 SSH signing key: {e}"
                ))))
            })?;

            let branch_name = climb_branch_name(&input.branch_prefix, &input.climb_name, input.run_id);
            let (remote_url, is_local) = self.resolve_remote_url(&input.owner, &input.repo);
            let git_auth = if is_local {
                GitAuth::None
            } else {
                let tok = self
                    .cfg
                    .github
                    .mint_contents_write_token(&input.owner, &input.repo)
                    .await
                    .map_err(|e| {
                        github_error_to_activity_error("Climb mint_contents_write_token", e)
                    })?;
                GitAuth::HttpsBearerToken(tok)
            };

            let push_res = match publish_bundle_signed_and_guarded(
                &BundlePublishRequest {
                    mirror_path,
                    bundle_path,
                    run_id: input.run_id,
                    base_sha: input.base_sha.clone(),
                    base_branch: None,
                    branch_name: branch_name.clone(),
                    expected_remote_tip: None,
                    allow_force_with_lease_rebase: false,
                    remote_url,
                    auth: git_auth,
                    committer_name: self.cfg.committer_name.clone(),
                    committer_email: self.cfg.committer_email.clone(),
                    timestamp_secs: (input.now_ms / 1_000).max(1),
                    immutable_globs: input.immutable_globs.clone(),
                },
                &signer,
            ) {
                Ok(res) => res,
                Err(GitPublishError::ForbiddenPath(errs)) => {
                    let summary = errs.join("; ");
                    self.record_climb_agent_run(
                        input.run_id,
                        &input.workitem_id,
                        &input.project_id,
                        &input.owner,
                        &input.repo,
                        input.pool,
                        &input.base_sha,
                        None,
                        Some(agent_out),
                        Some(FaultCode::ForbiddenPath),
                        &summary,
                        input.now_ms,
                    )?;
                    return Ok(PublishClimbEffectsOutput {
                        run_id: input.run_id,
                        outcome: "failed".into(),
                        pr_number: None,
                        pr_url: None,
                        branch_name: None,
                        head_sha: None,
                        hypothesis: hyp_opt,
                        changed_paths: inspection.cumulative_changed_paths,
                        change_kind: None,
                        fault_code: Some(FaultCode::ForbiddenPath),
                        summary,
                    });
                }
                Err(other) => {
                    return Err(ActivityError::Application(Box::new(
                        ApplicationFailure::non_retryable(format!(
                            "Climb bundle publish failed: {other}"
                        )),
                    )));
                }
            };

            let proposed_change_kind = code_change
                .as_ref()
                .map(|c| c.change_kind)
                .unwrap_or(ChangeKind::Refactor);
            let eff_hypothesis = hyp_opt
                .clone()
                .or_else(|| code_change.as_ref().map(|c| c.pr_title.clone()))
                .unwrap_or_else(|| format!("Climb candidate for `{}`", input.climb_name));

            let marker = render_climb_pr_marker(
                &input.climb_name,
                &eff_hypothesis,
                &inspection.cumulative_changed_paths,
            );
            let workitem_marker = input
                .issue_number
                .map(|n| format!("<!-- tsf-workitem: issue/{n} -->\nCloses #{n}\n\n"))
                .unwrap_or_default();
            let pr_title = code_change
                .as_ref()
                .map(|c| c.pr_title.trim().to_string())
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| format!("climb({}): {eff_hypothesis}", input.climb_name));
            let summary_md = code_change
                .as_ref()
                .map(|c| c.summary_md.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| eff_hypothesis.clone());
            let evidence_md = code_change
                .as_ref()
                .map(|c| c.evidence_md.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Pending clean-room Check and multi-sample Pareto gate.".into());
            let merge_danger_md = code_change
                .as_ref()
                .map(|c| c.merge_danger_md.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Isolated climb candidate against base_sha.".into());

            let pr_body = format!(
                "{workitem_marker}{marker}\n\n\
                 ## Hypothesis\n\n{eff_hypothesis}\n\n\
                 ## Summary\n\n{summary_md}\n\n\
                 ## Evidence\n\n{evidence_md}\n\n\
                 ## Merge Danger\n\n{merge_danger_md}\n"
            );

            let pr_info = match self
                .cfg
                .github
                .find_open_pr_for_branch(&input.owner, &input.repo, &branch_name)
                .await
                .unwrap_or(None)
            {
                Some(existing) => existing,
                None => self
                    .cfg
                    .github
                    .create_draft_pull_request(
                        &input.owner,
                        &input.repo,
                        &CreatePullRequestRequest {
                            title: pr_title,
                            head: branch_name.clone(),
                            base: input.base_branch.clone(),
                            body: pr_body,
                            draft: true,
                        },
                    )
                    .await
                    .map_err(|e| {
                        github_error_to_activity_error("Climb create_draft_pull_request", e)
                    })?,
            };

            let summary = format!(
                "Opened Draft climb PR #{} on `{}` for `{}` (`{}`): {}",
                pr_info.number, branch_name, input.climb_name, push_res.head_sha, eff_hypothesis
            );
            self.record_climb_agent_run(
                input.run_id,
                &input.workitem_id,
                &input.project_id,
                &input.owner,
                &input.repo,
                input.pool,
                &input.base_sha,
                Some(&push_res.head_sha),
                Some(agent_out),
                None,
                &summary,
                input.now_ms,
            )?;

            Ok(PublishClimbEffectsOutput {
                run_id: input.run_id,
                outcome: "candidate".into(),
                pr_number: Some(pr_info.number),
                pr_url: pr_info.html_url,
                branch_name: Some(branch_name),
                head_sha: Some(push_res.head_sha),
                hypothesis: Some(eff_hypothesis),
                changed_paths: inspection.cumulative_changed_paths,
                change_kind: Some(proposed_change_kind),
                fault_code: None,
                summary,
            })
        })
    }

    fn lookup_climb_base_score<'a>(
        &'a self,
        input: LookupClimbBaseScoreInput,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ClimbBaseScoreSnapshot>, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let guard = self.cfg.ledger.lock().map_err(|_| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    "poisoned RunsLedger mutex",
                )))
            })?;
            let row = guard
                .get_climb_score_cache(
                    &input.repo,
                    &input.base_sha,
                    &input.climb_name,
                    &input.check_config_sha,
                )
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "get_climb_score_cache failed: {e}"
                    ))))
                })?;
            Ok(row.map(|r| ClimbBaseScoreSnapshot {
                median_score: r.median_score,
                unit: r.unit,
                samples: serde_json::from_str(&r.samples_json).unwrap_or_default(),
            }))
        })
    }

    fn record_climb_base_score<'a>(
        &'a self,
        input: RecordClimbBaseScoreInput,
    ) -> Pin<Box<dyn Future<Output = Result<(), ActivityError>> + Send + 'a>> {
        Box::pin(async move {
            let guard = self.cfg.ledger.lock().map_err(|_| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    "poisoned RunsLedger mutex",
                )))
            })?;
            let samples_json =
                serde_json::to_string(&input.measurement.samples).unwrap_or_else(|_| "[]".into());
            guard
                .put_climb_score_cache(&ClimbScoreCacheRow {
                    repo: input.repo,
                    sha: input.base_sha,
                    climb_name: input.climb_name,
                    check_config_sha: input.check_config_sha,
                    median_score: input.measurement.median_score,
                    samples_json,
                    unit: input.measurement.unit,
                    run_ulid: input.run_id.to_string(),
                    recorded_at_ms: input.now_ms,
                })
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                        "put_climb_score_cache failed: {e}"
                    ))))
                })
        })
    }

    fn finalize_climb_check_outcome<'a>(
        &'a self,
        input: FinalizeClimbCheckOutcomeInput,
    ) -> Pin<Box<dyn Future<Output = Result<FinalizeClimbCheckOutcomeOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let repo_slug = format!("{}/{}", input.owner, input.repo);
            let check_out = &input.check_outcome;
            let meas = check_out.climb_measurement.as_ref();

            let base_snap = match input.base_score_snapshot {
                Some(snap) => Some(snap),
                None => match input.base_sha.as_deref() {
                    Some(bsha) if !check_out.check_config_sha.is_empty() => {
                        let guard = self.cfg.ledger.lock().map_err(|_| {
                            ActivityError::Application(Box::new(
                                ApplicationFailure::non_retryable("poisoned RunsLedger mutex"),
                            ))
                        })?;
                        guard
                            .get_climb_score_cache(
                                &repo_slug,
                                bsha,
                                &input.climb_name,
                                &check_out.check_config_sha,
                            )
                            .ok()
                            .flatten()
                            .map(|r| ClimbBaseScoreSnapshot {
                                median_score: r.median_score,
                                unit: r.unit,
                                samples: serde_json::from_str(&r.samples_json).unwrap_or_default(),
                            })
                    }
                    _ => None,
                },
            };

            let base_score = base_snap.as_ref().map(|b| b.median_score);
            let candidate_score = meas.map(|m| m.median_score);
            let unit = meas
                .map(|m| m.unit.clone())
                .filter(|u| !u.is_empty())
                .or_else(|| base_snap.as_ref().map(|b| b.unit.clone()));

            let (accepted, disposition, improvement, summary) = if !check_out.passed {
                let fail_step = check_out.failing_step.as_deref().unwrap_or("check");
                (
                    false,
                    "discarded_check_failed",
                    None,
                    format!(
                        "Climb '{}' candidate failed deterministic check step `{fail_step}`",
                        input.climb_name
                    ),
                )
            } else if let (Some(m), Some(b)) = (meas, &base_snap) {
                let pareto = evaluate_climb_pareto_gate(&ClimbParetoInput {
                    direction: m.direction,
                    min_delta: m.min_delta,
                    target_score: m.target_score,
                    base_score: b.median_score,
                    candidate_score: m.median_score,
                    checks_passed: true,
                });
                let disp = if pareto.accepted {
                    "accepted_candidate"
                } else {
                    "discarded_below_min_delta"
                };
                (
                    pareto.accepted,
                    disp,
                    Some(pareto.improvement),
                    format!("Climb '{}': {}", input.climb_name, pareto.reason),
                )
            } else if let Some(m) = meas {
                (
                    true,
                    "accepted_candidate",
                    None,
                    format!(
                        "Climb '{}' passed checks with score {:.4} {}",
                        input.climb_name, m.median_score, m.unit
                    ),
                )
            } else {
                (
                    false,
                    "discarded_check_failed",
                    None,
                    format!(
                        "Climb '{}' candidate did not produce metric_cmd samples",
                        input.climb_name
                    ),
                )
            };

            let conclusion = if accepted {
                CheckRunConclusion::Success
            } else {
                CheckRunConclusion::Failure
            };
            let check_title = if accepted {
                format!("tsf/check passed (climb `{}`)", input.climb_name)
            } else {
                format!("tsf/check discarded (climb `{}`)", input.climb_name)
            };

            let (repo_role, resolved_host_id, adapter_kind) =
                self.resolve_enrolled_climb_repo(&input.project_id, &input.owner, &input.repo)?;
            if repo_role == RepoRole::PublicRelease {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "Climb external mutations (check publication, PR closure, branch deletion) are forbidden on public_release repository '{repo_slug}'"
                    )),
                )));
            }
            let policy = resolve_brake_publication_policy(repo_role, false, false, false);
            let external_id = deterministic_brake_external_id(
                &input.project_id,
                &input.workitem_id,
                &input.run_id.to_string(),
            );
            let web_url = if let Some(host) = &self.git_host
                && host.host_id() == &resolved_host_id
            {
                Some(host.repository_web_url(&repo_slug))
            } else if resolved_host_id.as_str() == "github" {
                Some(format!("{DEFAULT_GITHUB_WEB_BASE_URL}/{repo_slug}"))
            } else {
                None
            };
            let repository = RepositoryRef {
                git_host: resolved_host_id.clone(),
                repository: repo_slug.clone(),
                web_url,
            };

            let started_ms = if check_out.started_at_ms > 0 {
                check_out.started_at_ms
            } else {
                input.now_ms
            };
            let finished_ms = if check_out.finished_at_ms > 0 {
                check_out.finished_at_ms
            } else {
                input.now_ms
            };

            let run_record = RunRecord {
                run_ulid: input.run_id.to_string(),
                workitem_id: input.workitem_id.clone(),
                project_id: input.project_id.clone(),
                repo: repo_slug.clone(),
                task: "check".into(),
                tier: "deterministic".into(),
                runner_pool: input.pool.as_str().into(),
                harness: None,
                model: None,
                effort: None,
                epoch_id: input.epoch_id as i64,
                base_sha: input.base_sha.clone(),
                head_sha: Some(input.head_sha.clone()),
                failure_bucket: (!accepted).then(|| FailureBucket::TaskFailure.as_str().into()),
                fault_code: (!accepted).then(|| FaultCode::CheckFailed.as_str().into()),
                failure_sig_hash: None,
                duration_ms: Some(check_out.duration_ms as i64),
                turns: None,
                input_tokens: None,
                output_tokens: None,
                cache_read_tokens: None,
                thinking_tokens: None,
                landed_at_ms: None,
                archive_pruned_stage: 0,
                started_at_ms: started_ms,
                finished_at_ms: Some(finished_ms),
            };
            let fts = RunFtsEntry {
                summary_text: summary.clone(),
                findings_text: String::new(),
                check_excerpt: check_out.raw_excerpt.clone(),
                tool_signatures: String::new(),
            };
            let ci_health_rows = [CiHealthRow {
                sighting_id: 0,
                project_id: input.project_id.clone(),
                repo: repo_slug.clone(),
                step_name: format!("climb:{}", input.climb_name),
                event_kind: if accepted { "pass" } else { "fail" }.into(),
                duration_ms: check_out.duration_ms as i64,
                failure_sig_hash: None,
                fault_code: (!accepted).then(|| FaultCode::CheckFailed.as_str().into()),
                run_ulid: input.run_id.to_string(),
                recorded_at_ms: input.now_ms,
            }];
            let intent = BrakePublicationIntent {
                external_id: external_id.clone(),
                project_id: input.project_id.clone(),
                workitem_id: input.workitem_id.clone(),
                run_id: input.run_id.to_string(),
                repository: repository.clone(),
                head_sha: input.head_sha.clone(),
                policy,
                conclusion,
                summary_title: check_title.clone(),
                summary_markdown: summary.clone(),
                created_at_ms: input.now_ms,
                pr_number: input.pr_number,
                verification_target: Some(
                    tsf_policy::identity::VerificationTarget::PullRequestHead,
                ),
                context_name: Some("tsf/check".to_string()),
            };

            // 1. Persist RunRecord, CI health, and BrakePublicationIntent atomically in `RunsLedger`
            //    STRICTLY BEFORE any external Git host publication (`#129` P1 #8).
            let mut dead_end_recorded = false;
            let (pub_record, event_id) = {
                let guard = self.cfg.ledger.lock().map_err(|_| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        "poisoned RunsLedger mutex",
                    )))
                })?;

                let pub_record = guard
                    .record_check_outcome_and_publication_intent(&CheckOutcomePersistence {
                        run_record: &run_record,
                        fts: Some(&fts),
                        ci_health_rows: &ci_health_rows,
                        base_check_cache: None,
                        event: None,
                        post_merge_base_break_at_ms: None,
                        brake_intent: Some(&intent),
                        companion_brake_intents: &[],
                        is_base_comparison: false,
                    })
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!(
                                "Climb record_check_outcome_and_publication_intent failed: {e}"
                            ),
                        )))
                    })?;

                if accepted && let Some(m) = meas {
                    let samples_json =
                        serde_json::to_string(&m.samples).unwrap_or_else(|_| "[]".into());
                    let _ = guard.put_climb_score_cache(&ClimbScoreCacheRow {
                        repo: repo_slug.clone(),
                        sha: input.head_sha.clone(),
                        climb_name: input.climb_name.clone(),
                        check_config_sha: check_out.check_config_sha.clone(),
                        median_score: m.median_score,
                        samples_json,
                        unit: m.unit.clone(),
                        run_ulid: input.run_id.to_string(),
                        recorded_at_ms: input.now_ms,
                    });
                }

                if !accepted {
                    let hyp = input
                        .hypothesis
                        .as_deref()
                        .unwrap_or("unspecified candidate change");
                    let score_detail = match (base_score, candidate_score, unit.as_deref()) {
                        (Some(b), Some(c), Some(u)) => {
                            format!("base={b:.4} {u}, candidate={c:.4} {u}")
                        }
                        (Some(b), None, Some(u)) => format!("base={b:.4} {u}, candidate=failed"),
                        (Some(b), Some(c), None) => format!("base={b:.4}, candidate={c:.4}"),
                        _ => "metrics unavailable".to_string(),
                    };
                    let dead_end_summary = format!(
                        "[climb:{name} · {disposition}] Hypothesis: {hyp} ({score_detail}). {summary}",
                        name = input.climb_name,
                    );
                    let anchor_hash = sha256_hex(
                        format!(
                            "dead_end:{}:{}:{}:{}",
                            input.climb_name, disposition, hyp, input.head_sha
                        )
                        .as_bytes(),
                    );
                    let discovery_id = format!("disc-{}", input.run_id);
                    let paths_json = serde_json::to_string(&input.changed_paths)
                        .unwrap_or_else(|_| "[]".into());
                    guard
                        .record_discovery_with_event(
                            &DiscoveryRow {
                                discovery_id,
                                project_id: input.project_id.clone(),
                                repo: repo_slug.clone(),
                                kind: "dead_end".into(),
                                anchor_hash,
                                paths_json,
                                symbol: Some(input.climb_name.clone()),
                                summary: dead_end_summary,
                                status: "active".into(),
                                source_run_ulid: input.run_id.to_string(),
                                created_at_ms: input.now_ms,
                                expires_at_ms: input.now_ms.saturating_add(DEAD_END_TTL_MS),
                            },
                            Some(&input.workitem_id),
                        )
                        .map_err(|e| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                format!("record_discovery_with_event failed: {e}"),
                            )))
                        })?;
                    dead_end_recorded = true;
                }

                drop(guard);
                let ev_id = self.append_climb_result_event(
                    &input.project_id,
                    Some(&input.workitem_id),
                    input.run_id,
                    &input.climb_name,
                    disposition,
                    input.hypothesis.as_deref(),
                    base_score,
                    candidate_score,
                    improvement,
                    unit.as_deref(),
                    input.pr_number,
                    Some(&input.head_sha),
                    input.base_sha.as_deref(),
                    dead_end_recorded,
                    &summary,
                    input.now_ms,
                )?;
                (pub_record, ev_id)
            };

            // 2. Publish `tsf/check` via `GitHost::publish_brake` (reconciling by deterministic
            //    `external_id`) and persist the receipt in `brake_publications` (`#129` P1 #8).
            let check_run_id = if policy == BrakePublicationPolicy::LedgerOnly {
                None
            } else if let Some(existing_receipt) = pub_record
                .as_ref()
                .filter(|r| r.status == BrakePublicationStatus::Published)
                .and_then(|r| r.receipt.as_ref())
            {
                existing_receipt
                    .external_check_id
                    .as_deref()
                    .and_then(|s| s.parse::<u64>().ok())
            } else {
                let details_text = (!check_out.raw_excerpt.is_empty())
                    .then(|| check_out.raw_excerpt.clone());
                let publish_res: Result<PublicationReceipt, (String, ActivityError)> =
                    if let Some(host) = &self.git_host {
                        if host.host_id() != &resolved_host_id {
                            return Err(ActivityError::Application(Box::new(
                                ApplicationFailure::non_retryable(format!(
                                    "Climb GitHost adapter '{}' does not match repository '{repo_slug}' git_host '{}'",
                                    host.host_id(),
                                    resolved_host_id
                                )),
                            )));
                        }
                        host.publish_brake(&BrakePublicationRequest {
                            external_id: external_id.clone(),
                            repository,
                            head_sha: input.head_sha.clone(),
                            context_name: "tsf/check".into(),
                            conclusion,
                            summary_title: check_title.clone(),
                            summary_markdown: summary.clone(),
                            details_text,
                            policy,
                        })
                        .await
                        .map_err(|err| {
                            let msg = err.to_string();
                            let act_err =
                                git_host_error_to_activity_error("Climb publish_brake", err);
                            (msg, act_err)
                        })
                    } else {
                        if resolved_host_id.as_str() != "github" {
                            return Err(ActivityError::Application(Box::new(
                                ApplicationFailure::non_retryable(format!(
                                    "Climb repository '{repo_slug}' uses non-GitHub git_host '{resolved_host_id}' without a matching GitHost adapter"
                                )),
                            )));
                        }
                        let check_req = CreateCheckRunRequest {
                            name: "tsf/check".into(),
                            head_sha: input.head_sha.clone(),
                            status: "completed".into(),
                            conclusion: Some(conclusion),
                            external_id: Some(external_id.clone()),
                            output_title: check_title,
                            output_summary: summary.clone(),
                            output_text: details_text,
                        };
                        self.cfg
                            .github
                            .create_check_run(&input.owner, &input.repo, &check_req)
                            .await
                            .map(|r| PublicationReceipt {
                                external_id: external_id.clone(),
                                external_check_id: Some(r.id.to_string()),
                                published_sha: input.head_sha.clone(),
                                context_name: "tsf/check".into(),
                                published_at_ms: input.now_ms,
                            })
                            .map_err(|e| {
                                let msg = e.to_string();
                                let act_err =
                                    github_error_to_activity_error("Climb create_check_run", e);
                                (msg, act_err)
                            })
                    };

                match publish_res {
                    Ok(receipt) => {
                        let guard = self.cfg.ledger.lock().map_err(|_| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                "poisoned RunsLedger mutex",
                            )))
                        })?;
                        guard
                            .record_brake_publication_attempt_result(
                                &external_id,
                                Ok(&receipt),
                                input.now_ms,
                                false,
                            )
                            .map_err(|e| {
                                ActivityError::Application(Box::new(
                                    ApplicationFailure::non_retryable(format!(
                                        "Climb record_brake_publication_attempt_result failed: {e}"
                                    )),
                                ))
                            })?;
                        receipt
                            .external_check_id
                            .as_deref()
                            .and_then(|s| s.parse::<u64>().ok())
                    }
                    Err((err_msg, act_err)) => {
                        if let Ok(guard) = self.cfg.ledger.lock() {
                            let _ = guard.record_brake_publication_attempt_result(
                                &external_id,
                                Err(&err_msg),
                                input.now_ms,
                                false,
                            );
                        }
                        return Err(act_err);
                    }
                }
            };

            let allow_github_mutations = repo_role != RepoRole::PublicRelease
                && resolved_host_id.as_str() == "github"
                && adapter_kind.is_none_or(|k| k == GitHostAdapterKind::Github);

            if !accepted && allow_github_mutations {
                if let Some(pr_num) = input.pr_number {
                    let close_comment = format!(
                        "Automatically closing hill-climbing candidate for `{}` (`{disposition}`): {summary}\n\n\
                         Recorded `dead_end` note in Project Blackboard.",
                        input.climb_name
                    );
                    let _ = self
                        .cfg
                        .github
                        .close_pull_request(&input.owner, &input.repo, pr_num, Some(&close_comment))
                        .await;
                }
                if let Some(ref branch) = input.branch_name {
                    let _ = self
                        .cfg
                        .github
                        .delete_branch_ref(&input.owner, &input.repo, branch)
                        .await;
                    let (remote_url, is_local) = self.resolve_remote_url(&input.owner, &input.repo);
                    if is_local {
                        let _ = Command::new("git")
                            .args(["push", &remote_url, "--delete", branch])
                            .env("GIT_TERMINAL_PROMPT", "0")
                            .output();
                    }
                }
            }

            Ok(FinalizeClimbCheckOutcomeOutput {
                accepted,
                discarded: !accepted,
                dead_end_recorded,
                climb_result_event_id: Some(event_id),
                check_run_id,
                improvement,
                base_score,
                candidate_score,
                unit,
                summary,
            })
        })
    }
}
