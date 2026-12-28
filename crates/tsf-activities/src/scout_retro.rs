//! Orchestrator-side context assembly and retryable effect publication for scheduled `Scout`
//! (`#50` AC 2 & AC 3, Spec §2.1 #7, §2.2 #3) and `1-in-10` / scheduled `Retro`
//! (`#50` AC 4, Spec §2.1 #11, ADR-0013).

use std::collections::BTreeSet;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::git_mirror::{
    BareMirrorStore, CheckoutStreamRequest, GitAuth, MirrorSyncRequest,
};
use tsf_adapters::git_publish::{
    BundlePublishRequest, GitPublishError, inspect_bundle_against_base,
    publish_bundle_signed_and_guarded,
};
use tsf_adapters::github::{CreatePullRequestRequest, HumanSurface};
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::{
    RunFtsEntry, RunRecord, RunsLedger, ScoutCursorRow, TicketDedupeRow,
};
use tsf_adapters::runner::{
    DockerRunner, DockerRunnerConfig, Runner, RunnerContainerSpec,
};
use tsf_adapters::signing::SshCommitSigner;
use tsf_policy::config::{
    ProjectsConfig, RepoConfig, RunnerCache, RunnerPool, ScheduledTicketPolicy,
};
use tsf_policy::evidence::EvidenceBlackboardInput;
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::id::RunId;
use tsf_policy::implement::PromptDiscoveryInput;
use tsf_policy::macos::simulator_adhoc_signing_env;
use tsf_policy::mcp::{
    ClimbOutcomeProposal, ClimbStatus, ProposedTicket, RunProposal, ScoutReportProposal,
    ScoutStatus, validate_changed_paths,
};
use tsf_policy::readiness::{
    ExistingScoutDedupe, RETRO_DEDUPE_SOURCE_KIND, RETRO_FORCE_HUMAN_MERGE_MARKER,
    RetroPromptInput, SCOUT_DEDUPE_SOURCE_KIND, ScoutDedupeDecision, ScoutPromptInput,
    SimilarityCandidateIssue, build_retro_prompt_packet, build_scout_prompt_packet,
    cluster_recurring_retro_findings, evaluate_scout_dedupe, extract_retro_latent_tickets,
    plan_scout_ticket_filing, render_scout_supplement_comment, retro_branch_name,
    retro_branch_prefix, scout_ticket_evidence_sha256, should_trigger_scheduled_retro,
    should_trigger_watermark_retro,
    validate_retro_diff_retires_into_executable_check,
};
use tsf_workflows::activities::{
    ExecuteAgentRunOutput, FetchRetroContextInput, FetchRetroContextOutput,
    FetchScoutContextInput, FetchScoutContextOutput, PublishRetroEffectsInput,
    PublishRetroEffectsOutput, PublishScoutEffectsInput, PublishScoutEffectsOutput,
};

use crate::github_error_to_activity_error;
use crate::runner_common::{EgressGuardPreflightError, ensure_egress_guard};

const DAY_MS: i64 = 24 * 60 * 60 * 1_000;

/// Result of sweeping a `Retro` candidate tree (`base_branch` + newly authored check & remediations)
/// with the newly authored check command(s) (`ADR-0013`, `#50` AC 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetroBaseSweepOutcome {
    pub passed: bool,
    pub failing_cmd: Option<String>,
    pub output_excerpt: String,
}

/// Parameters for executing newly authored `Retro` checks across the candidate `base_branch` tree
/// inside a disposable [`Runner`] (`ADR-0013`, `#50` AC 4).
#[derive(Debug, Clone)]
pub struct RetroBaseSweepRequest<'a> {
    pub state_dir: &'a Path,
    pub owner: &'a str,
    pub repo: &'a str,
    pub pool: RunnerPool,
    pub caches: &'a [RunnerCache],
    pub mirror_path: &'a Path,
    pub bundle_path: &'a Path,
    pub base_sha: &'a str,
    pub run_id: RunId,
    pub workitem_id: &'a str,
    pub newly_added_check_cmds: &'a [String],
}

/// Injectable seam for executing newly authored `Retro` checks across the candidate `base_branch` tree.
pub trait RetroBaseSweepRunner: Send + Sync {
    fn sweep_retro_candidate<'a>(
        &'a self,
        req: RetroBaseSweepRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<RetroBaseSweepOutcome, String>> + Send + 'a>>;
}

/// Production clean-room `RetroBaseSweepRunner` that streams the candidate bundle tree from the
/// bare mirror into a disposable [`Runner`] (`DockerRunner` / `TartRunner`) at
/// `<guest_workspace_root>/<repo>` and executes every newly added `[[checks]]` command via
/// `Runner::exec_shell_isolated` — zero host `git worktree`s, zero host temp checkouts, and zero
/// host shell execution of agent-authored commands (`Spec §2.1 #7`, `ADR-0005`, `ADR-0013`).
pub struct DisposableRunnerRetroBaseSweep {
    linux_runner: Arc<dyn Runner>,
    macos_runner: Option<Arc<dyn Runner>>,
}

impl DisposableRunnerRetroBaseSweep {
    pub fn new(linux_runner: Arc<dyn Runner>) -> Self {
        Self {
            linux_runner,
            macos_runner: None,
        }
    }

    pub fn with_macos_runner(mut self, macos_runner: Arc<dyn Runner>) -> Self {
        self.macos_runner = Some(macos_runner);
        self
    }
}

impl Default for DisposableRunnerRetroBaseSweep {
    fn default() -> Self {
        Self::new(Arc::new(DockerRunner::new(DockerRunnerConfig::default())))
    }
}

struct StagingRefCleanup {
    mirror_path: PathBuf,
    ref_name: String,
}

impl Drop for StagingRefCleanup {
    fn drop(&mut self) {
        let _sync_lock =
            tsf_adapters::git_mirror::MirrorSyncLockGuard::acquire(&self.mirror_path).ok();
        let _ = Command::new("git")
            .arg("--git-dir")
            .arg(&self.mirror_path)
            .args(["update-ref", "-d", &self.ref_name])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output();
    }
}

impl RetroBaseSweepRunner for DisposableRunnerRetroBaseSweep {
    fn sweep_retro_candidate<'a>(
        &'a self,
        req: RetroBaseSweepRequest<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<RetroBaseSweepOutcome, String>> + Send + 'a>> {
        let state_dir = req.state_dir.to_path_buf();
        let owner = req.owner.to_string();
        let repo = req.repo.to_string();
        let pool = req.pool;
        let caches = req.caches.to_vec();
        let mirror_path = req.mirror_path.to_path_buf();
        let bundle_path = req.bundle_path.to_path_buf();
        let base_sha = req.base_sha.to_string();
        let run_id = req.run_id;
        let workitem_id = req.workitem_id.to_string();
        let newly_added_check_cmds = req.newly_added_check_cmds.to_vec();

        Box::pin(async move {
            if newly_added_check_cmds.is_empty() {
                return Ok(RetroBaseSweepOutcome {
                    passed: true,
                    failing_cmd: None,
                    output_excerpt: "no newly added .tsf.toml [[checks]] commands to sweep".into(),
                });
            }

            let runner: &Arc<dyn Runner> = if pool == RunnerPool::MacosXcode {
                self.macos_runner.as_ref().ok_or_else(|| {
                    "macos-xcode Retro sweep requested, but no macOS Runner is configured"
                        .to_string()
                })?
            } else {
                &self.linux_runner
            };

            // 1. Gate-0 Runner egress guard verification (reconcile once if missing, refuse if unverified).
            if let Err(err) = ensure_egress_guard(runner.as_ref()).await {
                return Err(match err {
                    EgressGuardPreflightError::SoftnetPermissionsInvalid(detail) => format!(
                        "Runner Gate-0 egress guard softnet permissions invalid: {detail}"
                    ),
                    EgressGuardPreflightError::Missing(detail) => {
                        format!("Runner Gate-0 egress guard failed: {detail}")
                    }
                });
            }

            // 2. Stage candidate bundle into bare mirror temporary ref and stream checkout tar in memory.
            let staging_ref = format!("refs/tsf-staging/{run_id}-retro-sweep");
            let _ref_guard = StagingRefCleanup {
                mirror_path: mirror_path.clone(),
                ref_name: staging_ref.clone(),
            };

            let fetch_out = {
                let _sync_lock =
                    tsf_adapters::git_mirror::MirrorSyncLockGuard::acquire(&mirror_path)
                        .map_err(|e| format!("acquire mirror sync lock: {e}"))?;
                Command::new("git")
                    .arg("--git-dir")
                    .arg(&mirror_path)
                    .args(["fetch", "--quiet", "--no-tags", "--force"])
                    .arg(&bundle_path)
                    .arg(format!("HEAD:{staging_ref}"))
                    .env("GIT_TERMINAL_PROMPT", "0")
                    .output()
                    .map_err(|e| format!("git fetch bundle for retro sweep failed: {e}"))?
            };
            if !fetch_out.status.success() {
                return Err(format!(
                    "git fetch bundle for retro sweep exited non-zero: {}",
                    String::from_utf8_lossy(&fetch_out.stderr).trim()
                ));
            }

            let rev_out = Command::new("git")
                .arg("--git-dir")
                .arg(&mirror_path)
                .args(["rev-parse", "--verify", &format!("{staging_ref}^{{commit}}")])
                .env("GIT_TERMINAL_PROMPT", "0")
                .output()
                .map_err(|e| format!("git rev-parse retro sweep ref failed: {e}"))?;
            if !rev_out.status.success() {
                return Err(format!(
                    "git rev-parse retro sweep ref exited non-zero: {}",
                    String::from_utf8_lossy(&rev_out.stderr).trim()
                ));
            }
            let candidate_sha = String::from_utf8_lossy(&rev_out.stdout).trim().to_string();

            let mirrors = BareMirrorStore::in_state_dir(&state_dir);
            let checkout_req = CheckoutStreamRequest {
                owner: owner.clone(),
                repo: repo.clone(),
                commit_sha: candidate_sha,
                extra_shas: if base_sha.trim().is_empty() {
                    Vec::new()
                } else {
                    vec![base_sha]
                },
                extra_refs: Vec::new(),
                workspace_dir_name: Some(repo.clone()),
                remote_url: None,
            };
            let tar_bytes = tokio::task::spawn_blocking(move || {
                let mut buf = Vec::new();
                mirrors
                    .stream_checkout_tar(&checkout_req, &mut buf)
                    .map(|_| buf)
            })
            .await
            .map_err(|e| format!("retro sweep checkout tar task panicked: {e}"))?
            .map_err(|e| format!("retro sweep checkout tar streaming failed: {e}"))?;

            // 3. Start disposable Runner container/VM, stream tar into guest workspace, and run check(s).
            let _ = runner.remove_container(&run_id.runner_name()).await;
            let mut env = vec![
                ("CI".to_string(), "true".to_string()),
                ("TSF_CHECK".to_string(), "1".to_string()),
            ];
            if pool == RunnerPool::MacosXcode {
                for (k, v) in simulator_adhoc_signing_env() {
                    env.push((k.to_string(), v.to_string()));
                }
            }
            let spec = RunnerContainerSpec {
                run_id,
                workitem_id: Some(workitem_id),
                pool,
                image: runner.image().to_string(),
                caches,
                env,
            };
            let container_name = runner
                .start_container(&spec)
                .await
                .map_err(|e| format!("failed to start disposable Runner for Retro sweep: {e}"))?;

            let workdir = format!("{}/{repo}", runner.guest_workspace_root());
            let sweep_res = async {
                runner
                    .stream_tar_to_workspace(&container_name, &tar_bytes)
                    .await
                    .map_err(|e| format!("stream_tar_to_workspace failed for Retro sweep: {e}"))?;

                for cmd_str in &newly_added_check_cmds {
                    let out = runner
                        .exec_shell_isolated(&container_name, Some(&workdir), cmd_str, None)
                        .await
                        .map_err(|e| {
                            format!(
                                "failed to execute retro sweep check '{cmd_str}' in disposable Runner: {e}"
                            )
                        })?;
                    if out.exit_code != Some(0) {
                        return Ok(RetroBaseSweepOutcome {
                            passed: false,
                            failing_cmd: Some(cmd_str.clone()),
                            output_excerpt: out
                                .combined_output
                                .trim()
                                .chars()
                                .take(2048)
                                .collect(),
                        });
                    }
                }

                Ok(RetroBaseSweepOutcome {
                    passed: true,
                    failing_cmd: None,
                    output_excerpt: format!(
                        "swept {} newly authored check(s) across base_branch cleanly in disposable Runner",
                        newly_added_check_cmds.len()
                    ),
                })
            }
            .await;

            let _ = runner.remove_container(&container_name).await;
            sweep_res
        })
    }
}

/// Injectable Orchestrator activity seam for `Scout` and `Retro` (`#50`).
pub trait ScoutRetroExecutor: Send + Sync {
    fn fetch_scout_context<'a>(
        &'a self,
        input: FetchScoutContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchScoutContextOutput, ActivityError>> + Send + 'a>>;

    fn publish_scout_effects<'a>(
        &'a self,
        input: PublishScoutEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishScoutEffectsOutput, ActivityError>> + Send + 'a>,
    >;

    fn fetch_retro_context<'a>(
        &'a self,
        input: FetchRetroContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchRetroContextOutput, ActivityError>> + Send + 'a>>;

    fn publish_retro_effects<'a>(
        &'a self,
        input: PublishRetroEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishRetroEffectsOutput, ActivityError>> + Send + 'a>,
    >;
}

/// Configuration for [`LiveScoutRetroExecutor`].
pub struct LiveScoutRetroConfig {
    pub state_dir: PathBuf,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub github: Arc<dyn HumanSurface>,
    pub secret_store: Arc<dyn SecretStore>,
    pub signing_key_account: String,
    pub committer_name: String,
    pub committer_email: String,
    pub git_remote_base_url: Option<String>,
    pub sweep_runner: Option<Arc<dyn RetroBaseSweepRunner>>,
}

/// Production Orchestrator executor for `Scout` and `Retro` (`#50`).
pub struct LiveScoutRetroExecutor {
    cfg: LiveScoutRetroConfig,
    default_sweep_runner: DisposableRunnerRetroBaseSweep,
}

impl LiveScoutRetroExecutor {
    pub fn new(cfg: LiveScoutRetroConfig) -> Self {
        Self {
            cfg,
            default_sweep_runner: DisposableRunnerRetroBaseSweep::default(),
        }
    }

    fn sweep_runner(&self) -> &dyn RetroBaseSweepRunner {
        match &self.cfg.sweep_runner {
            Some(custom) => custom.as_ref(),
            None => &self.default_sweep_runner,
        }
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
            if trimmed.starts_with("file://") || trimmed.ends_with(".git") {
                return (trimmed.to_string(), trimmed.starts_with("file://"));
            }
            return (format!("{trimmed}/{owner}/{repo}.git"), false);
        }
        (format!("https://github.com/{owner}/{repo}.git"), false)
    }

    async fn sync_and_read_repo_metadata(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<(PathBuf, String, Option<RepoConfig>), ActivityError> {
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

        let repo_cfg = mirrors
            .read_blob(owner, repo, "HEAD", ".tsf.toml")
            .ok()
            .flatten()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| RepoConfig::from_toml_str(&s).ok());

        let base_branch = repo_cfg
            .as_ref()
            .map(|c| c.git.base_branch.clone())
            .unwrap_or_else(|| "main".into());

        let base_sha = mirrors
            .resolve_commit_sha(owner, repo, &format!("refs/heads/{base_branch}"))
            .or_else(|_| mirrors.resolve_commit_sha(owner, repo, "HEAD"))
            .unwrap_or_else(|_| "HEAD".into());

        Ok((mirror_path, base_sha, repo_cfg))
    }

    fn load_evidence_blackboard(&self, project_id: &str, now_ms: i64) -> EvidenceBlackboardInput {
        let Ok(guard) = self.cfg.ledger.lock() else {
            return EvidenceBlackboardInput::default();
        };
        let discoveries = guard
            .list_active_discoveries(project_id, now_ms, 20)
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

    async fn load_open_similarity_issues(
        &self,
        owner: &str,
        repo: &str,
    ) -> Vec<SimilarityCandidateIssue> {
        match self.cfg.github.list_repo_issues(owner, repo, 50).await {
            Ok(items) => items
                .into_iter()
                .map(|iss| SimilarityCandidateIssue {
                    issue_number: iss.number,
                    title: iss.title,
                    body_excerpt: iss.body.chars().take(512).collect(),
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_scheduled_agent_run(
        &self,
        workitem_id: &str,
        project_id: &str,
        owner: &str,
        repo: &str,
        task: &str,
        tier: &str,
        pool: RunnerPool,
        base_sha: &str,
        head_sha: Option<&str>,
        agent_out: &ExecuteAgentRunOutput,
        fault_code: Option<FaultCode>,
        summary: &str,
        now_ms: i64,
    ) -> Result<(), ActivityError> {
        let guard = self.cfg.ledger.lock().map_err(|_| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                "poisoned RunsLedger mutex",
            )))
        })?;
        let bucket = fault_code
            .map(|f| f.bucket())
            .or(agent_out.failure_bucket);
        let effective_fault = fault_code.or(agent_out.fault_code);
        let started_ms = if agent_out.started_at_ms > 0 {
            agent_out.started_at_ms
        } else {
            now_ms
        };
        let finished_ms = if agent_out.finished_at_ms > 0 {
            agent_out.finished_at_ms
        } else {
            now_ms
        };
        let record = RunRecord {
            run_ulid: agent_out.run_id.to_string(),
            workitem_id: workitem_id.to_string(),
            project_id: project_id.to_string(),
            repo: format!("{owner}/{repo}"),
            task: task.to_string(),
            tier: tier.to_string(),
            runner_pool: pool.as_str().to_string(),
            harness: agent_out.harness.map(|h| h.as_str().to_string()),
            model: agent_out.model.clone(),
            effort: Some(
                tsf_policy::harness::infer_ledger_effort(
                    agent_out.harness,
                    agent_out.model.as_deref(),
                )
                .into(),
            ),
            epoch_id: 1,
            base_sha: (!base_sha.is_empty()).then(|| base_sha.to_string()),
            head_sha: head_sha.map(str::to_string),
            failure_bucket: bucket.map(|b| b.as_str().to_string()),
            fault_code: effective_fault.map(|f| f.as_str().to_string()),
            failure_sig_hash: None,
            duration_ms: Some(agent_out.duration_ms as i64),
            turns: Some(i64::from(agent_out.num_turns)),
            input_tokens: Some(agent_out.usage.input_tokens as i64),
            output_tokens: Some(agent_out.usage.output_tokens as i64),
            cache_read_tokens: Some(agent_out.usage.cache_read_tokens as i64),
            thinking_tokens: Some(agent_out.usage.thinking_tokens as i64),
            landed_at_ms: None,
            archive_pruned_stage: 0,
            started_at_ms: started_ms,
            finished_at_ms: Some(finished_ms),
        };
        let fts = RunFtsEntry {
            summary_text: summary.to_string(),
            findings_text: agent_out.error_detail.clone().unwrap_or_default(),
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
    async fn file_deduped_ticket(
        &self,
        project_id: &str,
        source_kind: &str,
        owner: &str,
        repo: &str,
        schedule_or_trigger: &str,
        ticket: &ProposedTicket,
        project_policy: ScheduledTicketPolicy,
        schedule_override: Option<ScheduledTicketPolicy>,
        open_issues: &[SimilarityCandidateIssue],
        now_ms: i64,
    ) -> Result<FiledTicketAction, ActivityError> {
        let ev_sha = scout_ticket_evidence_sha256(ticket);
        let existing_opt = {
            let guard = self.cfg.ledger.lock().map_err(|_| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    "poisoned RunsLedger mutex",
                )))
            })?;
            guard
                .get_ticket_dedupe(project_id, source_kind, ticket.dedupe_key.trim())
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("get_ticket_dedupe failed: {e}"),
                    )))
                })?
        };
        let projected = existing_opt.as_ref().map(|r| ExistingScoutDedupe {
            issue_number: r.issue_number.max(0) as u64,
            issue_state: r.issue_state.clone(),
            evidence_sha256: r.evidence_sha256.clone(),
            last_supplemented_at_ms: r.last_supplemented_at_ms,
        });

        match evaluate_scout_dedupe(
            ticket.dedupe_key.trim(),
            projected.as_ref(),
            &ev_sha,
            now_ms,
        ) {
            ScoutDedupeDecision::SkipOpenUnchanged { .. }
            | ScoutDedupeDecision::SkipOpenCooldown { .. }
            | ScoutDedupeDecision::SkipCompleted { .. }
            | ScoutDedupeDecision::SkipTombstoned { .. } => Ok(FiledTicketAction::Skipped),

            ScoutDedupeDecision::AppendSupplement { issue_number } => {
                let comment = render_scout_supplement_comment(schedule_or_trigger, ticket);
                self.cfg
                    .github
                    .create_issue_comment(owner, repo, issue_number, &comment)
                    .await
                    .map_err(|e| {
                        github_error_to_activity_error("Scout create_issue_comment", e)
                    })?;
                let created_at_ms = existing_opt
                    .as_ref()
                    .map(|r| r.created_at_ms)
                    .unwrap_or(now_ms);
                let issue_state = existing_opt
                    .as_ref()
                    .map(|r| r.issue_state.clone())
                    .unwrap_or_else(|| "open".into());
                let guard = self.cfg.ledger.lock().map_err(|_| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        "poisoned RunsLedger mutex",
                    )))
                })?;
                guard
                    .upsert_ticket_dedupe(&TicketDedupeRow {
                        project_id: project_id.to_string(),
                        source_kind: source_kind.to_string(),
                        dedupe_key: ticket.dedupe_key.trim().to_string(),
                        issue_number: issue_number as i64,
                        issue_state,
                        evidence_sha256: ev_sha,
                        last_supplemented_at_ms: Some(now_ms),
                        created_at_ms,
                    })
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("upsert_ticket_dedupe supplement failed: {e}"),
                        )))
                    })?;
                Ok(FiledTicketAction::Supplemented(issue_number))
            }

            ScoutDedupeDecision::CreateTicket => {
                let fts_hits = {
                    let guard = self.cfg.ledger.lock().map_err(|_| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            "poisoned RunsLedger mutex",
                        )))
                    })?;
                    guard
                        .find_fts_similar_workitem_issues(project_id, &ticket.title, 10)
                        .unwrap_or_else(|_| BTreeSet::new())
                };
                let planned = plan_scout_ticket_filing(
                    ticket,
                    project_policy,
                    schedule_override,
                    open_issues,
                    &fts_hits,
                );
                let issue_num = self
                    .cfg
                    .github
                    .create_issue(
                        owner,
                        repo,
                        &planned.title,
                        &planned.rendered_body_md,
                        &planned.labels,
                    )
                    .await
                    .map_err(|e| github_error_to_activity_error("Scout create_issue", e))?;

                let guard = self.cfg.ledger.lock().map_err(|_| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        "poisoned RunsLedger mutex",
                    )))
                })?;
                guard
                    .upsert_ticket_dedupe(&TicketDedupeRow {
                        project_id: project_id.to_string(),
                        source_kind: source_kind.to_string(),
                        dedupe_key: planned.dedupe_key,
                        issue_number: issue_num as i64,
                        issue_state: "open".into(),
                        evidence_sha256: ev_sha,
                        last_supplemented_at_ms: None,
                        created_at_ms: now_ms,
                    })
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("upsert_ticket_dedupe create failed: {e}"),
                        )))
                    })?;
                Ok(FiledTicketAction::Created {
                    issue_number: issue_num,
                    downgraded: planned.downgraded_to_intake,
                })
            }
        }
    }
}

enum FiledTicketAction {
    Skipped,
    Supplemented(u64),
    Created { issue_number: u64, downgraded: bool },
}

impl ScoutRetroExecutor for LiveScoutRetroExecutor {
    fn fetch_scout_context<'a>(
        &'a self,
        input: FetchScoutContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchScoutContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let projects = self.load_projects_config()?;
            let Some(project) = projects
                .projects
                .iter()
                .find(|p| p.project_id == input.project_id)
            else {
                return Ok(FetchScoutContextOutput {
                    skip_reason: Some(format!(
                        "project '{}' is not enrolled in projects.toml",
                        input.project_id
                    )),
                    base_branch: "main".into(),
                    base_sha: String::new(),
                    pool: input.pool,
                    timeout_minutes: 25,
                    effective_ticket_policy: ScheduledTicketPolicy::Intake,
                    max_project_workitems: 2,
                    previous_cursor_json: None,
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            };

            if !project.enabled {
                return Ok(FetchScoutContextOutput {
                    skip_reason: Some(format!(
                        "project '{}' is paused (enabled = false)",
                        project.project_id
                    )),
                    base_branch: "main".into(),
                    base_sha: String::new(),
                    pool: input.pool,
                    timeout_minutes: project.max_timeout_minutes,
                    effective_ticket_policy: ScheduledTicketPolicy::Intake,
                    max_project_workitems: project.max_concurrent_workitems,
                    previous_cursor_json: None,
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            if let Some(reason) = project.protection_floor_admission_error() {
                return Ok(FetchScoutContextOutput {
                    skip_reason: Some(reason),
                    base_branch: "main".into(),
                    base_sha: String::new(),
                    pool: input.pool,
                    timeout_minutes: project.max_timeout_minutes,
                    effective_ticket_policy: ScheduledTicketPolicy::Intake,
                    max_project_workitems: project.max_concurrent_workitems,
                    previous_cursor_json: None,
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            if !project.schedules_enabled && !input.manual_trigger {
                return Ok(FetchScoutContextOutput {
                    skip_reason: Some(format!(
                        "project '{}' schedules_enabled = false",
                        project.project_id
                    )),
                    base_branch: "main".into(),
                    base_sha: String::new(),
                    pool: input.pool,
                    timeout_minutes: project.max_timeout_minutes,
                    effective_ticket_policy: ScheduledTicketPolicy::Intake,
                    max_project_workitems: project.max_concurrent_workitems,
                    previous_cursor_json: None,
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            let (daily_runs, previous_cursor_json) = {
                let guard = self.cfg.ledger.lock().map_err(|_| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        "poisoned RunsLedger mutex",
                    )))
                })?;
                let count = guard
                    .count_scheduled_runs_since(
                        &input.project_id,
                        input.now_ms.saturating_sub(DAY_MS),
                    )
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("count_scheduled_runs_since failed: {e}"),
                        )))
                    })?;
                let cursor = guard
                    .get_scout_cursor(&input.project_id, &input.schedule_name)
                    .ok()
                    .flatten()
                    .map(|r| r.cursor_json);
                (count, cursor)
            };

            if daily_runs >= project.max_scheduled_runs_per_day {
                return Ok(FetchScoutContextOutput {
                    skip_reason: Some(format!(
                        "max_scheduled_runs_per_day={} reached ({daily_runs} scheduled Run(s) in trailing 24h)",
                        project.max_scheduled_runs_per_day
                    )),
                    base_branch: "main".into(),
                    base_sha: String::new(),
                    pool: input.pool,
                    timeout_minutes: project.max_timeout_minutes,
                    effective_ticket_policy: ScheduledTicketPolicy::Intake,
                    max_project_workitems: project.max_concurrent_workitems,
                    previous_cursor_json,
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            let (_mirror_path, base_sha, repo_cfg) = self
                .sync_and_read_repo_metadata(&input.owner, &input.repo)
                .await?;
            let base_branch = repo_cfg
                .as_ref()
                .map(|c| c.git.base_branch.clone())
                .unwrap_or_else(|| "main".into());
            let pool = repo_cfg
                .as_ref()
                .and_then(|c| c.runner.task_pools.get("scout").copied())
                .unwrap_or(input.pool);
            let timeout_minutes = repo_cfg
                .as_ref()
                .map(|c| c.runner.timeout_minutes.min(project.max_timeout_minutes))
                .unwrap_or(project.max_timeout_minutes);
            let effective_ticket_policy = RepoConfig::effective_ticket_policy(
                project.scheduled_ticket_policy,
                input.schedule_ticket_policy,
            );

            let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
            let prompt_file_contents = mirrors
                .read_blob(&input.owner, &input.repo, &base_sha, &input.prompt_file)
                .ok()
                .flatten()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_else(|| {
                    format!(
                        "Inspect `{}/{}` for actionable upstream drift or concrete bug leads (`{}`).",
                        input.owner, input.repo, input.schedule_name
                    )
                });

            let open_issues = self
                .load_open_similarity_issues(&input.owner, &input.repo)
                .await;
            let blackboard = self.load_evidence_blackboard(&input.project_id, input.now_ms);
            let prompt_packet_md = build_scout_prompt_packet(&ScoutPromptInput {
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                schedule_name: input.schedule_name.clone(),
                prompt_file_path: input.prompt_file.clone(),
                prompt_file_contents,
                cursor_json: previous_cursor_json.clone(),
                open_issues,
                blackboard,
            });
            let system_prompt = format!(
                "You are executing scheduled `Scout` (`{}`) for `{}/{}` at `{base_sha}`. \
                 Do NOT modify repository files or push branches. Evaluate concrete drift or \
                 defects since the previous cursor and finish via `submit_proposal(ScoutReport)`.",
                input.schedule_name, input.owner, input.repo
            );

            Ok(FetchScoutContextOutput {
                skip_reason: None,
                base_branch,
                base_sha,
                pool,
                timeout_minutes,
                effective_ticket_policy,
                max_project_workitems: project.max_concurrent_workitems,
                previous_cursor_json,
                system_prompt,
                prompt_packet_md,
            })
        })
    }

    fn publish_scout_effects<'a>(
        &'a self,
        input: PublishScoutEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishScoutEffectsOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let projects = self.load_projects_config()?;
            let project_policy = projects
                .projects
                .iter()
                .find(|p| p.project_id == input.project_id)
                .map(|p| p.scheduled_ticket_policy)
                .unwrap_or(ScheduledTicketPolicy::Intake);

            let agent_out = &input.agent_outcome;
            let Some(RunProposal::ScoutReport(ScoutReportProposal {
                status,
                reason,
                tickets,
                next_cursor_json,
            })) = agent_out.proposal.clone().filter(|_| agent_out.succeeded)
            else {
                let fault = agent_out
                    .fault_code
                    .unwrap_or(FaultCode::SchemaProposalInvalid);
                let summary = agent_out
                    .error_detail
                    .clone()
                    .unwrap_or_else(|| "Scout Run exited without a valid ScoutReport".into());
                self.record_scheduled_agent_run(
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    "scout",
                    "standard",
                    input.pool,
                    &input.base_sha,
                    None,
                    agent_out,
                    Some(fault),
                    &summary,
                    input.now_ms,
                )?;
                return Ok(PublishScoutEffectsOutput {
                    run_id: input.run_id,
                    outcome: "failed".into(),
                    cursor_updated: false,
                    created_issue_numbers: Vec::new(),
                    supplemented_issue_numbers: Vec::new(),
                    skipped_dedupe_keys: Vec::new(),
                    downgraded_issue_numbers: Vec::new(),
                    fault_code: Some(fault),
                    summary,
                });
            };

            let cursor_json = next_cursor_json
                .or_else(|| input.previous_cursor_json.clone())
                .unwrap_or_else(|| "{}".into());

            let mut created_issue_numbers = Vec::new();
            let mut supplemented_issue_numbers = Vec::new();
            let mut skipped_dedupe_keys = Vec::new();
            let mut downgraded_issue_numbers = Vec::new();

            if status == ScoutStatus::ProposeTickets {
                let mut open_issues = self
                    .load_open_similarity_issues(&input.owner, &input.repo)
                    .await;
                for ticket in tickets.iter().take(3) {
                    match self
                        .file_deduped_ticket(
                            &input.project_id,
                            SCOUT_DEDUPE_SOURCE_KIND,
                            &input.owner,
                            &input.repo,
                            &input.schedule_name,
                            ticket,
                            project_policy,
                            input.schedule_ticket_policy,
                            &open_issues,
                            input.now_ms,
                        )
                        .await?
                    {
                        FiledTicketAction::Skipped => {
                            skipped_dedupe_keys.push(ticket.dedupe_key.clone());
                        }
                        FiledTicketAction::Supplemented(num) => {
                            supplemented_issue_numbers.push(num);
                        }
                        FiledTicketAction::Created {
                            issue_number,
                            downgraded,
                        } => {
                            created_issue_numbers.push(issue_number);
                            if downgraded {
                                downgraded_issue_numbers.push(issue_number);
                            }
                            open_issues.push(SimilarityCandidateIssue {
                                issue_number,
                                title: ticket.title.clone(),
                                body_excerpt: ticket.body_md.chars().take(512).collect(),
                            });
                        }
                    }
                }
            }

            let outcome_label = if status == ScoutStatus::Noop
                || (created_issue_numbers.is_empty() && supplemented_issue_numbers.is_empty())
            {
                "noop"
            } else {
                "tickets_filed"
            };
            let summary = match status {
                ScoutStatus::Noop => format!(
                    "Scout '{}' NoOp: {}",
                    input.schedule_name,
                    reason.unwrap_or_else(|| "no upstream drift".into())
                ),
                ScoutStatus::ProposeTickets => format!(
                    "Scout '{}' created={} supplemented={} skipped={} downgraded={}",
                    input.schedule_name,
                    created_issue_numbers.len(),
                    supplemented_issue_numbers.len(),
                    skipped_dedupe_keys.len(),
                    downgraded_issue_numbers.len()
                ),
            };

            self.record_scheduled_agent_run(
                &input.workitem_id,
                &input.project_id,
                &input.owner,
                &input.repo,
                "scout",
                "standard",
                input.pool,
                &input.base_sha,
                None,
                agent_out,
                None,
                &summary,
                input.now_ms,
            )?;

            {
                let guard = self.cfg.ledger.lock().map_err(|_| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        "poisoned RunsLedger mutex",
                    )))
                })?;
                guard
                    .upsert_scout_cursor(&ScoutCursorRow {
                        project_id: input.project_id.clone(),
                        schedule_name: input.schedule_name.clone(),
                        cursor_json: cursor_json.clone(),
                        last_run_ulid: Some(input.run_id.to_string()),
                        last_outcome: outcome_label.into(),
                        updated_at_ms: input.now_ms,
                    })
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("upsert_scout_cursor failed: {e}"),
                        )))
                    })?;
            }

            Ok(PublishScoutEffectsOutput {
                run_id: input.run_id,
                outcome: outcome_label.into(),
                cursor_updated: true,
                created_issue_numbers,
                supplemented_issue_numbers,
                skipped_dedupe_keys,
                downgraded_issue_numbers,
                fault_code: None,
                summary,
            })
        })
    }

    fn fetch_retro_context<'a>(
        &'a self,
        input: FetchRetroContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchRetroContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let projects = self.load_projects_config()?;
            let Some(project) = projects
                .projects
                .iter()
                .find(|p| p.project_id == input.project_id)
            else {
                return Ok(FetchRetroContextOutput {
                    skip_reason: Some(format!(
                        "project '{}' is not enrolled in projects.toml",
                        input.project_id
                    )),
                    watermark_advanced_on_noop: false,
                    base_branch: "main".into(),
                    base_sha: String::new(),
                    branch_prefix: "tsf/".into(),
                    pool: input.pool.unwrap_or(RunnerPool::LinuxHeavy),
                    timeout_minutes: 30,
                    max_project_workitems: 2,
                    merged_delivery_prs: 0,
                    retro_watermark_pr_count: 0,
                    recurring_classes: Vec::new(),
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            };

            if !project.enabled {
                return Ok(FetchRetroContextOutput {
                    skip_reason: Some(format!(
                        "project '{}' is paused (enabled = false)",
                        project.project_id
                    )),
                    watermark_advanced_on_noop: false,
                    base_branch: "main".into(),
                    base_sha: String::new(),
                    branch_prefix: "tsf/".into(),
                    pool: input.pool.unwrap_or(RunnerPool::LinuxHeavy),
                    timeout_minutes: project.max_timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    merged_delivery_prs: 0,
                    retro_watermark_pr_count: 0,
                    recurring_classes: Vec::new(),
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            if input.is_scheduled_tick && !project.schedules_enabled && !input.manual_trigger {
                return Ok(FetchRetroContextOutput {
                    skip_reason: Some(format!(
                        "project '{}' schedules_enabled = false",
                        project.project_id
                    )),
                    watermark_advanced_on_noop: false,
                    base_branch: "main".into(),
                    base_sha: String::new(),
                    branch_prefix: "tsf/".into(),
                    pool: input.pool.unwrap_or(RunnerPool::LinuxHeavy),
                    timeout_minutes: project.max_timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    merged_delivery_prs: 0,
                    retro_watermark_pr_count: 0,
                    recurring_classes: Vec::new(),
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            let (_mirror_path, base_sha, repo_cfg) = self
                .sync_and_read_repo_metadata(&input.owner, &input.repo)
                .await?;
            let base_branch = repo_cfg
                .as_ref()
                .map(|c| c.git.base_branch.clone())
                .unwrap_or_else(|| "main".into());
            let branch_prefix = repo_cfg
                .as_ref()
                .map(|c| c.git.branch_prefix.clone())
                .unwrap_or_default();
            let norm_prefix = retro_branch_prefix(&branch_prefix);

            let open_retro_prs = self
                .cfg
                .github
                .list_open_prs_matching_branch_prefix(&input.owner, &input.repo, &norm_prefix)
                .await
                .unwrap_or_default();
            if !should_trigger_scheduled_retro(!open_retro_prs.is_empty()) {
                return Ok(FetchRetroContextOutput {
                    skip_reason: Some(format!(
                        "single-open-tsf/retro-*-PR guard: PR #{} (`{}`) is already open",
                        open_retro_prs[0].number, open_retro_prs[0].head_ref
                    )),
                    watermark_advanced_on_noop: false,
                    base_branch,
                    base_sha,
                    branch_prefix,
                    pool: input.pool.unwrap_or(RunnerPool::LinuxHeavy),
                    timeout_minutes: project.max_timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    merged_delivery_prs: 0,
                    retro_watermark_pr_count: 0,
                    recurring_classes: Vec::new(),
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            let (daily_runs, merged_delivery_prs, retro_watermark_pr_count, raw_candidates) = {
                let guard = self.cfg.ledger.lock().map_err(|_| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        "poisoned RunsLedger mutex",
                    )))
                })?;
                let daily = guard
                    .count_scheduled_runs_since(
                        &input.project_id,
                        input.now_ms.saturating_sub(DAY_MS),
                    )
                    .unwrap_or(0);
                let rollup = guard.get_project_rollup(&input.project_id).ok().flatten();
                let merged = rollup.as_ref().map(|r| r.merged_delivery_prs).unwrap_or(0);
                let watermark = rollup
                    .as_ref()
                    .map(|r| r.retro_watermark_pr_count)
                    .unwrap_or(0);
                let cands = guard
                    .list_retro_finding_candidates(&input.project_id, None, 250)
                    .unwrap_or_default();
                (daily, merged, watermark, cands)
            };

            if input.is_scheduled_tick && daily_runs >= project.max_scheduled_runs_per_day {
                return Ok(FetchRetroContextOutput {
                    skip_reason: Some(format!(
                        "max_scheduled_runs_per_day={} reached ({daily_runs} scheduled Run(s) in trailing 24h)",
                        project.max_scheduled_runs_per_day
                    )),
                    watermark_advanced_on_noop: false,
                    base_branch,
                    base_sha,
                    branch_prefix,
                    pool: input.pool.unwrap_or(RunnerPool::LinuxHeavy),
                    timeout_minutes: project.max_timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    merged_delivery_prs,
                    retro_watermark_pr_count,
                    recurring_classes: Vec::new(),
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            if !input.is_scheduled_tick
                && !input.manual_trigger
                && !should_trigger_watermark_retro(
                    merged_delivery_prs,
                    retro_watermark_pr_count,
                    false,
                )
            {
                return Ok(FetchRetroContextOutput {
                    skip_reason: Some(format!(
                        "watermark delta {} - {} < 10",
                        merged_delivery_prs, retro_watermark_pr_count
                    )),
                    watermark_advanced_on_noop: false,
                    base_branch,
                    base_sha,
                    branch_prefix,
                    pool: input.pool.unwrap_or(RunnerPool::LinuxHeavy),
                    timeout_minutes: project.max_timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    merged_delivery_prs,
                    retro_watermark_pr_count,
                    recurring_classes: Vec::new(),
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            let recurring_classes = cluster_recurring_retro_findings(&raw_candidates);
            if recurring_classes.is_empty() {
                if let Ok(guard) = self.cfg.ledger.lock() {
                    let _ = guard
                        .advance_retro_watermark(&input.project_id, Some(merged_delivery_prs));
                }
                return Ok(FetchRetroContextOutput {
                    skip_reason: Some(
                        "no recurring defect or flake classes with >= 2 occurrences".into(),
                    ),
                    watermark_advanced_on_noop: true,
                    base_branch,
                    base_sha,
                    branch_prefix,
                    pool: input.pool.unwrap_or(RunnerPool::LinuxHeavy),
                    timeout_minutes: project.max_timeout_minutes,
                    max_project_workitems: project.max_concurrent_workitems,
                    merged_delivery_prs,
                    retro_watermark_pr_count: merged_delivery_prs,
                    recurring_classes: Vec::new(),
                    system_prompt: String::new(),
                    prompt_packet_md: String::new(),
                });
            }

            let pool = input
                .pool
                .or_else(|| {
                    repo_cfg
                        .as_ref()
                        .and_then(|c| c.runner.task_pools.get("retro").copied())
                })
                .or_else(|| {
                    repo_cfg.as_ref().map(|c| match c.runner.pool {
                        RunnerPool::MacosXcode => RunnerPool::MacosXcode,
                        _ => RunnerPool::LinuxHeavy,
                    })
                })
                .unwrap_or(RunnerPool::LinuxHeavy);
            let timeout_minutes = repo_cfg
                .as_ref()
                .map(|c| c.runner.timeout_minutes.min(project.max_timeout_minutes))
                .unwrap_or(project.max_timeout_minutes);

            let custom_prompt_md = input.prompt_file.as_ref().and_then(|pf| {
                BareMirrorStore::in_state_dir(&self.cfg.state_dir)
                    .read_blob(&input.owner, &input.repo, &base_sha, pf)
                    .ok()
                    .flatten()
                    .and_then(|b| String::from_utf8(b).ok())
            });
            let blackboard = self.load_evidence_blackboard(&input.project_id, input.now_ms);
            let prompt_packet_md = build_retro_prompt_packet(&RetroPromptInput {
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                trigger_label: input.trigger_label.clone(),
                merged_delivery_prs,
                retro_watermark_pr_count,
                recurring_classes: recurring_classes.clone(),
                custom_prompt_md,
                blackboard,
            });
            let system_prompt = format!(
                "You are executing `Retro` (`heavy` tier, `{}`) for `{}/{}` at `{base_sha}`. \
                 Retire recurring `>= 2`-occurrence defect or flake classes into permanent \
                 deterministic executable `.tsf.toml` `[[checks]]`, lint scripts, or tests, \
                 sweep `base_branch` with the new check to remediate or file latent occurrences, \
                 commit cleanly, and call `submit_proposal(CodeChange)`.",
                input.trigger_label, input.owner, input.repo
            );

            Ok(FetchRetroContextOutput {
                skip_reason: None,
                watermark_advanced_on_noop: false,
                base_branch,
                base_sha,
                branch_prefix,
                pool,
                timeout_minutes,
                max_project_workitems: project.max_concurrent_workitems,
                merged_delivery_prs,
                retro_watermark_pr_count,
                recurring_classes,
                system_prompt,
                prompt_packet_md,
            })
        })
    }

    fn publish_retro_effects<'a>(
        &'a self,
        input: PublishRetroEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishRetroEffectsOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let agent_out = &input.agent_outcome;
            if !agent_out.succeeded {
                let fault = agent_out
                    .fault_code
                    .unwrap_or(FaultCode::SchemaProposalInvalid);
                let summary = agent_out
                    .error_detail
                    .clone()
                    .unwrap_or_else(|| "Retro Run failed".into());
                self.record_scheduled_agent_run(
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    "retro",
                    "heavy",
                    input.pool,
                    &input.base_sha,
                    None,
                    agent_out,
                    Some(fault),
                    &summary,
                    input.now_ms,
                )?;
                return Ok(PublishRetroEffectsOutput {
                    run_id: input.run_id,
                    outcome: "failed".into(),
                    pr_number: None,
                    pr_url: None,
                    branch_name: None,
                    head_sha: None,
                    force_human_merge: true,
                    watermark_updated_to: 0,
                    filed_latent_issue_numbers: Vec::new(),
                    base_branch_sweep_passed: false,
                    fault_code: Some(fault),
                    summary,
                });
            }

            // Handle explicit `Noop` proposals cleanly.
            match &agent_out.proposal {
                Some(RunProposal::ScoutReport(ScoutReportProposal {
                    status: ScoutStatus::Noop,
                    reason,
                    ..
                }))
                | Some(RunProposal::ClimbOutcome(ClimbOutcomeProposal {
                    status: ClimbStatus::Noop,
                    reason,
                    ..
                })) => {
                    let watermark = {
                        let guard = self.cfg.ledger.lock().map_err(|_| {
                            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                                "poisoned RunsLedger mutex",
                            )))
                        })?;
                        guard
                            .advance_retro_watermark(
                                &input.project_id,
                                Some(input.merged_delivery_prs),
                            )
                            .map(|r| r.retro_watermark_pr_count)
                            .unwrap_or(input.merged_delivery_prs)
                    };
                    let summary = format!(
                        "Retro NoOp: {}",
                        reason.clone().unwrap_or_else(|| "nothing cleared bar".into())
                    );
                    self.record_scheduled_agent_run(
                        &input.workitem_id,
                        &input.project_id,
                        &input.owner,
                        &input.repo,
                        "retro",
                        "heavy",
                        input.pool,
                        &input.base_sha,
                        None,
                        agent_out,
                        None,
                        &summary,
                        input.now_ms,
                    )?;
                    return Ok(PublishRetroEffectsOutput {
                        run_id: input.run_id,
                        outcome: "noop".into(),
                        pr_number: None,
                        pr_url: None,
                        branch_name: None,
                        head_sha: None,
                        force_human_merge: false,
                        watermark_updated_to: watermark,
                        filed_latent_issue_numbers: Vec::new(),
                        base_branch_sweep_passed: true,
                        fault_code: None,
                        summary,
                    });
                }
                _ => {}
            }

            let Some(RunProposal::CodeChange(proposal)) = agent_out.proposal.clone() else {
                let summary = "Retro exited with unsupported RunProposal variant".to_string();
                self.record_scheduled_agent_run(
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    "retro",
                    "heavy",
                    input.pool,
                    &input.base_sha,
                    None,
                    agent_out,
                    Some(FaultCode::SchemaProposalInvalid),
                    &summary,
                    input.now_ms,
                )?;
                return Ok(PublishRetroEffectsOutput {
                    run_id: input.run_id,
                    outcome: "failed".into(),
                    pr_number: None,
                    pr_url: None,
                    branch_name: None,
                    head_sha: None,
                    force_human_merge: true,
                    watermark_updated_to: 0,
                    filed_latent_issue_numbers: Vec::new(),
                    base_branch_sweep_passed: false,
                    fault_code: Some(FaultCode::SchemaProposalInvalid),
                    summary,
                });
            };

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
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("invalid mirror path: {e}"),
                    )))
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

            if let Err(path_errs) =
                validate_changed_paths(&inspection.cumulative_changed_paths, &[])
            {
                let summary = path_errs.join("; ");
                self.record_scheduled_agent_run(
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    "retro",
                    "heavy",
                    input.pool,
                    &input.base_sha,
                    None,
                    agent_out,
                    Some(FaultCode::ForbiddenPath),
                    &summary,
                    input.now_ms,
                )?;
                return Ok(PublishRetroEffectsOutput {
                    run_id: input.run_id,
                    outcome: "failed".into(),
                    pr_number: None,
                    pr_url: None,
                    branch_name: None,
                    head_sha: None,
                    force_human_merge: true,
                    watermark_updated_to: 0,
                    filed_latent_issue_numbers: Vec::new(),
                    base_branch_sweep_passed: false,
                    fault_code: Some(FaultCode::ForbiddenPath),
                    summary,
                });
            }

            let base_cfg = mirrors
                .read_blob(&input.owner, &input.repo, &input.base_sha, ".tsf.toml")
                .ok()
                .flatten()
                .and_then(|b| String::from_utf8(b).ok())
                .and_then(|s| RepoConfig::from_toml_str(&s).ok());
            let head_cfg = match &inspection.head_tsf_toml {
                Some(raw) => Some(RepoConfig::from_toml_str(raw).map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("Retro introduced invalid .tsf.toml: {e}"),
                    )))
                })?),
                None => base_cfg.clone(),
            };

            let newly_added_check_cmds = match validate_retro_diff_retires_into_executable_check(
                &inspection.cumulative_changed_paths,
                base_cfg.as_ref(),
                head_cfg.as_ref(),
            ) {
                Ok(cmds) => cmds,
                Err(reason) => {
                    self.record_scheduled_agent_run(
                        &input.workitem_id,
                        &input.project_id,
                        &input.owner,
                        &input.repo,
                        "retro",
                        "heavy",
                        input.pool,
                        &input.base_sha,
                        None,
                        agent_out,
                        Some(FaultCode::SchemaProposalInvalid),
                        &reason,
                        input.now_ms,
                    )?;
                    return Ok(PublishRetroEffectsOutput {
                        run_id: input.run_id,
                        outcome: "failed".into(),
                        pr_number: None,
                        pr_url: None,
                        branch_name: None,
                        head_sha: None,
                        force_human_merge: true,
                        watermark_updated_to: 0,
                        filed_latent_issue_numbers: Vec::new(),
                        base_branch_sweep_passed: false,
                        fault_code: Some(FaultCode::SchemaProposalInvalid),
                        summary: reason,
                    });
                }
            };

            // Parse any structured `<!-- tsf-retro-latent-ticket ... -->` follow-up tickets.
            let combined_prose = format!("{}\n\n{}", proposal.summary_md, proposal.evidence_md);
            let latent_tickets = extract_retro_latent_tickets(&combined_prose).map_err(|e| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "invalid latent ticket marker in Retro proposal: {e}"
                ))))
            })?;

            // Sweep `base_branch` + candidate tree with newly authored check(s) inside a disposable Runner (ADR-0013).
            let head_caches = head_cfg
                .as_ref()
                .map(|c| c.runner.caches.as_slice())
                .unwrap_or(&[]);
            let sweep = self
                .sweep_runner()
                .sweep_retro_candidate(RetroBaseSweepRequest {
                    state_dir: &self.cfg.state_dir,
                    owner: &input.owner,
                    repo: &input.repo,
                    pool: input.pool,
                    caches: head_caches,
                    mirror_path: &mirror_path,
                    bundle_path: &bundle_path,
                    base_sha: &input.base_sha,
                    run_id: input.run_id,
                    workitem_id: &input.workitem_id,
                    newly_added_check_cmds: &newly_added_check_cmds,
                })
                .await
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("Retro base_branch sweep error: {e}"),
                    )))
                })?;

            // File any latent-occurrence follow-up tickets strictly as `tsf:intake`.
            let open_issues = self
                .load_open_similarity_issues(&input.owner, &input.repo)
                .await;
            let mut filed_latent_issue_numbers = Vec::new();
            for lt in &latent_tickets {
                if let FiledTicketAction::Created { issue_number, .. } = self
                    .file_deduped_ticket(
                        &input.project_id,
                        RETRO_DEDUPE_SOURCE_KIND,
                        &input.owner,
                        &input.repo,
                        &input.trigger_label,
                        lt,
                        ScheduledTicketPolicy::Intake,
                        Some(ScheduledTicketPolicy::Intake),
                        &open_issues,
                        input.now_ms,
                    )
                    .await?
                {
                    filed_latent_issue_numbers.push(issue_number);
                }
            }

            if !sweep.passed {
                let detail = format!(
                    "Retro base_branch sweep failed on newly authored check {:?}: {}",
                    sweep.failing_cmd, sweep.output_excerpt
                );
                self.record_scheduled_agent_run(
                    &input.workitem_id,
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    "retro",
                    "heavy",
                    input.pool,
                    &input.base_sha,
                    None,
                    agent_out,
                    Some(FaultCode::CheckFailed),
                    &detail,
                    input.now_ms,
                )?;
                return Ok(PublishRetroEffectsOutput {
                    run_id: input.run_id,
                    outcome: "failed".into(),
                    pr_number: None,
                    pr_url: None,
                    branch_name: None,
                    head_sha: None,
                    force_human_merge: true,
                    watermark_updated_to: 0,
                    filed_latent_issue_numbers,
                    base_branch_sweep_passed: false,
                    fault_code: Some(FaultCode::CheckFailed),
                    summary: detail,
                });
            }

            // Sign commit in memory as `mikeacjones` and push `tsf/retro-<ulid8>`.
            let pem_bytes = self
                .cfg
                .secret_store
                .read_secret(&self.cfg.signing_key_account)
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("failed to read SSH signing key from SecretStore: {e}"),
                    )))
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

            let branch_name = retro_branch_name(&input.branch_prefix, input.run_id);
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
                        github_error_to_activity_error("Retro mint_contents_write_token", e)
                    })?;
                GitAuth::HttpsBearerToken(tok)
            };

            let push_res = publish_bundle_signed_and_guarded(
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
                    immutable_globs: Vec::new(),
                },
                &signer,
            )
            .map_err(|err| match err {
                GitPublishError::ForbiddenPath(p) => ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(format!(
                        "Retro ForbiddenPath: {}",
                        p.join("; ")
                    )),
                )),
                other => ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    format!("Retro bundle publish failed: {other}"),
                ))),
            })?;

            let pr_body = format!(
                "{RETRO_FORCE_HUMAN_MERGE_MARKER}\n\n\
                 ## Summary\n\n{}\n\n\
                 ## Evidence (`base_branch` Sweep)\n\n{}\n\n\
                 ## Merge Danger\n\n{}\n\n\
                 > **Mandatory Human Merge Gate**: `force_human_merge = true` (Spec §2.1 #11).\n",
                proposal.summary_md.trim(),
                proposal.evidence_md.trim(),
                proposal.merge_danger_md.trim(),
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
                            title: proposal.pr_title.trim().to_string(),
                            head: branch_name.clone(),
                            base: input.base_branch.clone(),
                            body: pr_body,
                            draft: true,
                        },
                    )
                    .await
                    .map_err(|e| {
                        github_error_to_activity_error("Retro create_draft_pull_request", e)
                    })?,
            };

            let watermark_updated_to = {
                let guard = self.cfg.ledger.lock().map_err(|_| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        "poisoned RunsLedger mutex",
                    )))
                })?;
                guard
                    .advance_retro_watermark(&input.project_id, Some(input.merged_delivery_prs))
                    .map(|r| r.retro_watermark_pr_count)
                    .unwrap_or(input.merged_delivery_prs)
            };

            let summary = format!(
                "Opened Retro PR #{} on `{}` (`force_human_merge = true`, watermark={}, latent_tickets={})",
                pr_info.number,
                branch_name,
                watermark_updated_to,
                filed_latent_issue_numbers.len()
            );
            self.record_scheduled_agent_run(
                &input.workitem_id,
                &input.project_id,
                &input.owner,
                &input.repo,
                "retro",
                "heavy",
                input.pool,
                &input.base_sha,
                Some(&push_res.head_sha),
                agent_out,
                None,
                &summary,
                input.now_ms,
            )?;

            let _ = FailureBucket::TaskFailure;
            Ok(PublishRetroEffectsOutput {
                run_id: input.run_id,
                outcome: "pr_opened".into(),
                pr_number: Some(pr_info.number),
                pr_url: pr_info.html_url,
                branch_name: Some(branch_name),
                head_sha: Some(push_res.head_sha),
                force_human_merge: true,
                watermark_updated_to,
                filed_latent_issue_numbers,
                base_branch_sweep_passed: true,
                fault_code: None,
                summary,
            })
        })
    }
}
