//! Live `FetchDecomposeContext`, retryable `PublishDecomposeEffects`, and `/tsf approve-plan`
//! `ApproveDecomposePlan` executors on the `orchestrator` Task Queue (`#49`, Spec §2.1 #9,
//! §2.2 #4, §2.3, ADR-0012, ADR-0013).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::git_mirror::BareMirrorStore;
use tsf_adapters::github::{GitHubError, HumanSurface, OpsFaultReport};
use tsf_adapters::github_subissues::SubIssueSummary;
use tsf_adapters::host_checks::{
    CheckStatus, DEFAULT_GH_BIN, DEFAULT_SOFTNET_PATH, DEFAULT_SSD_FLOOR_GIB, HostCheckResult,
    check_agy_credentials, check_codex_credentials, check_codex_quota_live, check_free_ssd_floor,
    check_gh_auth_status, check_keychain_read, check_softnet_suid, check_temporal_sqlite_wal,
};
use tsf_adapters::keychain::{FactoryKeychain, SecretStore};
use tsf_adapters::ledger::{EventInsert, RunFtsEntry, RunRecord, RunsLedger};
use tsf_adapters::time::{current_unix_ms, current_utc_rfc3339};
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::contract::compute_contract_sha256;
use tsf_policy::decompose::{
    DecomposeExistingSubIssue, DecomposePromptPacketInput, DecomposeSubIssuePromotionCandidate,
    PromotedFrontierChild, ReconciledDecomposeNodeSummary, build_decompose_prompt_packet,
    initial_decompose_child_label_with_plan_auth, parse_decompose_marker,
    plan_auth_promotes_immediately, plan_frontier_promotion_for_authorization,
    render_decompose_pinned_summary_with_plan_auth, render_decomposed_child_issue_body,
    topological_order_children,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::feature::VerificationRequirement;
use tsf_policy::implement::{
    MAX_DISCOVERIES_COUNT, PromptCommentInput, PromptDiscoveryInput, compute_issue_body_sha256,
    is_bot_status_comment,
};
use tsf_policy::webhook::{extract_factory_issue_number, workitem_issue_workflow_id};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::WorkflowTimingConfig;
use tsf_workflows::activities::{
    ApproveDecomposePlanInput, ApproveDecomposePlanOutput, BrokerContextItemDto,
    BrokerContextSnapshot, DecomposeEffectKind, FetchDecomposeContextInput,
    FetchDecomposeContextOutput, PublishDecomposeEffectsInput, PublishDecomposeEffectsOutput,
    ReconcileFeatureFrontierInput, ReconcileFeatureFrontierOutput, VerifyHumanBlockerInput,
    VerifyHumanBlockerOutput,
};
use tsf_workflows::workitem::{WorkItemSignal, WorkItemWorkflowInput};

use crate::webhook::WebhookTriggerClient;
use crate::{OpsAlertSink, github_error_to_activity_error};

/// Default inter-mutation pacing delay (`1_000ms` = `1s`) recommended by GitHub's secondary
/// rate-limit guidelines between consecutive content-creating REST mutations (`#49` AC 2).
pub const DEFAULT_GITHUB_MUTATION_PACING: Duration = Duration::from_millis(1_000);

/// Injectable pacing seam between consecutive GitHub write mutations (`#49` AC 2).
pub trait MutationPacer: Send + Sync {
    fn pace<'a>(&'a self, delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// Production `tokio::time::sleep` mutation pacer.
pub struct TokioSleepMutationPacer;

impl MutationPacer for TokioSleepMutationPacer {
    fn pace<'a>(&'a self, delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        })
    }
}

/// Injectable execution seam for `Decompose` and `/tsf approve-plan` activities on `orchestrator`.
pub trait DecomposeExecutor: Send + Sync {
    fn fetch_decompose_context<'a>(
        &'a self,
        input: FetchDecomposeContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchDecomposeContextOutput, ActivityError>> + Send + 'a>>;

    fn publish_decompose_effects<'a>(
        &'a self,
        input: PublishDecomposeEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishDecomposeEffectsOutput, ActivityError>> + Send + 'a>,
    >;

    fn approve_decompose_plan<'a>(
        &'a self,
        input: ApproveDecomposePlanInput,
    ) -> Pin<Box<dyn Future<Output = Result<ApproveDecomposePlanOutput, ActivityError>> + Send + 'a>>;

    fn reconcile_feature_frontier<'a>(
        &'a self,
        input: ReconcileFeatureFrontierInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ReconcileFeatureFrontierOutput, ActivityError>> + Send + 'a,
        >,
    >;

    fn verify_human_blocker<'a>(
        &'a self,
        input: VerifyHumanBlockerInput,
    ) -> Pin<Box<dyn Future<Output = Result<VerifyHumanBlockerOutput, ActivityError>> + Send + 'a>>;
}

/// Injectable execution seam for `OrchestratorActivities::verify_human_blocker` (Spec §8.5, ADR-0019).
pub trait HumanBlockerVerifier: Send + Sync {
    fn verify_human_blocker<'a>(
        &'a self,
        input: VerifyHumanBlockerInput,
    ) -> Pin<Box<dyn Future<Output = Result<VerifyHumanBlockerOutput, ActivityError>> + Send + 'a>>;
}

/// Authoritative GitHub pull request merge metadata checked by `reconcile_feature_frontier`
/// (Spec §8.3, Finding #12: closed-but-unmerged PRs and missing `merge_commit_sha` MUST fail closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PullRequestMergeStatus {
    pub pr_number: u64,
    pub state: String,
    pub merged: bool,
    pub merged_at: Option<String>,
    pub merge_commit_sha: Option<String>,
    pub base_ref: String,
    pub head_ref: String,
    pub body: String,
}

/// Injectable seam for querying authoritative PR merge metadata (`merged`, `merged_at`,
/// `merge_commit_sha`, `base_ref`, `head_ref`, `body`) from GitHub.
pub trait PullRequestMergeProbe: Send + Sync {
    fn fetch_pr_merge_status<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestMergeStatus, ActivityError>> + Send + 'a>>;
}

/// Injectable seam for host `tsf doctor` check evaluation inside `verify_human_blocker`.
pub trait DoctorCheckProbe: Send + Sync {
    fn run_doctor_check<'a>(
        &'a self,
        check_name: &'a str,
    ) -> Pin<Box<dyn Future<Output = HostCheckResult> + Send + 'a>>;
}

/// Injectable seam for allowlisted host command probes inside `verify_human_blocker`.
pub trait CommandProbeRunner: Send + Sync {
    fn run_command_probe<'a>(
        &'a self,
        probe_id: &'a str,
        description: &'a str,
    ) -> Pin<Box<dyn Future<Output = HostCheckResult> + Send + 'a>>;
}

/// Production [`PullRequestMergeProbe`] calling `gh api repos/{owner}/{repo}/pulls/{pr_number}`.
pub struct GhApiPullRequestMergeProbe {
    gh_bin: PathBuf,
}

impl Default for GhApiPullRequestMergeProbe {
    fn default() -> Self {
        let gh_bin = if Path::new(DEFAULT_GH_BIN).exists() {
            PathBuf::from(DEFAULT_GH_BIN)
        } else {
            PathBuf::from("gh")
        };
        Self { gh_bin }
    }
}

impl PullRequestMergeProbe for GhApiPullRequestMergeProbe {
    fn fetch_pr_merge_status<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestMergeStatus, ActivityError>> + Send + 'a>>
    {
        let gh_bin = self.gh_bin.clone();
        let owner = owner.to_string();
        let repo = repo.to_string();
        Box::pin(async move {
            let output = tokio::task::spawn_blocking(move || {
                Command::new(&gh_bin)
                    .args([
                        "api",
                        "-H",
                        "Accept: application/vnd.github+json",
                        "-H",
                        "X-GitHub-Api-Version: 2022-11-28",
                        &format!("repos/{owner}/{repo}/pulls/{pr_number}"),
                    ])
                    .output()
            })
            .await
            .map_err(|err| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!("gh api join error: {err}"))
                        .type_name(FaultCode::NetworkBlip.as_str().to_string())
                        .build(),
                ))
            })?
            .map_err(|err| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!(
                        "failed to execute gh api for PR #{pr_number}: {err}"
                    ))
                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                    .build(),
                ))
            })?;

            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!(
                        "gh api PR #{pr_number} lookup failed (exit {:?}): {stderr}",
                        output.status.code()
                    ))
                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                    .build(),
                )));
            }

            let val: serde_json::Value =
                serde_json::from_slice(&output.stdout).map_err(|err| {
                    ActivityError::Application(Box::new(
                        ApplicationFailure::builder(format!(
                            "invalid JSON from gh api PR #{pr_number}: {err}"
                        ))
                        .type_name(FaultCode::NetworkBlip.as_str().to_string())
                        .build(),
                    ))
                })?;

            Ok(PullRequestMergeStatus {
                pr_number: val
                    .get("number")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(pr_number),
                state: val
                    .get("state")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                merged: val
                    .get("merged")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false),
                merged_at: val
                    .get("merged_at")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                merge_commit_sha: val
                    .get("merge_commit_sha")
                    .and_then(serde_json::Value::as_str)
                    .map(ToOwned::to_owned),
                base_ref: val
                    .get("base")
                    .and_then(|b| b.get("ref"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                head_ref: val
                    .get("head")
                    .and_then(|h| h.get("ref"))
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                body: val
                    .get("body")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            })
        })
    }
}

/// Configuration for [`LiveDecomposeExecutor`].
pub struct LiveDecomposeConfig {
    pub state_dir: PathBuf,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub github: Arc<dyn HumanSurface>,
    pub trigger_client: Option<Arc<dyn WebhookTriggerClient>>,
    pub ops_sink: Option<Arc<dyn OpsAlertSink>>,
}

/// Production `Decompose`, `/tsf approve-plan`, `ReconcileFeatureFrontier`, and
/// `VerifyHumanBlocker` executor implementing `<!-- tsf-decompose -->` marker reconciliation,
/// native GitHub Sub-issues (`issue.id`), native `blocked_by` edges (`issue.id`), secondary
/// rate-limit pacing, strict default-branch PR merge verification, fail-closed human blocker
/// verification, and unblocked frontier kickoff.
pub struct LiveDecomposeExecutor {
    cfg: LiveDecomposeConfig,
    mutation_pacing: Duration,
    pacer: Arc<dyn MutationPacer>,
    secret_store: Option<Arc<dyn SecretStore>>,
    doctor_check_probe: Option<Arc<dyn DoctorCheckProbe>>,
    command_probe_runner: Option<Arc<dyn CommandProbeRunner>>,
    pr_merge_probe: Option<Arc<dyn PullRequestMergeProbe>>,
}

impl LiveDecomposeExecutor {
    pub fn new(cfg: LiveDecomposeConfig) -> Self {
        Self {
            cfg,
            mutation_pacing: DEFAULT_GITHUB_MUTATION_PACING,
            pacer: Arc::new(TokioSleepMutationPacer),
            secret_store: None,
            doctor_check_probe: None,
            command_probe_runner: None,
            pr_merge_probe: None,
        }
    }

    pub fn with_mutation_pacing(mut self, delay: Duration, pacer: Arc<dyn MutationPacer>) -> Self {
        self.mutation_pacing = delay;
        self.pacer = pacer;
        self
    }

    pub fn with_secret_store(mut self, secret_store: Arc<dyn SecretStore>) -> Self {
        self.secret_store = Some(secret_store);
        self
    }

    pub fn with_doctor_check_probe(mut self, probe: Arc<dyn DoctorCheckProbe>) -> Self {
        self.doctor_check_probe = Some(probe);
        self
    }

    pub fn with_command_probe_runner(mut self, runner: Arc<dyn CommandProbeRunner>) -> Self {
        self.command_probe_runner = Some(runner);
        self
    }

    pub fn with_pr_merge_probe(mut self, probe: Arc<dyn PullRequestMergeProbe>) -> Self {
        self.pr_merge_probe = Some(probe);
        self
    }

    async fn fetch_pr_merge_status(
        &self,
        owner: &str,
        repo: &str,
        pr_number: u64,
    ) -> Result<PullRequestMergeStatus, ActivityError> {
        if let Some(probe) = &self.pr_merge_probe {
            return probe.fetch_pr_merge_status(owner, repo, pr_number).await;
        }
        GhApiPullRequestMergeProbe::default()
            .fetch_pr_merge_status(owner, repo, pr_number)
            .await
    }

    async fn run_host_doctor_check(&self, check_name: &str) -> HostCheckResult {
        if let Some(probe) = &self.doctor_check_probe {
            return probe.run_doctor_check(check_name).await;
        }
        let normalized = check_name.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "softnet_suid" => check_softnet_suid(Path::new(DEFAULT_SOFTNET_PATH)),
            "free_ssd_floor" => check_free_ssd_floor(&self.cfg.state_dir, DEFAULT_SSD_FLOOR_GIB),
            "gh_auth_status" => check_gh_auth_status(Path::new(DEFAULT_GH_BIN)),
            "agy_credentials" | "cli_auth:agy" => check_agy_credentials(&self.cfg.state_dir),
            "codex_credentials" | "cli_auth:codex" => check_codex_credentials(&self.cfg.state_dir),
            "codex_quota_live" => check_codex_quota_live(&self.cfg.state_dir).await,
            "temporal_db_wal" => {
                check_temporal_sqlite_wal(&self.cfg.state_dir.join("temporal.db"))
            }
            "keychain_read" => check_keychain_read(
                &FactoryKeychain::in_dir(&self.cfg.state_dir),
                "tsf-webhook-secret",
            ),
            _ => HostCheckResult {
                name: check_name.to_string(),
                status: CheckStatus::Fail,
                detail: format!("unknown or unsupported doctor check '{check_name}'"),
            },
        }
    }

    async fn run_host_command_probe(&self, probe_id: &str, description: &str) -> HostCheckResult {
        if let Some(runner) = &self.command_probe_runner {
            return runner.run_command_probe(probe_id, description).await;
        }
        let normalized = probe_id.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "agy_auth" | "cli_auth:agy" => check_agy_credentials(&self.cfg.state_dir),
            "codex_auth" | "cli_auth:codex" => check_codex_credentials(&self.cfg.state_dir),
            "gh_auth" | "cli_auth:gh" => check_gh_auth_status(Path::new(DEFAULT_GH_BIN)),
            "softnet_suid" => check_softnet_suid(Path::new(DEFAULT_SOFTNET_PATH)),
            "free_ssd_floor" => check_free_ssd_floor(&self.cfg.state_dir, DEFAULT_SSD_FLOOR_GIB),
            _ => HostCheckResult {
                name: probe_id.to_string(),
                status: CheckStatus::Fail,
                detail: format!(
                    "unregistered command probe_id '{probe_id}' ({description}); refusing arbitrary execution"
                ),
            },
        }
    }

    async fn verify_human_blocker_impl(
        &self,
        input: VerifyHumanBlockerInput,
    ) -> Result<VerifyHumanBlockerOutput, ActivityError> {
        let blocker_id = input.blocker.blocker_id.clone();
        if let Err(errs) = input.blocker.validate() {
            return Ok(VerifyHumanBlockerOutput {
                blocker_id,
                verified: false,
                detail: format!("invalid HumanOnlyBlocker: {}", errs.join("; ")),
            });
        }
        if let Err(err) = input.requirement.validate() {
            return Ok(VerifyHumanBlockerOutput {
                blocker_id,
                verified: false,
                detail: format!("invalid VerificationRequirement: {err}"),
            });
        }
        if input.blocker.verification != input.requirement {
            return Ok(VerifyHumanBlockerOutput {
                blocker_id,
                verified: false,
                detail: "VerificationRequirement mismatch between blocker and verification request"
                    .into(),
            });
        }

        match &input.requirement {
            VerificationRequirement::CredentialPresent { account } => {
                let acct = account.trim();
                let res = if let Some(store) = &self.secret_store {
                    store.read_secret(acct)
                } else {
                    FactoryKeychain::in_dir(&self.cfg.state_dir).read_secret(acct)
                };
                match res {
                    Ok(secret_bytes) if !secret_bytes.is_empty() => Ok(VerifyHumanBlockerOutput {
                        blocker_id,
                        verified: true,
                        detail: format!(
                            "Keychain secret account '{acct}' verified present ({} bytes)",
                            secret_bytes.len()
                        ),
                    }),
                    Ok(_) => Ok(VerifyHumanBlockerOutput {
                        blocker_id,
                        verified: false,
                        detail: format!("Keychain secret account '{acct}' is empty"),
                    }),
                    Err(err) => Ok(VerifyHumanBlockerOutput {
                        blocker_id,
                        verified: false,
                        detail: format!("Keychain secret account '{acct}' unavailable: {err}"),
                    }),
                }
            }
            VerificationRequirement::DoctorCheckPass { check_name } => {
                let check = self.run_host_doctor_check(check_name).await;
                let verified = check.status == CheckStatus::Pass;
                Ok(VerifyHumanBlockerOutput {
                    blocker_id,
                    verified,
                    detail: format!(
                        "doctor check '{}' {:?}: {}",
                        check.name, check.status, check.detail
                    ),
                })
            }
            VerificationRequirement::CommandProbe {
                description,
                probe_id,
            } => {
                let check = self.run_host_command_probe(probe_id, description).await;
                let verified = check.status == CheckStatus::Pass;
                Ok(VerifyHumanBlockerOutput {
                    blocker_id,
                    verified,
                    detail: format!(
                        "command probe '{}' ({description}) {:?}: {}",
                        probe_id, check.status, check.detail
                    ),
                })
            }
            VerificationRequirement::OperatorConfirmation { confirmation_key } => {
                let has_note = !input.resolution_note.trim().is_empty();
                let has_principal = input
                    .resolved_by_principal
                    .as_deref()
                    .is_some_and(|p| !p.trim().is_empty());
                if input.operator_confirmation_passed && has_note && has_principal {
                    Ok(VerifyHumanBlockerOutput {
                        blocker_id,
                        verified: true,
                        detail: format!(
                            "operator confirmation '{}' attested by '{}'",
                            confirmation_key,
                            input.resolved_by_principal.as_deref().unwrap_or("")
                        ),
                    })
                } else {
                    Ok(VerifyHumanBlockerOutput {
                        blocker_id,
                        verified: false,
                        detail: format!(
                            "operator confirmation '{confirmation_key}' rejected: requires operator_confirmation_passed=true, non-empty resolution_note (present={has_note}), and non-empty resolved_by_principal (present={has_principal})"
                        ),
                    })
                }
            }
        }
    }

    async fn pace_before_next_mutation(&self, did_first_mutation: &mut bool) {
        if *did_first_mutation {
            self.pacer.pace(self.mutation_pacing).await;
        } else {
            *did_first_mutation = true;
        }
    }

    fn record_decompose_run(
        &self,
        input: &PublishDecomposeEffectsInput,
        fault_code: Option<FaultCode>,
        summary: &str,
        emit_ops_fault_event: bool,
    ) -> Result<(), ActivityError> {
        let now_ms = if input.finished_at_ms > 0 {
            input.finished_at_ms
        } else {
            current_unix_ms()
        };
        let started_at_ms = if input.started_at_ms > 0 {
            input.started_at_ms
        } else {
            now_ms
        };
        let repo_slug = format!("{}/{}", input.owner, input.repo);
        let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
        let record = RunRecord {
            run_ulid: input.run_id.to_string(),
            workitem_id: input.workitem_id.clone(),
            project_id: input.project_id.clone(),
            repo: repo_slug,
            task: "decompose".into(),
            tier: "heavy".into(),
            runner_pool: input.pool.as_str().into(),
            harness: input.harness.map(|h| h.as_str().to_string()),
            model: input.model.clone(),
            effort: Some(
                if input.harness == Some(tsf_policy::harness::HarnessKind::Codex) {
                    "medium"
                } else {
                    "high"
                }
                .into(),
            ),
            epoch_id: i64::from(input.epoch_id),
            base_sha: None,
            head_sha: None,
            failure_bucket: fault_code.map(|f| f.bucket().as_str().to_string()),
            fault_code: fault_code.map(|f| f.as_str().to_string()),
            failure_sig_hash: None,
            duration_ms: Some(input.duration_ms as i64),
            turns: None,
            input_tokens: Some(input.usage.input_tokens as i64),
            output_tokens: Some(input.usage.output_tokens as i64),
            cache_read_tokens: Some(input.usage.cache_read_tokens as i64),
            thinking_tokens: Some(input.usage.thinking_tokens as i64),
            landed_at_ms: None,
            archive_pruned_stage: 0,
            started_at_ms,
            finished_at_ms: Some(now_ms),
        };
        let fts = RunFtsEntry {
            summary_text: summary.to_string(),
            findings_text: fault_code
                .map(|f| f.as_str().to_string())
                .unwrap_or_default(),
            check_excerpt: String::new(),
            tool_signatures: String::new(),
        };
        guard.upsert_run(&record, Some(&fts)).map_err(|e| {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "RunsLedger::upsert_run(decompose) failed: {e}"
            ))))
        })?;

        if emit_ops_fault_event && let Some(fc) = fault_code {
            let _ = guard.append_event(&EventInsert {
                project_id: input.project_id.clone(),
                channel_path: "ops/".into(),
                thread_id: input.workitem_id.clone(),
                workitem_id: Some(input.workitem_id.clone()),
                run_ulid: Some(input.run_id.to_string()),
                block_schema: "ops-fault@1".into(),
                actionable: true,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: serde_json::json!({
                    "fault_code": fc.as_str(),
                    "summary": summary,
                })
                .to_string(),
                created_at_ms: now_ms,
            });
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn kickoff_frontier_children(
        &self,
        delivery_prefix: &str,
        project_id: &str,
        owner: &str,
        repo: &str,
        autonomy_mode: AutonomyMode,
        default_pool: RunnerPool,
        max_project_workitems: u32,
        operator_login: &str,
        base_branch: &str,
        branch_prefix: &str,
        frontier: &[PromotedFrontierChild],
    ) -> Result<Vec<u64>, ActivityError> {
        let Some(trigger) = &self.cfg.trigger_client else {
            return Ok(frontier.iter().map(|c| c.issue_number).collect());
        };

        let mut started = Vec::with_capacity(frontier.len());
        for child in frontier {
            let child_wf_id = workitem_issue_workflow_id(owner, repo, child.issue_number);
            let child_input = WorkItemWorkflowInput {
                workitem_id: child_wf_id.clone(),
                project_id: project_id.to_string(),
                owner: owner.to_string(),
                repo: repo.to_string(),
                kind: WorkItemKind::Delivery,
                timing: WorkflowTimingConfig::default(),
                coordinator_workflow_id: None,
                enable_check_execution: true,
                enable_implement_execution: true,
                enable_rework_execution: true,
                autonomy_mode,
                default_pool,
                max_project_workitems,
                operator_login: operator_login.to_string(),
                base_branch: base_branch.to_string(),
                branch_prefix: branch_prefix.to_string(),
                continue_as_new_event_threshold: None,
                carried_state: None,
                inception: None,
                enable_explore_execution: true,
                explore_auto_ready: false,
            };
            let child_sig = WorkItemSignal {
                delivery_id: format!("{delivery_prefix}:child-{}", child.issue_number),
                event_type: "issues".into(),
                action: Some("labeled".into()),
                sender: Some("tsf-factory[bot]".into()),
                payload_summary: format!(
                    "decompose frontier kickoff for #{} ({})",
                    child.issue_number,
                    child.node_slug.as_deref().unwrap_or("child")
                ),
                issue_number: Some(child.issue_number),
                by_human: Some(false),
                label: Some("tsf:ready".into()),
                has_tsf_ready_label: Some(true),
                issue_body_sha256: Some(child.issue_body_sha256.clone()),
                ..Default::default()
            };
            trigger
                .signal_with_start_workitem(child_input, child_sig)
                .await
                .map_err(|msg| {
                    ActivityError::Application(Box::new(
                        ApplicationFailure::builder(format!(
                            "failed to dispatch frontier WorkItemWorkflow '{child_wf_id}': {msg}"
                        ))
                        .type_name(FaultCode::NetworkBlip.as_str().to_string())
                        .build(),
                    ))
                })?;
            started.push(child.issue_number);
        }

        Ok(started)
    }

    async fn collect_parent_sub_issues(
        &self,
        owner: &str,
        repo: &str,
        parent_issue_number: u64,
    ) -> Result<(Vec<SubIssueSummary>, BTreeSet<u64>), ActivityError> {
        let linked = self
            .cfg
            .github
            .list_sub_issues(owner, repo, parent_issue_number)
            .await
            .map_err(|err| github_error_to_activity_error("list_sub_issues", err))?;

        let linked_ids: BTreeSet<u64> = linked.iter().map(|i| i.id).collect();
        let mut combined_by_number: BTreeMap<u64, SubIssueSummary> =
            linked.into_iter().map(|i| (i.number, i)).collect();

        // Crash-recovery scan: also pick up any already-created repository issue carrying
        // `<!-- tsf-decompose: parent=<parent_issue_number> node=<slug> -->` that crashed
        // before `POST /sub_issues` ran on an earlier retry attempt!
        let all_repo_issues = self
            .cfg
            .github
            .list_repo_issues_detailed(owner, repo)
            .await
            .map_err(|err| github_error_to_activity_error("list_repo_issues_detailed", err))?;
        for iss in all_repo_issues {
            if combined_by_number.contains_key(&iss.number) {
                continue;
            }
            if let Some(marker) = parse_decompose_marker(&iss.body)
                && marker.parent_issue_number == parent_issue_number
            {
                combined_by_number.insert(iss.number, iss);
            }
        }

        Ok((combined_by_number.into_values().collect(), linked_ids))
    }
}

impl DecomposeExecutor for LiveDecomposeExecutor {
    fn fetch_decompose_context<'a>(
        &'a self,
        input: FetchDecomposeContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchDecomposeContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let issue = self
                .cfg
                .github
                .get_issue(&input.owner, &input.repo, input.parent_issue_number)
                .await
                .map_err(|err| github_error_to_activity_error("get_issue(decompose)", err))?;

            let gh_comments = self
                .cfg
                .github
                .list_issue_comments(&input.owner, &input.repo, input.parent_issue_number)
                .await
                .map_err(|err| {
                    github_error_to_activity_error("list_issue_comments(decompose)", err)
                })?;

            let (existing_subs, _) = self
                .collect_parent_sub_issues(&input.owner, &input.repo, input.parent_issue_number)
                .await?;

            let existing_sub_issues: Vec<DecomposeExistingSubIssue> = existing_subs
                .iter()
                .map(|sub| DecomposeExistingSubIssue {
                    issue_number: sub.number,
                    node_slug: parse_decompose_marker(&sub.body).map(|m| m.node_slug),
                    title: sub.title.clone(),
                    state: sub.state.clone(),
                })
                .collect();

            let now_ms = current_unix_ms();
            let discoveries: Vec<PromptDiscoveryInput> = {
                let guard = self.cfg.ledger.lock().expect("poisoned RunsLedger mutex");
                let rows = guard
                    .list_active_discoveries(&input.project_id, now_ms, MAX_DISCOVERIES_COUNT)
                    .map_err(|e| {
                        ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                            format!("list_active_discoveries failed: {e}"),
                        )))
                    })?;
                rows.into_iter()
                    .map(|r| PromptDiscoveryInput {
                        kind: r.kind,
                        repo: r.repo,
                        paths: serde_json::from_str(&r.paths_json).unwrap_or_default(),
                        symbol: r.symbol,
                        summary: r.summary,
                    })
                    .collect()
            };

            let base_sha = match self
                .cfg
                .github
                .get_branch_sha(&input.owner, &input.repo, &input.base_branch)
                .await
                .map_err(|err| github_error_to_activity_error("get_branch_sha(decompose)", err))?
            {
                Some(sha) => sha,
                None => {
                    let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
                    mirrors
                        .resolve_commit_sha(&input.owner, &input.repo, &input.base_branch)
                        .or_else(|_| mirrors.resolve_commit_sha(&input.owner, &input.repo, "HEAD"))
                        .map_err(|e| {
                            ActivityError::Application(Box::new(
                                ApplicationFailure::builder(format!(
                                    "unable to resolve base branch '{}' for {}/{}: {e}",
                                    input.base_branch, input.owner, input.repo
                                ))
                                .type_name(FaultCode::NetworkBlip.as_str().to_string())
                                .build(),
                            ))
                        })?
                }
            };

            let mirrors = BareMirrorStore::in_state_dir(&self.cfg.state_dir);
            let glossary_excerpt = mirrors
                .read_blob(&input.owner, &input.repo, &base_sha, "GLOSSARY.md")
                .ok()
                .flatten()
                .and_then(|bytes| String::from_utf8(bytes).ok());

            let broker_issue_comments: Vec<BrokerContextItemDto> = gh_comments
                .iter()
                .filter(|c| !c.is_bot && !is_bot_status_comment(&c.body))
                .map(|c| {
                    let trimmed = c.body.trim();
                    let excerpt = if trimmed.len() > 1024 {
                        format!("{}...", &trimmed[..trimmed.floor_char_boundary(1024)])
                    } else {
                        trimmed.to_string()
                    };
                    BrokerContextItemDto {
                        id: format!("comment-{}", c.id),
                        summary: format!("@{}: {excerpt}", c.author),
                        unresolved: false,
                    }
                })
                .collect();

            let existing_sub_issues_count = existing_sub_issues.len();
            let packet = build_decompose_prompt_packet(&DecomposePromptPacketInput {
                owner: input.owner,
                repo: input.repo,
                parent_issue_number: input.parent_issue_number,
                title: issue.title.clone(),
                body: issue.body,
                comments: gh_comments
                    .into_iter()
                    .map(|c| PromptCommentInput {
                        id: c.id,
                        author: c.author,
                        is_bot: c.is_bot,
                        body: c.body,
                    })
                    .collect(),
                discoveries,
                existing_sub_issues,
                glossary_excerpt,
                adr_summary: None,
            });

            Ok(FetchDecomposeContextOutput {
                parent_issue_number: input.parent_issue_number,
                parent_issue_title: issue.title,
                issue_body_sha256: packet.issue_body_sha256,
                base_branch: input.base_branch,
                base_sha,
                prompt_packet_md: packet.markdown,
                existing_sub_issues_count,
                included_discoveries: packet.included_discoveries,
                broker_context: BrokerContextSnapshot {
                    issue_comments: broker_issue_comments,
                    pr_threads: Vec::new(),
                    commits: Vec::new(),
                    pr_prose: Vec::new(),
                    check_logs: BTreeMap::new(),
                    ..Default::default()
                },
            })
        })
    }

    fn publish_decompose_effects<'a>(
        &'a self,
        input: PublishDecomposeEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishDecomposeEffectsOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            match &input.effect {
                DecomposeEffectKind::Plan {
                    plan,
                    autonomy_mode,
                    max_project_workitems,
                    default_pool,
                    base_branch,
                    branch_prefix,
                    operator_login,
                    prompt_rev: _,
                    issue_body_sha256: _,
                    plan_authorization,
                } => {
                    let order = match topological_order_children(plan) {
                        Ok(ord) => ord,
                        Err(errs) => {
                            let detail = format!(
                                "DecomposePlan policy validation failed: {}",
                                errs.join("; ")
                            );
                            self.record_decompose_run(
                                &input,
                                Some(FaultCode::SchemaProposalInvalid),
                                &detail,
                                false,
                            )?;
                            let _ = self
                                .cfg
                                .github
                                .add_labels(
                                    &input.owner,
                                    &input.repo,
                                    input.parent_issue_number,
                                    &["needs-human".into(), "tsf:fault".into()],
                                )
                                .await;
                            let _ = self
                                .cfg
                                .github
                                .create_issue_comment(
                                    &input.owner,
                                    &input.repo,
                                    input.parent_issue_number,
                                    &format!("@{operator_login} {detail}"),
                                )
                                .await;
                            return Ok(PublishDecomposeEffectsOutput {
                                run_id: input.run_id,
                                reconciled_nodes: Vec::new(),
                                frontier_started: Vec::new(),
                                pinned_comment_id: None,
                                fault_code: Some(FaultCode::SchemaProposalInvalid),
                                fault_detail: Some(detail),
                            });
                        }
                    };

                    let (existing_subs, linked_sub_issue_ids) = self
                        .collect_parent_sub_issues(
                            &input.owner,
                            &input.repo,
                            input.parent_issue_number,
                        )
                        .await?;

                    let mut existing_by_slug: BTreeMap<String, SubIssueSummary> = BTreeMap::new();
                    for sub in existing_subs {
                        if let Some(marker) = parse_decompose_marker(&sub.body)
                            && marker.parent_issue_number == input.parent_issue_number
                        {
                            existing_by_slug.entry(marker.node_slug).or_insert(sub);
                        }
                    }

                    let mut did_first_mutation = false;
                    let mut resolved_by_slug: BTreeMap<String, SubIssueSummary> = BTreeMap::new();
                    let mut reconciled_nodes: Vec<ReconciledDecomposeNodeSummary> =
                        Vec::with_capacity(order.len());
                    let target_label = initial_decompose_child_label_with_plan_auth(
                        *autonomy_mode,
                        plan_authorization.clone(),
                    );
                    let should_promote_immediately = plan_auth_promotes_immediately(
                        *autonomy_mode,
                        plan_authorization.as_ref(),
                    );

                    // Pass 1: Topologically create/reconcile sub-issues and link them via `issue.id`.
                    // When immediately promoting (`PlanAuthorization::{OperatorApproved,PolicyAuthorized}`
                    // or legacy `autonomous_squash`), defer `tsf:ready` until Pass 3 STRICTLY AFTER
                    // `blocked_by` edges are wired so GitHub webhooks never observe an unblocked
                    // `tsf:ready` child early!
                    for &child_idx in &order {
                        let child = &plan.children[child_idx];
                        let contract = child
                            .contract
                            .as_ref()
                            .expect("topological_order_children verified contract presence");
                        let contract_sha256 = compute_contract_sha256(contract);

                        let blocker_issue_numbers: Vec<u64> = child
                            .depends_on
                            .iter()
                            .filter_map(|dep_slug| resolved_by_slug.get(dep_slug).map(|s| s.number))
                            .collect();

                        let stamped_body = render_decomposed_child_issue_body(
                            input.parent_issue_number,
                            child,
                            contract,
                            &blocker_issue_numbers,
                        );

                        let (mut summary, created) = if let Some(existing) =
                            existing_by_slug.get(&child.id)
                        {
                            let updated = if existing.title != child.title
                                || existing.body != stamped_body
                            {
                                self.pace_before_next_mutation(&mut did_first_mutation)
                                    .await;
                                self.cfg
                                    .github
                                    .update_issue_ticket(
                                        &input.owner,
                                        &input.repo,
                                        existing.number,
                                        &child.title,
                                        &stamped_body,
                                    )
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error("update_issue_ticket", err)
                                    })?
                            } else {
                                existing.clone()
                            };

                            if !should_promote_immediately
                                && updated.state.eq_ignore_ascii_case("open")
                                && !updated.labels.iter().any(|l| l == target_label)
                                && !updated.labels.iter().any(|l| l == "tsf:ready")
                            {
                                self.pace_before_next_mutation(&mut did_first_mutation)
                                    .await;
                                self.cfg
                                    .github
                                    .add_labels(
                                        &input.owner,
                                        &input.repo,
                                        updated.number,
                                        &[target_label.to_string()],
                                    )
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error(
                                            "add_labels(initial_decompose)",
                                            err,
                                        )
                                    })?;
                            }
                            (updated, false)
                        } else {
                            let create_labels: Vec<String> = if should_promote_immediately {
                                Vec::new()
                            } else {
                                vec![target_label.into()]
                            };
                            self.pace_before_next_mutation(&mut did_first_mutation)
                                .await;
                            let created_issue = self
                                .cfg
                                .github
                                .create_sub_issue_ticket(
                                    &input.owner,
                                    &input.repo,
                                    &child.title,
                                    &stamped_body,
                                    &create_labels,
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error("create_sub_issue_ticket", err)
                                })?;
                            (created_issue, true)
                        };

                        if !linked_sub_issue_ids.contains(&summary.id) {
                            self.pace_before_next_mutation(&mut did_first_mutation)
                                .await;
                            self.cfg
                                .github
                                .add_sub_issue_link(
                                    &input.owner,
                                    &input.repo,
                                    input.parent_issue_number,
                                    summary.id,
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error("add_sub_issue_link", err)
                                })?;
                        }

                        // Ensure local summary reflects `stamped_body` for SHA-256 computation.
                        summary.body = stamped_body;
                        resolved_by_slug.insert(child.id.clone(), summary.clone());
                        reconciled_nodes.push(ReconciledDecomposeNodeSummary {
                            node_slug: child.id.clone(),
                            issue_number: summary.number,
                            issue_database_id: summary.id,
                            title: child.title.clone(),
                            created,
                            blocked_by_issue_numbers: blocker_issue_numbers,
                            initial_label: target_label.into(),
                            contract_sha256,
                        });
                    }

                    // Pass 2: Wire native `blocked_by` dependency edges using numeric database `issue.id`!
                    for &child_idx in &order {
                        let child = &plan.children[child_idx];
                        if child.depends_on.is_empty() {
                            continue;
                        }
                        let child_summary = &resolved_by_slug[&child.id];
                        let existing_blockers = self
                            .cfg
                            .github
                            .list_blocked_by_dependencies(
                                &input.owner,
                                &input.repo,
                                child_summary.number,
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("list_blocked_by_dependencies", err)
                            })?;
                        let existing_blocker_ids: BTreeSet<u64> =
                            existing_blockers.iter().map(|b| b.id).collect();

                        for dep_slug in &child.depends_on {
                            let blocker = &resolved_by_slug[dep_slug];
                            if !existing_blocker_ids.contains(&blocker.id) {
                                self.pace_before_next_mutation(&mut did_first_mutation)
                                    .await;
                                self.cfg
                                    .github
                                    .add_blocked_by_dependency(
                                        &input.owner,
                                        &input.repo,
                                        child_summary.number,
                                        blocker.id,
                                    )
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error(
                                            "add_blocked_by_dependency",
                                            err,
                                        )
                                    })?;
                            }
                        }
                    }

                    // Pass 3: When `PlanAuthorization` authorizes promotion (or legacy `autonomous_squash`),
                    // apply `tsf:ready` (strictly AFTER `blocked_by` edges are live!) and kick off
                    // unblocked frontier items (`open_blockers == 0`), ALWAYS preserving the Project's
                    // real `autonomy_mode` on launched child WorkItemWorkflows (ADR-0019).
                    let mut frontier_started = Vec::new();
                    if should_promote_immediately {
                        let mut candidates = Vec::with_capacity(order.len());
                        for &child_idx in &order {
                            let child = &plan.children[child_idx];
                            let summary = &resolved_by_slug[&child.id];
                            let is_open = summary.state.eq_ignore_ascii_case("open");
                            let open_blockers = if is_open {
                                self.cfg
                                    .github
                                    .count_open_blockers(&input.owner, &input.repo, summary.number)
                                    .await
                                    .map_err(|err| {
                                        github_error_to_activity_error(
                                            "count_open_blockers(autonomous_decompose)",
                                            err,
                                        )
                                    })?
                            } else {
                                0
                            };
                            candidates.push(DecomposeSubIssuePromotionCandidate {
                                issue_number: summary.number,
                                node_slug: Some(child.id.clone()),
                                is_open,
                                labels: summary.labels.clone(),
                                open_blockers,
                                issue_body_sha256: compute_issue_body_sha256(&summary.body),
                            });
                        }

                        let promotion = plan_frontier_promotion_for_authorization(
                            &candidates,
                            plan_authorization.as_ref(),
                        );
                        let unblocked_set: BTreeSet<u64> = promotion
                            .unblocked_frontier
                            .iter()
                            .map(|c| c.issue_number)
                            .collect();
                        let ready_targets: Vec<u64> = if plan_authorization.is_some() {
                            // Spec §8.3: only unblocked approved children receive `tsf:ready` initially;
                            // blocked downstream children wait for parent-owned frontier reconciliation.
                            promotion
                                .add_ready_issue_numbers
                                .iter()
                                .copied()
                                .filter(|num| unblocked_set.contains(num))
                                .collect()
                        } else {
                            promotion.add_ready_issue_numbers.clone()
                        };
                        let intake_removals: Vec<u64> = if plan_authorization.is_some() {
                            promotion
                                .remove_intake_issue_numbers
                                .iter()
                                .copied()
                                .filter(|num| unblocked_set.contains(num))
                                .collect()
                        } else {
                            promotion.remove_intake_issue_numbers.clone()
                        };
                        let proposed_removals: Vec<u64> = if plan_authorization.is_some() {
                            promotion
                                .remove_proposed_issue_numbers
                                .iter()
                                .copied()
                                .filter(|num| unblocked_set.contains(num))
                                .collect()
                        } else {
                            promotion.remove_proposed_issue_numbers.clone()
                        };

                        for num in &intake_removals {
                            self.pace_before_next_mutation(&mut did_first_mutation)
                                .await;
                            self.cfg
                                .github
                                .remove_label(&input.owner, &input.repo, *num, "tsf:intake")
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error("remove_label(tsf:intake)", err)
                                })?;
                        }
                        for num in &proposed_removals {
                            self.pace_before_next_mutation(&mut did_first_mutation)
                                .await;
                            self.cfg
                                .github
                                .remove_label(&input.owner, &input.repo, *num, "tsf:proposed")
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error(
                                        "remove_label(tsf:proposed)",
                                        err,
                                    )
                                })?;
                        }
                        for num in &ready_targets {
                            self.pace_before_next_mutation(&mut did_first_mutation)
                                .await;
                            self.cfg
                                .github
                                .add_labels(
                                    &input.owner,
                                    &input.repo,
                                    *num,
                                    &["tsf:ready".to_string()],
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error("add_labels(tsf:ready)", err)
                                })?;
                        }

                        frontier_started = self
                            .kickoff_frontier_children(
                                &format!("decompose-auto-{}", input.run_id),
                                &input.project_id,
                                &input.owner,
                                &input.repo,
                                *autonomy_mode,
                                *default_pool,
                                *max_project_workitems,
                                operator_login,
                                base_branch,
                                branch_prefix,
                                &promotion.unblocked_frontier,
                            )
                            .await?;
                    }

                    let pinned_md = render_decompose_pinned_summary_with_plan_auth(
                        input.parent_issue_number,
                        *autonomy_mode,
                        plan_authorization.as_ref(),
                        &reconciled_nodes,
                        &frontier_started,
                    );
                    self.record_decompose_run(&input, None, &pinned_md, false)?;

                    let pinned_comment_id = self
                        .cfg
                        .github
                        .upsert_pinned_status_comment(
                            &input.owner,
                            &input.repo,
                            input.parent_issue_number,
                            &input.workitem_id,
                            &pinned_md,
                        )
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error(
                                "upsert_pinned_status_comment(decompose)",
                                err,
                            )
                        })?;

                    Ok(PublishDecomposeEffectsOutput {
                        run_id: input.run_id,
                        reconciled_nodes,
                        frontier_started,
                        pinned_comment_id: Some(pinned_comment_id),
                        fault_code: None,
                        fault_detail: None,
                    })
                }

                DecomposeEffectKind::QuotaPaused {
                    resets_at_ms,
                    escalate_needs_human,
                    operator_login,
                    reason,
                } => {
                    self.record_decompose_run(
                        &input,
                        Some(FaultCode::QuotaExhausted),
                        reason,
                        false,
                    )?;
                    let pinned_comment_id = if *escalate_needs_human {
                        self.cfg
                            .github
                            .add_labels(
                                &input.owner,
                                &input.repo,
                                input.parent_issue_number,
                                &["needs-human".into(), "tsf:paused-ops".into()],
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("add_labels(quota)", err)
                            })?;
                        let reset_utc = tsf_policy::workitem::format_quota_reset_utc(*resets_at_ms);
                        self.cfg
                            .github
                            .create_issue_comment(
                                &input.owner,
                                &input.repo,
                                input.parent_issue_number,
                                &format!(
                                    "@{operator_login} Decompose paused on quota exhaustion: {reason} (resets at `{reset_utc}`)"
                                ),
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("create_issue_comment(quota)", err)
                            })?;
                        None
                    } else {
                        let reset_utc = tsf_policy::workitem::format_quota_reset_utc(*resets_at_ms);
                        Some(
                            self.cfg
                                .github
                                .upsert_pinned_status_comment(
                                    &input.owner,
                                    &input.repo,
                                    input.parent_issue_number,
                                    &input.workitem_id,
                                    &format!(
                                        "Decompose sleeping until quota reset (`{reset_utc}`): {reason}"
                                    ),
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error(
                                        "upsert_pinned_status_comment(quota)",
                                        err,
                                    )
                                })?,
                        )
                    };

                    Ok(PublishDecomposeEffectsOutput {
                        run_id: input.run_id,
                        reconciled_nodes: Vec::new(),
                        frontier_started: Vec::new(),
                        pinned_comment_id,
                        fault_code: None,
                        fault_detail: None,
                    })
                }

                DecomposeEffectKind::Fault {
                    fault_code,
                    message,
                    loud_escalation,
                    operator_login,
                    add_labels,
                    trigger_global_ops,
                } => {
                    self.record_decompose_run(
                        &input,
                        Some(*fault_code),
                        message,
                        *trigger_global_ops,
                    )?;
                    if !add_labels.is_empty() {
                        self.cfg
                            .github
                            .add_labels(
                                &input.owner,
                                &input.repo,
                                input.parent_issue_number,
                                add_labels,
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("add_labels(fault)", err)
                            })?;
                    }
                    let pinned_comment_id = if *loud_escalation {
                        self.cfg
                            .github
                            .create_issue_comment(
                                &input.owner,
                                &input.repo,
                                input.parent_issue_number,
                                &format!(
                                    "@{operator_login} Decompose halted (`{}`): {message}",
                                    fault_code.as_str()
                                ),
                            )
                            .await
                            .map_err(|err| {
                                github_error_to_activity_error("create_issue_comment(fault)", err)
                            })?;
                        None
                    } else {
                        Some(
                            self.cfg
                                .github
                                .upsert_pinned_status_comment(
                                    &input.owner,
                                    &input.repo,
                                    input.parent_issue_number,
                                    &input.workitem_id,
                                    &format!(
                                        "Decompose halted (`{}`): {message}",
                                        fault_code.as_str()
                                    ),
                                )
                                .await
                                .map_err(|err| {
                                    github_error_to_activity_error(
                                        "upsert_pinned_status_comment(fault)",
                                        err,
                                    )
                                })?,
                        )
                    };

                    if *trigger_global_ops && let Some(sink) = &self.cfg.ops_sink {
                        let _ = sink
                            .report_ops_fault(OpsFaultReport {
                                fault_code: *fault_code,
                                summary: format!(
                                    "Decompose fault on {}/{} #{}",
                                    input.owner, input.repo, input.parent_issue_number
                                ),
                                detail: message.clone(),
                                occurred_at_utc: current_utc_rfc3339(),
                            })
                            .await;
                    }

                    Ok(PublishDecomposeEffectsOutput {
                        run_id: input.run_id,
                        reconciled_nodes: Vec::new(),
                        frontier_started: Vec::new(),
                        pinned_comment_id,
                        fault_code: Some(*fault_code),
                        fault_detail: Some(message.clone()),
                    })
                }
            }
        })
    }

    fn approve_decompose_plan<'a>(
        &'a self,
        input: ApproveDecomposePlanInput,
    ) -> Pin<Box<dyn Future<Output = Result<ApproveDecomposePlanOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let (subs, _) = self
                .collect_parent_sub_issues(&input.owner, &input.repo, input.parent_issue_number)
                .await?;

            let mut candidates = Vec::with_capacity(subs.len());
            for sub in &subs {
                let is_open = sub.state.eq_ignore_ascii_case("open");
                let open_blockers = if is_open {
                    self.cfg
                        .github
                        .count_open_blockers(&input.owner, &input.repo, sub.number)
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error("count_open_blockers(approve_plan)", err)
                        })?
                } else {
                    0
                };
                candidates.push(DecomposeSubIssuePromotionCandidate {
                    issue_number: sub.number,
                    node_slug: parse_decompose_marker(&sub.body).map(|m| m.node_slug),
                    is_open,
                    labels: sub.labels.clone(),
                    open_blockers,
                    issue_body_sha256: compute_issue_body_sha256(&sub.body),
                });
            }

            let promotion = plan_frontier_promotion_for_authorization(
                &candidates,
                input.plan_authorization.as_ref(),
            );
            let already_dispatched: BTreeSet<u64> = input
                .already_dispatched_issue_numbers
                .iter()
                .copied()
                .collect();
            let mut frontier_to_launch: Vec<PromotedFrontierChild> = promotion
                .unblocked_frontier
                .iter()
                .filter(|c| !already_dispatched.contains(&c.issue_number))
                .cloned()
                .collect();
            if let Some(cap) = input.max_parallel_tickets {
                frontier_to_launch.truncate(cap as usize);
            }
            let launch_set: BTreeSet<u64> = frontier_to_launch
                .iter()
                .map(|c| c.issue_number)
                .collect();

            let mut did_first_mutation = false;

            let intake_removals: Vec<u64> = if input.plan_authorization.is_some() {
                promotion
                    .remove_intake_issue_numbers
                    .iter()
                    .copied()
                    .filter(|n| launch_set.contains(n))
                    .collect()
            } else {
                promotion.remove_intake_issue_numbers.clone()
            };
            let proposed_removals: Vec<u64> = if input.plan_authorization.is_some() {
                promotion
                    .remove_proposed_issue_numbers
                    .iter()
                    .copied()
                    .filter(|n| launch_set.contains(n))
                    .collect()
            } else {
                promotion.remove_proposed_issue_numbers.clone()
            };
            let ready_adds: Vec<u64> = if input.plan_authorization.is_some() {
                promotion
                    .add_ready_issue_numbers
                    .iter()
                    .copied()
                    .filter(|n| launch_set.contains(n))
                    .collect()
            } else {
                promotion.add_ready_issue_numbers.clone()
            };

            for num in &intake_removals {
                self.pace_before_next_mutation(&mut did_first_mutation)
                    .await;
                self.cfg
                    .github
                    .remove_label(&input.owner, &input.repo, *num, "tsf:intake")
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("remove_label(approve_plan)", err)
                    })?;
            }

            for num in &proposed_removals {
                self.pace_before_next_mutation(&mut did_first_mutation)
                    .await;
                self.cfg
                    .github
                    .remove_label(&input.owner, &input.repo, *num, "tsf:proposed")
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("remove_label(approve_plan_proposed)", err)
                    })?;
            }

            for num in &ready_adds {
                self.pace_before_next_mutation(&mut did_first_mutation)
                    .await;
                self.cfg
                    .github
                    .add_labels(&input.owner, &input.repo, *num, &["tsf:ready".to_string()])
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("add_labels(approve_plan)", err)
                    })?;
            }

            let started_frontier_issue_numbers = self
                .kickoff_frontier_children(
                    &format!("approve-plan-{}", input.run_id),
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    input.autonomy_mode,
                    input.default_pool,
                    input.max_project_workitems,
                    &input.operator_login,
                    &input.base_branch,
                    &input.branch_prefix,
                    &frontier_to_launch,
                )
                .await?;

            let promoted_refs: Vec<String> = promotion
                .promoted_issue_numbers
                .iter()
                .map(|n| format!("#{n}"))
                .collect();
            let frontier_refs: Vec<String> = started_frontier_issue_numbers
                .iter()
                .map(|n| format!("#{n}"))
                .collect();
            let summary_md = format!(
                "**Decompose Plan Approved** (`/tsf approve-plan` by @{})\n\n- Promoted to `tsf:ready`: {}\n- Unblocked frontier started: {}\n- Queued on `blocked_by`: {} sub-issue(s)",
                input.operator_login,
                if promoted_refs.is_empty() {
                    "none".into()
                } else {
                    promoted_refs.join(", ")
                },
                if frontier_refs.is_empty() {
                    "none".into()
                } else {
                    frontier_refs.join(", ")
                },
                promotion.blocked_issue_numbers.len()
            );

            let pinned_comment_id = self
                .cfg
                .github
                .upsert_pinned_status_comment(
                    &input.owner,
                    &input.repo,
                    input.parent_issue_number,
                    &input.workitem_id,
                    &summary_md,
                )
                .await
                .map_err(|err| {
                    github_error_to_activity_error(
                        "upsert_pinned_status_comment(approve_plan)",
                        err,
                    )
                })?;

            Ok(ApproveDecomposePlanOutput {
                parent_issue_number: input.parent_issue_number,
                promoted_issue_numbers: promotion.promoted_issue_numbers,
                started_frontier_issue_numbers,
                blocked_issue_numbers: promotion.blocked_issue_numbers,
                pinned_comment_id: Some(pinned_comment_id),
            })
        })
    }

    fn reconcile_feature_frontier<'a>(
        &'a self,
        input: ReconcileFeatureFrontierInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ReconcileFeatureFrontierOutput, ActivityError>> + Send + 'a,
        >,
    > {
        Box::pin(async move {
            // 1. Fail-closed PR merge verification (Spec §8.3, Finding #12):
            //    NEVER treat a closed-but-unmerged PR or an ordinary closed issue without a
            //    merged default-branch PR as a verified merge!
            if input.merged_child_issue_number.is_some() && input.merged_pr_number.is_none() {
                return Ok(ReconcileFeatureFrontierOutput {
                    parent_issue_number: input.parent_issue_number,
                    merge_verified: false,
                    verification_detail: Some(format!(
                        "child issue #{} closed without a merged default-branch PR (pr_number missing)",
                        input.merged_child_issue_number.unwrap_or(0)
                    )),
                    promoted_issue_numbers: Vec::new(),
                    started_frontier_issue_numbers: Vec::new(),
                    blocked_issue_numbers: Vec::new(),
                    closed_issue_numbers: Vec::new(),
                    verified_merged_child_issues: Vec::new(),
                });
            }

            let mut verified_merged_child_issues: Vec<u64> = Vec::new();
            let mut verified_detail: Option<String> = None;

            if let Some(pr_num) = input.merged_pr_number {
                let pr = self
                    .cfg
                    .github
                    .get_pull_request(&input.owner, &input.repo, pr_num)
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("get_pull_request(reconcile_frontier)", err)
                    })?;
                let merge_status = self
                    .fetch_pr_merge_status(&input.owner, &input.repo, pr_num)
                    .await?;

                let reject = |reason: String| {
                    Ok(ReconcileFeatureFrontierOutput {
                        parent_issue_number: input.parent_issue_number,
                        merge_verified: false,
                        verification_detail: Some(reason),
                        promoted_issue_numbers: Vec::new(),
                        started_frontier_issue_numbers: Vec::new(),
                        blocked_issue_numbers: Vec::new(),
                        closed_issue_numbers: Vec::new(),
                        verified_merged_child_issues: Vec::new(),
                    })
                };

                // Criterion 1: PR MUST be genuinely merged (`merged == true` AND closed state),
                // NEVER closed-but-unmerged!
                if !pr.state.eq_ignore_ascii_case("closed")
                    || !merge_status.state.eq_ignore_ascii_case("closed")
                    || !merge_status.merged
                {
                    return reject(format!(
                        "PR #{pr_num} is NOT merged onto '{}' (state='{}', probe_state='{}', merged={})",
                        input.base_branch, pr.state, merge_status.state, merge_status.merged
                    ));
                }

                // Criterion 2: Non-empty valid `merge_commit_sha` (and matches supplied SHA if present).
                let Some(merge_sha) = merge_status
                    .merge_commit_sha
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| is_valid_commit_sha(s))
                else {
                    return reject(format!(
                        "PR #{pr_num} lacks a valid non-empty merge_commit_sha"
                    ));
                };
                if let Some(expected_sha) = input
                    .merged_commit_sha
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    && !merge_sha.eq_ignore_ascii_case(expected_sha)
                {
                    return reject(format!(
                        "PR #{pr_num} merge_commit_sha '{merge_sha}' does not match expected '{expected_sha}'"
                    ));
                }

                // Criterion 3: Exact default branch match (`base_ref == base_branch`).
                if pr.base_ref != input.base_branch || merge_status.base_ref != input.base_branch {
                    return reject(format!(
                        "PR #{pr_num} targeted '{}' / '{}' instead of default branch '{}'",
                        pr.base_ref, merge_status.base_ref, input.base_branch
                    ));
                }

                // Criterion 4: PR genuinely corresponds to `merged_child_issue_number`.
                if let Some(child_num) = input.merged_child_issue_number {
                    let matches_probe = pr_matches_child_issue(
                        &merge_status.head_ref,
                        &merge_status.body,
                        child_num,
                    );
                    let matches_detail =
                        pr_matches_child_issue(&pr.head_ref, &pr.body, child_num);
                    if !matches_probe && !matches_detail {
                        return reject(format!(
                            "PR #{pr_num} (head='{}') does not correspond to child issue #{child_num}",
                            merge_status.head_ref
                        ));
                    }
                    verified_merged_child_issues.push(child_num);
                }

                verified_detail = Some(format!(
                    "verified PR #{pr_num} merged onto '{}' at {merge_sha}",
                    input.base_branch
                ));
            }

            let mut verified_merged_set: BTreeSet<u64> = input
                .verified_merged_issue_numbers
                .iter()
                .copied()
                .collect();
            for n in &verified_merged_child_issues {
                verified_merged_set.insert(*n);
            }

            let (subs, _) = self
                .collect_parent_sub_issues(&input.owner, &input.repo, input.parent_issue_number)
                .await?;
            let parent_sub_numbers: BTreeSet<u64> = subs.iter().map(|s| s.number).collect();

            let mut closed_issue_numbers = Vec::new();
            let mut candidates = Vec::with_capacity(subs.len());
            for sub in &subs {
                let is_open = sub.state.eq_ignore_ascii_case("open");
                if !is_open {
                    closed_issue_numbers.push(sub.number);
                }
                let open_blockers = if is_open {
                    let gh_open_blockers = self
                        .cfg
                        .github
                        .count_open_blockers(&input.owner, &input.repo, sub.number)
                        .await
                        .map_err(|err| {
                            github_error_to_activity_error(
                                "count_open_blockers(reconcile_frontier)",
                                err,
                            )
                        })?;
                    // Enforce Spec §8.3: if an upstream sibling sub-issue was closed manually
                    // WITHOUT a verified default-branch PR merge, it MUST still block downstream
                    // children even though GitHub considers the issue closed!
                    let unverified_closed_sibling_blockers = match self
                        .cfg
                        .github
                        .list_blocked_by_dependencies(&input.owner, &input.repo, sub.number)
                        .await
                    {
                        Ok(deps) => deps
                            .iter()
                            .filter(|dep| {
                                !dep.state.eq_ignore_ascii_case("open")
                                    && parent_sub_numbers.contains(&dep.number)
                                    && !verified_merged_set.contains(&dep.number)
                            })
                            .count() as u32,
                        Err(GitHubError::Api { status: 501, .. }) => 0,
                        Err(err) => {
                            return Err(github_error_to_activity_error(
                                "list_blocked_by_dependencies(reconcile_frontier)",
                                err,
                            ));
                        }
                    };
                    gh_open_blockers.saturating_add(unverified_closed_sibling_blockers)
                } else {
                    0
                };
                candidates.push(DecomposeSubIssuePromotionCandidate {
                    issue_number: sub.number,
                    node_slug: parse_decompose_marker(&sub.body).map(|m| m.node_slug),
                    is_open,
                    labels: sub.labels.clone(),
                    open_blockers,
                    issue_body_sha256: compute_issue_body_sha256(&sub.body),
                });
            }

            let promotion = plan_frontier_promotion_for_authorization(
                &candidates,
                Some(&input.plan_authorization),
            );
            let already_dispatched: BTreeSet<u64> = input
                .already_dispatched_issue_numbers
                .iter()
                .copied()
                .collect();
            let parked: BTreeSet<u64> = input
                .parked_branch_issue_numbers
                .iter()
                .copied()
                .collect();

            let mut newly_unblocked: Vec<PromotedFrontierChild> = promotion
                .unblocked_frontier
                .iter()
                .filter(|c| {
                    !already_dispatched.contains(&c.issue_number)
                        && !parked.contains(&c.issue_number)
                })
                .cloned()
                .collect();
            if let Some(cap) = input.max_parallel_tickets {
                let active_in_flight = already_dispatched
                    .iter()
                    .filter(|n| !verified_merged_set.contains(n))
                    .count();
                let remaining_slots = (cap as usize).saturating_sub(active_in_flight);
                newly_unblocked.truncate(remaining_slots);
            }

            let launch_set: BTreeSet<u64> =
                newly_unblocked.iter().map(|c| c.issue_number).collect();
            let mut did_first_mutation = false;

            for num in promotion
                .remove_intake_issue_numbers
                .iter()
                .copied()
                .filter(|n| launch_set.contains(n))
            {
                self.pace_before_next_mutation(&mut did_first_mutation)
                    .await;
                self.cfg
                    .github
                    .remove_label(&input.owner, &input.repo, num, "tsf:intake")
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("remove_label(reconcile_intake)", err)
                    })?;
            }
            for num in promotion
                .remove_proposed_issue_numbers
                .iter()
                .copied()
                .filter(|n| launch_set.contains(n))
            {
                self.pace_before_next_mutation(&mut did_first_mutation)
                    .await;
                self.cfg
                    .github
                    .remove_label(&input.owner, &input.repo, num, "tsf:proposed")
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("remove_label(reconcile_proposed)", err)
                    })?;
            }
            for num in promotion
                .add_ready_issue_numbers
                .iter()
                .copied()
                .filter(|n| launch_set.contains(n))
            {
                self.pace_before_next_mutation(&mut did_first_mutation)
                    .await;
                self.cfg
                    .github
                    .add_labels(&input.owner, &input.repo, num, &["tsf:ready".to_string()])
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("add_labels(reconcile_ready)", err)
                    })?;
            }

            let started_frontier_issue_numbers = self
                .kickoff_frontier_children(
                    &format!("reconcile-frontier-{}", input.run_id),
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    input.autonomy_mode,
                    input.default_pool,
                    input.max_project_workitems,
                    &input.operator_login,
                    &input.base_branch,
                    &input.branch_prefix,
                    &newly_unblocked,
                )
                .await?;

            let promoted_issue_numbers: Vec<u64> =
                newly_unblocked.iter().map(|c| c.issue_number).collect();

            Ok(ReconcileFeatureFrontierOutput {
                parent_issue_number: input.parent_issue_number,
                merge_verified: true,
                verification_detail: verified_detail,
                promoted_issue_numbers,
                started_frontier_issue_numbers,
                blocked_issue_numbers: promotion.blocked_issue_numbers,
                closed_issue_numbers,
                verified_merged_child_issues,
            })
        })
    }

    fn verify_human_blocker<'a>(
        &'a self,
        input: VerifyHumanBlockerInput,
    ) -> Pin<Box<dyn Future<Output = Result<VerifyHumanBlockerOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move { self.verify_human_blocker_impl(input).await })
    }
}

impl HumanBlockerVerifier for LiveDecomposeExecutor {
    fn verify_human_blocker<'a>(
        &'a self,
        input: VerifyHumanBlockerInput,
    ) -> Pin<Box<dyn Future<Output = Result<VerifyHumanBlockerOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move { self.verify_human_blocker_impl(input).await })
    }
}

fn is_valid_commit_sha(sha: &str) -> bool {
    let trimmed = sha.trim();
    trimmed.len() >= 7
        && trimmed.len() <= 64
        && trimmed.chars().all(|c| c.is_ascii_hexdigit())
}

/// Return `true` iff a pull request's head branch or body genuinely references `child_issue_number`
/// (e.g., `tsf/issue-<n>`, `tsf/<n>`, `issue-<n>`, `<!-- tsf-workitem: .../issue/<n> -->`, or
/// `Fixes #<n>` / `Closes #<n>` / `Resolves #<n>` with strict numeric word boundaries).
pub fn pr_matches_child_issue(head_ref: &str, body: &str, child_issue_number: u64) -> bool {
    if child_issue_number == 0 {
        return false;
    }
    if extract_factory_issue_number(Some(head_ref), Some(body)) == Some(child_issue_number) {
        return true;
    }
    let head_lower = head_ref.trim().to_ascii_lowercase();
    let num_str = child_issue_number.to_string();
    for prefix in ["issue-", "tsf/"] {
        let needle = format!("{prefix}{num_str}");
        let mut cursor = head_lower.as_str();
        while let Some(pos) = cursor.find(&needle) {
            let after_idx = pos + needle.len();
            let before_ok = pos == 0
                || !cursor.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let after_ok = after_idx == cursor.len()
                || !cursor.as_bytes()[after_idx].is_ascii_digit();
            if before_ok && after_ok {
                return true;
            }
            cursor = &cursor[after_idx..];
        }
    }

    let body_lower = body.to_ascii_lowercase();
    for kw in ["fixes", "closes", "resolves"] {
        let mut cursor = body_lower.as_str();
        while let Some(pos) = cursor.find(kw) {
            let before_ok = pos == 0 || !cursor.as_bytes()[pos - 1].is_ascii_alphanumeric();
            let rest = &cursor[pos + kw.len()..];
            if before_ok {
                let trimmed = rest.trim_start_matches([' ', '\t', ':']);
                if let Some(after_hash) = trimmed.strip_prefix('#')
                    && let Some(after_num) = after_hash.strip_prefix(&num_str)
                    && (after_num.is_empty() || !after_num.as_bytes()[0].is_ascii_digit())
                {
                    return true;
                }
            }
            cursor = rest;
        }
    }
    false
}

#[cfg(test)]
mod plan_auth_executor_tests {
    use super::*;
    use tsf_adapters::github::{GitHubError, OpsIssueSummary};
    use tsf_adapters::github_review::ReviewPullRequestDetail;
    use tsf_adapters::keychain::InMemorySecretStore;
    use tsf_policy::config::CheckTier;
    use tsf_policy::contract::{ContractCheck, VerificationContract};
    use tsf_policy::feature::{HumanOnlyBlocker, HumanOnlyBlockerKind, PlanAuthorization};
    use tsf_policy::harness::UsageStats;
    use tsf_policy::id::RunId;
    use tsf_policy::mcp::{ChangeKind, ChildSpec, DecomposePlanProposal};

    struct MockMergeProbe {
        statuses: Arc<Mutex<BTreeMap<u64, PullRequestMergeStatus>>>,
    }

    impl PullRequestMergeProbe for MockMergeProbe {
        fn fetch_pr_merge_status<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            pr_number: u64,
        ) -> Pin<Box<dyn Future<Output = Result<PullRequestMergeStatus, ActivityError>> + Send + 'a>>
        {
            let status = self.statuses.lock().unwrap().get(&pr_number).cloned();
            Box::pin(async move {
                status.ok_or_else(|| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        format!("mock merge status missing for PR #{pr_number}"),
                    )))
                })
            })
        }
    }

    struct MockDoctorProbe {
        results: Arc<Mutex<BTreeMap<String, CheckStatus>>>,
    }

    impl DoctorCheckProbe for MockDoctorProbe {
        fn run_doctor_check<'a>(
            &'a self,
            check_name: &'a str,
        ) -> Pin<Box<dyn Future<Output = HostCheckResult> + Send + 'a>> {
            let st = self
                .results
                .lock()
                .unwrap()
                .get(check_name)
                .copied()
                .unwrap_or(CheckStatus::Fail);
            let name = check_name.to_string();
            Box::pin(async move {
                HostCheckResult {
                    name,
                    status: st,
                    detail: format!("mock doctor check -> {st:?}"),
                }
            })
        }
    }

    struct MockCommandProbe {
        results: Arc<Mutex<BTreeMap<String, CheckStatus>>>,
    }

    impl CommandProbeRunner for MockCommandProbe {
        fn run_command_probe<'a>(
            &'a self,
            probe_id: &'a str,
            description: &'a str,
        ) -> Pin<Box<dyn Future<Output = HostCheckResult> + Send + 'a>> {
            let st = self
                .results
                .lock()
                .unwrap()
                .get(probe_id)
                .copied()
                .unwrap_or(CheckStatus::Fail);
            let name = probe_id.to_string();
            let desc = description.to_string();
            Box::pin(async move {
                HostCheckResult {
                    name,
                    status: st,
                    detail: format!("mock command probe ({desc}) -> {st:?}"),
                }
            })
        }
    }

    struct NoopPacer;
    impl MutationPacer for NoopPacer {
        fn pace<'a>(&'a self, _delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            Box::pin(async {})
        }
    }

    #[derive(Default)]
    struct MockGhState {
        next_num: u64,
        issues: BTreeMap<u64, SubIssueSummary>,
        linked_ids: BTreeSet<u64>,
        blockers: BTreeMap<u64, Vec<u64>>,
        prs: BTreeMap<u64, ReviewPullRequestDetail>,
        events: Vec<String>,
    }

    struct MockGh {
        st: Arc<Mutex<MockGhState>>,
    }

    impl HumanSurface for MockGh {
        fn list_open_ops_issues<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _label: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<OpsIssueSummary>, GitHubError>> + Send + 'a>>
        {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn create_issue<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _title: &'a str,
            _body: &'a str,
            _labels: &'a [String],
        ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
            Box::pin(async { Ok(1) })
        }

        fn create_issue_comment<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _issue_number: u64,
            _body: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn list_sub_issues<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _parent: u64,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SubIssueSummary>, GitHubError>> + Send + 'a>>
        {
            let st = self.st.lock().unwrap();
            let list = st
                .issues
                .values()
                .filter(|i| st.linked_ids.contains(&i.id))
                .cloned()
                .collect();
            Box::pin(async move { Ok(list) })
        }

        fn list_repo_issues_detailed<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SubIssueSummary>, GitHubError>> + Send + 'a>>
        {
            let list = self.st.lock().unwrap().issues.values().cloned().collect();
            Box::pin(async move { Ok(list) })
        }

        fn create_sub_issue_ticket<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            title: &'a str,
            body: &'a str,
            labels: &'a [String],
        ) -> Pin<Box<dyn Future<Output = Result<SubIssueSummary, GitHubError>> + Send + 'a>>
        {
            let mut st = self.st.lock().unwrap();
            st.next_num += 1;
            let num = 100 + st.next_num;
            let id = 900_000 + num;
            let summary = SubIssueSummary {
                id,
                number: num,
                title: title.to_string(),
                body: body.to_string(),
                state: "open".into(),
                labels: labels.to_vec(),
            };
            st.events.push(format!("create:#{num}:labels={labels:?}"));
            st.issues.insert(num, summary.clone());
            Box::pin(async move { Ok(summary) })
        }

        fn add_sub_issue_link<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _parent: u64,
            sub_issue_id: u64,
        ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
            let mut st = self.st.lock().unwrap();
            st.linked_ids.insert(sub_issue_id);
            st.events.push(format!("link:{sub_issue_id}"));
            Box::pin(async { Ok(()) })
        }

        fn list_blocked_by_dependencies<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            issue_number: u64,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<SubIssueSummary>, GitHubError>> + Send + 'a>>
        {
            let st = self.st.lock().unwrap();
            let blocker_ids = st.blockers.get(&issue_number).cloned().unwrap_or_default();
            let list = st
                .issues
                .values()
                .filter(|i| blocker_ids.contains(&i.id))
                .cloned()
                .collect();
            Box::pin(async move { Ok(list) })
        }

        fn add_blocked_by_dependency<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            issue_number: u64,
            blocking_issue_id: u64,
        ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
            let mut st = self.st.lock().unwrap();
            st.blockers
                .entry(issue_number)
                .or_default()
                .push(blocking_issue_id);
            st.events
                .push(format!("blocked_by:#{issue_number}<-{blocking_issue_id}"));
            Box::pin(async { Ok(()) })
        }

        fn count_open_blockers<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            issue_number: u64,
        ) -> Pin<Box<dyn Future<Output = Result<u32, GitHubError>> + Send + 'a>> {
            let st = self.st.lock().unwrap();
            let blocker_ids = st.blockers.get(&issue_number).cloned().unwrap_or_default();
            let open_cnt = st
                .issues
                .values()
                .filter(|i| blocker_ids.contains(&i.id) && i.state == "open")
                .count() as u32;
            Box::pin(async move { Ok(open_cnt) })
        }

        fn add_labels<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            issue_number: u64,
            labels: &'a [String],
        ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
            let mut st = self.st.lock().unwrap();
            if let Some(iss) = st.issues.get_mut(&issue_number) {
                for l in labels {
                    if !iss.labels.contains(l) {
                        iss.labels.push(l.clone());
                    }
                }
            }
            st.events
                .push(format!("add_labels:#{issue_number}:{labels:?}"));
            Box::pin(async { Ok(()) })
        }

        fn remove_label<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            issue_number: u64,
            label: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
            let mut st = self.st.lock().unwrap();
            if let Some(iss) = st.issues.get_mut(&issue_number) {
                iss.labels.retain(|l| l != label);
            }
            st.events
                .push(format!("remove_label:#{issue_number}:{label}"));
            Box::pin(async { Ok(()) })
        }

        fn upsert_pinned_status_comment<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            _issue_number: u64,
            _workitem_id: &'a str,
            _body: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
            Box::pin(async { Ok(9999) })
        }

        fn get_pull_request<'a>(
            &'a self,
            _owner: &'a str,
            _repo: &'a str,
            pr_number: u64,
        ) -> Pin<
            Box<dyn Future<Output = Result<ReviewPullRequestDetail, GitHubError>> + Send + 'a>,
        > {
            let pr = self.st.lock().unwrap().prs.get(&pr_number).cloned();
            Box::pin(async move {
                pr.ok_or_else(|| GitHubError::Api {
                    status: 404,
                    message: format!("pr #{pr_number} not found"),
                })
            })
        }
    }

    struct RecordingTrigger {
        launched: Arc<Mutex<Vec<WorkItemWorkflowInput>>>,
    }

    impl WebhookTriggerClient for RecordingTrigger {
        fn signal_with_start_workitem<'a>(
            &'a self,
            input: WorkItemWorkflowInput,
            _signal: WorkItemSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.launched.lock().unwrap().push(input);
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn live_decompose_executor_decouples_plan_auth_from_human_merge_and_reconciles_frontier()
    {
        let tmp = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Mutex::new(
            RunsLedger::open_in_memory().expect("in-memory ledger"),
        ));
        let gh_state = Arc::new(Mutex::new(MockGhState::default()));
        let merge_statuses = Arc::new(Mutex::new(BTreeMap::new()));
        let launched = Arc::new(Mutex::new(Vec::new()));

        let exec = LiveDecomposeExecutor::new(LiveDecomposeConfig {
            state_dir: tmp.path().to_path_buf(),
            ledger,
            github: Arc::new(MockGh {
                st: Arc::clone(&gh_state),
            }),
            trigger_client: Some(Arc::new(RecordingTrigger {
                launched: Arc::clone(&launched),
            })),
            ops_sink: None,
        })
        .with_mutation_pacing(Duration::ZERO, Arc::new(NoopPacer))
        .with_pr_merge_probe(Arc::new(MockMergeProbe {
            statuses: Arc::clone(&merge_statuses),
        }));

        let contract = |cmd: &str| VerificationContract {
            expected_change_kind: ChangeKind::NewFeature,
            verifications: vec![ContractCheck {
                name: "unit".into(),
                cmd: cmd.into(),
                tier: CheckTier::Hermetic,
                expect_fail_on_base: false,
            }],
            must_touch_globs: vec!["src/**".into()],
            must_not_modify_globs: vec![],
            behavioral_criteria: vec!["Positive: verified".into()],
        };

        let plan = DecomposePlanProposal {
            rationale_md: Some("Root A -> Dependent B".into()),
            children: vec![
                ChildSpec {
                    id: "root-a".into(),
                    title: "Root A".into(),
                    body_md: "Do A".into(),
                    depends_on: vec![],
                    contract: Some(contract("cargo test a")),
                },
                ChildSpec {
                    id: "dep-b".into(),
                    title: "Dep B".into(),
                    body_md: "Do B".into(),
                    depends_on: vec!["root-a".into()],
                    contract: Some(contract("cargo test b")),
                },
            ],
        };

        // 0. Empty approved_child_issue_numbers MUST fail closed (promote ZERO children!).
        let pub_empty = exec
            .publish_decompose_effects(PublishDecomposeEffectsInput {
                run_id: RunId::from_parts(900, 0),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                epoch_id: 1,
                pool: RunnerPool::LinuxStandard,
                harness: None,
                model: None,
                duration_ms: 10,
                started_at_ms: 900,
                finished_at_ms: 910,
                usage: UsageStats::default(),
                effect: DecomposeEffectKind::Plan {
                    plan: plan.clone(),
                    autonomy_mode: AutonomyMode::HumanMerge,
                    max_project_workitems: 2,
                    default_pool: RunnerPool::LinuxStandard,
                    base_branch: "main".into(),
                    branch_prefix: "tsf/".into(),
                    operator_login: "mikeacjones".into(),
                    prompt_rev: 1,
                    issue_body_sha256: "sha".into(),
                    plan_authorization: Some(PlanAuthorization::PolicyAuthorized {
                        planning_revision: 1,
                        plan_sha256: "plan-sha-1".into(),
                        approved_child_issue_numbers: vec![],
                    }),
                },
            })
            .await
            .expect("publish_decompose_effects empty auth");
        assert!(
            pub_empty.frontier_started.is_empty(),
            "empty approved_child_issue_numbers must promote ZERO children"
        );
        assert!(launched.lock().unwrap().is_empty());

        // 1. PolicyAuthorized with concrete child numbers on a Rung-0 HumanMerge Project promotes
        //    ONLY unblocked #101 to tsf:ready AFTER blocked_by edge is wired, while launched child
        //    retains HumanMerge!
        let auth = PlanAuthorization::PolicyAuthorized {
            planning_revision: 1,
            plan_sha256: "plan-sha-1".into(),
            approved_child_issue_numbers: vec![101, 102],
        };
        let approve_out = exec
            .approve_decompose_plan(ApproveDecomposePlanInput {
                run_id: RunId::from_parts(1000, 1),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                plan_authorization: Some(auth.clone()),
                max_parallel_tickets: Some(2),
                already_dispatched_issue_numbers: vec![],
            })
            .await
            .expect("approve_decompose_plan");

        assert_eq!(approve_out.started_frontier_issue_numbers, vec![101]);
        {
            let st = gh_state.lock().unwrap();
            let blocked_pos = st
                .events
                .iter()
                .position(|e| e.starts_with("blocked_by:#102<-"))
                .expect("blocked_by edge recorded");
            let ready_pos = st
                .events
                .iter()
                .position(|e| e == "add_labels:#101:[\"tsf:ready\"]")
                .expect("tsf:ready added to #101");
            assert!(
                blocked_pos < ready_pos,
                "blocked_by MUST be wired before promoting tsf:ready: {:?}",
                st.events
            );
            assert!(
                !st.issues[&102].labels.iter().any(|l| l == "tsf:ready"),
                "blocked child #102 must NOT receive tsf:ready prematurely"
            );
        }
        {
            let started = launched.lock().unwrap();
            assert_eq!(started.len(), 1);
            assert_eq!(started[0].autonomy_mode, AutonomyMode::HumanMerge);
        }

        // 2. Reconcile with an OPEN PR -> merge_verified == false, #102 NOT launched!
        gh_state.lock().unwrap().prs.insert(
            201,
            ReviewPullRequestDetail {
                number: 201,
                node_id: "pr-201".into(),
                title: "PR 201".into(),
                body: "Closes #101".into(),
                state: "open".into(),
                draft: false,
                mergeable: Some(true),
                html_url: None,
                author_login: "bot".into(),
                author_is_bot: true,
                labels: vec![],
                requested_reviewers: vec![],
                head_ref: "tsf/issue-101".into(),
                head_sha: "head-101".into(),
                base_ref: "main".into(),
                base_sha: "base-0".into(),
            },
        );
        merge_statuses.lock().unwrap().insert(
            201,
            PullRequestMergeStatus {
                pr_number: 201,
                state: "open".into(),
                merged: false,
                merged_at: None,
                merge_commit_sha: None,
                base_ref: "main".into(),
                head_ref: "tsf/issue-101".into(),
                body: "Closes #101".into(),
            },
        );
        let rec_open = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(2000, 2),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: Some(101),
                merged_pr_number: Some(201),
                merged_commit_sha: None,
                plan_authorization: auth.clone(),
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![101],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile open");
        assert!(!rec_open.merge_verified);
        assert!(rec_open.verified_merged_child_issues.is_empty());
        assert!(rec_open.started_frontier_issue_numbers.is_empty());

        // 2b. Closed-but-UNMERGED PR (`state=closed, merged=false`) + manually closed issue #101
        //     MUST NOT verify merge, MUST NOT unblock #102, and MUST NOT list #101 as verified merged!
        {
            let mut st = gh_state.lock().unwrap();
            st.prs.get_mut(&201).unwrap().state = "closed".into();
            st.issues.get_mut(&101).unwrap().state = "closed".into();
        }
        {
            let mut ms = merge_statuses.lock().unwrap();
            let entry = ms.get_mut(&201).unwrap();
            entry.state = "closed".into();
            entry.merged = false;
            entry.merge_commit_sha = None;
        }
        let rec_closed_unmerged = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(2100, 21),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: Some(101),
                merged_pr_number: Some(201),
                merged_commit_sha: None,
                plan_authorization: auth.clone(),
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![101],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile closed unmerged");
        assert!(!rec_closed_unmerged.merge_verified);
        assert!(rec_closed_unmerged.verified_merged_child_issues.is_empty());
        assert!(rec_closed_unmerged.started_frontier_issue_numbers.is_empty());

        // 2c. Reconcile triggered without a PR (e.g. manually closed issue #101) MUST NOT unblock #102!
        let rec_manual_close = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(2200, 22),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: None,
                merged_pr_number: None,
                merged_commit_sha: None,
                plan_authorization: auth.clone(),
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![101],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile manual close");
        assert!(
            rec_manual_close.verified_merged_child_issues.is_empty(),
            "manually closed issue #101 must NOT be treated as verified merged"
        );
        assert!(
            rec_manual_close.started_frontier_issue_numbers.is_empty(),
            "manually closed issue #101 without merged PR must NOT unblock downstream #102"
        );
        assert_eq!(rec_manual_close.blocked_issue_numbers, vec![102]);

        // 2d. Merged PR for an UNRELATED child issue (#999) MUST fail closed for #101!
        {
            let mut st = gh_state.lock().unwrap();
            st.prs.get_mut(&201).unwrap().head_ref = "tsf/issue-999".into();
            st.prs.get_mut(&201).unwrap().body = "Fixes #999".into();
        }
        {
            let mut ms = merge_statuses.lock().unwrap();
            let entry = ms.get_mut(&201).unwrap();
            entry.merged = true;
            entry.merged_at = Some("2026-12-19T12:00:00Z".into());
            entry.merge_commit_sha = Some("abcdef1234567890abcdef1234567890abcdef12".into());
            entry.head_ref = "tsf/issue-999".into();
            entry.body = "Fixes #999".into();
        }
        let rec_wrong_child = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(2300, 23),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: Some(101),
                merged_pr_number: Some(201),
                merged_commit_sha: Some("abcdef1234567890abcdef1234567890abcdef12".into()),
                plan_authorization: auth.clone(),
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![101],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile wrong child");
        assert!(!rec_wrong_child.merge_verified);
        assert!(rec_wrong_child.verified_merged_child_issues.is_empty());

        // 3. Verified merged PR #201 on default branch `main` with valid merge_commit_sha &
        //    matching child issue #101 -> #102 unblocks & launches with HumanMerge!
        {
            let mut st = gh_state.lock().unwrap();
            st.prs.get_mut(&201).unwrap().head_ref = "tsf/issue-101".into();
            st.prs.get_mut(&201).unwrap().body = "Fixes #101".into();
        }
        {
            let mut ms = merge_statuses.lock().unwrap();
            let entry = ms.get_mut(&201).unwrap();
            entry.head_ref = "tsf/issue-101".into();
            entry.body = "Fixes #101".into();
        }
        let rec_merged = exec
            .reconcile_feature_frontier(ReconcileFeatureFrontierInput {
                run_id: RunId::from_parts(3000, 3),
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                owner: "o".into(),
                repo: "r".into(),
                parent_issue_number: 50,
                merged_child_issue_number: Some(101),
                merged_pr_number: Some(201),
                merged_commit_sha: Some("abcdef1234567890abcdef1234567890abcdef12".into()),
                plan_authorization: auth,
                autonomy_mode: AutonomyMode::HumanMerge,
                max_project_workitems: 2,
                max_parallel_tickets: Some(2),
                default_pool: RunnerPool::LinuxStandard,
                base_branch: "main".into(),
                branch_prefix: "tsf/".into(),
                operator_login: "mikeacjones".into(),
                already_dispatched_issue_numbers: vec![101],
                parked_branch_issue_numbers: vec![],
                verified_merged_issue_numbers: vec![],
            })
            .await
            .expect("reconcile merged");
        assert!(rec_merged.merge_verified);
        assert_eq!(rec_merged.verified_merged_child_issues, vec![101]);
        assert_eq!(rec_merged.started_frontier_issue_numbers, vec![102]);
        {
            let started = launched.lock().unwrap();
            assert_eq!(started.len(), 2);
            assert_eq!(started[1].workitem_id, "workitem/o/r/issue/102");
            assert_eq!(started[1].autonomy_mode, AutonomyMode::HumanMerge);
        }
    }

    #[tokio::test]
    async fn live_verify_human_blocker_handles_every_verification_requirement_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let ledger = Arc::new(Mutex::new(
            RunsLedger::open_in_memory().expect("in-memory ledger"),
        ));
        let gh_state = Arc::new(Mutex::new(MockGhState::default()));
        let secrets = Arc::new(InMemorySecretStore::new());
        let doctor_results = Arc::new(Mutex::new(BTreeMap::new()));
        let command_results = Arc::new(Mutex::new(BTreeMap::new()));

        let exec = LiveDecomposeExecutor::new(LiveDecomposeConfig {
            state_dir: tmp.path().to_path_buf(),
            ledger,
            github: Arc::new(MockGh { st: gh_state }),
            trigger_client: None,
            ops_sink: None,
        })
        .with_secret_store(Arc::clone(&secrets) as Arc<dyn SecretStore>)
        .with_doctor_check_probe(Arc::new(MockDoctorProbe {
            results: Arc::clone(&doctor_results),
        }))
        .with_command_probe_runner(Arc::new(MockCommandProbe {
            results: Arc::clone(&command_results),
        }));

        let mk_blocker = |id: &str, kind: HumanOnlyBlockerKind, req: VerificationRequirement| {
            HumanOnlyBlocker {
                blocker_id: id.into(),
                feature_id: "feat-1".into(),
                workitem_id: "workitem/o/r/issue/50".into(),
                kind,
                summary: "Needs host action".into(),
                required_action: "Complete action".into(),
                verification: req,
                planning_revision: 1,
                created_at_ms: 1000,
            }
        };

        // 1. CredentialPresent: absent -> fail closed; present -> verified.
        let cred_req = VerificationRequirement::CredentialPresent {
            account: "stripe-api-key".into(),
        };
        let r1 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-cred",
                    HumanOnlyBlockerKind::MissingCredential,
                    cred_req.clone(),
                ),
                requirement: cred_req.clone(),
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: true,
            },
        )
        .await
        .unwrap();
        assert!(!r1.verified);

        secrets
            .set_secret("stripe-api-key", b"sk_live_secret_value")
            .unwrap();
        let r2 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-cred",
                    HumanOnlyBlockerKind::MissingCredential,
                    cred_req.clone(),
                ),
                requirement: cred_req,
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: false,
            },
        )
        .await
        .unwrap();
        assert!(r2.verified);
        assert!(
            !r2.detail.contains("sk_live_secret_value"),
            "must never leak secret bytes in detail"
        );

        // 2. DoctorCheckPass: Warn/Fail -> fail closed; Pass -> verified.
        let doc_req = VerificationRequirement::DoctorCheckPass {
            check_name: "codex_credentials".into(),
        };
        doctor_results
            .lock()
            .unwrap()
            .insert("codex_credentials".into(), CheckStatus::Warn);
        let r3 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-doc",
                    HumanOnlyBlockerKind::InteractiveAuthentication,
                    doc_req.clone(),
                ),
                requirement: doc_req.clone(),
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: true,
            },
        )
        .await
        .unwrap();
        assert!(!r3.verified);

        doctor_results
            .lock()
            .unwrap()
            .insert("codex_credentials".into(), CheckStatus::Pass);
        let r4 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-doc",
                    HumanOnlyBlockerKind::InteractiveAuthentication,
                    doc_req.clone(),
                ),
                requirement: doc_req,
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: false,
            },
        )
        .await
        .unwrap();
        assert!(r4.verified);

        // 3. CommandProbe: Fail -> fail closed; Pass -> verified.
        let cmd_req = VerificationRequirement::CommandProbe {
            description: "Check agy CLI auth".into(),
            probe_id: "cli_auth:agy".into(),
        };
        let r5 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-cmd",
                    HumanOnlyBlockerKind::InteractiveAuthentication,
                    cmd_req.clone(),
                ),
                requirement: cmd_req.clone(),
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: true,
            },
        )
        .await
        .unwrap();
        assert!(!r5.verified);

        command_results
            .lock()
            .unwrap()
            .insert("cli_auth:agy".into(), CheckStatus::Pass);
        let r6 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-cmd",
                    HumanOnlyBlockerKind::InteractiveAuthentication,
                    cmd_req.clone(),
                ),
                requirement: cmd_req,
                resolution_note: String::new(),
                resolved_by_principal: None,
                operator_confirmation_passed: false,
            },
        )
        .await
        .unwrap();
        assert!(r6.verified);

        // 4. OperatorConfirmation: missing note or principal -> fail closed; both present -> verified.
        let op_req = VerificationRequirement::OperatorConfirmation {
            confirmation_key: "oauth-callback-configured".into(),
        };
        let r7 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-op",
                    HumanOnlyBlockerKind::ExternalDashboardSetup,
                    op_req.clone(),
                ),
                requirement: op_req.clone(),
                resolution_note: "Configured".into(),
                resolved_by_principal: None,
                operator_confirmation_passed: true,
            },
        )
        .await
        .unwrap();
        assert!(!r7.verified, "missing resolved_by_principal must fail closed");

        let r8 = HumanBlockerVerifier::verify_human_blocker(
            &exec,
            VerifyHumanBlockerInput {
                workitem_id: "workitem/o/r/issue/50".into(),
                project_id: "proj".into(),
                blocker: mk_blocker(
                    "blk-op",
                    HumanOnlyBlockerKind::ExternalDashboardSetup,
                    op_req.clone(),
                ),
                requirement: op_req,
                resolution_note: "Configured callback URI".into(),
                resolved_by_principal: Some("mikeacjones".into()),
                operator_confirmation_passed: true,
            },
        )
        .await
        .unwrap();
        assert!(r8.verified);
    }

    #[test]
    fn pr_matches_child_issue_enforces_exact_issue_boundaries() {
        assert!(pr_matches_child_issue("tsf/issue-101-slice", "", 101));
        assert!(pr_matches_child_issue("tsf/101-foo", "", 101));
        assert!(pr_matches_child_issue("feat/bar", "Fixes #101\n", 101));
        assert!(pr_matches_child_issue("feat/bar", "closes: #101.", 101));
        assert!(pr_matches_child_issue("feat/bar", "Resolves #101", 101));
        // Must NOT false-match prefix numbers (#10 vs #101)!
        assert!(!pr_matches_child_issue("tsf/issue-101", "", 10));
        assert!(!pr_matches_child_issue("feat/bar", "Fixes #101", 10));
        assert!(!pr_matches_child_issue("tsf/issue-999", "Fixes #999", 101));
    }
}
