//! Ephemeral black-box `RunWorkflow` (`run/<ulid>`) executing one Task on one
//! disposable Runner or maintenance activity, publishing effects on `orchestrator`,
//! and releasing coordinator leases in its `finally` path (ADR-0003, ADR-0008).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::common::error::{IncomingError, TimeoutType};
use temporalio_workflow::{
    ActivityCancellationType, ActivityCloseTimeouts, ActivityExecutionError, ActivityOptions,
    RetryPolicy, SignalWorkflowOptions, SyncWorkflowContext, WorkflowCancellationToken,
    WorkflowContext, WorkflowResult,
};
use tsf_policy::capacity::{
    CliSlotKind, DEFAULT_MAX_PROJECT_WORKITEMS, LeasePriority, LeaseRequest,
    parse_runner_pool_name, pool_ram_gib,
};
use tsf_policy::config::{AutonomyMode, RunnerPool};
use tsf_policy::contract::VerificationContract;
use tsf_policy::execution_plan::ResolvedExecutionPlan;
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::feature::{validate_arbiter_challenger_identity, validate_arbiter_cross_family};
use tsf_policy::harness::{
    HarnessKind, RoutingPolicyVersion, RoutingTier, UsageStats, fallback_cli_slot_for_policy,
    preferred_cli_slot_for_policy,
};
use tsf_policy::id::RunId;
use tsf_policy::identity::{GitHostId, PullRequestRef, RepositoryRef};
use tsf_policy::mcp::{AgentTaskRole, ChangeKind};
use tsf_policy::review::infer_coding_model_family;
use tsf_policy::triage::RunnerFailureKind;
use tsf_policy::trigger::CheckoutTarget;

use crate::activities::{
    BrokerContextSnapshot, ExecuteAdversarialStage1Input, ExecuteAdversarialStage1Output,
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteCheckRunInput, ExecuteCheckRunOutput,
    ExecutionPlanTaskKind, MaintenanceActivities, OrchestratorActivities,
    PruneCachesAndArchivesInput, PublishRunEffectsInput, ReapOrphanRunInput,
    ReconcileOrphanResourcesInput, ReplayMissedWebhooksInput, ResolveExecutionPlanInput,
    ResolveExecutionPlanOutput, RunHotBackupsInput, RunnerActivities,
};
use crate::coordinator::{
    ActiveLease, COORDINATOR_STAGE_PRIORITY_PATCH, CapacityCoordinatorWorkflow,
    ReleaseAgentLeaseRequest, StagedLeaseRequest,
};
use crate::{
    ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE, RUNNER_MACOS_TASK_QUEUE, WorkflowTimingConfig,
};

/// Temporal patch ID activating `RoutingPolicyVersion::NeonAstraHighV2` (Gemini 4 Neon High +
/// Codex Astra 6.3 High, dropping Claude from active factory routing) while keeping
/// `codex-astra-routing-v1` and legacy dual-CLI histories replay-safe.
pub const CODEX_ASTRA_HIGH_ROUTING_PATCH: &str = "codex-astra-high-routing-v2";

/// Temporal patch ID activating `RoutingPolicyVersion::NeonClaudeOpus56MediumV3` (Gemini 4 Neon
/// High + Claude Opus 5.6 Medium, switching off Codex back to Claude) while keeping
/// `codex-astra-high-routing-v2`, `codex-astra-routing-v1`, and legacy dual-CLI histories
/// 100% replay-safe.
pub const NEON_CLAUDE_OPUS_5_6_MEDIUM_ROUTING_PATCH: &str =
    "neon-claude-opus-5-6-medium-routing-v3";

/// Temporal patch ID activating Phase 4C `ResolveExecutionPlan` recording before capacity
/// admission, resource-group admission, and bounded `StaleExecutionPlan` re-admission
/// (Spec §3.3, ADR-0021).
pub const P4C_RESOLVED_EXECUTION_PLAN_PATCH: &str = "p4c_resolved_execution_plan_v1";

/// Temporal patch ID activating `ResolveExecutionPlan` before capacity admission for
/// `RunTaskKind::AdversarialStage1` so Stage-1 0-token adversarial checks run on the
/// exact verified `host.toml` runner platform/image admitted for the repo (Fix #43).
pub const ADVERSARIAL_STAGE1_RESOLVED_EXECUTION_PLAN_PATCH: &str =
    "fix-adversarial-stage1-resolved-execution-plan-v1";

/// ApplicationFailure `type_name` emitted by Runner activities when live platform/image
/// revisions drift from the admitted `ResolvedExecutionPlan` (Spec §3.3).
pub const STALE_EXECUTION_PLAN_ERROR_TYPE: &str = "StaleExecutionPlan";

/// Maximum bounded re-admission attempts when a Runner fails closed with `StaleExecutionPlan`.
pub const MAX_STALE_EXECUTION_PLAN_READMISSIONS: usize = 2;

/// Build a provider-agnostic [`CheckoutTarget::PullRequestHead`] so workflows never emit
/// vendor-specific refspecs (ADR-0020, Spec §2.2).
pub fn pr_head_checkout_target(
    owner: &str,
    repo: &str,
    pr_number: u64,
    expected_sha: Option<String>,
) -> CheckoutTarget {
    pr_head_checkout_target_for_host(None, owner, repo, pr_number, expected_sha)
}

/// Construct a provider-qualified pull-request head [`CheckoutTarget`] for `git_host`
/// (falling back to `github` when `git_host` is `None` or invalid for legacy compatibility).
pub fn pr_head_checkout_target_for_host(
    git_host: Option<&str>,
    owner: &str,
    repo: &str,
    pr_number: u64,
    expected_sha: Option<String>,
) -> CheckoutTarget {
    let resolved_host = git_host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|h| GitHostId::new(h).ok())
        .unwrap_or_else(GitHostId::github);
    CheckoutTarget::PullRequestHead {
        pull_request: PullRequestRef {
            repository: RepositoryRef {
                git_host: resolved_host,
                repository: format!("{owner}/{repo}"),
                web_url: None,
            },
            pull_request_id: pr_number.to_string(),
            display_key: format!("#{pr_number}"),
            web_url: None,
        },
        expected_sha,
    }
}

/// Input payload for executing a deterministic `Check` Brake Run inside `RunWorkflow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunCheckTaskInput {
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub head_sha: String,
    #[serde(default)]
    pub base_sha: Option<String>,
    #[serde(default)]
    pub pr_number: Option<u64>,
    #[serde(default)]
    pub is_base_check: bool,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub timeout_minutes: Option<u32>,
    #[serde(default)]
    pub extra_refspecs: Vec<String>,
    /// Provider-agnostic checkout target resolved to provider fetch refspecs strictly inside `tsf-adapters`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkout_target: Option<CheckoutTarget>,
    #[serde(default = "default_p1")]
    pub priority: LeasePriority,
    #[serde(default = "default_max_project_workitems")]
    pub max_project_workitems: u32,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
    #[serde(default = "default_autonomy_mode")]
    pub autonomy_mode: AutonomyMode,
    #[serde(default)]
    pub climb_name: Option<String>,
    /// Optional pre-resolved immutable execution plan (e.g., from parent `WorkItemWorkflow` for
    /// a `.tsf.toml` v2 Check group, Spec §3.2, §3.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_plan: Option<ResolvedExecutionPlan>,
    /// Optional `.tsf.toml` v2 Check group name executed atomically by this Run (Spec §3.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_group_name: Option<String>,
    /// Optional pinned config source ref (e.g., `"tsf-primary-config:<tag_sha>"`) preserved across
    /// `StaleExecutionPlan` re-admission for clean-room public release checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_source_ref: Option<String>,
}

const fn default_linux_standard() -> RunnerPool {
    RunnerPool::LinuxStandard
}

const fn default_autonomy_mode() -> AutonomyMode {
    AutonomyMode::HumanMerge
}

const fn default_p1() -> LeasePriority {
    LeasePriority::P1
}

const fn default_max_project_workitems() -> u32 {
    DEFAULT_MAX_PROJECT_WORKITEMS
}

const fn default_p3() -> LeasePriority {
    LeasePriority::P3
}

/// Input payload for executing a headless CLI Agent Run inside `RunWorkflow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunAgentTaskInput {
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub role: AgentTaskRole,
    pub tier: RoutingTier,
    pub base_sha: String,
    #[serde(default)]
    pub head_sha: Option<String>,
    pub system_prompt: String,
    pub prompt: String,
    #[serde(default)]
    pub context_markdown: Option<String>,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub timeout_minutes: Option<u32>,
    #[serde(default)]
    pub extra_refspecs: Vec<String>,
    /// Provider-agnostic checkout target resolved to provider fetch refspecs strictly inside `tsf-adapters`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkout_target: Option<CheckoutTarget>,
    #[serde(default)]
    pub immutable_globs: Vec<String>,
    #[serde(default)]
    pub max_screenshots: Option<u32>,
    #[serde(default)]
    pub agy_in_flight: u32,
    #[serde(default)]
    pub claude_in_flight: u32,
    /// Coordinator CLI slot requested for this Agent Run (`None` derives from `preferred_cli_slot(tier)`).
    #[serde(default)]
    pub cli_slot: Option<CliSlotKind>,
    /// Supplemental Work item context forwarded to `HostMcpBroker::{get_context, get_check_log}`.
    #[serde(default)]
    pub broker_context: Box<BrokerContextSnapshot>,
    #[serde(default = "default_p3")]
    pub priority: LeasePriority,
    #[serde(default = "default_max_project_workitems")]
    pub max_project_workitems: u32,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default = "default_autonomy_mode")]
    pub autonomy_mode: AutonomyMode,
    /// Optional pre-resolved immutable execution plan (Spec §3.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_plan: Option<ResolvedExecutionPlan>,
}

/// Input payload for executing Stage-1 `0`-token `Adversarial verification` inside `RunWorkflow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunAdversarialStage1TaskInput {
    pub owner: String,
    pub repo: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_host: Option<String>,
    pub base_sha: String,
    pub head_sha: String,
    #[serde(default = "default_linux_standard")]
    pub pool: RunnerPool,
    #[serde(default)]
    pub timeout_minutes: Option<u32>,
    #[serde(default)]
    pub extra_refspecs: Vec<String>,
    /// Provider-agnostic checkout target resolved to provider fetch refspecs strictly inside `tsf-adapters`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkout_target: Option<CheckoutTarget>,
    #[serde(default = "default_p1")]
    pub priority: LeasePriority,
    #[serde(default = "default_max_project_workitems")]
    pub max_project_workitems: u32,
    #[serde(default)]
    pub verification_contract: Option<VerificationContract>,
    #[serde(default)]
    pub contract_sha256: Option<String>,
    #[serde(default)]
    pub change_kind_hint: Option<ChangeKind>,
    #[serde(default = "default_autonomy_mode")]
    pub autonomy_mode: AutonomyMode,
    /// Optional pre-resolved immutable execution plan (Fix #43).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_plan: Option<ResolvedExecutionPlan>,
}

/// Concrete activity work performed by one `RunWorkflow` execution (`run/<ulid>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RunTaskKind {
    RunnerStep { task_queue: String, payload: String },
    Check(RunCheckTaskInput),
    AdversarialStage1(RunAdversarialStage1TaskInput),
    Agent(RunAgentTaskInput),
    HotBackups(RunHotBackupsInput),
    WebhookReplay(ReplayMissedWebhooksInput),
    ReconcileOrphans(ReconcileOrphanResourcesInput),
    PruneCachesAndArchives(PruneCachesAndArchivesInput),
}

/// Input to `RunWorkflow` (`run/<ulid>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunWorkflowInput {
    pub run_id: RunId,
    #[serde(default)]
    pub workitem_id: Option<String>,
    pub project_id: String,
    pub task_kind: RunTaskKind,
    #[serde(default)]
    pub coordinator_workflow_id: Option<String>,
    #[serde(default)]
    pub timing: WorkflowTimingConfig,
}

/// Terminal outcome returned by `RunWorkflow` (`run/<ulid>`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunWorkflowOutput {
    pub run_id: RunId,
    pub succeeded: bool,
    pub effects_published: bool,
    pub lease_released: bool,
    pub reaped_on_drain: bool,
    pub runner_output: Option<String>,
    pub error_summary: Option<String>,
    #[serde(default)]
    pub check_outcome: Option<ExecuteCheckRunOutput>,
    #[serde(default)]
    pub agent_outcome: Option<ExecuteAgentRunOutput>,
    #[serde(default)]
    pub adversarial_stage1_outcome: Option<ExecuteAdversarialStage1Output>,
    #[serde(default)]
    pub cancelled: bool,
    /// Actual final admitted `platform_id` executed by this Run (reflecting any
    /// `StaleExecutionPlan` re-admission, Spec §3.3).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executed_platform_id: Option<String>,
}

/// Payload delivered by `CapacityCoordinatorWorkflow` when a Run's capacity lease is
/// admitted under a redirected fallback CLI slot (e.g. `agy -> claude`, `#74`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseGrantNotice {
    pub run_id: RunId,
    #[serde(default)]
    pub cli_slot: Option<CliSlotKind>,
}

/// Ephemeral single-Run workflow (`run/<ulid>`). Never waits for humans.
#[workflow]
#[derive(Default)]
pub struct RunWorkflow {
    lease_granted: bool,
    granted_cli_slot: Option<CliSlotKind>,
}

fn fallback_cli_slot_for(
    tier: RoutingTier,
    policy: RoutingPolicyVersion,
    preferred: CliSlotKind,
) -> Option<CliSlotKind> {
    fallback_cli_slot_for_policy(tier, policy, preferred)
}

fn task_queue_for_pool(pool: RunnerPool) -> &'static str {
    match pool {
        RunnerPool::LinuxStandard | RunnerPool::LinuxHeavy => RUNNER_LINUX_TASK_QUEUE,
        RunnerPool::MacosXcode => RUNNER_MACOS_TASK_QUEUE,
    }
}

enum LeaseAcquireOutcome {
    Acquired,
    Cancelled,
    SignalFailed(String),
}

/// Request a capacity lease from `CapacityCoordinatorWorkflow` and await `lease_granted`.
///
/// Explicitly handles `request_lease` signal failures (returning `SignalFailed` instead of hanging
/// forever awaiting `lease_granted`), and cancels the waiter via a detached token if the Run is
/// cancelled while queued.
async fn acquire_coordinator_lease(
    ctx: &mut WorkflowContext<RunWorkflow>,
    coord_id: &str,
    lease_req: LeaseRequest,
    stage: Option<&str>,
) -> LeaseAcquireOutcome {
    let run_id = lease_req.run_id;
    let effective_stage = if stage.is_some() && ctx.patched(COORDINATOR_STAGE_PRIORITY_PATCH) {
        stage.map(str::to_string)
    } else {
        None
    };
    let signal_res = ctx
        .external_workflow(coord_id.to_string(), None)
        .signal(
            CapacityCoordinatorWorkflow::request_lease,
            StagedLeaseRequest {
                lease: lease_req,
                stage: effective_stage,
            },
            SignalWorkflowOptions::default(),
        )
        .await;

    if let Err(err) = signal_res {
        if ctx.cancellation_token().is_cancelled() {
            return LeaseAcquireOutcome::Cancelled;
        }
        return LeaseAcquireOutcome::SignalFailed(format!(
            "failed to signal coordinator '{coord_id}' request_lease: {err}"
        ));
    }

    if ctx.wait_condition(|s| s.lease_granted).await.is_err() {
        let detached = WorkflowCancellationToken::new();
        let _ = ctx
            .external_workflow(coord_id.to_string(), None)
            .signal(
                CapacityCoordinatorWorkflow::cancel_lease_request,
                run_id,
                SignalWorkflowOptions::builder()
                    .cancellation_token(detached)
                    .build(),
            )
            .await;
        return LeaseAcquireOutcome::Cancelled;
    }

    LeaseAcquireOutcome::Acquired
}

/// Always release a held coordinator capacity lease using a detached cancellation token.
async fn release_coordinator_lease(
    ctx: &mut WorkflowContext<RunWorkflow>,
    coordinator_workflow_id: Option<&str>,
    run_id: RunId,
) -> bool {
    let Some(coord_id) = coordinator_workflow_id else {
        return false;
    };
    let detached = WorkflowCancellationToken::new();
    let _ = ctx
        .external_workflow(coord_id.to_string(), None)
        .signal(
            CapacityCoordinatorWorkflow::release_lease,
            run_id,
            SignalWorkflowOptions::builder()
                .cancellation_token(detached)
                .build(),
        )
        .await;
    true
}

/// Release a held Agent Run capacity lease while reporting the actually-executed CLI slot so
/// `CapacityCoordinatorWorkflow` routes subsequent runs onto the active fallback CLI (`#74`).
async fn release_agent_coordinator_lease(
    ctx: &mut WorkflowContext<RunWorkflow>,
    coord_id: &str,
    req: ReleaseAgentLeaseRequest,
) -> bool {
    let detached = WorkflowCancellationToken::new();
    let _ = ctx
        .external_workflow(coord_id.to_string(), None)
        .signal(
            CapacityCoordinatorWorkflow::release_agent_lease,
            req,
            SignalWorkflowOptions::builder()
                .cancellation_token(detached)
                .build(),
        )
        .await;
    true
}

/// Invoke `ReapAndClassifyOrphanRun` with a detached token after a Runner crash, OOM,
/// heartbeat timeout, `CleanupFailed`, or Stage-A drain reap (ADR-0008, ADR-0021).
async fn reap_orphan_runner_for_platform(
    ctx: &mut WorkflowContext<RunWorkflow>,
    runner_queue: &str,
    run_id: RunId,
    pool: RunnerPool,
    platform_id: Option<String>,
    error_detail: String,
) -> (RunnerFailureKind, bool) {
    let detached = WorkflowCancellationToken::new();
    let reap_opts = ActivityOptions::with_close_timeouts(
        ActivityCloseTimeouts::ScheduleAndStartToClose {
            start_to_close: Duration::from_secs(60),
            schedule_to_close: Duration::from_secs(90),
        },
    )
    .task_queue(runner_queue)
    .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
    .cancellation_token(detached)
    .build();

    match ctx
        .execute_activity(
            RunnerActivities::reap_and_classify_orphan_run,
            ReapOrphanRunInput {
                run_id,
                pool: Some(pool),
                error_detail,
                platform_id,
            },
            reap_opts,
        )
        .await
    {
        Ok(reap_out) => {
            let kind = if reap_out.container_removed {
                reap_out.failure_kind
            } else {
                RunnerFailureKind::CleanupFailed
            };
            (kind, reap_out.container_removed)
        }
        Err(_) => (RunnerFailureKind::CleanupFailed, false),
    }
}

async fn reap_orphan_runner(
    ctx: &mut WorkflowContext<RunWorkflow>,
    runner_queue: &str,
    run_id: RunId,
    pool: RunnerPool,
    error_detail: String,
) -> RunnerFailureKind {
    let detached = WorkflowCancellationToken::new();
    let reap_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(30))
        .task_queue(runner_queue)
        .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
        .cancellation_token(detached)
        .build();

    match ctx
        .execute_activity(
            RunnerActivities::reap_and_classify_orphan_run,
            ReapOrphanRunInput {
                run_id,
                pool: Some(pool),
                error_detail,
                platform_id: None,
            },
            reap_opts,
        )
        .await
    {
        Ok(reap_out) => reap_out.failure_kind,
        Err(_) => RunnerFailureKind::RunnerReaped,
    }
}

fn synthetic_check_failure(
    run_id: RunId,
    failure_kind: RunnerFailureKind,
    detail: String,
) -> ExecuteCheckRunOutput {
    ExecuteCheckRunOutput {
        run_id,
        passed: false,
        check_config_sha: String::new(),
        flaky_reruns_allowed: 0,
        failing_step: None,
        exit_code: None,
        raw_excerpt: detail,
        preflight_failure: None,
        runner_failure: Some(failure_kind),
        disk_floor_refused: None,
        duration_ms: 0,
        step_results: Vec::new(),
        archive_path: None,
        started_at_ms: 0,
        finished_at_ms: 0,
        adversarial_enabled: false,
        force_human_merge: false,
        policy_floor_relaxations: Vec::new(),
        forbidden_path_failure: None,
        climb_measurement: None,
        executed_tests: None,
        perf_guard_results: Vec::new(),
        perf_evidence: None,
        verified_companions: Vec::new(),
        check_group_name: None,
        failure_artifact_paths: Vec::new(),
    }
}

fn synthetic_agent_failure(
    run_id: RunId,
    failure_kind: RunnerFailureKind,
    detail: String,
) -> ExecuteAgentRunOutput {
    ExecuteAgentRunOutput {
        run_id,
        succeeded: false,
        harness: None,
        model: None,
        observed_model_family: None,
        rebind_cli_slot: None,
        proposal: None,
        failure_bucket: Some(FailureBucket::RunnerFault),
        fault_code: Some(failure_kind.fault_code()),
        error_detail: Some(detail),
        quota_exhausted_reset_ms: None,
        runner_failure: Some(failure_kind),
        disk_floor_refused: None,
        bundle_path: None,
        proposal_path: None,
        transcript_path: None,
        hooks_path: None,
        manifest_path: None,
        staged_artifact_ids: Vec::new(),
        discoveries_recorded: 0,
        num_turns: 0,
        usage: UsageStats::default(),
        duration_ms: 0,
        started_at_ms: 0,
        finished_at_ms: 0,
    }
}

fn synthetic_adversarial_failure(
    run_id: RunId,
    failure_kind: RunnerFailureKind,
    detail: String,
) -> ExecuteAdversarialStage1Output {
    ExecuteAdversarialStage1Output {
        run_id,
        passed: false,
        evaluated_change_kind: ChangeKind::Bugfix,
        untested_exempt: false,
        base_executed_tests: None,
        head_executed_tests: None,
        red_on_base_exit_code: None,
        red_on_base_classification: None,
        deleted_assertions: Vec::new(),
        newly_added_skips: Vec::new(),
        transplanted_test_paths: Vec::new(),
        expect_fail_on_base_results: Vec::new(),
        summary: detail.clone(),
        failure_reasons: vec![detail.clone()],
        raw_excerpt: detail,
        force_human_merge: false,
        policy_floor_relaxations: Vec::new(),
        forbidden_path_failure: None,
        preflight_failure: None,
        runner_failure: Some(failure_kind),
        disk_floor_refused: None,
        archive_path: None,
        duration_ms: 0,
        started_at_ms: 0,
        finished_at_ms: 0,
        stage2_required: false,
        stage2_ui_grant: tsf_policy::adversarial::Stage2UiRuntimeToolGrant::None,
    }
}

fn cancelled_before_lease_output(run_id: RunId) -> RunWorkflowOutput {
    RunWorkflowOutput {
        run_id,
        succeeded: false,
        effects_published: false,
        lease_released: true,
        reaped_on_drain: false,
        runner_output: None,
        error_summary: Some("cancelled while queued for capacity lease".into()),
        check_outcome: None,
        agent_outcome: None,
        adversarial_stage1_outcome: None,
        cancelled: true,
        executed_platform_id: None,
    }
}

#[workflow_methods]
impl RunWorkflow {
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        input: RunWorkflowInput,
    ) -> WorkflowResult<RunWorkflowOutput> {
        match input.task_kind {
            RunTaskKind::RunnerStep {
                task_queue,
                payload,
            } => {
                // 1. Acquire lease on CapacityCoordinatorWorkflow if configured.
                if let Some(coord_id) = &input.coordinator_workflow_id {
                    let pool_enum = parse_runner_pool_name(&task_queue);
                    let lease = ActiveLease {
                        run_id: input.run_id,
                        pool: task_queue.clone(),
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        ram_gib: pool_ram_gib(pool_enum),
                        cli_slot: None,
                        priority: LeasePriority::P3,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        owner_workflow_id: None,
                        capacity_group: None,
                        memory_mib: None,
                    };
                    let _ = ctx
                        .external_workflow(coord_id.clone(), None)
                        .signal(
                            CapacityCoordinatorWorkflow::acquire_lease,
                            lease,
                            SignalWorkflowOptions::default(),
                        )
                        .await;
                }

                // 2. Execute paid Runner activity with maximum_attempts = 1 (ADR-0003).
                let runner_opts =
                    ActivityOptions::with_start_to_close_timeout(input.timing.run_timeout())
                        .task_queue(task_queue)
                        .heartbeat_timeout(input.timing.heartbeat_timeout())
                        .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                        .build();

                let runner_res = ctx
                    .execute_activity(RunnerActivities::run_step, payload, runner_opts)
                    .await;

                let (succeeded, reaped_on_drain, runner_output, error_summary, outcome_label) =
                    match runner_res {
                        Ok(out) => (true, false, Some(out.clone()), None, out),
                        Err(err) => {
                            let msg = format_error_chain(&err);
                            let reaped = matches!(
                                classify_activity_fault_code(&err),
                                Some(FaultCode::RunnerReaped | FaultCode::DrainStalled)
                            );
                            (false, reaped, None, Some(msg.clone()), msg)
                        }
                    };

                // 3. Publish Run effects on `orchestrator` (remains ACTIVE throughout Stage-A drain).
                let publish_opts =
                    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                        .task_queue(ORCHESTRATOR_TASK_QUEUE)
                        .build();

                let publish_out = ctx
                    .execute_activity(
                        OrchestratorActivities::publish_run_effects,
                        PublishRunEffectsInput {
                            run_id: input.run_id,
                            workitem_id: input.workitem_id.clone(),
                            project_id: input.project_id.clone(),
                            runner_outcome: outcome_label,
                            succeeded,
                            reaped_on_drain,
                        },
                        publish_opts,
                    )
                    .await?;

                // 4. Always release capacity lease in `finally` path using a detached token.
                let lease_released = release_coordinator_lease(
                    ctx,
                    input.coordinator_workflow_id.as_deref(),
                    input.run_id,
                )
                .await;

                Ok(RunWorkflowOutput {
                    run_id: input.run_id,
                    succeeded,
                    effects_published: publish_out.published,
                    lease_released,
                    reaped_on_drain,
                    runner_output,
                    error_summary,
                    check_outcome: None,
                    agent_outcome: None,
                    adversarial_stage1_outcome: None,
                    cancelled: false,
                    executed_platform_id: None,
                })
            }

            RunTaskKind::Check(req) => {
                if ctx.patched(P4C_RESOLVED_EXECUTION_PLAN_PATCH) {
                    let mut pre_resolved = req.resolved_plan.clone();
                    for attempt in 0..=MAX_STALE_EXECUTION_PLAN_READMISSIONS {
                        let plan = if attempt == 0
                            && let Some(p) = pre_resolved.take()
                        {
                            p
                        } else {
                            let config_source_ref = req.config_source_ref.clone().or_else(|| {
                                req.extra_refspecs
                                    .iter()
                                    .find(|r| r.starts_with("tsf-primary-config:"))
                                    .cloned()
                            });
                            let resolve_base_sha = if config_source_ref.is_some() {
                                None
                            } else {
                                req.base_sha.clone()
                            };
                            match resolve_execution_plan_activity(
                                ctx,
                                ResolveExecutionPlanInput {
                                    run_id: input.run_id,
                                    workitem_id: input.workitem_id.clone(),
                                    project_id: input.project_id.clone(),
                                    owner: Some(req.owner.clone()),
                                    repo: Some(req.repo.clone()),
                                    git_host: req.git_host.clone(),
                                    commit_sha: Some(req.head_sha.clone()),
                                    base_sha: resolve_base_sha,
                                    task_kind: ExecutionPlanTaskKind::Check,
                                    task_name: config_source_ref,
                                    check_group_name: req.check_group_name.clone(),
                                    fallback_pool: req.pool,
                                    requested_timeout_minutes: req.timeout_minutes,
                                    explicit_requirements: None,
                                },
                            )
                            .await
                            {
                                Ok(out) => {
                                    if let Some(ref target_group) = req.check_group_name {
                                        out.check_groups
                                            .into_iter()
                                            .find(|g| g.name == *target_group)
                                            .map(|g| g.plan)
                                            .unwrap_or(out.plan)
                                    } else {
                                        out.plan
                                    }
                                }
                                Err(err) => {
                                    let msg = format!(
                                        "ResolveExecutionPlan failed: {}",
                                        format_error_chain(&err)
                                    );
                                    return Ok(RunWorkflowOutput {
                                        run_id: input.run_id,
                                        succeeded: false,
                                        effects_published: false,
                                        lease_released: false,
                                        reaped_on_drain: false,
                                        runner_output: None,
                                        error_summary: Some(msg.clone()),
                                        check_outcome: Some(synthetic_check_failure(
                                            input.run_id,
                                            RunnerFailureKind::StartFailed,
                                            msg,
                                        )),
                                        agent_outcome: None,
                                        adversarial_stage1_outcome: None,
                                        cancelled: false,
                                        executed_platform_id: None,
                                    });
                                }
                            }
                        };

                        if attempt > 0 {
                            ctx.state_mut(|s| {
                                s.lease_granted = false;
                                s.granted_cli_slot = None;
                            });
                        }

                        let executed_platform_id = Some(plan.platform_id.0.clone());
                        let runner_queue = plan.task_queue.clone();
                        let capacity_group = Some(plan.capacity_group.0.clone());
                        let memory_mib = u32::try_from(plan.allocation.memory_mib).ok();

                        // 1. Request budgeted P1 lease (0 CLI slots) with admitted capacity_group + memory_mib.
                        if let Some(coord_id) = input.coordinator_workflow_id.as_deref() {
                            let lease_req = LeaseRequest {
                                run_id: input.run_id,
                                pool: req.pool,
                                cli_slot: None,
                                fallback_cli_slot: None,
                                workitem_id: input.workitem_id.clone(),
                                project_id: input.project_id.clone(),
                                max_project_workitems: req.max_project_workitems,
                                priority: req.priority,
                                maintenance_barrier: false,
                                trusted_macos_release: false,
                                capacity_group,
                                memory_mib,
                            };
                            match acquire_coordinator_lease(ctx, coord_id, lease_req, Some("check"))
                                .await
                            {
                                LeaseAcquireOutcome::Acquired => {}
                                LeaseAcquireOutcome::Cancelled => {
                                    return Ok(cancelled_before_lease_output(input.run_id));
                                }
                                LeaseAcquireOutcome::SignalFailed(err_msg) => {
                                    return Ok(RunWorkflowOutput {
                                        run_id: input.run_id,
                                        succeeded: false,
                                        effects_published: false,
                                        lease_released: false,
                                        reaped_on_drain: false,
                                        runner_output: None,
                                        error_summary: Some(err_msg.clone()),
                                        check_outcome: Some(synthetic_check_failure(
                                            input.run_id,
                                            RunnerFailureKind::StartFailed,
                                            err_msg,
                                        )),
                                        agent_outcome: None,
                                        adversarial_stage1_outcome: None,
                                        cancelled: false,
                                        executed_platform_id: None,
                                    });
                                }
                            }
                        }

                        // 2. Execute clean-room `ExecuteCheckRun` on admitted plan task_queue.
                        let check_input = ExecuteCheckRunInput {
                            run_id: input.run_id,
                            workitem_id: input.workitem_id.clone(),
                            project_id: input.project_id.clone(),
                            owner: req.owner.clone(),
                            repo: req.repo.clone(),
                            git_host: req.git_host.clone(),
                            head_sha: req.head_sha.clone(),
                            base_sha: req.base_sha.clone(),
                            pr_number: req.pr_number,
                            is_base_check: req.is_base_check,
                            pool: req.pool,
                            timeout_minutes: plan.timeout_minutes.or(req.timeout_minutes),
                            extra_refspecs: req.extra_refspecs.clone(),
                            checkout_target: req.checkout_target.clone(),
                            verification_contract: req.verification_contract.clone(),
                            autonomy_mode: req.autonomy_mode,
                            climb_name: req.climb_name.clone(),
                            resolved_plan: Some(plan),
                            check_group_name: req.check_group_name.clone(),
                        };

                        let base_s2c = input.timing.run_timeout();
                        let expanded_s2c = runner_activity_start_to_close_timeout(
                            base_s2c,
                            check_input.resolved_plan.as_ref().and_then(|p| p.timeout_minutes),
                        );
                        let effective_s2c = if expanded_s2c > base_s2c
                            && ctx.patched("fix-runner-start-to-close-headroom-v1")
                        {
                            expanded_s2c
                        } else {
                            base_s2c
                        };
                        let check_opts = ActivityOptions::with_start_to_close_timeout(
                            effective_s2c,
                        )
                        .task_queue(runner_queue.clone())
                        .heartbeat_timeout(input.timing.heartbeat_timeout())
                        .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                        .cancellation_type(ActivityCancellationType::WaitCancellationCompleted)
                        .build();

                        let check_res = ctx
                            .execute_activity(
                                RunnerActivities::execute_check_run,
                                check_input,
                                check_opts,
                            )
                            .await;

                        if let Err(ref err) = check_res
                            && !ctx.cancellation_token().is_cancelled()
                            && is_stale_execution_plan_error(err)
                        {
                            let lease_released = release_coordinator_lease(
                                ctx,
                                input.coordinator_workflow_id.as_deref(),
                                input.run_id,
                            )
                            .await;
                            if attempt < MAX_STALE_EXECUTION_PLAN_READMISSIONS {
                                continue;
                            }
                            let msg = format!(
                                "StaleExecutionPlan persisted after {MAX_STALE_EXECUTION_PLAN_READMISSIONS} re-admissions: {}",
                                format_error_chain(err)
                            );
                            return Ok(RunWorkflowOutput {
                                run_id: input.run_id,
                                succeeded: false,
                                effects_published: false,
                                lease_released,
                                reaped_on_drain: false,
                                runner_output: None,
                                error_summary: Some(msg.clone()),
                                check_outcome: Some(synthetic_check_failure(
                                    input.run_id,
                                    RunnerFailureKind::StartFailed,
                                    msg,
                                )),
                                agent_outcome: None,
                                adversarial_stage1_outcome: None,
                                cancelled: false,
                                executed_platform_id: None,
                            });
                        }

                        let cleanup_reconcile_v1 = ctx.patched("p4d_cleanup_failed_reconcile_v1");
                        let (
                            succeeded,
                            reaped_on_drain,
                            cancelled,
                            check_outcome,
                            error_summary,
                            cleanup_confirmed,
                        ) = match check_res {
                            Ok(mut out) => {
                                if cleanup_reconcile_v1
                                    && out.runner_failure == Some(RunnerFailureKind::CleanupFailed)
                                {
                                    let (_kind, removed) = reap_orphan_runner_for_platform(
                                        ctx,
                                        &runner_queue,
                                        input.run_id,
                                        req.pool,
                                        executed_platform_id.clone(),
                                        out.raw_excerpt.clone(),
                                    )
                                    .await;
                                    if !removed {
                                        out.runner_failure = Some(RunnerFailureKind::CleanupFailed);
                                    }
                                    let err_msg = out.raw_excerpt.clone();
                                    (false, false, false, Some(out), Some(err_msg), removed)
                                } else {
                                    let ok = out.passed;
                                    (ok, false, false, Some(out), None, true)
                                }
                            }
                            Err(err) => {
                                if ctx.cancellation_token().is_cancelled() {
                                    let removed = if cleanup_reconcile_v1 {
                                        reap_orphan_runner_for_platform(
                                            ctx,
                                            &runner_queue,
                                            input.run_id,
                                            req.pool,
                                            executed_platform_id.clone(),
                                            "cancelled: superseded head_sha".into(),
                                        )
                                        .await
                                        .1
                                    } else {
                                        true
                                    };
                                    (
                                        false,
                                        false,
                                        true,
                                        None,
                                        Some("cancelled: superseded head_sha".into()),
                                        removed,
                                    )
                                } else {
                                    let msg = format_error_chain(&err);
                                    let reaped = matches!(
                                        classify_activity_fault_code(&err),
                                        Some(FaultCode::RunnerReaped | FaultCode::DrainStalled)
                                    );
                                    let (failure_kind, removed) = if cleanup_reconcile_v1 {
                                        let (kind, removed) = reap_orphan_runner_for_platform(
                                            ctx,
                                            &runner_queue,
                                            input.run_id,
                                            req.pool,
                                            executed_platform_id.clone(),
                                            msg.clone(),
                                        )
                                        .await;
                                        let eff_kind = if removed {
                                            kind
                                        } else {
                                            RunnerFailureKind::CleanupFailed
                                        };
                                        (eff_kind, removed)
                                    } else {
                                        (
                                            reap_orphan_runner(
                                                ctx,
                                                &runner_queue,
                                                input.run_id,
                                                req.pool,
                                                msg.clone(),
                                            )
                                            .await,
                                            true,
                                        )
                                    };
                                    let synth_out = synthetic_check_failure(
                                        input.run_id,
                                        failure_kind,
                                        msg.clone(),
                                    );
                                    (false, reaped, false, Some(synth_out), Some(msg), removed)
                                }
                            }
                        };

                        // 3. Release capacity lease ONLY when Runner cleanup is confirmed so
                        //    `CapacityCoordinatorWorkflow` never double-admits while a live VM remains.
                        let lease_released = if cleanup_confirmed {
                            release_coordinator_lease(
                                ctx,
                                input.coordinator_workflow_id.as_deref(),
                                input.run_id,
                            )
                            .await
                        } else {
                            false
                        };

                        return Ok(RunWorkflowOutput {
                            run_id: input.run_id,
                            succeeded,
                            effects_published: false,
                            lease_released,
                            reaped_on_drain,
                            runner_output: None,
                            error_summary,
                            check_outcome,
                            agent_outcome: None,
                            adversarial_stage1_outcome: None,
                            cancelled,
                            executed_platform_id,
                        });
                    }
                    unreachable!("stale execution plan re-admission loop always returns");
                }

                let runner_queue = task_queue_for_pool(req.pool);

                // 1. Request budgeted P1 lease (0 CLI slots) from CapacityCoordinatorWorkflow.
                if let Some(coord_id) = input.coordinator_workflow_id.as_deref() {
                    let lease_req = LeaseRequest {
                        run_id: input.run_id,
                        pool: req.pool,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        max_project_workitems: req.max_project_workitems,
                        priority: req.priority,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        capacity_group: None,
                        memory_mib: None,
                    };
                    match acquire_coordinator_lease(ctx, coord_id, lease_req, Some("check")).await {
                        LeaseAcquireOutcome::Acquired => {}
                        LeaseAcquireOutcome::Cancelled => {
                            return Ok(cancelled_before_lease_output(input.run_id));
                        }
                        LeaseAcquireOutcome::SignalFailed(err_msg) => {
                            return Ok(RunWorkflowOutput {
                                run_id: input.run_id,
                                succeeded: false,
                                effects_published: false,
                                lease_released: false,
                                reaped_on_drain: false,
                                runner_output: None,
                                error_summary: Some(err_msg.clone()),
                                check_outcome: Some(synthetic_check_failure(
                                    input.run_id,
                                    RunnerFailureKind::StartFailed,
                                    err_msg,
                                )),
                                agent_outcome: None,
                                adversarial_stage1_outcome: None,
                                cancelled: false,
                                executed_platform_id: None,
                            });
                        }
                    }
                }

                // 2. Execute clean-room `ExecuteCheckRun` (`maximum_attempts = 1`, `WaitCancellationCompleted`).
                let check_input = ExecuteCheckRunInput {
                    run_id: input.run_id,
                    workitem_id: input.workitem_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: req.owner.clone(),
                    repo: req.repo.clone(),
                    git_host: req.git_host.clone(),
                    head_sha: req.head_sha.clone(),
                    base_sha: req.base_sha.clone(),
                    pr_number: req.pr_number,
                    is_base_check: req.is_base_check,
                    pool: req.pool,
                    timeout_minutes: req.timeout_minutes,
                    extra_refspecs: req.extra_refspecs.clone(),
                    checkout_target: req.checkout_target.clone(),
                    verification_contract: req.verification_contract.clone(),
                    autonomy_mode: req.autonomy_mode,
                    climb_name: req.climb_name.clone(),
                    resolved_plan: None,
                    check_group_name: None,
                };

                let check_opts =
                    ActivityOptions::with_start_to_close_timeout(input.timing.run_timeout())
                        .task_queue(runner_queue)
                        .heartbeat_timeout(input.timing.heartbeat_timeout())
                        .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                        .cancellation_type(ActivityCancellationType::WaitCancellationCompleted)
                        .build();

                let check_res = ctx
                    .execute_activity(RunnerActivities::execute_check_run, check_input, check_opts)
                    .await;

                let (succeeded, reaped_on_drain, cancelled, check_outcome, error_summary) =
                    match check_res {
                        Ok(out) => {
                            let ok = out.passed;
                            (ok, false, false, Some(out), None)
                        }
                        Err(err) => {
                            if ctx.cancellation_token().is_cancelled() {
                                (
                                    false,
                                    false,
                                    true,
                                    None,
                                    Some("cancelled: superseded head_sha".into()),
                                )
                            } else {
                                let msg = format_error_chain(&err);
                                let reaped = matches!(
                                    classify_activity_fault_code(&err),
                                    Some(FaultCode::RunnerReaped | FaultCode::DrainStalled)
                                );
                                let failure_kind = reap_orphan_runner(
                                    ctx,
                                    runner_queue,
                                    input.run_id,
                                    req.pool,
                                    msg.clone(),
                                )
                                .await;
                                let synth_out = synthetic_check_failure(
                                    input.run_id,
                                    failure_kind,
                                    msg.clone(),
                                );
                                (false, reaped, false, Some(synth_out), Some(msg))
                            }
                        }
                    };

                // 3. ALWAYS release capacity lease in `finally` path using a detached token.
                let lease_released = release_coordinator_lease(
                    ctx,
                    input.coordinator_workflow_id.as_deref(),
                    input.run_id,
                )
                .await;

                Ok(RunWorkflowOutput {
                    run_id: input.run_id,
                    succeeded,
                    effects_published: false,
                    lease_released,
                    reaped_on_drain,
                    runner_output: None,
                    error_summary,
                    check_outcome,
                    agent_outcome: None,
                    adversarial_stage1_outcome: None,
                    cancelled,
                    executed_platform_id: None,
                })
            }

            RunTaskKind::AdversarialStage1(req) => {
                if ctx.patched(ADVERSARIAL_STAGE1_RESOLVED_EXECUTION_PLAN_PATCH) {
                    let mut pre_resolved = req.resolved_plan.clone();
                    for attempt in 0..=MAX_STALE_EXECUTION_PLAN_READMISSIONS {
                        let plan = if attempt == 0
                            && let Some(p) = pre_resolved.take()
                        {
                            p
                        } else {
                            match resolve_execution_plan_activity(
                                ctx,
                                ResolveExecutionPlanInput {
                                    run_id: input.run_id,
                                    workitem_id: input.workitem_id.clone(),
                                    project_id: input.project_id.clone(),
                                    owner: Some(req.owner.clone()),
                                    repo: Some(req.repo.clone()),
                                    git_host: req.git_host.clone(),
                                    commit_sha: Some(req.head_sha.clone()),
                                    base_sha: Some(req.base_sha.clone()),
                                    task_kind: ExecutionPlanTaskKind::Check,
                                    task_name: None,
                                    check_group_name: None,
                                    fallback_pool: req.pool,
                                    requested_timeout_minutes: req.timeout_minutes,
                                    explicit_requirements: None,
                                },
                            )
                            .await
                            {
                                Ok(out) => out.plan,
                                Err(err) => {
                                    let msg = format!(
                                        "ResolveExecutionPlan failed: {}",
                                        format_error_chain(&err)
                                    );
                                    return Ok(RunWorkflowOutput {
                                        run_id: input.run_id,
                                        succeeded: false,
                                        effects_published: false,
                                        lease_released: false,
                                        reaped_on_drain: false,
                                        runner_output: None,
                                        error_summary: Some(msg.clone()),
                                        check_outcome: None,
                                        agent_outcome: None,
                                        adversarial_stage1_outcome: Some(
                                            synthetic_adversarial_failure(
                                                input.run_id,
                                                RunnerFailureKind::StartFailed,
                                                msg,
                                            ),
                                        ),
                                        cancelled: false,
                                        executed_platform_id: None,
                                    });
                                }
                            }
                        };

                        if attempt > 0 {
                            ctx.state_mut(|s| {
                                s.lease_granted = false;
                                s.granted_cli_slot = None;
                            });
                        }

                        let executed_platform_id = Some(plan.platform_id.0.clone());
                        let runner_queue = plan.task_queue.clone();
                        let capacity_group = Some(plan.capacity_group.0.clone());
                        let memory_mib = u32::try_from(plan.allocation.memory_mib).ok();

                        // 1. Request budgeted P1 lease (0 CLI slots) with admitted capacity_group + memory_mib.
                        if let Some(coord_id) = input.coordinator_workflow_id.as_deref() {
                            let lease_req = LeaseRequest {
                                run_id: input.run_id,
                                pool: req.pool,
                                cli_slot: None,
                                fallback_cli_slot: None,
                                workitem_id: input.workitem_id.clone(),
                                project_id: input.project_id.clone(),
                                max_project_workitems: req.max_project_workitems,
                                priority: req.priority,
                                maintenance_barrier: false,
                                trusted_macos_release: false,
                                capacity_group,
                                memory_mib,
                            };
                            match acquire_coordinator_lease(
                                ctx,
                                coord_id,
                                lease_req,
                                Some("adversarial_stage1"),
                            )
                            .await
                            {
                                LeaseAcquireOutcome::Acquired => {}
                                LeaseAcquireOutcome::Cancelled => {
                                    return Ok(cancelled_before_lease_output(input.run_id));
                                }
                                LeaseAcquireOutcome::SignalFailed(err_msg) => {
                                    return Ok(RunWorkflowOutput {
                                        run_id: input.run_id,
                                        succeeded: false,
                                        effects_published: false,
                                        lease_released: false,
                                        reaped_on_drain: false,
                                        runner_output: None,
                                        error_summary: Some(err_msg.clone()),
                                        check_outcome: None,
                                        agent_outcome: None,
                                        adversarial_stage1_outcome: Some(
                                            synthetic_adversarial_failure(
                                                input.run_id,
                                                RunnerFailureKind::StartFailed,
                                                err_msg,
                                            ),
                                        ),
                                        cancelled: false,
                                        executed_platform_id: None,
                                    });
                                }
                            }
                        }

                        // 2. Execute Stage-1 0-token `ExecuteAdversarialStage1Run` on admitted plan.
                        let adv_input = ExecuteAdversarialStage1Input {
                            run_id: input.run_id,
                            workitem_id: input.workitem_id.clone().unwrap_or_default(),
                            project_id: input.project_id.clone(),
                            owner: req.owner.clone(),
                            repo: req.repo.clone(),
                            git_host: req.git_host.clone(),
                            base_sha: req.base_sha.clone(),
                            head_sha: req.head_sha.clone(),
                            pool: req.pool,
                            timeout_minutes: plan.timeout_minutes.or(req.timeout_minutes),
                            extra_refspecs: req.extra_refspecs.clone(),
                            checkout_target: req.checkout_target.clone(),
                            verification_contract: req.verification_contract.clone(),
                            contract_sha256: req.contract_sha256.clone(),
                            change_kind_hint: req.change_kind_hint,
                            autonomy_mode: req.autonomy_mode,
                            resolved_plan: Some(plan),
                        };

                        let adv_opts = ActivityOptions::with_start_to_close_timeout(
                            input.timing.run_timeout(),
                        )
                        .task_queue(runner_queue.clone())
                        .heartbeat_timeout(input.timing.heartbeat_timeout())
                        .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                        .cancellation_type(ActivityCancellationType::WaitCancellationCompleted)
                        .build();

                        let adv_res = ctx
                            .execute_activity(
                                RunnerActivities::execute_adversarial_stage1_run,
                                adv_input,
                                adv_opts,
                            )
                            .await;

                        if let Err(ref err) = adv_res
                            && !ctx.cancellation_token().is_cancelled()
                            && is_stale_execution_plan_error(err)
                        {
                            let lease_released = release_coordinator_lease(
                                ctx,
                                input.coordinator_workflow_id.as_deref(),
                                input.run_id,
                            )
                            .await;
                            if attempt < MAX_STALE_EXECUTION_PLAN_READMISSIONS {
                                continue;
                            }
                            let msg = format!(
                                "StaleExecutionPlan persisted after {MAX_STALE_EXECUTION_PLAN_READMISSIONS} re-admissions: {}",
                                format_error_chain(err)
                            );
                            return Ok(RunWorkflowOutput {
                                run_id: input.run_id,
                                succeeded: false,
                                effects_published: false,
                                lease_released,
                                reaped_on_drain: false,
                                runner_output: None,
                                error_summary: Some(msg.clone()),
                                check_outcome: None,
                                agent_outcome: None,
                                adversarial_stage1_outcome: Some(synthetic_adversarial_failure(
                                    input.run_id,
                                    RunnerFailureKind::StartFailed,
                                    msg,
                                )),
                                cancelled: false,
                                executed_platform_id: None,
                            });
                        }

                        let (
                            succeeded,
                            reaped_on_drain,
                            cancelled,
                            adv_outcome,
                            error_summary,
                            cleanup_confirmed,
                        ) = match adv_res {
                            Ok(out) => {
                                let ok = out.passed;
                                (ok, false, false, Some(out), None, true)
                            }
                            Err(err) => {
                                if ctx.cancellation_token().is_cancelled() {
                                    (
                                        false,
                                        false,
                                        true,
                                        None,
                                        Some("cancelled: superseded head_sha".into()),
                                        true,
                                    )
                                } else {
                                    let msg = format_error_chain(&err);
                                    let is_timeout = is_activity_timeout_error(&err, &msg);
                                    let reaped = !is_timeout
                                        && matches!(
                                            classify_activity_fault_code(&err),
                                            Some(FaultCode::RunnerReaped | FaultCode::DrainStalled)
                                        );
                                    let (mut failure_kind, removed) =
                                        reap_orphan_runner_for_platform(
                                            ctx,
                                            &runner_queue,
                                            input.run_id,
                                            req.pool,
                                            executed_platform_id.clone(),
                                            msg.clone(),
                                        )
                                        .await;
                                    if !removed {
                                        failure_kind = RunnerFailureKind::CleanupFailed;
                                    } else if is_timeout
                                        && failure_kind == RunnerFailureKind::RunnerReaped
                                    {
                                        failure_kind = RunnerFailureKind::TimeoutExceeded;
                                    }
                                    let synth_out = synthetic_adversarial_failure(
                                        input.run_id,
                                        failure_kind,
                                        msg.clone(),
                                    );
                                    (false, reaped, false, Some(synth_out), Some(msg), removed)
                                }
                            }
                        };

                        // 3. Release capacity lease ONLY when Runner cleanup is confirmed.
                        let lease_released = if cleanup_confirmed {
                            release_coordinator_lease(
                                ctx,
                                input.coordinator_workflow_id.as_deref(),
                                input.run_id,
                            )
                            .await
                        } else {
                            false
                        };

                        return Ok(RunWorkflowOutput {
                            run_id: input.run_id,
                            succeeded,
                            effects_published: false,
                            lease_released,
                            reaped_on_drain,
                            runner_output: None,
                            error_summary,
                            check_outcome: None,
                            agent_outcome: None,
                            adversarial_stage1_outcome: adv_outcome,
                            cancelled,
                            executed_platform_id,
                        });
                    }
                    unreachable!("stale execution plan re-admission loop always returns");
                }

                let runner_queue = task_queue_for_pool(req.pool);

                // 1. Request budgeted P1 lease (0 CLI slots) from CapacityCoordinatorWorkflow.
                if let Some(coord_id) = input.coordinator_workflow_id.as_deref() {
                    let lease_req = LeaseRequest {
                        run_id: input.run_id,
                        pool: req.pool,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        max_project_workitems: req.max_project_workitems,
                        priority: req.priority,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        capacity_group: None,
                        memory_mib: None,
                    };
                    match acquire_coordinator_lease(
                        ctx,
                        coord_id,
                        lease_req,
                        Some("adversarial_stage1"),
                    )
                    .await
                    {
                        LeaseAcquireOutcome::Acquired => {}
                        LeaseAcquireOutcome::Cancelled => {
                            return Ok(cancelled_before_lease_output(input.run_id));
                        }
                        LeaseAcquireOutcome::SignalFailed(err_msg) => {
                            return Ok(RunWorkflowOutput {
                                run_id: input.run_id,
                                succeeded: false,
                                effects_published: false,
                                lease_released: false,
                                reaped_on_drain: false,
                                runner_output: None,
                                error_summary: Some(err_msg.clone()),
                                check_outcome: None,
                                agent_outcome: None,
                                adversarial_stage1_outcome: Some(synthetic_adversarial_failure(
                                    input.run_id,
                                    RunnerFailureKind::StartFailed,
                                    err_msg,
                                )),
                                cancelled: false,
                                executed_platform_id: None,
                            });
                        }
                    }
                }

                // 2. Execute Stage-1 0-token `ExecuteAdversarialStage1Run` (`maximum_attempts = 1`).
                let adv_input = ExecuteAdversarialStage1Input {
                    run_id: input.run_id,
                    workitem_id: input.workitem_id.clone().unwrap_or_default(),
                    project_id: input.project_id.clone(),
                    owner: req.owner.clone(),
                    repo: req.repo.clone(),
                    git_host: req.git_host.clone(),
                    base_sha: req.base_sha.clone(),
                    head_sha: req.head_sha.clone(),
                    pool: req.pool,
                    timeout_minutes: req.timeout_minutes,
                    extra_refspecs: req.extra_refspecs.clone(),
                    checkout_target: req.checkout_target.clone(),
                    verification_contract: req.verification_contract.clone(),
                    contract_sha256: req.contract_sha256.clone(),
                    change_kind_hint: req.change_kind_hint,
                    autonomy_mode: req.autonomy_mode,
                    resolved_plan: None,
                };

                let adv_opts =
                    ActivityOptions::with_start_to_close_timeout(input.timing.run_timeout())
                        .task_queue(runner_queue)
                        .heartbeat_timeout(input.timing.heartbeat_timeout())
                        .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                        .cancellation_type(ActivityCancellationType::WaitCancellationCompleted)
                        .build();

                let adv_res = ctx
                    .execute_activity(
                        RunnerActivities::execute_adversarial_stage1_run,
                        adv_input,
                        adv_opts,
                    )
                    .await;

                let (succeeded, reaped_on_drain, cancelled, adv_outcome, error_summary) =
                    match adv_res {
                        Ok(out) => {
                            let ok = out.passed;
                            (ok, false, false, Some(out), None)
                        }
                        Err(err) => {
                            if ctx.cancellation_token().is_cancelled() {
                                (
                                    false,
                                    false,
                                    true,
                                    None,
                                    Some("cancelled: superseded head_sha".into()),
                                )
                            } else {
                                let msg = format_error_chain(&err);
                                let is_timeout = is_activity_timeout_error(&err, &msg);
                                let reaped = !is_timeout
                                    && matches!(
                                        classify_activity_fault_code(&err),
                                        Some(FaultCode::RunnerReaped | FaultCode::DrainStalled)
                                    );
                                let mut failure_kind = reap_orphan_runner(
                                    ctx,
                                    runner_queue,
                                    input.run_id,
                                    req.pool,
                                    msg.clone(),
                                )
                                .await;
                                if is_timeout && failure_kind == RunnerFailureKind::RunnerReaped {
                                    failure_kind = RunnerFailureKind::TimeoutExceeded;
                                }
                                let synth_out = synthetic_adversarial_failure(
                                    input.run_id,
                                    failure_kind,
                                    msg.clone(),
                                );
                                (false, reaped, false, Some(synth_out), Some(msg))
                            }
                        }
                    };

                // 3. ALWAYS release capacity lease in `finally` path using a detached token.
                let lease_released = release_coordinator_lease(
                    ctx,
                    input.coordinator_workflow_id.as_deref(),
                    input.run_id,
                )
                .await;

                Ok(RunWorkflowOutput {
                    run_id: input.run_id,
                    succeeded,
                    effects_published: false,
                    lease_released,
                    reaped_on_drain,
                    runner_output: None,
                    error_summary,
                    check_outcome: None,
                    agent_outcome: None,
                    adversarial_stage1_outcome: adv_outcome,
                    cancelled,
                    executed_platform_id: None,
                })
            }

            RunTaskKind::Agent(req) => {
                let routing_policy = if ctx.patched(CODEX_ASTRA_HIGH_ROUTING_PATCH) {
                    if ctx.patched(NEON_CLAUDE_OPUS_5_6_MEDIUM_ROUTING_PATCH)
                        && !(req.role == AgentTaskRole::DecisionArbiter
                            && req.cli_slot == Some(CliSlotKind::Codex))
                    {
                        RoutingPolicyVersion::NeonClaudeOpus56MediumV3
                    } else {
                        RoutingPolicyVersion::NeonAstraHighV2
                    }
                } else if ctx.patched("codex-astra-routing-v1") {
                    RoutingPolicyVersion::CodexAstraMediumV1
                } else {
                    RoutingPolicyVersion::LegacyDualCli
                };
                let preferred_slot = req
                    .cli_slot
                    .unwrap_or_else(|| preferred_cli_slot_for_policy(req.tier, routing_policy));
                let fallback_slot = fallback_cli_slot_for(req.tier, routing_policy, preferred_slot);
                let use_resolved_plan = ctx.patched(P4C_RESOLVED_EXECUTION_PLAN_PATCH);
                let broker_context = *req.broker_context;

                if use_resolved_plan {
                    let mut pre_resolved = req.resolved_plan.clone();
                    for attempt in 0..=MAX_STALE_EXECUTION_PLAN_READMISSIONS {
                        let plan = if attempt == 0
                            && let Some(p) = pre_resolved.take()
                        {
                            p
                        } else {
                            match resolve_execution_plan_activity(
                                ctx,
                                ResolveExecutionPlanInput {
                                    run_id: input.run_id,
                                    workitem_id: input.workitem_id.clone(),
                                    project_id: input.project_id.clone(),
                                    owner: Some(req.owner.clone()),
                                    repo: Some(req.repo.clone()),
                                    git_host: req.git_host.clone(),
                                    commit_sha: req
                                        .head_sha
                                        .clone()
                                        .or_else(|| Some(req.base_sha.clone())),
                                    base_sha: (!req.base_sha.trim().is_empty())
                                        .then(|| req.base_sha.clone()),
                                    task_kind: ExecutionPlanTaskKind::Agent,
                                    task_name: Some(
                                        if req.role == AgentTaskRole::DecisionArbiter
                                            && matches!(req.tier, RoutingTier::CrossFamilyBrake { .. })
                                        {
                                            "decision_challenger".to_string()
                                        } else if req.role == AgentTaskRole::DecisionArbiter
                                            && req.tier == RoutingTier::DecisionProposer
                                        {
                                            "decision_proposer".to_string()
                                        } else if req.role == AgentTaskRole::Rework
                                            && req.tier == RoutingTier::Heavy
                                        {
                                            "rework_escalation".to_string()
                                        } else {
                                            req.role.as_str().to_string()
                                        },
                                    ),
                                    check_group_name: None,
                                    fallback_pool: req.pool,
                                    requested_timeout_minutes: req.timeout_minutes,
                                    explicit_requirements: None,
                                },
                            )
                            .await
                            {
                                Ok(out) => out.plan,
                                Err(err) => {
                                    let msg = format!(
                                        "ResolveExecutionPlan failed: {}",
                                        format_error_chain(&err)
                                    );
                                    return Ok(RunWorkflowOutput {
                                        run_id: input.run_id,
                                        succeeded: false,
                                        effects_published: false,
                                        lease_released: false,
                                        reaped_on_drain: false,
                                        runner_output: None,
                                        error_summary: Some(msg.clone()),
                                        check_outcome: None,
                                        agent_outcome: Some(synthetic_agent_failure(
                                            input.run_id,
                                            RunnerFailureKind::StartFailed,
                                            msg,
                                        )),
                                        adversarial_stage1_outcome: None,
                                        cancelled: false,
                                        executed_platform_id: None,
                                    });
                                }
                            }
                        };

                        if attempt > 0 {
                            ctx.state_mut(|s| {
                                s.lease_granted = false;
                                s.granted_cli_slot = None;
                            });
                        }

                        let executed_platform_id = Some(plan.platform_id.0.clone());
                        let runner_queue = plan.task_queue.clone();
                        let capacity_group = Some(plan.capacity_group.0.clone());
                        let memory_mib = u32::try_from(plan.allocation.memory_mib).ok();
                        let (effective_preferred_slot, effective_fallback_slot) =
                            if let Some(first) = plan.model_candidates.first() {
                                let pref = first.harness.cli_slot();
                                let fb = plan
                                    .model_candidates
                                    .iter()
                                    .map(|c| c.harness.cli_slot())
                                    .find(|&slot| slot != pref);
                                (pref, fb)
                            } else {
                                (preferred_slot, fallback_slot)
                            };
                        let explicit_model_candidates = plan.model_candidates.clone();

                        // 1. Acquire budgeted capacity + per-CLI slot lease with admitted group + memory_mib.
                        if let Some(coord_id) = input.coordinator_workflow_id.as_deref() {
                            let lease_req = LeaseRequest {
                                run_id: input.run_id,
                                pool: req.pool,
                                cli_slot: Some(effective_preferred_slot),
                                fallback_cli_slot: effective_fallback_slot,
                                workitem_id: input.workitem_id.clone(),
                                project_id: input.project_id.clone(),
                                max_project_workitems: req.max_project_workitems,
                                priority: req.priority,
                                maintenance_barrier: false,
                                trusted_macos_release: false,
                                capacity_group: capacity_group.clone(),
                                memory_mib,
                            };
                            match acquire_coordinator_lease(
                                ctx,
                                coord_id,
                                lease_req,
                                Some(req.role.as_str()),
                            )
                            .await
                            {
                                LeaseAcquireOutcome::Acquired => {}
                                LeaseAcquireOutcome::Cancelled => {
                                    return Ok(cancelled_before_lease_output(input.run_id));
                                }
                                LeaseAcquireOutcome::SignalFailed(err_msg) => {
                                    return Ok(RunWorkflowOutput {
                                        run_id: input.run_id,
                                        succeeded: false,
                                        effects_published: false,
                                        lease_released: false,
                                        reaped_on_drain: false,
                                        runner_output: None,
                                        error_summary: Some(err_msg.clone()),
                                        check_outcome: None,
                                        agent_outcome: Some(synthetic_agent_failure(
                                            input.run_id,
                                            RunnerFailureKind::StartFailed,
                                            err_msg,
                                        )),
                                        adversarial_stage1_outcome: None,
                                        cancelled: false,
                                        executed_platform_id: None,
                                    });
                                }
                            }
                        }

                        let mut granted_cli_slot = ctx
                            .state(|s| s.granted_cli_slot)
                            .unwrap_or(effective_preferred_slot);

                        let mut agent_res = {
                            let agent_input = ExecuteAgentRunInput {
                                run_id: input.run_id,
                                workitem_id: input.workitem_id.clone(),
                                project_id: input.project_id.clone(),
                                owner: req.owner.clone(),
                                repo: req.repo.clone(),
                                git_host: req.git_host.clone(),
                                role: req.role,
                                tier: req.tier,
                                base_sha: req.base_sha.clone(),
                                head_sha: req.head_sha.clone(),
                                system_prompt: req.system_prompt.clone(),
                                prompt: req.prompt.clone(),
                                context_markdown: req.context_markdown.clone(),
                                pool: req.pool,
                                timeout_minutes: plan.timeout_minutes.or(req.timeout_minutes),
                                extra_refspecs: req.extra_refspecs.clone(),
                                checkout_target: req.checkout_target.clone(),
                                immutable_globs: req.immutable_globs.clone(),
                                max_screenshots: req.max_screenshots,
                                agy_in_flight: req.agy_in_flight,
                                claude_in_flight: req.claude_in_flight,
                                codex_in_flight: 0,
                                granted_cli_slot: input
                                    .coordinator_workflow_id
                                    .as_ref()
                                    .map(|_| granted_cli_slot),
                                routing_policy_version: routing_policy,
                                broker_context: broker_context.clone(),
                                verification_contract: req.verification_contract.clone(),
                                contract_sha256: req.contract_sha256.clone(),
                                autonomy_mode: req.autonomy_mode,
                                resolved_plan: Some(plan.clone()),
                            };
                            let base_s2c = input.timing.run_timeout();
                            let expanded_s2c = runner_activity_start_to_close_timeout(
                                base_s2c,
                                plan.timeout_minutes,
                            );
                            let effective_s2c = if expanded_s2c > base_s2c
                                && ctx.patched("fix-runner-start-to-close-headroom-v1")
                            {
                                expanded_s2c
                            } else {
                                base_s2c
                            };
                            let agent_opts = ActivityOptions::with_start_to_close_timeout(
                                effective_s2c,
                            )
                            .task_queue(runner_queue.clone())
                            .heartbeat_timeout(input.timing.heartbeat_timeout())
                            .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                            .cancellation_type(ActivityCancellationType::WaitCancellationCompleted)
                            .build();
                            ctx.execute_activity(
                                RunnerActivities::execute_agent_run,
                                agent_input,
                                agent_opts,
                            )
                            .await
                        };

                        if routing_policy.uses_slot_aware_rebind_routing()
                            && let Ok(ref out) = agent_res
                            && let Some(target_slot) = out.rebind_cli_slot
                            && target_slot != granted_cli_slot
                            && let Some(coord_id) = input.coordinator_workflow_id.as_deref()
                        {
                            let _ = release_agent_coordinator_lease(
                                ctx,
                                coord_id,
                                ReleaseAgentLeaseRequest {
                                    run_id: input.run_id,
                                    preferred_cli_slot: effective_preferred_slot,
                                    fallback_cli_slot: effective_fallback_slot,
                                    observed_cli_slot: Some(target_slot),
                                },
                            )
                            .await;
                            ctx.state_mut(|s| {
                                s.lease_granted = false;
                                s.granted_cli_slot = None;
                            });
                            let rebind_req = LeaseRequest {
                                run_id: input.run_id,
                                pool: req.pool,
                                cli_slot: Some(target_slot),
                                fallback_cli_slot: None,
                                workitem_id: input.workitem_id.clone(),
                                project_id: input.project_id.clone(),
                                max_project_workitems: req.max_project_workitems,
                                priority: req.priority,
                                maintenance_barrier: false,
                                trusted_macos_release: false,
                                capacity_group,
                                memory_mib,
                            };
                            match acquire_coordinator_lease(
                                ctx,
                                coord_id,
                                rebind_req,
                                Some(req.role.as_str()),
                            )
                            .await
                            {
                                LeaseAcquireOutcome::Acquired => {
                                    granted_cli_slot =
                                        ctx.state(|s| s.granted_cli_slot).unwrap_or(target_slot);
                                    let retry_input = ExecuteAgentRunInput {
                                        run_id: input.run_id,
                                        workitem_id: input.workitem_id.clone(),
                                        project_id: input.project_id.clone(),
                                        owner: req.owner.clone(),
                                        repo: req.repo.clone(),
                                        git_host: req.git_host.clone(),
                                        role: req.role,
                                        tier: req.tier,
                                        base_sha: req.base_sha.clone(),
                                        head_sha: req.head_sha.clone(),
                                        system_prompt: req.system_prompt.clone(),
                                        prompt: req.prompt.clone(),
                                        context_markdown: req.context_markdown.clone(),
                                        pool: req.pool,
                                        timeout_minutes: plan
                                            .timeout_minutes
                                            .or(req.timeout_minutes),
                                        extra_refspecs: req.extra_refspecs.clone(),
                                        checkout_target: req.checkout_target.clone(),
                                        immutable_globs: req.immutable_globs.clone(),
                                        max_screenshots: req.max_screenshots,
                                        agy_in_flight: req.agy_in_flight,
                                        claude_in_flight: req.claude_in_flight,
                                        codex_in_flight: 0,
                                        granted_cli_slot: Some(granted_cli_slot),
                                        routing_policy_version: routing_policy,
                                        broker_context: broker_context.clone(),
                                        verification_contract: req.verification_contract.clone(),
                                        contract_sha256: req.contract_sha256.clone(),
                                        autonomy_mode: req.autonomy_mode,
                                        resolved_plan: Some(plan),
                                    };
                                    let retry_opts = ActivityOptions::with_start_to_close_timeout(
                                        input.timing.run_timeout(),
                                    )
                                    .task_queue(runner_queue.clone())
                                    .heartbeat_timeout(input.timing.heartbeat_timeout())
                                    .retry_policy(
                                        RetryPolicy::builder().maximum_attempts(1).build(),
                                    )
                                    .cancellation_type(
                                        ActivityCancellationType::WaitCancellationCompleted,
                                    )
                                    .build();
                                    agent_res = ctx
                                        .execute_activity(
                                            RunnerActivities::execute_agent_run,
                                            retry_input,
                                            retry_opts,
                                        )
                                        .await;
                                }
                                LeaseAcquireOutcome::Cancelled => {
                                    return Ok(cancelled_before_lease_output(input.run_id));
                                }
                                LeaseAcquireOutcome::SignalFailed(err_msg) => {
                                    return Ok(RunWorkflowOutput {
                                        run_id: input.run_id,
                                        succeeded: false,
                                        effects_published: false,
                                        lease_released: true,
                                        reaped_on_drain: false,
                                        runner_output: None,
                                        error_summary: Some(err_msg.clone()),
                                        check_outcome: None,
                                        agent_outcome: Some(synthetic_agent_failure(
                                            input.run_id,
                                            RunnerFailureKind::StartFailed,
                                            err_msg,
                                        )),
                                        adversarial_stage1_outcome: None,
                                        cancelled: false,
                                        executed_platform_id: None,
                                    });
                                }
                            }
                        }

                        if let Err(ref err) = agent_res
                            && !ctx.cancellation_token().is_cancelled()
                            && is_stale_execution_plan_error(err)
                        {
                            let lease_released =
                                if let Some(coord_id) = input.coordinator_workflow_id.as_deref() {
                                    if ctx.patched("p2-cli-fallback-slot-accounting") {
                                        release_agent_coordinator_lease(
                                            ctx,
                                            coord_id,
                                            ReleaseAgentLeaseRequest {
                                                run_id: input.run_id,
                                                preferred_cli_slot: effective_preferred_slot,
                                                fallback_cli_slot: effective_fallback_slot,
                                                observed_cli_slot: None,
                                            },
                                        )
                                        .await
                                    } else {
                                        release_coordinator_lease(ctx, Some(coord_id), input.run_id)
                                            .await
                                    }
                                } else {
                                    false
                                };
                            if attempt < MAX_STALE_EXECUTION_PLAN_READMISSIONS {
                                continue;
                            }
                            let msg = format!(
                                "StaleExecutionPlan persisted after {MAX_STALE_EXECUTION_PLAN_READMISSIONS} re-admissions: {}",
                                format_error_chain(err)
                            );
                            return Ok(RunWorkflowOutput {
                                run_id: input.run_id,
                                succeeded: false,
                                effects_published: false,
                                lease_released,
                                reaped_on_drain: false,
                                runner_output: None,
                                error_summary: Some(msg.clone()),
                                check_outcome: None,
                                agent_outcome: Some(synthetic_agent_failure(
                                    input.run_id,
                                    RunnerFailureKind::StartFailed,
                                    msg,
                                )),
                                adversarial_stage1_outcome: None,
                                cancelled: false,
                                executed_platform_id: None,
                            });
                        }

                        let cleanup_reconcile_v1 = ctx.patched("p4d_cleanup_failed_reconcile_v1");
                        let (
                            succeeded,
                            reaped_on_drain,
                            cancelled,
                            agent_outcome,
                            error_summary,
                            cleanup_confirmed,
                        ) = match agent_res {
                                Ok(mut out) => {
                                    if req.role == AgentTaskRole::DecisionArbiter
                                        && out.succeeded
                                        && let RoutingTier::CrossFamilyBrake { coded_by, .. } =
                                            req.tier
                                    {
                                        let check = if !explicit_model_candidates.is_empty() {
                                            let matches_configured = explicit_model_candidates.iter().any(|c| {
                                                out.harness == Some(c.harness)
                                                    && out
                                                        .model
                                                        .as_deref()
                                                        .is_some_and(|m| m.eq_ignore_ascii_case(&c.model))
                                            });
                                            if matches_configured {
                                                Ok(())
                                            } else {
                                                Err(format!(
                                                    "DecisionArbiter challenger identity {:?}/{:?} did not match configured [models] candidates",
                                                    out.harness, out.model
                                                ))
                                            }
                                        } else {
                                            let challenger_family =
                                                out.observed_model_family.unwrap_or_else(|| {
                                                    infer_coding_model_family(
                                                        out.harness,
                                                        out.model.as_deref(),
                                                    )
                                                });
                                            validate_arbiter_cross_family(
                                                coded_by,
                                                challenger_family,
                                                routing_policy,
                                            )
                                            .and_then(|()| {
                                                validate_arbiter_challenger_identity(
                                                    out.harness,
                                                    out.model.as_deref(),
                                                    challenger_family,
                                                    routing_policy,
                                                )
                                            })
                                        };
                                        if let Err(reason) = check {
                                            out.succeeded = false;
                                            out.proposal = None;
                                            out.failure_bucket = Some(FailureBucket::PolicyStop);
                                            out.fault_code = Some(FaultCode::SchemaProposalInvalid);
                                            out.error_detail = Some(reason);
                                        }
                                    }
                                    if cleanup_reconcile_v1
                                        && out.runner_failure
                                            == Some(RunnerFailureKind::CleanupFailed)
                                    {
                                        let detail = out.error_detail.clone().unwrap_or_default();
                                        let (_kind, removed) = reap_orphan_runner_for_platform(
                                            ctx,
                                            &runner_queue,
                                            input.run_id,
                                            req.pool,
                                            executed_platform_id.clone(),
                                            detail.clone(),
                                        )
                                        .await;
                                        if !removed {
                                            out.runner_failure =
                                                Some(RunnerFailureKind::CleanupFailed);
                                        }
                                        (false, false, false, Some(out), Some(detail), removed)
                                    } else {
                                        let ok = out.succeeded;
                                        let err = out.error_detail.clone();
                                        (ok, false, false, Some(out), err, true)
                                    }
                                }
                                Err(err) => {
                                    if ctx.cancellation_token().is_cancelled() {
                                        let removed = if cleanup_reconcile_v1 {
                                            reap_orphan_runner_for_platform(
                                                ctx,
                                                &runner_queue,
                                                input.run_id,
                                                req.pool,
                                                executed_platform_id.clone(),
                                                "cancelled before agent run completed".into(),
                                            )
                                            .await
                                            .1
                                        } else {
                                            true
                                        };
                                        (
                                            false,
                                            false,
                                            true,
                                            None,
                                            Some("cancelled before agent run completed".into()),
                                            removed,
                                        )
                                    } else {
                                        let msg = format_error_chain(&err);
                                        let reaped = matches!(
                                            classify_activity_fault_code(&err),
                                            Some(FaultCode::RunnerReaped | FaultCode::DrainStalled)
                                        );
                                        let (failure_kind, removed) = if cleanup_reconcile_v1 {
                                            let (kind, removed) = reap_orphan_runner_for_platform(
                                                ctx,
                                                &runner_queue,
                                                input.run_id,
                                                req.pool,
                                                executed_platform_id.clone(),
                                                msg.clone(),
                                            )
                                            .await;
                                            let eff_kind = if removed {
                                                kind
                                            } else {
                                                RunnerFailureKind::CleanupFailed
                                            };
                                            (eff_kind, removed)
                                        } else {
                                            (
                                                reap_orphan_runner(
                                                    ctx,
                                                    &runner_queue,
                                                    input.run_id,
                                                    req.pool,
                                                    msg.clone(),
                                                )
                                                .await,
                                                true,
                                            )
                                        };
                                        let synth = synthetic_agent_failure(
                                            input.run_id,
                                            failure_kind,
                                            msg.clone(),
                                        );
                                        (false, reaped, false, Some(synth), Some(msg), removed)
                                    }
                                }
                            };

                        let observed_cli_slot = agent_outcome
                            .as_ref()
                            .and_then(|out| out.harness)
                            .map(HarnessKind::cli_slot);
                        let lease_released = if !cleanup_confirmed {
                            false
                        } else if let Some(coord_id) = input.coordinator_workflow_id.as_deref() {
                            if ctx.patched("p2-cli-fallback-slot-accounting") {
                                release_agent_coordinator_lease(
                                    ctx,
                                    coord_id,
                                    ReleaseAgentLeaseRequest {
                                        run_id: input.run_id,
                                        preferred_cli_slot: effective_preferred_slot,
                                        fallback_cli_slot: effective_fallback_slot,
                                        observed_cli_slot,
                                    },
                                )
                                .await
                            } else {
                                release_coordinator_lease(ctx, Some(coord_id), input.run_id).await
                            }
                        } else {
                            false
                        };

                        return Ok(RunWorkflowOutput {
                            run_id: input.run_id,
                            succeeded,
                            effects_published: false,
                            lease_released,
                            reaped_on_drain,
                            runner_output: None,
                            error_summary,
                            check_outcome: None,
                            agent_outcome,
                            adversarial_stage1_outcome: None,
                            cancelled,
                            executed_platform_id,
                        });
                    }
                    unreachable!("stale execution plan re-admission loop always returns");
                }

                let runner_queue = task_queue_for_pool(req.pool);

                // 1. Acquire budgeted capacity + per-CLI slot lease from CapacityCoordinatorWorkflow.
                if let Some(coord_id) = input.coordinator_workflow_id.as_deref() {
                    let lease_req = LeaseRequest {
                        run_id: input.run_id,
                        pool: req.pool,
                        cli_slot: Some(preferred_slot),
                        fallback_cli_slot: fallback_slot,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        max_project_workitems: req.max_project_workitems,
                        priority: req.priority,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        capacity_group: None,
                        memory_mib: None,
                    };
                    match acquire_coordinator_lease(
                        ctx,
                        coord_id,
                        lease_req,
                        Some(req.role.as_str()),
                    )
                    .await
                    {
                        LeaseAcquireOutcome::Acquired => {}
                        LeaseAcquireOutcome::Cancelled => {
                            return Ok(cancelled_before_lease_output(input.run_id));
                        }
                        LeaseAcquireOutcome::SignalFailed(err_msg) => {
                            return Ok(RunWorkflowOutput {
                                run_id: input.run_id,
                                succeeded: false,
                                effects_published: false,
                                lease_released: false,
                                reaped_on_drain: false,
                                runner_output: None,
                                error_summary: Some(err_msg.clone()),
                                check_outcome: None,
                                agent_outcome: Some(synthetic_agent_failure(
                                    input.run_id,
                                    RunnerFailureKind::StartFailed,
                                    err_msg,
                                )),
                                adversarial_stage1_outcome: None,
                                cancelled: false,
                                executed_platform_id: None,
                            });
                        }
                    }
                }

                // Use the actual CLI slot granted by CapacityCoordinatorWorkflow (which may have
                // redirected onto `fallback_slot` when `preferred_slot` is in fallback, `#74`).
                let mut granted_cli_slot = ctx.state(|s| s.granted_cli_slot).unwrap_or(preferred_slot);

                // 2. Execute paid Agent Run (`maximum_attempts = 1`, `15s` heartbeat / `60s` timeout).
                //    Under `codex-astra-high-routing-v2` / `codex-astra-routing-v1`, if preflight
                //    determines `granted_cli_slot` lacks quota headroom while `target_slot` is
                //    eligible, `ExecuteAgentRun` returns immediately with
                //    `rebind_cli_slot = Some(target_slot)` (zero tokens spent) and we atomically
                //    release & re-acquire strictly on `target_slot` before executing!
                let mut agent_res = {
                    let agent_input = ExecuteAgentRunInput {
                        run_id: input.run_id,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        owner: req.owner.clone(),
                        repo: req.repo.clone(),
                        git_host: req.git_host.clone(),
                        role: req.role,
                        tier: req.tier,
                        base_sha: req.base_sha.clone(),
                        head_sha: req.head_sha.clone(),
                        system_prompt: req.system_prompt.clone(),
                        prompt: req.prompt.clone(),
                        context_markdown: req.context_markdown.clone(),
                        pool: req.pool,
                        timeout_minutes: req.timeout_minutes,
                        extra_refspecs: req.extra_refspecs.clone(),
                        checkout_target: req.checkout_target.clone(),
                        immutable_globs: req.immutable_globs.clone(),
                        max_screenshots: req.max_screenshots,
                        agy_in_flight: req.agy_in_flight,
                        claude_in_flight: req.claude_in_flight,
                        codex_in_flight: 0,
                        granted_cli_slot: input
                            .coordinator_workflow_id
                            .as_ref()
                            .map(|_| granted_cli_slot),
                        routing_policy_version: routing_policy,
                        broker_context: broker_context.clone(),
                        verification_contract: req.verification_contract.clone(),
                        contract_sha256: req.contract_sha256.clone(),
                        autonomy_mode: req.autonomy_mode,
                        resolved_plan: None,
                    };

                    let agent_opts =
                        ActivityOptions::with_start_to_close_timeout(input.timing.run_timeout())
                            .task_queue(runner_queue)
                            .heartbeat_timeout(input.timing.heartbeat_timeout())
                            .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                            .cancellation_type(ActivityCancellationType::WaitCancellationCompleted)
                            .build();

                    ctx.execute_activity(RunnerActivities::execute_agent_run, agent_input, agent_opts)
                        .await
                };

                if routing_policy.uses_slot_aware_rebind_routing()
                    && let Ok(ref out) = agent_res
                    && let Some(target_slot) = out.rebind_cli_slot
                    && target_slot != granted_cli_slot
                    && let Some(coord_id) = input.coordinator_workflow_id.as_deref()
                {
                    let _ = release_agent_coordinator_lease(
                        ctx,
                        coord_id,
                        ReleaseAgentLeaseRequest {
                            run_id: input.run_id,
                            preferred_cli_slot: preferred_slot,
                            fallback_cli_slot: fallback_slot,
                            observed_cli_slot: Some(target_slot),
                        },
                    )
                    .await;
                    ctx.state_mut(|s| {
                        s.lease_granted = false;
                        s.granted_cli_slot = None;
                    });

                    let rebind_req = LeaseRequest {
                        run_id: input.run_id,
                        pool: req.pool,
                        cli_slot: Some(target_slot),
                        fallback_cli_slot: None,
                        workitem_id: input.workitem_id.clone(),
                        project_id: input.project_id.clone(),
                        max_project_workitems: req.max_project_workitems,
                        priority: req.priority,
                        maintenance_barrier: false,
                        trusted_macos_release: false,
                        capacity_group: None,
                        memory_mib: None,
                    };
                    match acquire_coordinator_lease(
                        ctx,
                        coord_id,
                        rebind_req,
                        Some(req.role.as_str()),
                    )
                    .await
                    {
                        LeaseAcquireOutcome::Acquired => {
                            granted_cli_slot =
                                ctx.state(|s| s.granted_cli_slot).unwrap_or(target_slot);
                            let retry_input = ExecuteAgentRunInput {
                                run_id: input.run_id,
                                workitem_id: input.workitem_id.clone(),
                                project_id: input.project_id.clone(),
                                owner: req.owner.clone(),
                                repo: req.repo.clone(),
                                git_host: req.git_host.clone(),
                                role: req.role,
                                tier: req.tier,
                                base_sha: req.base_sha.clone(),
                                head_sha: req.head_sha.clone(),
                                system_prompt: req.system_prompt.clone(),
                                prompt: req.prompt.clone(),
                                context_markdown: req.context_markdown.clone(),
                                pool: req.pool,
                                timeout_minutes: req.timeout_minutes,
                                extra_refspecs: req.extra_refspecs.clone(),
                                checkout_target: req.checkout_target.clone(),
                                immutable_globs: req.immutable_globs.clone(),
                                max_screenshots: req.max_screenshots,
                                agy_in_flight: req.agy_in_flight,
                                claude_in_flight: req.claude_in_flight,
                                codex_in_flight: 0,
                                granted_cli_slot: Some(granted_cli_slot),
                                routing_policy_version: routing_policy,
                                broker_context,
                                verification_contract: req.verification_contract.clone(),
                                contract_sha256: req.contract_sha256.clone(),
                                autonomy_mode: req.autonomy_mode,
                                resolved_plan: None,
                            };
                            let retry_opts = ActivityOptions::with_start_to_close_timeout(
                                input.timing.run_timeout(),
                            )
                            .task_queue(runner_queue)
                            .heartbeat_timeout(input.timing.heartbeat_timeout())
                            .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                            .cancellation_type(ActivityCancellationType::WaitCancellationCompleted)
                            .build();
                            agent_res = ctx
                                .execute_activity(
                                    RunnerActivities::execute_agent_run,
                                    retry_input,
                                    retry_opts,
                                )
                                .await;
                        }
                        LeaseAcquireOutcome::Cancelled => {
                            return Ok(cancelled_before_lease_output(input.run_id));
                        }
                        LeaseAcquireOutcome::SignalFailed(err_msg) => {
                            return Ok(RunWorkflowOutput {
                                run_id: input.run_id,
                                succeeded: false,
                                effects_published: false,
                                lease_released: true,
                                reaped_on_drain: false,
                                runner_output: None,
                                error_summary: Some(err_msg.clone()),
                                check_outcome: None,
                                agent_outcome: Some(synthetic_agent_failure(
                                    input.run_id,
                                    RunnerFailureKind::StartFailed,
                                    err_msg,
                                )),
                                adversarial_stage1_outcome: None,
                                cancelled: false,
                                executed_platform_id: None,
                            });
                        }
                    }
                }

                let (succeeded, reaped_on_drain, cancelled, agent_outcome, error_summary) =
                    match agent_res {
                        Ok(mut out) => {
                            if req.role == AgentTaskRole::DecisionArbiter
                                && out.succeeded
                                && let RoutingTier::CrossFamilyBrake { coded_by, .. } = req.tier
                            {
                                let challenger_family = out.observed_model_family.unwrap_or_else(|| {
                                    infer_coding_model_family(out.harness, out.model.as_deref())
                                });
                                let check = validate_arbiter_cross_family(
                                    coded_by,
                                    challenger_family,
                                    routing_policy,
                                )
                                .and_then(|()| {
                                    validate_arbiter_challenger_identity(
                                        out.harness,
                                        out.model.as_deref(),
                                        challenger_family,
                                        routing_policy,
                                    )
                                });
                                if let Err(reason) = check {
                                    out.succeeded = false;
                                    out.proposal = None;
                                    out.failure_bucket = Some(FailureBucket::PolicyStop);
                                    out.fault_code = Some(FaultCode::SchemaProposalInvalid);
                                    out.error_detail = Some(reason);
                                }
                            }
                            let ok = out.succeeded;
                            let err = out.error_detail.clone();
                            (ok, false, false, Some(out), err)
                        }
                        Err(err) => {
                            if ctx.cancellation_token().is_cancelled() {
                                (
                                    false,
                                    false,
                                    true,
                                    None,
                                    Some("cancelled before agent run completed".into()),
                                )
                            } else {
                                let msg = format_error_chain(&err);
                                let reaped = matches!(
                                    classify_activity_fault_code(&err),
                                    Some(FaultCode::RunnerReaped | FaultCode::DrainStalled)
                                );
                                let failure_kind = reap_orphan_runner(
                                    ctx,
                                    runner_queue,
                                    input.run_id,
                                    req.pool,
                                    msg.clone(),
                                )
                                .await;
                                let synth = synthetic_agent_failure(
                                    input.run_id,
                                    failure_kind,
                                    msg.clone(),
                                );
                                (false, reaped, false, Some(synth), Some(msg))
                            }
                        }
                    };

                // 3. ALWAYS release capacity lease in `finally` path using a detached token.
                //    Under `p2-cli-fallback-slot-accounting`, report the observed CLI harness
                //    so `CapacityCoordinatorWorkflow` routes subsequent runs onto the active
                //    fallback CLI slot (or clears fallback on recovery, `#74`).
                let observed_cli_slot = agent_outcome
                    .as_ref()
                    .and_then(|out| out.harness)
                    .map(HarnessKind::cli_slot);
                let lease_released = if let Some(coord_id) = input.coordinator_workflow_id.as_deref()
                {
                    if ctx.patched("p2-cli-fallback-slot-accounting") {
                        release_agent_coordinator_lease(
                            ctx,
                            coord_id,
                            ReleaseAgentLeaseRequest {
                                run_id: input.run_id,
                                preferred_cli_slot: preferred_slot,
                                fallback_cli_slot: fallback_slot,
                                observed_cli_slot,
                            },
                        )
                        .await
                    } else {
                        release_coordinator_lease(ctx, Some(coord_id), input.run_id).await
                    }
                } else {
                    false
                };

                Ok(RunWorkflowOutput {
                    run_id: input.run_id,
                    succeeded,
                    effects_published: false,
                    lease_released,
                    reaped_on_drain,
                    runner_output: None,
                    error_summary,
                    check_outcome: None,
                    agent_outcome,
                    adversarial_stage1_outcome: None,
                    cancelled,
                    executed_platform_id: None,
                })
            }

            RunTaskKind::HotBackups(req) => {
                let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(300))
                    .task_queue(ORCHESTRATOR_TASK_QUEUE)
                    .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                    .build();

                let out = ctx
                    .execute_activity(MaintenanceActivities::run_hot_backups, req, opts)
                    .await?;

                Ok(RunWorkflowOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    effects_published: true,
                    lease_released: false,
                    reaped_on_drain: false,
                    runner_output: Some(out.snapshot_dir),
                    error_summary: None,
                    check_outcome: None,
                    agent_outcome: None,
                    adversarial_stage1_outcome: None,
                    cancelled: false,
                    executed_platform_id: None,
                })
            }

            RunTaskKind::WebhookReplay(req) => {
                let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
                    .task_queue(ORCHESTRATOR_TASK_QUEUE)
                    .build();

                let out = ctx
                    .execute_activity(MaintenanceActivities::replay_missed_webhooks, req, opts)
                    .await?;

                Ok(RunWorkflowOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    effects_published: true,
                    lease_released: false,
                    reaped_on_drain: false,
                    runner_output: Some(format!(
                        "scanned={} replayed={} deduplicated={}",
                        out.scanned, out.replayed, out.deduplicated
                    )),
                    error_summary: None,
                    check_outcome: None,
                    agent_outcome: None,
                    adversarial_stage1_outcome: None,
                    cancelled: false,
                    executed_platform_id: None,
                })
            }

            RunTaskKind::ReconcileOrphans(req) => {
                let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(120))
                    .task_queue(ORCHESTRATOR_TASK_QUEUE)
                    .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                    .build();

                let out = ctx
                    .execute_activity(MaintenanceActivities::reconcile_orphan_resources, req, opts)
                    .await?;

                Ok(RunWorkflowOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    effects_published: true,
                    lease_released: false,
                    reaped_on_drain: false,
                    runner_output: Some(format!(
                        "containers={} vms={} refs={} dirs={} pgids={} leases={}",
                        out.reaped_containers,
                        out.reaped_tart_vms,
                        out.deleted_staging_refs,
                        out.reaped_active_dirs,
                        out.killed_process_groups,
                        out.released_leases
                    )),
                    error_summary: None,
                    check_outcome: None,
                    agent_outcome: None,
                    adversarial_stage1_outcome: None,
                    cancelled: false,
                    executed_platform_id: None,
                })
            }

            RunTaskKind::PruneCachesAndArchives(req) => {
                // 1. Acquire P4 maintenance barrier lease (`active_linux_leases == 0`, `#33` AC 4).
                if let Some(coord_id) = input.coordinator_workflow_id.as_deref() {
                    let lease_req = LeaseRequest {
                        run_id: input.run_id,
                        pool: RunnerPool::LinuxStandard,
                        cli_slot: None,
                        fallback_cli_slot: None,
                        workitem_id: None,
                        project_id: input.project_id.clone(),
                        max_project_workitems: DEFAULT_MAX_PROJECT_WORKITEMS,
                        priority: LeasePriority::P4,
                        maintenance_barrier: true,
                        trusted_macos_release: false,
                        capacity_group: None,
                        memory_mib: None,
                    };
                    match acquire_coordinator_lease(
                        ctx,
                        coord_id,
                        lease_req,
                        Some("maintenance"),
                    )
                    .await
                    {
                        LeaseAcquireOutcome::Acquired => {}
                        LeaseAcquireOutcome::Cancelled => {
                            return Ok(cancelled_before_lease_output(input.run_id));
                        }
                        LeaseAcquireOutcome::SignalFailed(err_msg) => {
                            return Ok(RunWorkflowOutput {
                                run_id: input.run_id,
                                succeeded: false,
                                effects_published: false,
                                lease_released: false,
                                reaped_on_drain: false,
                                runner_output: None,
                                error_summary: Some(err_msg),
                                check_outcome: None,
                                agent_outcome: None,
                                adversarial_stage1_outcome: None,
                                cancelled: false,
                                executed_platform_id: None,
                            });
                        }
                    }
                }

                // 2. Execute daily Runner cache + tiered Run archive + closed-PR artifact branch prune.
                let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(300))
                    .task_queue(ORCHESTRATOR_TASK_QUEUE)
                    .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
                    .build();

                let act_res = ctx
                    .execute_activity(MaintenanceActivities::prune_caches_and_archives, req, opts)
                    .await;

                // 3. ALWAYS release the P4 maintenance barrier lease in `finally` path!
                let lease_released = release_coordinator_lease(
                    ctx,
                    input.coordinator_workflow_id.as_deref(),
                    input.run_id,
                )
                .await;

                match act_res {
                    Ok(out) => Ok(RunWorkflowOutput {
                        run_id: input.run_id,
                        succeeded: true,
                        effects_published: true,
                        lease_released,
                        reaped_on_drain: false,
                        runner_output: Some(format!(
                            "evicted_caches={} stage1={} stage2={} deleted_artifact_branches={}",
                            out.evicted_runner_caches.len(),
                            out.stage1_pruned_runs,
                            out.stage2_pruned_runs,
                            out.deleted_artifact_branches.len()
                        )),
                        error_summary: None,
                        check_outcome: None,
                        agent_outcome: None,
                        adversarial_stage1_outcome: None,
                        cancelled: false,
                        executed_platform_id: None,
                    }),
                    Err(err) => Err(err.into()),
                }
            }
        }
    }

    /// Delivered by `CapacityCoordinatorWorkflow` when this Run's capacity lease is admitted.
    #[signal(name = "lease_granted")]
    pub fn lease_granted(&mut self, _ctx: &mut SyncWorkflowContext<Self>, _run_id: RunId) {
        self.lease_granted = true;
    }

    /// Delivered by `CapacityCoordinatorWorkflow` when this Run's capacity lease is admitted
    /// under a redirected fallback CLI slot (e.g. `agy -> claude`, `#74`).
    #[signal(name = "lease_granted_with_slot")]
    pub fn lease_granted_with_slot(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        grant: LeaseGrantNotice,
    ) {
        self.granted_cli_slot = grant.cli_slot;
        self.lease_granted = true;
    }
}

async fn resolve_execution_plan_activity(
    ctx: &mut WorkflowContext<RunWorkflow>,
    req: ResolveExecutionPlanInput,
) -> Result<ResolveExecutionPlanOutput, Box<ActivityExecutionError>> {
    let opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
        .task_queue(ORCHESTRATOR_TASK_QUEUE)
        .retry_policy(RetryPolicy::builder().maximum_attempts(3).build())
        .build();
    ctx.execute_activity(OrchestratorActivities::resolve_execution_plan, req, opts)
        .await
        .map_err(Box::new)
}

/// Ensure Temporal's outer `StartToClose` timeout always includes `+180s` of headroom above the
/// admitted container's `timeout_minutes` so graceful `T-30s` deadline termination, bundle
/// extraction, transcript archival, and container teardown complete cleanly before Temporal
/// fires `StartToClose` (Fix #73).
fn runner_activity_start_to_close_timeout(
    base_run_timeout: Duration,
    plan_timeout_minutes: Option<u32>,
) -> Duration {
    let Some(mins) = plan_timeout_minutes else {
        return base_run_timeout;
    };
    let with_headroom = Duration::from_secs(u64::from(mins).saturating_mul(60).saturating_add(180));
    base_run_timeout.max(with_headroom)
}

/// Return `true` when an [`ActivityExecutionError`] represents a fail-closed `StaleExecutionPlan`
/// live platform/image drift rejection from a Runner backend (Spec §3.3).
pub(crate) fn is_stale_execution_plan_error(err: &ActivityExecutionError) -> bool {
    let mut current = err.cause();
    while let Some(incoming) = current {
        if let IncomingError::Application(app_err) = incoming
            && app_err.type_name() == Some(STALE_EXECUTION_PLAN_ERROR_TYPE)
        {
            return true;
        }
        current = incoming.cause();
    }
    err.to_string().contains(STALE_EXECUTION_PLAN_ERROR_TYPE)
}

fn is_activity_timeout_error(err: &ActivityExecutionError, msg: &str) -> bool {
    let mut current = err.cause();
    while let Some(incoming) = current {
        if let IncomingError::Timeout(timeout_err) = incoming {
            // A `Heartbeat` timeout means the worker process died, restarted during deploy,
            // or lost liveness mid-activity (a Runner/Worker fault -> `RunnerReaped`, eligible
            // for quiet 1x fresh-Runner retry), NOT that the task exceeded its execution
            // budget (`StartToClose` / `ScheduleToClose` -> `TimeoutExceeded`, Fix #29).
            return timeout_err.timeout_type() != TimeoutType::Heartbeat;
        }
        if let IncomingError::Application(app_err) = incoming
            && app_err.type_name() == Some("TimeoutExceeded")
        {
            return true;
        }
        current = incoming.cause();
    }
    let lower = msg.to_ascii_lowercase();
    if lower.contains("heartbeat") {
        return false;
    }
    lower.contains("activity timed out")
        || lower.contains("timeoutexceeded")
        || lower.contains("timeout_exceeded")
        || lower.contains("start_to_close")
        || lower.contains("timed out")
}

fn classify_activity_fault_code(err: &ActivityExecutionError) -> Option<FaultCode> {
    let mut current = err.cause();
    while let Some(incoming) = current {
        if let IncomingError::Application(app_err) = incoming
            && let Some(type_name) = app_err.type_name()
            && let Ok(code) = type_name.parse::<FaultCode>()
        {
            return Some(code);
        }
        current = incoming.cause();
    }
    None
}

fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut current = err.source();
    while let Some(src) = current {
        parts.push(src.to_string());
        current = src.source();
    }
    parts.join(": ")
}
