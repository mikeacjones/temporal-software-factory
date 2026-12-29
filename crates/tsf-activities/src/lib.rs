//! Temporal activity implementations bound to `tsf-workflows` activity contracts
//! via `#[activity(definition = ...)]` (ADR-0010).

pub mod adversarial;
pub mod agent;
pub mod automerge;
pub mod check;
pub mod climb;
pub mod decompose;
pub mod execution_plan;
pub mod explore;
pub mod implement;
pub mod inception;
pub mod prune;
pub mod public_release;
pub mod reaper;
pub mod release_pipeline;
pub mod release_staging;
pub mod review;
pub mod rework;
pub mod runner_common;
pub mod scout_retro;
pub mod telemetry;
pub mod upstream_watch;
pub mod wayfinder;
pub mod webhook;

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use tsf_adapters::backup::{BackupDate, HotBackupConfig, run_hot_backups};
use tsf_adapters::git_host::GitHostError;
use tsf_adapters::github::{GitHubError, HumanSurface, Notifier, OpsFaultReport, OpsFaultReporter};
use tsf_adapters::ledger::{EventInsert, RunsLedger};
use tsf_adapters::session_runtime::{
    InteractiveSessionRuntime, RunInteractiveTurnRequest, SessionRuntimeError,
};
use tsf_adapters::telemetry::OtlpExporter;
use tsf_adapters::ticket_tracker::TicketTrackerError;
use tsf_adapters::time::{current_unix_ms, current_utc_rfc3339};
use tsf_policy::fault::{FailureBucket, FaultCode};
use tsf_policy::harness::UsageStats;
use tsf_policy::mcp::ChangeKind;
use tsf_policy::triage::{BaseCheckResult, RunnerFailureKind};
use tsf_workflows::activities::{
    ApplyJudgementCallDispositionsInput, ApplyJudgementCallDispositionsOutput,
    ApproveDecomposePlanInput, ApproveDecomposePlanOutput, ArchiveAndUploadTestFlightInput,
    ArchiveAndUploadTestFlightOutput, ClimbBaseScoreSnapshot, EnsureFeatureParentIssueInput,
    EnsureFeatureParentIssueOutput, ExecuteAdversarialStage1Input,
    ExecuteAdversarialStage1Output, ExecuteAgentRunInput, ExecuteAgentRunOutput,
    ExecuteAutonomousMergeInput, ExecuteAutonomousMergeOutput, ExecuteCheckRunInput,
    ExecuteCheckRunOutput, ExecuteInteractiveTurnInput, ExecuteInteractiveTurnOutput,
    FetchAdversarialStage2ContextInput,
    FetchAdversarialStage2ContextOutput, FetchClimbContextInput, FetchClimbContextOutput,
    FetchDecomposeContextInput, FetchDecomposeContextOutput, FetchExploreContextInput,
    FetchExploreContextOutput, FetchOpenReviewThreadsInput, FetchOpenReviewThreadsOutput,
    FetchRetroContextInput, FetchRetroContextOutput, FetchReviewContextInput,
    FetchReviewContextOutput, FetchReworkContextInput, FetchReworkContextOutput,
    FetchScheduledExploreTargetInput, FetchScheduledExploreTargetOutput, FetchScoutContextInput,
    FetchScoutContextOutput, FetchUpstreamAssessContextInput, FetchUpstreamAssessContextOutput,
    FetchWayfinderContextInput, FetchWayfinderContextOutput, FetchWorkItemContextInput,
    FetchWorkItemContextOutput, FinalizeClimbCheckOutcomeInput, FinalizeClimbCheckOutcomeOutput,
    FinalizePublicReleaseInput, FinalizePublicReleaseOutput, IngestPublicIssueInput,
    IngestPublicIssueOutput, LookupBaseCheckCacheInput, LookupClimbBaseScoreInput,
    MarkSessionTurnFailedInput, MarkSessionTurnFailedOutput, MarkSessionTurnInterruptedInput,
    MarkSessionTurnInterruptedOutput, PersistBrakeOutcomeInput, PersistBrakeOutcomeOutput,
    PersistUpstreamAssessmentInput, PersistUpstreamAssessmentOutput, PollTestFlightProcessingInput,
    PollTestFlightProcessingOutput, PollUpstreamWatchInput, PollUpstreamWatchOutput,
    PreparePublicReleaseTreeInput, PreparePublicReleaseTreeOutput, ProvisionRepositoryInput,
    ProvisionRepositoryOutput, PruneCachesAndArchivesInput, PruneCachesAndArchivesOutput,
    PublishAdversarialEffectsInput, PublishAdversarialEffectsOutput, PublishBrakeInput,
    PublishBrakeOutput, PublishCheckEffectsInput,
    PublishCheckEffectsOutput, PublishClimbEffectsInput, PublishClimbEffectsOutput,
    PublishDecomposeEffectsInput, PublishDecomposeEffectsOutput, PublishExploreEffectsInput,
    PublishExploreEffectsOutput, PublishImplementEffectsInput, PublishImplementEffectsOutput,
    PublishPublicReleasePrInput, PublishPublicReleasePrOutput, PublishRetroEffectsInput,
    PublishRetroEffectsOutput, PublishReviewEffectsInput, PublishReviewEffectsOutput,
    InspectExternalCiInput, InspectExternalCiOutput,
    PublishRunEffectsInput, PublishRunEffectsOutput, PublishScoutEffectsInput,
    PublishScoutEffectsOutput, PublishUpstreamAssessmentInput, PublishUpstreamAssessmentOutput,
    PublishWayfinderEffectsInput, PublishWayfinderEffectsOutput, ReapOrphanRunInput,
    ReapOrphanRunOutput, ReconcileFeatureFrontierInput, ReconcileFeatureFrontierOutput,
    ReconcileOrphanResourcesInput, ReconcileOrphanResourcesOutput,
    RecordBrakePublicationExhaustedInput, RecordBrakePublicationExhaustedOutput,
    RecordClimbBaseScoreInput,
    ReplayMissedWebhooksInput, ReplayMissedWebhooksOutput, ReportOpsFaultInput,
    ResolveExecutionPlanInput, ResolveExecutionPlanOutput, RunHotBackupsInput, RunHotBackupsOutput, StageAndScanPublicReleaseInput,
    StageAndScanPublicReleaseOutput, StageReleaseMetadataInput, StageReleaseMetadataOutput,
    StageSpokenShelfDraftPrInput, StageSpokenShelfDraftPrOutput, SyncFeatureLedgerStateInput,
    SyncFeatureLedgerStateOutput, UpsertTestFlightWhatToTestInput,
    UpsertTestFlightWhatToTestOutput, VerifyHumanBlockerInput, VerifyHumanBlockerOutput,
};

use crate::adversarial::{
    AdversarialEffectsPublisher, AdversarialStage1Executor, AdversarialStage2ContextFetcher,
};
use crate::agent::AgentRunExecutor;
use crate::automerge::AutonomousMergeExecutor;
use crate::check::{CheckEffectsPublisher, CheckRunExecutor, ReapOrphanRunExecutor};
use crate::climb::ClimbExecutor;
use crate::decompose::{DecomposeExecutor, HumanBlockerVerifier};
use crate::execution_plan::{
    ExecutionPlanResolver, default_fallback_execution_plan, stale_execution_plan_activity_error,
};
use crate::explore::{ExploreContextFetcher, ExploreEffectsPublisher};
use crate::implement::{ImplementEffectsPublisher, WorkItemContextFetcher};
use crate::inception::ProvisionRepositoryExecutor;
use crate::prune::CacheArchivePruneExecutor;
use crate::public_release::PublicReleaseExecutor;
use crate::reaper::OrphanReconcileExecutor;
use crate::review::{ReviewContextFetcher, ReviewEffectsPublisher};
use crate::rework::ReworkContextFetcher;
use crate::scout_retro::ScoutRetroExecutor;
use crate::wayfinder::WayfinderExecutor;

/// Convert a [`GitHubError`] from an Orchestrator activity into a Temporal [`ActivityError`],
/// mapping HTTP `403`/`429` `Retry-After` / `x-ratelimit-reset` delays into
/// `ApplicationFailure::next_retry_delay` (ADR-0004, ADR-0010, Spec §1.3).
pub fn github_error_to_activity_error(context: &str, err: GitHubError) -> ActivityError {
    match err {
        GitHubError::RateLimited {
            status,
            retry_after,
            message,
        } => ActivityError::Application(Box::new(
            ApplicationFailure::builder(format!(
                "{context}: GitHub rate limited (HTTP {status}), retry after {retry_after:?}: {message}"
            ))
            .type_name(FaultCode::UpstreamOverloaded.as_str().to_string())
            .next_retry_delay(retry_after)
            .build(),
        )),
        GitHubError::Api { status, message } if matches!(status, 401 | 403 | 404) => {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "{context}: permanent GitHub API error (HTTP {status}): {message}"
            ))))
        }
        GitHubError::UnknownOwner(owner) => {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "{context}: unknown GitHub App owner '{owner}'"
            ))))
        }
        GitHubError::InvalidRepoSlug(slug) => {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "{context}: invalid GitHub repository slug '{slug}'"
            ))))
        }
        other => ActivityError::Application(Box::new(
            ApplicationFailure::builder(format!("{context}: {other}"))
                .type_name(FaultCode::NetworkBlip.as_str().to_string())
                .build(),
        )),
    }
}

/// Convert a [`GitHostError`] into a Temporal [`ActivityError`], mapping rate-limit delays and
/// separating transient transport/provider faults from permanent configuration/authority failures.
pub fn git_host_error_to_activity_error(op: &str, err: GitHostError) -> ActivityError {
    match err {
        GitHostError::RateLimited {
            retry_after_secs,
            message,
        } => ActivityError::Application(Box::new(
            ApplicationFailure::builder(format!("{op} rate limited: {message}"))
                .type_name(FaultCode::NetworkBlip.as_str().to_string())
                .next_retry_delay(std::time::Duration::from_secs(retry_after_secs.max(1)))
                .build(),
        )),
        GitHostError::Provider(msg) | GitHostError::Conflict(msg) => {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!("{op} transient Git host error: {msg}"))
                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                    .build(),
            ))
        }
        GitHostError::NotFound(msg)
        | GitHostError::InvalidTarget(msg)
        | GitHostError::UnsupportedCapability(msg) => {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "{op} permanent Git host error: {msg}"
            ))))
        }
        GitHostError::UnauthorizedAuthority {
            operation,
            expected,
            actual,
        } => ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
            "{op} unauthorized authority on '{operation}': expected {expected:?}, got {actual:?}"
        )))),
    }
}

/// Convert a [`TicketTrackerError`] into a Temporal [`ActivityError`].
pub fn ticket_tracker_error_to_activity_error(
    op: &str,
    err: TicketTrackerError,
) -> ActivityError {
    match err {
        TicketTrackerError::RateLimited {
            retry_after_secs,
            message,
        } => ActivityError::Application(Box::new(
            ApplicationFailure::builder(format!("{op} rate limited: {message}"))
                .type_name(FaultCode::UpstreamOverloaded.as_str().to_string())
                .next_retry_delay(std::time::Duration::from_secs(retry_after_secs.max(1)))
                .build(),
        )),
        TicketTrackerError::Provider(msg) | TicketTrackerError::NotFound(msg) => {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!("{op} transient ticket tracker error: {msg}"))
                    .type_name(FaultCode::NetworkBlip.as_str().to_string())
                    .build(),
            ))
        }
        TicketTrackerError::InvalidTarget(msg) | TicketTrackerError::Configuration(msg) => {
            ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                "{op} permanent ticket tracker error: {msg}"
            ))))
        }
        TicketTrackerError::UnauthorizedAuthority {
            operation,
            expected,
            actual,
        } => ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
            "{op} unauthorized authority on '{operation}': expected {expected:?}, got {actual:?}"
        )))),
    }
}

/// Object-safe async sink for surfacing global operational faults (`tsf:ops`).
pub trait OpsAlertSink: Send + Sync {
    fn report_ops_fault<'a>(
        &'a self,
        report: OpsFaultReport,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

/// Adapter wiring [`OpsFaultReporter`] into [`OpsAlertSink`].
pub struct ReporterOpsAlertSink<H, N> {
    reporter: OpsFaultReporter<H, N>,
}

impl<H: HumanSurface + 'static, N: Notifier + 'static> ReporterOpsAlertSink<H, N> {
    pub fn new(reporter: OpsFaultReporter<H, N>) -> Self {
        Self { reporter }
    }
}

impl<H: HumanSurface + 'static, N: Notifier + 'static> OpsAlertSink for ReporterOpsAlertSink<H, N> {
    fn report_ops_fault<'a>(
        &'a self,
        report: OpsFaultReport,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.reporter
                .report_fault(&report)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }
}

/// Injectable execution hook for `RunnerActivitiesImpl::run_step` so host
/// integration tests can run deterministic long-lived / heartbeating steps
/// while observing `ActivityContext` cancellation and `drain_deadline_expired`.
pub trait RunnerStepExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        ctx: ActivityContext,
        input: String,
        drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<String, ActivityError>> + Send + 'a>>;
}

/// Concrete activity handler implementing `tsf_workflows::activities::RunnerActivities`.
#[derive(Clone)]
pub struct RunnerActivitiesImpl {
    drain_deadline_expired: Arc<AtomicBool>,
    executor: Option<Arc<dyn RunnerStepExecutor>>,
    check_executor: Option<Arc<dyn CheckRunExecutor>>,
    adversarial_executor: Option<Arc<dyn AdversarialStage1Executor>>,
    agent_executor: Option<Arc<dyn AgentRunExecutor>>,
    reap_executor: Option<Arc<dyn ReapOrphanRunExecutor>>,
    telemetry: Option<Arc<OtlpExporter>>,
}

impl Default for RunnerActivitiesImpl {
    fn default() -> Self {
        Self {
            drain_deadline_expired: Arc::new(AtomicBool::new(false)),
            executor: None,
            check_executor: None,
            adversarial_executor: None,
            agent_executor: None,
            reap_executor: None,
            telemetry: None,
        }
    }
}

impl RunnerActivitiesImpl {
    /// Construct a Runner activity handler sharing the supervisor's Stage-A drain deadline flag.
    pub fn with_drain_flag(drain_deadline_expired: Arc<AtomicBool>) -> Self {
        Self {
            drain_deadline_expired,
            executor: None,
            check_executor: None,
            adversarial_executor: None,
            agent_executor: None,
            reap_executor: None,
            telemetry: None,
        }
    }

    /// Attach a custom step executor (primarily for deterministic host integration tests).
    pub fn with_executor(mut self, executor: Arc<dyn RunnerStepExecutor>) -> Self {
        self.executor = Some(executor);
        self
    }

    /// Attach a concrete `ExecuteCheckRun` executor (`RunnerCheckRunExecutor` in production).
    pub fn with_check_executor(mut self, check_executor: Arc<dyn CheckRunExecutor>) -> Self {
        self.check_executor = Some(check_executor);
        self
    }

    /// Attach a concrete `ExecuteAdversarialStage1Run` executor (`RunnerAdversarialStage1Executor` in production).
    pub fn with_adversarial_executor(
        mut self,
        adversarial_executor: Arc<dyn AdversarialStage1Executor>,
    ) -> Self {
        self.adversarial_executor = Some(adversarial_executor);
        self
    }

    /// Attach a concrete `ExecuteAgentRun` executor (`RunnerAgentRunExecutor` in production).
    pub fn with_agent_executor(mut self, agent_executor: Arc<dyn AgentRunExecutor>) -> Self {
        self.agent_executor = Some(agent_executor);
        self
    }

    /// Attach a concrete `ReapAndClassifyOrphanRun` executor (`RunnerReapOrphanExecutor` in production).
    pub fn with_reap_executor(mut self, reap_executor: Arc<dyn ReapOrphanRunExecutor>) -> Self {
        self.reap_executor = Some(reap_executor);
        self
    }

    /// Attach an opt-in host-side OTLP span exporter (`TSF_OTLP_ENDPOINT`, `#53`).
    pub fn with_telemetry(mut self, exporter: Arc<OtlpExporter>) -> Self {
        self.telemetry = Some(exporter);
        self
    }

    /// Conditionally attach an opt-in host-side OTLP span exporter (`None` = zero-overhead no-op).
    pub fn with_optional_telemetry(mut self, exporter: Option<Arc<OtlpExporter>>) -> Self {
        self.telemetry = exporter;
        self
    }

    /// Inspect whether the Stage-A `40m` drain deadline has expired.
    pub fn is_drain_deadline_expired(&self) -> bool {
        self.drain_deadline_expired.load(Ordering::SeqCst)
    }
}

#[activities]
impl RunnerActivitiesImpl {
    #[activity(definition = tsf_workflows::activities::RunStep)]
    pub async fn run_step(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: String,
    ) -> Result<String, ActivityError> {
        if let Some(exec) = &self.executor {
            return exec
                .execute(ctx, input, self.drain_deadline_expired.clone())
                .await;
        }

        if ctx.is_cancelled() {
            if self.drain_deadline_expired.load(Ordering::SeqCst) {
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::builder(
                        "DrainStalled: RunnerFault:RunnerReaped after Stage-A drain deadline expired",
                    )
                    .type_name(FaultCode::RunnerReaped.as_str().to_string())
                    .non_retryable(true)
                    .build(),
                )));
            }
            return Err(ActivityError::Cancelled { details: None });
        }

        Ok(format!("ok({input})"))
    }

    #[activity(definition = tsf_workflows::activities::ExecuteCheckRun)]
    pub async fn execute_check_run(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ExecuteCheckRunInput,
    ) -> Result<ExecuteCheckRunOutput, ActivityError> {
        let inbound_headers = self.telemetry.as_ref().map(|_| ctx.headers().clone());
        let started_ms = current_unix_ms();

        let result = if let Some(exec) = &self.check_executor {
            exec.execute_check(ctx, input.clone(), self.drain_deadline_expired.clone())
                .await
        } else {
            Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: false,
                check_config_sha: String::new(),
                flaky_reruns_allowed: 0,
                failing_step: None,
                exit_code: None,
                raw_excerpt: "ExecuteCheckRun executor not configured on this worker".into(),
                preflight_failure: None,
                runner_failure: Some(RunnerFailureKind::StartFailed),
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
            })
        };

        if let (Some(exporter), Some(headers)) = (&self.telemetry, &inbound_headers) {
            let finished_ms = current_unix_ms();
            crate::telemetry::export_check_run_span(
                exporter,
                headers,
                &input,
                &result,
                started_ms,
                finished_ms,
            );
        }
        result
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAgentRun)]
    pub async fn execute_agent_run(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ExecuteAgentRunInput,
    ) -> Result<ExecuteAgentRunOutput, ActivityError> {
        let inbound_headers = self.telemetry.as_ref().map(|_| ctx.headers().clone());
        let started_ms = current_unix_ms();

        let (result, recorded_tool_calls) = if let Some(exec) = &self.agent_executor {
            let exec_cl = Arc::clone(exec);
            let drain = self.drain_deadline_expired.clone();
            let inp_cl = input.clone();
            crate::telemetry::with_run_tool_call_tracker(async move {
                exec_cl.execute_agent(ctx, inp_cl, drain).await
            })
            .await
        } else {
            (
                Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: false,
                    harness: None,
                    model: None,
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: None,
                    failure_bucket: Some(FailureBucket::RunnerFault),
                    fault_code: Some(FaultCode::StartFailed),
                    error_detail: Some(
                        "ExecuteAgentRun executor not configured on this worker".into(),
                    ),
                    quota_exhausted_reset_ms: None,
                    runner_failure: Some(RunnerFailureKind::StartFailed),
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
                }),
                Some(0),
            )
        };

        if let (Some(exporter), Some(headers)) = (&self.telemetry, &inbound_headers) {
            let finished_ms = current_unix_ms();
            crate::telemetry::export_agent_run_span(
                exporter,
                headers,
                &input,
                &result,
                recorded_tool_calls,
                started_ms,
                finished_ms,
            );
        }
        result
    }

    #[activity(definition = tsf_workflows::activities::ReapAndClassifyOrphanRun)]
    pub async fn reap_and_classify_orphan_run(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReapOrphanRunInput,
    ) -> Result<ReapOrphanRunOutput, ActivityError> {
        if let Some(exec) = &self.reap_executor {
            return exec.reap_and_classify(input).await;
        }

        Ok(ReapOrphanRunOutput {
            run_id: input.run_id,
            failure_kind: RunnerFailureKind::RunnerReaped,
            container_removed: false,
            detail: input.error_detail,
        })
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAdversarialStage1Run)]
    pub async fn execute_adversarial_stage1_run(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ExecuteAdversarialStage1Input,
    ) -> Result<ExecuteAdversarialStage1Output, ActivityError> {
        if let Some(exec) = &self.adversarial_executor {
            return exec
                .execute_adversarial_stage1(ctx, input, self.drain_deadline_expired.clone())
                .await;
        }

        let msg = "ExecuteAdversarialStage1Run executor not configured on this worker".to_string();
        Ok(ExecuteAdversarialStage1Output {
            run_id: input.run_id,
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
            summary: msg.clone(),
            failure_reasons: vec![msg.clone()],
            raw_excerpt: msg,
            force_human_merge: false,
            policy_floor_relaxations: Vec::new(),
            forbidden_path_failure: None,
            preflight_failure: None,
            runner_failure: Some(RunnerFailureKind::StartFailed),
            disk_floor_refused: None,
            archive_path: None,
            duration_ms: 0,
            started_at_ms: 0,
            finished_at_ms: 0,
            stage2_required: false,
            stage2_ui_grant: tsf_policy::adversarial::Stage2UiRuntimeToolGrant::None,
        })
    }
}

/// Injectable execution seam for Track 1 Upstream Release Watcher host activities (Spec §2, ADR-0016).
pub trait UpstreamWatchExecutor: Send + Sync {
    fn poll_upstream_watch<'a>(
        &'a self,
        input: PollUpstreamWatchInput,
    ) -> Pin<Box<dyn Future<Output = Result<PollUpstreamWatchOutput, ActivityError>> + Send + 'a>>;

    fn fetch_upstream_assess_context<'a>(
        &'a self,
        input: FetchUpstreamAssessContextInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<FetchUpstreamAssessContextOutput, ActivityError>>
                + Send
                + 'a,
        >,
    >;

    fn persist_upstream_assessment<'a>(
        &'a self,
        input: PersistUpstreamAssessmentInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<PersistUpstreamAssessmentOutput, ActivityError>>
                + Send
                + 'a,
        >,
    >;

    fn publish_upstream_assessment<'a>(
        &'a self,
        input: PublishUpstreamAssessmentInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<PublishUpstreamAssessmentOutput, ActivityError>>
                + Send
                + 'a,
        >,
    >;
}

/// Injectable execution seam for Track 3 Trusted Host-Side iOS Release Staging & SpokenShelf Draft PR
/// activities (Spec §4, ADR-0015).
pub trait ReleaseStagingExecutor: Send + Sync {
    fn stage_release_metadata<'a>(
        &'a self,
        input: StageReleaseMetadataInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<StageReleaseMetadataOutput, ActivityError>> + Send + 'a>,
    >;

    fn archive_and_upload_testflight<'a>(
        &'a self,
        ctx: ActivityContext,
        input: ArchiveAndUploadTestFlightInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ArchiveAndUploadTestFlightOutput, ActivityError>>
                + Send
                + 'a,
        >,
    >;

    fn poll_testflight_processing<'a>(
        &'a self,
        input: PollTestFlightProcessingInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PollTestFlightProcessingOutput, ActivityError>> + Send + 'a>,
    >;

    fn upsert_testflight_what_to_test<'a>(
        &'a self,
        input: UpsertTestFlightWhatToTestInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UpsertTestFlightWhatToTestOutput, ActivityError>>
                + Send
                + 'a,
        >,
    >;

    fn stage_spokenshelf_draft_pr<'a>(
        &'a self,
        input: StageSpokenShelfDraftPrInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<StageSpokenShelfDraftPrOutput, ActivityError>> + Send + 'a>,
    >;
}

/// Optional observer invoked whenever `OrchestratorActivitiesImpl::publish_run_effects` executes.
pub type PublishObserver = Arc<dyn Fn(&PublishRunEffectsInput) + Send + Sync>;

/// Concrete activity handler implementing `tsf_workflows::activities::OrchestratorActivities`.
#[derive(Default, Clone)]
pub struct OrchestratorActivitiesImpl {
    observer: Option<PublishObserver>,
    check_publisher: Option<Arc<dyn CheckEffectsPublisher>>,
    adversarial_publisher: Option<Arc<dyn AdversarialEffectsPublisher>>,
    context_fetcher: Option<Arc<dyn WorkItemContextFetcher>>,
    implement_publisher: Option<Arc<dyn ImplementEffectsPublisher>>,
    review_context_fetcher: Option<Arc<dyn ReviewContextFetcher>>,
    review_publisher: Option<Arc<dyn ReviewEffectsPublisher>>,
    rework_context_fetcher: Option<Arc<dyn ReworkContextFetcher>>,
    explore_context_fetcher: Option<Arc<dyn ExploreContextFetcher>>,
    explore_publisher: Option<Arc<dyn ExploreEffectsPublisher>>,
    provision_repository: Option<Arc<dyn ProvisionRepositoryExecutor>>,
    public_release_executor: Option<Arc<dyn PublicReleaseExecutor>>,
    decompose_executor: Option<Arc<dyn DecomposeExecutor>>,
    human_blocker_verifier: Option<Arc<dyn HumanBlockerVerifier>>,
    wayfinder_executor: Option<Arc<dyn WayfinderExecutor>>,
    scout_retro_executor: Option<Arc<dyn ScoutRetroExecutor>>,
    release_steward_executor: Option<Arc<dyn crate::release_pipeline::ReleaseStewardExecutor>>,
    adversarial_stage2_context_fetcher: Option<Arc<dyn AdversarialStage2ContextFetcher>>,
    autonomous_merge_executor: Option<Arc<dyn AutonomousMergeExecutor>>,
    climb_executor: Option<Arc<dyn ClimbExecutor>>,
    upstream_watch_executor: Option<Arc<dyn UpstreamWatchExecutor>>,
    release_staging_executor: Option<Arc<dyn ReleaseStagingExecutor>>,
    interactive_session_runtime: Option<Arc<InteractiveSessionRuntime>>,
    execution_plan_resolver: Option<Arc<dyn ExecutionPlanResolver>>,
    ops_sink: Option<Arc<dyn OpsAlertSink>>,
    ledger: Option<Arc<std::sync::Mutex<RunsLedger>>>,
}

impl OrchestratorActivitiesImpl {
    pub fn with_observer(observer: PublishObserver) -> Self {
        Self {
            observer: Some(observer),
            ..Self::default()
        }
    }

    pub fn with_ops_sink(mut self, ops_sink: Arc<dyn OpsAlertSink>) -> Self {
        self.ops_sink = Some(ops_sink);
        self
    }

    pub fn with_ledger(mut self, ledger: Arc<std::sync::Mutex<RunsLedger>>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    pub fn with_execution_plan_resolver(
        mut self,
        resolver: Arc<dyn ExecutionPlanResolver>,
    ) -> Self {
        self.execution_plan_resolver = Some(resolver);
        self
    }

    pub fn with_check_publisher(mut self, publisher: Arc<dyn CheckEffectsPublisher>) -> Self {
        self.check_publisher = Some(publisher);
        self
    }

    pub fn with_adversarial_publisher(
        mut self,
        publisher: Arc<dyn AdversarialEffectsPublisher>,
    ) -> Self {
        self.adversarial_publisher = Some(publisher);
        self
    }

    pub fn with_context_fetcher(mut self, fetcher: Arc<dyn WorkItemContextFetcher>) -> Self {
        self.context_fetcher = Some(fetcher);
        self
    }

    pub fn with_implement_publisher(
        mut self,
        publisher: Arc<dyn ImplementEffectsPublisher>,
    ) -> Self {
        self.implement_publisher = Some(publisher);
        self
    }

    pub fn with_review_context_fetcher(mut self, fetcher: Arc<dyn ReviewContextFetcher>) -> Self {
        self.review_context_fetcher = Some(fetcher);
        self
    }

    pub fn with_review_publisher(mut self, publisher: Arc<dyn ReviewEffectsPublisher>) -> Self {
        self.review_publisher = Some(publisher);
        self
    }

    pub fn with_rework_context_fetcher(mut self, fetcher: Arc<dyn ReworkContextFetcher>) -> Self {
        self.rework_context_fetcher = Some(fetcher);
        self
    }

    pub fn with_explore_context_fetcher(
        mut self,
        fetcher: Arc<dyn ExploreContextFetcher>,
    ) -> Self {
        self.explore_context_fetcher = Some(fetcher);
        self
    }

    pub fn with_explore_publisher(mut self, publisher: Arc<dyn ExploreEffectsPublisher>) -> Self {
        self.explore_publisher = Some(publisher);
        self
    }

    pub fn with_provision_repository(
        mut self,
        executor: Arc<dyn ProvisionRepositoryExecutor>,
    ) -> Self {
        self.provision_repository = Some(executor);
        self
    }

    pub fn with_public_release_executor(
        mut self,
        executor: Arc<dyn PublicReleaseExecutor>,
    ) -> Self {
        self.public_release_executor = Some(executor);
        self
    }

    pub fn with_decompose_executor(mut self, executor: Arc<dyn DecomposeExecutor>) -> Self {
        self.decompose_executor = Some(executor);
        self
    }

    pub fn with_human_blocker_verifier(
        mut self,
        verifier: Arc<dyn HumanBlockerVerifier>,
    ) -> Self {
        self.human_blocker_verifier = Some(verifier);
        self
    }

    pub fn with_wayfinder_executor(mut self, executor: Arc<dyn WayfinderExecutor>) -> Self {
        self.wayfinder_executor = Some(executor);
        self
    }

    pub fn with_scout_retro_executor(mut self, executor: Arc<dyn ScoutRetroExecutor>) -> Self {
        self.scout_retro_executor = Some(executor);
        self
    }

    pub fn with_release_steward_executor(
        mut self,
        executor: Arc<dyn crate::release_pipeline::ReleaseStewardExecutor>,
    ) -> Self {
        self.release_steward_executor = Some(executor);
        self
    }

    pub fn with_adversarial_stage2_context_fetcher(
        mut self,
        fetcher: Arc<dyn AdversarialStage2ContextFetcher>,
    ) -> Self {
        self.adversarial_stage2_context_fetcher = Some(fetcher);
        self
    }

    pub fn with_autonomous_merge_executor(
        mut self,
        executor: Arc<dyn AutonomousMergeExecutor>,
    ) -> Self {
        self.autonomous_merge_executor = Some(executor);
        self
    }

    pub fn with_climb_executor(mut self, executor: Arc<dyn ClimbExecutor>) -> Self {
        self.climb_executor = Some(executor);
        self
    }

    pub fn with_upstream_watch_executor(
        mut self,
        executor: Arc<dyn UpstreamWatchExecutor>,
    ) -> Self {
        self.upstream_watch_executor = Some(executor);
        self
    }

    pub fn with_release_staging_executor(
        mut self,
        executor: Arc<dyn ReleaseStagingExecutor>,
    ) -> Self {
        self.release_staging_executor = Some(executor);
        self
    }

    pub fn with_interactive_session_runtime(
        mut self,
        runtime: Arc<InteractiveSessionRuntime>,
    ) -> Self {
        self.interactive_session_runtime = Some(runtime);
        self
    }
}

#[activities]
impl OrchestratorActivitiesImpl {
    #[activity(definition = tsf_workflows::activities::PublishRunEffects)]
    pub async fn publish_run_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishRunEffectsInput,
    ) -> Result<PublishRunEffectsOutput, ActivityError> {
        if let Some(obs) = &self.observer {
            obs(&input);
        }
        tracing::info!(
            run_id = %input.run_id,
            project_id = %input.project_id,
            succeeded = input.succeeded,
            reaped_on_drain = input.reaped_on_drain,
            "published run effects"
        );
        Ok(PublishRunEffectsOutput {
            run_id: input.run_id,
            published: true,
            summary: input.runner_outcome,
        })
    }

    #[activity(definition = tsf_workflows::activities::LookupBaseCheckCache)]
    pub async fn lookup_base_check_cache(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: LookupBaseCheckCacheInput,
    ) -> Result<Option<BaseCheckResult>, ActivityError> {
        if let Some(pub_impl) = &self.check_publisher {
            return pub_impl.lookup_base_check_cache(input).await;
        }
        Ok(None)
    }

    #[activity(definition = tsf_workflows::activities::PublishCheckEffects)]
    pub async fn publish_check_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishCheckEffectsInput,
    ) -> Result<PublishCheckEffectsOutput, ActivityError> {
        if let Some(pub_impl) = &self.check_publisher {
            return pub_impl.publish_check_effects(input).await;
        }
        Ok(PublishCheckEffectsOutput {
            run_id: input.run_id,
            check_run_id: None,
            ledger_recorded: false,
            base_cache_written: false,
            pinned_comment_id: None,
        })
    }

    #[activity(definition = tsf_workflows::activities::PersistBrakeOutcome)]
    pub async fn persist_brake_outcome(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PersistBrakeOutcomeInput,
    ) -> Result<PersistBrakeOutcomeOutput, ActivityError> {
        if let Some(pub_impl) = &self.check_publisher {
            return pub_impl.persist_brake_outcome(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "CheckEffectsPublisher not configured on this worker for PersistBrakeOutcome",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PublishBrake)]
    pub async fn publish_brake(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishBrakeInput,
    ) -> Result<PublishBrakeOutput, ActivityError> {
        if let Some(pub_impl) = &self.check_publisher {
            return pub_impl.publish_brake(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "CheckEffectsPublisher not configured on this worker for PublishBrake",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::RecordBrakePublicationExhausted)]
    pub async fn record_brake_publication_exhausted(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: RecordBrakePublicationExhaustedInput,
    ) -> Result<RecordBrakePublicationExhaustedOutput, ActivityError> {
        if let Some(pub_impl) = &self.check_publisher {
            return pub_impl.record_brake_publication_exhausted(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "CheckEffectsPublisher not configured on this worker for RecordBrakePublicationExhausted",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::FetchWorkitemContext)]
    pub async fn fetch_workitem_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchWorkItemContextInput,
    ) -> Result<FetchWorkItemContextOutput, ActivityError> {
        if let Some(fetcher) = &self.context_fetcher {
            return fetcher.fetch_workitem_context(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "FetchWorkItemContext fetcher not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PublishImplementEffects)]
    pub async fn publish_implement_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishImplementEffectsInput,
    ) -> Result<PublishImplementEffectsOutput, ActivityError> {
        if let Some(pub_impl) = &self.implement_publisher {
            return pub_impl.publish_implement_effects(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "PublishImplementEffects publisher not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::FetchReviewContext)]
    pub async fn fetch_review_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReviewContextInput,
    ) -> Result<FetchReviewContextOutput, ActivityError> {
        if let Some(fetcher) = &self.review_context_fetcher {
            return fetcher.fetch_review_context(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "FetchReviewContext fetcher not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PublishReviewEffects)]
    pub async fn publish_review_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishReviewEffectsInput,
    ) -> Result<PublishReviewEffectsOutput, ActivityError> {
        if let Some(pub_impl) = &self.review_publisher {
            return pub_impl.publish_review_effects(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "PublishReviewEffects publisher not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::InspectExternalCi)]
    pub async fn inspect_external_ci(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: InspectExternalCiInput,
    ) -> Result<InspectExternalCiOutput, ActivityError> {
        if let Some(pub_impl) = &self.review_publisher {
            return pub_impl.inspect_external_ci(input).await;
        }
        Ok(InspectExternalCiOutput::no_external_checks())
    }

    #[activity(definition = tsf_workflows::activities::FetchOpenReviewThreads)]
    pub async fn fetch_open_review_threads(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchOpenReviewThreadsInput,
    ) -> Result<FetchOpenReviewThreadsOutput, ActivityError> {
        if let Some(fetcher) = &self.review_context_fetcher {
            return fetcher.fetch_open_review_threads(input).await;
        }
        Ok(FetchOpenReviewThreadsOutput::default())
    }

    #[activity(definition = tsf_workflows::activities::ApplyJudgementCallDispositions)]
    pub async fn apply_judgement_call_dispositions(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ApplyJudgementCallDispositionsInput,
    ) -> Result<ApplyJudgementCallDispositionsOutput, ActivityError> {
        if let Some(pub_impl) = &self.review_publisher {
            return pub_impl.apply_judgement_call_dispositions(input).await;
        }
        Ok(ApplyJudgementCallDispositionsOutput::default())
    }

    #[activity(definition = tsf_workflows::activities::FetchReworkContext)]
    pub async fn fetch_rework_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchReworkContextInput,
    ) -> Result<FetchReworkContextOutput, ActivityError> {
        if let Some(fetcher) = &self.rework_context_fetcher {
            return fetcher.fetch_rework_context(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "FetchReworkContext fetcher not configured on this worker",
            ),
        )))
    }

    // --- #35: Greenfield Project Inception ---
    #[activity(definition = tsf_workflows::activities::ProvisionRepository)]
    pub async fn provision_repository(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ProvisionRepositoryInput,
    ) -> Result<ProvisionRepositoryOutput, ActivityError> {
        if let Some(exec) = &self.provision_repository {
            return exec.provision_repository(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "ProvisionRepository executor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::ReportOpsFault)]
    pub async fn report_ops_fault(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReportOpsFaultInput,
    ) -> Result<bool, ActivityError> {
        if let Some(ledger) = &self.ledger
            && let Ok(guard) = ledger.lock()
        {
            let _ = guard.append_event(&EventInsert {
                project_id: "_ops".into(),
                channel_path: "ops/".into(),
                thread_id: input
                    .workitem_id
                    .clone()
                    .unwrap_or_else(|| format!("ops/{}", input.fault_code.as_str())),
                workitem_id: input.workitem_id.clone(),
                run_ulid: input.run_id.map(|r| r.to_string()),
                block_schema: "ops-fault@1".into(),
                actionable: true,
                prompt_rev: None,
                issue_body_sha256: None,
                payload_json: serde_json::json!({
                    "fault_code": input.fault_code.as_str(),
                    "summary": input.summary,
                    "detail": input.detail,
                })
                .to_string(),
                created_at_ms: current_unix_ms(),
            });
        }
        if let Some(sink) = &self.ops_sink {
            sink.report_ops_fault(OpsFaultReport {
                fault_code: input.fault_code,
                summary: input.summary,
                detail: input.detail,
                occurred_at_utc: current_utc_rfc3339(),
            })
            .await
            .map_err(|err| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!("report_ops_fault failed: {err}"))
                        .type_name(FaultCode::NetworkBlip.as_str().to_string())
                        .build(),
                ))
            })?;
            return Ok(true);
        }
        Ok(false)
    }

    // --- #46: Stage-1 0-token Adversarial verification ---
    #[activity(definition = tsf_workflows::activities::PublishAdversarialEffects)]
    pub async fn publish_adversarial_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishAdversarialEffectsInput,
    ) -> Result<PublishAdversarialEffectsOutput, ActivityError> {
        if let Some(pub_impl) = &self.adversarial_publisher {
            return pub_impl.publish_adversarial_effects(input).await;
        }
        Ok(PublishAdversarialEffectsOutput {
            run_id: input.run_id,
            check_run_id: None,
            ledger_recorded: false,
            event_recorded: false,
            pinned_comment_id: None,
        })
    }

    // --- #45: Fenced Public Companion Intake & Public Release ---
    #[activity(definition = tsf_workflows::activities::IngestPublicIssue)]
    pub async fn ingest_public_issue(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: IngestPublicIssueInput,
    ) -> Result<IngestPublicIssueOutput, ActivityError> {
        if let Some(exec) = &self.public_release_executor {
            return exec.ingest_public_issue(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "PublicReleaseExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PreparePublicReleaseTree)]
    pub async fn prepare_public_release_tree(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PreparePublicReleaseTreeInput,
    ) -> Result<PreparePublicReleaseTreeOutput, ActivityError> {
        if let Some(exec) = &self.public_release_executor {
            return exec.prepare_public_release_tree(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "PublicReleaseExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::StageAndScanPublicRelease)]
    pub async fn stage_and_scan_public_release(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: StageAndScanPublicReleaseInput,
    ) -> Result<StageAndScanPublicReleaseOutput, ActivityError> {
        if let Some(exec) = &self.public_release_executor {
            return exec.stage_and_scan_public_release(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "PublicReleaseExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PublishPublicReleasePr)]
    pub async fn publish_public_release_pr(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishPublicReleasePrInput,
    ) -> Result<PublishPublicReleasePrOutput, ActivityError> {
        if let Some(exec) = &self.public_release_executor {
            return exec.publish_public_release_pr(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "PublicReleaseExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::FinalizePublicRelease)]
    pub async fn finalize_public_release(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FinalizePublicReleaseInput,
    ) -> Result<FinalizePublicReleaseOutput, ActivityError> {
        if let Some(exec) = &self.public_release_executor {
            return exec.finalize_public_release(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "PublicReleaseExecutor not configured on this worker",
            ),
        )))
    }

    // --- #47: Read-only Explore Task & pre-code VerificationContract synthesis ---
    #[activity(definition = tsf_workflows::activities::FetchExploreContext)]
    pub async fn fetch_explore_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchExploreContextInput,
    ) -> Result<FetchExploreContextOutput, ActivityError> {
        if let Some(fetcher) = &self.explore_context_fetcher {
            return fetcher.fetch_explore_context(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "FetchExploreContext fetcher not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PublishExploreEffects)]
    pub async fn publish_explore_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishExploreEffectsInput,
    ) -> Result<PublishExploreEffectsOutput, ActivityError> {
        if let Some(pub_impl) = &self.explore_publisher {
            return pub_impl.publish_explore_effects(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "PublishExploreEffects publisher not configured on this worker",
            ),
        )))
    }

    // --- #49: Decompose spec-to-sub-issue DAG planner & `/tsf approve-plan` ---
    #[activity(definition = tsf_workflows::activities::FetchDecomposeContext)]
    pub async fn fetch_decompose_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchDecomposeContextInput,
    ) -> Result<FetchDecomposeContextOutput, ActivityError> {
        if let Some(exec) = &self.decompose_executor {
            return exec.fetch_decompose_context(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("DecomposeExecutor not configured on this worker"),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PublishDecomposeEffects)]
    pub async fn publish_decompose_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishDecomposeEffectsInput,
    ) -> Result<PublishDecomposeEffectsOutput, ActivityError> {
        if let Some(exec) = &self.decompose_executor {
            return exec.publish_decompose_effects(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("DecomposeExecutor not configured on this worker"),
        )))
    }

    #[activity(definition = tsf_workflows::activities::ApproveDecomposePlan)]
    pub async fn approve_decompose_plan(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ApproveDecomposePlanInput,
    ) -> Result<ApproveDecomposePlanOutput, ActivityError> {
        if let Some(exec) = &self.decompose_executor {
            return exec.approve_decompose_plan(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("DecomposeExecutor not configured on this worker"),
        )))
    }

    // --- Phase 3 Feature Request frontier reconciliation & HumanOnlyBlocker verification (Spec §8.3, §8.5, ADR-0019) ---
    #[activity(definition = tsf_workflows::activities::ReconcileFeatureFrontier)]
    pub async fn reconcile_feature_frontier(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReconcileFeatureFrontierInput,
    ) -> Result<ReconcileFeatureFrontierOutput, ActivityError> {
        if let Some(exec) = &self.decompose_executor {
            return exec.reconcile_feature_frontier(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("DecomposeExecutor not configured on this worker"),
        )))
    }

    #[activity(definition = tsf_workflows::activities::VerifyHumanBlocker)]
    pub async fn verify_human_blocker(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: VerifyHumanBlockerInput,
    ) -> Result<VerifyHumanBlockerOutput, ActivityError> {
        if let Some(verifier) = &self.human_blocker_verifier {
            return verifier.verify_human_blocker(input).await;
        }
        if let Some(exec) = &self.decompose_executor {
            return exec.verify_human_blocker(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "HumanBlockerVerifier / DecomposeExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::SyncFeatureLedgerState)]
    pub async fn sync_feature_ledger_state(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: SyncFeatureLedgerStateInput,
    ) -> Result<SyncFeatureLedgerStateOutput, ActivityError> {
        if let Some(exec) = &self.decompose_executor {
            return exec.sync_feature_ledger_state(input).await;
        }
        if let Some(ledger) = &self.ledger {
            return crate::decompose::sync_feature_ledger_state_with_ledger(ledger, None, input);
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "RunsLedger / DecomposeExecutor not configured on this worker for SyncFeatureLedgerState",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::EnsureFeatureParentIssue)]
    pub async fn ensure_feature_parent_issue(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: EnsureFeatureParentIssueInput,
    ) -> Result<EnsureFeatureParentIssueOutput, ActivityError> {
        if let Some(exec) = &self.decompose_executor {
            return exec.ensure_feature_parent_issue(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "DecomposeExecutor not configured on this worker for EnsureFeatureParentIssue",
            ),
        )))
    }

    // --- #48: Stateless per-turn Wayfinder planning & parallel AFK research ---
    #[activity(definition = tsf_workflows::activities::FetchWayfinderContext)]
    pub async fn fetch_wayfinder_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchWayfinderContextInput,
    ) -> Result<FetchWayfinderContextOutput, ActivityError> {
        if let Some(exec) = &self.wayfinder_executor {
            return exec.fetch_wayfinder_context(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("WayfinderExecutor not configured on this worker"),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PublishWayfinderEffects)]
    pub async fn publish_wayfinder_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishWayfinderEffectsInput,
    ) -> Result<PublishWayfinderEffectsOutput, ActivityError> {
        if let Some(exec) = &self.wayfinder_executor {
            return exec.publish_wayfinder_effects(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("WayfinderExecutor not configured on this worker"),
        )))
    }

    // --- #50: Scheduled Scout & 1-in-10 Retro ---
    #[activity(definition = tsf_workflows::activities::FetchScoutContext)]
    pub async fn fetch_scout_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchScoutContextInput,
    ) -> Result<FetchScoutContextOutput, ActivityError> {
        if let Some(exec) = &self.scout_retro_executor {
            return exec.fetch_scout_context(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("ScoutRetroExecutor not configured on this worker"),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PublishScoutEffects)]
    pub async fn publish_scout_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishScoutEffectsInput,
    ) -> Result<PublishScoutEffectsOutput, ActivityError> {
        if let Some(exec) = &self.scout_retro_executor {
            return exec.publish_scout_effects(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("ScoutRetroExecutor not configured on this worker"),
        )))
    }

    // --- ADR-0026 (Fix #68): Scheduled ReleaseSteward ---
    #[activity(definition = tsf_workflows::activities::FetchReleaseStewardContext)]
    pub async fn fetch_release_steward_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::FetchReleaseStewardContextInput,
    ) -> Result<tsf_workflows::activities::FetchReleaseStewardContextOutput, ActivityError> {
        if let Some(exec) = &self.release_steward_executor {
            return exec.fetch_release_steward_context(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("ReleaseStewardExecutor not configured on this worker"),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PublishReleaseStewardEffects)]
    pub async fn publish_release_steward_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::PublishReleaseStewardEffectsInput,
    ) -> Result<tsf_workflows::activities::PublishReleaseStewardEffectsOutput, ActivityError> {
        if let Some(exec) = &self.release_steward_executor {
            return exec.publish_release_steward_effects(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("ReleaseStewardExecutor not configured on this worker"),
        )))
    }

    #[activity(definition = tsf_workflows::activities::FetchRetroContext)]
    pub async fn fetch_retro_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchRetroContextInput,
    ) -> Result<FetchRetroContextOutput, ActivityError> {
        if let Some(exec) = &self.scout_retro_executor {
            return exec.fetch_retro_context(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("ScoutRetroExecutor not configured on this worker"),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PublishRetroEffects)]
    pub async fn publish_retro_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishRetroEffectsInput,
    ) -> Result<PublishRetroEffectsOutput, ActivityError> {
        if let Some(exec) = &self.scout_retro_executor {
            return exec.publish_retro_effects(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("ScoutRetroExecutor not configured on this worker"),
        )))
    }

    // --- #52: Stage-2 Cold `Adversarial verification` & Rung-3 `autonomous_squash` ---
    #[activity(definition = tsf_workflows::activities::FetchAdversarialStage2Context)]
    pub async fn fetch_adversarial_stage2_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchAdversarialStage2ContextInput,
    ) -> Result<FetchAdversarialStage2ContextOutput, ActivityError> {
        if let Some(fetcher) = &self.adversarial_stage2_context_fetcher {
            return fetcher.fetch_adversarial_stage2_context(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "AdversarialStage2ContextFetcher not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAutonomousMerge)]
    pub async fn execute_autonomous_merge(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteAutonomousMergeInput,
    ) -> Result<ExecuteAutonomousMergeOutput, ActivityError> {
        if let Some(exec) = &self.autonomous_merge_executor {
            return exec.execute_autonomous_merge(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "AutonomousMergeExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::FetchClimbContext)]
    pub async fn fetch_climb_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchClimbContextInput,
    ) -> Result<FetchClimbContextOutput, ActivityError> {
        if let Some(exec) = &self.climb_executor {
            return exec.fetch_climb_context(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("ClimbExecutor not configured on this worker"),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PublishClimbEffects)]
    pub async fn publish_climb_effects(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishClimbEffectsInput,
    ) -> Result<PublishClimbEffectsOutput, ActivityError> {
        if let Some(exec) = &self.climb_executor {
            return exec.publish_climb_effects(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("ClimbExecutor not configured on this worker"),
        )))
    }

    #[activity(definition = tsf_workflows::activities::LookupClimbBaseScore)]
    pub async fn lookup_climb_base_score(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: LookupClimbBaseScoreInput,
    ) -> Result<Option<ClimbBaseScoreSnapshot>, ActivityError> {
        if let Some(exec) = &self.climb_executor {
            return exec.lookup_climb_base_score(input).await;
        }
        Ok(None)
    }

    #[activity(definition = tsf_workflows::activities::RecordClimbBaseScore)]
    pub async fn record_climb_base_score(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: RecordClimbBaseScoreInput,
    ) -> Result<bool, ActivityError> {
        if let Some(exec) = &self.climb_executor {
            exec.record_climb_base_score(input).await?;
            return Ok(true);
        }
        Ok(false)
    }

    #[activity(definition = tsf_workflows::activities::FinalizeClimbCheckOutcome)]
    pub async fn finalize_climb_check_outcome(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FinalizeClimbCheckOutcomeInput,
    ) -> Result<FinalizeClimbCheckOutcomeOutput, ActivityError> {
        if let Some(exec) = &self.climb_executor {
            return exec.finalize_climb_check_outcome(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable("ClimbExecutor not configured on this worker"),
        )))
    }

    #[activity(definition = tsf_workflows::activities::FetchScheduledExploreTarget)]
    pub async fn fetch_scheduled_explore_target(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchScheduledExploreTargetInput,
    ) -> Result<FetchScheduledExploreTargetOutput, ActivityError> {
        if let Some(fetcher) = &self.explore_context_fetcher {
            return fetcher.fetch_scheduled_explore_target(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "ExploreContextFetcher not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PollUpstreamWatch)]
    pub async fn poll_upstream_watch(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PollUpstreamWatchInput,
    ) -> Result<PollUpstreamWatchOutput, ActivityError> {
        if let Some(exec) = &self.upstream_watch_executor {
            return exec.poll_upstream_watch(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "UpstreamWatchExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::FetchUpstreamAssessContext)]
    pub async fn fetch_upstream_assess_context(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: FetchUpstreamAssessContextInput,
    ) -> Result<FetchUpstreamAssessContextOutput, ActivityError> {
        if let Some(exec) = &self.upstream_watch_executor {
            return exec.fetch_upstream_assess_context(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "UpstreamWatchExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PersistUpstreamAssessment)]
    pub async fn persist_upstream_assessment(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PersistUpstreamAssessmentInput,
    ) -> Result<PersistUpstreamAssessmentOutput, ActivityError> {
        if let Some(exec) = &self.upstream_watch_executor {
            return exec.persist_upstream_assessment(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "UpstreamWatchExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PublishUpstreamAssessment)]
    pub async fn publish_upstream_assessment(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PublishUpstreamAssessmentInput,
    ) -> Result<PublishUpstreamAssessmentOutput, ActivityError> {
        if let Some(exec) = &self.upstream_watch_executor {
            return exec.publish_upstream_assessment(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "UpstreamWatchExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::StageReleaseMetadata)]
    pub async fn stage_release_metadata(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: StageReleaseMetadataInput,
    ) -> Result<StageReleaseMetadataOutput, ActivityError> {
        if let Some(exec) = &self.release_staging_executor {
            return exec.stage_release_metadata(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "ReleaseStagingExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::ArchiveAndUploadTestflight)]
    pub async fn archive_and_upload_testflight(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ArchiveAndUploadTestFlightInput,
    ) -> Result<ArchiveAndUploadTestFlightOutput, ActivityError> {
        if let Some(exec) = &self.release_staging_executor {
            return exec.archive_and_upload_testflight(ctx, input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "ReleaseStagingExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PollTestflightProcessing)]
    pub async fn poll_testflight_processing(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PollTestFlightProcessingInput,
    ) -> Result<PollTestFlightProcessingOutput, ActivityError> {
        if let Some(exec) = &self.release_staging_executor {
            return exec.poll_testflight_processing(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "ReleaseStagingExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::UpsertTestflightWhatToTest)]
    pub async fn upsert_testflight_what_to_test(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: UpsertTestFlightWhatToTestInput,
    ) -> Result<UpsertTestFlightWhatToTestOutput, ActivityError> {
        if let Some(exec) = &self.release_staging_executor {
            return exec.upsert_testflight_what_to_test(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "ReleaseStagingExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::StageSpokenshelfDraftPr)]
    pub async fn stage_spokenshelf_draft_pr(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: StageSpokenShelfDraftPrInput,
    ) -> Result<StageSpokenShelfDraftPrOutput, ActivityError> {
        if let Some(exec) = &self.release_staging_executor {
            return exec.stage_spokenshelf_draft_pr(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "ReleaseStagingExecutor not configured on this worker",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::ExecuteInteractiveTurn)]
    pub async fn execute_interactive_turn(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ExecuteInteractiveTurnInput,
    ) -> Result<ExecuteInteractiveTurnOutput, ActivityError> {
        let Some(runtime) = &self.interactive_session_runtime else {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(
                    "InteractiveSessionRuntime not configured on this worker",
                ),
            )));
        };

        if ctx.is_cancelled() {
            if let Ok(guard) = runtime.ledger().lock() {
                let _ = guard.mark_turn_interrupted_runtime(
                    &input.session_id,
                    &input.turn_id,
                    "interrupted_by_operator",
                    false,
                    current_unix_ms(),
                );
            }
            return Ok(ExecuteInteractiveTurnOutput {
                session_id: input.session_id,
                turn_id: input.turn_id,
                run_id: input.run_id,
                state: tsf_policy::console_contracts::SessionTurnState::Interrupted,
                cli_session_ref: None,
                continuation_sha256: None,
                resumed_from_summary: false,
                fallback_reason: None,
                committed_events: 0,
                yielded_awaiting_operator: false,
                yield_reason: None,
            });
        }

        let run_req = RunInteractiveTurnRequest {
            session_id: input.session_id.clone(),
            turn_id: input.turn_id.clone(),
            run_id: Some(input.run_id),
            profile: input.profile,
            execution_mode: input.execution_mode,
            harness: input.harness.clone(),
            adapter_mode: input.adapter_mode.clone(),
            model: input.model.clone(),
            prompt: input.prompt.clone(),
            timeout_secs: input.timeout_secs,
        };

        // Register active turn handle synchronously before spawning cancellation watcher so
        // `ctx.cancelled()` is guaranteed to interrupt the registered handle + container even
        // if cancellation races with container spawn.
        let (cancel, container_name) = match runtime.check_and_register_turn(&run_req) {
            Ok(pair) => pair,
            Err(err) => {
                if let Ok(guard) = runtime.ledger().lock() {
                    let _ = guard.mark_turn_failed(
                        &input.session_id,
                        &input.turn_id,
                        "launch_rejected",
                        None,
                        &err.to_string(),
                        true,
                        current_unix_ms(),
                    );
                }
                return Err(ActivityError::Application(Box::new(
                    ApplicationFailure::non_retryable(err.to_string()),
                )));
            }
        };

        // Spawn 5-second heartbeat task so Temporal delivers cancellation promptly.
        let hb_ctx = ctx.clone();
        let hb_label = format!("session-turn/{}/{}", input.session_id, input.turn_id);
        let hb_stop = Arc::new(AtomicBool::new(false));
        let hb_stop_task = Arc::clone(&hb_stop);
        let hb_task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                if hb_stop_task.load(Ordering::Acquire) {
                    break;
                }
                let _ = hb_ctx.record_heartbeat(hb_label.clone()).await;
            }
        });

        // Listen concurrently for Temporal activity cancellation (`interrupt_turn` signal) and
        // kill the disposable CLI container via `docker rm -f` within seconds.
        let cancel_ctx = ctx.clone();
        let cancel_runtime = Arc::clone(runtime);
        let cancel_token = cancel.clone();
        let cancel_sid = input.session_id.clone();
        let cancel_tid = input.turn_id.clone();
        let cancel_watcher = tokio::spawn(async move {
            cancel_ctx.cancelled().await;
            cancel_token.cancel("interrupted_by_operator");
            let _ = cancel_runtime
                .interrupt_active_turn(&cancel_sid, Some(&cancel_tid), "interrupted_by_operator")
                .await;
        });

        let exec_res = runtime
            .execute_turn_with_registered_handle_and_plan(
                run_req,
                cancel,
                container_name,
                input.resolved_plan.clone(),
            )
            .await;

        hb_stop.store(true, Ordering::Release);
        hb_task.abort();
        cancel_watcher.abort();

        match exec_res {
            Ok(out) => Ok(ExecuteInteractiveTurnOutput {
                session_id: out.session_id,
                turn_id: out.turn_id,
                run_id: input.run_id,
                state: out.state,
                cli_session_ref: out.cli_session_ref,
                continuation_sha256: out.continuation_sha256,
                resumed_from_summary: out.resumed_from_summary,
                fallback_reason: out.fallback_reason,
                committed_events: out.committed_events,
                yielded_awaiting_operator: out.yielded_awaiting_operator,
                yield_reason: out.yield_reason.map(|r| r.as_str().to_string()),
            }),
            Err(SessionRuntimeError::StaleExecutionPlan {
                platform_id,
                reason,
            }) => Err(stale_execution_plan_activity_error(format!(
                "stale execution plan for platform '{platform_id}': {reason}"
            ))),
            Err(err) => Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(err.to_string()),
            ))),
        }
    }

    #[activity(definition = tsf_workflows::activities::MarkSessionTurnInterrupted)]
    pub async fn mark_session_turn_interrupted(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: MarkSessionTurnInterruptedInput,
    ) -> Result<MarkSessionTurnInterruptedOutput, ActivityError> {
        let ledger = self
            .ledger
            .as_ref()
            .or_else(|| self.interactive_session_runtime.as_ref().map(|r| r.ledger()));
        let Some(ledger) = ledger else {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(
                    "RunsLedger not configured on this worker for MarkSessionTurnInterrupted",
                ),
            )));
        };
        let transitioned = {
            let guard = ledger.lock().map_err(|_| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    "runs-ledger mutex poisoned",
                )))
            })?;
            guard
                .mark_turn_interrupted_runtime(
                    &input.session_id,
                    &input.turn_id,
                    &input.reason,
                    false,
                    current_unix_ms(),
                )
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        e.to_string(),
                    )))
                })?
        };
        Ok(MarkSessionTurnInterruptedOutput { transitioned })
    }

    #[activity(definition = tsf_workflows::activities::MarkSessionTurnFailed)]
    pub async fn mark_session_turn_failed(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: MarkSessionTurnFailedInput,
    ) -> Result<MarkSessionTurnFailedOutput, ActivityError> {
        let ledger = self
            .ledger
            .as_ref()
            .or_else(|| self.interactive_session_runtime.as_ref().map(|r| r.ledger()));
        let Some(ledger) = ledger else {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::non_retryable(
                    "RunsLedger not configured on this worker for MarkSessionTurnFailed",
                ),
            )));
        };
        let transitioned = {
            let guard = ledger.lock().map_err(|_| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                    "runs-ledger mutex poisoned",
                )))
            })?;
            guard
                .mark_turn_failed_idempotent(
                    &input.session_id,
                    &input.turn_id,
                    &input.failure_bucket,
                    input.fault_code.as_deref(),
                    &input.error_message,
                    input.resumable,
                    current_unix_ms(),
                )
                .map_err(|e| {
                    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(
                        e.to_string(),
                    )))
                })?
        };
        Ok(MarkSessionTurnFailedOutput { transitioned })
    }

    #[activity(definition = tsf_workflows::activities::ResolveExecutionPlan)]
    pub async fn resolve_execution_plan(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ResolveExecutionPlanInput,
    ) -> Result<ResolveExecutionPlanOutput, ActivityError> {
        if let Some(resolver) = &self.execution_plan_resolver {
            return resolver.resolve_execution_plan(input).await;
        }
        Ok(default_fallback_execution_plan(&input))
    }
}

/// Dedicated activity handler registered strictly on the host `trusted-macos-release` Task Queue
/// (Trust Boundary 3, ADR-0015).
#[derive(Default, Clone)]
pub struct TrustedReleaseActivitiesImpl {
    executor: Option<Arc<dyn ReleaseStagingExecutor>>,
}

impl TrustedReleaseActivitiesImpl {
    pub fn with_executor(mut self, executor: Arc<dyn ReleaseStagingExecutor>) -> Self {
        self.executor = Some(executor);
        self
    }
}

#[activities]
impl TrustedReleaseActivitiesImpl {
    #[activity(definition = tsf_workflows::activities::ArchiveAndUploadTestflight)]
    pub async fn archive_and_upload_testflight(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: ArchiveAndUploadTestFlightInput,
    ) -> Result<ArchiveAndUploadTestFlightOutput, ActivityError> {
        if let Some(exec) = &self.executor {
            return exec.archive_and_upload_testflight(ctx, input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "TrustedReleaseActivitiesImpl ReleaseStagingExecutor not configured",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::PollTestflightProcessing)]
    pub async fn poll_testflight_processing(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PollTestFlightProcessingInput,
    ) -> Result<PollTestFlightProcessingOutput, ActivityError> {
        if let Some(exec) = &self.executor {
            return exec.poll_testflight_processing(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "TrustedReleaseActivitiesImpl ReleaseStagingExecutor not configured",
            ),
        )))
    }

    #[activity(definition = tsf_workflows::activities::UpsertTestflightWhatToTest)]
    pub async fn upsert_testflight_what_to_test(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: UpsertTestFlightWhatToTestInput,
    ) -> Result<UpsertTestFlightWhatToTestOutput, ActivityError> {
        if let Some(exec) = &self.executor {
            return exec.upsert_testflight_what_to_test(input).await;
        }
        Err(ActivityError::Application(Box::new(
            ApplicationFailure::non_retryable(
                "TrustedReleaseActivitiesImpl ReleaseStagingExecutor not configured",
            ),
        )))
    }
}

/// Injectable handler for `MaintenanceActivitiesImpl::replay_missed_webhooks` (ticket #27 seam).
pub trait WebhookReplayExecutor: Send + Sync {
    fn replay<'a>(
        &'a self,
        input: ReplayMissedWebhooksInput,
    ) -> Pin<Box<dyn Future<Output = Result<ReplayMissedWebhooksOutput, ActivityError>> + Send + 'a>>;
}

/// Concrete activity handler implementing `tsf_workflows::activities::MaintenanceActivities`.
#[derive(Default, Clone)]
pub struct MaintenanceActivitiesImpl {
    ops_sink: Option<Arc<dyn OpsAlertSink>>,
    webhook_replayer: Option<Arc<dyn WebhookReplayExecutor>>,
    orphan_reconciler: Option<Arc<dyn OrphanReconcileExecutor>>,
    cache_pruner: Option<Arc<dyn CacheArchivePruneExecutor>>,
}

impl MaintenanceActivitiesImpl {
    pub fn with_ops_sink(ops_sink: Arc<dyn OpsAlertSink>) -> Self {
        Self {
            ops_sink: Some(ops_sink),
            webhook_replayer: None,
            orphan_reconciler: None,
            cache_pruner: None,
        }
    }

    pub fn with_webhook_replayer(mut self, replayer: Arc<dyn WebhookReplayExecutor>) -> Self {
        self.webhook_replayer = Some(replayer);
        self
    }

    pub fn with_orphan_reconciler(mut self, reconciler: Arc<dyn OrphanReconcileExecutor>) -> Self {
        self.orphan_reconciler = Some(reconciler);
        self
    }

    pub fn with_cache_pruner(mut self, pruner: Arc<dyn CacheArchivePruneExecutor>) -> Self {
        self.cache_pruner = Some(pruner);
        self
    }
}

#[activities]
impl MaintenanceActivitiesImpl {
    #[activity(definition = tsf_workflows::activities::RunHotBackups)]
    pub async fn run_hot_backups(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: RunHotBackupsInput,
    ) -> Result<RunHotBackupsOutput, ActivityError> {
        let mut cfg = HotBackupConfig::for_state_dir(&input.state_dir);
        if let Some(daily) = input.daily_retention {
            cfg.daily_retention = daily;
        }
        if let Some(weekly) = input.weekly_retention {
            cfg.weekly_retention = weekly;
        }

        let date = match &input.date_ymd {
            Some(raw) => BackupDate::parse_ymd(raw).ok_or_else(|| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "invalid backup date '{raw}'"
                ))))
            })?,
            None => BackupDate::today_utc(),
        };

        let result = tokio::task::spawn_blocking(move || run_hot_backups(&cfg, date))
            .await
            .map_err(|join_err| {
                ActivityError::Application(Box::new(ApplicationFailure::non_retryable(format!(
                    "backup task panicked: {join_err}"
                ))))
            })?;

        match result {
            Ok(report) => Ok(RunHotBackupsOutput {
                date_ymd: report.date_ymd,
                snapshot_dir: report.snapshot_dir.display().to_string(),
                temporal_db_backed_up: report.temporal_db_backed_up,
                runs_ledger_db_backed_up: report.runs_ledger_db_backed_up,
                copied_configs: report.copied_configs,
                pruned_dirs: report.pruned_dirs,
            }),
            Err(err) => {
                let err_msg = err.to_string();
                tracing::error!(error = %err_msg, "hot backup failed; raising BackupFailed ops alert");
                if let Some(sink) = &self.ops_sink {
                    let fault_report = OpsFaultReport {
                        fault_code: FaultCode::BackupFailed,
                        summary: format!(
                            "Daily SQLite hot backup failed for '{}'",
                            input.state_dir
                        ),
                        detail: err_msg.clone(),
                        occurred_at_utc: current_utc_rfc3339(),
                    };
                    if let Err(report_err) = sink.report_ops_fault(fault_report).await {
                        tracing::warn!(
                            error = %report_err,
                            "failed to deliver BackupFailed tsf:ops alert"
                        );
                    }
                }
                Err(ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!("BackupFailed: {err_msg}"))
                        .type_name(FaultCode::BackupFailed.as_str().to_string())
                        .non_retryable(true)
                        .build(),
                )))
            }
        }
    }

    #[activity(definition = tsf_workflows::activities::ReplayMissedWebhooks)]
    pub async fn replay_missed_webhooks(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReplayMissedWebhooksInput,
    ) -> Result<ReplayMissedWebhooksOutput, ActivityError> {
        if let Some(replayer) = &self.webhook_replayer {
            return replayer.replay(input).await;
        }
        Ok(ReplayMissedWebhooksOutput {
            scanned: 0,
            replayed: 0,
            deduplicated: 0,
        })
    }

    #[activity(definition = tsf_workflows::activities::ReconcileOrphanResources)]
    pub async fn reconcile_orphan_resources(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReconcileOrphanResourcesInput,
    ) -> Result<ReconcileOrphanResourcesOutput, ActivityError> {
        if let Some(reconciler) = &self.orphan_reconciler {
            return reconciler.reconcile(input).await;
        }
        Ok(ReconcileOrphanResourcesOutput::default())
    }

    #[activity(definition = tsf_workflows::activities::PruneCachesAndArchives)]
    pub async fn prune_caches_and_archives(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PruneCachesAndArchivesInput,
    ) -> Result<PruneCachesAndArchivesOutput, ActivityError> {
        if let Some(pruner) = &self.cache_pruner {
            return pruner.prune(input).await;
        }
        Ok(PruneCachesAndArchivesOutput::default())
    }
}
