//! Dedicated operator-triggered `ReleaseStagingWorkflow` (`release-stage/<owner>/<primary>/<version>`,
//! Spec §4.2, §4.4, ADR-0015).
//!
//! Produces three synchronized pre-tag release staging artifacts in one coordinated pass:
//! 1. Private `audiobookshelf-ios` Fastlane metadata + Manual QA Test Plan Draft PR (`AgentTaskRole::ReleasePrep`, zero Apple certs).
//! 2. Trusted host-side TestFlight archive/upload (`trusted-macos-release` queue, acquiring & immediately
//!    releasing the `trusted_macos_release` capacity lease BEFORE bounded Temporal-timer ASC processing polls,
//!    with `UploadOutcomeUnknown` reconciliation and `betaBuildLocalizations` `"What to Test"` upsert).
//! 3. Paired sanitized `SpokenShelf` pre-tag Draft PR (`--draft`, CAS `--force-with-lease`).
//!
//! Human Authority Invariants (non-negotiable):
//! - NEVER auto-merges either Draft PR.
//! - NEVER creates or pushes any git tag.
//! - NEVER calls `finalize_public_release`.
//! - NEVER submits to App Store Review or External TestFlight.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use temporalio_macros::{workflow, workflow_methods};
use temporalio_workflow::{
    ActivityCancellationType, ActivityOptions, RetryPolicy, SignalWorkflowOptions,
    SyncWorkflowContext, WorkflowCancellationToken, WorkflowContext, WorkflowContextView,
    WorkflowResult,
};
use tsf_policy::capacity::{
    DEFAULT_MAX_PROJECT_WORKITEMS, LeasePriority, LeaseRequest,
};
use tsf_policy::config::RunnerPool;
use tsf_policy::id::RunId;
use tsf_policy::public_release::SemverReleaseTag;
use tsf_policy::release_staging::ReleaseStagingState;

use crate::activities::{
    ArchiveAndUploadTestFlightInput, ArchiveAndUploadTestFlightOutput, OrchestratorActivities,
    PollTestFlightProcessingInput, StageReleaseMetadataInput, StageSpokenShelfDraftPrInput,
    TestFlightProcessingStatus, UpsertTestFlightWhatToTestInput,
};
use crate::coordinator::{CapacityCoordinatorWorkflow, WorkflowLeaseRequest};
use crate::run::LeaseGrantNotice;
use crate::select::{RaceOutcome, race_biased};
use crate::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, TRUSTED_MACOS_RELEASE_TASK_QUEUE,
    WorkflowTimingConfig,
};

/// Initialization input for `ReleaseStagingWorkflow` (`release-stage/<owner>/<primary>/<version>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseStagingWorkflowInput {
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub version: String,
    pub source_sha: String,
    #[serde(default)]
    pub base_branch: String,
    #[serde(default)]
    pub operator_login: String,
    #[serde(default)]
    pub generation: u32,
    #[serde(default)]
    pub skip_testflight: bool,
    #[serde(default)]
    pub skip_public_pr: bool,
    #[serde(default)]
    pub timing: WorkflowTimingConfig,
}

/// Result returned when `ReleaseStagingWorkflow` completes staging a release candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseStagingWorkflowOutput {
    pub candidate_id: String,
    pub version: String,
    pub generation: u32,
    pub source_sha: String,
    pub state: ReleaseStagingState,
    #[serde(default)]
    pub private_pr_number: Option<u64>,
    #[serde(default)]
    pub public_pr_number: Option<u64>,
    #[serde(default)]
    pub build_number: Option<u64>,
    #[serde(default)]
    pub asc_build_id: Option<String>,
    pub summary: String,
    #[serde(default)]
    pub private_pr_url: Option<String>,
    #[serde(default)]
    pub public_pr_url: Option<String>,
    #[serde(default)]
    pub public_head_sha: Option<String>,
    #[serde(default)]
    pub public_tree_sha: Option<String>,
    #[serde(default)]
    pub test_plan_md: Option<String>,
}

/// Live query snapshot exposed by `ReleaseStagingWorkflow::status` for `tsf ctl release status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseStagingStatusSnapshot {
    pub candidate_id: String,
    pub project_id: String,
    pub version: String,
    pub generation: u32,
    pub source_sha: String,
    pub state: ReleaseStagingState,
    pub phase_label: String,
    #[serde(default)]
    pub private_pr_number: Option<u64>,
    #[serde(default)]
    pub private_pr_url: Option<String>,
    #[serde(default)]
    pub public_pr_number: Option<u64>,
    #[serde(default)]
    pub public_pr_url: Option<String>,
    #[serde(default)]
    pub public_head_sha: Option<String>,
    #[serde(default)]
    pub public_tree_sha: Option<String>,
    #[serde(default)]
    pub build_number: Option<u64>,
    #[serde(default)]
    pub asc_build_id: Option<String>,
    #[serde(default)]
    pub capacity_lease_held: bool,
    #[serde(default)]
    pub poll_attempts: u32,
    pub summary: String,
}

/// Explicitly operator-triggered pre-tag release staging workflow (`orchestrator` Task Queue).
#[workflow]
pub struct ReleaseStagingWorkflow {
    candidate_id: String,
    project_id: String,
    version: String,
    generation: u32,
    source_sha: String,
    state: ReleaseStagingState,
    phase_label: String,
    private_pr_number: Option<u64>,
    private_pr_url: Option<String>,
    public_pr_number: Option<u64>,
    public_pr_url: Option<String>,
    public_head_sha: Option<String>,
    public_tree_sha: Option<String>,
    build_number: Option<u64>,
    asc_build_id: Option<String>,
    test_plan_md: Option<String>,
    capacity_lease_held: bool,
    granted_lease_run_id: Option<RunId>,
    poll_attempts: u32,
    cancelled: bool,
    summary: String,
}

impl Default for ReleaseStagingWorkflow {
    fn default() -> Self {
        Self {
            candidate_id: String::new(),
            project_id: String::new(),
            version: String::new(),
            generation: 1,
            source_sha: String::new(),
            state: ReleaseStagingState::Staging,
            phase_label: "initializing".into(),
            private_pr_number: None,
            private_pr_url: None,
            public_pr_number: None,
            public_pr_url: None,
            public_head_sha: None,
            public_tree_sha: None,
            build_number: None,
            asc_build_id: None,
            test_plan_md: None,
            capacity_lease_held: false,
            granted_lease_run_id: None,
            poll_attempts: 0,
            cancelled: false,
            summary: String::new(),
        }
    }
}

impl ReleaseStagingWorkflow {
    fn build_output(&self) -> ReleaseStagingWorkflowOutput {
        ReleaseStagingWorkflowOutput {
            candidate_id: self.candidate_id.clone(),
            version: self.version.clone(),
            generation: self.generation,
            source_sha: self.source_sha.clone(),
            state: self.state,
            private_pr_number: self.private_pr_number,
            public_pr_number: self.public_pr_number,
            build_number: self.build_number,
            asc_build_id: self.asc_build_id.clone(),
            summary: self.summary.clone(),
            private_pr_url: self.private_pr_url.clone(),
            public_pr_url: self.public_pr_url.clone(),
            public_head_sha: self.public_head_sha.clone(),
            public_tree_sha: self.public_tree_sha.clone(),
            test_plan_md: self.test_plan_md.clone(),
        }
    }

    fn build_status(&self) -> ReleaseStagingStatusSnapshot {
        ReleaseStagingStatusSnapshot {
            candidate_id: self.candidate_id.clone(),
            project_id: self.project_id.clone(),
            version: self.version.clone(),
            generation: self.generation,
            source_sha: self.source_sha.clone(),
            state: self.state,
            phase_label: self.phase_label.clone(),
            private_pr_number: self.private_pr_number,
            private_pr_url: self.private_pr_url.clone(),
            public_pr_number: self.public_pr_number,
            public_pr_url: self.public_pr_url.clone(),
            public_head_sha: self.public_head_sha.clone(),
            public_tree_sha: self.public_tree_sha.clone(),
            build_number: self.build_number,
            asc_build_id: self.asc_build_id.clone(),
            capacity_lease_held: self.capacity_lease_held,
            poll_attempts: self.poll_attempts,
            summary: self.summary.clone(),
        }
    }
}

#[allow(clippy::disallowed_types)]
fn deterministic_workflow_time_ms(ctx: &WorkflowContext<ReleaseStagingWorkflow>) -> u64 {
    ctx.workflow_time()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn allocate_deterministic_run_id(ctx: &mut WorkflowContext<ReleaseStagingWorkflow>) -> RunId {
    let now_ms = deterministic_workflow_time_ms(ctx);
    let hi = u128::from(ctx.random::<u64>());
    let lo = u128::from(ctx.random::<u64>());
    let random_80 = ((hi << 16) | (lo & 0xFFFF)) & ((1u128 << 80) - 1);
    RunId::from_parts(now_ms, random_80)
}

fn is_valid_hex_sha(sha: &str) -> bool {
    let s = sha.trim();
    (7..=40).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && !s.bytes().all(|b| b == b'0')
}

fn is_authorized_human_operator(login: &str) -> bool {
    let trimmed = login.trim();
    !trimmed.is_empty()
        && !trimmed.ends_with("[bot]")
        && !trimmed.eq_ignore_ascii_case("tsf-factory")
        && !trimmed.eq_ignore_ascii_case("github-actions")
}

/// Deterministic backoff schedule for TestFlight processing polls (`30s -> 60s -> 120s` in
/// production; sub-second in `WorkflowTimingConfig::fast_test()`).
fn poll_backoff_duration(attempt: u32, timing: WorkflowTimingConfig) -> Duration {
    if timing.stall_deadline_secs <= 5 {
        match attempt {
            0 => Duration::from_millis(20),
            1 => Duration::from_millis(40),
            _ => Duration::from_millis(80),
        }
    } else {
        match attempt {
            0 => Duration::from_secs(30),
            1 => Duration::from_secs(60),
            _ => Duration::from_secs(120),
        }
    }
}

fn max_processing_poll_budget(timing: WorkflowTimingConfig) -> (Duration, u32) {
    if timing.stall_deadline_secs <= 5 {
        (Duration::from_secs(timing.run_timeout_secs.max(5)), 12)
    } else {
        // Default 45 minutes (`drain_lease_ttl_secs = 2700s` in production).
        let budget = Duration::from_secs(timing.drain_lease_ttl_secs.max(300));
        (budget, 40)
    }
}

fn finish_failed(
    ctx: &mut WorkflowContext<ReleaseStagingWorkflow>,
    summary: impl Into<String>,
) -> ReleaseStagingWorkflowOutput {
    let msg = summary.into();
    ctx.state_mut(|s| {
        s.state = ReleaseStagingState::Failed;
        s.phase_label = "failed".into();
        s.summary = msg;
    });
    ctx.state(|s| s.build_output())
}

fn finish_cancelled(
    ctx: &mut WorkflowContext<ReleaseStagingWorkflow>,
    summary: impl Into<String>,
) -> ReleaseStagingWorkflowOutput {
    let msg = summary.into();
    ctx.state_mut(|s| {
        s.state = ReleaseStagingState::Cancelled;
        s.phase_label = "cancelled".into();
        s.summary = msg;
    });
    ctx.state(|s| s.build_output())
}

enum LeaseRunOutcome {
    Completed(ArchiveAndUploadTestFlightOutput),
    Cancelled(String),
    Failed(String),
}

fn lease_admission_wait_budget(timing: WorkflowTimingConfig) -> Duration {
    Duration::from_secs(timing.drain_lease_ttl_secs.max(5))
}

fn lease_release_retry_backoff(timing: WorkflowTimingConfig) -> Duration {
    if timing.stall_deadline_secs <= 5 {
        Duration::from_millis(50)
    } else {
        Duration::from_secs(2)
    }
}

/// Request and await a budgeted `trusted_macos_release` capacity lease (`0` CLI slots,
/// `max_concurrent = 1`, charged against host RAM) via `CapacityCoordinatorWorkflow`'s real
/// admission handshake, execute `ArchiveAndUploadTestFlight` on `TRUSTED_MACOS_RELEASE_TASK_QUEUE`
/// (`maximum_attempts = 1`), and ALWAYS release the capacity lease before returning!
async fn run_archive_and_upload_under_lease(
    ctx: &mut WorkflowContext<ReleaseStagingWorkflow>,
    input: &ReleaseStagingWorkflowInput,
    candidate_id: &str,
    version: &str,
    resume_build_number: Option<u64>,
) -> LeaseRunOutcome {
    const MAX_RELEASE_ATTEMPTS: usize = 3;

    let upload_run_id = allocate_deterministic_run_id(ctx);
    let now_ms = deterministic_workflow_time_ms(ctx) as i64;
    let target_workflow_id = ctx.workflow_id().to_string();

    ctx.state_mut(|s| {
        s.phase_label = "awaiting_capacity_lease".into();
        s.capacity_lease_held = false;
        s.granted_lease_run_id = None;
    });

    // 1. Submit real admission request (`request_workflow_lease`) to `CapacityCoordinatorWorkflow`.
    //    Fail closed immediately if the coordinator cannot be signaled — NEVER proceed without a lease!
    let lease_req = WorkflowLeaseRequest {
        lease: LeaseRequest {
            run_id: upload_run_id,
            pool: RunnerPool::MacosXcode,
            cli_slot: None,
            fallback_cli_slot: None,
            workitem_id: Some(candidate_id.to_string()),
            project_id: input.project_id.clone(),
            max_project_workitems: DEFAULT_MAX_PROJECT_WORKITEMS,
            priority: LeasePriority::P3,
            maintenance_barrier: false,
            trusted_macos_release: true,
            capacity_group: None,
            memory_mib: None,
        },
        target_workflow_id,
    };
    if let Err(err) = ctx
        .external_workflow(COORDINATOR_WORKFLOW_ID.to_string(), None)
        .signal(
            CapacityCoordinatorWorkflow::request_workflow_lease,
            lease_req,
            SignalWorkflowOptions::default(),
        )
        .await
    {
        if ctx.state(|s| s.cancelled) || ctx.cancellation_token().is_cancelled() {
            return LeaseRunOutcome::Cancelled(format!(
                "Release staging cancelled while requesting trusted_macos_release lease for v{version}"
            ));
        }
        return LeaseRunOutcome::Failed(format!(
            "failed to request trusted_macos_release capacity lease from '{COORDINATOR_WORKFLOW_ID}': {err}"
        ));
    }

    // 2. Await real `lease_granted` admission signal with bounded timeout + cancellation support.
    let wait_budget = lease_admission_wait_budget(input.timing);
    let wait_outcome = race_biased(
        ctx.wait_condition(|s| s.granted_lease_run_id == Some(upload_run_id) || s.cancelled),
        ctx.timer(wait_budget),
    )
    .await;

    let admitted = match wait_outcome {
        RaceOutcome::First(Ok(())) => {
            ctx.state(|s| s.granted_lease_run_id == Some(upload_run_id) && !s.cancelled)
        }
        RaceOutcome::First(Err(_)) | RaceOutcome::Second(_) => false,
    };

    if !admitted {
        // Cancel queued waiter (or reclaim a simultaneous grant) using a detached token so
        // coordinator capacity can never leak.
        let detached = WorkflowCancellationToken::new();
        let _ = ctx
            .external_workflow(COORDINATOR_WORKFLOW_ID.to_string(), None)
            .signal(
                CapacityCoordinatorWorkflow::cancel_lease_request,
                upload_run_id,
                SignalWorkflowOptions::builder()
                    .cancellation_token(detached)
                    .build(),
            )
            .await;
        ctx.state_mut(|s| {
            s.capacity_lease_held = false;
            s.granted_lease_run_id = None;
        });

        if ctx.state(|s| s.cancelled) || ctx.cancellation_token().is_cancelled() {
            return LeaseRunOutcome::Cancelled(format!(
                "Release staging cancelled while awaiting trusted_macos_release capacity lease for v{version}"
            ));
        }
        return LeaseRunOutcome::Failed(format!(
            "timed out after {}s waiting for trusted_macos_release capacity lease from '{COORDINATOR_WORKFLOW_ID}'",
            wait_budget.as_secs()
        ));
    }

    ctx.state_mut(|s| {
        s.capacity_lease_held = true;
        s.phase_label = if resume_build_number.is_some() {
            "reuploading_testflight".into()
        } else {
            "archiving_and_uploading_testflight".into()
        };
    });

    // 3. Execute `ArchiveAndUploadTestFlight` on dedicated `trusted-macos-release` queue
    //    (`maximum_attempts = 1` so ambiguous uploads reconcile explicitly rather than
    //    double-allocating build numbers).
    let upload_opts = ActivityOptions::with_start_to_close_timeout(input.timing.run_timeout())
        .task_queue(TRUSTED_MACOS_RELEASE_TASK_QUEUE)
        .heartbeat_timeout(input.timing.heartbeat_timeout())
        .retry_policy(RetryPolicy::builder().maximum_attempts(1).build())
        .cancellation_type(ActivityCancellationType::WaitCancellationCompleted)
        .build();

    let upload_res = ctx
        .execute_activity(
            OrchestratorActivities::archive_and_upload_testflight,
            ArchiveAndUploadTestFlightInput {
                run_id: upload_run_id,
                candidate_id: candidate_id.to_string(),
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                version: version.to_string(),
                source_sha: input.source_sha.clone(),
                resume_build_number,
                now_ms,
            },
            upload_opts,
        )
        .await;

    // 4. ALWAYS release the `trusted_macos_release` lease right after upload finishes
    //    (BEFORE Temporal timer-based ASC processing poll begins!), retrying transient signal
    //    failures and failing explicitly if the coordinator never acknowledges release.
    let retry_backoff = lease_release_retry_backoff(input.timing);
    let mut release_err: Option<String> = None;
    for attempt in 0..MAX_RELEASE_ATTEMPTS {
        let detached = WorkflowCancellationToken::new();
        match ctx
            .external_workflow(COORDINATOR_WORKFLOW_ID.to_string(), None)
            .signal(
                CapacityCoordinatorWorkflow::release_lease,
                upload_run_id,
                SignalWorkflowOptions::builder()
                    .cancellation_token(detached)
                    .build(),
            )
            .await
        {
            Ok(()) => {
                release_err = None;
                break;
            }
            Err(err) => {
                release_err = Some(err.to_string());
                if attempt + 1 < MAX_RELEASE_ATTEMPTS {
                    ctx.timer(retry_backoff).await;
                }
            }
        }
    }

    if let Some(err) = release_err {
        ctx.state_mut(|s| {
            s.granted_lease_run_id = None;
        });
        return LeaseRunOutcome::Failed(format!(
            "failed to release trusted_macos_release capacity lease {upload_run_id} on '{COORDINATOR_WORKFLOW_ID}' after {MAX_RELEASE_ATTEMPTS} attempts: {err}"
        ));
    }

    ctx.state_mut(|s| {
        s.capacity_lease_held = false;
        s.granted_lease_run_id = None;
    });

    match upload_res {
        Ok(out) => LeaseRunOutcome::Completed(out),
        Err(err) => {
            if ctx.state(|s| s.cancelled) || ctx.cancellation_token().is_cancelled() {
                LeaseRunOutcome::Cancelled(format!(
                    "Release staging cancelled during TestFlight archive/upload for v{version}: {err}"
                ))
            } else {
                LeaseRunOutcome::Failed(err.to_string())
            }
        }
    }
}

#[workflow_methods]
impl ReleaseStagingWorkflow {
    #[run]
    pub async fn run(
        ctx: &mut WorkflowContext<Self>,
        input: ReleaseStagingWorkflowInput,
    ) -> WorkflowResult<ReleaseStagingWorkflowOutput> {
        let generation = input.generation.max(1);

        // Step 1: Validate human operator authorization, strict SemVer version, and pinned primary SHA.
        let raw_tag = if input.version.trim().starts_with('v') {
            input.version.trim().to_string()
        } else {
            format!("v{}", input.version.trim())
        };
        let parsed_tag = SemverReleaseTag::parse(&raw_tag);
        let normalized_version = parsed_tag
            .as_ref()
            .map(|t| t.version().to_string())
            .unwrap_or_else(|| input.version.trim().trim_start_matches('v').to_string());
        let candidate_id = format!("{}-{}-g{generation}", input.project_id, normalized_version);

        ctx.state_mut(|s| {
            s.candidate_id = candidate_id.clone();
            s.project_id = input.project_id.clone();
            s.version = normalized_version.clone();
            s.generation = generation;
            s.source_sha = input.source_sha.clone();
            s.state = ReleaseStagingState::Staging;
            s.phase_label = "validating_preconditions".into();
        });

        if !is_authorized_human_operator(&input.operator_login) {
            return Ok(finish_failed(
                ctx,
                format!(
                    "unauthorized release staging actor '{}': ReleaseStagingWorkflow requires explicit human operator authorization (ADR-0015)",
                    input.operator_login
                ),
            ));
        }

        let Some(tag) = parsed_tag else {
            return Ok(finish_failed(
                ctx,
                format!(
                    "invalid SemVer version '{}': expected strict MAJOR.MINOR.PATCH",
                    input.version
                ),
            ));
        };

        if !is_valid_hex_sha(&input.source_sha) {
            return Ok(finish_failed(
                ctx,
                format!(
                    "invalid pinned primary source_sha '{}': expected 7..=40 hex characters",
                    input.source_sha
                ),
            ));
        }

        let base_branch = if input.base_branch.trim().is_empty() {
            "main".to_string()
        } else {
            input.base_branch.trim().to_string()
        };

        let orch_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(300))
            .task_queue(ORCHESTRATOR_TASK_QUEUE)
            .build();

        // Step 2: Run `StageReleaseMetadata` (Tart VM `ReleasePrep`, Gate-0 untouched with 0 Apple
        //         certs) to generate Fastlane `release_notes.txt`, Manual QA Test Plan, run
        //         `fastlane check_metadata`, and open private Draft PR (`tsf/stage-release-vX.Y.Z`).
        ctx.state_mut(|s| {
            s.phase_label = "staging_release_metadata".into();
        });
        let metadata_run_id = allocate_deterministic_run_id(ctx);
        let metadata_now_ms = deterministic_workflow_time_ms(ctx) as i64;
        let metadata_out = match ctx
            .execute_activity(
                OrchestratorActivities::stage_release_metadata,
                StageReleaseMetadataInput {
                    run_id: metadata_run_id,
                    candidate_id: candidate_id.clone(),
                    project_id: input.project_id.clone(),
                    owner: input.owner.clone(),
                    repo: input.repo.clone(),
                    version: tag.version().to_string(),
                    source_sha: input.source_sha.clone(),
                    base_branch,
                    previous_tag: None,
                    operator_login: input.operator_login.clone(),
                    now_ms: metadata_now_ms,
                },
                orch_opts.clone(),
            )
            .await
        {
            Ok(out) => out,
            Err(err) => {
                return Ok(finish_failed(
                    ctx,
                    format!("StageReleaseMetadata failed for {}: {err}", tag.tag()),
                ));
            }
        };

        let qa_test_plan_md = metadata_out.qa_test_plan_md.clone();
        let what_to_test_en_us = if metadata_out.what_to_test_en_us.trim().is_empty() {
            qa_test_plan_md.clone()
        } else {
            metadata_out.what_to_test_en_us.clone()
        };

        ctx.state_mut(|s| {
            s.private_pr_number = metadata_out.private_pr_number;
            s.private_pr_url = metadata_out.private_pr_url.clone();
            s.test_plan_md = Some(qa_test_plan_md.clone());
        });

        if ctx.state(|s| s.cancelled) {
            return Ok(finish_cancelled(
                ctx,
                format!("Release staging cancelled after metadata prep for {}", tag.tag()),
            ));
        }

        // Steps 3–5: Trusted host-side TestFlight archive/upload, lease release, bounded Temporal
        //            timer-based processing poll, and `"What to Test"` + internal beta group attach.
        if !input.skip_testflight {
            let upload_out = match run_archive_and_upload_under_lease(
                ctx,
                &input,
                &candidate_id,
                tag.version(),
                None,
            )
            .await
            {
                LeaseRunOutcome::Completed(out) => out,
                LeaseRunOutcome::Cancelled(msg) => {
                    return Ok(finish_cancelled(ctx, msg));
                }
                LeaseRunOutcome::Failed(err) => {
                    return Ok(finish_failed(
                        ctx,
                        format!(
                            "ArchiveAndUploadTestFlight failed for {}: {err}",
                            tag.tag()
                        ),
                    ));
                }
            };

            let build_number = upload_out.build_number;
            let mut asc_build_id = upload_out.asc_build_id.clone();
            let mut upload_outcome_unknown = upload_out.upload_outcome_unknown;

            ctx.state_mut(|s| {
                s.build_number = Some(build_number);
                s.asc_build_id = asc_build_id.clone();
            });

            if !upload_out.succeeded && !upload_outcome_unknown {
                return Ok(finish_failed(
                    ctx,
                    format!(
                        "TestFlight archive/upload failed for {} build #{}: {}",
                        tag.tag(),
                        build_number,
                        upload_out.summary
                    ),
                ));
            }

            // Step 4: Bounded Temporal timer-based `PollTestFlightProcessing` (30s -> 60s -> 120s,
            //         ZERO capacity lease held while waiting for Apple processing!).
            ctx.state_mut(|s| {
                s.phase_label = if upload_outcome_unknown {
                    "reconciling_testflight_upload".into()
                } else {
                    "polling_testflight_processing".into()
                };
            });

            let poll_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                .task_queue(TRUSTED_MACOS_RELEASE_TASK_QUEUE)
                .build();
            let (max_wait, max_polls) = max_processing_poll_budget(input.timing);
            let mut elapsed = Duration::ZERO;
            let mut attempt: u32 = 0;
            let mut not_found_polls: u32 = 0;
            let mut reupload_attempted = false;

            let valid_asc_build_id = loop {
                if ctx.state(|s| s.cancelled) {
                    return Ok(finish_cancelled(
                        ctx,
                        format!(
                            "Release staging cancelled during TestFlight processing poll for {} build #{build_number}",
                            tag.tag()
                        ),
                    ));
                }

                let poll_out = match ctx
                    .execute_activity(
                        OrchestratorActivities::poll_testflight_processing,
                        PollTestFlightProcessingInput {
                            candidate_id: candidate_id.clone(),
                            project_id: input.project_id.clone(),
                            version: tag.version().to_string(),
                            build_number,
                            asc_build_id: asc_build_id.clone(),
                            now_ms: deterministic_workflow_time_ms(ctx) as i64,
                        },
                        poll_opts.clone(),
                    )
                    .await
                {
                    Ok(out) => out,
                    Err(err) => {
                        return Ok(finish_failed(
                            ctx,
                            format!(
                                "PollTestFlightProcessing failed for {} build #{build_number}: {err}",
                                tag.tag()
                            ),
                        ));
                    }
                };

                ctx.state_mut(|s| {
                    s.poll_attempts = s.poll_attempts.saturating_add(1);
                });
                if let Some(id) = poll_out.asc_build_id.clone() {
                    asc_build_id = Some(id.clone());
                    ctx.state_mut(|s| s.asc_build_id = Some(id));
                }
                let last_poll_detail = poll_out.detail.clone();

                match poll_out.status {
                    TestFlightProcessingStatus::Valid => {
                        let Some(id) = asc_build_id.clone() else {
                            return Ok(finish_failed(
                                ctx,
                                format!(
                                    "TestFlight build #{build_number} reported VALID without asc_build_id"
                                ),
                            ));
                        };
                        break id;
                    }
                    TestFlightProcessingStatus::Failed | TestFlightProcessingStatus::Invalid => {
                        return Ok(finish_failed(
                            ctx,
                            format!(
                                "TestFlight build #{build_number} ended in {:?}: {}",
                                poll_out.status, poll_out.detail
                            ),
                        ));
                    }
                    TestFlightProcessingStatus::Processing => {
                        not_found_polls = 0;
                        upload_outcome_unknown = false;
                        ctx.state_mut(|s| {
                            s.phase_label = "polling_testflight_processing".into();
                        });
                    }
                    TestFlightProcessingStatus::NotFound => {
                        not_found_polls = not_found_polls.saturating_add(1);
                        if upload_outcome_unknown && not_found_polls >= 2 {
                            if !reupload_attempted {
                                reupload_attempted = true;
                                not_found_polls = 0;
                                // ASC confirmed absence after UploadOutcomeUnknown: re-upload ONCE
                                // using the exact same `resume_build_number` (NEVER allocate a new build number!).
                                let retry_out = match run_archive_and_upload_under_lease(
                                    ctx,
                                    &input,
                                    &candidate_id,
                                    tag.version(),
                                    Some(build_number),
                                )
                                .await
                                {
                                    LeaseRunOutcome::Completed(out) => out,
                                    LeaseRunOutcome::Cancelled(msg) => {
                                        return Ok(finish_cancelled(ctx, msg));
                                    }
                                    LeaseRunOutcome::Failed(err) => {
                                        return Ok(finish_failed(
                                            ctx,
                                            format!(
                                                "UploadOutcomeUnknown re-upload failed for {} build #{build_number}: {err}",
                                                tag.tag()
                                            ),
                                        ));
                                    }
                                };
                                if let Some(id) = retry_out.asc_build_id.clone() {
                                    asc_build_id = Some(id.clone());
                                    ctx.state_mut(|s| s.asc_build_id = Some(id));
                                }
                                if !retry_out.succeeded && !retry_out.upload_outcome_unknown {
                                    return Ok(finish_failed(
                                        ctx,
                                        format!(
                                            "UploadOutcomeUnknown reconciliation re-upload failed for {} build #{build_number}: {}",
                                            tag.tag(),
                                            retry_out.summary
                                        ),
                                    ));
                                }
                                upload_outcome_unknown = retry_out.upload_outcome_unknown;
                                ctx.state_mut(|s| {
                                    s.phase_label = "polling_testflight_processing".into();
                                });
                            } else {
                                return Ok(finish_failed(
                                    ctx,
                                    format!(
                                        "UploadOutcomeUnknown reconciliation failed: build #{build_number} not found in App Store Connect after re-upload ({})",
                                        last_poll_detail
                                    ),
                                ));
                            }
                        }
                    }
                }

                let poll_count = ctx.state(|s| s.poll_attempts);
                if elapsed >= max_wait || poll_count >= max_polls {
                    let lower = last_poll_detail.to_ascii_lowercase();
                    let reason = if lower.contains("compliance") {
                        format!(
                            "TestFlight build #{build_number} held pending export compliance ({last_poll_detail})"
                        )
                    } else if upload_outcome_unknown {
                        format!(
                            "UploadOutcomeUnknown reconciliation timed out for build #{build_number} ({last_poll_detail})"
                        )
                    } else {
                        format!(
                            "TestFlight processing poll timed out for build #{build_number} after {poll_count} polls ({last_poll_detail})"
                        )
                    };
                    return Ok(finish_failed(ctx, reason));
                }

                let backoff = poll_backoff_duration(attempt, input.timing);
                attempt = attempt.saturating_add(1);
                elapsed = elapsed.saturating_add(backoff);

                match race_biased(ctx.timer(backoff), ctx.wait_condition(|s| s.cancelled)).await {
                    RaceOutcome::First(_) => {}
                    RaceOutcome::Second(_) => {
                        return Ok(finish_cancelled(
                            ctx,
                            format!(
                                "Release staging cancelled while waiting for TestFlight processing on build #{build_number}"
                            ),
                        ));
                    }
                }
            };

            // Step 5: Upsert `betaBuildLocalizations` `"What to Test"` + attach ONLY to configured
            //         internal beta groups (`isInternalGroup == true` allowlist).
            ctx.state_mut(|s| {
                s.phase_label = "upserting_testflight_what_to_test".into();
            });
            let wtt_opts = ActivityOptions::with_start_to_close_timeout(Duration::from_secs(60))
                .task_queue(TRUSTED_MACOS_RELEASE_TASK_QUEUE)
                .build();
            if let Err(err) = ctx
                .execute_activity(
                    OrchestratorActivities::upsert_testflight_what_to_test,
                    UpsertTestFlightWhatToTestInput {
                        candidate_id: candidate_id.clone(),
                        project_id: input.project_id.clone(),
                        version: tag.version().to_string(),
                        build_number,
                        asc_build_id: valid_asc_build_id,
                        what_to_test_en_us,
                        now_ms: deterministic_workflow_time_ms(ctx) as i64,
                    },
                    wtt_opts,
                )
                .await
            {
                return Ok(finish_failed(
                    ctx,
                    format!(
                        "UpsertTestFlightWhatToTest failed for {} build #{build_number}: {err}",
                        tag.tag()
                    ),
                ));
            }
        }

        // Step 6: Stage paired sanitized `SpokenShelf` pre-tag `--draft` PR (`--force-with-lease`).
        if !input.skip_public_pr {
            ctx.state_mut(|s| {
                s.phase_label = "staging_spokenshelf_draft_pr".into();
            });
            let public_run_id = allocate_deterministic_run_id(ctx);
            let public_out = match ctx
                .execute_activity(
                    OrchestratorActivities::stage_spokenshelf_draft_pr,
                    StageSpokenShelfDraftPrInput {
                        run_id: public_run_id,
                        candidate_id: candidate_id.clone(),
                        project_id: input.project_id.clone(),
                        primary_owner: input.owner.clone(),
                        primary_repo: input.repo.clone(),
                        version: tag.version().to_string(),
                        source_sha: input.source_sha.clone(),
                        operator_login: input.operator_login.clone(),
                        now_ms: deterministic_workflow_time_ms(ctx) as i64,
                    },
                    orch_opts,
                )
                .await
            {
                Ok(out) => out,
                Err(err) => {
                    return Ok(finish_failed(
                        ctx,
                        format!(
                            "StageSpokenShelfDraftPr failed for {}: {err}",
                            tag.tag()
                        ),
                    ));
                }
            };

            ctx.state_mut(|s| {
                s.public_pr_number = Some(public_out.public_pr_number);
                s.public_pr_url = Some(public_out.public_pr_url.clone());
                s.public_head_sha = Some(public_out.public_head_sha.clone());
                s.public_tree_sha = Some(public_out.public_tree_sha.clone());
            });
        }

        // Step 7: Record final immutable references and STOP CLEANLY — NEVER auto-merge either PR,
        //         NEVER push any git tag, NEVER call `finalize_public_release`, NEVER submit to App Store!
        ctx.state_mut(|s| {
            s.state = ReleaseStagingState::Staged;
            s.phase_label = "staged".into();
            s.summary = format!(
                "Staged release candidate {} (gen {}, sha {}) — awaiting human QA, Draft PR review/merge, and manual tag push",
                tag.tag(),
                generation,
                &input.source_sha[..input.source_sha.len().min(12)]
            );
        });

        Ok(ctx.state(|s| s.build_output()))
    }

    /// Capacity lease grant notification delivered by `CapacityCoordinatorWorkflow` once the
    /// `trusted_macos_release` admission slot is available.
    #[signal(name = "lease_granted")]
    pub fn lease_granted(&mut self, _ctx: &mut SyncWorkflowContext<Self>, run_id: RunId) {
        self.granted_lease_run_id = Some(run_id);
    }

    /// Capacity lease grant notification variant carrying an explicit CLI slot notice.
    #[signal(name = "lease_granted_with_slot")]
    pub fn lease_granted_with_slot(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        notice: LeaseGrantNotice,
    ) {
        self.granted_lease_run_id = Some(notice.run_id);
    }

    /// Operator cancellation signal interrupting admission wait or bounded TestFlight polling timers cleanly.
    #[signal(name = "cancel")]
    pub fn cancel(&mut self, _ctx: &mut SyncWorkflowContext<Self>) {
        self.cancelled = true;
    }

    /// Inspect live release staging phase, PR numbers/URLs, build number, and lease state.
    #[query(name = "status")]
    pub fn status(&self, _ctx: &WorkflowContextView) -> ReleaseStagingStatusSnapshot {
        self.build_status()
    }
}
