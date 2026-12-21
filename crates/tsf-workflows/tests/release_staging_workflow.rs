use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_client::{
    Client, ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{
    EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_policy::capacity::{CapacityBudget, DEFAULT_TRUSTED_MACOS_RELEASE_RAM_GIB, LeasePriority};
use tsf_policy::id::RunId;
use tsf_policy::release_staging::{ReleaseStagingState, release_staging_workflow_id};
use tsf_workflows::activities::{
    ArchiveAndUploadTestFlightInput, ArchiveAndUploadTestFlightOutput, ExecuteAutonomousMergeInput,
    ExecuteAutonomousMergeOutput, FinalizePublicReleaseInput, FinalizePublicReleaseOutput,
    PollTestFlightProcessingInput, PollTestFlightProcessingOutput, StageReleaseMetadataInput,
    StageReleaseMetadataOutput, StageSpokenShelfDraftPrInput, StageSpokenShelfDraftPrOutput,
    TestFlightProcessingStatus, UpsertTestFlightWhatToTestInput, UpsertTestFlightWhatToTestOutput,
};
use tsf_workflows::coordinator::{ActiveLease, CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::release_staging::{
    ReleaseStagingWorkflow, ReleaseStagingWorkflowInput,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, TRUSTED_MACOS_RELEASE_TASK_QUEUE,
    WorkflowTimingConfig,
};

#[derive(Clone)]
pub struct RecordingOrchestratorActivities {
    metadata_calls: Arc<AtomicUsize>,
    public_pr_calls: Arc<AtomicUsize>,
    seen_public_pr_inputs: Arc<Mutex<Vec<StageSpokenShelfDraftPrInput>>>,
}

impl Default for RecordingOrchestratorActivities {
    fn default() -> Self {
        Self {
            metadata_calls: Arc::new(AtomicUsize::new(0)),
            public_pr_calls: Arc::new(AtomicUsize::new(0)),
            seen_public_pr_inputs: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[activities]
impl RecordingOrchestratorActivities {
    #[activity(definition = tsf_workflows::activities::StageReleaseMetadata)]
    pub async fn stage_release_metadata(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: StageReleaseMetadataInput,
    ) -> Result<StageReleaseMetadataOutput, ActivityError> {
        self.metadata_calls.fetch_add(1, Ordering::SeqCst);
        Ok(StageReleaseMetadataOutput {
            candidate_id: input.candidate_id,
            skipped_empty_diff: false,
            private_pr_number: Some(120),
            private_pr_url: Some(format!(
                "https://github.com/{}/{}/pull/120",
                input.owner, input.repo
            )),
            private_pr_head_sha: Some("1111111111111111111111111111111111111111".into()),
            branch_name: Some(format!("tsf/stage-release-v{}", input.version)),
            qa_test_plan_md: format!(
                "## Manual QA Test Plan ({})\n- Verify CarPlay resume\n- Verify Watch sync\n",
                input.version
            ),
            what_to_test_en_us: format!(
                "What to Test ({}): CarPlay resume & Apple Watch offline sync.",
                input.version
            ),
            summary: "Staged private Fastlane metadata Draft PR #120".into(),
        })
    }

    #[activity(definition = tsf_workflows::activities::StageSpokenshelfDraftPr)]
    pub async fn stage_spokenshelf_draft_pr(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: StageSpokenShelfDraftPrInput,
    ) -> Result<StageSpokenShelfDraftPrOutput, ActivityError> {
        self.public_pr_calls.fetch_add(1, Ordering::SeqCst);
        self.seen_public_pr_inputs.lock().unwrap().push(input.clone());
        Ok(StageSpokenShelfDraftPrOutput {
            candidate_id: input.candidate_id,
            public_owner: input.primary_owner,
            public_repo: "SpokenShelf".into(),
            public_pr_number: 88,
            public_pr_url: "https://github.com/mikeacjones/SpokenShelf/pull/88".into(),
            public_head_sha: "2222222222222222222222222222222222222222".into(),
            public_tree_sha: "3333333333333333333333333333333333333333".into(),
            branch_name: format!("release/v{}", input.version),
            summary: "Staged sanitized SpokenShelf Draft PR #88".into(),
        })
    }

    #[activity(definition = tsf_workflows::activities::FinalizePublicRelease)]
    pub async fn finalize_public_release(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: FinalizePublicReleaseInput,
    ) -> Result<FinalizePublicReleaseOutput, ActivityError> {
        panic!("INVARIANT VIOLATION: ReleaseStagingWorkflow must NEVER call finalize_public_release");
    }

    #[activity(definition = tsf_workflows::activities::ExecuteAutonomousMerge)]
    pub async fn execute_autonomous_merge(
        self: Arc<Self>,
        _ctx: ActivityContext,
        _input: ExecuteAutonomousMergeInput,
    ) -> Result<ExecuteAutonomousMergeOutput, ActivityError> {
        panic!("INVARIANT VIOLATION: ReleaseStagingWorkflow must NEVER auto-merge either Draft PR");
    }

    #[activity(definition = tsf_workflows::activities::ResolveExecutionPlan)]
    pub async fn resolve_execution_plan(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::ResolveExecutionPlanInput,
    ) -> Result<tsf_workflows::activities::ResolveExecutionPlanOutput, ActivityError> {
        Ok(tsf_workflows::activities::ResolveExecutionPlanOutput::fallback_for_pool(
            input.fallback_pool,
            input.requested_timeout_minutes,
        ))
    }
}

#[derive(Clone)]
enum TestFlightScriptMode {
    HappyPath {
        build_number: u64,
        asc_build_id: String,
    },
    UploadUnknownThenRecovered {
        build_number: u64,
        asc_build_id: String,
    },
    UploadUnknownAlwaysAbsent {
        build_number: u64,
    },
    ExportComplianceHold {
        build_number: u64,
        asc_build_id: String,
    },
}

#[derive(Clone)]
pub struct RecordingTrustedReleaseActivities {
    client: Client,
    mode: TestFlightScriptMode,
    upload_calls: Arc<AtomicUsize>,
    poll_calls: Arc<AtomicUsize>,
    wtt_calls: Arc<AtomicUsize>,
    seen_resume_build_numbers: Arc<Mutex<Vec<Option<u64>>>>,
    lease_held_during_upload: Arc<Mutex<Vec<bool>>>,
    lease_held_during_poll: Arc<Mutex<Vec<bool>>>,
    cli_slots_during_upload: Arc<Mutex<Vec<u32>>>,
    seen_what_to_test: Arc<Mutex<Vec<String>>>,
}

impl RecordingTrustedReleaseActivities {
    fn new(client: Client, mode: TestFlightScriptMode) -> Self {
        Self {
            client,
            mode,
            upload_calls: Arc::new(AtomicUsize::new(0)),
            poll_calls: Arc::new(AtomicUsize::new(0)),
            wtt_calls: Arc::new(AtomicUsize::new(0)),
            seen_resume_build_numbers: Arc::new(Mutex::new(Vec::new())),
            lease_held_during_upload: Arc::new(Mutex::new(Vec::new())),
            lease_held_during_poll: Arc::new(Mutex::new(Vec::new())),
            cli_slots_during_upload: Arc::new(Mutex::new(Vec::new())),
            seen_what_to_test: Arc::new(Mutex::new(Vec::new())),
        }
    }

    async fn query_coordinator_lease_state(&self) -> (bool, u32) {
        let status = self
            .client
            .get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID)
            .query(
                CapacityCoordinatorWorkflow::status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
            .expect("query coordinator status");
        let has_trusted_lease = status
            .active_leases
            .values()
            .any(|l| l.trusted_macos_release);
        let cli_slots = status.used_agy_slots + status.used_claude_slots + status.used_codex_slots;
        (has_trusted_lease, cli_slots)
    }
}

#[activities]
impl RecordingTrustedReleaseActivities {
    #[activity(definition = tsf_workflows::activities::ArchiveAndUploadTestflight)]
    pub async fn archive_and_upload_testflight(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ArchiveAndUploadTestFlightInput,
    ) -> Result<ArchiveAndUploadTestFlightOutput, ActivityError> {
        self.upload_calls.fetch_add(1, Ordering::SeqCst);
        self.seen_resume_build_numbers
            .lock()
            .unwrap()
            .push(input.resume_build_number);

        let (has_lease, cli_slots) = self.query_coordinator_lease_state().await;
        self.lease_held_during_upload.lock().unwrap().push(has_lease);
        self.cli_slots_during_upload.lock().unwrap().push(cli_slots);

        match &self.mode {
            TestFlightScriptMode::HappyPath { build_number, .. } => {
                Ok(ArchiveAndUploadTestFlightOutput {
                    candidate_id: input.candidate_id,
                    build_number: input.resume_build_number.unwrap_or(*build_number),
                    asc_build_id: None,
                    upload_outcome_unknown: false,
                    succeeded: true,
                    fault_code: None,
                    summary: "Archived and uploaded to TestFlight".into(),
                })
            }
            TestFlightScriptMode::UploadUnknownThenRecovered { build_number, .. } => {
                Ok(ArchiveAndUploadTestFlightOutput {
                    candidate_id: input.candidate_id,
                    build_number: input.resume_build_number.unwrap_or(*build_number),
                    asc_build_id: None,
                    upload_outcome_unknown: true,
                    succeeded: false,
                    fault_code: None,
                    summary: "xcodebuild upload timed out ambiguously (UploadOutcomeUnknown)".into(),
                })
            }
            TestFlightScriptMode::UploadUnknownAlwaysAbsent { build_number } => {
                Ok(ArchiveAndUploadTestFlightOutput {
                    candidate_id: input.candidate_id,
                    build_number: input.resume_build_number.unwrap_or(*build_number),
                    asc_build_id: None,
                    upload_outcome_unknown: true,
                    succeeded: false,
                    fault_code: None,
                    summary: "xcodebuild upload timed out ambiguously (UploadOutcomeUnknown)".into(),
                })
            }
            TestFlightScriptMode::ExportComplianceHold {
                build_number,
                asc_build_id,
            } => Ok(ArchiveAndUploadTestFlightOutput {
                candidate_id: input.candidate_id,
                build_number: *build_number,
                asc_build_id: Some(asc_build_id.clone()),
                upload_outcome_unknown: false,
                succeeded: true,
                fault_code: None,
                summary: "Uploaded build awaiting export compliance".into(),
            }),
        }
    }

    #[activity(definition = tsf_workflows::activities::PollTestflightProcessing)]
    pub async fn poll_testflight_processing(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: PollTestFlightProcessingInput,
    ) -> Result<PollTestFlightProcessingOutput, ActivityError> {
        let n = self.poll_calls.fetch_add(1, Ordering::SeqCst) + 1;

        let (has_lease, _) = self.query_coordinator_lease_state().await;
        self.lease_held_during_poll.lock().unwrap().push(has_lease);

        match &self.mode {
            TestFlightScriptMode::HappyPath { asc_build_id, .. } => {
                if n < 3 {
                    Ok(PollTestFlightProcessingOutput {
                        status: TestFlightProcessingStatus::Processing,
                        asc_build_id: Some(asc_build_id.clone()),
                        detail: format!("ASC processingState=PROCESSING (poll {n})"),
                    })
                } else {
                    Ok(PollTestFlightProcessingOutput {
                        status: TestFlightProcessingStatus::Valid,
                        asc_build_id: Some(asc_build_id.clone()),
                        detail: "ASC processingState=VALID".into(),
                    })
                }
            }
            TestFlightScriptMode::UploadUnknownThenRecovered { asc_build_id, .. } => {
                if n == 1 {
                    Ok(PollTestFlightProcessingOutput {
                        status: TestFlightProcessingStatus::Processing,
                        asc_build_id: Some(asc_build_id.clone()),
                        detail: "Reconciled: Apple received build and is PROCESSING".into(),
                    })
                } else {
                    Ok(PollTestFlightProcessingOutput {
                        status: TestFlightProcessingStatus::Valid,
                        asc_build_id: Some(asc_build_id.clone()),
                        detail: "Reconciled build is VALID".into(),
                    })
                }
            }
            TestFlightScriptMode::UploadUnknownAlwaysAbsent { .. } => {
                Ok(PollTestFlightProcessingOutput {
                    status: TestFlightProcessingStatus::NotFound,
                    asc_build_id: None,
                    detail: format!(
                        "build {} not present in ASC after upload timeout",
                        input.build_number
                    ),
                })
            }
            TestFlightScriptMode::ExportComplianceHold { asc_build_id, .. } => {
                Ok(PollTestFlightProcessingOutput {
                    status: TestFlightProcessingStatus::Processing,
                    asc_build_id: Some(asc_build_id.clone()),
                    detail: "MISSING_COMPLIANCE: build held pending export compliance declaration"
                        .into(),
                })
            }
        }
    }

    #[activity(definition = tsf_workflows::activities::UpsertTestflightWhatToTest)]
    pub async fn upsert_testflight_what_to_test(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: UpsertTestFlightWhatToTestInput,
    ) -> Result<UpsertTestFlightWhatToTestOutput, ActivityError> {
        self.wtt_calls.fetch_add(1, Ordering::SeqCst);
        self.seen_what_to_test
            .lock()
            .unwrap()
            .push(input.what_to_test_en_us.clone());
        Ok(UpsertTestFlightWhatToTestOutput {
            asc_build_id: input.asc_build_id,
            localization_updated: true,
            attached_internal_groups: vec!["internal-qa-group-uuid".into()],
            summary: "Upserted en-US What to Test and attached internal group".into(),
        })
    }

    #[activity(definition = tsf_workflows::activities::ResolveExecutionPlan)]
    pub async fn resolve_execution_plan(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: tsf_workflows::activities::ResolveExecutionPlanInput,
    ) -> Result<tsf_workflows::activities::ResolveExecutionPlanOutput, ActivityError> {
        Ok(tsf_workflows::activities::ResolveExecutionPlanOutput::fallback_for_pool(
            input.fallback_pool,
            input.requested_timeout_minutes,
        ))
    }
}

#[tokio::test]
async fn release_staging_workflow_e2e_stages_all_three_artifacts_releases_lease_before_poll_and_preserves_human_authority()
 {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start ephemeral Temporal");
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let orch_acts = RecordingOrchestratorActivities::default();
    let trusted_acts = RecordingTrustedReleaseActivities::new(
        client.clone(),
        TestFlightScriptMode::HappyPath {
            build_number: 42,
            asc_build_id: "asc-build-230-42".into(),
        },
    );

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<ReleaseStagingWorkflow>()
        .unwrap()
        .register_activities(orch_acts.clone())
        .build();
    let trusted_opts = WorkerOptions::new(TRUSTED_MACOS_RELEASE_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_activities(trusted_acts.clone())
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut trusted_worker = Worker::new(&runtime, client.clone(), trusted_opts).unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let trusted_sd = trusted_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { trusted_worker.run().await });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            let pinned_sha = "abcdef1234567890abcdef1234567890abcdef12";
            let wf_id = release_staging_workflow_id("mikeacjones", "audiobookshelf-ios", "2.3.0");
            assert_eq!(wf_id, "release-stage/mikeacjones/audiobookshelf-ios/2.3.0");

            let handle = client
                .start_workflow(
                    ReleaseStagingWorkflow::run,
                    ReleaseStagingWorkflowInput {
                        project_id: "audiobookshelf-ios".into(),
                        owner: "mikeacjones".into(),
                        repo: "audiobookshelf-ios".into(),
                        version: "2.3.0".into(),
                        source_sha: pinned_sha.into(),
                        base_branch: "main".into(),
                        operator_login: "mikeacjones".into(),
                        generation: 1,
                        skip_testflight: false,
                        skip_public_pr: false,
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &wf_id).build(),
                )
                .await
                .unwrap();

            let out = tokio::time::timeout(
                Duration::from_secs(15),
                handle.get_result(Default::default()),
            )
            .await
            .expect("ReleaseStagingWorkflow timeout")
            .expect("ReleaseStagingWorkflow ok");

            // 1. Final output records all immutable references and stops cleanly in `Staged`.
            assert_eq!(out.state, ReleaseStagingState::Staged);
            assert_eq!(out.version, "2.3.0");
            assert_eq!(out.source_sha, pinned_sha);
            assert_eq!(out.build_number, Some(42));
            assert_eq!(out.asc_build_id.as_deref(), Some("asc-build-230-42"));
            assert_eq!(out.private_pr_number, Some(120));
            assert_eq!(
                out.private_pr_url.as_deref(),
                Some("https://github.com/mikeacjones/audiobookshelf-ios/pull/120")
            );
            assert_eq!(out.public_pr_number, Some(88));
            assert_eq!(
                out.public_pr_url.as_deref(),
                Some("https://github.com/mikeacjones/SpokenShelf/pull/88")
            );
            assert!(
                out.test_plan_md
                    .as_deref()
                    .unwrap_or("")
                    .contains("Manual QA Test Plan")
            );

            // 2. Capacity lease WAS held (0 CLI slots!) during upload AND RELEASED BEFORE polling!
            assert_eq!(*trusted_acts.lease_held_during_upload.lock().unwrap(), vec![true]);
            assert_eq!(*trusted_acts.cli_slots_during_upload.lock().unwrap(), vec![0]);
            assert_eq!(
                *trusted_acts.lease_held_during_poll.lock().unwrap(),
                vec![false, false, false],
                "trusted_macos_release lease MUST be released BEFORE entering TestFlight polling"
            );

            // 3. All 5 staging activities executed in order; zero finalize/automerge calls!
            assert_eq!(orch_acts.metadata_calls.load(Ordering::SeqCst), 1);
            assert_eq!(trusted_acts.upload_calls.load(Ordering::SeqCst), 1);
            assert_eq!(trusted_acts.poll_calls.load(Ordering::SeqCst), 3);
            assert_eq!(trusted_acts.wtt_calls.load(Ordering::SeqCst), 1);
            assert_eq!(orch_acts.public_pr_calls.load(Ordering::SeqCst), 1);
            assert!(
                trusted_acts.seen_what_to_test.lock().unwrap()[0].contains("CarPlay resume")
            );

            let coord_status = coord
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .unwrap();
            assert!(coord_status.active_leases.is_empty());
            assert_eq!(coord_status.total_acquired, 1);
            assert_eq!(coord_status.total_released, 1);

            let _ = coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await;
            trusted_sd();
            orch_sd();
            let _ = h2.await;
            let _ = h1.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn release_staging_workflow_reconciles_upload_outcome_unknown_without_reallocating_build_number()
 {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start ephemeral Temporal");
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    // Part A: Apple actually received build #77 despite ambiguous upload timeout -> resumes into polling!
    {
        let orch_acts = RecordingOrchestratorActivities::default();
        let trusted_acts = RecordingTrustedReleaseActivities::new(
            client.clone(),
            TestFlightScriptMode::UploadUnknownThenRecovered {
                build_number: 77,
                asc_build_id: "asc-recovered-77".into(),
            },
        );

        let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .detect_nondeterministic_futures(true)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<ReleaseStagingWorkflow>()
            .unwrap()
            .register_activities(orch_acts.clone())
            .build();
        let trusted_opts = WorkerOptions::new(TRUSTED_MACOS_RELEASE_TASK_QUEUE)
            .detect_nondeterministic_futures(true)
            .register_activities(trusted_acts.clone())
            .build();

        let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
        let mut trusted_worker = Worker::new(&runtime, client.clone(), trusted_opts).unwrap();
        let orch_sd = orch_worker.shutdown_handle();
        let trusted_sd = trusted_worker.shutdown_handle();

        let client_cl = client.clone();
        let local = LocalSet::new();
        local
            .run_until(async move {
                let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
                let h2 = tokio::task::spawn_local(async move { trusted_worker.run().await });

                let coord = client_cl
                    .start_workflow(
                        CapacityCoordinatorWorkflow::run,
                        CoordinatorInput {
                            timing: WorkflowTimingConfig::fast_test(),
                            budget: CapacityBudget::default(),
                        },
                        WorkflowStartOptions::new(
                            ORCHESTRATOR_TASK_QUEUE,
                            COORDINATOR_WORKFLOW_ID,
                        )
                        .build(),
                    )
                    .await
                    .unwrap();

                let wf_id =
                    release_staging_workflow_id("mikeacjones", "audiobookshelf-ios", "2.4.0");
                let handle = client_cl
                    .start_workflow(
                        ReleaseStagingWorkflow::run,
                        ReleaseStagingWorkflowInput {
                            project_id: "audiobookshelf-ios".into(),
                            owner: "mikeacjones".into(),
                            repo: "audiobookshelf-ios".into(),
                            version: "2.4.0".into(),
                            source_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                            base_branch: "main".into(),
                            operator_login: "mikeacjones".into(),
                            generation: 1,
                            skip_testflight: false,
                            skip_public_pr: false,
                            timing: WorkflowTimingConfig::fast_test(),
                        },
                        WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &wf_id).build(),
                    )
                    .await
                    .unwrap();

                let out = tokio::time::timeout(
                    Duration::from_secs(15),
                    handle.get_result(Default::default()),
                )
                .await
                .unwrap()
                .unwrap();

                assert_eq!(out.state, ReleaseStagingState::Staged);
                assert_eq!(out.build_number, Some(77));
                assert_eq!(out.asc_build_id.as_deref(), Some("asc-recovered-77"));
                assert_eq!(
                    trusted_acts.upload_calls.load(Ordering::SeqCst),
                    1,
                    "must NOT re-upload when ASC reconciliation confirms receipt"
                );
                assert_eq!(
                    *trusted_acts.lease_held_during_poll.lock().unwrap(),
                    vec![false, false]
                );

                let _ = coord
                    .signal(
                        CapacityCoordinatorWorkflow::shutdown,
                        (),
                        WorkflowSignalOptions::default(),
                    )
                    .await;
                let _ = coord.get_result(Default::default()).await;
                trusted_sd();
                orch_sd();
                let _ = h2.await;
                let _ = h1.await;
            })
            .await;
    }

    // Part B: ASC confirms absence -> re-uploads ONCE with same `resume_build_number = Some(88)`
    // and fails cleanly without opening public PR or leaking lease!
    {
        let orch_acts = RecordingOrchestratorActivities::default();
        let trusted_acts = RecordingTrustedReleaseActivities::new(
            client.clone(),
            TestFlightScriptMode::UploadUnknownAlwaysAbsent { build_number: 88 },
        );

        let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .detect_nondeterministic_futures(true)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<ReleaseStagingWorkflow>()
            .unwrap()
            .register_activities(orch_acts.clone())
            .build();
        let trusted_opts = WorkerOptions::new(TRUSTED_MACOS_RELEASE_TASK_QUEUE)
            .detect_nondeterministic_futures(true)
            .register_activities(trusted_acts.clone())
            .build();

        let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
        let mut trusted_worker = Worker::new(&runtime, client.clone(), trusted_opts).unwrap();
        let orch_sd = orch_worker.shutdown_handle();
        let trusted_sd = trusted_worker.shutdown_handle();

        let client_cl = client.clone();
        let local = LocalSet::new();
        local
            .run_until(async move {
                let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
                let h2 = tokio::task::spawn_local(async move { trusted_worker.run().await });

                let coord = client_cl
                    .start_workflow(
                        CapacityCoordinatorWorkflow::run,
                        CoordinatorInput {
                            timing: WorkflowTimingConfig::fast_test(),
                            budget: CapacityBudget::default(),
                        },
                        WorkflowStartOptions::new(
                            ORCHESTRATOR_TASK_QUEUE,
                            COORDINATOR_WORKFLOW_ID,
                        )
                        .build(),
                    )
                    .await
                    .unwrap();

                let wf_id =
                    release_staging_workflow_id("mikeacjones", "audiobookshelf-ios", "2.4.1");
                let handle = client_cl
                    .start_workflow(
                        ReleaseStagingWorkflow::run,
                        ReleaseStagingWorkflowInput {
                            project_id: "audiobookshelf-ios".into(),
                            owner: "mikeacjones".into(),
                            repo: "audiobookshelf-ios".into(),
                            version: "2.4.1".into(),
                            source_sha: "cccccccccccccccccccccccccccccccccccccccc".into(),
                            base_branch: "main".into(),
                            operator_login: "mikeacjones".into(),
                            generation: 1,
                            skip_testflight: false,
                            skip_public_pr: false,
                            timing: WorkflowTimingConfig::fast_test(),
                        },
                        WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &wf_id).build(),
                    )
                    .await
                    .unwrap();

                let out = tokio::time::timeout(
                    Duration::from_secs(15),
                    handle.get_result(Default::default()),
                )
                .await
                .unwrap()
                .unwrap();

                assert_eq!(out.state, ReleaseStagingState::Failed);
                assert_eq!(out.build_number, Some(88));
                assert!(
                    out.summary.contains("UploadOutcomeUnknown reconciliation failed"),
                    "unexpected summary: {}",
                    out.summary
                );
                assert_eq!(
                    *trusted_acts.seen_resume_build_numbers.lock().unwrap(),
                    vec![None, Some(88)],
                    "re-upload MUST reuse exact build_number=88 and NEVER allocate a second build number"
                );
                assert_eq!(orch_acts.public_pr_calls.load(Ordering::SeqCst), 0);

                let coord_status = coord
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                assert!(coord_status.active_leases.is_empty());
                assert_eq!(coord_status.total_acquired, 2);
                assert_eq!(coord_status.total_released, 2);

                let _ = coord
                    .signal(
                        CapacityCoordinatorWorkflow::shutdown,
                        (),
                        WorkflowSignalOptions::default(),
                    )
                    .await;
                let _ = coord.get_result(Default::default()).await;
                trusted_sd();
                orch_sd();
                let _ = h2.await;
                let _ = h1.await;
            })
            .await;
    }

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn release_staging_workflow_rejects_bot_actor_and_handles_export_compliance_hold_without_lease()
 {
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start ephemeral Temporal");
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    let orch_acts = RecordingOrchestratorActivities::default();
    let trusted_acts = RecordingTrustedReleaseActivities::new(
        client.clone(),
        TestFlightScriptMode::ExportComplianceHold {
            build_number: 99,
            asc_build_id: "asc-compliance-99".into(),
        },
    );

    let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .unwrap()
        .register_workflow::<ReleaseStagingWorkflow>()
        .unwrap()
        .register_activities(orch_acts.clone())
        .build();
    let trusted_opts = WorkerOptions::new(TRUSTED_MACOS_RELEASE_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_activities(trusted_acts.clone())
        .build();

    let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
    let mut trusted_worker = Worker::new(&runtime, client.clone(), trusted_opts).unwrap();
    let orch_sd = orch_worker.shutdown_handle();
    let trusted_sd = trusted_worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
            let h2 = tokio::task::spawn_local(async move { trusted_worker.run().await });

            let coord = client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // 1. Bot actor MUST be rejected immediately with zero activities dispatched.
            let bot_wf_id =
                release_staging_workflow_id("mikeacjones", "audiobookshelf-ios", "2.5.0");
            let bot_handle = client
                .start_workflow(
                    ReleaseStagingWorkflow::run,
                    ReleaseStagingWorkflowInput {
                        project_id: "audiobookshelf-ios".into(),
                        owner: "mikeacjones".into(),
                        repo: "audiobookshelf-ios".into(),
                        version: "2.5.0".into(),
                        source_sha: "dddddddddddddddddddddddddddddddddddddddd".into(),
                        base_branch: "main".into(),
                        operator_login: "tsf-factory[bot]".into(),
                        generation: 1,
                        skip_testflight: false,
                        skip_public_pr: false,
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &bot_wf_id).build(),
                )
                .await
                .unwrap();
            let bot_out = tokio::time::timeout(
                Duration::from_secs(10),
                bot_handle.get_result(Default::default()),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(bot_out.state, ReleaseStagingState::Failed);
            assert!(bot_out.summary.contains("unauthorized release staging actor"));
            assert_eq!(orch_acts.metadata_calls.load(Ordering::SeqCst), 0);

            // 2. Export-compliance hold terminates cleanly after bounded polling with ZERO capacity lease held.
            let hold_wf_id =
                release_staging_workflow_id("mikeacjones", "audiobookshelf-ios", "2.5.1");
            let hold_handle = client
                .start_workflow(
                    ReleaseStagingWorkflow::run,
                    ReleaseStagingWorkflowInput {
                        project_id: "audiobookshelf-ios".into(),
                        owner: "mikeacjones".into(),
                        repo: "audiobookshelf-ios".into(),
                        version: "2.5.1".into(),
                        source_sha: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
                        base_branch: "main".into(),
                        operator_login: "mikeacjones".into(),
                        generation: 1,
                        skip_testflight: false,
                        skip_public_pr: false,
                        timing: WorkflowTimingConfig::fast_test(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &hold_wf_id).build(),
                )
                .await
                .unwrap();
            let hold_out = tokio::time::timeout(
                Duration::from_secs(15),
                hold_handle.get_result(Default::default()),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(hold_out.state, ReleaseStagingState::Failed);
            assert!(
                hold_out.summary.contains("export compliance"),
                "expected export compliance hold summary, got: {}",
                hold_out.summary
            );
            assert!(
                trusted_acts
                    .lease_held_during_poll
                    .lock()
                    .unwrap()
                    .iter()
                    .all(|&held| !held),
                "capacity lease must NEVER be held while polling export compliance hold"
            );

            let _ = coord
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await;
            trusted_sd();
            orch_sd();
            let _ = h2.await;
            let _ = h1.await;
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test]
async fn release_staging_workflow_enforces_real_coordinator_admission_queuing_and_fails_closed_without_coordinator()
{
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start ephemeral Temporal");
    let client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).unwrap();

    // Part A: When coordinator is NOT running, ReleaseStagingWorkflow MUST fail closed and
    // NEVER invoke ArchiveAndUploadTestFlight!
    {
        let orch_acts = RecordingOrchestratorActivities::default();
        let trusted_acts = RecordingTrustedReleaseActivities::new(
            client.clone(),
            TestFlightScriptMode::HappyPath {
                build_number: 50,
                asc_build_id: "asc-50".into(),
            },
        );

        let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .detect_nondeterministic_futures(true)
            .register_workflow::<ReleaseStagingWorkflow>()
            .unwrap()
            .register_activities(orch_acts.clone())
            .build();
        let trusted_opts = WorkerOptions::new(TRUSTED_MACOS_RELEASE_TASK_QUEUE)
            .detect_nondeterministic_futures(true)
            .register_activities(trusted_acts.clone())
            .build();

        let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
        let mut trusted_worker = Worker::new(&runtime, client.clone(), trusted_opts).unwrap();
        let orch_sd = orch_worker.shutdown_handle();
        let trusted_sd = trusted_worker.shutdown_handle();

        let client_cl = client.clone();
        let local = LocalSet::new();
        local
            .run_until(async move {
                let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
                let h2 = tokio::task::spawn_local(async move { trusted_worker.run().await });

                let wf_id =
                    release_staging_workflow_id("mikeacjones", "audiobookshelf-ios", "2.6.0");
                let handle = client_cl
                    .start_workflow(
                        ReleaseStagingWorkflow::run,
                        ReleaseStagingWorkflowInput {
                            project_id: "audiobookshelf-ios".into(),
                            owner: "mikeacjones".into(),
                            repo: "audiobookshelf-ios".into(),
                            version: "2.6.0".into(),
                            source_sha: "1111111111111111111111111111111111111111".into(),
                            base_branch: "main".into(),
                            operator_login: "mikeacjones".into(),
                            generation: 1,
                            skip_testflight: false,
                            skip_public_pr: false,
                            timing: WorkflowTimingConfig::fast_test(),
                        },
                        WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &wf_id).build(),
                    )
                    .await
                    .unwrap();

                let out = tokio::time::timeout(
                    Duration::from_secs(10),
                    handle.get_result(Default::default()),
                )
                .await
                .unwrap()
                .unwrap();

                assert_eq!(out.state, ReleaseStagingState::Failed);
                assert!(
                    out.summary.contains("failed to request trusted_macos_release capacity lease"),
                    "expected fail-closed coordinator admission error, got: {}",
                    out.summary
                );
                assert_eq!(
                    trusted_acts.upload_calls.load(Ordering::SeqCst),
                    0,
                    "MUST NEVER execute archive/upload when coordinator admission signaling fails"
                );
                assert_eq!(orch_acts.public_pr_calls.load(Ordering::SeqCst), 0);

                trusted_sd();
                orch_sd();
                let _ = h2.await;
                let _ = h1.await;
            })
            .await;
    }

    // Part B: When the single `trusted_macos_release` slot is already held on the coordinator,
    // ReleaseStagingWorkflow MUST queue and wait for real `lease_granted` admission, then release
    // the lease BEFORE TestFlight polling!
    {
        let orch_acts = RecordingOrchestratorActivities::default();
        let trusted_acts = RecordingTrustedReleaseActivities::new(
            client.clone(),
            TestFlightScriptMode::HappyPath {
                build_number: 51,
                asc_build_id: "asc-51".into(),
            },
        );

        let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
            .detect_nondeterministic_futures(true)
            .register_workflow::<CapacityCoordinatorWorkflow>()
            .unwrap()
            .register_workflow::<ReleaseStagingWorkflow>()
            .unwrap()
            .register_activities(orch_acts.clone())
            .build();
        let trusted_opts = WorkerOptions::new(TRUSTED_MACOS_RELEASE_TASK_QUEUE)
            .detect_nondeterministic_futures(true)
            .register_activities(trusted_acts.clone())
            .build();

        let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
        let mut trusted_worker = Worker::new(&runtime, client.clone(), trusted_opts).unwrap();
        let orch_sd = orch_worker.shutdown_handle();
        let trusted_sd = trusted_worker.shutdown_handle();

        let client_cl = client.clone();
        let local = LocalSet::new();
        local
            .run_until(async move {
                let h1 = tokio::task::spawn_local(async move { orch_worker.run().await });
                let h2 = tokio::task::spawn_local(async move { trusted_worker.run().await });

                let coord = client_cl
                    .start_workflow(
                        CapacityCoordinatorWorkflow::run,
                        CoordinatorInput {
                            timing: WorkflowTimingConfig::fast_test(),
                            budget: CapacityBudget::default(),
                        },
                        WorkflowStartOptions::new(
                            ORCHESTRATOR_TASK_QUEUE,
                            COORDINATOR_WORKFLOW_ID,
                        )
                        .build(),
                    )
                    .await
                    .unwrap();

                // Occupy the single `trusted_macos_release` slot before starting ReleaseStagingWorkflow.
                let blocker_run_id = RunId::from_parts(1_766_000_000_000, 999);
                coord
                    .signal(
                        CapacityCoordinatorWorkflow::acquire_lease,
                        ActiveLease {
                            run_id: blocker_run_id,
                            pool: "macos-xcode".into(),
                            workitem_id: Some("other-release-cand".into()),
                            project_id: "other-ios".into(),
                            ram_gib: DEFAULT_TRUSTED_MACOS_RELEASE_RAM_GIB,
                            cli_slot: None,
                            priority: LeasePriority::P3,
                            maintenance_barrier: false,
                            trusted_macos_release: true,
                            owner_workflow_id: None,
                            capacity_group: None,
                            memory_mib: None,
                        },
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .unwrap();

                let wf_id =
                    release_staging_workflow_id("mikeacjones", "audiobookshelf-ios", "2.6.1");
                let handle = client_cl
                    .start_workflow(
                        ReleaseStagingWorkflow::run,
                        ReleaseStagingWorkflowInput {
                            project_id: "audiobookshelf-ios".into(),
                            owner: "mikeacjones".into(),
                            repo: "audiobookshelf-ios".into(),
                            version: "2.6.1".into(),
                            source_sha: "2222222222222222222222222222222222222222".into(),
                            base_branch: "main".into(),
                            operator_login: "mikeacjones".into(),
                            generation: 1,
                            skip_testflight: false,
                            skip_public_pr: false,
                            timing: WorkflowTimingConfig::fast_test(),
                        },
                        WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, &wf_id).build(),
                    )
                    .await
                    .unwrap();

                // Wait until coordinator shows ReleaseStagingWorkflow queued behind blocker.
                let mut observed_queued = false;
                for _ in 0..40 {
                    let st = coord
                        .query(
                            CapacityCoordinatorWorkflow::status,
                            (),
                            WorkflowQueryOptions::default(),
                        )
                        .await
                        .unwrap();
                    if !st.queued_run_ids.is_empty() {
                        observed_queued = true;
                        break;
                    }
                    #[allow(clippy::disallowed_methods)]
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                assert!(
                    observed_queued,
                    "ReleaseStagingWorkflow MUST queue on CapacityCoordinatorWorkflow while trusted_macos_release slot is busy"
                );
                assert_eq!(
                    trusted_acts.upload_calls.load(Ordering::SeqCst),
                    0,
                    "ArchiveAndUploadTestFlight MUST NOT start before coordinator grants lease"
                );
                let wf_snap = handle
                    .query(
                        ReleaseStagingWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                assert_eq!(wf_snap.phase_label, "awaiting_capacity_lease");
                assert!(!wf_snap.capacity_lease_held);

                // Release the blocker lease -> coordinator immediately admits ReleaseStagingWorkflow!
                coord
                    .signal(
                        CapacityCoordinatorWorkflow::release_lease,
                        blocker_run_id,
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .unwrap();

                let out = tokio::time::timeout(
                    Duration::from_secs(15),
                    handle.get_result(Default::default()),
                )
                .await
                .unwrap()
                .unwrap();

                assert_eq!(out.state, ReleaseStagingState::Staged);
                assert_eq!(out.build_number, Some(51));
                assert_eq!(*trusted_acts.lease_held_during_upload.lock().unwrap(), vec![true]);
                assert_eq!(
                    *trusted_acts.lease_held_during_poll.lock().unwrap(),
                    vec![false, false, false]
                );

                let final_coord = coord
                    .query(
                        CapacityCoordinatorWorkflow::status,
                        (),
                        WorkflowQueryOptions::default(),
                    )
                    .await
                    .unwrap();
                assert!(final_coord.active_leases.is_empty());
                assert!(final_coord.queued_run_ids.is_empty());

                let _ = coord
                    .signal(
                        CapacityCoordinatorWorkflow::shutdown,
                        (),
                        WorkflowSignalOptions::default(),
                    )
                    .await;
                let _ = coord.get_result(Default::default()).await;
                trusted_sd();
                orch_sd();
                let _ = h2.await;
                let _ = h1.await;
            })
            .await;
    }

    env.shutdown().await.unwrap();
}
