//! Deterministic golden JSON contract fixture generator for Rust <-> Swift 6 (`TSFConsoleCore`)
//! lockstep CI testing (`tsf ctl contract export-fixtures --out testdata/console-contracts/v1`,
//! Spec §7.3).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde_json::{Value, json};
use tsf_adapters::archive_inspect::{
    ArchiveFileInfo, CheckLogLine, CheckLogSlice, RunArchiveSummary, TranscriptCard,
    TranscriptCardKind, TranscriptSlice,
};
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::git_host::{
    git_host_descriptor_from_config, provider_pull_request_web_url, provider_repository_web_url,
};
use tsf_adapters::ledger::{
    CiHealthRow, DiscoveryRow, EventRow, ProjectRollupRow, RunDetail, RunFtsEntry, RunRecord,
};
use tsf_adapters::ledger_ui::{
    UiAttentionItem, UiConsoleSnapshot, UiEventBlock, UiProjectBlackboardView, UiQuotaGauge,
    UiWorkItemSnapshot,
};
use tsf_adapters::pr_inspect::{
    PrArtifactLink, PrCheckRunSummary, PrDiffFile, PrDiffSource, PrInspectionDetail,
    PrReviewCommentSummary, PrReviewSummary,
};
use tsf_adapters::ticket_tracker::{
    provider_ticket_web_url, ticket_tracker_descriptor_from_config,
};
use tsf_policy::ci_migration::{
    ArchitectureExecutionMode, ArchitectureParity, CiCoverageEntry, CiDisposition, CiMigrationPlan,
    CiWorkflowEdit, DryRunGroupExecutionEvidence, OnboardingDryRunCheckReceiptV2,
    PullRequestActivityScope, ReleaseCostAdvisory, TriggerSelector, WorkflowInventoryEntry,
    compute_plan_coverage_matrix_sha256,
};
use tsf_policy::config::{
    AutonomyMode, GitHostAdapterKind, GitHostConfig, ProjectEntry, ProjectRepoEntry, RepoRole,
    ScheduledTicketPolicy, TicketTrackerAdapterKind, TicketTrackerConfig,
};
use tsf_policy::console_contracts_v2::{
    BrakePublicationState, BrakePublicationStatus, BrakePublicationsV2Response,
    CONSOLE_CONTRACT_VERSION_V2, CiCoverageCountsV2, ConsoleContractManifestV2,
    ConsoleMetaV2Response, OnboardingCiMigrationPrOutcomeV2, OnboardingCiMigrationPrResponseV2,
    OnboardingCiMigrationPreviewV2Response, PrV2ReferenceBundle, ProjectCiCoverageV2Response,
    ProjectV2Summary, ProjectsV2Response, RunnerPlatformSummary, RunnerPlatformsV2Response,
    compute_console_schema_v2_sha256,
};
use tsf_policy::execution_plan::{
    CapacityGroupId, PlatformId, RunnerCapability, RunnerIsolationProfile,
};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::identity::{
    GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId, VerificationTarget,
};
use tsf_policy::trigger::{
    BrakePublicationPolicy, PublicationReceipt, deterministic_brake_external_id,
};
use tsf_policy::feature::FeaturePlanningLimits;
use tsf_policy::readiness::{ProjectReadinessMetrics, evaluate_project_readiness};
use tsf_policy::console_contracts::{
    ACTIVE_ROUTING_POLICY_VERSION, APPROVAL_MANIFEST_TTL_MS, ApprovalManifest, ApprovalStatus,
    AttachmentMode, CONSOLE_CONTRACT_VERSION, CallerAuthority, CheckpointPackageDto,
    CliInventoryResponse, CliToolStatusDto, ConflictErrorResponse, ConsoleContractManifest,
    ConsoleDeviceDto, ConsoleDevicePlatform, ConsoleFeatureInvolvement,
    ConsoleFeaturePlanningLimits, ConsoleHumanOnlyBlockerKind, ConsoleHumanOnlyBlockerStatus,
    ConsoleMetaResponse, ConsolePlanAuthorizationState, DevicesListResponse, DoctorCheckItemDto,
    DoctorReportResponse, ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY,
    ERROR_CODE_STALE_WRITER_REVISION, FeatureDetailResponse, FeatureSummaryDto,
    FeaturesListResponse, ForbiddenErrorResponse, HumanOnlyBlockerDto, LaunchAgentStatusDto,
    OnboardingValidateResponse, OpsStatusResponse, ProposalKind, ProposalOrigin,
    ReleaseCandidateDto, ReleasesResponse, RequiredAuthority, ResyncRequiredResponse,
    SESSION_EVENT_SCHEMA_VERSION, SessionAttachmentDto, SessionEvent, SessionEventKind,
    SessionExecutionMode, SessionProfile, SessionProposalDto, SessionState, SessionSummaryDto,
    SessionsListResponse, SkillEntryDto, SkillsResponse, WatchAssessmentDto, WatchCursorDto,
    WatchesResponse,
};
use tsf_policy::evidence::CiHealthStepSummary;
use tsf_policy::ui::{
    UiBlockSchema, UiChannelNode, UiCompactedChannelTree, UiProjectTreeGroup,
    canonical_ui_channel_path,
};

use crate::schedule::ListedScheduleEntry;
use crate::ui::console_routes::compute_console_schema_sha256;
use crate::ui::ops_routes::{
    UiProjectStatusEntry, UiProjectsListResponse, UiRunDetailResponse, UiRunsListResponse,
    UiSchedulesListResponse,
};
use crate::ui::routes::UiEventsPollResponse;

/// Deterministic build identifier stamped into exported golden fixtures so byte-for-byte
/// drift checks remain reproducible across commits and dirty worktrees.
pub const GOLDEN_FIXTURE_BUILD_ID: &str = "0.1.0+console-contract-v1";

const BASE_TS_MS: i64 = 1_797_695_000_000;

/// Build all 29 canonical golden fixture JSON payloads keyed by filename (without `.json`).
pub fn build_golden_console_fixtures() -> BTreeMap<String, Value> {
    let schema_sha256 = compute_console_schema_sha256();
    let pin = "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730".to_string();
    let mut map = BTreeMap::new();

    // 1. meta
    map.insert(
        "meta".to_string(),
        serde_json::to_value(ConsoleMetaResponse {
            build_id: GOLDEN_FIXTURE_BUILD_ID.to_string(),
            contract_version: CONSOLE_CONTRACT_VERSION,
            schema_sha256: schema_sha256.clone(),
            tls_spki_pin: Some(pin.clone()),
            routing_policy_version: ACTIVE_ROUTING_POLICY_VERSION.to_string(),
            caller_authority: CallerAuthority::RemotePairedDevice,
            capabilities: vec![
                "sessions_v1".to_string(),
                "features_v1".to_string(),
                "two_phase_approvals".to_string(),
                "per_device_auth".to_string(),
                "sse_410_resync".to_string(),
            ],
        })
        .expect("serialize meta"),
    );

    // 2. snapshot & 3. events_poll (serialized directly from live UiConsoleSnapshot / UiEventsPollResponse DTOs)
    let issue_101_sha = sha256_hex(b"issue-101-body");
    let actionable_event = UiEventBlock {
        cursor_id: 41,
        project_id: "temporal-sdk-zig".to_string(),
        channel_path: "temporal-sdk-zig/general".to_string(),
        canonical_channel: canonical_ui_channel_path("temporal-sdk-zig/general"),
        thread_id: "workitem/temporal-sdk-zig/issue-101".to_string(),
        workitem_id: Some("workitem/temporal-sdk-zig/issue-101".to_string()),
        run_ulid: Some("01JEXAMPLE0000000000000001".to_string()),
        block_schema: "hitl-question@1".to_string(),
        schema_title: UiBlockSchema::parse("hitl-question@1")
            .display_title()
            .to_string(),
        actionable: true,
        prompt_rev: Some(1),
        issue_body_sha256: Some(issue_101_sha.clone()),
        payload: json!({ "question": "Approve protocol v2 framing?" }),
        created_at_ms: BASE_TS_MS - 1_000,
    };
    let review_event = UiEventBlock {
        cursor_id: 42,
        project_id: "temporal-sdk-zig".to_string(),
        channel_path: "temporal-sdk-zig/pr/12".to_string(),
        canonical_channel: canonical_ui_channel_path("temporal-sdk-zig/pr/12"),
        thread_id: "workitem/temporal-sdk-zig/issue-101".to_string(),
        workitem_id: Some("workitem/temporal-sdk-zig/issue-101".to_string()),
        run_ulid: Some("01JEXAMPLE0000000000000001".to_string()),
        block_schema: "review-finding@1".to_string(),
        schema_title: UiBlockSchema::parse("review-finding@1")
            .display_title()
            .to_string(),
        actionable: false,
        prompt_rev: None,
        issue_body_sha256: None,
        payload: json!({ "verdict": "approve", "summary": "All cold checks green" }),
        created_at_ms: BASE_TS_MS,
    };

    let channel_tree = UiCompactedChannelTree {
        projects: vec![UiProjectTreeGroup {
            project_id: "temporal-sdk-zig".to_string(),
            enabled: true,
            autonomy_mode: AutonomyMode::HumanMerge,
            total_events: 2,
            actionable_count: 1,
            active_discoveries: 1,
            ci_health_steps: 1,
            channels: vec![
                UiChannelNode {
                    channel_path: "temporal-sdk-zig/general".to_string(),
                    label: "general".to_string(),
                    event_count: 1,
                    actionable_count: 1,
                    latest_cursor_id: 41,
                    latest_created_at_ms: Some(BASE_TS_MS - 1_000),
                    compacted_idle: false,
                },
                UiChannelNode {
                    channel_path: "temporal-sdk-zig/pr/12".to_string(),
                    label: "pr/12".to_string(),
                    event_count: 1,
                    actionable_count: 0,
                    latest_cursor_id: 42,
                    latest_created_at_ms: Some(BASE_TS_MS),
                    compacted_idle: false,
                },
            ],
        }],
        global_channels: vec![UiChannelNode {
            channel_path: "ops".to_string(),
            label: "ops".to_string(),
            event_count: 0,
            actionable_count: 0,
            latest_cursor_id: 0,
            latest_created_at_ms: None,
            compacted_idle: true,
        }],
    };

    let attention_inbox = vec![UiAttentionItem {
        thread_id: "workitem/temporal-sdk-zig/issue-101".to_string(),
        project_id: "temporal-sdk-zig".to_string(),
        channel_path: "temporal-sdk-zig/general".to_string(),
        workitem_id: Some("workitem/temporal-sdk-zig/issue-101".to_string()),
        actionable_event_count: 1,
        is_unread: true,
        unread_from_cursor: 41,
        snoozed_until_ms: None,
        is_snoozed: false,
        early_woken_from_snooze: false,
        last_reply_cursor: None,
        latest_event: actionable_event.clone(),
    }];

    let workitems = vec![UiWorkItemSnapshot {
        workitem_id: "workitem/temporal-sdk-zig/issue-101".to_string(),
        project_id: "temporal-sdk-zig".to_string(),
        repo: "mikeacjones/temporal-sdk-zig".to_string(),
        status: "action_required".to_string(),
        latest_run_ulid: Some("01JEXAMPLE0000000000000001".to_string()),
        latest_task: Some("implement".to_string()),
        runner_pool: Some("linux-standard".to_string()),
        harness: Some("agy".to_string()),
        model: Some("gemini-4-neon-high".to_string()),
        epoch_id: Some(1),
        head_sha: Some("4b227777d4dd1fc61c6f884f48641d02b4d121d3".to_string()),
        failure_bucket: None,
        fault_code: None,
        total_runs: 1,
        latest_cursor_id: Some(42),
        latest_block_schema: Some("review-finding@1".to_string()),
        actionable: true,
        prompt_rev: Some(1),
        issue_body_sha256: Some(issue_101_sha),
        updated_at_ms: BASE_TS_MS,
    }];

    let quota_gauges = vec![
        UiQuotaGauge {
            pool: "agy:gemini".to_string(),
            label: "Gemini (agy)".to_string(),
            remaining_fraction: Some(0.88),
            reserve_fraction: 0.15,
            available_above_reserve: Some(true),
            resets_at_ms: Some(BASE_TS_MS + 3_600_000),
            captured_at_ms: Some(BASE_TS_MS),
            source_run_ulid: Some("01JEXAMPLE0000000000000001".to_string()),
        },
        UiQuotaGauge {
            pool: "codex:chatgpt".to_string(),
            label: "Codex (ChatGPT)".to_string(),
            remaining_fraction: Some(0.94),
            reserve_fraction: 0.15,
            available_above_reserve: Some(true),
            resets_at_ms: Some(BASE_TS_MS + 3_600_000),
            captured_at_ms: Some(BASE_TS_MS),
            source_run_ulid: None,
        },
    ];

    let mut blackboards = BTreeMap::new();
    blackboards.insert(
        "temporal-sdk-zig".to_string(),
        UiProjectBlackboardView {
            project_id: "temporal-sdk-zig".to_string(),
            active_discoveries: vec![DiscoveryRow {
                discovery_id: "disc_01jcontract000000000001".to_string(),
                project_id: "temporal-sdk-zig".to_string(),
                repo: "mikeacjones/temporal-sdk-zig".to_string(),
                kind: "architecture_invariant".to_string(),
                anchor_hash: sha256_hex(b"src/update.zig:frame_v2"),
                paths_json: "[\"src/update.zig\"]".to_string(),
                symbol: Some("frameUpdateMessage".to_string()),
                summary: "Protocol v2 framing requires deterministic sequence ordering".to_string(),
                status: "active".to_string(),
                source_run_ulid: "01JEXAMPLE0000000000000001".to_string(),
                created_at_ms: BASE_TS_MS - 60_000,
                expires_at_ms: BASE_TS_MS + 86_400_000,
            }],
            stale_discoveries: Vec::new(),
            ci_health_rollups: vec![CiHealthStepSummary {
                repo: "mikeacjones/temporal-sdk-zig".to_string(),
                step_name: "zig build test".to_string(),
                pass_count: 14,
                flake_count: 0,
                fail_count: 0,
                refused_count: 0,
                latest_recorded_at_ms: BASE_TS_MS,
            }],
            recent_ci_sightings: vec![CiHealthRow {
                sighting_id: 1,
                project_id: "temporal-sdk-zig".to_string(),
                repo: "mikeacjones/temporal-sdk-zig".to_string(),
                step_name: "zig build test".to_string(),
                event_kind: "pass".to_string(),
                duration_ms: 48_210,
                failure_sig_hash: None,
                fault_code: None,
                run_ulid: "01JEXAMPLE0000000000000001".to_string(),
                recorded_at_ms: BASE_TS_MS,
            }],
        },
    );

    map.insert(
        "snapshot".to_string(),
        serde_json::to_value(UiConsoleSnapshot {
            cursor: 42,
            server_time_ms: BASE_TS_MS + 10_000,
            channel_tree: channel_tree.clone(),
            attention_inbox: attention_inbox.clone(),
            recent_events: vec![actionable_event, review_event.clone()],
            workitems: workitems.clone(),
            quota_gauges: quota_gauges.clone(),
            blackboards: blackboards.clone(),
        })
        .expect("serialize snapshot"),
    );

    map.insert(
        "events_poll".to_string(),
        serde_json::to_value(UiEventsPollResponse {
            cursor: 42,
            server_time_ms: BASE_TS_MS + 10_000,
            events: vec![review_event],
            channel_tree,
            attention_inbox,
            workitems,
            quota_gauges,
            blackboards,
        })
        .expect("serialize events_poll"),
    );

    // 4-7. features, feature_detail, checkpoint_package, human_only_blocker
    let feature = FeatureSummaryDto {
        feature_id: "ftr_01jcontract000000000001".to_string(),
        project_id: "temporal-sdk-zig".to_string(),
        repo: "mikeacjones/temporal-sdk-zig".to_string(),
        parent_issue_number: 204,
        workitem_id: "workitem/feature/temporal-sdk-zig/204".to_string(),
        involvement: ConsoleFeatureInvolvement::Checkpoint,
        request_body_sha256: sha256_hex(b"Add durable workflow update support"),
        planning_revision: 1,
        policy_revision: format!("v3:{ACTIVE_ROUTING_POLICY_VERSION}"),
        plan_authorization_state: ConsolePlanAuthorizationState::AwaitingOperator,
        authorized_plan_sha256: None,
        limits: ConsoleFeaturePlanningLimits::default(),
        open_blocker_count: 1,
        created_by_principal: "device:dev_local_01".to_string(),
        created_at_ms: BASE_TS_MS,
        updated_at_ms: BASE_TS_MS + 10_000,
    };

    let checkpoint = CheckpointPackageDto {
        feature_id: feature.feature_id.clone(),
        planning_revision: 1,
        plan_sha256: sha256_hex(b"plan-rev-1-tickets-205-206"),
        spec_summary_md: "## Workflow Update Support\nImplements durable update handler and SDK tests.".to_string(),
        accepted_decisions: vec![json!({
            "decision_id": "dec_01",
            "title": "Use protocol message framing v2",
            "proposer_model": "agy/gemini-4-neon-high",
            "arbiter_model": "codex/gpt-6.3-astra",
            "rounds": 1,
            "verdict": "accept"
        })],
        child_issue_numbers: vec![205, 206],
        prerequisites: vec!["Verify Temporal dev server >= 1.4".to_string()],
        assumptions_and_risks: vec!["Preserve replay compatibility for existing histories".to_string()],
        limits: ConsoleFeaturePlanningLimits::default(),
    };

    let blocker = HumanOnlyBlockerDto {
        blocker_id: "blk_01jcontract000000000001".to_string(),
        feature_id: feature.feature_id.clone(),
        workitem_id: feature.workitem_id.clone(),
        kind: ConsoleHumanOnlyBlockerKind::MissingCredential,
        summary: "App Store Connect API key not configured for TestFlight verification".to_string(),
        required_action: "Run `tsf auth bootstrap --import-asc-key` on the operator Mac".to_string(),
        verification: json!({ "check": "keychain_secret_present", "account": "tsf-asc-key-temporal-sdk-zig" }),
        planning_revision: 1,
        status: ConsoleHumanOnlyBlockerStatus::Open,
        host_privileged: false,
        resolved_by_principal: None,
        created_at_ms: BASE_TS_MS + 5_000,
        resolved_at_ms: None,
    };

    map.insert(
        "features".to_string(),
        serde_json::to_value(FeaturesListResponse {
            features: vec![feature.clone()],
        })
        .expect("serialize features"),
    );
    map.insert(
        "checkpoint_package".to_string(),
        serde_json::to_value(&checkpoint).expect("serialize checkpoint"),
    );
    map.insert(
        "human_only_blocker".to_string(),
        serde_json::to_value(&blocker).expect("serialize blocker"),
    );
    map.insert(
        "feature_detail".to_string(),
        serde_json::to_value(FeatureDetailResponse {
            feature,
            checkpoint: Some(checkpoint),
            blockers: vec![blocker],
            planning_stage: None,
        })
        .expect("serialize feature_detail"),
    );

    // 8-9. projects, project_detail (serialized directly from live UiProjectsListResponse / UiProjectStatusEntry)
    let project_entry = ProjectEntry {
        project_id: "temporal-sdk-zig".to_string(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: 30,
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: true,
        max_scheduled_runs_per_day: 4,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        repos: vec![ProjectRepoEntry {
            owner: "mikeacjones".to_string(),
            name: "temporal-sdk-zig".to_string(),
            role: RepoRole::Primary,
            git_host: None,
            repository: None,
        }],
        public_sanitization: None,
        testflight: None,
        feature_planning: Some(FeaturePlanningLimits::default()),
        ci: Default::default(),
        ticket_tracker: None,
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: None,
    };
    let readiness_report = evaluate_project_readiness(&ProjectReadinessMetrics {
        project_id: "temporal-sdk-zig".to_string(),
        has_non_empty_checks: true,
        adversarial_stage1_enabled: true,
        adversarial_stage2_enabled: false,
        merged_delivery_prs: 14,
        post_merge_base_branch_breaks: 0,
        trailing_20_post_merge_breaks: 0,
        human_reverts: 0,
        trailing_20_human_reverts: 0,
        total_runs: 42,
        ci_refused_or_runner_fault_runs: 1,
        consecutive_triaged_scheduled_tickets: 12,
        accepted_triaged_scheduled_tickets: 11,
        duplicate_escapes: 0,
        trailing_ready_for_review_prs: 14,
        clean_human_merge_accepted_prs: 13,
        total_check_evaluations: 140,
        flaky_rerun_sightings: 2,
        trailing_adversarial_pass_streak: 4,
    });
    let project_status_entry = UiProjectStatusEntry {
        project: project_entry,
        readiness: readiness_report,
        rollup: Some(ProjectRollupRow {
            project_id: "temporal-sdk-zig".to_string(),
            merged_delivery_prs: 14,
            retro_watermark_pr_count: 10,
            last_post_merge_break_at_ms: None,
            last_human_revert_at_ms: None,
            rolling_outcomes_json: "[\"clean_merge\",\"clean_merge\"]".to_string(),
        }),
    };
    map.insert(
        "projects".to_string(),
        serde_json::to_value(UiProjectsListResponse {
            projects: vec![project_status_entry.clone()],
        })
        .expect("serialize projects"),
    );
    map.insert(
        "project_detail".to_string(),
        serde_json::to_value(&project_status_entry).expect("serialize project_detail"),
    );

    // 10-13. runs, run_detail, run_log, run_transcript (serialized directly from live ops_routes DTOs)
    let run_record = RunRecord {
        run_ulid: "01JEXAMPLE0000000000000001".to_string(),
        workitem_id: "workitem/temporal-sdk-zig/issue-101".to_string(),
        project_id: "temporal-sdk-zig".to_string(),
        repo: "mikeacjones/temporal-sdk-zig".to_string(),
        task: "implement".to_string(),
        tier: "standard".to_string(),
        runner_pool: "linux-standard".to_string(),
        harness: Some("agy".to_string()),
        model: Some("gemini-4-neon-high".to_string()),
        effort: Some("high".to_string()),
        epoch_id: 1,
        base_sha: Some("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string()),
        head_sha: Some("4b227777d4dd1fc61c6f884f48641d02b4d121d3".to_string()),
        failure_bucket: None,
        fault_code: None,
        failure_sig_hash: None,
        duration_ms: Some(48_210),
        turns: Some(6),
        input_tokens: Some(18_240),
        output_tokens: Some(4_120),
        cache_read_tokens: Some(9_600),
        thinking_tokens: Some(1_280),
        landed_at_ms: None,
        archive_pruned_stage: 0,
        started_at_ms: BASE_TS_MS,
        finished_at_ms: Some(BASE_TS_MS + 48_210),
    };
    map.insert(
        "runs".to_string(),
        serde_json::to_value(UiRunsListResponse {
            query: None,
            runs: vec![run_record.clone()],
            hits: Vec::new(),
        })
        .expect("serialize runs"),
    );
    map.insert(
        "run_detail".to_string(),
        serde_json::to_value(UiRunDetailResponse {
            run: Some(RunDetail {
                run: run_record,
                fts: Some(RunFtsEntry {
                    summary_text: "Implemented update handler".to_string(),
                    findings_text: "All cold checks green".to_string(),
                    check_excerpt: "zig build test: All 142 tests passed.".to_string(),
                    tool_signatures: "read_file edit_file run_command".to_string(),
                }),
                events: vec![EventRow {
                    cursor_id: 42,
                    project_id: "temporal-sdk-zig".to_string(),
                    channel_path: "temporal-sdk-zig/pr/12".to_string(),
                    thread_id: "workitem/temporal-sdk-zig/issue-101".to_string(),
                    workitem_id: Some("workitem/temporal-sdk-zig/issue-101".to_string()),
                    run_ulid: Some("01JEXAMPLE0000000000000001".to_string()),
                    block_schema: "review-finding@1".to_string(),
                    actionable: false,
                    prompt_rev: None,
                    issue_body_sha256: None,
                    payload_json: "{\"verdict\":\"approve\",\"summary\":\"All cold checks green\"}"
                        .to_string(),
                    created_at_ms: BASE_TS_MS,
                }],
            }),
            archive: Some(RunArchiveSummary {
                run_ulid: "01JEXAMPLE0000000000000001".to_string(),
                run_dir_exists: true,
                check_log: ArchiveFileInfo {
                    exists: true,
                    size_bytes: Some(1_024),
                },
                transcript: ArchiveFileInfo {
                    exists: true,
                    size_bytes: Some(2_048),
                },
                proposal: ArchiveFileInfo {
                    exists: true,
                    size_bytes: Some(512),
                },
                manifest_file: ArchiveFileInfo {
                    exists: true,
                    size_bytes: Some(256),
                },
                manifest: Some(json!({
                    "run_ulid": "01JEXAMPLE0000000000000001",
                    "schema_version": 1
                })),
                artifacts: vec!["ui-check.png".to_string()],
            }),
        })
        .expect("serialize run_detail"),
    );
    map.insert(
        "run_log".to_string(),
        serde_json::to_value(CheckLogSlice {
            run_ulid: "01JEXAMPLE0000000000000001".to_string(),
            total_lines: 2,
            matched_total: 2,
            start_line: 1,
            lines: vec![
                CheckLogLine {
                    line_number: 1,
                    text: "zig build test".to_string(),
                },
                CheckLogLine {
                    line_number: 2,
                    text: "All 142 tests passed.".to_string(),
                },
            ],
            has_more: false,
        })
        .expect("serialize run_log"),
    );
    map.insert(
        "run_transcript".to_string(),
        serde_json::to_value(TranscriptSlice {
            run_ulid: "01JEXAMPLE0000000000000001".to_string(),
            total_cards: 1,
            offset: 0,
            limit: 50,
            cards: vec![TranscriptCard {
                index: 0,
                kind: TranscriptCardKind::Assistant,
                title: "Assistant".to_string(),
                body: "Implemented workflow update framing and verified tests.".to_string(),
                truncated: false,
            }],
            has_more: false,
        })
        .expect("serialize run_transcript"),
    );

    // 14. pr_detail (serialized directly from live PrInspectionDetail)
    map.insert(
        "pr_detail".to_string(),
        serde_json::to_value(PrInspectionDetail {
            number: 12,
            title: "Add durable workflow update support".to_string(),
            body: "Implements protocol v2 workflow update framing with full SDK tests.".to_string(),
            state: "open".to_string(),
            is_draft: false,
            mergeable: Some(true),
            head_sha: "4b227777d4dd1fc61c6f884f48641d02b4d121d3".to_string(),
            base_sha: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string(),
            head_ref: "tsf/issue-101-update".to_string(),
            base_ref: "main".to_string(),
            author_login: "tsf-bot[bot]".to_string(),
            html_url: Some("https://github.com/mikeacjones/temporal-sdk-zig/pull/12".to_string()),
            check_runs: vec![PrCheckRunSummary {
                id: 9001,
                name: "tsf/check".to_string(),
                status: "completed".to_string(),
                conclusion: Some("success".to_string()),
                details_url: Some(
                    "https://github.com/mikeacjones/temporal-sdk-zig/runs/9001".to_string(),
                ),
                output_title: Some("All cold checks green".to_string()),
                output_summary: Some("zig build test passed (142 tests)".to_string()),
            }],
            reviews: vec![PrReviewSummary {
                id: 7001,
                state: "APPROVED".to_string(),
                body: "Cold review passed with zero findings.".to_string(),
                commit_id: Some("4b227777d4dd1fc61c6f884f48641d02b4d121d3".to_string()),
                author_login: "tsf-reviewer[bot]".to_string(),
                author_is_bot: true,
                submitted_at: Some("2026-12-19T18:00:00Z".to_string()),
            }],
            review_comments: vec![PrReviewCommentSummary {
                id: 8001,
                review_id: Some(7001),
                path: "src/update.zig".to_string(),
                line: Some(42),
                diff_hunk: "@@ -40,4 +40,8 @@ pub fn frameUpdateMessage()".to_string(),
                body: "Deterministic sequence ordering verified.".to_string(),
                author_login: "tsf-reviewer[bot]".to_string(),
                in_reply_to_id: None,
                created_at: Some("2026-12-19T18:00:00Z".to_string()),
            }],
            files: vec![PrDiffFile {
                filename: "src/update.zig".to_string(),
                status: "modified".to_string(),
                additions: 128,
                deletions: 4,
                patch: Some(
                    "@@ -1,3 +1,5 @@\n+pub fn frameUpdateMessage() void {}\n".to_string(),
                ),
                patch_truncated: false,
            }],
            diff_source: PrDiffSource::LocalMirror,
            diff_truncated: false,
            artifacts: vec![PrArtifactLink {
                filename: "ui-check.png".to_string(),
                source_url: "tsf-artifact://ui-check.png".to_string(),
                api_path: "/api/v1/artifacts/repo/mikeacjones/temporal-sdk-zig/pr/12/ui-check.png"
                    .to_string(),
            }],
        })
        .expect("serialize pr_detail"),
    );

    // 15. schedules (serialized directly from live UiSchedulesListResponse / ListedScheduleEntry)
    map.insert(
        "schedules".to_string(),
        serde_json::to_value(UiSchedulesListResponse {
            schedules: vec![ListedScheduleEntry {
                schedule_id: "tsf-sched/temporal-sdk-zig/temporal-sdk-zig/upstream-watch"
                    .to_string(),
                project_id: Some("temporal-sdk-zig".to_string()),
                repo_name: Some("temporal-sdk-zig".to_string()),
                schedule_name: Some("upstream-watch".to_string()),
                workflow_type: Some("UpstreamWatchWorkflow".to_string()),
                paused: false,
                note: Some("Active upstream watch".to_string()),
                recent_actions: 3,
            }],
        })
        .expect("serialize schedules"),
    );

    // 16. watches
    map.insert(
        "watches".to_string(),
        serde_json::to_value(WatchesResponse {
            cursors: vec![WatchCursorDto {
                project_id: "temporal-sdk-zig".to_string(),
                repo: "mikeacjones/temporal-sdk-zig".to_string(),
                schedule_name: "temporal-sdk-core".to_string(),
                last_seen_version: Some("v1.4.0".to_string()),
                last_assessed_version: Some("v1.4.0".to_string()),
                consecutive_errors: 0,
                backoff_until_ms: None,
                last_checked_at_ms: Some(BASE_TS_MS),
                last_success_at_ms: Some(BASE_TS_MS),
                updated_at_ms: BASE_TS_MS,
            }],
            assessments: vec![WatchAssessmentDto {
                assessment_id: "asm_01jcontract000000000001".to_string(),
                project_id: "temporal-sdk-zig".to_string(),
                repo: "mikeacjones/temporal-sdk-zig".to_string(),
                schedule_name: "temporal-sdk-core".to_string(),
                observed_version: "v1.4.0".to_string(),
                status: "complete".to_string(),
                issue_number: Some(204),
                attempts: 1,
                updated_at_ms: BASE_TS_MS,
            }],
        })
        .expect("serialize watches"),
    );

    // 17. releases
    map.insert(
        "releases".to_string(),
        serde_json::to_value(ReleasesResponse {
            releases: vec![ReleaseCandidateDto {
                candidate_id: "rel_audiobookshelf-ios_1.2.0_g1".to_string(),
                project_id: "audiobookshelf-ios".to_string(),
                version: "1.2.0".to_string(),
                generation: 1,
                source_sha: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string(),
                private_pr_number: Some(88),
                public_pr_number: Some(14),
                build_number: Some(42),
                asc_build_id: Some("asc-build-01".to_string()),
                state: "staged".to_string(),
                updated_at_ms: BASE_TS_MS,
            }],
        })
        .expect("serialize releases"),
    );

    // 18. doctor
    map.insert(
        "doctor".to_string(),
        serde_json::to_value(DoctorReportResponse {
            infrastructure_ready: true,
            agent_providers_ready: true,
            routing_policy_version: ACTIVE_ROUTING_POLICY_VERSION.to_string(),
            checks: vec![
                DoctorCheckItemDto {
                    name: "keychain-read".to_string(),
                    category: "infrastructure".to_string(),
                    status: "pass".to_string(),
                    detail: "tsf.keychain-db readable".to_string(),
                    informational_only: false,
                },
                DoctorCheckItemDto {
                    name: "agy-credentials".to_string(),
                    category: "agent_provider".to_string(),
                    status: "pass".to_string(),
                    detail: "agy Gemini Neon High credentials present".to_string(),
                    informational_only: false,
                },
                DoctorCheckItemDto {
                    name: "codex-credentials".to_string(),
                    category: "agent_provider".to_string(),
                    status: "pass".to_string(),
                    detail: "codex Astra 6.3 High credentials present".to_string(),
                    informational_only: false,
                },
                DoctorCheckItemDto {
                    name: "claude-cli-optional".to_string(),
                    category: "agent_provider".to_string(),
                    status: "skip".to_string(),
                    detail: "Claude CLI is retired from default NeonAstraHighV2 routing (optional opt-in only)".to_string(),
                    informational_only: true,
                },
            ],
            checked_at_ms: BASE_TS_MS,
        })
        .expect("serialize doctor"),
    );

    // 19. ops_status
    let mut active_slots = BTreeMap::new();
    active_slots.insert("agy".to_string(), 1);
    active_slots.insert("codex".to_string(), 0);
    active_slots.insert("linux_runners".to_string(), 1);
    active_slots.insert("macos_runners".to_string(), 0);
    map.insert(
        "ops_status".to_string(),
        serde_json::to_value(OpsStatusResponse {
            service_healthy: true,
            temporal_healthy: true,
            worker_build_id: GOLDEN_FIXTURE_BUILD_ID.to_string(),
            worker_draining: false,
            disk_free_gib: Some(240),
            disk_floor_gib: 80,
            active_capacity_slots: active_slots,
            launch_agents: vec![
                LaunchAgentStatusDto {
                    label: "com.mikeacjones.tsf.temporal".to_string(),
                    loaded: true,
                    pid: Some(1201),
                },
                LaunchAgentStatusDto {
                    label: "com.mikeacjones.tsf.ingress".to_string(),
                    loaded: true,
                    pid: Some(1202),
                },
                LaunchAgentStatusDto {
                    label: "com.mikeacjones.tsf.worker".to_string(),
                    loaded: true,
                    pid: Some(1203),
                },
            ],
            checked_at_ms: BASE_TS_MS,
        })
        .expect("serialize ops_status"),
    );

    // 20. clis
    map.insert(
        "clis".to_string(),
        serde_json::to_value(CliInventoryResponse {
            routing_policy_version: ACTIVE_ROUTING_POLICY_VERSION.to_string(),
            clis: vec![
                CliToolStatusDto {
                    harness: "agy".to_string(),
                    installed: true,
                    version: Some("1.6.0".to_string()),
                    verified_version: Some("1.6.0".to_string()),
                    version_drifted: false,
                    auth_present: true,
                    active_in_routing: true,
                    policy_role: "primary_planning_and_coding (gemini-4-neon-high)".to_string(),
                    informational_only: false,
                    quota_remaining_fraction: Some(0.88),
                    quota_resets_at_ms: Some(BASE_TS_MS + 3_600_000),
                },
                CliToolStatusDto {
                    harness: "codex".to_string(),
                    installed: true,
                    version: Some("0.178.0".to_string()),
                    verified_version: Some("0.178.0".to_string()),
                    version_drifted: false,
                    auth_present: true,
                    active_in_routing: true,
                    policy_role: "cross_family_brake_and_decision_arbiter (gpt-6.3-astra)".to_string(),
                    informational_only: false,
                    quota_remaining_fraction: Some(0.94),
                    quota_resets_at_ms: Some(BASE_TS_MS + 3_600_000),
                },
                CliToolStatusDto {
                    harness: "claude".to_string(),
                    installed: false,
                    version: None,
                    verified_version: None,
                    version_drifted: false,
                    auth_present: false,
                    active_in_routing: false,
                    policy_role: "optional_opt_in_retired_from_default_routing".to_string(),
                    informational_only: true,
                    quota_remaining_fraction: None,
                    quota_resets_at_ms: None,
                },
            ],
            checked_at_ms: BASE_TS_MS,
        })
        .expect("serialize clis"),
    );

    // 21. skills
    map.insert(
        "skills".to_string(),
        serde_json::to_value(SkillsResponse {
            pack_version: "1.0.0".to_string(),
            cold_review_embedded_only: true,
            skills: vec![
                SkillEntryDto {
                    id: "code-review".to_string(),
                    category: "engineering".to_string(),
                    tier: "runner_core".to_string(),
                    provenance: "vendored-upstream".to_string(),
                    source_layer: "embedded".to_string(),
                    protected: false,
                    allowed_in_cold_review: true,
                    invocation: "model_and_user".to_string(),
                    sha256: sha256_hex(b"embedded:code-review:1.0.0"),
                    description: "Dual-axis standards and spec cold code review".to_string(),
                },
                SkillEntryDto {
                    id: "pr".to_string(),
                    category: "engineering".to_string(),
                    tier: "runner_core".to_string(),
                    provenance: "tsf-native".to_string(),
                    source_layer: "embedded".to_string(),
                    protected: true,
                    allowed_in_cold_review: false,
                    invocation: "model_and_user".to_string(),
                    sha256: sha256_hex(b"embedded:pr:1.0.0"),
                    description: "Protected TSF PR proposal contract aligned to CodeChange".to_string(),
                },
            ],
            rejected_overrides: Vec::new(),
        })
        .expect("serialize skills"),
    );

    // 22. sessions
    let session = SessionSummaryDto {
        session_id: "ses_01jcontract000000000001".to_string(),
        profile: SessionProfile::ProjectAssist,
        state: SessionState::WaitingApproval,
        project_id: Some("temporal-sdk-zig".to_string()),
        repo: Some("mikeacjones/temporal-sdk-zig".to_string()),
        workitem_id: None,
        pinned_sha: Some("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string()),
        harness: Some("agy".to_string()),
        adapter_mode: "stream_json".to_string(),
        execution_mode: SessionExecutionMode::DisposableRunner,
        title: "Diagnose perf guard regression".to_string(),
        writer_device_id: Some("dev_local_01".to_string()),
        writer_revision: 1,
        writer_lease_exp_ms: Some(BASE_TS_MS + 60_000),
        earliest_retained_seq: 1,
        last_seq: 17,
        pending_approval_count: 1,
        created_by_device: "dev_local_01".to_string(),
        created_at_ms: BASE_TS_MS,
        updated_at_ms: BASE_TS_MS + 15_000,
        closed_at_ms: None,
    };
    map.insert(
        "sessions".to_string(),
        serde_json::to_value(SessionsListResponse {
            sessions: vec![session.clone()],
        })
        .expect("serialize sessions"),
    );

    // 23. session_events_stream (includes ALL 17 canonical SessionEventKind variants!)
    let approval_manifest = ApprovalManifest {
        approval_id: "apr_01jcontract000000000001".to_string(),
        nonce: "nce_01jcontract000000000001".to_string(),
        authorized_principal: "device:dev_local_01".to_string(),
        session_id: session.session_id.clone(),
        proposal_id: "prp_01jcontract000000000001".to_string(),
        operation: "onboarding.enroll".to_string(),
        target: "host:projects.toml:mikeacjones/temporal-sdk-zig".to_string(),
        base_sha: Some("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string()),
        diff_sha256: sha256_hex(b"+enabled = true\n"),
        payload_sha256: sha256_hex(b"{\"project_id\":\"temporal-sdk-zig\"}"),
        validation_evidence_sha256: Some(sha256_hex(b"dry-run-ok")),
        registry_revision: Some("sha256:3c9b00000000000000000000000000000000000000000000000000000000f12a".to_string()),
        policy_revision: Some(format!("v3:{ACTIVE_ROUTING_POLICY_VERSION}")),
        required_authority: RequiredAuthority::LocalUds,
        expires_at_ms: BASE_TS_MS + APPROVAL_MANIFEST_TTL_MS,
        status: ApprovalStatus::Pending,
    };

    let all_17_events: Vec<SessionEvent> = SessionEventKind::ALL
        .iter()
        .enumerate()
        .map(|(idx, kind)| {
            let seq = (idx + 1) as i64;
            let payload = match kind {
                SessionEventKind::SessionCreated => json!({
                    "profile": "project_assist",
                    "project_id": "temporal-sdk-zig",
                    "harness": "agy",
                    "execution_mode": "disposable_runner"
                }),
                SessionEventKind::SessionAttached => serde_json::to_value(SessionAttachmentDto {
                    attachment_id: "att_01".to_string(),
                    session_id: session.session_id.clone(),
                    device_id: "dev_local_01".to_string(),
                    mode: AttachmentMode::Writer,
                    writer_revision: 1,
                    lease_expires_at_ms: Some(BASE_TS_MS + 60_000),
                })
                .expect("att"),
                SessionEventKind::TurnQueued => json!({
                    "turn_id": "trn_01",
                    "prompt_redacted": "Inspect perf guard baseline",
                    "priority": "P3",
                    "waiting_reason": "capacity_slot"
                }),
                SessionEventKind::TurnStarted => json!({
                    "turn_id": "trn_01",
                    "harness": "agy",
                    "model": "gemini-4-neon-high",
                    "adapter_mode": "stream_json",
                    "resumed_from_summary": false
                }),
                SessionEventKind::AssistantDelta => json!({
                    "turn_id": "trn_01",
                    "chunk_index": 0,
                    "channel": "text",
                    "text": "Inspecting .tsf.toml..."
                }),
                SessionEventKind::AssistantCompleted => json!({
                    "turn_id": "trn_01",
                    "message_redacted": "Inspection complete.",
                    "stop_reason": "end_turn"
                }),
                SessionEventKind::ToolStarted => json!({
                    "turn_id": "trn_01",
                    "call_id": "call_01",
                    "tool_name": "get_project_config",
                    "source": "tsf_mcp",
                    "args_summary": "{\"project_id\":\"temporal-sdk-zig\"}"
                }),
                SessionEventKind::ToolCompleted => json!({
                    "turn_id": "trn_01",
                    "call_id": "call_01",
                    "tool_name": "get_project_config",
                    "status": "ok",
                    "duration_ms": 14,
                    "result_summary": "Loaded project config"
                }),
                SessionEventKind::QuestionRequested => json!({
                    "request_id": "q_01",
                    "input_kind": "choice",
                    "title": "Confirm perf guard threshold",
                    "instructions_md": "Select target regression budget."
                }),
                SessionEventKind::ProposalCreated => json!({
                    "proposal_id": "prp_01jcontract000000000001",
                    "origin": "agent_turn",
                    "proposal_kind": "config_change",
                    "target": "host:projects.toml:mikeacjones/temporal-sdk-zig",
                    "summary": "Enroll repository configuration",
                    "diff_preview": "+enabled = true",
                    "diff_sha256": approval_manifest.diff_sha256
                }),
                SessionEventKind::ApprovalRequested => {
                    serde_json::to_value(&approval_manifest).expect("manifest")
                }
                SessionEventKind::ApprovalResolved => json!({
                    "approval_id": approval_manifest.approval_id,
                    "operation_id": "op_01jcontract000000000001",
                    "decision": "approved",
                    "decided_by_device_id": "dev_local_01",
                    "status": "executed"
                }),
                SessionEventKind::UsageUpdated => json!({
                    "turn_id": "trn_01",
                    "input_tokens": 1240,
                    "output_tokens": 310,
                    "cached_tokens": 800
                }),
                SessionEventKind::TurnCompleted => json!({
                    "turn_id": "trn_01",
                    "status": "succeeded",
                    "duration_ms": 4200,
                    "final_message_redacted": "Done."
                }),
                SessionEventKind::TurnInterrupted => json!({
                    "turn_id": "trn_01",
                    "interrupted_by": "operator",
                    "usage_recovered": true
                }),
                SessionEventKind::TurnFailed => json!({
                    "turn_id": "trn_01",
                    "failure_bucket": "harness_timeout",
                    "fault_code": "HARNESS_TURN_TIMEOUT",
                    "message": "Turn exceeded deadline",
                    "resumable": true
                }),
                SessionEventKind::SessionClosed => json!({
                    "closed_by_device_id": "dev_local_01",
                    "reason": "operator_closed",
                    "expired_approval_ids": []
                }),
            };
            SessionEvent {
                schema_version: SESSION_EVENT_SCHEMA_VERSION,
                seq,
                event_id: format!("evt_01jcontract0000000000{:02}", seq),
                session_id: session.session_id.clone(),
                turn_id: Some("trn_01".to_string()),
                ts_ms: BASE_TS_MS + seq * 100,
                kind: *kind,
                payload,
            }
        })
        .collect();

    map.insert(
        "session_events_stream".to_string(),
        json!({
            "session_id": session.session_id,
            "earliest_retained_seq": 1,
            "latest_seq": 17,
            "events": all_17_events
        }),
    );

    // 24. approval_manifest
    map.insert(
        "approval_manifest".to_string(),
        serde_json::to_value(&approval_manifest).expect("serialize approval_manifest"),
    );

    // 25. onboarding_validate
    map.insert(
        "onboarding_validate".to_string(),
        serde_json::to_value(OnboardingValidateResponse {
            valid: true,
            validation_evidence_sha256: Some(sha256_hex(b"version = 1\n")),
            errors: Vec::new(),
        })
        .expect("serialize onboarding_validate"),
    );

    // 26. devices
    map.insert(
        "devices".to_string(),
        serde_json::to_value(DevicesListResponse {
            devices: vec![
                ConsoleDeviceDto {
                    device_id: "dev_local_01".to_string(),
                    display_name: "Mac Studio Local".to_string(),
                    platform: ConsoleDevicePlatform::MacosLocal,
                    authority_tier: CallerAuthority::RemotePairedDevice,
                    spki_pin_sha256: Some(pin.clone()),
                    created_at_ms: BASE_TS_MS,
                    last_seen_at_ms: Some(BASE_TS_MS + 1000),
                    revoked_at_ms: None,
                    revoked_reason: None,
                },
                ConsoleDeviceDto {
                    device_id: "dev_iphone_01".to_string(),
                    display_name: "Mike's iPhone".to_string(),
                    platform: ConsoleDevicePlatform::Ios,
                    authority_tier: CallerAuthority::RemotePairedDevice,
                    spki_pin_sha256: Some(pin),
                    created_at_ms: BASE_TS_MS + 500,
                    last_seen_at_ms: Some(BASE_TS_MS + 1500),
                    revoked_at_ms: None,
                    revoked_reason: None,
                },
            ],
        })
        .expect("serialize devices"),
    );

    // 27. error_409_conflict
    map.insert(
        "error_409_conflict".to_string(),
        serde_json::to_value(ConflictErrorResponse {
            error: "writer lease conflict or stale writer_revision".to_string(),
            code: ERROR_CODE_STALE_WRITER_REVISION.to_string(),
            current_writer_device_id: Some("dev_local_01".to_string()),
            current_writer_name: Some("Mac Studio Local".to_string()),
            writer_revision: Some(2),
            lease_expires_at_ms: Some(BASE_TS_MS + 60_000),
        })
        .expect("serialize error_409_conflict"),
    );

    // 28. error_410_resync
    map.insert(
        "error_410_resync".to_string(),
        serde_json::to_value(ResyncRequiredResponse::new(
            "ses_01jcontract000000000001",
            12,
            840,
            1024,
        ))
        .expect("serialize error_410_resync"),
    );

    // 29. error_403_cli_only
    map.insert(
        "error_403_cli_only".to_string(),
        serde_json::to_value(ForbiddenErrorResponse {
            error: "graduation into autonomous_squash is strictly CLI-only (tsf ctl project autonomy)"
                .to_string(),
            code: ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY.to_string(),
        })
        .expect("serialize error_403_cli_only"),
    );

    map
}

/// Export all 29 golden JSON fixtures plus `manifest.json` deterministically into `out_dir`.
pub fn export_golden_console_fixtures(out_dir: &Path) -> Result<ConsoleContractManifest, std::io::Error> {
    fs::create_dir_all(out_dir)?;
    let fixtures = build_golden_console_fixtures();
    let mut fixture_hashes = BTreeMap::new();

    for (name, value) in &fixtures {
        let filename = format!("{name}.json");
        let mut rendered = serde_json::to_string_pretty(value)
            .expect("golden fixture JSON serialization cannot fail");
        rendered.push('\n');
        fixture_hashes.insert(filename.clone(), sha256_hex(rendered.as_bytes()));
        fs::write(out_dir.join(&filename), rendered.as_bytes())?;
    }

    let manifest = ConsoleContractManifest {
        contract_version: CONSOLE_CONTRACT_VERSION,
        schema_sha256: compute_console_schema_sha256(),
        tsf_build_id: GOLDEN_FIXTURE_BUILD_ID.to_string(),
        routing_policy_version: ACTIVE_ROUTING_POLICY_VERSION.to_string(),
        fixtures: fixture_hashes,
    };
    let mut manifest_rendered = serde_json::to_string_pretty(&manifest)
        .expect("manifest JSON serialization cannot fail");
    manifest_rendered.push('\n');
    fs::write(out_dir.join("manifest.json"), manifest_rendered.as_bytes())?;

    Ok(manifest)
}

/// Deterministic build identifier stamped into exported Console API v2 golden fixtures.
pub const GOLDEN_FIXTURE_BUILD_ID_V2: &str = "0.1.0+console-contract-v2";

/// Build all canonical Console API v2 golden fixture JSON payloads keyed by filename (without `.json`).
///
/// Covers GitHub (`mikeacjones/shelfarr`) AND Forgejo (`forgejo-local` / `operator/demo-app`),
/// verified Execution platforms (`studio-linux-web`, `studio-linux-container-vm`,
/// `studio-macos-xcode`), durable Brake publications (PR & BaseBranch across lifecycle states),
/// and a schema-valid `CiMigrationPlan` (`Migrated` / `Blocked` / `Retained` + release cost advisory).
pub fn build_golden_console_v2_fixtures() -> BTreeMap<String, Value> {
    let schema_sha256 = compute_console_schema_v2_sha256();
    let pin = "7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730".to_string();
    let mut map = BTreeMap::new();

    let github_host_id = GitHostId::github();
    let forgejo_host_id = GitHostId::new("forgejo-local").expect("valid forgejo host id");
    let github_tracker_id = TicketTrackerId::github();
    let forgejo_tracker_id = TicketTrackerId::new("forgejo-local").expect("valid forgejo tracker id");

    let github_host_cfg = GitHostConfig {
        adapter: GitHostAdapterKind::Github,
        base_url: None,
        credential_account: None,
    };
    let forgejo_host_cfg = GitHostConfig {
        adapter: GitHostAdapterKind::Forgejo,
        base_url: Some("https://forgejo.local".to_string()),
        credential_account: Some("tsf-forgejo-factory-token".to_string()),
    };
    let github_tracker_cfg = TicketTrackerConfig {
        adapter: TicketTrackerAdapterKind::Github,
        base_url: None,
        credential_account: None,
    };
    let forgejo_tracker_cfg = TicketTrackerConfig {
        adapter: TicketTrackerAdapterKind::Forgejo,
        base_url: Some("https://forgejo.local".to_string()),
        credential_account: Some("tsf-forgejo-factory-token".to_string()),
    };

    let git_hosts = vec![
        git_host_descriptor_from_config(&forgejo_host_id, &forgejo_host_cfg),
        git_host_descriptor_from_config(&github_host_id, &github_host_cfg),
    ];
    let ticket_trackers = vec![
        ticket_tracker_descriptor_from_config(&forgejo_tracker_id, &forgejo_tracker_cfg),
        ticket_tracker_descriptor_from_config(&github_tracker_id, &github_tracker_cfg),
    ];

    let platform_linux_web = RunnerPlatformSummary {
        platform_id: PlatformId::new("studio-linux-web").expect("platform id"),
        adapter: "docker".to_string(),
        capacity_group: CapacityGroupId::new("studio-linux").expect("cap group"),
        os: "linux".to_string(),
        arch: "arm64".to_string(),
        isolation: RunnerIsolationProfile::ContainerEgressGuarded,
        capabilities: BTreeSet::from([
            RunnerCapability::new("arm64").unwrap(),
            RunnerCapability::new("linux").unwrap(),
            RunnerCapability::new("node22").unwrap(),
            RunnerCapability::new("playwright-chromium").unwrap(),
            RunnerCapability::new("python3").unwrap(),
            RunnerCapability::new("rust").unwrap(),
            RunnerCapability::new("zig").unwrap(),
        ]),
        platform_revision: "docker:studio-linux-web:v2".to_string(),
        image_revision:
            "tsf-linux-web-runner@sha256:1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
        verified: true,
        diagnostics: Vec::new(),
    };
    let platform_linux_container_vm = RunnerPlatformSummary {
        platform_id: PlatformId::new("studio-linux-container-vm").expect("platform id"),
        adapter: "tart_linux".to_string(),
        capacity_group: CapacityGroupId::new("studio-linux-vm").expect("cap group"),
        os: "linux".to_string(),
        arch: "arm64".to_string(),
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        capabilities: BTreeSet::from([
            RunnerCapability::new("arm64").unwrap(),
            RunnerCapability::new("container-verify").unwrap(),
            RunnerCapability::new("docker-build").unwrap(),
            RunnerCapability::new("docker-run").unwrap(),
            RunnerCapability::new("linux").unwrap(),
        ]),
        platform_revision: "tart-linux:studio-linux-container-vm:v1".to_string(),
        image_revision:
            "tsf-linux-docker-arm64@sha256:2222222222222222222222222222222222222222222222222222222222222222"
                .to_string(),
        verified: true,
        diagnostics: Vec::new(),
    };
    let platform_macos_xcode = RunnerPlatformSummary {
        platform_id: PlatformId::new("studio-macos-xcode").expect("platform id"),
        adapter: "tart_macos".to_string(),
        capacity_group: CapacityGroupId::new("studio-macos").expect("cap group"),
        os: "macos".to_string(),
        arch: "arm64".to_string(),
        isolation: RunnerIsolationProfile::DisposableVmSoftnet,
        capabilities: BTreeSet::from([
            RunnerCapability::new("arm64").unwrap(),
            RunnerCapability::new("ios-simulator").unwrap(),
            RunnerCapability::new("macos").unwrap(),
            RunnerCapability::new("xcode").unwrap(),
        ]),
        platform_revision: "tart-macos:studio-macos-xcode:v1".to_string(),
        image_revision: "tsf-macos-xcode-27.2".to_string(),
        verified: true,
        diagnostics: Vec::new(),
    };
    let runner_platforms = vec![
        platform_linux_container_vm.clone(),
        platform_linux_web.clone(),
        platform_macos_xcode,
    ];

    // 1. meta_v2
    map.insert(
        "meta_v2".to_string(),
        serde_json::to_value(ConsoleMetaV2Response {
            build_id: GOLDEN_FIXTURE_BUILD_ID_V2.to_string(),
            contract_version: CONSOLE_CONTRACT_VERSION_V2,
            schema_sha256: schema_sha256.clone(),
            tls_spki_pin: Some(pin),
            routing_policy_version: ACTIVE_ROUTING_POLICY_VERSION.to_string(),
            caller_authority: CallerAuthority::RemotePairedDevice,
            capabilities: vec![
                "console_v2".to_string(),
                "platforms_v2".to_string(),
                "ci_coverage_v2".to_string(),
                "brake_publications_v2".to_string(),
                "provider_urls_v2".to_string(),
                "sessions_v1".to_string(),
                "features_v1".to_string(),
                "two_phase_approvals".to_string(),
                "per_device_auth".to_string(),
                "sse_410_resync".to_string(),
            ],
            git_hosts: git_hosts.clone(),
            ticket_trackers: ticket_trackers.clone(),
            runner_platforms: runner_platforms.clone(),
        })
        .expect("serialize meta_v2"),
    );

    // 2. platforms_v2
    map.insert(
        "platforms_v2".to_string(),
        serde_json::to_value(RunnerPlatformsV2Response {
            platforms: runner_platforms.clone(),
            git_hosts,
            ticket_trackers,
        })
        .expect("serialize platforms_v2"),
    );

    // Provider-generated RepositoryRefs for GitHub (`shelfarr`) and Forgejo (`demo-app`)
    let shelfarr_repo = RepositoryRef::new(
        github_host_id.clone(),
        "mikeacjones/shelfarr",
        provider_repository_web_url(&github_host_cfg, "mikeacjones/shelfarr"),
    )
    .expect("shelfarr repo ref");
    let forgejo_repo = RepositoryRef::new(
        forgejo_host_id.clone(),
        "operator/demo-app",
        provider_repository_web_url(&forgejo_host_cfg, "operator/demo-app"),
    )
    .expect("forgejo repo ref");

    // Representative BrakePublicationStatus entries (PR + BaseBranch + LedgerOnly, GitHub + Forgejo)
    let shelfarr_pr_brake = BrakePublicationStatus {
        policy: BrakePublicationPolicy::PullRequest,
        target: VerificationTarget::PullRequestHead,
        repository: shelfarr_repo.clone(),
        published_sha: "4b227777d4dd1fc61c6f884f48641d02b4d121d3".to_string(),
        context_name: "tsf/check".to_string(),
        state: BrakePublicationState::Published,
        conclusion: Some(CheckRunConclusion::Success),
        receipt: Some(PublicationReceipt {
            external_id: deterministic_brake_external_id(
                "shelfarr",
                "workitem/mikeacjones/shelfarr/pr/42",
                "01JCONTRACTV20000000000001",
            ),
            external_check_id: Some("9042001".to_string()),
            published_sha: "4b227777d4dd1fc61c6f884f48641d02b4d121d3".to_string(),
            context_name: "tsf/check".to_string(),
            published_at_ms: BASE_TS_MS,
        }),
        attempt_count: 1,
        last_error: None,
    };
    let shelfarr_base_brake = BrakePublicationStatus {
        policy: BrakePublicationPolicy::BaseBranch,
        target: VerificationTarget::BaseBranch,
        repository: shelfarr_repo.clone(),
        published_sha: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string(),
        context_name: "tsf/check".to_string(),
        state: BrakePublicationState::Published,
        conclusion: Some(CheckRunConclusion::Success),
        receipt: Some(PublicationReceipt {
            external_id: deterministic_brake_external_id(
                "shelfarr",
                "workitem/mikeacjones/shelfarr/base/main",
                "01JCONTRACTV20000000000002",
            ),
            external_check_id: Some("9042002".to_string()),
            published_sha: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string(),
            context_name: "tsf/check".to_string(),
            published_at_ms: BASE_TS_MS + 12_000,
        }),
        attempt_count: 1,
        last_error: None,
    };
    let shelfarr_retrying_brake = BrakePublicationStatus {
        policy: BrakePublicationPolicy::BaseBranch,
        target: VerificationTarget::BaseBranch,
        repository: shelfarr_repo.clone(),
        published_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
        context_name: "tsf/check".to_string(),
        state: BrakePublicationState::Retrying,
        conclusion: Some(CheckRunConclusion::Failure),
        receipt: None,
        attempt_count: 2,
        last_error: Some("transient 503 from Git host API".to_string()),
    };
    let shelfarr_ledger_only_brake = BrakePublicationStatus {
        policy: BrakePublicationPolicy::LedgerOnly,
        target: VerificationTarget::BaseBranch,
        repository: shelfarr_repo.clone(),
        published_sha: String::new(),
        context_name: String::new(),
        state: BrakePublicationState::NotRequired,
        conclusion: Some(CheckRunConclusion::Success),
        receipt: None,
        attempt_count: 0,
        last_error: None,
    };
    let forgejo_pr_brake = BrakePublicationStatus {
        policy: BrakePublicationPolicy::PullRequest,
        target: VerificationTarget::PullRequestHead,
        repository: forgejo_repo.clone(),
        published_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        context_name: "tsf/check".to_string(),
        state: BrakePublicationState::Published,
        conclusion: Some(CheckRunConclusion::Success),
        receipt: Some(PublicationReceipt {
            external_id: deterministic_brake_external_id(
                "demo-app",
                "workitem/v2/pr/forgejo-local/operator%2Fdemo-app/7",
                "01JCONTRACTV20000000000003",
            ),
            external_check_id: Some("status-701".to_string()),
            published_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            context_name: "tsf/check".to_string(),
            published_at_ms: BASE_TS_MS + 20_000,
        }),
        attempt_count: 1,
        last_error: None,
    };

    // Deterministic, schema-valid shelfarr CiMigrationPlan (Migrated / Blocked / Retained + Advisory)
    let pr_trigger = TriggerSelector::PullRequest {
        branches: BTreeSet::from(["main".to_string()]),
        branches_ignore: BTreeSet::new(),
        paths: BTreeSet::new(),
        paths_ignore: BTreeSet::new(),
        types: BTreeSet::new(),
        activity_scope: PullRequestActivityScope::HeadUpdatesOnly,
    };
    let push_main_trigger = TriggerSelector::Push {
        branches: BTreeSet::from(["main".to_string()]),
        branches_ignore: BTreeSet::new(),
        tags: BTreeSet::new(),
        tags_ignore: BTreeSet::new(),
        paths: BTreeSet::new(),
        paths_ignore: BTreeSet::new(),
    };
    let ci_yml_sha = sha256_hex(b"shelfarr:.github/workflows/ci.yml:v1");
    let release_yml_sha = sha256_hex(b"shelfarr:.github/workflows/release.yml:v1");

    let inventory = vec![
        WorkflowInventoryEntry {
            path: ".github/workflows/ci.yml".to_string(),
            blob_sha256: ci_yml_sha.clone(),
            workflow_name: Some("CI".to_string()),
            upstream_workflow_dependencies: Vec::new(),
            triggers: vec![pr_trigger.clone(), push_main_trigger.clone()],
            jobs: vec![
                "container".to_string(),
                "playwright-e2e".to_string(),
                "rust-and-openapi".to_string(),
            ],
            needs_edges: BTreeMap::new(),
            runs_on_arch: BTreeMap::from([
                ("container".to_string(), "x86_64".to_string()),
                ("playwright-e2e".to_string(), "x86_64".to_string()),
                ("rust-and-openapi".to_string(), "x86_64".to_string()),
            ]),
            checkout_target: BTreeMap::from([
                ("container".to_string(), VerificationTarget::PullRequestHead),
                (
                    "playwright-e2e".to_string(),
                    VerificationTarget::PullRequestHead,
                ),
                (
                    "rust-and-openapi".to_string(),
                    VerificationTarget::PullRequestHead,
                ),
            ]),
            artifact_steps: BTreeMap::from([(
                "playwright-e2e".to_string(),
                vec!["web/playwright-report/**".to_string()],
            )]),
            permissions: BTreeSet::from(["contents:read".to_string()]),
            secrets_referenced: BTreeSet::new(),
            is_release_workflow: false,
            opaque_jobs: BTreeSet::new(),
        },
        WorkflowInventoryEntry {
            path: ".github/workflows/release.yml".to_string(),
            blob_sha256: release_yml_sha,
            workflow_name: Some("Release".to_string()),
            upstream_workflow_dependencies: Vec::new(),
            triggers: vec![
                TriggerSelector::Push {
                    branches: BTreeSet::from(["main".to_string()]),
                    branches_ignore: BTreeSet::new(),
                    tags: BTreeSet::from(["v*".to_string()]),
                    tags_ignore: BTreeSet::new(),
                    paths: BTreeSet::new(),
                    paths_ignore: BTreeSet::new(),
                },
                TriggerSelector::WorkflowDispatch,
            ],
            jobs: vec!["docker-release".to_string()],
            needs_edges: BTreeMap::new(),
            runs_on_arch: BTreeMap::from([("docker-release".to_string(), "x86_64".to_string())]),
            checkout_target: BTreeMap::from([(
                "docker-release".to_string(),
                VerificationTarget::BaseBranch,
            )]),
            artifact_steps: BTreeMap::new(),
            permissions: BTreeSet::from(["packages:write".to_string()]),
            secrets_referenced: BTreeSet::from(["GITHUB_TOKEN".to_string()]),
            is_release_workflow: true,
            opaque_jobs: BTreeSet::new(),
        },
    ];

    let coverage_entries = vec![
        CiCoverageEntry {
            workflow_path: ".github/workflows/ci.yml".to_string(),
            job_id: "container".to_string(),
            disposition: CiDisposition::Blocked,
            target_check_group: Some("container-verify".to_string()),
            target_platform_id: None,
            target_image_revision: None,
            architecture_parity: ArchitectureParity {
                source_arch: "x86_64".to_string(),
                target_arch: "arm64".to_string(),
                execution_mode: ArchitectureExecutionMode::Native,
                operator_acknowledged: false,
            },
            verification_target: VerificationTarget::PullRequestHead,
            verification_target_operator_acknowledged: true,
            covered_triggers: BTreeSet::new(),
            trigger_parity_notes: vec!["Retained until container-verify dry-run passes on studio-linux-container-vm".to_string()],
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: Some(
                "Awaiting verified disposable Tart Linux VM dry-run receipt for docker-build + container-verify".to_string(),
            ),
        },
        CiCoverageEntry {
            workflow_path: ".github/workflows/ci.yml".to_string(),
            job_id: "playwright-e2e".to_string(),
            disposition: CiDisposition::Migrated,
            target_check_group: Some("playwright-e2e".to_string()),
            target_platform_id: Some(platform_linux_web.platform_id.clone()),
            target_image_revision: Some(platform_linux_web.image_revision.clone()),
            architecture_parity: ArchitectureParity {
                source_arch: "x86_64".to_string(),
                target_arch: "arm64".to_string(),
                execution_mode: ArchitectureExecutionMode::Native,
                operator_acknowledged: true,
            },
            verification_target: VerificationTarget::PullRequestHead,
            verification_target_operator_acknowledged: true,
            covered_triggers: BTreeSet::from([pr_trigger.clone(), push_main_trigger.clone()]),
            trigger_parity_notes: vec!["PR and post-merge main Brakes verified".to_string()],
            covered_artifacts: BTreeSet::from(["web/playwright-report/**".to_string()]),
            artifact_parity_notes: vec!["Failure traces staged via artifacts_on_failure".to_string()],
            blocking_reason: None,
        },
        CiCoverageEntry {
            workflow_path: ".github/workflows/ci.yml".to_string(),
            job_id: "rust-and-openapi".to_string(),
            disposition: CiDisposition::Migrated,
            target_check_group: Some("rust-and-web".to_string()),
            target_platform_id: Some(platform_linux_web.platform_id.clone()),
            target_image_revision: Some(platform_linux_web.image_revision.clone()),
            architecture_parity: ArchitectureParity {
                source_arch: "x86_64".to_string(),
                target_arch: "arm64".to_string(),
                execution_mode: ArchitectureExecutionMode::Native,
                operator_acknowledged: true,
            },
            verification_target: VerificationTarget::PullRequestHead,
            verification_target_operator_acknowledged: true,
            covered_triggers: BTreeSet::from([pr_trigger, push_main_trigger]),
            trigger_parity_notes: vec!["PR and post-merge main Brakes verified".to_string()],
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: None,
        },
        CiCoverageEntry {
            workflow_path: ".github/workflows/release.yml".to_string(),
            job_id: "docker-release".to_string(),
            disposition: CiDisposition::Retained,
            target_check_group: None,
            target_platform_id: None,
            target_image_revision: None,
            architecture_parity: ArchitectureParity {
                source_arch: "x86_64".to_string(),
                target_arch: "x86_64".to_string(),
                execution_mode: ArchitectureExecutionMode::Native,
                operator_acknowledged: true,
            },
            verification_target: VerificationTarget::BaseBranch,
            verification_target_operator_acknowledged: true,
            covered_triggers: BTreeSet::new(),
            trigger_parity_notes: vec!["Release workflow explicitly retained externally".to_string()],
            covered_artifacts: BTreeSet::new(),
            artifact_parity_notes: Vec::new(),
            blocking_reason: None,
        },
    ];

    let advisories = vec![ReleaseCostAdvisory {
        workflow_path: ".github/workflows/release.yml".to_string(),
        trigger_summary: "push:main, v* tags, workflow_dispatch".to_string(),
        build_targets: vec!["linux/amd64".to_string(), "linux/arm64".to_string()],
        estimated_minutes_per_run: 86,
        is_observed_cost: true,
        downstream_references: vec!["nas-management".to_string()],
        recommendation:
            "Advisory only: consider restricting multi-arch GHCR publish to v* tags and workflow_dispatch via a separate operator PR."
                .to_string(),
    }];

    let coverage_matrix_sha256 = compute_plan_coverage_matrix_sha256(&inventory, &coverage_entries)
        .expect("compute shelfarr coverage_matrix_sha256");

    let shelfarr_plan = CiMigrationPlan {
        inventory,
        coverage_entries: coverage_entries.clone(),
        proposed_edits: vec![
            CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".to_string(),
                expected_blob_sha256: ci_yml_sha.clone(),
                job_id: "rust-and-openapi".to_string(),
                workflow_dispatch_disposition: None,
            },
            CiWorkflowEdit::RetireJob {
                path: ".github/workflows/ci.yml".to_string(),
                expected_blob_sha256: ci_yml_sha,
                job_id: "playwright-e2e".to_string(),
                workflow_dispatch_disposition: None,
            },
        ],
        advisories: advisories.clone(),
        coverage_matrix_sha256,
    };

    // 3. projects_v2 (GitHub `shelfarr` + Forgejo `demo-app`)
    map.insert(
        "projects_v2".to_string(),
        serde_json::to_value(ProjectsV2Response {
            projects: vec![
                ProjectV2Summary {
                    project_id: "shelfarr".to_string(),
                    enabled: true,
                    autonomy_mode: AutonomyMode::HumanMerge,
                    publish_base_checks: true,
                    primary_repository: shelfarr_repo.clone(),
                    repositories: vec![shelfarr_repo.clone()],
                    ticket_tracker_id: github_tracker_id.clone(),
                    ci_coverage_summary: Some(CiCoverageCountsV2::from_plan(&shelfarr_plan)),
                    latest_brake_publications: vec![
                        shelfarr_base_brake.clone(),
                        shelfarr_pr_brake.clone(),
                    ],
                },
                ProjectV2Summary {
                    project_id: "demo-app".to_string(),
                    enabled: true,
                    autonomy_mode: AutonomyMode::HumanMerge,
                    publish_base_checks: false,
                    primary_repository: forgejo_repo.clone(),
                    repositories: vec![forgejo_repo.clone()],
                    ticket_tracker_id: forgejo_tracker_id.clone(),
                    ci_coverage_summary: None,
                    latest_brake_publications: vec![forgejo_pr_brake.clone()],
                },
            ],
        })
        .expect("serialize projects_v2"),
    );

    // 4. project_ci_coverage_v2
    map.insert(
        "project_ci_coverage_v2".to_string(),
        serde_json::to_value(ProjectCiCoverageV2Response {
            project_id: "shelfarr".to_string(),
            repository: shelfarr_repo.clone(),
            publish_base_checks: true,
            latest_plan: Some(shelfarr_plan.clone()),
            coverage: coverage_entries.clone(),
            advisories: advisories.clone(),
            brake_publications: vec![shelfarr_base_brake.clone(), shelfarr_pr_brake.clone()],
        })
        .expect("serialize project_ci_coverage_v2"),
    );

    // 5. onboarding_ci_migration_preview_v2 (pre-enrollment Local-Mac-UDS wizard preview)
    let golden_receipt_v2 = OnboardingDryRunCheckReceiptV2 {
        repository: shelfarr_repo.clone(),
        attempt_generation: 1,
        base_sha: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string(),
        tsf_toml_sha256: sha256_hex(b"shelfarr:.tsf.toml:v2"),
        extra_files_sha256: tsf_adapters::onboarding_receipt::empty_onboarding_extra_files_sha256(),
        dry_run_checks_sha256: sha256_hex(b"shelfarr:dry-run-checks:v2"),
        verified_at_ms: BASE_TS_MS,
        preflight_passed: true,
        checks_passed: true,
        passed_checks: vec![
            "e2e".to_string(),
            "openapi-drift".to_string(),
            "py-unit".to_string(),
            "rust-checks".to_string(),
            "web-build".to_string(),
            "web-unit".to_string(),
        ],
        platform_revisions: BTreeMap::from([(
            platform_linux_web.platform_id.clone(),
            platform_linux_web.platform_revision.clone(),
        )]),
        image_revisions: BTreeMap::from([(
            platform_linux_web.platform_id.clone(),
            platform_linux_web.image_revision.clone(),
        )]),
        group_executions: BTreeMap::from([
            (
                "playwright-e2e".to_string(),
                DryRunGroupExecutionEvidence {
                    group_name: "playwright-e2e".to_string(),
                    platform_id: platform_linux_web.platform_id.clone(),
                    platform_revision: platform_linux_web.platform_revision.clone(),
                    image_revision: platform_linux_web.image_revision.clone(),
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            ),
            (
                "rust-and-web".to_string(),
                DryRunGroupExecutionEvidence {
                    group_name: "rust-and-web".to_string(),
                    platform_id: platform_linux_web.platform_id.clone(),
                    platform_revision: platform_linux_web.platform_revision.clone(),
                    image_revision: platform_linux_web.image_revision.clone(),
                    runner_isolation: RunnerIsolationProfile::ContainerEgressGuarded,
                    legacy_pool: None,
                },
            ),
        ]),
        coverage_matrix_sha256: shelfarr_plan.coverage_matrix_sha256.clone(),
    };
    map.insert(
        "onboarding_ci_migration_preview_v2".to_string(),
        serde_json::to_value(OnboardingCiMigrationPreviewV2Response {
            repository: shelfarr_repo.clone(),
            plan: shelfarr_plan,
            coverage: coverage_entries,
            advisories,
            verified_receipt_v2: Some(golden_receipt_v2),
            platforms: runner_platforms,
        })
        .expect("serialize onboarding_ci_migration_preview_v2"),
    );

    // 6. brake_publications_v2
    map.insert(
        "brake_publications_v2".to_string(),
        serde_json::to_value(BrakePublicationsV2Response {
            project_id: "shelfarr".to_string(),
            publications: vec![
                shelfarr_base_brake,
                shelfarr_pr_brake.clone(),
                shelfarr_retrying_brake,
                shelfarr_ledger_only_brake,
            ],
        })
        .expect("serialize brake_publications_v2"),
    );

    // 8. workitems_v2 (standalone ticket + PR workitems with provider-generated URLs)
    map.insert(
        "workitems_v2".to_string(),
        serde_json::to_value(tsf_policy::console_contracts_v2::WorkItemsV2Response {
            project_id: "shelfarr".to_string(),
            workitems: vec![
                tsf_policy::console_contracts_v2::WorkItemV2Summary {
                    workitem_id: "workitem/mikeacjones/shelfarr/issue/17".to_string(),
                    project_id: "shelfarr".to_string(),
                    repository: shelfarr_repo.clone(),
                    ticket: Some(TicketRef {
                        tracker: github_tracker_id.clone(),
                        ticket_id: "17".to_string(),
                        display_key: "#17".to_string(),
                        web_url: provider_ticket_web_url(
                            &github_tracker_cfg,
                            "mikeacjones/shelfarr",
                            "17",
                        ),
                    }),
                    pull_request: None,
                    status: "running".to_string(),
                    latest_run_ulid: Some("01JQ0000000000000000000017".to_string()),
                    head_sha: Some("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string()),
                },
                tsf_policy::console_contracts_v2::WorkItemV2Summary {
                    workitem_id: "workitem/mikeacjones/shelfarr/pr/42".to_string(),
                    project_id: "shelfarr".to_string(),
                    repository: shelfarr_repo.clone(),
                    ticket: None,
                    pull_request: Some(PullRequestRef {
                        repository: shelfarr_repo.clone(),
                        pull_request_id: "42".to_string(),
                        display_key: "#42".to_string(),
                        web_url: provider_pull_request_web_url(
                            &github_host_cfg,
                            "mikeacjones/shelfarr",
                            "42",
                        ),
                    }),
                    status: "succeeded".to_string(),
                    latest_run_ulid: Some("01JQ0000000000000000000042".to_string()),
                    head_sha: Some("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string()),
                },
            ],
        })
        .expect("serialize workitems_v2"),
    );

    // 7. pr_refs_github_v2
    map.insert(
        "pr_refs_github_v2".to_string(),
        serde_json::to_value(PrV2ReferenceBundle {
            project_id: "shelfarr".to_string(),
            repository: shelfarr_repo.clone(),
            pull_request: PullRequestRef {
                repository: shelfarr_repo,
                pull_request_id: "42".to_string(),
                display_key: "#42".to_string(),
                web_url: provider_pull_request_web_url(
                    &github_host_cfg,
                    "mikeacjones/shelfarr",
                    "42",
                ),
            },
            linked_tickets: vec![TicketRef {
                tracker: github_tracker_id,
                ticket_id: "17".to_string(),
                display_key: "#17".to_string(),
                web_url: provider_ticket_web_url(&github_tracker_cfg, "mikeacjones/shelfarr", "17"),
            }],
            brake_publications: vec![shelfarr_pr_brake],
        })
        .expect("serialize pr_refs_github_v2"),
    );

    // 7. pr_refs_forgejo_v2
    map.insert(
        "pr_refs_forgejo_v2".to_string(),
        serde_json::to_value(PrV2ReferenceBundle {
            project_id: "demo-app".to_string(),
            repository: forgejo_repo.clone(),
            pull_request: PullRequestRef {
                repository: forgejo_repo,
                pull_request_id: "7".to_string(),
                display_key: "#7".to_string(),
                web_url: provider_pull_request_web_url(
                    &forgejo_host_cfg,
                    "operator/demo-app",
                    "7",
                ),
            },
            linked_tickets: vec![TicketRef {
                tracker: forgejo_tracker_id,
                ticket_id: "3".to_string(),
                display_key: "#3".to_string(),
                web_url: provider_ticket_web_url(&forgejo_tracker_cfg, "operator/demo-app", "3"),
            }],
            brake_publications: vec![forgejo_pr_brake],
        })
        .expect("serialize pr_refs_forgejo_v2"),
    );

    // 9. onboarding_ci_migration_pr_v2 (Phase 4G local-only CI retirement approval + outcome DTO)
    let ci_retire_diff = "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -18,4 +18,0 @@\n-  rust-and-openapi:\n-    name: Rust Tests & OpenAPI Drift\n";
    let ci_retire_diff_sha = sha256_hex(ci_retire_diff.as_bytes());
    let ci_retire_payload_sha = sha256_hex(b"{\"repo\":\"mikeacjones/shelfarr\",\"default_branch\":\"main\"}");
    let ci_retire_ev_sha = sha256_hex(b"ci-migration-pr-evidence:shelfarr:v2");
    let ci_retire_policy_rev = format!("sha256:{}", sha256_hex(b"ci-migration-pr-policy:shelfarr"));
    let ci_retire_proposal = SessionProposalDto {
        proposal_id: "prp_01jcontractv2cimig000001".to_string(),
        session_id: Some("ses_01jcontractv2cimig000001".to_string()),
        session_id_audit: "ses_01jcontractv2cimig000001".to_string(),
        turn_id: None,
        origin: ProposalOrigin::DeterministicWizard,
        proposal_kind: ProposalKind::ConfigChange,
        operation: "onboarding.open_ci_migration_pr".to_string(),
        target: "ci-migration:mikeacjones/shelfarr@main".to_string(),
        base_sha: Some("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string()),
        diff_text: Some(ci_retire_diff.to_string()),
        diff_sha256: ci_retire_diff_sha.clone(),
        payload_sha256: ci_retire_payload_sha.clone(),
        validation_evidence_sha256: Some(ci_retire_ev_sha.clone()),
        registry_revision: None,
        policy_revision: Some(ci_retire_policy_rev.clone()),
        summary: "Open operator-attributed CI retirement PR for 'mikeacjones/shelfarr'".to_string(),
        created_at_ms: BASE_TS_MS,
    };
    let ci_retire_approval = ApprovalManifest {
        approval_id: "apr_01jcontractv2cimig000001".to_string(),
        nonce: "nce_01jcontractv2cimig000001".to_string(),
        authorized_principal: "device:dev_local_uds".to_string(),
        session_id: "ses_01jcontractv2cimig000001".to_string(),
        proposal_id: ci_retire_proposal.proposal_id.clone(),
        operation: "onboarding.open_ci_migration_pr".to_string(),
        target: "ci-migration:mikeacjones/shelfarr@main".to_string(),
        base_sha: Some("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string()),
        diff_sha256: ci_retire_diff_sha.clone(),
        payload_sha256: ci_retire_payload_sha,
        validation_evidence_sha256: Some(ci_retire_ev_sha.clone()),
        registry_revision: None,
        policy_revision: Some(ci_retire_policy_rev.clone()),
        required_authority: RequiredAuthority::LocalUds,
        expires_at_ms: BASE_TS_MS + APPROVAL_MANIFEST_TTL_MS,
        status: ApprovalStatus::Executed,
    };
    let ci_retire_outcome = OnboardingCiMigrationPrOutcomeV2 {
        operation_id: "op_01jcontractv2cimig000001".to_string(),
        repo: "mikeacjones/shelfarr".to_string(),
        default_branch: "main".to_string(),
        base_sha: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string(),
        workflow_scope_verified: true,
        pr_number: Some(43),
        pr_url: Some("https://github.com/mikeacjones/shelfarr/pull/43".to_string()),
        branch_name: Some("tsf/ci-migration-op_01jcontractv2cimig".to_string()),
        head_sha: Some("5c338888e5ee2fd72d7f995f59752e13c5e232e4".to_string()),
        fallback_patch_path: None,
        fallback_patch_sha256: None,
        fallback_reason: None,
        retired_jobs: vec![
            ".github/workflows/ci.yml:rust-and-openapi".to_string(),
            ".github/workflows/ci.yml:playwright-e2e".to_string(),
        ],
        remaining_required_checks: vec!["tsf/check".to_string()],
    };
    map.insert(
        "onboarding_ci_migration_pr_v2".to_string(),
        serde_json::to_value(OnboardingCiMigrationPrResponseV2 {
            session_id: "ses_01jcontractv2cimig000001".to_string(),
            writer_revision: 1,
            proposal: ci_retire_proposal,
            approval: ci_retire_approval,
            diff_sha256: ci_retire_diff_sha,
            validation_evidence_sha256: ci_retire_ev_sha,
            policy_revision: ci_retire_policy_rev,
            repo: "mikeacjones/shelfarr".to_string(),
            default_branch: "main".to_string(),
            base_sha: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".to_string(),
            workflow_scope_verified: true,
            retired_jobs: vec![
                ".github/workflows/ci.yml:rust-and-openapi".to_string(),
                ".github/workflows/ci.yml:playwright-e2e".to_string(),
            ],
            remaining_required_checks: vec!["tsf/check".to_string()],
            fallback_patch_path: None,
            fallback_patch_sha256: None,
            fallback_reason: None,
            outcome: Some(ci_retire_outcome),
        })
        .expect("serialize onboarding_ci_migration_pr_v2"),
    );

    map
}

/// Export all Console API v2 golden JSON fixtures plus `manifest.json` deterministically into `out_dir`.
pub fn export_golden_console_v2_fixtures(
    out_dir: &Path,
) -> Result<ConsoleContractManifestV2, std::io::Error> {
    fs::create_dir_all(out_dir)?;
    let fixtures = build_golden_console_v2_fixtures();
    let mut fixture_hashes = BTreeMap::new();

    for (name, value) in &fixtures {
        let filename = format!("{name}.json");
        let mut rendered = serde_json::to_string_pretty(value)
            .expect("golden v2 fixture JSON serialization cannot fail");
        rendered.push('\n');
        fixture_hashes.insert(filename.clone(), sha256_hex(rendered.as_bytes()));
        fs::write(out_dir.join(&filename), rendered.as_bytes())?;
    }

    let manifest = ConsoleContractManifestV2 {
        contract_version: CONSOLE_CONTRACT_VERSION_V2,
        schema_sha256: compute_console_schema_v2_sha256(),
        session_event_schema_version: SESSION_EVENT_SCHEMA_VERSION,
        fixtures: fixture_hashes,
    };
    let mut manifest_rendered = serde_json::to_string_pretty(&manifest)
        .expect("v2 manifest JSON serialization cannot fail");
    manifest_rendered.push('\n');
    fs::write(out_dir.join("manifest.json"), manifest_rendered.as_bytes())?;

    Ok(manifest)
}
