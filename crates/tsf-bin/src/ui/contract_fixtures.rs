//! Deterministic golden JSON contract fixture generator for Rust <-> Swift 6 (`TSFConsoleCore`)
//! lockstep CI testing (`tsf ctl contract export-fixtures --out testdata/console-contracts/v1`,
//! Spec §7.3).

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::{Value, json};
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::ledger::{CiHealthRow, DiscoveryRow};
use tsf_adapters::ledger_ui::{
    UiAttentionItem, UiConsoleSnapshot, UiEventBlock, UiProjectBlackboardView, UiQuotaGauge,
    UiWorkItemSnapshot,
};
use tsf_policy::config::AutonomyMode;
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
    OnboardingValidateResponse, OpsStatusResponse, ReleaseCandidateDto, ReleasesResponse,
    RequiredAuthority, ResyncRequiredResponse, SESSION_EVENT_SCHEMA_VERSION, SessionAttachmentDto,
    SessionEvent, SessionEventKind, SessionExecutionMode, SessionProfile, SessionState,
    SessionSummaryDto, SessionsListResponse, SkillEntryDto, SkillsResponse, WatchAssessmentDto,
    WatchCursorDto, WatchesResponse,
};
use tsf_policy::evidence::CiHealthStepSummary;
use tsf_policy::ui::{
    UiBlockSchema, UiChannelNode, UiCompactedChannelTree, UiProjectTreeGroup,
    canonical_ui_channel_path,
};

use crate::ui::console_routes::compute_console_schema_sha256;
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
        })
        .expect("serialize feature_detail"),
    );

    // 8-9. projects, project_detail
    let project_entry = json!({
        "project_id": "temporal-sdk-zig",
        "enabled": true,
        "autonomy_mode": "human_merge",
        "schedules_enabled": true,
        "max_timeout_minutes": 30,
        "max_concurrent_workitems": 2,
        "repos": [
            { "owner": "mikeacjones", "name": "temporal-sdk-zig", "role": "primary" }
        ],
        "readiness": {
            "rung1_ready": true,
            "rung2_ready": true,
            "rung3_eligible": false
        }
    });
    map.insert("projects".to_string(), json!({ "projects": [project_entry.clone()] }));
    map.insert(
        "project_detail".to_string(),
        json!({
            "project": project_entry,
            "mirror_head_sha": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
            "feature_planning": ConsoleFeaturePlanningLimits::default()
        }),
    );

    // 10-13. runs, run_detail, run_log, run_transcript
    let run_summary = json!({
        "run_ulid": "01JEXAMPLE0000000000000001",
        "workitem_id": "workitem/temporal-sdk-zig/issue-101",
        "project_id": "temporal-sdk-zig",
        "repo": "mikeacjones/temporal-sdk-zig",
        "task": "implement",
        "tier": "standard",
        "runner_pool": "linux-standard",
        "harness": "agy",
        "model": "gemini-4-neon-high",
        "effort": "high",
        "epoch_id": 1,
        "base_sha": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
        "head_sha": "4b227777d4dd1fc61c6f884f48641d02b4d121d3",
        "duration_ms": 48210,
        "turns": 6,
        "input_tokens": 18240,
        "output_tokens": 4120,
        "started_at_ms": BASE_TS_MS,
        "finished_at_ms": BASE_TS_MS + 48_210
    });
    map.insert("runs".to_string(), json!({ "runs": [run_summary.clone()] }));
    map.insert(
        "run_detail".to_string(),
        json!({ "run": run_summary, "fts": { "summary_text": "Implemented update handler" }, "events": [] }),
    );
    map.insert(
        "run_log".to_string(),
        json!({
            "run_ulid": "01JEXAMPLE0000000000000001",
            "start_line": 1,
            "total_lines": 2,
            "lines": ["zig build test", "All 142 tests passed."]
        }),
    );
    map.insert(
        "run_transcript".to_string(),
        json!({
            "run_ulid": "01JEXAMPLE0000000000000001",
            "offset": 0,
            "total_items": 1,
            "items": [
                { "kind": "assistant_message", "text": "Implemented workflow update framing and verified tests." }
            ]
        }),
    );

    // 14. pr_detail
    map.insert(
        "pr_detail".to_string(),
        json!({
            "owner": "mikeacjones",
            "repo": "temporal-sdk-zig",
            "number": 12,
            "title": "Add durable workflow update support",
            "state": "open",
            "draft": false,
            "base_sha": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b",
            "head_sha": "4b227777d4dd1fc61c6f884f48641d02b4d121d3",
            "files": [
                { "path": "src/update.zig", "additions": 128, "deletions": 4 }
            ],
            "checks": [
                { "name": "tsf/check", "conclusion": "success" }
            ]
        }),
    );

    // 15. schedules
    map.insert(
        "schedules".to_string(),
        json!({
            "schedules": [
                {
                    "schedule_id": "tsf-sched-temporal-sdk-zig-upstream-watch",
                    "project_id": "temporal-sdk-zig",
                    "paused": false,
                    "note": "Active upstream watch"
                }
            ]
        }),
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
