use std::collections::BTreeSet;

use tsf_policy::config::{
    AutonomyMode, CheckTier, ProjectEntry, ProjectRepoEntry, ProjectsConfig, RepoConfig, RepoRole,
    RunnerPool, ScheduleConfig, ScheduleTask, ScheduledTicketPolicy,
};
use tsf_policy::contract::{ContractCheck, VerificationContract, parse_verification_contract};
use tsf_policy::id::RunId;
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, ProposedTicket, RunProposal, ScoutReportProposal, ScoutStatus,
    has_uint64_format, submit_proposal_json_schema, validate_proposal_structure,
};
use tsf_policy::readiness::{
    DesiredProjectSchedule, ExistingScoutDedupe, PROJECT_SCHEDULE_CATCHUP_WINDOW_SECS,
    PROJECT_SCHEDULE_DEFAULT_JITTER_SECS, ProjectReadinessMetrics, RETRO_FORCE_HUMAN_MERGE_MARKER,
    RetroFindingCandidate, RetroFindingSource, SCOUT_SUPPLEMENT_COOLDOWN_MS, ScoutDedupeDecision,
    SimilarityCandidateIssue, cluster_recurring_retro_findings, evaluate_project_readiness,
    evaluate_scout_dedupe, extract_retro_latent_tickets, is_retro_branch_or_pr,
    is_version_pinned_dedupe_key, parse_project_schedule_id, plan_project_schedule_reconciliation,
    plan_scout_ticket_filing, project_schedule_id, project_schedule_workflow_id_prefix,
    render_retro_latent_ticket_marker, retro_branch_name, scout_ticket_evidence_sha256,
    should_trigger_scheduled_retro, should_trigger_watermark_retro,
    validate_retro_diff_retires_into_executable_check,
};
use tsf_policy::identity::{GitHostId, PullRequestRef, RepositoryRef, VerificationTarget};
use tsf_policy::trigger::{NormalizedTrigger, TriggerDeliveryMetadata};
use tsf_policy::webhook::{WebhookRouteDecision, route_normalized_trigger};
use tsf_policy::workitem::WorkItemKind;

fn sample_contract() -> VerificationContract {
    VerificationContract {
        expected_change_kind: ChangeKind::Bugfix,
        verifications: vec![ContractCheck {
            name: "sdk-drift-test".into(),
            cmd: "zig build test --summary all".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: true,
        }],
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: vec![".tsf.toml".into()],
        behavioral_criteria: vec![
            "Supports new heartbeat payload field".into(),
            "Rejects malformed empty heartbeat token".into(),
        ],
    }
}

#[test]
fn scout_report_requires_valid_verification_contract_and_dedupe_key_without_uint64() {
    let valid_report = RunProposal::ScoutReport(ScoutReportProposal {
        status: ScoutStatus::ProposeTickets,
        reason: None,
        tickets: vec![ProposedTicket {
            dedupe_key: "sdk-core:v1.5.0".into(),
            title: "Adopt sdk-core v1.5.0 heartbeat detail framing".into(),
            body_md: "Upstream tag v1.5.0 added structured heartbeat payloads.".into(),
            labels: vec!["upstream-drift".into()],
            contract: sample_contract(),
        }],
        next_cursor_json: Some(r#"{"last_tag":"v1.5.0"}"#.into()),
    });

    assert!(
        validate_proposal_structure(AgentTaskRole::Scout, &valid_report, &BTreeSet::new()).is_ok()
    );

    // Duplicate dedupe_key or empty verification cmd must fail in-turn validation.
    let mut bad_contract = sample_contract();
    bad_contract.verifications[0].cmd = "   ".into();
    let invalid_report = RunProposal::ScoutReport(ScoutReportProposal {
        status: ScoutStatus::ProposeTickets,
        reason: None,
        tickets: vec![
            ProposedTicket {
                dedupe_key: "sdk-core:v1.5.0".into(),
                title: "First".into(),
                body_md: "Body 1".into(),
                labels: vec![],
                contract: bad_contract,
            },
            ProposedTicket {
                dedupe_key: "sdk-core:v1.5.0".into(),
                title: "Duplicate key".into(),
                body_md: "Body 2".into(),
                labels: vec![],
                contract: sample_contract(),
            },
        ],
        next_cursor_json: None,
    });

    let errs =
        validate_proposal_structure(AgentTaskRole::Scout, &invalid_report, &BTreeSet::new())
            .expect_err("invalid contract and duplicate dedupe_key must reject");
    assert!(errs.iter().any(|e| e.contains("verifications[0].cmd")));
    assert!(errs.iter().any(|e| e.contains("duplicate dedupe_key")));

    let raw_schema = submit_proposal_json_schema();
    let schema_val: serde_json::Value = serde_json::from_str(&raw_schema).unwrap();
    assert!(!has_uint64_format(&schema_val));
}

#[test]
fn evaluate_project_readiness_enforces_rung_1_2_and_3_thresholds() {
    let mut metrics = ProjectReadinessMetrics {
        project_id: "temporal-sdk-zig".into(),
        has_non_empty_checks: true,
        adversarial_stage1_enabled: false,
        adversarial_stage2_enabled: false,
        merged_delivery_prs: 9,
        post_merge_base_branch_breaks: 0,
        trailing_20_post_merge_breaks: 0,
        human_reverts: 0,
        trailing_20_human_reverts: 0,
        total_runs: 25,
        ci_refused_or_runner_fault_runs: 2, // 8.0% < 10%
        consecutive_triaged_scheduled_tickets: 0,
        accepted_triaged_scheduled_tickets: 0,
        duplicate_escapes: 0,
        trailing_ready_for_review_prs: 9,
        clean_human_merge_accepted_prs: 9,
        total_check_evaluations: 20,
        flaky_rerun_sightings: 0,
        trailing_adversarial_pass_streak: 0,
    };

    // 9 merged PRs -> Rung 0
    let r0 = evaluate_project_readiness(&metrics);
    assert_eq!(r0.max_eligible_rung, 0);
    assert!(!r0.rung1.passed);

    // 10 merged PRs -> Rung 1 passes!
    metrics.merged_delivery_prs = 10;
    let r1 = evaluate_project_readiness(&metrics);
    assert!(r1.rung1.passed);
    assert!(!r1.rung2.passed);
    assert!(!r1.rung3.passed);
    assert_eq!(r1.max_eligible_rung, 1);

    // 10.0% CIRefused/RunnerFault rate (2/20) fails Rung 1 (`< 10%` is strict).
    let mut high_fault = metrics.clone();
    high_fault.total_runs = 20;
    high_fault.ci_refused_or_runner_fault_runs = 2;
    assert!(!evaluate_project_readiness(&high_fault).rung1.passed);

    // Rung 2: >= 10 consecutive triaged scheduled/intake tickets at >= 80% precision, 0 duplicate escapes, Stage-1 active.
    metrics.adversarial_stage1_enabled = true;
    metrics.consecutive_triaged_scheduled_tickets = 10;
    metrics.accepted_triaged_scheduled_tickets = 8; // 80.0%
    metrics.duplicate_escapes = 0;
    let r2 = evaluate_project_readiness(&metrics);
    assert!(r2.rung1.passed);
    assert!(r2.rung2.passed);
    assert!(!r2.rung3.passed);
    assert_eq!(r2.max_eligible_rung, 2);

    // Any duplicate escape fails Rung 2 even at 90% precision.
    let mut dup_escape = metrics.clone();
    dup_escape.accepted_triaged_scheduled_tickets = 9;
    dup_escape.duplicate_escapes = 1;
    assert!(!evaluate_project_readiness(&dup_escape).rung2.passed);

    // Rung 3: >= 25 merged PRs, 0 trailing-20 breaks/reverts, >= 85% clean human-merge (17/20),
    // <= 5% flaky-rerun rate (2/40), Stage-1 + Stage-2 active, >= 10 trailing adversarial pass streak.
    metrics.merged_delivery_prs = 25;
    metrics.trailing_ready_for_review_prs = 20;
    metrics.clean_human_merge_accepted_prs = 17; // 85.0%
    metrics.total_check_evaluations = 40;
    metrics.flaky_rerun_sightings = 2; // 5.0%
    metrics.adversarial_stage2_enabled = true;
    metrics.trailing_adversarial_pass_streak = 10;
    let r3 = evaluate_project_readiness(&metrics);
    assert!(r3.rung1.passed);
    assert!(r3.rung2.passed);
    assert!(r3.rung3.passed);
    assert_eq!(r3.max_eligible_rung, 3);

    // 16/20 (80%) clean human-merge or 9 adversarial streak fails Rung 3.
    let mut low_clean = metrics.clone();
    low_clean.clean_human_merge_accepted_prs = 16;
    assert!(!evaluate_project_readiness(&low_clean).rung3.passed);

    let mut short_streak = metrics.clone();
    short_streak.trailing_adversarial_pass_streak = 9;
    assert!(!evaluate_project_readiness(&short_streak).rung3.passed);
}

#[test]
fn schedule_id_and_reconciliation_plan_compute_create_update_delete_and_pause_state() {
    let sid = project_schedule_id(
        "temporal-sdk-zig",
        "temporal-sdk-zig",
        "weekly-sdk-core-drift",
    );
    assert_eq!(
        sid,
        "tsf-sched/temporal-sdk-zig/temporal-sdk-zig/weekly-sdk-core-drift"
    );
    let parsed = parse_project_schedule_id(&sid).expect("must parse project schedule ID");
    assert_eq!(parsed.project_id, "temporal-sdk-zig");
    assert_eq!(parsed.repo_name, "temporal-sdk-zig");
    assert_eq!(parsed.schedule_name, "weekly-sdk-core-drift");
    assert!(parse_project_schedule_id("sched/_factory/hot-backups").is_none());

    assert_eq!(
        project_schedule_workflow_id_prefix("temporal-sdk-zig", "weekly-sdk-core-drift"),
        "sched/temporal-sdk-zig/weekly-sdk-core-drift"
    );

    let project = ProjectEntry {
        project_id: "temporal-sdk-zig".into(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: 35,
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: false, // Must pause schedules!
        max_scheduled_runs_per_day: 4,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        repos: vec![ProjectRepoEntry {
            owner: "mikeacjones".into(),
            name: "temporal-sdk-zig".into(),
            role: RepoRole::Primary,
            git_host: None,
            repository: None,
        }],
        public_sanitization: None,
        testflight: None,
        feature_planning: None,
        ci: Default::default(),
        ticket_tracker: None,
        ticket_tracker_repository: None,
        operator_acknowledged_protection_limitations: false,
        models: None,
    };

    let sched_a = ScheduleConfig {
        name: "weekly-sdk-core-drift".into(),
        cron: "0 9 * * 1".into(),
        timezone: "America/New_York".into(),
        task: ScheduleTask::Scout,
        climb: String::new(),
        prompt_file: ".tsf/scouts/sdk-core-drift.md".into(),
        pool: RunnerPool::LinuxStandard,
        ticket_policy: Some(ScheduledTicketPolicy::AutoReady), // Must clamp downward to Intake!
        allow_noop: true,
        watch: None,
    };
    let sched_b = ScheduleConfig {
        name: "monthly-retro".into(),
        cron: "0 10 1 * *".into(),
        timezone: "America/New_York".into(),
        task: ScheduleTask::Retro,
        climb: String::new(),
        prompt_file: ".tsf/scouts/retro.md".into(),
        pool: RunnerPool::LinuxHeavy,
        ticket_policy: None,
        allow_noop: true,
        watch: None,
    };

    let desired = vec![
        DesiredProjectSchedule::from_configs(&project, "mikeacjones", "temporal-sdk-zig", &sched_a),
        DesiredProjectSchedule::from_configs(&project, "mikeacjones", "temporal-sdk-zig", &sched_b),
    ];
    assert!(desired[0].paused);
    assert_eq!(
        desired[0].effective_ticket_policy,
        ScheduledTicketPolicy::Intake
    );
    assert_eq!(
        desired[0].catchup_window_secs,
        PROJECT_SCHEDULE_CATCHUP_WINDOW_SECS
    );
    assert_eq!(desired[0].jitter_secs, PROJECT_SCHEDULE_DEFAULT_JITTER_SECS);

    let mut existing = BTreeSet::new();
    existing.insert("sched/_factory/hot-backups".into());
    existing.insert("tsf-sched/temporal-sdk-zig/temporal-sdk-zig/weekly-sdk-core-drift".into());
    existing.insert("tsf-sched/temporal-sdk-zig/temporal-sdk-zig/obsolete-schedule".into());
    existing.insert("tsf-sched/other-project/other-repo/keep-untouched".into());

    let plan =
        plan_project_schedule_reconciliation(&desired, &existing, Some("temporal-sdk-zig"));
    assert_eq!(plan.to_create.len(), 1);
    assert_eq!(
        plan.to_create[0].schedule_id,
        "tsf-sched/temporal-sdk-zig/temporal-sdk-zig/monthly-retro"
    );
    assert_eq!(plan.to_update.len(), 1);
    assert_eq!(
        plan.to_update[0].schedule_id,
        "tsf-sched/temporal-sdk-zig/temporal-sdk-zig/weekly-sdk-core-drift"
    );
    assert_eq!(
        plan.to_delete,
        vec!["tsf-sched/temporal-sdk-zig/temporal-sdk-zig/obsolete-schedule".to_string()]
    );
}

#[test]
fn scout_two_layer_dedupe_and_downward_policy_clamping() {
    assert!(is_version_pinned_dedupe_key("sdk-core:v1.5.0"));
    assert!(is_version_pinned_dedupe_key("abs-api:v2.21:/api/items"));
    assert!(!is_version_pinned_dedupe_key("general-flake-audit"));

    let ticket = ProposedTicket {
        dedupe_key: "sdk-core:v1.5.0".into(),
        title: "Adopt sdk-core v1.5.0 heartbeat detail framing".into(),
        body_md: "Upstream v1.5.0 added `HeartbeatDetails` proto fields.".into(),
        labels: vec![
            "tsf:ready".into(), // Privileged label attempted by agent
            "upstream-drift".into(),
        ],
        contract: sample_contract(),
    };
    let ev_hash_1 = scout_ticket_evidence_sha256(&ticket);
    let now_ms = 1_770_000_000_000_i64;

    // 1. Fresh key -> CreateTicket
    assert_eq!(
        evaluate_scout_dedupe(&ticket.dedupe_key, None, &ev_hash_1, now_ms),
        ScoutDedupeDecision::CreateTicket
    );

    // 2. Open key with unchanged evidence -> SkipOpenUnchanged
    let open_row = ExistingScoutDedupe {
        issue_number: 41,
        issue_state: "open".into(),
        evidence_sha256: ev_hash_1.clone(),
        last_supplemented_at_ms: Some(now_ms - 1_000),
    };
    assert_eq!(
        evaluate_scout_dedupe(&ticket.dedupe_key, Some(&open_row), &ev_hash_1, now_ms),
        ScoutDedupeDecision::SkipOpenUnchanged { issue_number: 41 }
    );

    // 3. Open key with new evidence inside 7d cooldown -> SkipOpenCooldown; after 7d -> AppendSupplement
    let new_ev_hash = "different-sha256-evidence";
    assert!(matches!(
        evaluate_scout_dedupe(&ticket.dedupe_key, Some(&open_row), new_ev_hash, now_ms),
        ScoutDedupeDecision::SkipOpenCooldown {
            issue_number: 41,
            ..
        }
    ));
    let expired_cooldown_row = ExistingScoutDedupe {
        last_supplemented_at_ms: Some(now_ms - SCOUT_SUPPLEMENT_COOLDOWN_MS - 1),
        ..open_row
    };
    assert_eq!(
        evaluate_scout_dedupe(
            &ticket.dedupe_key,
            Some(&expired_cooldown_row),
            new_ev_hash,
            now_ms
        ),
        ScoutDedupeDecision::AppendSupplement { issue_number: 41 }
    );

    // 4. Version-pinned `completed` key -> SkipCompleted even with changed evidence!
    let completed_pinned = ExistingScoutDedupe {
        issue_number: 39,
        issue_state: "completed".into(),
        evidence_sha256: ev_hash_1.clone(),
        last_supplemented_at_ms: None,
    };
    assert_eq!(
        evaluate_scout_dedupe(
            "sdk-core:v1.5.0",
            Some(&completed_pinned),
            new_ev_hash,
            now_ms
        ),
        ScoutDedupeDecision::SkipCompleted { issue_number: 39 }
    );

    // 5. `not_planned` tombstone -> permanently SkipTombstoned!
    let tombstoned = ExistingScoutDedupe {
        issue_number: 38,
        issue_state: "not_planned".into(),
        evidence_sha256: ev_hash_1,
        last_supplemented_at_ms: None,
    };
    assert_eq!(
        evaluate_scout_dedupe(&ticket.dedupe_key, Some(&tombstoned), new_ev_hash, now_ms),
        ScoutDedupeDecision::SkipTombstoned { issue_number: 38 }
    );

    // 6. Downward policy clamp: Project policy Intake clamps AutoReady/tsf:ready -> tsf:intake!
    let clamped_filing = plan_scout_ticket_filing(
        &ticket,
        ScheduledTicketPolicy::Intake,
        Some(ScheduledTicketPolicy::AutoReady),
        &[],
        &BTreeSet::new(),
    );
    assert_eq!(
        clamped_filing.labels,
        vec!["tsf:intake".to_string(), "upstream-drift".to_string()]
    );
    assert!(clamped_filing.possible_duplicate_of.is_none());
    assert!(
        parse_verification_contract(&clamped_filing.rendered_body_md)
            .unwrap()
            .is_some(),
        "filed Scout ticket body must embed <!-- tsf-verification-contract -->"
    );

    // 7. Layer-2 similarity downgrade: AutoReady project + near-collision open issue #55 -> downgrades to tsf:intake (`possible-duplicate-of #55`)!
    let open_issues = vec![SimilarityCandidateIssue {
        issue_number: 55,
        title: "Support sdk-core v1.5.0 HeartbeatDetails framing in worker".into(),
        body_excerpt: "Add `HeartbeatDetails` proto field handling.".into(),
    }];
    let downgraded = plan_scout_ticket_filing(
        &ticket,
        ScheduledTicketPolicy::AutoReady,
        None,
        &open_issues,
        &BTreeSet::new(),
    );
    assert_eq!(downgraded.possible_duplicate_of, Some(55));
    assert!(downgraded.labels.contains(&"tsf:intake".to_string()));
    assert!(!downgraded.labels.contains(&"tsf:ready".to_string()));
    assert!(
        downgraded
            .rendered_body_md
            .contains("possible-duplicate-of #55")
    );
}

#[test]
fn retro_watermark_clustering_executable_check_guard_and_force_human_merge_routing() {
    // 1-in-10 trigger + single-open-tsf/retro-*-PR suppression
    assert!(!should_trigger_watermark_retro(9, 0, false));
    assert!(should_trigger_watermark_retro(10, 0, false));
    assert!(!should_trigger_watermark_retro(12, 0, true));
    assert!(should_trigger_scheduled_retro(false));
    assert!(!should_trigger_scheduled_retro(true));

    let run_id = RunId::from_parts(1_770_000_000_000, 0xABCD_1234);
    let branch = retro_branch_name("tsf/", run_id);
    assert!(branch.starts_with("tsf/retro-"));
    assert!(is_retro_branch_or_pr(Some(&branch), None));
    let prefixless_branch = retro_branch_name("", run_id);
    assert!(prefixless_branch.starts_with("retro-"));
    assert!(!prefixless_branch.starts_with("tsf/"));
    assert!(is_retro_branch_or_pr(Some(&prefixless_branch), None));
    assert!(is_retro_branch_or_pr(
        Some("custom-branch"),
        Some(RETRO_FORCE_HUMAN_MERGE_MARKER)
    ));
    assert!(!is_retro_branch_or_pr(
        Some("tsf/issue-42-fix"),
        Some("<!-- tsf-workitem: issue/42 -->")
    ));

    // Recurring >= 2 clustering across review-finding@1 and flake-sighting@1
    let findings = vec![
        RetroFindingCandidate {
            source: RetroFindingSource::ReviewFinding,
            repo: "mikeacjones/temporal-sdk-zig".into(),
            step_or_path: "src/worker.zig".into(),
            raw_key_or_message: "Unchecked allocator OOM error in `pollWorkflowTask` line 84".into(),
            workitem_id: Some("workitem/mikeacjones/temporal-sdk-zig/issue/11".into()),
        },
        RetroFindingCandidate {
            source: RetroFindingSource::ReviewFinding,
            repo: "mikeacjones/temporal-sdk-zig".into(),
            step_or_path: "src/client.zig".into(),
            raw_key_or_message: "Unchecked allocator OOM error in `startWorkflow` line 192".into(),
            workitem_id: Some("workitem/mikeacjones/temporal-sdk-zig/issue/14".into()),
        },
        RetroFindingCandidate {
            source: RetroFindingSource::FlakeSighting,
            repo: "mikeacjones/temporal-sdk-zig".into(),
            step_or_path: "integration-timer-race".into(),
            raw_key_or_message: "sig-timer-flake".into(),
            workitem_id: Some("workitem/mikeacjones/temporal-sdk-zig/issue/15".into()),
        },
        RetroFindingCandidate {
            source: RetroFindingSource::FlakeSighting,
            repo: "mikeacjones/temporal-sdk-zig".into(),
            step_or_path: "integration-timer-race".into(),
            raw_key_or_message: "sig-timer-flake".into(),
            workitem_id: Some("workitem/mikeacjones/temporal-sdk-zig/issue/18".into()),
        },
        RetroFindingCandidate {
            source: RetroFindingSource::ReviewFinding,
            repo: "mikeacjones/temporal-sdk-zig".into(),
            step_or_path: "README.md".into(),
            raw_key_or_message: "One-off typo in quickstart example".into(),
            workitem_id: Some("workitem/mikeacjones/temporal-sdk-zig/issue/19".into()),
        },
    ];
    let clusters = cluster_recurring_retro_findings(&findings);
    assert_eq!(clusters.len(), 2, "only >= 2 occurrence classes must survive: {clusters:?}");
    assert!(clusters.iter().all(|c| c.occurrences >= 2));

    // Executable check guard rejects prose-only diffs and accepts .tsf.toml [[checks]] / test / lint script additions
    let prose_only = vec!["AGENTS.md".to_string(), "docs/guide.md".to_string()];
    assert!(validate_retro_diff_retires_into_executable_check(&prose_only, None, None).is_err());

    let base_toml = RepoConfig::from_toml_str(
        r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "zig build test"
"#,
    )
    .unwrap();
    let head_toml = RepoConfig::from_toml_str(
        r#"
version = 1
[runner]
pool = "linux-standard"
timeout_minutes = 20
[git]
base_branch = "main"
branch_prefix = "tsf/"
[[checks]]
name = "unit"
tier = "hermetic"
cmd = "zig build test"
[[checks]]
name = "oom-lint"
tier = "hermetic"
cmd = "scripts/check-oom.sh"
"#,
    )
    .unwrap();
    assert!(
        validate_retro_diff_retires_into_executable_check(
            &[".tsf.toml".into(), "scripts/check-oom.sh".into()],
            Some(&base_toml),
            Some(&head_toml),
        )
        .is_ok()
    );

    // Latent base_branch occurrence follow-up ticket marker roundtrip
    let latent = ProposedTicket {
        dedupe_key: "retro:oom-lint:legacy-replay".into(),
        title: "Remediate latent unchecked OOM in legacy replay module".into(),
        body_md: "Discovered during base_branch sweep of `scripts/check-oom.sh`.".into(),
        labels: vec![],
        contract: sample_contract(),
    };
    let marker = render_retro_latent_ticket_marker(&latent);
    let parsed_latents = extract_retro_latent_tickets(&format!("Summary text\n\n{marker}\n"))
        .expect("must parse latent ticket marker");
    assert_eq!(parsed_latents, vec![latent]);

    // Webhook routing: a `tsf/retro-*` PR routes as `WorkItemKind::Delivery` on `workitem/<owner>/<repo>/pr/<m>`!
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1
[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
    )
    .unwrap();
    let trigger = NormalizedTrigger::PullRequestHeadChanged {
        pull_request: PullRequestRef {
            repository: RepositoryRef {
                git_host: GitHostId::github(),
                repository: "mikeacjones/temporal-sdk-zig".into(),
                web_url: None,
            },
            pull_request_id: "88".into(),
            display_key: "#88".into(),
            web_url: None,
        },
        base_branch: "main".into(),
        head_branch: branch,
        head_sha: "deadbeef88".into(),
        base_sha: Some("cafebabe00".into()),
        verification_target: VerificationTarget::PullRequestHead,
        is_draft: true,
        delivery: TriggerDeliveryMetadata {
            provider_delivery_id: "deliv-retro".into(),
            received_at_ms: 1_770_000_000_000,
            actor: Some("tsf-factory[bot]".into()),
            replayed: false,
        },
    };
    let decision = route_normalized_trigger(&trigger, &projects);
    match decision {
        WebhookRouteDecision::Dispatch(routed) => {
            assert_eq!(
                routed.workflow_id,
                "workitem/mikeacjones/temporal-sdk-zig/pr/88"
            );
            assert_eq!(routed.workitem_kind, WorkItemKind::Delivery);
        }
        other => panic!("expected Dispatch for retro PR, got {other:?}"),
    }
}
