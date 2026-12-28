use tsf_policy::adversarial::{
    ADVERSARIAL_PROOF_BLOCK_SCHEMA, READ_ONLY_PLAYWRIGHT_MCP_TOOLS, READ_ONLY_SIMULATOR_MCP_TOOLS,
    Stage2AdversarialOrigin, Stage2AdversarialPromptInput, Stage2UiRuntimeToolGrant,
    build_stage2_adversarial_prompt_packet, build_stage2_adversarial_proof_payload,
    build_stage2_adversarial_system_prompt, detect_stage2_ui_runtime_tools,
    should_run_stage2_adversarial_probe,
};
use tsf_policy::config::{
    AdversarialConfig, AdversarialProbeMode, AutonomyMode, CheckTier, ProjectEntry,
    ProjectRepoEntry, RepoRole, RunnerPool, ScheduledTicketPolicy,
};
use tsf_policy::contract::{
    ContractCheck, VerificationContract, render_verification_contract_marker,
};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::implement::PromptCommentInput;
use tsf_policy::mcp::{AdversarialProbeOutcome, AdversarialProbeProposal, ChangeKind};
use tsf_policy::readiness::{
    AutonomousMergeEligibilityInput, AutonomyCircuitBreakerInput, AutonomyCircuitBreakerReason,
    RETRO_FORCE_HUMAN_MERGE_MARKER, apply_autonomy_demotion_to_project,
    evaluate_autonomy_circuit_breaker, is_eligible_for_autonomous_squash_merge,
    is_human_revert_commit_or_pr,
};
use tsf_policy::workitem::WorkItemKind;

#[test]
fn stage2_probe_activation_matrix_respects_probe_mode_autonomy_and_untested_exemption() {
    let auto_only = AdversarialConfig {
        enabled: true,
        test_globs: vec!["tests/**/*.zig".into()],
        allow_untested_globs: vec!["docs/**".into()],
        probe: AdversarialProbeMode::AutonomousOnly,
        stage1_checks: Vec::new(),
        test_root_globs: Vec::new(),
    };
    assert!(
        !should_run_stage2_adversarial_probe(Some(&auto_only), AutonomyMode::HumanMerge, false),
        "probe=autonomous_only must stay Stage-1-only under human_merge"
    );
    assert!(
        should_run_stage2_adversarial_probe(
            Some(&auto_only),
            AutonomyMode::AutonomousSquash,
            false
        ),
        "probe=autonomous_only must activate Stage-2 under autonomous_squash"
    );
    assert!(
        !should_run_stage2_adversarial_probe(
            Some(&auto_only),
            AutonomyMode::AutonomousSquash,
            true
        ),
        "pure allow_untested_globs docs diffs skip Stage-2 probe"
    );

    let always = AdversarialConfig {
        probe: AdversarialProbeMode::Always,
        ..auto_only.clone()
    };
    assert!(should_run_stage2_adversarial_probe(
        Some(&always),
        AutonomyMode::HumanMerge,
        false
    ));
    assert!(should_run_stage2_adversarial_probe(
        Some(&always),
        AutonomyMode::AutonomousSquash,
        false
    ));

    let never = AdversarialConfig {
        probe: AdversarialProbeMode::Never,
        ..auto_only.clone()
    };
    assert!(!should_run_stage2_adversarial_probe(
        Some(&never),
        AutonomyMode::AutonomousSquash,
        false
    ));

    let disabled = AdversarialConfig {
        enabled: false,
        probe: AdversarialProbeMode::Always,
        ..auto_only
    };
    assert!(!should_run_stage2_adversarial_probe(
        Some(&disabled),
        AutonomyMode::AutonomousSquash,
        false
    ));
    assert!(!should_run_stage2_adversarial_probe(
        None,
        AutonomyMode::AutonomousSquash,
        false
    ));
}

#[test]
fn stage2_cold_prompt_enforces_cold_barrier_behavioral_criteria_and_ui_runtime_tool_grants() {
    // 1. iOS Simulator UI diff on macos-xcode -> SimulatorReadOnly (`MobileBuildMCP` + `AXe`).
    let ios_ui = detect_stage2_ui_runtime_tools(
        &[
            "SpokenShelf/Views/PlayerControlsView.swift".into(),
            "SpokenShelf/Audio/PlaybackEngine.swift".into(),
        ],
        &["**/*View.swift".into()],
        RunnerPool::MacosXcode,
    );
    assert_eq!(ios_ui.grant, Stage2UiRuntimeToolGrant::SimulatorReadOnly);
    assert_eq!(
        ios_ui.matched_ui_paths,
        vec!["SpokenShelf/Views/PlayerControlsView.swift".to_string()]
    );
    assert!(READ_ONLY_SIMULATOR_MCP_TOOLS.contains(&"describe_ui"));
    assert!(READ_ONLY_SIMULATOR_MCP_TOOLS.contains(&"tap"));

    // 2. Web UI diff on linux-standard -> PlaywrightReadOnly.
    let web_ui = detect_stage2_ui_runtime_tools(
        &["web/src/components/SnoozeDrawer.tsx".into()],
        &["web/src/**/*.tsx".into()],
        RunnerPool::LinuxStandard,
    );
    assert_eq!(web_ui.grant, Stage2UiRuntimeToolGrant::PlaywrightReadOnly);
    assert_eq!(
        web_ui.matched_ui_paths,
        vec!["web/src/components/SnoozeDrawer.tsx".to_string()]
    );
    assert!(READ_ONLY_PLAYWRIGHT_MCP_TOOLS.contains(&"browser_snapshot"));
    assert!(READ_ONLY_PLAYWRIGHT_MCP_TOOLS.contains(&"browser_click"));

    // 3. Backend-only diff -> None.
    let backend_only = detect_stage2_ui_runtime_tools(
        &["src/worker_pool.zig".into()],
        &["**/*View.swift".into()],
        RunnerPool::LinuxStandard,
    );
    assert_eq!(backend_only.grant, Stage2UiRuntimeToolGrant::None);
    assert!(backend_only.matched_ui_paths.is_empty());

    // 4. Cold prompt packet embeds behavioral_criteria, strips bot prose, and instructs live UI stub probing.
    let contract = VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "ui-sleep-timer".into(),
            cmd: "xcodebuild test -only-testing:SpokenShelfUITests/SleepTimerTests".into(),
            tier: CheckTier::Simulator,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["SpokenShelf/Views/*View.swift".into()],
        must_not_modify_globs: vec![".tsf.toml".into()],
        behavioral_criteria: vec![
            "POSITIVE: Tapping the 15m Sleep Timer chip starts an active countdown and updates playback state.".into(),
            "NEGATIVE: Tapping Cancel clears the countdown immediately rather than leaving a display-only label.".into(),
        ],
    };
    let issue_body = format!(
        "Add a 15-minute sleep timer chip to PlayerControlsView.\n\n{}",
        render_verification_contract_marker(&contract)
    );
    let packet = build_stage2_adversarial_prompt_packet(&Stage2AdversarialPromptInput {
        owner: "mikeacjones".into(),
        repo: "audiobookshelf-ios".into(),
        pr_number: 88,
        base_branch: "main".into(),
        base_sha: "base111111111111".into(),
        head_branch: "tsf/issue-87-sleep-timer".into(),
        head_sha: "head222222222222".into(),
        pool: RunnerPool::MacosXcode,
        origin: Stage2AdversarialOrigin::Delivery {
            issue_number: 87,
            issue_title: "Sleep timer chip".into(),
            issue_body,
            comments: vec![
                PromptCommentInput {
                    id: 1,
                    author: "tsf-factory[bot]".into(),
                    is_bot: true,
                    body: "<!-- tsf-status: workitem --> SECRET_GENERATOR_RATIONALE".into(),
                },
                PromptCommentInput {
                    id: 2,
                    author: "mikeacjones".into(),
                    is_bot: false,
                    body: "Countdown must update live accessibility value every second.".into(),
                },
            ],
        },
        changed_paths: vec!["SpokenShelf/Views/PlayerControlsView.swift".into()],
        require_pr_screenshots_on_globs: vec!["**/*View.swift".into()],
        tsf_toml_diff: None,
    });

    assert_eq!(
        packet.ui_probe.grant,
        Stage2UiRuntimeToolGrant::SimulatorReadOnly
    );
    assert_eq!(packet.included_human_comments, 1);
    assert_eq!(packet.stripped_bot_comments, 1);
    assert!(!packet.markdown.contains("SECRET_GENERATOR_RATIONALE"));
    assert!(
        packet
            .markdown
            .contains("POSITIVE: Tapping the 15m Sleep Timer chip")
    );
    assert!(
        packet
            .markdown
            .contains("NEGATIVE: Tapping Cancel clears the countdown")
    );
    assert!(
        packet
            .markdown
            .contains("Countdown must update live accessibility value")
    );
    assert!(packet.markdown.contains("MobileBuildMCP"));
    assert!(packet.markdown.contains("AXe"));
    assert!(packet.markdown.contains("display-only"));

    let sys_prompt = build_stage2_adversarial_system_prompt(
        "mikeacjones",
        "audiobookshelf-ios",
        88,
        "base111111111111",
        "head222222222222",
        packet.ui_probe.grant,
    );
    assert!(sys_prompt.contains("never commit"));
    assert!(sys_prompt.contains("AdversarialProbeResult"));
    assert!(sys_prompt.contains("MobileBuildMCP"));
    assert!(sys_prompt.contains("diagnosing-bugs"));
    assert!(sys_prompt.contains("tdd"));
    assert!(sys_prompt.contains("targeted/filtered"));

    let proof = build_stage2_adversarial_proof_payload(
        "base111111111111",
        "head222222222222",
        packet.contract_sha256.as_deref(),
        packet.ui_probe.grant,
        &AdversarialProbeProposal {
            outcome: AdversarialProbeOutcome::CounterexampleFound,
            test_diff: None,
            failing_step: Some("live-simulator-ui-probe".into()),
            failure_excerpt: Some(
                "Tapped '15m Sleep Timer' button via AXe; countdown state remained nil (display-only stub)."
                    .into(),
            ),
        },
    );
    assert_eq!(proof["schema"], ADVERSARIAL_PROOF_BLOCK_SCHEMA);
    assert_eq!(proof["stage"], "stage2_cross_family_probe");
    assert_eq!(proof["passed"], false);
    assert_eq!(proof["ui_runtime_grant"], "simulator_read_only");
}

#[test]
fn autonomous_squash_eligibility_requires_all_three_green_brakes_and_excludes_force_human_merge() {
    let base = AutonomousMergeEligibilityInput {
        autonomy_mode: AutonomyMode::AutonomousSquash,
        kind: WorkItemKind::Delivery,
        force_human_merge: false,
        head_branch: Some("tsf/issue-52-feature"),
        pr_body: Some("<!-- tsf-workitem: issue=52 -->\n## Summary\nClean."),
        paused: false,
        halted: false,
        check_conclusion: Some(CheckRunConclusion::Success),
        adversarial_conclusion: Some(CheckRunConclusion::Success),
        review_conclusion: Some(CheckRunConclusion::Success),
    };
    assert!(is_eligible_for_autonomous_squash_merge(&base));

    // Excluded when `force_human_merge = true` (.tsf.toml floor relaxation or explicit flag).
    assert!(!is_eligible_for_autonomous_squash_merge(
        &AutonomousMergeEligibilityInput {
            force_human_merge: true,
            ..base.clone()
        }
    ));

    // Excluded on `Retro` PRs (`tsf/retro-*` branch or `<!-- tsf-retro: force_human_merge=true -->`).
    assert!(!is_eligible_for_autonomous_squash_merge(
        &AutonomousMergeEligibilityInput {
            head_branch: Some("tsf/retro-01jxyz00"),
            ..base.clone()
        }
    ));
    assert!(!is_eligible_for_autonomous_squash_merge(
        &AutonomousMergeEligibilityInput {
            pr_body: Some(RETRO_FORCE_HUMAN_MERGE_MARKER),
            ..base.clone()
        }
    ));

    // Excluded when any of the 3 Brakes is Neutral, Failed, or missing.
    assert!(!is_eligible_for_autonomous_squash_merge(
        &AutonomousMergeEligibilityInput {
            adversarial_conclusion: Some(CheckRunConclusion::Neutral),
            ..base.clone()
        }
    ));
    assert!(!is_eligible_for_autonomous_squash_merge(
        &AutonomousMergeEligibilityInput {
            review_conclusion: Some(CheckRunConclusion::Neutral),
            ..base.clone()
        }
    ));
    assert!(!is_eligible_for_autonomous_squash_merge(
        &AutonomousMergeEligibilityInput {
            check_conclusion: Some(CheckRunConclusion::Failure),
            ..base.clone()
        }
    ));

    // Excluded on standalone human `PrReview` or `HumanMerge` projects,
    // but permitted on `wayfinder/*` docs PRs under `AutonomousSquash` when all 3 Brakes pass (Fix #62c).
    assert!(!is_eligible_for_autonomous_squash_merge(
        &AutonomousMergeEligibilityInput {
            kind: WorkItemKind::PrReview,
            ..base.clone()
        }
    ));
    assert!(is_eligible_for_autonomous_squash_merge(
        &AutonomousMergeEligibilityInput {
            kind: WorkItemKind::PrReview,
            head_branch: Some("wayfinder/issue-1-feat-core"),
            ..base.clone()
        }
    ));
    assert!(!is_eligible_for_autonomous_squash_merge(
        &AutonomousMergeEligibilityInput {
            autonomy_mode: AutonomyMode::HumanMerge,
            kind: WorkItemKind::PrReview,
            head_branch: Some("wayfinder/issue-1-feat-core"),
            ..base.clone()
        }
    ));
    assert!(!is_eligible_for_autonomous_squash_merge(
        &AutonomousMergeEligibilityInput {
            autonomy_mode: AutonomyMode::HumanMerge,
            ..base
        }
    ));
}

#[test]
fn three_autonomy_circuit_breakers_and_project_demotion_pause_auto_ready_promotions() {
    // Human revert detection ignores bot commits and detects human Revert commits & Revert PRs.
    assert!(is_human_revert_commit_or_pr(
        Some("mikeacjones"),
        &["Revert \"feat: add batch poll (#44)\"\n\nThis reverts commit deadbeef."],
        None,
    ));
    assert!(is_human_revert_commit_or_pr(
        Some("mikeacjones"),
        &["Merge pull request #55 from mikeacjones/revert-54-tsf-issue-12"],
        Some("revert-54-tsf-issue-12"),
    ));
    assert!(!is_human_revert_commit_or_pr(
        Some("tsf-factory[bot]"),
        &["Revert \"internal test\""],
        None,
    ));
    assert!(!is_human_revert_commit_or_pr(
        Some("mikeacjones"),
        &["feat: handle revertible transactions cleanly"],
        Some("tsf/issue-60-tx"),
    ));

    // Breaker #1: post-merge base_branch Check failure / BaseBranchBroken.
    let b1 = evaluate_autonomy_circuit_breaker(&AutonomyCircuitBreakerInput {
        autonomy_mode: AutonomyMode::AutonomousSquash,
        post_merge_base_broken_detail: Some("Gate-5 BaseBranchBroken on zig build test".into()),
        human_revert_commit: None,
        rolling_workitem_outcomes: &[true, true, true, true, true],
        triggering_workitem_id: None,
    });
    assert!(matches!(
        b1,
        Some(AutonomyCircuitBreakerReason::PostMergeBaseBranchBroken { .. })
    ));

    // Breaker #2: human Revert on base_branch.
    let b2 = evaluate_autonomy_circuit_breaker(&AutonomyCircuitBreakerInput {
        autonomy_mode: AutonomyMode::AutonomousSquash,
        post_merge_base_broken_detail: None,
        human_revert_commit: Some("rev-sha-999".into()),
        rolling_workitem_outcomes: &[true, true, true, true, true],
        triggering_workitem_id: None,
    });
    assert!(matches!(
        b2,
        Some(AutonomyCircuitBreakerReason::HumanRevertOnBaseBranch { .. })
    ));

    // Breaker #3: >= 2 Work items in a rolling window of 5 failing.
    assert!(
        evaluate_autonomy_circuit_breaker(&AutonomyCircuitBreakerInput {
            autonomy_mode: AutonomyMode::AutonomousSquash,
            post_merge_base_broken_detail: None,
            human_revert_commit: None,
            rolling_workitem_outcomes: &[false, true, true, true, true, false],
            triggering_workitem_id: Some("workitem/mikeacjones/demo/issue/6".into()),
        })
        .is_none(),
        "only 1 failure inside trailing window of 5 must NOT demote"
    );

    let b3 = evaluate_autonomy_circuit_breaker(&AutonomyCircuitBreakerInput {
        autonomy_mode: AutonomyMode::AutonomousSquash,
        post_merge_base_broken_detail: None,
        human_revert_commit: None,
        rolling_workitem_outcomes: &[true, false, true, true, false],
        triggering_workitem_id: Some("workitem/mikeacjones/demo/issue/5".into()),
    });
    assert!(matches!(
        b3,
        Some(
            AutonomyCircuitBreakerReason::RollingFailureThresholdExceeded {
                recent_failures: 2,
                window_size: 5,
                ..
            }
        )
    ));

    // Already-demoted (`human_merge`) project never re-trips.
    assert!(
        evaluate_autonomy_circuit_breaker(&AutonomyCircuitBreakerInput {
            autonomy_mode: AutonomyMode::HumanMerge,
            post_merge_base_broken_detail: Some("broken".into()),
            human_revert_commit: None,
            rolling_workitem_outcomes: &[false, false],
            triggering_workitem_id: None,
        })
        .is_none()
    );

    // Demotion mutates `autonomy_mode -> HumanMerge`, `scheduled_ticket_policy -> Intake`, and `explore_auto_ready -> false`.
    let mut project = ProjectEntry {
        project_id: "temporal-sdk-zig".into(),
        enabled: true,
        autonomy_mode: AutonomyMode::AutonomousSquash,
        max_timeout_minutes: 25,
        max_concurrent_workitems: 2,
        explore_auto_ready: true,
        schedules_enabled: true,
        max_scheduled_runs_per_day: 4,
        scheduled_ticket_policy: ScheduledTicketPolicy::AutoReady,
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
    let diff = apply_autonomy_demotion_to_project(&mut project);
    assert!(diff.demoted_from_autonomous_squash);
    assert!(diff.paused_scheduled_auto_ready);
    assert!(diff.paused_explore_auto_ready);
    assert_eq!(project.autonomy_mode, AutonomyMode::HumanMerge);
    assert_eq!(
        project.scheduled_ticket_policy,
        ScheduledTicketPolicy::Intake
    );
    assert!(!project.explore_auto_ready);
    assert!(project.enabled);
}
