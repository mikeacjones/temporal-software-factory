use tsf_policy::implement::{
    MAX_DISCOVERIES_BYTES, MAX_PROMPT_PACKET_BYTES, PromptCommentInput, PromptDiscoveryInput,
};
use tsf_policy::mcp::ReviewFinding;
use tsf_policy::rework::{
    ActiveFailurePacket, CoalescedReviewComment, MAX_PRIOR_ATTEMPT_ROLLUPS, PriorAttemptRollup,
    ReworkOrigin, ReworkPromptInput, build_rework_prompt_packet,
};

#[test]
fn rework_prompt_packet_injects_strictly_active_failure_caps_three_rollups_and_bounds_bytes() {
    let rollups = (1..=5)
        .map(|idx| PriorAttemptRollup {
            run_ulid: format!("01J0000000000000000000000{idx}"),
            task: "rework".into(),
            epoch_id: 1,
            fault_code: Some("CheckFailed".into()),
            head_sha: Some(format!("sha-{idx}")),
            summary: format!("Attempt #{idx} rollup summary"),
        })
        .collect::<Vec<_>>();

    let discoveries = (1..=25)
        .map(|idx| PromptDiscoveryInput {
            kind: "root_cause".into(),
            repo: "mikeacjones/temporal-sdk-zig".into(),
            paths: vec![format!("src/mod_{idx}.zig")],
            symbol: Some(format!("fn_{idx}")),
            summary: format!("Discovery #{idx}: {}", "x".repeat(500)),
        })
        .collect::<Vec<_>>();

    let check_packet = build_rework_prompt_packet(&ReworkPromptInput {
        owner: "mikeacjones".into(),
        repo: "temporal-sdk-zig".into(),
        pr_number: 12,
        head_branch: "tsf/issue-11-zig-client".into(),
        head_sha: "head-sha-1".into(),
        base_branch: "main".into(),
        base_sha: "base-sha-0".into(),
        epoch_id: 1,
        attempt_in_epoch: 1,
        max_attempts_in_epoch: 3,
        origin: ReworkOrigin::Delivery {
            issue_number: 11,
            issue_title: "Add gRPC client poll".into(),
            issue_body: "Implement pollWorkflowTaskQueue.\n".repeat(900),
            comments: vec![
                PromptCommentInput {
                    id: 1,
                    author: "tsf-factory[bot]".into(),
                    is_bot: true,
                    body: "<!-- tsf-status-comment: workitem=workitem/mikeacjones/temporal-sdk-zig/issue/11 -->\nstatus".into(),
                },
                PromptCommentInput {
                    id: 2,
                    author: "mikeacjones".into(),
                    is_bot: false,
                    body: "Keep allocator ownership explicit.".into(),
                },
            ],
        },
        active_failure: ActiveFailurePacket::CheckFailed {
            check_run_id: "check-01J999".into(),
            failing_step: "unit-and-integration".into(),
            exit_code: Some(1),
            excerpt: "error: expected 42, found 41 in src/client.zig:88".into(),
        },
        rework_mode: Default::default(),
        accumulated_invariants: vec![],
        structural_drift: None,
        prior_attempts: rollups,
        discoveries,
    });

    assert!(check_packet.markdown.len() <= MAX_PROMPT_PACKET_BYTES);
    assert!(check_packet.discoveries_bytes <= MAX_DISCOVERIES_BYTES);
    assert_eq!(
        check_packet.included_prior_attempts,
        MAX_PRIOR_ATTEMPT_ROLLUPS
    );
    assert_eq!(check_packet.stripped_bot_comments, 1);
    assert!(check_packet.markdown.contains("get_check_log"));
    assert!(check_packet.markdown.contains("check-01J999"));
    assert!(check_packet.markdown.contains("unit-and-integration"));
    assert!(check_packet.markdown.contains("Attempt #1 rollup summary"));
    assert!(check_packet.markdown.contains("Attempt #3 rollup summary"));
    assert!(
        !check_packet.markdown.contains("Attempt #4 rollup summary"),
        "must cap prior-attempt rollups strictly at <= 3"
    );
    assert!(!check_packet.markdown.contains("tsf-status-comment"));
    assert!(
        !check_packet
            .markdown
            .contains("Blocking Automated Review Findings"),
        "CheckFailed packet must not include AutomatedReview section"
    );

    // Human changes_requested coalesced packet includes summary + inline diff hunks only
    let human_packet = build_rework_prompt_packet(&ReworkPromptInput {
        owner: "mikeacjones".into(),
        repo: "temporal-sdk-zig".into(),
        pr_number: 12,
        head_branch: "tsf/issue-11-zig-client".into(),
        head_sha: "head-sha-2".into(),
        base_branch: "main".into(),
        base_sha: "base-sha-0".into(),
        epoch_id: 2,
        attempt_in_epoch: 0,
        max_attempts_in_epoch: 3,
        origin: ReworkOrigin::Delivery {
            issue_number: 11,
            issue_title: "Add gRPC client poll".into(),
            issue_body: "Implement pollWorkflowTaskQueue.".into(),
            comments: vec![],
        },
        active_failure: ActiveFailurePacket::HumanChangesRequested {
            review_id: 777,
            reviewer: "mikeacjones".into(),
            summary_body: "Please fix the defer cleanup order.".into(),
            inline_comments: vec![CoalescedReviewComment {
                comment_id: 901,
                path: "src/client.zig".into(),
                line: Some(44),
                diff_hunk: "@@ -40,5 +40,8 @@\n+    errdefer conn.deinit();".into(),
                body: "Free buffer before closing connection.".into(),
                author: "mikeacjones".into(),
            }],
        },
        rework_mode: Default::default(),
        accumulated_invariants: vec![],
        structural_drift: None,
        prior_attempts: vec![],
        discoveries: vec![],
    });
    assert!(
        human_packet
            .markdown
            .contains("Please fix the defer cleanup order.")
    );
    assert!(human_packet.markdown.contains("src/client.zig"));
    assert!(human_packet.markdown.contains("errdefer conn.deinit()"));
    assert!(
        human_packet
            .markdown
            .contains("Free buffer before closing connection.")
    );
    assert!(!human_packet.markdown.contains("get_check_log"));

    // Automated review blocking findings packet + BaseMergeConflict packet
    let auto_rev_packet = build_rework_prompt_packet(&ReworkPromptInput {
        owner: "mikeacjones".into(),
        repo: "temporal-sdk-zig".into(),
        pr_number: 12,
        head_branch: "tsf/issue-11-zig-client".into(),
        head_sha: "head-sha-2".into(),
        base_branch: "main".into(),
        base_sha: "base-sha-0".into(),
        epoch_id: 1,
        attempt_in_epoch: 2,
        max_attempts_in_epoch: 3,
        origin: ReworkOrigin::StandalonePr {
            pr_number: 12,
            pr_title: "feat: zig client".into(),
        },
        active_failure: ActiveFailurePacket::AutomatedReviewBlocking {
            findings: vec![ReviewFinding {
                repo: "temporal-sdk-zig".into(),
                path: "src/client.zig".into(),
                start_line: 12,
                end_line: 15,
                message: "Missing timeout cancellation.".into(),
                suggestion: Some("defer timer.cancel();".into()),
            }],
        },
        rework_mode: Default::default(),
        accumulated_invariants: vec![],
        structural_drift: None,
        prior_attempts: vec![],
        discoveries: vec![],
    });
    assert!(auto_rev_packet.markdown.contains("src/client.zig"));
    assert!(
        auto_rev_packet
            .markdown
            .contains("Missing timeout cancellation.")
    );
    assert!(auto_rev_packet.markdown.contains("defer timer.cancel();"));

    let conflict_packet = build_rework_prompt_packet(&ReworkPromptInput {
        owner: "mikeacjones".into(),
        repo: "temporal-sdk-zig".into(),
        pr_number: 12,
        head_branch: "tsf/issue-11-zig-client".into(),
        head_sha: "head-sha-2".into(),
        base_branch: "main".into(),
        base_sha: "base-sha-new".into(),
        epoch_id: 1,
        attempt_in_epoch: 1,
        max_attempts_in_epoch: 3,
        origin: ReworkOrigin::Delivery {
            issue_number: 11,
            issue_title: "Add gRPC client poll".into(),
            issue_body: "Spec.".into(),
            comments: vec![],
        },
        active_failure: ActiveFailurePacket::BaseMergeConflict {
            base_branch: "main".into(),
            base_sha: "base-sha-new".into(),
            head_branch: "tsf/issue-11-zig-client".into(),
            head_sha: "head-sha-2".into(),
            conflicted_files: vec!["src/client.zig".into()],
            rebase_allowed: true,
        },
        rework_mode: Default::default(),
        accumulated_invariants: vec![],
        structural_drift: None,
        prior_attempts: vec![],
        discoveries: vec![],
    });
    assert!(conflict_packet.markdown.contains("base-sha-new"));
    assert!(conflict_packet.markdown.contains("src/client.zig"));
    assert!(conflict_packet.markdown.contains("NeedsClarification"));
}

#[test]
fn rework_accumulates_stage2_invariants_detects_thrash_and_renders_final_arbiter_directive() {
    use tsf_policy::mcp::{
        AdversarialProbeOutcome, AdversarialProbeProposal, ReviewVerdictProposal, RunProposal,
    };
    use tsf_policy::rework::{
        ReworkMode, detect_subsystem_thrash, extract_invariants_from_proposal,
    };

    let probe1 = RunProposal::AdversarialProbeResult(AdversarialProbeProposal {
        outcome: AdversarialProbeOutcome::CounterexampleFound,
        test_diff: Some(
            "diff --git a/pkg/temporal/runtime_tests.blood b/pkg/temporal/runtime_tests.blood\n\
             --- a/pkg/temporal/runtime_tests.blood\n\
             +++ b/pkg/temporal/runtime_tests.blood\n\
             @@ -1,2 +1,10 @@\n\
             +priv layer ActivityTimeoutCancelRaceApp: App needs { Workflow } {\n\
             +test \"timeout cancel race\" { assert false }\n"
                .into(),
        ),
        failing_step: Some("test-vm".into()),
        failure_excerpt: Some("timeout branch lost on ResolveActivity(Cancelled)".into()),
    });
    let rev2 = RunProposal::ReviewVerdict(ReviewVerdictProposal {
        blocking: vec![ReviewFinding {
            repo: "mikeacjones/temporal-sdk-blood".into(),
            path: "pkg/temporal/runtime.blood".into(),
            start_line: 617,
            end_line: 627,
            message: "`advance_journal_watermark` clears tentative polls causing permanent deadlock.\n\nExample omitted.".into(),
            suggestion: None,
        }],
        judgement_calls: vec![],
    });
    let probe3 = RunProposal::AdversarialProbeResult(AdversarialProbeProposal {
        outcome: AdversarialProbeOutcome::CounterexampleFound,
        test_diff: Some(
            "diff --git a/pkg/temporal/runtime_tests.blood b/pkg/temporal/runtime_tests.blood\n\
             --- a/pkg/temporal/runtime_tests.blood\n\
             +++ b/pkg/temporal/runtime_tests.blood\n\
             @@ -10,2 +10,8 @@\n\
             +priv layer PrePolledCancelBeforeSecondPollJoinApp: App needs { Workflow } {\n"
                .into(),
        ),
        failing_step: Some("test-vm".into()),
        failure_excerpt: Some("pre-polled join deadlocked after cancel".into()),
    });

    let mut invs = extract_invariants_from_proposal("01RUN1", 6, Some("79908ed6abcd"), &probe1);
    invs.extend(extract_invariants_from_proposal(
        "01RUN2",
        6,
        Some("cc2c0c8b1234"),
        &rev2,
    ));
    invs.extend(extract_invariants_from_proposal(
        "01RUN3",
        6,
        Some("cc2c0c8b1234"),
        &probe3,
    ));

    assert_eq!(invs.len(), 3);
    let thrash = detect_subsystem_thrash(&invs).expect("3 failing runs must detect thrash");
    assert_eq!(thrash.distinct_failing_runs, 3);
    assert_eq!(thrash.distinct_failing_shas, 2);
    assert_eq!(
        thrash.overlapping_paths,
        vec!["pkg/temporal/runtime_tests.blood".to_string()]
    );

    let pkt = build_rework_prompt_packet(&ReworkPromptInput {
        owner: "mikeacjones".into(),
        repo: "temporal-sdk-blood".into(),
        pr_number: 37,
        head_branch: "workflow-engine-task-journal".into(),
        head_sha: "cc2c0c8b1234".into(),
        base_branch: "main".into(),
        base_sha: "base0000".into(),
        epoch_id: 6,
        attempt_in_epoch: 4,
        max_attempts_in_epoch: 4,
        origin: ReworkOrigin::Delivery {
            issue_number: 19,
            issue_title: "Workflow engine".into(),
            issue_body: "Implement Workflow engine.".into(),
            comments: vec![],
        },
        active_failure: ActiveFailurePacket::AdversarialFailed {
            stage: "stage2_cross_family_probe".into(),
            summary: "PrePolledCancelBeforeSecondPollJoinApp failed".into(),
            failure_reasons: vec!["deadlock".into()],
            excerpt: "assertion failed".into(),
            concurrent_review_findings: vec![],
        },
        rework_mode: ReworkMode::FinalArbiter,
        accumulated_invariants: invs,
        structural_drift: None,
        prior_attempts: vec![],
        discoveries: vec![],
    });

    assert!(pkt.thrash_detected);
    assert_eq!(pkt.included_invariants, 3);
    assert!(pkt.markdown.contains("Final Autonomous Arbiter Directive"));
    assert!(pkt.markdown.contains("Accumulated Stage-2 Invariants (Do Not Regress)"));
    assert!(pkt.markdown.contains("ActivityTimeoutCancelRaceApp"));
    assert!(pkt.markdown.contains("pkg/temporal/runtime.blood:617-627"));
    assert!(pkt.markdown.contains("PrePolledCancelBeforeSecondPollJoinApp"));
    assert!(pkt.markdown.len() <= MAX_PROMPT_PACKET_BYTES);
}

#[test]
fn structural_drift_telemetry_and_design_step_back_guardrails() {
    use std::collections::{BTreeMap, BTreeSet};
    use tsf_policy::mcp::{
        AgentTaskRole, McpToolKind, RunProposal, can_call_tool, validate_proposal_structure,
    };
    use tsf_policy::rework::{
        DesignStepBackAction, DesignStepBackVerdictProposal, compute_structural_drift,
        count_type_definitions, enforce_design_step_back_guardrails,
        render_design_step_back_guidance, render_structural_drift_markdown,
    };

    let sample_src = "\
pub struct EngineState {}\n\
priv enum PassRetryAction { A, B }\n\
pub service Workflow {}\n\
// pub struct CommentedOut {}\n\
";
    assert_eq!(count_type_definitions(sample_src), 3);

    let mut init_files = BTreeMap::new();
    init_files.insert("pkg/temporal/runtime.blood".into(), (1397, 5));
    init_files.insert("pkg/temporal/runtime_tests.blood".into(), (1828, 10));

    let mut curr_files = BTreeMap::new();
    curr_files.insert("pkg/temporal/runtime.blood".into(), (3588, 23));
    curr_files.insert("pkg/temporal/runtime_tests.blood".into(), (8995, 45));

    let mut churn = BTreeMap::new();
    churn.insert("pkg/temporal/runtime.blood".into(), 4600);
    churn.insert("pkg/temporal/runtime_tests.blood".into(), 7200);

    let drift = compute_structural_drift(18, &init_files, &curr_files, &churn);
    assert!(drift.drift_warning);
    assert_eq!(drift.rework_commit_count, 17);
    assert_eq!(drift.total_net_new_source_types, 18);
    assert!(drift.max_source_growth_x100 >= 250);
    assert!(drift.max_source_churn_x100 >= 320);
    let md = render_structural_drift_markdown(&drift);
    assert!(md.contains("Structural Drift & Epicycle Telemetry"));
    assert!(md.contains("pkg/temporal/runtime.blood"));

    // Guardrail MUST downgrade DeferAsFollowUp when AutomatedReview is NOT clean!
    let defer_verdict = DesignStepBackVerdictProposal {
        action: DesignStepBackAction::DeferAsFollowUp,
        rationale: "Contrived synthetic interleaving".into(),
        root_cause_brief: None,
        rip_out_targets: vec![],
        replacement_architecture: None,
        follow_up_title: Some("Follow up on synthetic probe".into()),
        follow_up_body_md: Some("Details".into()),
        reslice_guidance: None,
    };
    assert!(defer_verdict.validate().is_ok());
    let (downgraded, note) = enforce_design_step_back_guardrails(&defer_verdict, true, false, 0, false);
    assert_eq!(downgraded, DesignStepBackAction::TargetedPatch);
    assert!(note.is_some());
    let (allowed, no_note) = enforce_design_step_back_guardrails(&defer_verdict, true, true, 0, false);
    assert_eq!(allowed, DesignStepBackAction::DeferAsFollowUp);
    assert!(no_note.is_none());

    // Role lock, consecutive-pivot escalation cap (Fix #79), & StructuralPivot guidance rendering.
    let pivot = DesignStepBackVerdictProposal {
        action: DesignStepBackAction::StructuralPivot,
        rationale: "Speculative rollback machine grew 2.57x with +18 structs".into(),
        root_cause_brief: Some("Shallow raw poll_* seam forces speculative multi-pass rollback".into()),
        rip_out_targets: vec!["DowngradeVerifiedPoll".into(), "UnfreezeSoftPoll".into()],
        replacement_architecture: Some("Move polling behind deep combinators on Workflow".into()),
        follow_up_title: None,
        follow_up_body_md: None,
        reslice_guidance: None,
    };
    let (piv_ok, piv_note) = enforce_design_step_back_guardrails(&pivot, true, false, 1, true);
    assert_eq!(piv_ok, DesignStepBackAction::StructuralPivot);
    assert!(piv_note.is_none());
    let (piv_cap, piv_cap_note) = enforce_design_step_back_guardrails(&pivot, true, false, 2, true);
    assert_eq!(piv_cap, DesignStepBackAction::ReSliceTicket);
    assert!(piv_cap_note.is_some());
    validate_proposal_structure(
        AgentTaskRole::DesignStepBack,
        &RunProposal::DesignStepBackVerdict(pivot.clone()),
        &BTreeSet::new(),
    )
    .expect("DesignStepBack may submit DesignStepBackVerdict");
    assert!(!AgentTaskRole::DesignStepBack.requires_git_commits());
    assert!(can_call_tool(AgentTaskRole::DesignStepBack, McpToolKind::GetCheckLog));
    assert!(!can_call_tool(AgentTaskRole::DesignStepBack, McpToolKind::StageArtifact));
    let guidance = render_design_step_back_guidance(DesignStepBackAction::StructuralPivot, &pivot, None);
    assert!(guidance.contains("MANDATORY STRUCTURAL PIVOT"));
    assert!(guidance.contains("DowngradeVerifiedPoll"));
}
