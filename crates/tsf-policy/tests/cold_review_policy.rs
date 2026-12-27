use std::collections::BTreeSet;

use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::harness::{HarnessKind, ModelFamily};
use tsf_policy::implement::PromptCommentInput;
use tsf_policy::mcp::{
    AgentTaskRole, ContextStreamKind, JudgementCallAction, JudgementCallDisposition,
    JudgementCallDispositionsProposal, McpToolKind, ReviewFinding, ReviewVerdictProposal,
    RunProposal, SimplifyOutcomeProposal, can_call_tool, can_read_agent_pr_prose,
    can_read_context_stream, can_read_prior_attempts, has_uint64_format,
    is_proposal_allowed_for_role, submit_proposal_json_schema, validate_proposal_structure,
};
use tsf_policy::review::{
    AUTOMATED_REVIEW_CHECK_NAME, ColdReviewOrigin, ColdReviewPromptInput,
    JudgementCallOverallDisposition, OpenReviewThread, SIMPLIFY_DIFF_VERBATIM_DIRECTIVE,
    build_cold_review_prompt_packet, build_judgement_call_arbiter_prompt, build_simplify_prompt,
    contains_review_run_marker, evaluate_judgement_call_dispositions,
    evaluate_review_verdict_conclusion, infer_coding_model_family, is_bot_blocking_thread,
    is_bot_judgement_call_thread, render_inline_review_comments, render_pull_request_review_body,
    review_idempotency_key,
};
use tsf_policy::workitem::{QuietHoursConfig, compute_waking_deadline_for_budget_ms};

#[test]
fn cold_review_delivery_prompt_strips_bot_prose_and_highlights_tsf_toml_diff() {
    let tsf_diff = "\
diff --git a/.tsf.toml b/.tsf.toml
index 1111111..2222222 100644
--- a/.tsf.toml
+++ b/.tsf.toml
@@ -12,3 +12,3 @@
 [[checks]]
 name = \"unit\"
-cmd = \"cargo test --workspace\"
+cmd = \"cargo test -p foo\"";

    let packet = build_cold_review_prompt_packet(&ColdReviewPromptInput {
        owner: "mikeacjones".into(),
        repo: "temporal-sdk-zig".into(),
        pr_number: 17,
        base_branch: "main".into(),
        base_sha: "aaaa1111".into(),
        head_branch: "tsf/issue-42-widget".into(),
        head_sha: "bbbb2222".into(),
        origin: ColdReviewOrigin::Delivery {
            issue_number: 42,
            issue_title: "Add widget framing".into(),
            issue_body: "Implement framing per section 2.1.".into(),
            comments: vec![
                PromptCommentInput {
                    id: 100,
                    author: "tsf-factory[bot]".into(),
                    is_bot: true,
                    body: "<!-- tsf-status-comment: workitem=workitem/mikeacjones/temporal-sdk-zig/issue/42 -->\nAgent rationale leak!".into(),
                },
                PromptCommentInput {
                    id: 101,
                    author: "tsf-factory[bot]".into(),
                    is_bot: true,
                    body: "<!-- tsf-clarification: prompt_rev=1 issue_body_sha256=deadbeef -->\nBot prompt prose".into(),
                },
                PromptCommentInput {
                    id: 102,
                    author: "mikeacjones".into(),
                    is_bot: false,
                    body: "Use big-endian u32 length prefix.".into(),
                },
            ],
        },
        changed_paths: vec![".tsf.toml".into(), "src/framing.zig".into()],
        tsf_toml_diff: Some(tsf_diff.into()),
    });

    assert!(packet.has_tsf_toml_diff);
    assert_eq!(packet.included_human_comments, 1);
    assert_eq!(packet.stripped_bot_comments, 2);
    assert!(packet.markdown.contains("Add widget framing"));
    assert!(packet.markdown.contains("Use big-endian u32 length prefix."));
    assert!(packet.markdown.contains(".tsf.toml"));
    assert!(packet.markdown.contains("-cmd = \"cargo test --workspace\""));
    assert!(!packet.markdown.contains("Agent rationale leak!"));
    assert!(!packet.markdown.contains("Bot prompt prose"));
}

#[test]
fn cold_review_standalone_pr_excludes_bot_authored_pr_body() {
    let bot_pr_packet = build_cold_review_prompt_packet(&ColdReviewPromptInput {
        owner: "mikeacjones".into(),
        repo: "demo".into(),
        pr_number: 9,
        base_branch: "main".into(),
        base_sha: "1111".into(),
        head_branch: "feat/human-or-bot".into(),
        head_sha: "2222".into(),
        origin: ColdReviewOrigin::StandalonePr {
            pr_number: 9,
            pr_title: "feat: add parser".into(),
            pr_author: "tsf-factory[bot]".into(),
            pr_author_is_bot: true,
            pr_body: "SECRET_AGENT_SELF_JUSTIFICATION".into(),
        },
        changed_paths: vec!["src/parser.rs".into()],
        tsf_toml_diff: None,
    });
    assert!(!bot_pr_packet.has_tsf_toml_diff);
    assert!(
        !bot_pr_packet
            .markdown
            .contains("SECRET_AGENT_SELF_JUSTIFICATION")
    );

    let human_pr_packet = build_cold_review_prompt_packet(&ColdReviewPromptInput {
        owner: "mikeacjones".into(),
        repo: "demo".into(),
        pr_number: 10,
        base_branch: "main".into(),
        base_sha: "1111".into(),
        head_branch: "feat/human-pr".into(),
        head_sha: "3333".into(),
        origin: ColdReviewOrigin::StandalonePr {
            pr_number: 10,
            pr_title: "feat: human parser".into(),
            pr_author: "mikeacjones".into(),
            pr_author_is_bot: false,
            pr_body: "Human context for standalone PR.".into(),
        },
        changed_paths: vec!["src/parser.rs".into()],
        tsf_toml_diff: None,
    });
    assert!(
        human_pr_packet
            .markdown
            .contains("Human context for standalone PR.")
    );
}

#[test]
fn verdict_separates_blocking_from_judgement_calls_and_formats_inline_comments() {
    assert_eq!(AUTOMATED_REVIEW_CHECK_NAME, "tsf/automated-review");
    assert_eq!(
        review_idempotency_key(42, "abcdef123456"),
        "42:abcdef123456"
    );

    let only_judgement = ReviewVerdictProposal {
        blocking: vec![],
        judgement_calls: vec![ReviewFinding {
            repo: "demo".into(),
            path: "src/lib.rs".into(),
            start_line: 14,
            end_line: 14,
            message: "Consider extracting a helper here.".into(),
            suggestion: Some("let x = helper();".into()),
        }],
    };
    assert_eq!(
        evaluate_review_verdict_conclusion(&only_judgement),
        CheckRunConclusion::Success
    );

    let with_blocking = ReviewVerdictProposal {
        blocking: vec![ReviewFinding {
            repo: "demo".into(),
            path: "src/auth.rs".into(),
            start_line: 20,
            end_line: 24,
            message: "Missing HMAC verification before JSON parse.".into(),
            suggestion: None,
        }],
        judgement_calls: only_judgement.judgement_calls.clone(),
    };
    assert_eq!(
        evaluate_review_verdict_conclusion(&with_blocking),
        CheckRunConclusion::Failure
    );

    let comments = render_inline_review_comments(&with_blocking);
    assert_eq!(comments.len(), 2);
    // Multi-line blocking finding has start_line = Some(20), line = 24, actionable = true
    assert_eq!(comments[0].path, "src/auth.rs");
    assert_eq!(comments[0].start_line, Some(20));
    assert_eq!(comments[0].line, 24);
    assert!(comments[0].actionable);
    assert!(comments[0].body.contains("[Blocking]"));

    // Single-line judgement call omits start_line so GitHub REST API accepts single-line anchor
    assert_eq!(comments[1].path, "src/lib.rs");
    assert_eq!(comments[1].start_line, None);
    assert_eq!(comments[1].line, 14);
    assert!(!comments[1].actionable);
    assert!(comments[1].body.contains("[Judgement call]"));
    assert!(comments[1].body.contains("```suggestion\nlet x = helper();\n```"));

    let summary_body =
        render_pull_request_review_body("01JTESTRUNULID", 17, "abcdef1234567890", &with_blocking);
    assert!(contains_review_run_marker(&summary_body, "01JTESTRUNULID"));
    assert!(!contains_review_run_marker(&summary_body, "01JOTHER"));
}

#[test]
fn cross_family_model_inference_and_quiet_hours_budget_math() {
    assert_eq!(
        infer_coding_model_family(Some(HarnessKind::Agy), Some("gemini-4-neon-high")),
        ModelFamily::Gemini
    );
    assert_eq!(
        infer_coding_model_family(Some(HarnessKind::Claude), Some("opus")),
        ModelFamily::Claude
    );
    // Agy 3P Claude fallback MUST be recognized as ModelFamily::Claude so cold review routes to Gemini!
    assert_eq!(
        infer_coding_model_family(Some(HarnessKind::Agy), Some("claude-opus-5-5-high")),
        ModelFamily::Claude
    );
    assert_eq!(infer_coding_model_family(None, None), ModelFamily::Gemini);

    // Start at 21:00 local (UTC-5 -> 02:00 UTC next day):
    // 2026-01-15T02:00:00Z = 1768442400000 ms -> local time is 21:00 (tz_offset_minutes = -300).
    // Quiet window 22:00..08:00 (10h overnight). 8h waking budget = 1h (21:00..22:00) + 10h quiet + 7h (08:00..15:00) = 18h total!
    let quiet = QuietHoursConfig::america_new_york_default();
    let start_ms = 1_768_442_400_000_u64;
    let deadline_ms =
        compute_waking_deadline_for_budget_ms(start_ms, 8 * 3_600_000, &quiet);
    assert_eq!(deadline_ms - start_ms, 18 * 3_600_000);
}

#[test]
fn bot_thread_classification_distinguishes_judgement_calls_blocking_resolved_and_human() {
    let judgement_bot = OpenReviewThread {
        thread_id: "PRRT_jc_1".into(),
        path: "src/lib.rs".into(),
        line: Some(42),
        author_login: "tsf-factory[bot]".into(),
        body: "**[Judgement call]** Consider extracting helper.".into(),
        is_resolved: false,
    };
    let judgement_graphql_bot_login = OpenReviewThread {
        thread_id: "PRRT_jc_2".into(),
        path: "src/lib.rs".into(),
        line: Some(50),
        author_login: "tsf-factory".into(),
        body: "**[Judgement call]** Naming style trade-off.".into(),
        is_resolved: false,
    };
    let resolved_judgement = OpenReviewThread {
        is_resolved: true,
        ..judgement_bot.clone()
    };
    let blocking_bot = OpenReviewThread {
        thread_id: "PRRT_blk_1".into(),
        path: "src/auth.rs".into(),
        line: Some(12),
        author_login: "tsf-factory".into(),
        body: "**[Blocking]** Missing signature check.".into(),
        is_resolved: false,
    };
    let human_thread = OpenReviewThread {
        thread_id: "PRRT_human_1".into(),
        path: "src/lib.rs".into(),
        line: Some(10),
        author_login: "mikeacjones".into(),
        body: "**[Judgement call]** Human note must never be auto-resolved.".into(),
        is_resolved: false,
    };

    assert!(is_bot_judgement_call_thread(&judgement_bot));
    assert!(!is_bot_blocking_thread(&judgement_bot));

    assert!(is_bot_judgement_call_thread(&judgement_graphql_bot_login));
    assert!(!is_bot_judgement_call_thread(&resolved_judgement));

    assert!(is_bot_blocking_thread(&blocking_bot));
    assert!(!is_bot_judgement_call_thread(&blocking_bot));

    assert!(!is_bot_judgement_call_thread(&human_thread));
    assert!(!is_bot_blocking_thread(&human_thread));
}

#[test]
fn judgement_call_arbiter_prompt_and_disposition_evaluation_cover_all_outcomes() {
    // Role grants & schema checks
    assert_eq!(
        AgentTaskRole::JudgementCallArbiter.as_str(),
        "judgement_call_arbiter"
    );
    assert!(AgentTaskRole::JudgementCallArbiter.is_cold_brake());
    assert!(!AgentTaskRole::JudgementCallArbiter.requires_git_commits());
    assert!(!AgentTaskRole::JudgementCallArbiter.extracts_git_bundle());
    assert!(!can_read_agent_pr_prose(AgentTaskRole::JudgementCallArbiter));
    assert!(!can_read_prior_attempts(AgentTaskRole::JudgementCallArbiter));
    assert!(!can_read_context_stream(
        AgentTaskRole::JudgementCallArbiter,
        ContextStreamKind::Discoveries
    ));
    assert!(can_call_tool(
        AgentTaskRole::JudgementCallArbiter,
        McpToolKind::SubmitProposal
    ));
    assert!(!can_call_tool(
        AgentTaskRole::JudgementCallArbiter,
        McpToolKind::RecordDiscovery
    ));
    let schema_val: serde_json::Value =
        serde_json::from_str(&submit_proposal_json_schema()).unwrap();
    assert!(!has_uint64_format(&schema_val));

    let threads = vec![
        OpenReviewThread {
            thread_id: "PRRT_1".into(),
            path: "src/router.rs".into(),
            line: Some(88),
            author_login: "tsf-factory".into(),
            body: "**[Judgement call]** Could simplify match arm.".into(),
            is_resolved: false,
        },
        OpenReviewThread {
            thread_id: "PRRT_2".into(),
            path: "src/parser.rs".into(),
            line: Some(120),
            author_login: "tsf-factory[bot]".into(),
            body: "**[Judgement call]** Should empty input return Err or Ok(None)?".into(),
            is_resolved: false,
        },
    ];

    let (sys_prompt, user_prompt) = build_judgement_call_arbiter_prompt(
        "mikeacjones",
        "demo",
        17,
        "aaaa1111",
        "bbbb2222",
        "feat: parser",
        "# Cold Packet\nSpec AC1",
        &threads,
    );
    assert!(sys_prompt.contains("JudgementCallDispositions"));
    assert!(sys_prompt.contains("git diff --merge-base aaaa1111 bbbb2222"));
    assert!(sys_prompt.contains("code-review"));
    assert!(sys_prompt.contains("codebase-design"));
    assert!(sys_prompt.contains("domain-modeling"));
    assert!(user_prompt.contains("PRRT_1"));
    assert!(user_prompt.contains("src/router.rs:88"));
    assert!(user_prompt.contains("PRRT_2"));
    assert!(user_prompt.contains("src/parser.rs:120"));
    assert!(user_prompt.contains("Spec AC1"));

    // 1. AllAccepted
    let all_accept = JudgementCallDispositionsProposal {
        summary: "Both trade-offs align with spec.".into(),
        dispositions: vec![
            JudgementCallDisposition {
                thread_id: "PRRT_1".into(),
                action: JudgementCallAction::Accept,
                reply: "Explicit match arm improves readability and exhaustiveness.".into(),
                rework_instruction: None,
            },
            JudgementCallDisposition {
                thread_id: "PRRT_2".into(),
                action: JudgementCallAction::Accept,
                reply: "Ok(None) matches existing parser conventions.".into(),
                rework_instruction: None,
            },
        ],
    };
    let prop_enum = RunProposal::JudgementCallDispositions(all_accept.clone());
    assert_eq!(prop_enum.variant_name(), "judgement_call_dispositions");
    assert!(!prop_enum.requires_git_commits());
    validate_proposal_structure(
        AgentTaskRole::JudgementCallArbiter,
        &prop_enum,
        &BTreeSet::new(),
    )
    .expect("valid JudgementCallDispositions");
    let eval_accept = evaluate_judgement_call_dispositions(&threads, &all_accept).unwrap();
    assert_eq!(eval_accept.accepted.len(), 2);
    assert_eq!(
        eval_accept.overall,
        JudgementCallOverallDisposition::AllAccepted
    );

    // 2. NeedsHumanEscalation (1 Accept + 1 EscalateHuman)
    let escalated = JudgementCallDispositionsProposal {
        summary: "One API contract question needs operator input.".into(),
        dispositions: vec![
            JudgementCallDisposition {
                thread_id: "PRRT_1".into(),
                action: JudgementCallAction::Accept,
                reply: "Match arm is fine.".into(),
                rework_instruction: None,
            },
            JudgementCallDisposition {
                thread_id: "PRRT_2".into(),
                action: JudgementCallAction::EscalateHuman,
                reply: "Spec is silent on empty input behavior; please confirm Err vs Ok(None)."
                    .into(),
                rework_instruction: None,
            },
        ],
    };
    let eval_esc = evaluate_judgement_call_dispositions(&threads, &escalated).unwrap();
    assert_eq!(eval_esc.accepted.len(), 1);
    assert_eq!(eval_esc.escalated_human.len(), 1);
    assert_eq!(
        eval_esc.overall,
        JudgementCallOverallDisposition::NeedsHumanEscalation
    );

    // 3. NeedsRework takes precedence over EscalateHuman/Accept
    let rework = JudgementCallDispositionsProposal {
        summary: "Empty input actually violates AC2.".into(),
        dispositions: vec![
            JudgementCallDisposition {
                thread_id: "PRRT_1".into(),
                action: JudgementCallAction::Accept,
                reply: "Match arm is fine.".into(),
                rework_instruction: None,
            },
            JudgementCallDisposition {
                thread_id: "PRRT_2".into(),
                action: JudgementCallAction::Rework,
                reply: "Empty input must return ParseError::Empty per AC2.".into(),
                rework_instruction: Some(
                    "Return Err(ParseError::Empty) in src/parser.rs:120 and add a unit test."
                        .into(),
                ),
            },
        ],
    };
    let eval_rework = evaluate_judgement_call_dispositions(&threads, &rework).unwrap();
    assert_eq!(eval_rework.rework.len(), 1);
    match eval_rework.overall {
        JudgementCallOverallDisposition::NeedsRework(findings) => {
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].path, "src/parser.rs");
            assert_eq!(findings[0].start_line, 120);
            assert!(findings[0].message.contains("Return Err(ParseError::Empty)"));
        }
        other => panic!("expected NeedsRework, got {other:?}"),
    }

    // 4. Missing thread ID rejected
    let missing = JudgementCallDispositionsProposal {
        summary: "Partial".into(),
        dispositions: vec![JudgementCallDisposition {
            thread_id: "PRRT_1".into(),
            action: JudgementCallAction::Accept,
            reply: "Only answered one.".into(),
            rework_instruction: None,
        }],
    };
    let err_missing = evaluate_judgement_call_dispositions(&threads, &missing).unwrap_err();
    assert!(err_missing.contains("PRRT_2"), "got: {err_missing}");

    // 5. Unknown thread ID rejected
    let unknown = JudgementCallDispositionsProposal {
        summary: "Bogus ID".into(),
        dispositions: vec![
            JudgementCallDisposition {
                thread_id: "PRRT_1".into(),
                action: JudgementCallAction::Accept,
                reply: "ok".into(),
                rework_instruction: None,
            },
            JudgementCallDisposition {
                thread_id: "PRRT_UNKNOWN".into(),
                action: JudgementCallAction::Accept,
                reply: "ok".into(),
                rework_instruction: None,
            },
        ],
    };
    let err_unknown = evaluate_judgement_call_dispositions(&threads, &unknown).unwrap_err();
    assert!(err_unknown.contains("PRRT_UNKNOWN"), "got: {err_unknown}");
}

#[test]
fn simplify_prompt_includes_verbatim_directive_skills_and_validates_proposals() {
    assert_eq!(AgentTaskRole::Simplify.as_str(), "simplify");
    assert!(!AgentTaskRole::Simplify.is_cold_brake());
    assert!(!AgentTaskRole::Simplify.requires_git_commits());
    assert!(AgentTaskRole::Simplify.extracts_git_bundle());
    assert!(!can_read_prior_attempts(AgentTaskRole::Simplify));
    assert!(can_read_context_stream(
        AgentTaskRole::Simplify,
        ContextStreamKind::IssueComments
    ));
    assert!(can_read_context_stream(
        AgentTaskRole::Simplify,
        ContextStreamKind::Commits
    ));
    assert!(can_read_context_stream(
        AgentTaskRole::Simplify,
        ContextStreamKind::PrThreads
    ));
    assert!(can_read_context_stream(
        AgentTaskRole::Simplify,
        ContextStreamKind::Discoveries
    ));
    assert!(!can_read_context_stream(
        AgentTaskRole::Simplify,
        ContextStreamKind::CiHealth
    ));
    assert!(can_call_tool(
        AgentTaskRole::Simplify,
        McpToolKind::GetContext
    ));
    assert!(can_call_tool(
        AgentTaskRole::Simplify,
        McpToolKind::SubmitProposal
    ));
    assert!(!can_call_tool(
        AgentTaskRole::Simplify,
        McpToolKind::GetCheckLog
    ));
    assert!(!can_call_tool(
        AgentTaskRole::Simplify,
        McpToolKind::RecordDiscovery
    ));
    assert!(!can_call_tool(
        AgentTaskRole::Simplify,
        McpToolKind::StageArtifact
    ));

    let (sys_prompt, user_prompt) = build_simplify_prompt(
        "mikeacjones",
        "demo",
        42,
        "base1111",
        "head2222",
        "feat: add widget",
        "# Packet\nSpec AC1",
    );
    assert!(sys_prompt.contains(SIMPLIFY_DIFF_VERBATIM_DIRECTIVE));
    assert!(user_prompt.contains(SIMPLIFY_DIFF_VERBATIM_DIRECTIVE));
    assert!(sys_prompt.contains("codebase-design"));
    assert!(sys_prompt.contains("tdd"));
    assert!(sys_prompt.contains("domain-modeling"));
    assert!(sys_prompt.contains("git diff --merge-base base1111 head2222"));
    assert!(sys_prompt.contains("deletions > additions"));
    assert!(user_prompt.contains("Spec AC1"));

    let valid_noop = RunProposal::SimplifyOutcome(SimplifyOutcomeProposal {
        changed: false,
        summary: "Diff is already concise; no net-less-code simplifications found.".into(),
        changes_made: vec![],
    });
    assert_eq!(valid_noop.variant_name(), "simplify_outcome");
    assert!(!valid_noop.requires_git_commits());
    assert!(is_proposal_allowed_for_role(
        AgentTaskRole::Simplify,
        &valid_noop
    ));
    assert!(!is_proposal_allowed_for_role(
        AgentTaskRole::Implement,
        &valid_noop
    ));
    validate_proposal_structure(AgentTaskRole::Simplify, &valid_noop, &BTreeSet::new())
        .expect("valid changed=false SimplifyOutcome");

    let valid_changed = RunProposal::SimplifyOutcome(SimplifyOutcomeProposal {
        changed: true,
        summary: "Inlined single-use helper and removed redundant check.".into(),
        changes_made: vec!["Inlined helper_foo".into()],
    });
    validate_proposal_structure(AgentTaskRole::Simplify, &valid_changed, &BTreeSet::new())
        .expect("valid changed=true SimplifyOutcome");

    let empty_summary = RunProposal::SimplifyOutcome(SimplifyOutcomeProposal {
        changed: false,
        summary: "   ".into(),
        changes_made: vec![],
    });
    assert!(
        validate_proposal_structure(AgentTaskRole::Simplify, &empty_summary, &BTreeSet::new())
            .is_err()
    );

    let contradictory = RunProposal::SimplifyOutcome(SimplifyOutcomeProposal {
        changed: false,
        summary: "Nothing changed".into(),
        changes_made: vec!["Removed helper".into()],
    });
    assert!(
        validate_proposal_structure(AgentTaskRole::Simplify, &contradictory, &BTreeSet::new())
            .is_err()
    );
}

#[test]
fn arbiter_prompt_surfaces_prior_accepted_arbiter_decisions_to_prevent_flip_flops() {
    use tsf_policy::review::{
        OpenReviewThread, PriorArbiterAcceptance,
        build_judgement_call_arbiter_prompt_with_prior_acceptances,
    };

    let open = vec![OpenReviewThread {
        thread_id: "PRRT_new".into(),
        path: "src/nexus_test.zig".into(),
        line: Some(2730),
        author_login: "tsf-factory[bot]".into(),
        body: "**[Judgement call]** Could assert input encode/decode too.".into(),
        is_resolved: false,
    }];

    // Without prior acceptances: omits prior section & consistency rule.
    let (sys_empty, user_empty) = build_judgement_call_arbiter_prompt_with_prior_acceptances(
        "mikeacjones",
        "temporal-sdk-zig",
        821,
        "base123",
        "head456",
        "test(nexus): dynamic E2E",
        "# Cold context",
        &open,
        &[],
    );
    assert!(!sys_empty.contains("Previously Accepted Arbiter Decisions"));
    assert!(!user_empty.contains("Previously Accepted Arbiter Decisions"));

    // With prior acceptances: includes consistency rule + prior accepted rationale.
    let prior = vec![PriorArbiterAcceptance {
        path: "src/nexus_test.zig".into(),
        line: Some(2728),
        thread_body: "**[Judgement call]** Activity-run sub-block only checks result/heartbeat encode.".into(),
        arbiter_reply: "**[Cross-model arbiter — accepted]** Accepting the activity-run codec assertions as written.".into(),
    }];
    let (sys_with, user_with) = build_judgement_call_arbiter_prompt_with_prior_acceptances(
        "mikeacjones",
        "temporal-sdk-zig",
        821,
        "base123",
        "head456",
        "test(nexus): dynamic E2E",
        "# Cold context",
        &open,
        &prior,
    );
    assert!(sys_with.contains("Consistency with prior arbiter passes"));
    assert!(sys_with.contains("NEVER trigger `rework` solely for doc-comment wording"));
    assert!(user_with.contains("Previously Accepted Arbiter Decisions on This PR (1)"));
    assert!(user_with.contains("src/nexus_test.zig:2728"));
    assert!(user_with.contains("Accepting the activity-run codec assertions as written."));
}
