use serde_json::json;
use tsf_policy::config::ProjectsConfig;
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::harness::{HarnessKind, ModelFamily};
use tsf_policy::implement::PromptCommentInput;
use tsf_policy::mcp::{ReviewFinding, ReviewVerdictProposal};
use tsf_policy::review::{
    AUTOMATED_REVIEW_CHECK_NAME, ColdReviewOrigin, ColdReviewPromptInput,
    build_cold_review_prompt_packet, contains_review_run_marker,
    evaluate_review_verdict_conclusion, infer_coding_model_family, render_inline_review_comments,
    render_pull_request_review_body, review_idempotency_key,
};
use tsf_policy::webhook::{RoutedWebhookDetail, WebhookRouteDecision, route_github_webhook};
use tsf_policy::workitem::{
    QuietHoursConfig, WorkItemKind, compute_waking_deadline_for_budget_ms,
};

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
fn webhook_routing_extracts_tsf_review_label_on_standalone_pr() {
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1
[[projects]]
project_id = "demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 25
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "demo"
role = "primary"
"#,
    )
    .unwrap();

    let payload = json!({
        "action": "labeled",
        "sender": { "login": "mikeacjones" },
        "repository": { "full_name": "mikeacjones/demo", "name": "demo", "owner": { "login": "mikeacjones" } },
        "label": { "name": "tsf:review" },
        "pull_request": {
            "number": 55,
            "draft": true,
            "body": "WIP human PR",
            "labels": [{ "name": "tsf:review" }],
            "head": { "ref": "feat/human-experiment", "sha": "deadbeef1234" },
            "base": { "ref": "main", "sha": "cafebabe5678" }
        }
    });

    let routed = route_github_webhook("pull_request", &payload, &projects, "mikeacjones").unwrap();
    match routed {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workitem_kind, WorkItemKind::PrReview);
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo/pr/55");
            match d.detail {
                RoutedWebhookDetail::PullRequest {
                    pr_number,
                    is_draft,
                    label,
                    has_tsf_review_label,
                    ..
                } => {
                    assert_eq!(pr_number, 55);
                    assert!(is_draft);
                    assert_eq!(label.as_deref(), Some("tsf:review"));
                    assert!(has_tsf_review_label);
                }
                other => panic!("expected PullRequest detail, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch, got {other:?}"),
    }
}
