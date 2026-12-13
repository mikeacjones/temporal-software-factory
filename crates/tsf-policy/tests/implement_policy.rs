use std::collections::BTreeMap;

use serde_json::json;
use tsf_policy::config::ProjectsConfig;
use tsf_policy::implement::{
    MAX_DISCOVERIES_BYTES, MAX_DISCOVERIES_COUNT, MAX_PROMPT_PACKET_BYTES, PromptCommentInput,
    PromptDiscoveryInput, PromptPacketInput, QuotaPauseDecision, build_delivery_branch_name,
    build_implement_prompt_packet, clarification_marker, compute_issue_body_sha256,
    evaluate_quota_pause, parse_clarification_marker, render_clarification_comment,
    render_draft_pr_body,
};
use tsf_policy::mcp::{ChangeKind, CodeChangeProposal, NeedsClarificationProposal};
use tsf_policy::webhook::{
    RoutedWebhookDetail, WebhookRouteDecision, extract_factory_issue_number, route_github_webhook,
};

#[test]
fn prompt_packet_enforces_32k_total_8k_discoveries_and_strips_bot_status_comments() {
    let huge_body = format!("Implement feature X.\n\n{}", "spec-line ".repeat(1200));
    let comments = vec![
        PromptCommentInput {
            id: 1,
            author: "tsf-factory[bot]".into(),
            is_bot: true,
            body: "<!-- tsf-status-comment: workitem=workitem/mikeacjones/demo/issue/7 -->\n\nRunning check...".into(),
        },
        PromptCommentInput {
            id: 2,
            author: "mikeacjones".into(),
            is_bot: false,
            body: "Please make sure error messages include the failing field name.".into(),
        },
        PromptCommentInput {
            id: 3,
            author: "tsf-factory[bot]".into(),
            is_bot: true,
            body: "<!-- tsf-status-comment: workitem=workitem/mikeacjones/demo/issue/7 -->\n\nAnother WIP status".into(),
        },
    ];

    // 25 discoveries each ~600 bytes -> exceeds both MAX_DISCOVERIES_COUNT (20) and MAX_DISCOVERIES_BYTES (8 KiB)
    let discoveries: Vec<PromptDiscoveryInput> = (0..25)
        .map(|i| PromptDiscoveryInput {
            kind: "invariant".into(),
            repo: "mikeacjones/demo".into(),
            paths: vec![format!("src/mod_{i}.rs")],
            symbol: Some(format!("fn_{i}")),
            summary: format!("Discovery #{i}: {}", "detail ".repeat(85)),
        })
        .collect();

    let packet = build_implement_prompt_packet(&PromptPacketInput {
        owner: "mikeacjones".into(),
        repo: "demo".into(),
        issue_number: 7,
        title: "Add strict validation for widget config".into(),
        body: huge_body.clone(),
        comments,
        discoveries,
    });

    assert!(
        packet.markdown.len() <= MAX_PROMPT_PACKET_BYTES,
        "prompt packet must be <= 32 KiB, got {} bytes",
        packet.markdown.len()
    );
    assert!(
        packet.discoveries_bytes <= MAX_DISCOVERIES_BYTES,
        "discoveries section must be <= 8 KiB, got {} bytes",
        packet.discoveries_bytes
    );
    assert!(
        packet.included_discoveries <= MAX_DISCOVERIES_COUNT,
        "at most 20 discoveries allowed, got {}",
        packet.included_discoveries
    );
    assert!(packet.included_discoveries > 0);
    assert_eq!(packet.stripped_bot_comments, 2);
    assert_eq!(packet.included_comments, 1);
    assert!(packet.markdown.contains("Please make sure error messages include the failing field name."));
    assert!(!packet.markdown.contains("tsf-status-comment"));
    assert!(!packet.markdown.contains("Running check..."));
    assert_eq!(
        packet.issue_body_sha256,
        compute_issue_body_sha256(&huge_body)
    );
    assert_eq!(packet.issue_body_sha256.len(), 64);
}

#[test]
fn delivery_branch_name_formats_kebab_slug_and_round_trips_factory_issue_extractor() {
    let b1 = build_delivery_branch_name(42, "Fix: OAuth 2.0 Token Refresh & Retry!!", "tsf/");
    assert_eq!(b1, "tsf/issue-42-fix-oauth-2-0-token-refresh-retry");
    assert_eq!(extract_factory_issue_number(Some(&b1), None), Some(42));

    let b2 = build_delivery_branch_name(9, "   !!!   ", "tsf/");
    assert_eq!(b2, "tsf/issue-9-task");
    assert_eq!(extract_factory_issue_number(Some(&b2), None), Some(9));

    let long_title = "Very long ticket title that goes on and on past the reasonable branch slug ceiling to ensure truncation";
    let b3 = build_delivery_branch_name(123, long_title, "tsf/");
    assert!(b3.starts_with("tsf/issue-123-"));
    assert!(b3.len() <= "tsf/issue-123-".len() + 48);
    assert!(!b3.ends_with('-'));
    assert_eq!(extract_factory_issue_number(Some(&b3), None), Some(123));
}

#[test]
fn render_draft_pr_body_embeds_workitem_marker_closes_sections_and_rewrites_artifacts() {
    let proposal = CodeChangeProposal {
        pr_title: "feat: add widget validator".into(),
        summary_md: "Adds strict validation for widget config.".into(),
        evidence_md: "Tests pass.\n![UI before/after](tsf-artifact://abc123.png)".into(),
        merge_danger_md: "Low risk; isolated to config parser.".into(),
        change_kind: ChangeKind::NewFeature,
        review_replies: vec![],
    };
    let mut rewrites = BTreeMap::new();
    rewrites.insert(
        "abc123.png".into(),
        "https://raw.githubusercontent.com/mikeacjones/demo/_tsf-artifacts/pr-19/abc123.png".into(),
    );

    let body = render_draft_pr_body(42, &proposal, &rewrites);
    assert_eq!(extract_factory_issue_number(None, Some(&body)), Some(42));
    assert!(body.contains("<!-- tsf-workitem: issue/42 -->"));
    assert!(body.contains("Closes #42"));
    assert!(body.contains("## Summary"));
    assert!(body.contains("Adds strict validation for widget config."));
    assert!(body.contains("## Evidence"));
    assert!(body.contains("https://raw.githubusercontent.com/mikeacjones/demo/_tsf-artifacts/pr-19/abc123.png"));
    assert!(!body.contains("tsf-artifact://abc123.png"));
    assert!(body.contains("## Merge Danger"));
    assert!(body.contains("Low risk; isolated to config parser."));
}

#[test]
fn clarification_comment_and_marker_round_trip_prompt_rev_and_body_sha() {
    let sha = compute_issue_body_sha256("Original ticket spec");
    let proposal = NeedsClarificationProposal {
        question_md: "Should missing keys default to false or return an error?".into(),
        options: vec![
            "Default to false for backwards compatibility".into(),
            "Return a strict validation error".into(),
        ],
    };

    let comment = render_clarification_comment("mikeacjones", 3, &sha, &proposal);
    assert!(comment.contains("@mikeacjones"));
    assert!(comment.contains(&clarification_marker(3, &sha)));
    assert!(comment.contains("1. Default to false for backwards compatibility"));
    assert!(comment.contains("2. Return a strict validation error"));

    let parsed = parse_clarification_marker(&comment).expect("parse marker");
    assert_eq!(parsed, (3, sha));
}

#[test]
fn quota_pause_sleeps_under_24h_and_escalates_above_24h_or_missing_reset() {
    let max_24h = 24 * 60 * 60 * 1000;
    let now = 1_765_000_000_000;

    assert_eq!(
        evaluate_quota_pause(now, Some(now + 30_000), max_24h),
        QuotaPauseDecision::SleepUntil {
            wait_ms: 30_000,
            resume_at_ms: now + 30_000,
        }
    );

    assert_eq!(
        evaluate_quota_pause(now, Some(now + max_24h), max_24h),
        QuotaPauseDecision::SleepUntil {
            wait_ms: max_24h,
            resume_at_ms: now + max_24h,
        }
    );

    assert!(matches!(
        evaluate_quota_pause(now, Some(now + max_24h + 1), max_24h),
        QuotaPauseDecision::EscalateNeedsHuman { .. }
    ));

    assert!(matches!(
        evaluate_quota_pause(now, None, max_24h),
        QuotaPauseDecision::EscalateNeedsHuman { .. }
    ));
}

#[test]
fn webhook_routing_extracts_issue_label_ready_flag_body_sha_and_comment_body() {
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1
[[projects]]
project_id = "demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"
explore_auto_ready = false
[[projects.repos]]
owner = "mikeacjones"
name = "demo"
role = "primary"
"#,
    )
    .unwrap();

    let payload = json!({
        "action": "labeled",
        "label": { "name": "tsf:ready" },
        "issue": {
            "number": 17,
            "title": "Build widget",
            "body": "Exact issue body",
            "labels": [{ "name": "tsf:ready" }]
        },
        "repository": {
            "name": "demo",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" }
    });

    let decision = route_github_webhook("issues", &payload, &projects, "mikeacjones").unwrap();
    match decision {
        WebhookRouteDecision::Dispatch(d) => match d.detail {
            RoutedWebhookDetail::Issue {
                issue_number,
                label,
                has_tsf_ready_label,
                issue_body_sha256,
                ..
            } => {
                assert_eq!(issue_number, 17);
                assert_eq!(label.as_deref(), Some("tsf:ready"));
                assert!(has_tsf_ready_label);
                assert_eq!(
                    issue_body_sha256.as_deref(),
                    Some(compute_issue_body_sha256("Exact issue body").as_str())
                );
            }
            other => panic!("unexpected detail: {other:?}"),
        },
        other => panic!("expected dispatch, got {other:?}"),
    }

    let comment_payload = json!({
        "action": "created",
        "issue": {
            "number": 17,
            "body": "Exact issue body"
        },
        "comment": {
            "id": 99,
            "body": "Option 2 please!",
            "user": { "login": "mikeacjones" }
        },
        "repository": {
            "name": "demo",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" }
    });
    let comment_decision =
        route_github_webhook("issue_comment", &comment_payload, &projects, "mikeacjones").unwrap();
    match comment_decision {
        WebhookRouteDecision::Dispatch(d) => match d.detail {
            RoutedWebhookDetail::IssueComment {
                issue_number,
                comment_body,
                issue_body_sha256,
                is_bot_author,
                ..
            } => {
                assert_eq!(issue_number, 17);
                assert_eq!(comment_body.as_deref(), Some("Option 2 please!"));
                assert_eq!(
                    issue_body_sha256.as_deref(),
                    Some(compute_issue_body_sha256("Exact issue body").as_str())
                );
                assert!(!is_bot_author);
            }
            other => panic!("unexpected detail: {other:?}"),
        },
        other => panic!("expected dispatch, got {other:?}"),
    }
}

#[test]
fn standalone_pr_screenshot_update_preserves_human_pr_body_without_injecting_closes_or_issue_marker() {
    use tsf_policy::implement::append_standalone_pr_screenshots_body;

    let human_body = "## Human PR\n\nFixes crash in SwiftUI list when scrolling fast.";
    let proposal1 = CodeChangeProposal {
        pr_title: "fix: guard index in SwiftUI list".into(),
        summary_md: "Added bounds check.".into(),
        evidence_md: "Verified in Simulator:\n![After fix](tsf-artifact://shot1.png)".into(),
        merge_danger_md: "Low risk.".into(),
        change_kind: ChangeKind::Bugfix,
        review_replies: vec![],
    };
    let mut rewrites1 = BTreeMap::new();
    rewrites1.insert(
        "shot1.png".into(),
        "https://raw.githubusercontent.com/mikeacjones/IronPath/_tsf-artifacts/pr-12/shot1.png"
            .into(),
    );

    let updated1 = append_standalone_pr_screenshots_body(human_body, &proposal1, &rewrites1);
    assert!(updated1.starts_with(human_body));
    assert!(!updated1.contains("Closes #"));
    assert!(!updated1.contains("tsf-workitem: issue/"));
    assert_eq!(extract_factory_issue_number(None, Some(&updated1)), None);
    assert!(
        updated1.contains(
            "https://raw.githubusercontent.com/mikeacjones/IronPath/_tsf-artifacts/pr-12/shot1.png"
        )
    );
    assert!(!updated1.contains("tsf-artifact://shot1.png"));

    // Second rework round replaces the appended TSF evidence block idempotently instead of duplicating it.
    let mut proposal2 = proposal1;
    proposal2.evidence_md = "Updated Simulator capture:\n![Round 2](tsf-artifact://shot2.png)".into();
    let mut rewrites2 = BTreeMap::new();
    rewrites2.insert(
        "shot2.png".into(),
        "https://raw.githubusercontent.com/mikeacjones/IronPath/_tsf-artifacts/pr-12/shot2.png"
            .into(),
    );
    let updated2 = append_standalone_pr_screenshots_body(&updated1, &proposal2, &rewrites2);
    assert!(updated2.starts_with(human_body));
    assert!(!updated2.contains("shot1.png"));
    assert!(updated2.contains("shot2.png"));
    assert!(!updated2.contains("Closes #"));
}

#[test]
fn implement_prompt_includes_repo_checks_and_time_budget_guidance() {
    use tsf_policy::implement::{PromptCheckInput, build_implement_prompt_packet_with_checks};

    let packet = build_implement_prompt_packet_with_checks(
        &PromptPacketInput {
            owner: "mikeacjones".into(),
            repo: "temporal-sdk-zig".into(),
            issue_number: 717,
            title: "Optimize worker polling".into(),
            body: "Refactor worker polling loop.".into(),
            comments: vec![],
            discoveries: vec![],
        },
        &[
            PromptCheckInput {
                name: "format".into(),
                cmd: "zig fmt --check src/".into(),
            },
            PromptCheckInput {
                name: "unit-debug".into(),
                cmd: "zig build test".into(),
            },
            PromptCheckInput {
                name: "unit-release-safe".into(),
                cmd: "zig build test -Doptimize=ReleaseSafe".into(),
            },
        ],
    );

    assert!(packet.markdown.len() <= MAX_PROMPT_PACKET_BYTES);
    assert!(packet.markdown.contains("Verification & Time-Budget Guidance"));
    assert!(packet.markdown.contains("tsf/check"));
    assert!(packet.markdown.contains("`format`: `zig fmt --check src/`"));
    assert!(packet.markdown.contains("`unit-debug`: `zig build test`"));
    assert!(
        packet
            .markdown
            .contains("`unit-release-safe`: `zig build test -Doptimize=ReleaseSafe`")
    );
    assert!(packet.markdown.contains("-Dtest-filter"));
    assert!(packet.markdown.contains("ReleaseSafe"));
    assert!(packet.markdown.contains("mcp__tsf__submit_proposal"));
}
