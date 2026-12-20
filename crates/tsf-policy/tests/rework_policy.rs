use serde_json::json;
use tsf_policy::config::{
    AutonomyMode, ProjectEntry, ProjectRepoEntry, ProjectsConfig, RepoRole, ScheduledTicketPolicy,
};
use tsf_policy::implement::{
    MAX_DISCOVERIES_BYTES, MAX_PROMPT_PACKET_BYTES, PromptCommentInput, PromptDiscoveryInput,
};
use tsf_policy::mcp::ReviewFinding;
use tsf_policy::rework::{
    ActiveFailurePacket, CoalescedReviewComment, MAX_PRIOR_ATTEMPT_ROLLUPS, PriorAttemptRollup,
    ReworkOrigin, ReworkPromptInput, build_rework_prompt_packet,
};
use tsf_policy::webhook::{RoutedWebhookDetail, WebhookRouteDecision, route_github_webhook};
use tsf_policy::workitem::{BlockerCloseReason, DEFAULT_OPERATOR_LOGIN};

fn sample_projects() -> ProjectsConfig {
    ProjectsConfig {
        version: 1,
        projects: vec![ProjectEntry {
            project_id: "temporal-sdk-zig".into(),
            enabled: true,
            autonomy_mode: AutonomyMode::HumanMerge,
            max_timeout_minutes: 30,
            max_concurrent_workitems: 2,
            explore_auto_ready: false,
            schedules_enabled: false,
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
        }],
    }
}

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
        prior_attempts: vec![],
        discoveries: vec![],
    });
    assert!(conflict_packet.markdown.contains("base-sha-new"));
    assert!(conflict_packet.markdown.contains("src/client.zig"));
    assert!(conflict_packet.markdown.contains("NeedsClarification"));
}

#[test]
fn webhook_routing_extracts_issue_close_state_reason_pr_mergeable_and_review_body() {
    let projects = sample_projects();

    for (raw_reason, expected) in [
        (json!("completed"), BlockerCloseReason::Completed),
        (json!(null), BlockerCloseReason::Completed),
        (json!("not_planned"), BlockerCloseReason::NotPlanned),
        (json!("duplicate"), BlockerCloseReason::Duplicate),
    ] {
        let payload = json!({
            "action": "closed",
            "repository": {
                "name": "temporal-sdk-zig",
                "owner": { "login": "mikeacjones" }
            },
            "sender": { "login": "mikeacjones" },
            "issue": {
                "number": 10,
                "state": "closed",
                "state_reason": raw_reason,
                "body": "Blocker body",
                "labels": []
            }
        });
        let routed = route_github_webhook("issues", &payload, &projects, DEFAULT_OPERATOR_LOGIN)
            .expect("route closed issue");
        let WebhookRouteDecision::Dispatch(dispatch) = routed else {
            panic!("expected Dispatch, got {routed:?}");
        };
        let RoutedWebhookDetail::Issue { close_reason, .. } = dispatch.detail else {
            panic!("expected Issue detail");
        };
        assert_eq!(close_reason, Some(expected));
    }

    let pr_payload = json!({
        "action": "synchronize",
        "repository": {
            "name": "temporal-sdk-zig",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" },
        "pull_request": {
            "number": 12,
            "draft": true,
            "mergeable": false,
            "body": "<!-- tsf-workitem: issue/11 -->",
            "head": { "ref": "tsf/issue-11-zig-client", "sha": "abc123" },
            "base": { "ref": "main", "sha": "def456" },
            "labels": []
        }
    });
    let pr_routed = route_github_webhook(
        "pull_request",
        &pr_payload,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    )
    .expect("route PR");
    let WebhookRouteDecision::Dispatch(pr_dispatch) = pr_routed else {
        panic!("expected PR Dispatch");
    };
    let RoutedWebhookDetail::PullRequest { mergeable, .. } = pr_dispatch.detail else {
        panic!("expected PullRequest detail");
    };
    assert_eq!(mergeable, Some(false));

    let rev_payload = json!({
        "action": "submitted",
        "repository": {
            "name": "temporal-sdk-zig",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" },
        "pull_request": {
            "number": 12,
            "body": "<!-- tsf-workitem: issue/11 -->",
            "head": { "ref": "tsf/issue-11-zig-client", "sha": "abc123" }
        },
        "review": {
            "id": 777,
            "state": "changes_requested",
            "body": "Please fix allocator leak."
        }
    });
    let rev_routed = route_github_webhook(
        "pull_request_review",
        &rev_payload,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    )
    .expect("route PR review");
    let WebhookRouteDecision::Dispatch(rev_dispatch) = rev_routed else {
        panic!("expected PR review Dispatch");
    };
    let RoutedWebhookDetail::PullRequestReview {
        review_id,
        state,
        body,
        ..
    } = rev_dispatch.detail
    else {
        panic!("expected PullRequestReview detail");
    };
    assert_eq!(review_id, 777);
    assert_eq!(state.as_deref(), Some("changes_requested"));
    assert_eq!(body.as_deref(), Some("Please fix allocator leak."));
}
