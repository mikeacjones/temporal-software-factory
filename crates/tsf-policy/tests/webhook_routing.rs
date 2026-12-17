use std::net::IpAddr;

use serde_json::json;
use tsf_policy::config::ProjectsConfig;
use tsf_policy::webhook::{
    CidrAllowlist, RoutedWebhookDetail, WebhookDropReason, WebhookRouteDecision,
    extract_factory_issue_number, is_trusted_webhook_proxy, route_github_webhook,
};
use tsf_policy::workitem::{DEFAULT_OPERATOR_LOGIN, SlashCommand, WorkItemKind};

fn sample_projects() -> ProjectsConfig {
    ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "demo-multi"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-primary"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-companion"
role = "companion_working"

[[projects]]
project_id = "paused-proj"
enabled = false
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "paused-repo"
role = "primary"
"#,
    )
    .expect("valid sample projects.toml")
}

#[test]
fn cidr_allowlist_permits_loopback_wireguard_and_lan_and_denies_bridges_and_wan() {
    let allowlist = CidrAllowlist::from_strings(&[
        "127.0.0.0/8".into(),
        "192.168.3.0/24".into(),
        "192.168.1.0/24".into(),
    ])
    .expect("valid CIDRs");

    // Allowed: loopback, WireGuard, home LAN, and IPv4-mapped IPv6 equivalents
    assert!(allowlist.contains("127.0.0.1".parse::<IpAddr>().unwrap()));
    assert!(allowlist.contains("127.0.1.99".parse::<IpAddr>().unwrap()));
    assert!(allowlist.contains("192.168.3.42".parse::<IpAddr>().unwrap()));
    assert!(allowlist.contains("192.168.1.201".parse::<IpAddr>().unwrap()));
    assert!(allowlist.contains("::ffff:192.168.1.240".parse::<IpAddr>().unwrap()));

    // Denied: OrbStack container bridges, Docker bridges, WAN
    assert!(!allowlist.contains("192.168.138.2".parse::<IpAddr>().unwrap()));
    assert!(!allowlist.contains("192.168.139.15".parse::<IpAddr>().unwrap()));
    assert!(!allowlist.contains("172.17.0.2".parse::<IpAddr>().unwrap()));
    assert!(!allowlist.contains("203.0.113.10".parse::<IpAddr>().unwrap()));
    assert!(!allowlist.contains("8.8.8.8".parse::<IpAddr>().unwrap()));
}

#[test]
fn trusted_webhook_proxy_matches_exact_ips_including_ipv4_mapped_ipv6() {
    let proxies = vec!["127.0.0.1".to_string(), "192.168.1.240".to_string()];

    assert!(is_trusted_webhook_proxy(
        "127.0.0.1".parse().unwrap(),
        &proxies
    ));
    assert!(is_trusted_webhook_proxy(
        "192.168.1.240".parse().unwrap(),
        &proxies
    ));
    assert!(is_trusted_webhook_proxy(
        "::ffff:192.168.1.240".parse().unwrap(),
        &proxies
    ));

    // Other hosts on same LAN, container bridges, and WAN must be rejected
    assert!(!is_trusted_webhook_proxy(
        "192.168.1.201".parse().unwrap(),
        &proxies
    ));
    assert!(!is_trusted_webhook_proxy(
        "192.168.139.5".parse().unwrap(),
        &proxies
    ));
    assert!(!is_trusted_webhook_proxy(
        "198.51.100.2".parse().unwrap(),
        &proxies
    ));
}

#[test]
fn extracts_factory_issue_number_from_branch_or_body_marker() {
    assert_eq!(
        extract_factory_issue_number(Some("tsf/issue-42-add-ingress"), None),
        Some(42)
    );
    assert_eq!(
        extract_factory_issue_number(Some("tsf/issue-7"), None),
        Some(7)
    );
    assert_eq!(
        extract_factory_issue_number(
            Some("feat/human-branch"),
            Some("Implements feature\n\n<!-- tsf-workitem: issue/99 -->\nCloses #99")
        ),
        Some(99)
    );
    assert_eq!(
        extract_factory_issue_number(Some("feat/human-branch"), Some("Just a human PR")),
        None
    );
    assert_eq!(
        extract_factory_issue_number(Some("tsf/issue-0-invalid"), None),
        None
    );
    assert_eq!(
        extract_factory_issue_number(Some("tsf/issue-42abc"), None),
        None
    );
}

#[test]
fn routes_issues_events_to_primary_issue_workflow_and_acknowledges_ping() {
    let projects = sample_projects();

    let ping = json!({
        "zen": "Non-blocking is better than blocking.",
        "hook_id": 12345
    });
    assert_eq!(
        route_github_webhook("ping", &ping, &projects, DEFAULT_OPERATOR_LOGIN).unwrap(),
        WebhookRouteDecision::AcknowledgePing {
            zen: Some("Non-blocking is better than blocking.".into()),
            hook_id: Some(12345),
        }
    );

    for action in ["opened", "reopened", "labeled", "unlabeled", "edited", "closed"] {
        let payload = json!({
            "action": action,
            "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
            "issue": { "number": 17, "body": "Fix bug" },
            "sender": { "login": "mikeacjones" }
        });
        let decision =
            route_github_webhook("issues", &payload, &projects, DEFAULT_OPERATOR_LOGIN).unwrap();
        match decision {
            WebhookRouteDecision::Dispatch(d) => {
                assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/issue/17");
                assert_eq!(d.project_id, "demo-multi");
                assert_eq!(d.owner, "mikeacjones");
                assert_eq!(d.repo, "demo-primary");
                assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
                assert_eq!(d.action.as_deref(), Some(action));
                assert!(matches!(
                    d.detail,
                    RoutedWebhookDetail::Issue { issue_number: 17, .. }
                ));
            }
            other => panic!("expected Dispatch for issues.{action}, got {other:?}"),
        }
    }
}

#[test]
fn drops_unenrolled_and_paused_repositories_quietly() {
    let projects = sample_projects();

    let unenrolled = json!({
        "action": "opened",
        "repository": { "name": "unknown-repo", "owner": { "login": "mikeacjones" } },
        "issue": { "number": 1 }
    });
    assert_eq!(
        route_github_webhook("issues", &unenrolled, &projects, DEFAULT_OPERATOR_LOGIN).unwrap(),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnenrolledOrPausedRepo,
        }
    );

    let paused = json!({
        "action": "labeled",
        "repository": { "name": "paused-repo", "owner": { "login": "mikeacjones" } },
        "issue": { "number": 5 }
    });
    assert_eq!(
        route_github_webhook("issues", &paused, &projects, DEFAULT_OPERATOR_LOGIN).unwrap(),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnenrolledOrPausedRepo,
        }
    );
}

#[test]
fn routes_factory_pr_on_companion_repo_to_primary_issue_and_standalone_pr_to_pr_workflow() {
    let projects = sample_projects();

    // Factory PR opened on companion_working repo with branch tsf/issue-27-ingress
    let factory_pr = json!({
        "action": "synchronize",
        "repository": { "name": "demo-companion", "owner": { "login": "mikeacjones" } },
        "pull_request": {
            "number": 88,
            "body": "Companion changes",
            "head": { "ref": "tsf/issue-27-ingress", "sha": "abc1234" }
        },
        "sender": { "login": "tsf-factory[bot]" }
    });
    let decision =
        route_github_webhook("pull_request", &factory_pr, &projects, DEFAULT_OPERATOR_LOGIN)
            .unwrap();
    match decision {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/issue/27");
            assert_eq!(d.owner, "mikeacjones");
            assert_eq!(d.repo, "demo-primary");
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
        }
        other => panic!("expected factory PR to route to primary issue workflow, got {other:?}"),
    }

    // Standalone ticketless human PR
    let human_pr = json!({
        "action": "opened",
        "repository": { "name": "demo-companion", "owner": { "login": "mikeacjones" } },
        "pull_request": {
            "number": 91,
            "body": "Quick typo fix",
            "head": { "ref": "fix-typo", "sha": "def5678" }
        },
        "sender": { "login": "mikeacjones" }
    });
    let decision =
        route_github_webhook("pull_request", &human_pr, &projects, DEFAULT_OPERATOR_LOGIN).unwrap();
    match decision {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-companion/pr/91");
            assert_eq!(d.owner, "mikeacjones");
            assert_eq!(d.repo, "demo-companion");
            assert_eq!(d.workitem_kind, WorkItemKind::PrReview);
        }
        other => panic!("expected human PR to route to standalone pr workflow, got {other:?}"),
    }
}

#[test]
fn routes_pull_request_review_submitted_by_review_id_and_ignores_standalone_review_comments() {
    let projects = sample_projects();

    // Standalone pull_request_review_comment.created MUST be strictly ignored
    let review_comment = json!({
        "action": "created",
        "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
        "pull_request": {
            "number": 12,
            "head": { "ref": "tsf/issue-4-fix" }
        },
        "comment": { "id": 555, "body": "nit" }
    });
    assert_eq!(
        route_github_webhook(
            "pull_request_review_comment",
            &review_comment,
            &projects,
            DEFAULT_OPERATOR_LOGIN
        )
        .unwrap(),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredStandaloneReviewComment,
        }
    );

    // pull_request_review.submitted coalesces by review.id and routes to owning issue workflow
    let review_submitted = json!({
        "action": "submitted",
        "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
        "review": { "id": 9001, "state": "changes_requested" },
        "pull_request": {
            "number": 12,
            "body": "<!-- tsf-workitem: issue/4 -->",
            "head": { "ref": "custom-branch" }
        },
        "sender": { "login": "mikeacjones" }
    });
    let decision = route_github_webhook(
        "pull_request_review",
        &review_submitted,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    )
    .unwrap();
    match decision {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/issue/4");
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
            assert_eq!(
                d.detail,
                RoutedWebhookDetail::PullRequestReview {
                    pr_number: 12,
                    review_id: 9001,
                    state: Some("changes_requested".into()),
                    body: None,
                    linked_issue: Some(4),
                }
            );
        }
        other => panic!("expected review submitted dispatch, got {other:?}"),
    }
}

#[test]
fn routes_issue_comment_slash_commands_strictly_for_mikeacjones_and_resolves_factory_pr_comments() {
    let projects = sample_projects();

    // Authorized /tsf rework on a factory PR (marker in issue.body)
    let auth_pr_cmd = json!({
        "action": "created",
        "repository": { "name": "demo-companion", "owner": { "login": "mikeacjones" } },
        "issue": {
            "number": 33,
            "body": "Work summary\n<!-- tsf-workitem: issue/15 -->",
            "pull_request": { "url": "https://api.github.com/repos/mikeacjones/demo-companion/pulls/33" }
        },
        "comment": {
            "id": 777,
            "body": "/tsf rework tighten CIDR validation",
            "user": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" }
    });
    let decision =
        route_github_webhook("issue_comment", &auth_pr_cmd, &projects, DEFAULT_OPERATOR_LOGIN)
            .unwrap();
    match decision {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/issue/15");
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
            assert!(matches!(
                d.detail,
                RoutedWebhookDetail::IssueComment {
                    issue_number: 33,
                    comment_id: Some(777),
                    is_pr_comment: true,
                    linked_issue: Some(15),
                    slash_command: Some(SlashCommand::Rework {
                        instructions: Some(ref instr),
                    }),
                    is_bot_author: false,
                    ..
                } if instr == "tighten CIDR validation"
            ));
        }
        other => panic!("expected authorized /tsf rework dispatch, got {other:?}"),
    }

    // Unauthorized author attempting /tsf command MUST be rejected/dropped
    let unauth_cmd = json!({
        "action": "created",
        "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
        "issue": { "number": 15, "body": "Ticket body" },
        "comment": {
            "id": 778,
            "body": "/tsf retry",
            "user": { "login": "random-stranger" }
        },
        "sender": { "login": "random-stranger" }
    });
    assert_eq!(
        route_github_webhook("issue_comment", &unauth_cmd, &projects, DEFAULT_OPERATOR_LOGIN)
            .unwrap(),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnauthorizedSlashCommand {
                author: "random-stranger".into(),
            }
        }
    );

    // Standalone human PR comment without factory marker routes to PR workflow
    let standalone_pr_comment = json!({
        "action": "created",
        "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
        "issue": {
            "number": 44,
            "body": "Human PR without workitem marker",
            "pull_request": { "url": "https://api.github.com/repos/mikeacjones/demo-primary/pulls/44" }
        },
        "comment": {
            "id": 779,
            "body": "/tsf review",
            "user": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" }
    });
    let decision = route_github_webhook(
        "issue_comment",
        &standalone_pr_comment,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    )
    .unwrap();
    match decision {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/pr/44");
            assert_eq!(d.workitem_kind, WorkItemKind::PrReview);
        }
        other => panic!("expected standalone PR comment dispatch, got {other:?}"),
    }
}

#[test]
fn routes_check_run_and_check_suite_rerequested_to_factory_issue_or_standalone_pr() {
    let projects = sample_projects();

    let factory_check_run = json!({
        "action": "rerequested",
        "repository": { "name": "demo-companion", "owner": { "login": "mikeacjones" } },
        "check_run": {
            "name": "tsf/check",
            "head_sha": "deadbeef",
            "check_suite": { "head_branch": "tsf/issue-61-ci-gate" },
            "pull_requests": [{ "number": 102, "head": { "ref": "tsf/issue-61-ci-gate" } }]
        },
        "sender": { "login": "mikeacjones" }
    });
    let decision = route_github_webhook(
        "check_run",
        &factory_check_run,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    )
    .unwrap();
    match decision {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/issue/61");
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
        }
        other => panic!("expected factory check_run dispatch, got {other:?}"),
    }

    let standalone_check_suite = json!({
        "action": "rerequested",
        "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
        "check_suite": {
            "head_branch": "feat/human-work",
            "head_sha": "cafebabe",
            "pull_requests": [{ "number": 205, "head": { "ref": "feat/human-work" } }]
        },
        "sender": { "login": "mikeacjones" }
    });
    let decision = route_github_webhook(
        "check_suite",
        &standalone_check_suite,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    )
    .unwrap();
    match decision {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/pr/205");
            assert_eq!(d.workitem_kind, WorkItemKind::PrReview);
        }
        other => panic!("expected standalone check_suite dispatch, got {other:?}"),
    }

    // Non-rerequested check_run actions are ignored
    let completed_check = json!({
        "action": "completed",
        "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
        "check_run": { "name": "tsf/check", "head_sha": "deadbeef" }
    });
    assert_eq!(
        route_github_webhook("check_run", &completed_check, &projects, DEFAULT_OPERATOR_LOGIN)
            .unwrap(),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredAction {
                event_type: "check_run".into(),
                action: "completed".into(),
            }
        }
    );
}

#[test]
fn drops_all_webhooks_from_passive_public_release_repo_without_colliding_with_primary() {
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "spokenshelf"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "audiobookshelf-ios"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "SpokenShelf"
role = "public_release"

[projects.public_sanitization]
include_paths = ["SpokenShelf/**", "project.yml"]
public_owned_paths = ["LICENSE", "README.md"]
forbidden_patterns = ["audiobookshelf-ios", ".tsf.toml"]
public_pages_urls = ["https://mikeacjones.github.io/SpokenShelf/"]
ingest_public_issues = false
"#,
    )
    .expect("valid spokenshelf projects.toml");

    let cases: Vec<(&str, serde_json::Value)> = vec![
        (
            "issues",
            json!({
                "action": "opened",
                "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 1, "body": "Public user report" },
                "sender": { "login": "public-user" }
            }),
        ),
        (
            "pull_request",
            json!({
                "action": "opened",
                "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
                "pull_request": {
                    "number": 2,
                    "body": "<!-- tsf-workitem: issue/1 -->",
                    "head": { "ref": "tsf/issue-1-collision", "sha": "abc123" }
                },
                "sender": { "login": "public-user" }
            }),
        ),
        (
            "issue_comment",
            json!({
                "action": "created",
                "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
                "issue": { "number": 1, "body": "Public report" },
                "comment": { "id": 10, "body": "/tsf retry", "user": { "login": "mikeacjones" } },
                "sender": { "login": "mikeacjones" }
            }),
        ),
        (
            "pull_request_review",
            json!({
                "action": "submitted",
                "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
                "review": { "id": 20, "state": "changes_requested" },
                "pull_request": { "number": 2, "head": { "ref": "tsf/issue-1-collision" } },
                "sender": { "login": "mikeacjones" }
            }),
        ),
        (
            "check_run",
            json!({
                "action": "rerequested",
                "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
                "check_run": {
                    "name": "tsf/check",
                    "head_sha": "abc123",
                    "check_suite": { "head_branch": "tsf/issue-1-collision" },
                    "pull_requests": [{ "number": 2, "head": { "ref": "tsf/issue-1-collision" } }]
                },
                "sender": { "login": "mikeacjones" }
            }),
        ),
        (
            "check_suite",
            json!({
                "action": "rerequested",
                "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
                "check_suite": {
                    "head_branch": "tsf/issue-1-collision",
                    "head_sha": "abc123",
                    "pull_requests": [{ "number": 2, "head": { "ref": "tsf/issue-1-collision" } }]
                },
                "sender": { "login": "mikeacjones" }
            }),
        ),
    ];

    for (event_type, payload) in cases {
        let decision =
            route_github_webhook(event_type, &payload, &projects, DEFAULT_OPERATOR_LOGIN).unwrap();
        assert_eq!(
            decision,
            WebhookRouteDecision::Drop {
                reason: WebhookDropReason::PassivePublicReleaseRepo,
            },
            "expected SpokenShelf {event_type} webhook to be quietly dropped"
        );
    }

    // Confirm primary repo issue #1 still routes cleanly to audiobookshelf-ios
    let primary_issue = json!({
        "action": "opened",
        "repository": { "name": "audiobookshelf-ios", "owner": { "login": "mikeacjones" } },
        "issue": { "number": 1, "body": "Primary ticket" },
        "sender": { "login": "mikeacjones" }
    });
    match route_github_webhook("issues", &primary_issue, &projects, DEFAULT_OPERATOR_LOGIN).unwrap()
    {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(
                d.workflow_id,
                "workitem/mikeacjones/audiobookshelf-ios/issue/1"
            );
        }
        other => panic!("expected primary repo issue to dispatch, got {other:?}"),
    }
}

#[test]
fn drops_app_level_webhooks_without_repository_field_quietly() {
    let projects = sample_projects();
    for event_type in [
        "installation",
        "installation_repositories",
        "github_app_authorization",
        "meta",
    ] {
        let payload = json!({
            "action": "created",
            "installation": { "id": 191003869 },
            "sender": { "login": "mikeacjones" }
        });
        assert_eq!(
            route_github_webhook(event_type, &payload, &projects, DEFAULT_OPERATOR_LOGIN).unwrap(),
            WebhookRouteDecision::Drop {
                reason: WebhookDropReason::UnsupportedEvent {
                    event_type: event_type.into(),
                }
            },
            "app-level {event_type} webhook without repository field should drop quietly"
        );
    }
}

#[test]
fn companion_repo_webhooks_preserve_source_owner_and_repo_distinct_from_primary_workitem() {
    let projects = sample_projects();
    let companion_pr = json!({
        "action": "opened",
        "repository": { "name": "demo-companion", "owner": { "login": "mikeacjones" } },
        "pull_request": {
            "number": 88,
            "body": "<!-- tsf-workitem: issue/27 -->",
            "head": { "ref": "tsf/issue-27-companion", "sha": "comp_sha_88" },
            "base": { "sha": "comp_base_00" }
        },
        "sender": { "login": "mikeacjones" }
    });
    match route_github_webhook("pull_request", &companion_pr, &projects, DEFAULT_OPERATOR_LOGIN)
        .unwrap()
    {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/issue/27");
            assert_eq!(d.owner, "mikeacjones");
            assert_eq!(d.repo, "demo-primary");
            assert_eq!(d.source_owner, "mikeacjones");
            assert_eq!(d.source_repo_name, "demo-companion");
            assert!(d.is_companion_source());
        }
        other => panic!("expected companion PR dispatch, got {other:?}"),
    }

    let primary_pr = json!({
        "action": "opened",
        "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
        "pull_request": {
            "number": 12,
            "body": "<!-- tsf-workitem: issue/27 -->",
            "head": { "ref": "tsf/issue-27-primary", "sha": "prim_sha_12" },
            "base": { "sha": "prim_base_00" }
        },
        "sender": { "login": "mikeacjones" }
    });
    match route_github_webhook("pull_request", &primary_pr, &projects, DEFAULT_OPERATOR_LOGIN)
        .unwrap()
    {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.source_owner, "mikeacjones");
            assert_eq!(d.source_repo_name, "demo-primary");
            assert!(!d.is_companion_source());
        }
        other => panic!("expected primary PR dispatch, got {other:?}"),
    }
}

#[test]
fn routes_public_issue_intake_release_tags_and_release_pr_merges_while_blocking_public_bot_actions()
{
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "audiobookshelf-ios"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "audiobookshelf-ios"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "SpokenShelf"
role = "public_release"

[projects.public_sanitization]
include_paths = ["SpokenShelf/**", "project.yml"]
public_owned_paths = ["LICENSE", "README.md", "changelog.md"]
forbidden_patterns = ["audiobookshelf-ios", ".tsf.toml"]
public_pages_urls = ["https://mikeacjones.github.io/SpokenShelf/"]
ingest_public_issues = true
"#,
    )
    .expect("valid paired project config");

    // 1. Public issue `opened` on SpokenShelf routes to dedicated public-intake workflow on primary
    let pub_issue = json!({
        "action": "opened",
        "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
        "issue": {
            "number": 1,
            "title": "Audio stops after CarPlay handoff",
            "body": "Steps to reproduce...",
            "user": { "login": "external-user" }
        },
        "sender": { "login": "external-user" }
    });
    match route_github_webhook("issues", &pub_issue, &projects, DEFAULT_OPERATOR_LOGIN).unwrap() {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(
                d.workflow_id,
                "workitem/mikeacjones/audiobookshelf-ios/public-intake/mikeacjones/SpokenShelf/issue/1"
            );
            assert_eq!(d.owner, "mikeacjones");
            assert_eq!(d.repo, "audiobookshelf-ios");
            assert_eq!(d.source_owner, "mikeacjones");
            assert_eq!(d.source_repo_name, "SpokenShelf");
            assert_eq!(d.workitem_kind, WorkItemKind::PublicRelease);
            assert_eq!(
                d.detail,
                RoutedWebhookDetail::PublicIssueIntake {
                    public_issue_number: 1,
                    title: "Audio stops after CarPlay handoff".into(),
                    body: "Steps to reproduce...".into(),
                    author_login: "external-user".into(),
                    latest_comment: None,
                }
            );
        }
        other => panic!("expected PublicIssueIntake dispatch, got {other:?}"),
    }

    // 2. Normal public issue comment routes as supplemental update candidate, whereas `/tsf retry`
    //    or external PRs / check_run / fork release-branch PRs on SpokenShelf drop passively.
    let pub_comment = json!({
        "action": "created",
        "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
        "issue": {
            "number": 1,
            "title": "Audio stops after CarPlay handoff",
            "body": "Steps to reproduce...",
            "user": { "login": "external-user" }
        },
        "comment": {
            "id": 91,
            "body": "Happens on iOS 27.2 as well.",
            "user": { "login": "external-user" }
        },
        "sender": { "login": "external-user" }
    });
    match route_github_webhook("issue_comment", &pub_comment, &projects, DEFAULT_OPERATOR_LOGIN)
        .unwrap()
    {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(
                d.workflow_id,
                "workitem/mikeacjones/audiobookshelf-ios/public-intake/mikeacjones/SpokenShelf/issue/1"
            );
            assert!(matches!(
                d.detail,
                RoutedWebhookDetail::PublicIssueIntake {
                    public_issue_number: 1,
                    latest_comment: Some(ref c),
                    ..
                } if c == "Happens on iOS 27.2 as well."
            ));
        }
        other => panic!("expected PublicIssueIntake comment dispatch, got {other:?}"),
    }

    let slash_on_public = json!({
        "action": "created",
        "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
        "issue": { "number": 1, "title": "T", "body": "B" },
        "comment": { "id": 92, "body": "/tsf retry", "user": { "login": "mikeacjones" } },
        "sender": { "login": "mikeacjones" }
    });
    assert_eq!(
        route_github_webhook("issue_comment", &slash_on_public, &projects, DEFAULT_OPERATOR_LOGIN)
            .unwrap(),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::PassivePublicReleaseRepo,
        }
    );

    let spoofed_fork_release_close = json!({
        "action": "closed",
        "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
        "pull_request": {
            "number": 5,
            "title": "Release 1.2.0",
            "merged": false,
            "head": {
                "ref": "release/v1.2.0",
                "repo": { "full_name": "attacker/SpokenShelf" }
            }
        },
        "sender": { "login": "attacker" }
    });
    assert_eq!(
        route_github_webhook(
            "pull_request",
            &spoofed_fork_release_close,
            &projects,
            DEFAULT_OPERATOR_LOGIN
        )
        .unwrap(),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::PassivePublicReleaseRepo,
        }
    );

    // 3. Verified SemVer tag `v1.2.0` pushed on primary routes to `workitem/.../release/v1.2.0`
    let tag_push = json!({
        "ref": "refs/tags/v1.2.0",
        "after": "9988776655443322110099887766554433221100",
        "deleted": false,
        "repository": { "name": "audiobookshelf-ios", "owner": { "login": "mikeacjones" } },
        "sender": { "login": "mikeacjones" }
    });
    match route_github_webhook("push", &tag_push, &projects, DEFAULT_OPERATOR_LOGIN).unwrap() {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(
                d.workflow_id,
                "workitem/mikeacjones/audiobookshelf-ios/release/v1.2.0"
            );
            assert_eq!(d.workitem_kind, WorkItemKind::PublicRelease);
            assert_eq!(
                d.detail,
                RoutedWebhookDetail::PublicReleaseTag {
                    tag: "v1.2.0".into(),
                    target_sha: Some("9988776655443322110099887766554433221100".into()),
                }
            );
        }
        other => panic!("expected PublicReleaseTag dispatch, got {other:?}"),
    }

    // 4. Merged `Release 1.2.0` PR on SpokenShelf routes back to `workitem/.../release/v1.2.0` (Step 2)
    let release_pr_merged = json!({
        "action": "closed",
        "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
        "pull_request": {
            "number": 14,
            "title": "Release 1.2.0",
            "merged": true,
            "merge_commit_sha": "aabbccddeeff00112233445566778899aabbccdd",
            "head": {
                "ref": "release/v1.2.0",
                "sha": "1122334455667788990011223344556677889900",
                "repo": { "full_name": "mikeacjones/SpokenShelf" }
            }
        },
        "sender": { "login": "mikeacjones" }
    });
    match route_github_webhook(
        "pull_request",
        &release_pr_merged,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    )
    .unwrap()
    {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(
                d.workflow_id,
                "workitem/mikeacjones/audiobookshelf-ios/release/v1.2.0"
            );
            assert_eq!(d.owner, "mikeacjones");
            assert_eq!(d.repo, "audiobookshelf-ios");
            assert_eq!(d.source_repo_name, "SpokenShelf");
            assert_eq!(d.workitem_kind, WorkItemKind::PublicRelease);
            assert_eq!(
                d.detail,
                RoutedWebhookDetail::PublicReleasePrClosed {
                    tag: "v1.2.0".into(),
                    pr_number: 14,
                    merged: true,
                    merge_commit_sha: Some("aabbccddeeff00112233445566778899aabbccdd".into()),
                }
            );
        }
        other => panic!("expected PublicReleasePrClosed dispatch, got {other:?}"),
    }

    // Missing/null `merge_commit_sha` MUST remain `None` (NEVER fall back to `pull_request.head.sha`).
    let release_pr_missing_merge_sha = json!({
        "action": "closed",
        "repository": { "name": "SpokenShelf", "owner": { "login": "mikeacjones" } },
        "pull_request": {
            "number": 15,
            "title": "Release 1.2.0",
            "merged": true,
            "merge_commit_sha": null,
            "head": {
                "ref": "release/v1.2.0",
                "sha": "1122334455667788990011223344556677889900",
                "repo": { "full_name": "mikeacjones/SpokenShelf" }
            }
        },
        "sender": { "login": "mikeacjones" }
    });
    match route_github_webhook(
        "pull_request",
        &release_pr_missing_merge_sha,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    )
    .unwrap()
    {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(
                d.detail,
                RoutedWebhookDetail::PublicReleasePrClosed {
                    tag: "v1.2.0".into(),
                    pr_number: 15,
                    merged: true,
                    merge_commit_sha: None,
                }
            );
        }
        other => panic!("expected PublicReleasePrClosed dispatch, got {other:?}"),
    }
}

#[test]
fn planning_tickets_with_wayfinder_or_decompose_route_to_workitem_kind_planning() {
    assert_eq!(
        serde_json::to_string(&WorkItemKind::Planning).unwrap(),
        "\"planning\""
    );
    let projects = sample_projects();

    for label in [
        "wayfinder:map",
        "wayfinder:grilling",
        "wayfinder:research",
        "tsf:decompose",
    ] {
        let issue_event = json!({
            "action": "labeled",
            "label": { "name": label },
            "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
            "issue": {
                "number": 77,
                "body": "# Planning Spec",
                "labels": [{ "name": label }]
            },
            "sender": { "login": "mikeacjones" }
        });
        match route_github_webhook(
            "issues",
            &issue_event,
            &projects,
            DEFAULT_OPERATOR_LOGIN,
        )
        .unwrap()
        {
            WebhookRouteDecision::Dispatch(d) => {
                assert_eq!(
                    d.workitem_kind,
                    WorkItemKind::Planning,
                    "label '{label}' must route as WorkItemKind::Planning"
                );
            }
            other => panic!("expected Dispatch for '{label}', got {other:?}"),
        }
    }

    let comment_event = json!({
        "action": "created",
        "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
        "issue": {
            "number": 77,
            "body": "# Approved Planning Spec",
            "labels": []
        },
        "comment": {
            "id": 9001,
            "body": "/tsf decompose",
            "user": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" }
    });
    match route_github_webhook(
        "issue_comment",
        &comment_event,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    )
    .unwrap()
    {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workitem_kind, WorkItemKind::Planning);
        }
        other => panic!("expected Dispatch for /tsf decompose, got {other:?}"),
    }
}

#[test]
fn drops_non_lifecycle_issues_and_issue_comments_on_already_closed_github_issues() {
    let projects = sample_projects();

    // 1. `issues.labeled` (`tsf:ready`) on an already-closed issue MUST be dropped (#59).
    let closed_labeled = json!({
        "action": "labeled",
        "label": { "name": "tsf:ready" },
        "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
        "issue": {
            "number": 59,
            "state": "closed",
            "body": "Already completed ticket",
            "labels": [{ "name": "tsf:ready" }]
        },
        "sender": { "login": "mikeacjones" }
    });
    assert_eq!(
        route_github_webhook(
            "issues",
            &closed_labeled,
            &projects,
            DEFAULT_OPERATOR_LOGIN,
        )
        .unwrap(),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredAction {
                event_type: "issues".into(),
                action: "labeled:closed".into(),
            }
        }
    );

    // 2. `issue_comment.created` (`/tsf retry`) on an already-closed issue MUST be dropped (#59).
    let closed_comment = json!({
        "action": "created",
        "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
        "issue": {
            "number": 59,
            "state": "CLOSED",
            "body": "Already completed ticket",
            "labels": [{ "name": "tsf:ready" }]
        },
        "comment": {
            "id": 9101,
            "body": "/tsf retry",
            "user": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" }
    });
    assert_eq!(
        route_github_webhook(
            "issue_comment",
            &closed_comment,
            &projects,
            DEFAULT_OPERATOR_LOGIN,
        )
        .unwrap(),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredAction {
                event_type: "issue_comment".into(),
                action: "created:closed".into(),
            }
        }
    );

    // 3. `issues.closed` (with state="closed") and `issues.reopened` (with state="open")
    //    MUST continue to dispatch normally.
    for (action, state) in [("closed", "closed"), ("reopened", "open")] {
        let ev = json!({
            "action": action,
            "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
            "issue": {
                "number": 59,
                "state": state,
                "body": "Lifecycle event",
                "labels": []
            },
            "sender": { "login": "mikeacjones" }
        });
        assert!(
            matches!(
                route_github_webhook("issues", &ev, &projects, DEFAULT_OPERATOR_LOGIN).unwrap(),
                WebhookRouteDecision::Dispatch(_)
            ),
            "issues.{action} with state={state} must dispatch"
        );
    }

    // 4. `issues.labeled` and `issue_comment.created` with `state == "open"` or omitted
    //    MUST continue to dispatch normally.
    for state_opt in [Some("open"), None] {
        let mut issue_obj = json!({
            "number": 60,
            "body": "Active ticket",
            "labels": [{ "name": "tsf:ready" }]
        });
        if let Some(st) = state_opt {
            issue_obj
                .as_object_mut()
                .unwrap()
                .insert("state".into(), json!(st));
        }

        let labeled_ev = json!({
            "action": "labeled",
            "label": { "name": "tsf:ready" },
            "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
            "issue": issue_obj.clone(),
            "sender": { "login": "mikeacjones" }
        });
        assert!(
            matches!(
                route_github_webhook("issues", &labeled_ev, &projects, DEFAULT_OPERATOR_LOGIN)
                    .unwrap(),
                WebhookRouteDecision::Dispatch(_)
            ),
            "issues.labeled with state={state_opt:?} must dispatch"
        );

        let comment_ev = json!({
            "action": "created",
            "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
            "issue": issue_obj,
            "comment": {
                "id": 9102,
                "body": "/tsf retry",
                "user": { "login": "mikeacjones" }
            },
            "sender": { "login": "mikeacjones" }
        });
        assert!(
            matches!(
                route_github_webhook(
                    "issue_comment",
                    &comment_ev,
                    &projects,
                    DEFAULT_OPERATOR_LOGIN,
                )
                .unwrap(),
                WebhookRouteDecision::Dispatch(_)
            ),
            "issue_comment.created with state={state_opt:?} must dispatch"
        );
    }
}
