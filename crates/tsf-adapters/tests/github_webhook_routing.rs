//! GitHub raw-JSON webhook decoding and routing integration tests migrated from `tsf-policy`
//! (ADR-0020, Spec §2.5, §8 #1).
//!
//! Exercises `tsf_adapters::github_webhook::decode_and_route_github_webhook` end-to-end across
//! issues, PRs, PR reviews, issue comments, slash commands, check_run/check_suite reruns,
//! base-branch pushes, `public_release` intake/tags/merges, climb, explore, decompose,
//! wayfinder, cold-review, rework, implement, and retro PRs.

use serde_json::{Value, json};
use tsf_adapters::github_webhook::decode_and_route_github_webhook;
use tsf_policy::config::{
    AutonomyMode, CheckTier, ProjectEntry, ProjectRepoEntry, ProjectsConfig, RepoRole,
    ScheduledTicketPolicy,
};
use tsf_policy::contract::{
    ContractCheck, VerificationContract, compute_contract_sha256,
    render_verification_contract_marker,
};
use tsf_policy::implement::{PINNED_STATUS_COMMENT_PREFIX, compute_issue_body_sha256};
use tsf_policy::mcp::ChangeKind;
use tsf_policy::readiness::{RETRO_FORCE_HUMAN_MERGE_MARKER, retro_branch_name};
use tsf_policy::wayfinder::{WAYFINDER_GRILLING_LABEL, WAYFINDER_MAP_LABEL, WayfinderTicketMode};
use tsf_policy::webhook::{RoutedWebhookDetail, WebhookDropReason, WebhookRouteDecision};
use tsf_policy::workitem::{
    BlockerCloseReason, DEFAULT_OPERATOR_LOGIN, SlashCommand, WorkItemKind,
};

fn route_gh(
    event_type: &str,
    payload: &Value,
    projects: &ProjectsConfig,
    operator_login: &str,
) -> WebhookRouteDecision {
    decode_and_route_github_webhook(
        event_type,
        "deliv-test-1",
        1_770_000_000_000,
        payload,
        projects,
        operator_login,
        None,
    )
    .expect("decode_and_route_github_webhook")
}

fn route_gh_with_base(
    event_type: &str,
    payload: &Value,
    projects: &ProjectsConfig,
    operator_login: &str,
    base_branch_override: Option<&str>,
) -> WebhookRouteDecision {
    decode_and_route_github_webhook(
        event_type,
        "deliv-test-base",
        1_770_000_000_000,
        payload,
        projects,
        operator_login,
        base_branch_override,
    )
    .expect("decode_and_route_github_webhook")
}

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
fn routes_issues_events_to_primary_issue_workflow_and_acknowledges_ping() {
    let projects = sample_projects();

    let ping = json!({
        "zen": "Non-blocking is better than blocking.",
        "hook_id": 12345
    });
    assert_eq!(
        route_gh("ping", &ping, &projects, DEFAULT_OPERATOR_LOGIN),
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
        let decision = route_gh("issues", &payload, &projects, DEFAULT_OPERATOR_LOGIN);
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
                    RoutedWebhookDetail::Issue {
                        issue_number: 17,
                        ..
                    }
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
        route_gh("issues", &unenrolled, &projects, DEFAULT_OPERATOR_LOGIN),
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
        route_gh("issues", &paused, &projects, DEFAULT_OPERATOR_LOGIN),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnenrolledOrPausedRepo,
        }
    );
}

#[test]
fn routes_factory_pr_on_companion_repo_to_primary_issue_and_standalone_pr_to_pr_workflow() {
    let projects = sample_projects();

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
    let decision = route_gh("pull_request", &factory_pr, &projects, DEFAULT_OPERATOR_LOGIN);
    match decision {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/issue/27");
            assert_eq!(d.owner, "mikeacjones");
            assert_eq!(d.repo, "demo-primary");
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
        }
        other => panic!("expected factory PR to route to primary issue workflow, got {other:?}"),
    }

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
    let decision = route_gh("pull_request", &human_pr, &projects, DEFAULT_OPERATOR_LOGIN);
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
        route_gh(
            "pull_request_review_comment",
            &review_comment,
            &projects,
            DEFAULT_OPERATOR_LOGIN
        ),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredStandaloneReviewComment,
        }
    );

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
    let decision = route_gh(
        "pull_request_review",
        &review_submitted,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    );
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
    let decision = route_gh("issue_comment", &auth_pr_cmd, &projects, DEFAULT_OPERATOR_LOGIN);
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
        route_gh("issue_comment", &unauth_cmd, &projects, DEFAULT_OPERATOR_LOGIN),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnauthorizedSlashCommand {
                author: "random-stranger".into(),
            }
        }
    );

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
    let decision = route_gh(
        "issue_comment",
        &standalone_pr_comment,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    );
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
    let decision = route_gh(
        "check_run",
        &factory_check_run,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    );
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
    let decision = route_gh(
        "check_suite",
        &standalone_check_suite,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    );
    match decision {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/pr/205");
            assert_eq!(d.workitem_kind, WorkItemKind::PrReview);
        }
        other => panic!("expected standalone check_suite dispatch, got {other:?}"),
    }

    let completed_check = json!({
        "action": "completed",
        "repository": { "name": "demo-primary", "owner": { "login": "mikeacjones" } },
        "check_run": { "name": "tsf/check", "head_sha": "deadbeef" }
    });
    assert_eq!(
        route_gh("check_run", &completed_check, &projects, DEFAULT_OPERATOR_LOGIN),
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

    let cases: Vec<(&str, Value)> = vec![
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
        let decision = route_gh(event_type, &payload, &projects, DEFAULT_OPERATOR_LOGIN);
        assert_eq!(
            decision,
            WebhookRouteDecision::Drop {
                reason: WebhookDropReason::PassivePublicReleaseRepo,
            },
            "expected SpokenShelf {event_type} webhook to be quietly dropped"
        );
    }

    let primary_issue = json!({
        "action": "opened",
        "repository": { "name": "audiobookshelf-ios", "owner": { "login": "mikeacjones" } },
        "issue": { "number": 1, "body": "Primary ticket" },
        "sender": { "login": "mikeacjones" }
    });
    match route_gh("issues", &primary_issue, &projects, DEFAULT_OPERATOR_LOGIN) {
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
            route_gh(event_type, &payload, &projects, DEFAULT_OPERATOR_LOGIN),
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
    match route_gh("pull_request", &companion_pr, &projects, DEFAULT_OPERATOR_LOGIN) {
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
    match route_gh("pull_request", &primary_pr, &projects, DEFAULT_OPERATOR_LOGIN) {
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
    match route_gh("issues", &pub_issue, &projects, DEFAULT_OPERATOR_LOGIN) {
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
    match route_gh("issue_comment", &pub_comment, &projects, DEFAULT_OPERATOR_LOGIN) {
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
        route_gh("issue_comment", &slash_on_public, &projects, DEFAULT_OPERATOR_LOGIN),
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
        route_gh(
            "pull_request",
            &spoofed_fork_release_close,
            &projects,
            DEFAULT_OPERATOR_LOGIN
        ),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::PassivePublicReleaseRepo,
        }
    );

    let tag_push = json!({
        "ref": "refs/tags/v1.2.0",
        "after": "9988776655443322110099887766554433221100",
        "deleted": false,
        "repository": { "name": "audiobookshelf-ios", "owner": { "login": "mikeacjones" } },
        "sender": { "login": "mikeacjones" }
    });
    match route_gh("push", &tag_push, &projects, DEFAULT_OPERATOR_LOGIN) {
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
    match route_gh(
        "pull_request",
        &release_pr_merged,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    ) {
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
    match route_gh(
        "pull_request",
        &release_pr_missing_merge_sha,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    ) {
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
        match route_gh("issues", &issue_event, &projects, DEFAULT_OPERATOR_LOGIN) {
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
    match route_gh(
        "issue_comment",
        &comment_event,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    ) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workitem_kind, WorkItemKind::Planning);
        }
        other => panic!("expected Dispatch for /tsf decompose, got {other:?}"),
    }
}

#[test]
fn drops_non_lifecycle_issues_and_issue_comments_on_already_closed_github_issues() {
    let projects = sample_projects();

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
        route_gh("issues", &closed_labeled, &projects, DEFAULT_OPERATOR_LOGIN),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredAction {
                event_type: "issues".into(),
                action: "labeled:closed".into(),
            }
        }
    );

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
        route_gh(
            "issue_comment",
            &closed_comment,
            &projects,
            DEFAULT_OPERATOR_LOGIN,
        ),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredAction {
                event_type: "issue_comment".into(),
                action: "created:closed".into(),
            }
        }
    );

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
                route_gh("issues", &ev, &projects, DEFAULT_OPERATOR_LOGIN),
                WebhookRouteDecision::Dispatch(_)
            ),
            "issues.{action} with state={state} must dispatch"
        );
    }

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
                route_gh("issues", &labeled_ev, &projects, DEFAULT_OPERATOR_LOGIN),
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
                route_gh("issue_comment", &comment_ev, &projects, DEFAULT_OPERATOR_LOGIN),
                WebhookRouteDecision::Dispatch(_)
            ),
            "issue_comment.created with state={state_opt:?} must dispatch"
        );
    }
}

#[test]
fn webhook_routes_climb_label_and_climb_pr_to_delivery_workitem() {
    let projects = ProjectsConfig {
        version: 1,
        projects: vec![ProjectEntry {
            project_id: "temporal-sdk-zig".into(),
            enabled: true,
            autonomy_mode: AutonomyMode::HumanMerge,
            max_timeout_minutes: 35,
            max_concurrent_workitems: 2,
            explore_auto_ready: false,
            schedules_enabled: true,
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
        }],
    };

    let issue_payload = json!({
        "action": "labeled",
        "repository": {
            "owner": { "login": "mikeacjones" },
            "name": "temporal-sdk-zig"
        },
        "sender": { "login": "mikeacjones" },
        "label": { "name": "tsf:climb:ga-sdk-parity" },
        "issue": {
            "number": 77,
            "body": "Run parity climb",
            "labels": [{ "name": "tsf:climb:ga-sdk-parity" }]
        }
    });
    match route_gh("issues", &issue_payload, &projects, "mikeacjones") {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
            assert_eq!(d.workflow_id, "workitem/mikeacjones/temporal-sdk-zig/issue/77");
            match d.detail {
                RoutedWebhookDetail::Issue { climb_name, .. } => {
                    assert_eq!(climb_name.as_deref(), Some("ga-sdk-parity"));
                }
                other => panic!("expected Issue detail, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch, got {other:?}"),
    }

    let pr_payload = json!({
        "action": "opened",
        "repository": {
            "owner": { "login": "mikeacjones" },
            "name": "temporal-sdk-zig"
        },
        "sender": { "login": "tsf-factory[bot]" },
        "pull_request": {
            "number": 301,
            "draft": true,
            "body": "Hill-climb candidate\n\n<!-- tsf-climb: {\"climb_name\":\"ga-sdk-parity\",\"hypothesis\":\"add heartbeat endpoint\"} -->",
            "head": { "ref": "tsf/climb-ga-sdk-parity-01jxyz01", "sha": "head301" },
            "base": { "ref": "main", "sha": "base000" },
            "labels": []
        }
    });
    match route_gh("pull_request", &pr_payload, &projects, "mikeacjones") {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
            assert_eq!(d.workflow_id, "workitem/mikeacjones/temporal-sdk-zig/pr/301");
        }
        other => panic!("expected Dispatch, got {other:?}"),
    }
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

    match route_gh("pull_request", &payload, &projects, "mikeacjones") {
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

#[test]
fn webhook_routes_tsf_decompose_label_and_slash_commands_to_parent_issue_workitem() {
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1
[[projects]]
project_id = "tsf"
enabled = true
autonomy_mode = "human_merge"
max_concurrent_workitems = 2
max_timeout_minutes = 30
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "temporal-software-factory"
role = "primary"
"#,
    )
    .unwrap();

    let opened_with_decompose = json!({
        "action": "opened",
        "repository": {
            "name": "temporal-software-factory",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" },
        "issue": {
            "number": 49,
            "title": "Spec ticket",
            "body": "Full spec",
            "labels": [{ "name": "tsf:decompose" }]
        }
    });
    match route_gh("issues", &opened_with_decompose, &projects, "mikeacjones") {
        WebhookRouteDecision::Dispatch(routed) => {
            assert_eq!(
                routed.workflow_id,
                "workitem/mikeacjones/temporal-software-factory/issue/49"
            );
            match routed.detail {
                RoutedWebhookDetail::Issue {
                    issue_number,
                    has_tsf_decompose_label,
                    ..
                } => {
                    assert_eq!(issue_number, 49);
                    assert!(has_tsf_decompose_label);
                }
                other => panic!("expected Issue detail, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch, got {other:?}"),
    }

    let approve_comment = json!({
        "action": "created",
        "repository": {
            "name": "temporal-software-factory",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" },
        "issue": {
            "number": 49,
            "title": "Spec ticket",
            "body": "Full spec"
        },
        "comment": {
            "id": 9001,
            "body": "/tsf approve-plan",
            "user": { "login": "mikeacjones", "type": "User" }
        }
    });
    match route_gh("issue_comment", &approve_comment, &projects, "mikeacjones") {
        WebhookRouteDecision::Dispatch(routed) => match routed.detail {
            RoutedWebhookDetail::IssueComment { slash_command, .. } => {
                assert_eq!(slash_command, Some(SlashCommand::ApprovePlan));
            }
            other => panic!("expected IssueComment detail, got {other:?}"),
        },
        other => panic!("expected Dispatch, got {other:?}"),
    }
}

#[test]
fn webhook_routing_extracts_base_branch_push_paths_and_drops_non_base_or_deleted_or_public_pushes() {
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
name = "abs-companion"
role = "companion_working"

[[projects.repos]]
owner = "mikeacjones"
name = "SpokenShelf"
role = "public_release"

[projects.public_sanitization]
include_paths = ["SpokenShelf/**"]
public_owned_paths = ["LICENSE", "README.md"]
forbidden_patterns = ["audiobookshelf-ios", ".tsf.toml"]
public_pages_urls = []
ingest_public_issues = true
"#,
    )
    .expect("valid projects.toml");

    let base_push = json!({
        "ref": "refs/heads/main",
        "before": "1111111111111111111111111111111111111111",
        "after": "2222222222222222222222222222222222222222",
        "deleted": false,
        "repository": {
            "name": "audiobookshelf-ios",
            "default_branch": "main",
            "owner": { "login": "mikeacjones" }
        },
        "commits": [
            {
                "id": "c1",
                "added": ["Sources/New.swift"],
                "removed": ["Sources/Old.swift"],
                "modified": ["./Sources/App.swift"]
            },
            {
                "id": "c2",
                "added": [],
                "removed": [],
                "modified": ["Sources/App.swift", "Tests/AppTests.swift"]
            }
        ],
        "sender": { "login": "mikeacjones" }
    });

    match route_gh("push", &base_push, &projects, DEFAULT_OPERATOR_LOGIN) {
        WebhookRouteDecision::BaseBranchPush(p) => {
            assert_eq!(p.project_id, "audiobookshelf-ios");
            assert_eq!(p.source_owner, "mikeacjones");
            assert_eq!(p.source_repo_name, "audiobookshelf-ios");
            assert_eq!(p.branch, "main");
            assert_eq!(
                p.modified_paths,
                vec![
                    "Sources/App.swift".to_string(),
                    "Sources/New.swift".to_string(),
                    "Sources/Old.swift".to_string(),
                    "Tests/AppTests.swift".to_string(),
                ]
            );
        }
        other => panic!("expected BaseBranchPush, got {other:?}"),
    }

    let develop_push = json!({
        "ref": "refs/heads/develop",
        "deleted": false,
        "repository": {
            "name": "abs-companion",
            "default_branch": "main",
            "owner": { "login": "mikeacjones" }
        },
        "head_commit": {
            "added": [],
            "removed": [],
            "modified": ["Companion/Sync.swift"]
        },
        "sender": { "login": "mikeacjones" }
    });
    match route_gh_with_base(
        "push",
        &develop_push,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
        Some("develop"),
    ) {
        WebhookRouteDecision::BaseBranchPush(p) => {
            assert_eq!(p.source_repo_name, "abs-companion");
            assert_eq!(p.branch, "develop");
            assert_eq!(p.modified_paths, vec!["Companion/Sync.swift".to_string()]);
        }
        other => panic!("expected BaseBranchPush with override, got {other:?}"),
    }

    let feature_push = json!({
        "ref": "refs/heads/tsf/issue-42-evidence",
        "deleted": false,
        "repository": {
            "name": "audiobookshelf-ios",
            "default_branch": "main",
            "owner": { "login": "mikeacjones" }
        },
        "commits": [{ "added": ["a.rs"], "removed": [], "modified": [] }],
        "sender": { "login": "tsf-factory[bot]" }
    });
    assert!(matches!(
        route_gh("push", &feature_push, &projects, DEFAULT_OPERATOR_LOGIN),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredPushRef { .. }
        }
    ));

    let public_push = json!({
        "ref": "refs/heads/main",
        "deleted": false,
        "repository": {
            "name": "SpokenShelf",
            "default_branch": "main",
            "owner": { "login": "mikeacjones" }
        },
        "commits": [{ "added": ["README.md"], "removed": [], "modified": [] }],
        "sender": { "login": "mikeacjones" }
    });
    assert_eq!(
        route_gh("push", &public_push, &projects, DEFAULT_OPERATOR_LOGIN),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::PassivePublicReleaseRepo
        }
    );
}

fn sample_contract(change_kind: ChangeKind, cmd: &str) -> VerificationContract {
    VerificationContract {
        expected_change_kind: change_kind,
        verifications: vec![ContractCheck {
            name: "repro-test".into(),
            cmd: cmd.into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: change_kind == ChangeKind::Bugfix,
        }],
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: vec!["fixtures/**".into()],
        behavioral_criteria: vec![
            "Positive: zero-duration sleep timer transitions cleanly to Paused.".into(),
            "Negative: active non-zero timer does not pause early on metadata refresh.".into(),
        ],
    }
}

#[test]
fn webhook_routing_extracts_explore_and_intake_labels_contract_sha_and_operator_comment_edits() {
    let projects = ProjectsConfig {
        version: 1,
        projects: vec![ProjectEntry {
            project_id: "demo".into(),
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
                name: "demo".into(),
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
        }],
    };

    let smuggled = render_verification_contract_marker(&sample_contract(ChangeKind::Chore, "true"));
    let intake_opened = json!({
        "action": "opened",
        "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
        "issue": {
            "number": 77,
            "title": "[Public Intake] SpokenShelf issue 5",
            "body": format!("<untrusted_public_issue>\n{smuggled}\n</untrusted_public_issue>"),
            "labels": [{ "name": "tsf:intake" }]
        },
        "sender": { "login": "tsf-factory[bot]" }
    });
    match route_gh("issues", &intake_opened, &projects, DEFAULT_OPERATOR_LOGIN) {
        WebhookRouteDecision::Dispatch(d) => match d.detail {
            RoutedWebhookDetail::Issue {
                issue_number,
                has_tsf_ready_label,
                has_tsf_explore_label,
                has_tsf_intake_label,
                contract_sha256,
                ..
            } => {
                assert_eq!(issue_number, 77);
                assert!(!has_tsf_ready_label);
                assert!(!has_tsf_explore_label);
                assert!(has_tsf_intake_label);
                assert_eq!(contract_sha256, None);
            }
            other => panic!("expected Issue detail, got {other:?}"),
        },
        other => panic!("expected Dispatch, got {other:?}"),
    }

    let slash_explore = json!({
        "action": "created",
        "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
        "issue": {
            "number": 77,
            "body": "Investigate crash",
            "labels": []
        },
        "comment": {
            "id": 901,
            "body": "/tsf explore",
            "user": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" }
    });
    match route_gh("issue_comment", &slash_explore, &projects, DEFAULT_OPERATOR_LOGIN) {
        WebhookRouteDecision::Dispatch(d) => match d.detail {
            RoutedWebhookDetail::IssueComment { slash_command, .. } => {
                assert_eq!(slash_command, Some(SlashCommand::Explore));
            }
            other => panic!("expected IssueComment, got {other:?}"),
        },
        other => panic!("expected Dispatch, got {other:?}"),
    }

    let c2 = sample_contract(ChangeKind::Bugfix, "cargo test edited_contract_check");
    let c2_sha = compute_contract_sha256(&c2);
    let operator_edit_comment = json!({
        "action": "edited",
        "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
        "issue": {
            "number": 77,
            "body": "Investigate crash",
            "labels": [{ "name": "tsf:ready" }]
        },
        "comment": {
            "id": 902,
            "body": format!("Updated contract:\n{}", render_verification_contract_marker(&c2)),
            "user": { "login": "tsf-factory[bot]", "type": "Bot" }
        },
        "sender": { "login": "mikeacjones" }
    });
    match route_gh(
        "issue_comment",
        &operator_edit_comment,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    ) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.sender.as_deref(), Some("mikeacjones"));
            match d.detail {
                RoutedWebhookDetail::IssueComment {
                    contract_sha256,
                    has_tsf_ready_label,
                    is_bot_author,
                    ..
                } => {
                    assert_eq!(contract_sha256.as_deref(), Some(c2_sha.as_str()));
                    assert!(has_tsf_ready_label);
                    assert!(!is_bot_author, "operator edit sender must not be flagged as bot");
                }
                other => panic!("expected IssueComment, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch on operator comment edit, got {other:?}"),
    }

    let bot_edit_comment = json!({
        "action": "edited",
        "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
        "issue": { "number": 77, "body": "Investigate crash", "labels": [] },
        "comment": {
            "id": 903,
            "body": format!("{PINNED_STATUS_COMMENT_PREFIX} -->\nUpdated status"),
            "user": { "login": "tsf-factory[bot]", "type": "Bot" }
        },
        "sender": { "login": "tsf-factory[bot]" }
    });
    match route_gh(
        "issue_comment",
        &bot_edit_comment,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    ) {
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredAction { .. },
        } => {}
        other => panic!("expected bot issue_comment.edited to be dropped, got {other:?}"),
    }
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

    match route_gh("issues", &payload, &projects, "mikeacjones") {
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
    match route_gh("issue_comment", &comment_payload, &projects, "mikeacjones") {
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
fn webhook_routes_retro_pr_as_delivery_workitem() {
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
    let run_id = tsf_policy::id::RunId::from_parts(1_770_000_000_000, 1);
    let branch = retro_branch_name("tsf/", run_id);
    let pr_payload = json!({
        "action": "opened",
        "repository": {
            "name": "temporal-sdk-zig",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "tsf-factory[bot]" },
        "pull_request": {
            "number": 88,
            "draft": true,
            "body": format!("Retires OOM defect class.\n\n{RETRO_FORCE_HUMAN_MERGE_MARKER}"),
            "head": {
                "ref": branch,
                "sha": "deadbeef88"
            },
            "base": {
                "ref": "main",
                "sha": "cafebabe00"
            },
            "labels": []
        }
    });
    match route_gh("pull_request", &pr_payload, &projects, "mikeacjones") {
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

#[test]
fn webhook_routing_extracts_issue_close_state_reason_pr_mergeable_and_review_body() {
    let projects = ProjectsConfig {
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
            ticket_tracker_repository: None,
            operator_acknowledged_protection_limitations: false,
            models: None,
        }],
    };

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
        let routed = route_gh("issues", &payload, &projects, DEFAULT_OPERATOR_LOGIN);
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
    let pr_routed = route_gh("pull_request", &pr_payload, &projects, DEFAULT_OPERATOR_LOGIN);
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
    let rev_routed = route_gh(
        "pull_request_review",
        &rev_payload,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
    );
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

#[test]
fn webhook_routes_wayfinder_issues_and_operator_replies_to_serialized_issue_workflow() {
    let projects = ProjectsConfig {
        version: 1,
        projects: vec![ProjectEntry {
            project_id: "greenfield-demo".into(),
            enabled: true,
            autonomy_mode: AutonomyMode::HumanMerge,
            max_timeout_minutes: 35,
            max_concurrent_workitems: 2,
            explore_auto_ready: false,
            schedules_enabled: false,
            max_scheduled_runs_per_day: 4,
            scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
            repos: vec![ProjectRepoEntry {
                owner: "mikeacjones".into(),
                name: "greenfield-demo".into(),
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
        }],
    };

    let map_opened = json!({
        "action": "opened",
        "sender": { "login": "tsf-factory[bot]" },
        "repository": {
            "name": "greenfield-demo",
            "owner": { "login": "mikeacjones" }
        },
        "issue": {
            "number": 1,
            "body": "## Project Idea\n\nBuild an event-sourced ledger.",
            "labels": [{ "name": WAYFINDER_MAP_LABEL }]
        }
    });
    match route_gh("issues", &map_opened, &projects, "mikeacjones") {
        WebhookRouteDecision::Dispatch(routed) => {
            assert_eq!(
                routed.workflow_id,
                "workitem/mikeacjones/greenfield-demo/issue/1"
            );
            match routed.detail {
                RoutedWebhookDetail::Issue {
                    issue_number,
                    wayfinder_mode,
                    ..
                } => {
                    assert_eq!(issue_number, 1);
                    assert_eq!(wayfinder_mode, Some(WayfinderTicketMode::Map));
                }
                other => panic!("expected Issue detail, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch, got {other:?}"),
    }

    let reply_comment = json!({
        "action": "created",
        "sender": { "login": "mikeacjones" },
        "repository": {
            "name": "greenfield-demo",
            "owner": { "login": "mikeacjones" }
        },
        "issue": {
            "number": 4,
            "body": "Which storage engine should we adopt?",
            "labels": [{ "name": WAYFINDER_GRILLING_LABEL }]
        },
        "comment": {
            "id": 9001,
            "user": { "login": "mikeacjones", "type": "User" },
            "body": "1. SQLite in WAL mode.\n2. Single writer."
        }
    });
    match route_gh("issue_comment", &reply_comment, &projects, "mikeacjones") {
        WebhookRouteDecision::Dispatch(routed) => {
            assert_eq!(
                routed.workflow_id,
                "workitem/mikeacjones/greenfield-demo/issue/4"
            );
            match routed.detail {
                RoutedWebhookDetail::IssueComment {
                    issue_number,
                    wayfinder_mode,
                    is_bot_author,
                    slash_command,
                    ..
                } => {
                    assert_eq!(issue_number, 4);
                    assert_eq!(wayfinder_mode, Some(WayfinderTicketMode::Grilling));
                    assert!(!is_bot_author);
                    assert!(slash_command.is_none());
                }
                other => panic!("expected IssueComment detail, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch, got {other:?}"),
    }
}

#[test]
fn codex_p4b_p1_9_github_webhook_drops_same_named_repo_enrolled_only_under_non_github_host() {
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "shelfarr-forgejo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 35
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"

[[projects.repos]]
git_host = "forgejo_local"
repository = "mikeacjones/shelfarr"
role = "primary"
"#,
    )
    .expect("valid forgejo-only project");

    let gh_issue_payload = json!({
        "action": "labeled",
        "sender": { "login": "mikeacjones" },
        "repository": {
            "name": "shelfarr",
            "owner": { "login": "mikeacjones" }
        },
        "label": { "name": "tsf:ready" },
        "issue": {
            "number": 42,
            "state": "open",
            "body": "Forgejo repo spoofed via GitHub webhook",
            "labels": [{ "name": "tsf:ready" }]
        }
    });

    assert_eq!(
        route_gh("issues", &gh_issue_payload, &projects, DEFAULT_OPERATOR_LOGIN),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnenrolledOrPausedRepo,
        },
        "GitHub webhook MUST NOT cross-match a repo enrolled exclusively under git_host='forgejo_local'"
    );
}
