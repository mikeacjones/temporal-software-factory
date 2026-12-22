//! Pure provider-agnostic trigger routing, CIDR allowlist, trusted proxy, and factory
//! branch/marker extraction tests (ADR-0004, ADR-0020, Spec §2.5).

use std::collections::BTreeSet;
use std::net::IpAddr;

use tsf_policy::config::ProjectsConfig;
use tsf_policy::identity::{
    GitHostId, PullRequestRef, RepositoryRef, TicketRef, TicketTrackerId, VerificationTarget,
};
use tsf_policy::trigger::{
    AuthorityContext, NormalizedTrigger, ReviewDecisionKind, TicketChangeKind,
    TriggerDeliveryMetadata,
};
use tsf_policy::webhook::{
    CidrAllowlist, RoutedWebhookDetail, WebhookDropReason, WebhookRouteDecision,
    extract_factory_issue_number, is_trusted_webhook_proxy, parse_routed_webhook_detail,
    route_normalized_trigger, workitem_issue_workflow_id, workitem_pr_workflow_id,
};
use tsf_policy::workitem::WorkItemKind;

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

[[projects]]
project_id = "forgejo-proj"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"

[[projects.repos]]
git_host = "forgejo_local"
repository = "mike/demo"
role = "primary"
"#,
    )
    .expect("valid sample projects.toml")
}

fn delivery(actor: &str) -> TriggerDeliveryMetadata {
    TriggerDeliveryMetadata {
        provider_delivery_id: "deliv-1".into(),
        received_at_ms: 1_770_000_000_000,
        actor: Some(actor.into()),
        replayed: false,
    }
}

fn gh_repo(owner: &str, name: &str) -> RepositoryRef {
    RepositoryRef {
        git_host: GitHostId::github(),
        repository: format!("{owner}/{name}"),
        web_url: None,
    }
}

#[test]
fn cidr_allowlist_permits_loopback_wireguard_and_lan_and_denies_bridges_and_wan() {
    let allowlist = CidrAllowlist::from_strings(&[
        "127.0.0.0/8".into(),
        "192.168.3.0/24".into(),
        "192.168.1.0/24".into(),
    ])
    .expect("valid CIDRs");

    assert!(allowlist.contains("127.0.0.1".parse::<IpAddr>().unwrap()));
    assert!(allowlist.contains("127.0.1.99".parse::<IpAddr>().unwrap()));
    assert!(allowlist.contains("192.168.3.42".parse::<IpAddr>().unwrap()));
    assert!(allowlist.contains("192.168.1.201".parse::<IpAddr>().unwrap()));
    assert!(allowlist.contains("::ffff:192.168.1.240".parse::<IpAddr>().unwrap()));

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
    assert_eq!(
        workitem_issue_workflow_id("mikeacjones", "demo-primary", 42),
        "workitem/mikeacjones/demo-primary/issue/42"
    );
    assert_eq!(
        workitem_pr_workflow_id("mikeacjones", "demo-primary", 17),
        "workitem/mikeacjones/demo-primary/pr/17"
    );
}

#[test]
fn route_normalized_trigger_dispatches_tickets_prs_reviews_reruns_and_base_pushes() {
    let projects = sample_projects();

    // 1. Default GitHub ticket preserves legacy workflow ID and detects planning vs delivery labels.
    let ticket_trigger = NormalizedTrigger::TicketChanged {
        repository: gh_repo("mikeacjones", "demo-primary"),
        ticket: TicketRef {
            tracker: TicketTrackerId::github(),
            ticket_id: "17".into(),
            display_key: "#17".into(),
            web_url: None,
        },
        change_kind: TicketChangeKind::Labeled,
        labels: BTreeSet::from(["tsf:decompose".to_string()]),
        comment_id: None,
        body_sha256: Some("abc".into()),
        delivery: delivery("mikeacjones"),
    };
    match route_normalized_trigger(&ticket_trigger, &projects) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/issue/17");
            assert_eq!(d.workitem_kind, WorkItemKind::Planning);
            assert!(parse_routed_webhook_detail(&d.payload_summary).is_some());
        }
        other => panic!("expected Dispatch, got {other:?}"),
    }

    // 2. Non-default provider emits lossless workitem/v2/... ID.
    let forgejo_trigger = NormalizedTrigger::TicketChanged {
        repository: RepositoryRef {
            git_host: GitHostId::new("forgejo_local").unwrap(),
            repository: "mike/demo".into(),
            web_url: None,
        },
        ticket: TicketRef {
            tracker: TicketTrackerId::new("forgejo_local").unwrap(),
            ticket_id: "9".into(),
            display_key: "#9".into(),
            web_url: None,
        },
        change_kind: TicketChangeKind::Opened,
        labels: BTreeSet::from(["tsf:ready".to_string()]),
        comment_id: None,
        body_sha256: None,
        delivery: delivery("mike"),
    };
    match route_normalized_trigger(&forgejo_trigger, &projects) {
        WebhookRouteDecision::Dispatch(d) => {
            assert!(
                d.workflow_id.starts_with("workitem/v2/"),
                "expected v2 workitem ID for non-default host, got {}",
                d.workflow_id
            );
            assert_eq!(d.project_id, "forgejo-proj");
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
        }
        other => panic!("expected Dispatch, got {other:?}"),
    }

    // 3. Companion factory PR routes to primary issue workflow; standalone PR routes to PrReview.
    let companion_pr = NormalizedTrigger::PullRequestHeadChanged {
        pull_request: PullRequestRef {
            repository: gh_repo("mikeacjones", "demo-companion"),
            pull_request_id: "88".into(),
            display_key: "#88".into(),
            web_url: None,
        },
        base_branch: "main".into(),
        head_branch: "tsf/issue-27-companion".into(),
        head_sha: "aaaa1111".into(),
        base_sha: Some("bbbb2222".into()),
        verification_target: VerificationTarget::PullRequestHead,
        is_draft: false,
        delivery: delivery("tsf-factory[bot]"),
    };
    match route_normalized_trigger(&companion_pr, &projects) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/issue/27");
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
            assert!(d.is_companion_source());
        }
        other => panic!("expected companion PR Dispatch, got {other:?}"),
    }

    // 4. ReviewSubmitted and BrakeRerunRequested route cleanly.
    let review = NormalizedTrigger::ReviewSubmitted {
        pull_request: PullRequestRef {
            repository: gh_repo("mikeacjones", "demo-primary"),
            pull_request_id: "91".into(),
            display_key: "#91".into(),
            web_url: None,
        },
        review_id: "9001".into(),
        reviewer: "mikeacjones".into(),
        decision: ReviewDecisionKind::ChangesRequested,
        head_sha: Some("aaaa1111".into()),
        body_sha256: None,
        delivery: delivery("mikeacjones"),
    };
    match route_normalized_trigger(&review, &projects) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/pr/91");
            assert!(matches!(
                d.detail,
                RoutedWebhookDetail::PullRequestReview {
                    pr_number: 91,
                    review_id: 9001,
                    ..
                }
            ));
        }
        other => panic!("expected review Dispatch, got {other:?}"),
    }

    let rerun = NormalizedTrigger::BrakeRerunRequested {
        repository: gh_repo("mikeacjones", "demo-primary"),
        pull_request: Some(PullRequestRef {
            repository: gh_repo("mikeacjones", "demo-primary"),
            pull_request_id: "91".into(),
            display_key: "#91".into(),
            web_url: None,
        }),
        ticket: None,
        check_branch: None,
        head_sha: "deadbeef".into(),
        check_context: "tsf/check".into(),
        authority: AuthorityContext::Operator,
        delivery: delivery("mikeacjones"),
    };
    match route_normalized_trigger(&rerun, &projects) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/demo-primary/pr/91");
            assert_eq!(d.workitem_kind, WorkItemKind::PrReview);
        }
        other => panic!("expected rerun Dispatch, got {other:?}"),
    }

    // 4b. Round 9 P1-3: Base-branch `BrakeRerunRequested` (no PR/ticket) drops when
    //     `publish_base_checks == false`, and routes to `BaseBranchPush` with unique `rerun_id`
    //     when `publish_base_checks == true` and `check_branch` is set!
    let base_rerun = NormalizedTrigger::BrakeRerunRequested {
        repository: gh_repo("mikeacjones", "demo-primary"),
        pull_request: None,
        ticket: None,
        check_branch: Some("main".into()),
        head_sha: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b".into(),
        check_context: "tsf/check".into(),
        authority: AuthorityContext::Operator,
        delivery: delivery("mikeacjones"),
    };
    assert!(matches!(
        route_normalized_trigger(&base_rerun, &projects),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnroutableCheckEvent
        }
    ));
    let mut projects_base_checks = projects.clone();
    projects_base_checks.projects[0].ci.publish_base_checks = true;
    match route_normalized_trigger(&base_rerun, &projects_base_checks) {
        WebhookRouteDecision::BaseBranchPush(p) => {
            assert_eq!(p.branch, "main");
            assert_eq!(
                p.after_sha.as_deref(),
                Some("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b")
            );
            assert!(p.rerun_id.as_deref().is_some_and(|r| !r.is_empty()));
        }
        other => panic!("expected BaseBranchPush for base-branch rerun, got {other:?}"),
    }

    // 5. BaseBranchAdvanced routes to BaseBranchPush.
    let base_push = NormalizedTrigger::BaseBranchAdvanced {
        repository: gh_repo("mikeacjones", "demo-primary"),
        branch: "main".into(),
        before_sha: Some("0000".into()),
        after_sha: "1111".into(),
        delivery: delivery("mikeacjones"),
    };
    match route_normalized_trigger(&base_push, &projects) {
        WebhookRouteDecision::BaseBranchPush(p) => {
            assert_eq!(p.project_id, "demo-multi");
            assert_eq!(p.branch, "main");
            assert_eq!(p.after_sha.as_deref(), Some("1111"));
        }
        other => panic!("expected BaseBranchPush, got {other:?}"),
    }

    // 6. Unenrolled & paused repositories drop cleanly.
    for repo_name in ["unknown-repo", "paused-repo"] {
        let drop_trigger = NormalizedTrigger::BaseBranchAdvanced {
            repository: gh_repo("mikeacjones", repo_name),
            branch: "main".into(),
            before_sha: None,
            after_sha: "1111".into(),
            delivery: delivery("mikeacjones"),
        };
        assert_eq!(
            route_normalized_trigger(&drop_trigger, &projects),
            WebhookRouteDecision::Drop {
                reason: WebhookDropReason::UnenrolledOrPausedRepo,
            }
        );
    }
}
