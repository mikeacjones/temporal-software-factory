//! Phase 4 / P4A (`#128`) Baseline Characterization & Frozen Console v1 Contract Lockstep Suite.
//!
//! Locks pre-Phase-4 production invariants BEFORE Seam A (`GitHost`/`TicketTracker`) and Seam B
//! (`RunnerBackend`/curated execution platforms) extraction begins so P4B–P4H cannot silently
//! regress existing behavior:
//! 1. Frozen Console v1 contract manifest (`schema_sha256` + all 29 golden fixture digests).
//! 2. GitHub webhook routing & canonical `workitem/<owner>/<repo>/{issue,pr}/<n>` ID generation.
//! 3. GitHub Repository Rulesets (`tsf-default-branch`, `tsf-immutable-tags`) & Immutable Releases.
//! 4. `RunnerPool` memory/slot budgets, 128 GiB M4 Max coordinator limits, & `DOCKER-USER` egress guard.
//! 5. Onboarding `extra_files` prohibition of `.github/workflows/**` and `.tsf.toml` (ADR-0004).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use tsf_activities::webhook::StaticProjectsProvider;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::github_rulesets::{
    BypassActor, DEFAULT_BRANCH_RULESET_NAME, ExistingGitHubRuleset,
    GitHubImmutableReleasesAction, GitHubRulesetAction, IMMUTABLE_TAGS_RULESET_NAME,
    REPOSITORY_ADMIN_ROLE_ID, desired_github_default_branch_ruleset,
    desired_github_immutable_tags_ruleset, plan_github_immutable_releases,
    plan_github_ruleset_reconciliation,
};
use tsf_adapters::github_webhook::decode_and_route_github_webhook;
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::runner::{
    DOCKER_USER_EGRESS_RECONCILE_SCRIPT, EGRESS_GUARD_COMMENT, EgressGuardStatus,
    RunnerContainerSpec, RunnerError, TSF_MANAGED_LABEL, build_docker_run_args,
    verify_egress_guard_rules,
};
use tsf_bin::ui::auth::LOCAL_CAPABILITY_HEADER;
use tsf_bin::ui::console_routes::compute_console_schema_sha256;
use tsf_bin::ui::contract_fixtures::build_golden_console_fixtures;
use tsf_bin::ui::helper_uds::build_local_helper_router;
use tsf_bin::ui::onboarding_routes::{synthesize_draft_project_entry, synthesize_draft_tsf_toml};
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState};
use tsf_policy::capacity::{
    CapacityAdmissionState, CapacityBudget, DEFAULT_HOST_RESERVE_GIB, DEFAULT_LINUX_POOL_GIB,
    DEFAULT_MACOS_SLOT_GIB, DEFAULT_MACOS_SLOTS, DEFAULT_TOTAL_RAM_GIB,
    DEFAULT_TRUSTED_MACOS_RELEASE_RAM_GIB, DEFAULT_TRUSTED_MACOS_RELEASE_SLOTS, LeasePriority,
    LeaseRequest, parse_runner_pool_name, pool_ram_gib, runner_pool_as_str,
};
use tsf_policy::config::{
    AutonomyMode, HostConfig, MAX_MACOS_SLOTS, MergeMethod, ProjectsConfig, RepoRole, RunnerCache,
    RunnerPool,
};
use tsf_policy::console_contracts::ConsoleContractManifest;
use tsf_policy::harness::QuotaReserves;
use tsf_policy::id::RunId;
use tsf_policy::protection::{
    WORKING_AUTONOMOUS_SQUASH_CHECK_CONTEXTS, WORKING_HUMAN_MERGE_CHECK_CONTEXTS,
};
use tsf_policy::webhook::{
    CidrAllowlist, RoutedWebhookDetail, WebhookDropReason, WebhookRouteDecision,
    workitem_issue_workflow_id, workitem_pr_workflow_id,
};
use tsf_policy::workitem::{SlashCommand, WorkItemKind};
use zeroize::Zeroizing;

/// Byte-for-byte frozen Phase 3 Console v1 contract schema SHA-256 digest.
const FROZEN_CONSOLE_V1_SCHEMA_SHA256: &str =
    "3339b69e4e0f8c53a2faf9ee10c589740daccddfd1ef72e2d26be4f580db1301";

/// Byte-for-byte frozen Phase 3 Console v1 `manifest.json` file SHA-256 digest.
const FROZEN_CONSOLE_V1_MANIFEST_SHA256: &str =
    "a7f4d72c331e1765cecff171580252d9953da8445fc66a80d1fc5f223269d354";

const P4A_LOCAL_CAPABILITY: &str = "p4a-local-uds-capability-0123456789abcdef0123456789abcdef";
const PINNED_BASE_SHA: &str = "1111111111111111111111111111111111111111";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn route_gh(
    event_type: &str,
    payload: &Value,
    projects: &ProjectsConfig,
    operator: &str,
) -> WebhookRouteDecision {
    decode_and_route_github_webhook(
        event_type,
        "p4a-deliv",
        1_770_000_000_000,
        payload,
        projects,
        operator,
        None,
    )
    .unwrap()
}

fn enrolled_and_paused_projects() -> ProjectsConfig {
    ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "shelfarr"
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
name = "shelfarr"
role = "primary"

[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr-companion"
role = "companion_working"

[[projects.repos]]
owner = "mikeacjones"
name = "shelfarr-public"
role = "public_release"

[projects.public_sanitization]
include_paths = ["src/**", "Cargo.toml", "README.md"]
public_owned_paths = ["LICENSE"]
forbidden_patterns = ["tsf-factory\\[bot\\]"]
ingest_public_issues = false

[[projects]]
project_id = "paused-proj"
enabled = false
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 1
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 1
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "paused-repo"
role = "primary"
"#,
    )
    .expect("valid ProjectsConfig")
}

fn sample_host_toml(macos_slots: u32, total_ram_gib: u32) -> String {
    format!(
        r#"
version = 1

[temporal]
profile = "local"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = {total_ram_gib}
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = {macos_slots}
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 100
run_archive_ceiling_gib = 50
free_ssd_floor_gib = 50
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 20
reserve_pct_claude_max = 20
reserve_pct_agy_3p = 20
reserve_pct_codex_chatgpt = 20

[signing]
committer_name = "Mike Jones"
committer_email = "mike@example.com"
ssh_signing_keychain_account = "tsf-ssh-sign"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[observability]
ops_repo = "mikeacjones/tsf-ops"
desktop_notifications = false
"#
    )
}

// ============================================================================
// 1. Frozen Console v1 Contract Lockstep
// ============================================================================

#[test]
fn p4a_frozen_console_v1_contract_lockstep() {
    let v1_dir = repo_root().join("testdata/console-contracts/v1");
    assert!(
        v1_dir.is_dir(),
        "frozen v1 contract directory must exist at {}",
        v1_dir.display()
    );

    let manifest_bytes =
        fs::read(v1_dir.join("manifest.json")).expect("read v1 manifest.json bytes");
    assert_eq!(
        sha256_hex(&manifest_bytes),
        FROZEN_CONSOLE_V1_MANIFEST_SHA256,
        "frozen v1 manifest.json raw-byte SHA-256 must never drift"
    );
    let manifest: ConsoleContractManifest =
        serde_json::from_slice(&manifest_bytes).expect("parse v1 ConsoleContractManifest");

    assert_eq!(
        manifest.contract_version, 1,
        "frozen v1 manifest must stay at contract_version = 1"
    );
    assert_eq!(
        manifest.schema_sha256, FROZEN_CONSOLE_V1_SCHEMA_SHA256,
        "frozen v1 manifest schema_sha256 must never drift"
    );
    assert_eq!(
        compute_console_schema_sha256(),
        manifest.schema_sha256,
        "live v1 compute_console_schema_sha256() must match frozen v1 manifest"
    );
    assert_eq!(
        manifest.fixtures.len(),
        29,
        "frozen v1 manifest must lock all 29 golden fixtures"
    );

    // Verify every recorded fixture exists on disk and matches its exact SHA-256 digest.
    for (filename, expected_sha256) in &manifest.fixtures {
        let path = v1_dir.join(filename);
        let bytes = fs::read(&path)
            .unwrap_or_else(|err| panic!("missing frozen v1 fixture '{}': {err}", path.display()));
        let actual_sha256 = sha256_hex(&bytes);
        assert_eq!(
            actual_sha256, *expected_sha256,
            "frozen v1 fixture '{filename}' digest drifted from manifest.json"
        );
    }

    // Verify live v1 fixture builder stays byte-for-byte identical to all 29 committed files.
    let live_fixtures = build_golden_console_fixtures();
    assert_eq!(live_fixtures.len(), 29);
    for (name, live_value) in &live_fixtures {
        let filename = format!("{name}.json");
        let expected_digest = manifest
            .fixtures
            .get(&filename)
            .unwrap_or_else(|| panic!("manifest.json missing fixture entry '{filename}'"));
        let mut rendered = serde_json::to_string_pretty(live_value).expect("serialize fixture");
        rendered.push('\n');
        assert_eq!(
            sha256_hex(rendered.as_bytes()),
            *expected_digest,
            "live v1 fixture serializer drifted for '{filename}'"
        );
    }
}

// ============================================================================
// 2. GitHub Webhook & Workflow-ID Characterization
// ============================================================================

#[test]
fn p4a_github_webhook_routing_and_workflow_id_characterization() {
    let projects = enrolled_and_paused_projects();
    let operator = "mikeacjones";

    // Canonical workflow ID helpers.
    assert_eq!(
        workitem_issue_workflow_id("mikeacjones", "shelfarr", 42),
        "workitem/mikeacjones/shelfarr/issue/42"
    );
    assert_eq!(
        workitem_pr_workflow_id("mikeacjones", "shelfarr", 17),
        "workitem/mikeacjones/shelfarr/pr/17"
    );

    // 2a. `issues` (labeled `tsf:ready` -> Delivery, `tsf:decompose` -> Planning).
    let issue_ready_payload = json!({
        "action": "labeled",
        "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr" },
        "sender": { "login": "mikeacjones" },
        "label": { "name": "tsf:ready" },
        "issue": {
            "number": 42,
            "state": "open",
            "body": "Implement feature",
            "labels": [{ "name": "tsf:ready" }]
        }
    });
    match route_gh("issues", &issue_ready_payload, &projects, operator) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/issue/42");
            assert_eq!(d.project_id, "shelfarr");
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
            assert!(!d.is_companion_source());
            match d.detail {
                RoutedWebhookDetail::Issue {
                    issue_number,
                    has_tsf_ready_label,
                    ..
                } => {
                    assert_eq!(issue_number, 42);
                    assert!(has_tsf_ready_label);
                }
                other => panic!("expected Issue detail, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch for issues.labeled, got {other:?}"),
    }

    let issue_decompose_payload = json!({
        "action": "labeled",
        "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr" },
        "sender": { "login": "mikeacjones" },
        "label": { "name": "tsf:decompose" },
        "issue": {
            "number": 43,
            "state": "open",
            "body": "Plan milestone",
            "labels": [{ "name": "tsf:decompose" }]
        }
    });
    match route_gh("issues", &issue_decompose_payload, &projects, operator) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/issue/43");
            assert_eq!(d.workitem_kind, WorkItemKind::Planning);
        }
        other => panic!("expected Dispatch for tsf:decompose, got {other:?}"),
    }

    // 2b. `pull_request` (unlinked human PR -> `pr/<n>` PrReview; factory branch/marker -> `issue/<n>` Delivery).
    let pr_unlinked_payload = json!({
        "action": "opened",
        "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr" },
        "sender": { "login": "mikeacjones" },
        "pull_request": {
            "number": 17,
            "draft": false,
            "body": "Human PR without factory marker",
            "head": { "ref": "feat/human-change", "sha": "aaaa1111" },
            "base": { "sha": "bbbb2222" },
            "labels": []
        }
    });
    match route_gh("pull_request", &pr_unlinked_payload, &projects, operator) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/pr/17");
            assert_eq!(d.workitem_kind, WorkItemKind::PrReview);
            match d.detail {
                RoutedWebhookDetail::PullRequest {
                    pr_number,
                    linked_issue,
                    head_sha,
                    ..
                } => {
                    assert_eq!(pr_number, 17);
                    assert_eq!(linked_issue, None);
                    assert_eq!(head_sha.as_deref(), Some("aaaa1111"));
                }
                other => panic!("expected PullRequest detail, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch for unlinked PR, got {other:?}"),
    }

    let pr_factory_companion_payload = json!({
        "action": "synchronize",
        "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr-companion" },
        "sender": { "login": "tsf-factory[bot]" },
        "pull_request": {
            "number": 88,
            "draft": false,
            "body": "Linked\n<!-- tsf-workitem: issue/42 -->",
            "head": { "ref": "tsf/issue-42-companion-sync", "sha": "cccc3333" },
            "base": { "sha": "dddd4444" },
            "labels": []
        }
    });
    match route_gh(
        "pull_request",
        &pr_factory_companion_payload,
        &projects,
        operator,
    ) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/issue/42");
            assert_eq!(d.owner, "mikeacjones");
            assert_eq!(d.repo, "shelfarr");
            assert_eq!(d.source_repo, "mikeacjones/shelfarr-companion");
            assert!(d.is_companion_source());
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
        }
        other => panic!("expected Dispatch for companion factory PR, got {other:?}"),
    }

    // 2c. `issue_comment` (issue slash command, PR comment, and unauthorized slash command drop).
    let comment_issue_cmd = json!({
        "action": "created",
        "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr" },
        "sender": { "login": "mikeacjones" },
        "issue": { "number": 42, "state": "open", "body": "Spec", "labels": [] },
        "comment": { "id": 501, "body": "/tsf retry", "user": { "login": "mikeacjones", "type": "User" } }
    });
    match route_gh("issue_comment", &comment_issue_cmd, &projects, operator) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/issue/42");
            match d.detail {
                RoutedWebhookDetail::IssueComment {
                    is_pr_comment,
                    slash_command,
                    ..
                } => {
                    assert!(!is_pr_comment);
                    assert_eq!(slash_command, Some(SlashCommand::Retry));
                }
                other => panic!("expected IssueComment detail, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch for operator slash command, got {other:?}"),
    }

    let comment_unlinked_pr = json!({
        "action": "created",
        "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr" },
        "sender": { "login": "mikeacjones" },
        "issue": {
            "number": 17,
            "state": "open",
            "body": "Human PR",
            "pull_request": { "url": "https://api.github.com/repos/mikeacjones/shelfarr/pulls/17" }
        },
        "comment": { "id": 502, "body": "Looks good", "user": { "login": "mikeacjones", "type": "User" } }
    });
    match route_gh("issue_comment", &comment_unlinked_pr, &projects, operator) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/pr/17");
            assert_eq!(d.workitem_kind, WorkItemKind::PrReview);
            assert!(matches!(
                d.detail,
                RoutedWebhookDetail::IssueComment {
                    is_pr_comment: true,
                    linked_issue: None,
                    ..
                }
            ));
        }
        other => panic!("expected Dispatch for PR comment, got {other:?}"),
    }

    let comment_unauthorized_cmd = json!({
        "action": "created",
        "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr" },
        "sender": { "login": "random-stranger" },
        "issue": { "number": 42, "state": "open", "body": "Spec", "labels": [] },
        "comment": { "id": 503, "body": "/tsf retry", "user": { "login": "random-stranger", "type": "User" } }
    });
    assert_eq!(
        route_gh(
            "issue_comment",
            &comment_unauthorized_cmd,
            &projects,
            operator
        ),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::UnauthorizedSlashCommand {
                author: "random-stranger".into(),
            }
        }
    );

    // 2d. `check_run` & `check_suite` (`rerequested` routing to `pr/<n>` and `issue/<n>`).
    let check_run_pr = json!({
        "action": "rerequested",
        "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr" },
        "sender": { "login": "mikeacjones" },
        "check_run": {
            "name": "tsf/check",
            "head_sha": "eeee5555",
            "check_suite": { "head_branch": "feat/human-change" },
            "pull_requests": [{ "number": 17, "head": { "ref": "feat/human-change" }, "base": { "sha": "bbbb2222" } }]
        }
    });
    match route_gh("check_run", &check_run_pr, &projects, operator) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/pr/17");
            assert_eq!(d.workitem_kind, WorkItemKind::PrReview);
            assert!(matches!(
                d.detail,
                RoutedWebhookDetail::CheckRerequested {
                    check_name: Some(ref name),
                    pr_number: Some(17),
                    linked_issue: None,
                    ..
                } if name == "tsf/check"
            ));
        }
        other => panic!("expected Dispatch for check_run.rerequested, got {other:?}"),
    }

    let check_suite_issue = json!({
        "action": "rerequested",
        "repository": { "owner": { "login": "mikeacjones" }, "name": "shelfarr" },
        "sender": { "login": "mikeacjones" },
        "check_suite": {
            "head_branch": "tsf/issue-42-fix",
            "head_sha": "ffff6666",
            "pull_requests": [{ "number": 19, "head": { "ref": "tsf/issue-42-fix" }, "base": { "sha": "bbbb2222" } }]
        }
    });
    match route_gh("check_suite", &check_suite_issue, &projects, operator) {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, "workitem/mikeacjones/shelfarr/issue/42");
            assert_eq!(d.workitem_kind, WorkItemKind::Delivery);
            assert!(matches!(
                d.detail,
                RoutedWebhookDetail::CheckRerequested {
                    linked_issue: Some(42),
                    pr_number: Some(19),
                    ..
                }
            ));
        }
        other => panic!("expected Dispatch for check_suite.rerequested, got {other:?}"),
    }

    // 2e. `push` (base-branch push -> `BaseBranchPush`; feature-branch push -> `IgnoredPushRef`).
    let push_base = json!({
        "ref": "refs/heads/main",
        "before": "00001111",
        "after": "22223333",
        "deleted": false,
        "repository": {
            "owner": { "login": "mikeacjones" },
            "name": "shelfarr",
            "default_branch": "main"
        },
        "sender": { "login": "mikeacjones" },
        "commits": [{ "added": ["src/new.rs"], "modified": ["Cargo.toml"], "removed": [] }]
    });
    match route_gh("push", &push_base, &projects, operator) {
        WebhookRouteDecision::BaseBranchPush(p) => {
            assert_eq!(p.project_id, "shelfarr");
            assert_eq!(p.branch, "main");
            assert_eq!(p.after_sha.as_deref(), Some("22223333"));
            assert!(p.modified_paths.contains(&"Cargo.toml".to_string()));
            assert!(p.modified_paths.contains(&"src/new.rs".to_string()));
        }
        other => panic!("expected BaseBranchPush for push to main, got {other:?}"),
    }

    let push_feature = json!({
        "ref": "refs/heads/feat/not-main",
        "before": "00001111",
        "after": "22223333",
        "deleted": false,
        "repository": {
            "owner": { "login": "mikeacjones" },
            "name": "shelfarr",
            "default_branch": "main"
        },
        "sender": { "login": "mikeacjones" }
    });
    assert_eq!(
        route_gh("push", &push_feature, &projects, operator),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredPushRef {
                git_ref: "refs/heads/feat/not-main".into(),
            }
        }
    );

    // 2f. Unenrolled and paused repositories MUST drop cleanly across all 6 event types!
    for (owner, repo) in [
        ("mikeacjones", "unenrolled-repo"),
        ("mikeacjones", "paused-repo"),
    ] {
        for (event_type, payload) in [
            (
                "issues",
                json!({
                    "action": "opened",
                    "repository": { "owner": { "login": owner }, "name": repo },
                    "issue": { "number": 1, "state": "open" }
                }),
            ),
            (
                "pull_request",
                json!({
                    "action": "opened",
                    "repository": { "owner": { "login": owner }, "name": repo },
                    "pull_request": { "number": 1, "head": { "ref": "feat/a", "sha": "abc" }, "base": { "sha": "def" } }
                }),
            ),
            (
                "issue_comment",
                json!({
                    "action": "created",
                    "repository": { "owner": { "login": owner }, "name": repo },
                    "issue": { "number": 1, "state": "open" },
                    "comment": { "id": 1, "body": "hi", "user": { "login": "mikeacjones" } }
                }),
            ),
            (
                "check_run",
                json!({
                    "action": "rerequested",
                    "repository": { "owner": { "login": owner }, "name": repo },
                    "check_run": { "name": "tsf/check", "head_sha": "abc", "pull_requests": [{ "number": 1 }] }
                }),
            ),
            (
                "check_suite",
                json!({
                    "action": "rerequested",
                    "repository": { "owner": { "login": owner }, "name": repo },
                    "check_suite": { "head_sha": "abc", "pull_requests": [{ "number": 1 }] }
                }),
            ),
            (
                "push",
                json!({
                    "ref": "refs/heads/main",
                    "deleted": false,
                    "repository": { "owner": { "login": owner }, "name": repo, "default_branch": "main" }
                }),
            ),
        ] {
            assert_eq!(
                route_gh(event_type, &payload, &projects, operator),
                WebhookRouteDecision::Drop {
                    reason: WebhookDropReason::UnenrolledOrPausedRepo,
                },
                "expected UnenrolledOrPausedRepo drop for {owner}/{repo} event '{event_type}'"
            );
        }
    }
}

// ============================================================================
// 3. GitHub Ruleset & Protection Characterization
// ============================================================================

#[test]
fn p4a_github_ruleset_and_protection_characterization() {
    let app_id = Some(987_654u64);

    // 3a. `tsf-default-branch` under `human_merge` (1 approval, 2 pinned checks).
    let human_spec = desired_github_default_branch_ruleset(
        RepoRole::Primary,
        AutonomyMode::HumanMerge,
        app_id,
        MergeMethod::Squash,
    );
    assert_eq!(human_spec.name, DEFAULT_BRANCH_RULESET_NAME);
    assert_eq!(human_spec.target, "branch");
    assert_eq!(human_spec.enforcement, "active");
    assert_eq!(human_spec.conditions.ref_name.include, vec!["~DEFAULT_BRANCH"]);
    assert_eq!(
        human_spec.bypass_actors,
        vec![BypassActor {
            actor_id: REPOSITORY_ADMIN_ROLE_ID,
            actor_type: "RepositoryRole".into(),
            bypass_mode: "pull_request".into(),
        }]
    );

    let human_pr = human_spec
        .rules
        .iter()
        .find(|r| r.rule_type == "pull_request")
        .and_then(|r| r.parameters.as_ref())
        .expect("pull_request rule");
    assert_eq!(human_pr["required_approving_review_count"], 1);
    assert_eq!(human_pr["dismiss_stale_reviews_on_push"], true);
    assert_eq!(human_pr["required_review_thread_resolution"], true);
    assert_eq!(
        human_pr["allowed_merge_methods"],
        json!(["squash", "rebase", "merge"])
    );

    let human_checks = human_spec
        .rules
        .iter()
        .find(|r| r.rule_type == "required_status_checks")
        .and_then(|r| r.parameters.as_ref())
        .expect("required_status_checks rule on primary");
    assert_eq!(
        human_checks["required_status_checks"],
        json!([
            { "context": "tsf/check", "integration_id": 987_654 },
            { "context": "tsf/automated-review", "integration_id": 987_654 }
        ])
    );
    assert_eq!(
        WORKING_HUMAN_MERGE_CHECK_CONTEXTS,
        &["tsf/check", "tsf/automated-review"]
    );

    // 3b. `tsf-default-branch` under `autonomous_squash` (0 approvals, 3 pinned checks including
    //     adversarial-verify). With `MergeMethod::Squash` and verified `app_id`, `pull_request`
    //     splits into `tsf-default-branch-pr` (`["merge", "rebase"]`) so host SSH-signed local
    //     squash can fast-forward while human maintainers retain UI merge commits (Fix #61).
    let auto_spec = desired_github_default_branch_ruleset(
        RepoRole::Primary,
        AutonomyMode::AutonomousSquash,
        app_id,
        MergeMethod::Squash,
    );
    assert!(
        auto_spec.rules.iter().all(|r| r.rule_type != "pull_request"),
        "tsf-default-branch omits inline pull_request when split to tsf-default-branch-pr for Squash"
    );
    let squash_pr_ruleset = tsf_adapters::github_rulesets::desired_github_pr_gate_ruleset(
        &tsf_policy::protection::ProtectionIntent::for_working_repository(
            AutonomyMode::AutonomousSquash,
        ),
        app_id,
        MergeMethod::Squash,
    )
    .expect("companion tsf-default-branch-pr ruleset for Squash");
    let auto_pr = squash_pr_ruleset
        .rules
        .iter()
        .find(|r| r.rule_type == "pull_request")
        .and_then(|r| r.parameters.as_ref())
        .expect("pull_request rule");
    assert_eq!(auto_pr["required_approving_review_count"], 0);
    assert_eq!(
        auto_pr["allowed_merge_methods"],
        json!(["merge", "rebase"])
    );

    let auto_checks = auto_spec
        .rules
        .iter()
        .find(|r| r.rule_type == "required_status_checks")
        .and_then(|r| r.parameters.as_ref())
        .expect("required_status_checks rule on autonomous primary");
    assert_eq!(
        auto_checks["required_status_checks"],
        json!([
            { "context": "tsf/check", "integration_id": 987_654 },
            { "context": "tsf/automated-review", "integration_id": 987_654 },
            { "context": "tsf/adversarial-verify", "integration_id": 987_654 }
        ])
    );
    assert_eq!(
        WORKING_AUTONOMOUS_SQUASH_CHECK_CONTEXTS,
        &[
            "tsf/check",
            "tsf/automated-review",
            "tsf/adversarial-verify"
        ]
    );

    // Rebase merge method variant under autonomous_squash splits ONLY `pull_request` into
    // `tsf-default-branch-pr` (0 approvals + ["merge", "rebase"] + Integration bypass for
    // fast-forward of SSH-signed commits) while keeping `tsf-default-branch` (deletion,
    // non_fast_forward, required_signatures, required_status_checks) 100% unbypassable (Fix #47, #61).
    let auto_rebase = desired_github_default_branch_ruleset(
        RepoRole::Primary,
        AutonomyMode::AutonomousSquash,
        app_id,
        MergeMethod::Rebase,
    );
    assert!(
        auto_rebase.rules.iter().all(|r| r.rule_type != "pull_request"),
        "tsf-default-branch omits inline pull_request when split to tsf-default-branch-pr"
    );
    assert!(
        auto_rebase.rules.iter().any(|r| r.rule_type == "required_signatures"),
        "tsf-default-branch retains required_signatures"
    );
    let rebase_pr_ruleset = tsf_adapters::github_rulesets::desired_github_pr_gate_ruleset(
        &tsf_policy::protection::ProtectionIntent::for_working_repository(
            AutonomyMode::AutonomousSquash,
        ),
        app_id,
        MergeMethod::Rebase,
    )
    .expect("companion tsf-default-branch-pr ruleset");
    let rebase_pr = rebase_pr_ruleset
        .rules
        .iter()
        .find(|r| r.rule_type == "pull_request")
        .and_then(|r| r.parameters.as_ref())
        .unwrap();
    assert_eq!(rebase_pr["required_approving_review_count"], 0);
    assert_eq!(
        rebase_pr["allowed_merge_methods"],
        json!(["merge", "rebase"])
    );

    // 3c. `public_release` repo ALWAYS requires 1 human approval and ZERO bot status checks!
    let pub_spec = desired_github_default_branch_ruleset(
        RepoRole::PublicRelease,
        AutonomyMode::AutonomousSquash,
        app_id,
        MergeMethod::Squash,
    );
    let pub_pr = pub_spec
        .rules
        .iter()
        .find(|r| r.rule_type == "pull_request")
        .and_then(|r| r.parameters.as_ref())
        .unwrap();
    assert_eq!(pub_pr["required_approving_review_count"], 1);
    assert_eq!(
        pub_pr["allowed_merge_methods"],
        json!(["squash", "rebase", "merge"])
    );
    assert!(
        pub_spec
            .rules
            .iter()
            .all(|r| r.rule_type != "required_status_checks"),
        "public_release repos must have ZERO tsf/* bot status checks"
    );

    // 3d. `tsf-immutable-tags` payload (`~ALL` tags, ZERO bypass actors, update/deletion/non_fast_forward).
    let tags_spec = desired_github_immutable_tags_ruleset();
    assert_eq!(tags_spec.name, IMMUTABLE_TAGS_RULESET_NAME);
    assert_eq!(tags_spec.target, "tag");
    assert_eq!(tags_spec.enforcement, "active");
    assert_eq!(tags_spec.conditions.ref_name.include, vec!["~ALL"]);
    assert!(
        tags_spec.bypass_actors.is_empty(),
        "tsf-immutable-tags must have zero bypass actors"
    );
    let tag_rule_types: Vec<&str> = tags_spec
        .rules
        .iter()
        .map(|r| r.rule_type.as_str())
        .collect();
    assert_eq!(tag_rule_types, vec!["update", "deletion", "non_fast_forward"]);

    // 3e. Idempotent reconciliation planning & Immutable Releases action planning.
    assert_eq!(
        plan_github_ruleset_reconciliation(&[], &human_spec),
        GitHubRulesetAction::Create(human_spec.clone())
    );
    let installed = ExistingGitHubRuleset {
        id: 77,
        name: human_spec.name.clone(),
        target: human_spec.target.clone(),
        enforcement: human_spec.enforcement.clone(),
        conditions: human_spec.conditions.clone(),
        bypass_actors: human_spec.bypass_actors.clone(),
        rules: human_spec.rules.clone(),
    };
    assert_eq!(
        plan_github_ruleset_reconciliation(std::slice::from_ref(&installed), &human_spec),
        GitHubRulesetAction::Unchanged { id: 77 }
    );
    assert_eq!(
        plan_github_ruleset_reconciliation(&[installed], &auto_spec),
        GitHubRulesetAction::Update {
            id: 77,
            spec: auto_spec,
        }
    );
    assert_eq!(
        plan_github_immutable_releases(None),
        GitHubImmutableReleasesAction::Enable
    );
    assert_eq!(
        plan_github_immutable_releases(Some(false)),
        GitHubImmutableReleasesAction::Enable
    );
    assert_eq!(
        plan_github_immutable_releases(Some(true)),
        GitHubImmutableReleasesAction::AlreadyEnabled
    );
}

// ============================================================================
// 4. RunnerPool, Capacity Budget & DOCKER-USER Egress Guard Characterization
// ============================================================================

#[test]
fn p4a_runner_pool_capacity_and_docker_user_egress_guard_characterization() {
    // 4a. RunnerPool memory tiers & canonical string mappings.
    assert_eq!(pool_ram_gib(RunnerPool::LinuxStandard), 8);
    assert_eq!(pool_ram_gib(RunnerPool::LinuxHeavy), 16);
    assert_eq!(pool_ram_gib(RunnerPool::MacosXcode), 24);
    assert_eq!(runner_pool_as_str(RunnerPool::LinuxStandard), "linux-standard");
    assert_eq!(runner_pool_as_str(RunnerPool::LinuxHeavy), "linux-heavy");
    assert_eq!(runner_pool_as_str(RunnerPool::MacosXcode), "macos-xcode");
    assert_eq!(parse_runner_pool_name("linux-standard"), RunnerPool::LinuxStandard);
    assert_eq!(parse_runner_pool_name("runner-linux"), RunnerPool::LinuxStandard);
    assert_eq!(parse_runner_pool_name("linux-heavy"), RunnerPool::LinuxHeavy);
    assert_eq!(parse_runner_pool_name("macos-xcode"), RunnerPool::MacosXcode);
    assert_eq!(parse_runner_pool_name("runner-macos"), RunnerPool::MacosXcode);

    // 4b. M4 Max 128 GiB Unified Memory defaults & Apple 1..2 macOS VM ceiling.
    assert_eq!(DEFAULT_TOTAL_RAM_GIB, 128);
    assert_eq!(DEFAULT_HOST_RESERVE_GIB, 32);
    assert_eq!(DEFAULT_LINUX_POOL_GIB, 48);
    assert_eq!(DEFAULT_MACOS_SLOT_GIB, 24);
    assert_eq!(DEFAULT_MACOS_SLOTS, 1);
    assert_eq!(MAX_MACOS_SLOTS, 2);
    assert_eq!(DEFAULT_TRUSTED_MACOS_RELEASE_RAM_GIB, 16);
    assert_eq!(DEFAULT_TRUSTED_MACOS_RELEASE_SLOTS, 1);

    // HostConfig validates macos_slots in 1..=2 and rejects 3 (Apple EULA/Virtualization ceiling) or RAM overflow.
    assert!(HostConfig::from_toml_str(&sample_host_toml(1, 128)).is_ok());
    assert!(HostConfig::from_toml_str(&sample_host_toml(2, 128)).is_ok());
    assert!(
        HostConfig::from_toml_str(&sample_host_toml(3, 192)).is_err(),
        "macos_slots=3 must be rejected against Apple Virtualization.framework ceiling"
    );
    assert!(
        HostConfig::from_toml_str(&sample_host_toml(2, 120)).is_err(),
        "32 + 48 + 48 = 128 GiB must fail when total_ram_gib = 120"
    );

    // 4c. CapacityAdmissionState enforces 48 GiB Linux ceiling & 24 GiB × 1..2 macOS VM slots.
    let mut state_1vm = CapacityAdmissionState::new(CapacityBudget::default());
    for i in 1..=7u128 {
        state_1vm.enqueue(LeaseRequest {
            run_id: RunId::from_parts(1_766_200_500_000 + i as u64, i),
            pool: RunnerPool::LinuxStandard,
            cli_slot: None,
            fallback_cli_slot: None,
            workitem_id: Some(format!("wi-{i}")),
            project_id: format!("proj-{i}"),
            max_project_workitems: 2,
            priority: LeasePriority::P1,
            maintenance_barrier: false,
            trusted_macos_release: false,
            capacity_group: None,
            memory_mib: None,
        });
    }
    let admitted_linux = state_1vm.admit_ready(false);
    assert_eq!(admitted_linux.len(), 6, "48 GiB / 8 GiB = 6 linux-standard runs");
    assert_eq!(state_1vm.used_linux_gib(), 48);
    assert_eq!(state_1vm.queued_len(), 1);

    // With default macos_slots = 1, 1 macOS VM (24 GiB) is admitted and a 2nd is queued.
    let mac1 = RunId::from_parts(1_766_200_500_100, 100);
    let mac2 = RunId::from_parts(1_766_200_500_101, 101);
    for (run_id, proj) in [(mac1, "mac-a"), (mac2, "mac-b")] {
        state_1vm.enqueue(LeaseRequest {
            run_id,
            pool: RunnerPool::MacosXcode,
            cli_slot: None,
            fallback_cli_slot: None,
            workitem_id: Some(format!("wi-{proj}")),
            project_id: proj.into(),
            max_project_workitems: 2,
            priority: LeasePriority::P1,
            maintenance_barrier: false,
            trusted_macos_release: false,
            capacity_group: None,
            memory_mib: None,
        });
    }
    let admitted_mac_1 = state_1vm.admit_ready(false);
    assert_eq!(admitted_mac_1.len(), 1);
    assert_eq!(state_1vm.used_macos_gib(), 24);
    assert_eq!(state_1vm.active_macos_count(), 1);

    // Upgrading budget to macos_slots = 2 admits the 2nd 24 GiB macOS VM (32 + 48 + 48 = 128 GiB exact fit!).
    state_1vm.set_budget(CapacityBudget {
        macos_slots: 2,
        ..CapacityBudget::default()
    });
    let admitted_mac_2 = state_1vm.admit_ready(false);
    assert_eq!(admitted_mac_2.len(), 1);
    assert_eq!(state_1vm.used_macos_gib(), 48);
    assert_eq!(state_1vm.active_macos_count(), 2);

    // 4d. `build_docker_run_args` enforces cgroup v2 caps, ULID labels, and zero host Docker socket.
    let std_run_id = RunId::from_parts(1_766_200_600_000, 7);
    let std_args = build_docker_run_args(&RunnerContainerSpec {
        run_id: std_run_id,
        workitem_id: Some("workitem/mikeacjones/shelfarr/pr/1".into()),
        pool: RunnerPool::LinuxStandard,
        image: "tsf-linux-runner:spike".into(),
        caches: vec![RunnerCache::Cargo, RunnerCache::Npm],
        env: vec![],
    })
    .expect("linux-standard docker args");
    assert!(std_args.contains(&"--memory=8g".to_string()));
    assert!(std_args.contains(&"--memory-swap=8g".to_string()));
    assert!(std_args.contains(&"--cpus=4".to_string()));
    assert!(std_args.contains(&"--pids-limit=1024".to_string()));
    assert!(std_args.contains(&TSF_MANAGED_LABEL.to_string()));
    assert!(
        std_args.iter().all(|a| !a.contains("docker.sock")),
        "untrusted runners must NEVER mount docker.sock"
    );

    let heavy_args = build_docker_run_args(&RunnerContainerSpec {
        run_id: std_run_id,
        workitem_id: None,
        pool: RunnerPool::LinuxHeavy,
        image: "tsf-linux-runner:spike".into(),
        caches: vec![],
        env: vec![],
    })
    .expect("linux-heavy docker args");
    assert!(heavy_args.contains(&"--memory=16g".to_string()));
    assert!(heavy_args.contains(&"--memory-swap=16g".to_string()));
    assert!(heavy_args.contains(&"--cpus=8".to_string()));

    let mac_err = build_docker_run_args(&RunnerContainerSpec {
        run_id: std_run_id,
        workitem_id: None,
        pool: RunnerPool::MacosXcode,
        image: "tsf-linux-runner:spike".into(),
        caches: vec![],
        env: vec![],
    })
    .expect_err("MacosXcode must be rejected by DockerRunner");
    assert!(matches!(
        mac_err,
        RunnerError::UnsupportedPool(RunnerPool::MacosXcode)
    ));

    // 4e. `DOCKER-USER` egress guard sentinel invariants.
    assert_eq!(EGRESS_GUARD_COMMENT, "tsf-egress-guard");
    let v4_from_script: String = DOCKER_USER_EGRESS_RECONCILE_SCRIPT
        .lines()
        .filter_map(|l| l.trim().strip_prefix("iptables "))
        .collect::<Vec<_>>()
        .join("\n");
    let v6_from_script: String = DOCKER_USER_EGRESS_RECONCILE_SCRIPT
        .lines()
        .filter_map(|l| l.trim().strip_prefix("ip6tables "))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        verify_egress_guard_rules(&v4_from_script, &v6_from_script),
        EgressGuardStatus::Verified
    );

    // Stripping the sentinel comment or any RFC1918/host-loopback/IPv6 reject rule fails closed!
    let stripped_sentinel = v4_from_script.replace(EGRESS_GUARD_COMMENT, "other-comment");
    assert!(matches!(
        verify_egress_guard_rules(&stripped_sentinel, &v6_from_script),
        EgressGuardStatus::Missing { missing_rules } if missing_rules.len() == 4
    ));
    let missing_host_loopback = v4_from_script
        .lines()
        .filter(|l| !l.contains("0.250.250.254/32"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(matches!(
        verify_egress_guard_rules(&missing_host_loopback, &v6_from_script),
        EgressGuardStatus::Missing { missing_rules }
            if missing_rules.iter().any(|r| r.contains("0.250.250.254/32"))
    ));
    assert!(matches!(
        verify_egress_guard_rules(&v4_from_script, ""),
        EgressGuardStatus::Missing { missing_rules }
            if missing_rules.iter().any(|r| r.contains("fd07:b51a:cc66::/48"))
    ));
}

// ============================================================================
// 5. Onboarding `.github/workflows/**` & `.tsf.toml` `extra_files` Prohibition
// ============================================================================

#[tokio::test]
async fn p4a_onboarding_extra_files_prohibits_github_workflows_and_tsf_toml() {
    let cidrs = vec!["127.0.0.0/8".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(enrolled_and_paused_projects()));
    let secrets = Arc::new(InMemorySecretStore::new());

    let state = Arc::new(UiConsoleState::new(UiConsoleConfig {
        ledger,
        projects,
        secret_store: secrets,
        ui_allowed_cidrs: allowlist,
        quota_reserves: QuotaReserves::default(),
        poll_interval_ms: 50,
        default_long_poll_timeout_ms: 1_000,
    }));
    let router = build_local_helper_router(state, Zeroizing::new(P4A_LOCAL_CAPABILITY.to_string()));

    let draft_toml = synthesize_draft_tsf_toml("main", &["rust".to_string()]);
    let draft_entry = synthesize_draft_project_entry("mikeacjones", "sample-app", 35);

    let post_open_config_pr = |extra_files: BTreeMap<String, String>| {
        let router = router.clone();
        let draft_toml = draft_toml.clone();
        let draft_entry = draft_entry.clone();
        async move {
            let payload = json!({
                "repo": "mikeacjones/sample-app",
                "default_branch": "main",
                "base_sha": PINNED_BASE_SHA,
                "tsf_toml": draft_toml,
                "project_entry": draft_entry,
                "extra_files": extra_files,
            });
            let req = Request::builder()
                .method(Method::POST)
                .uri("/local/v1/onboarding/open-config-pr")
                .header("content-type", "application/json")
                .header(LOCAL_CAPABILITY_HEADER, P4A_LOCAL_CAPABILITY)
                .body(Body::from(serde_json::to_vec(&payload).unwrap()))
                .unwrap();
            let resp = router.oneshot(req).await.unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
                .await
                .unwrap();
            let body: Value = serde_json::from_slice(&bytes).unwrap();
            (status, body)
        }
    };

    // Forbidden paths that MUST be rejected by `validate_config_pr_extra_files` (ADR-0004):
    let forbidden_cases: &[(&str, &str)] = &[
        (".github/workflows/ci.yml", "name: CI\non: push\n"),
        (".github/workflows/release.yml", "name: Release\non: push\n"),
        (".tsf.toml", "version = 1\n"),
        (".TSF.TOML", "version = 1\n"),
        ("../.github/workflows/ci.yml", "name: Escape\n"),
        (".tsf/watches/../../.github/workflows/ci.yml", "name: Escape\n"),
        (".tsf//watches/nightly.toml", "name = 'dup-slash'\n"),
        (".git/config", "[core]\n"),
    ];
    for &(path, content) in forbidden_cases {
        let mut extra = BTreeMap::new();
        extra.insert(path.to_string(), content.to_string());
        let (status, body) = post_open_config_pr(extra).await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "extra_files path '{path}' must be rejected 400: {body}"
        );
        assert_eq!(
            body["code"], "forbidden_extra_file_path",
            "extra_files path '{path}' must fail with forbidden_extra_file_path: {body}"
        );
    }

    // Case-colliding keys inside allowlisted `.tsf/watches/*` MUST also be rejected (macOS APFS safety).
    let mut colliding = BTreeMap::new();
    colliding.insert(".tsf/watches/nightly.toml".into(), "a = 1\n".into());
    colliding.insert(".tsf/watches/NIGHTLY.toml".into(), "a = 2\n".into());
    let (status_col, body_col) = post_open_config_pr(colliding).await;
    assert_eq!(status_col, StatusCode::BAD_REQUEST);
    assert_eq!(body_col["code"], "forbidden_extra_file_path");

    // Allowlisted paths (`AGENTS.md` and `.tsf/watches/*`) MUST pass `validate_config_pr_extra_files`
    // (advancing to downstream dry-run receipt verification rather than returning `forbidden_extra_file_path`).
    let mut allowed = BTreeMap::new();
    allowed.insert("AGENTS.md".into(), "# Agents\n".into());
    allowed.insert(".tsf/watches/nightly.toml".into(), "enabled = true\n".into());
    let (_status_ok, body_ok) = post_open_config_pr(allowed).await;
    assert_ne!(
        body_ok["code"], "forbidden_extra_file_path",
        "allowlisted extra_files paths must pass validate_config_pr_extra_files: {body_ok}"
    );
}
