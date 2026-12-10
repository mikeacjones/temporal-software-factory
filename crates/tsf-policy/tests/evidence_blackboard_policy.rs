use serde_json::json;
use tsf_policy::config::ProjectsConfig;
use tsf_policy::evidence::{
    CI_HEALTH_ROLLING_WINDOW_MS, CiHealthStepSummary, DISCOVERY_BLOCK_SCHEMA, DISCOVERY_TTL_MS,
    EvidenceBlackboardInput, FLAKE_SIGHTING_BLOCK_SCHEMA, MAX_BLACKBOARD_BYTES,
    MAX_BLACKBOARD_ENTRIES_PER_STREAM, compute_discovery_anchor_hash,
    discovery_id_from_anchor_hash, is_discovery_staled_by_push, normalize_discovery_paths,
    render_evidence_blackboard_for_role,
};
use tsf_policy::implement::PromptDiscoveryInput;
use tsf_policy::mcp::{
    AgentTaskRole, ContextStreamKind, DiscoveryKind, McpToolKind, can_call_tool,
    can_read_context_stream,
};
use tsf_policy::webhook::{
    WebhookDropReason, WebhookRouteDecision, route_github_webhook,
    route_github_webhook_with_base_branch_override,
};
use tsf_policy::workitem::DEFAULT_OPERATOR_LOGIN;

fn sample_projects() -> ProjectsConfig {
    ProjectsConfig::from_toml_str(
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
    .expect("valid projects.toml")
}

#[test]
fn role_grant_matrix_and_prompt_renderer_enforce_strict_stream_isolation_and_8kib_20_entry_bounds() {
    assert_eq!(DISCOVERY_TTL_MS, 30 * 24 * 60 * 60 * 1000);
    assert_eq!(CI_HEALTH_ROLLING_WINDOW_MS, 30 * 24 * 60 * 60 * 1000);
    assert_eq!(MAX_BLACKBOARD_ENTRIES_PER_STREAM, 20);
    assert_eq!(MAX_BLACKBOARD_BYTES, 8 * 1024);
    assert_eq!(DISCOVERY_BLOCK_SCHEMA, "discovery@1");
    assert_eq!(FLAKE_SIGHTING_BLOCK_SCHEMA, "flake-sighting@1");

    let discoveries: Vec<PromptDiscoveryInput> = (0..28)
        .map(|i| PromptDiscoveryInput {
            kind: "root_cause".into(),
            repo: "mikeacjones/audiobookshelf-ios".into(),
            paths: vec![format!("Sources/Feature{i}.swift")],
            symbol: Some(format!("handleEvent{i}")),
            summary: format!("Discovery #{i}: {}", "x".repeat(360)),
        })
        .collect();
    let ci_health: Vec<CiHealthStepSummary> = (0..25)
        .map(|i| CiHealthStepSummary {
            repo: "mikeacjones/audiobookshelf-ios".into(),
            step_name: format!("step-{i:02}"),
            pass_count: 18,
            flake_count: if i % 3 == 0 { 2 } else { 0 },
            fail_count: 1,
            refused_count: 0,
            latest_recorded_at_ms: 1_765_400_000_000,
        })
        .collect();
    let input = EvidenceBlackboardInput {
        discoveries,
        ci_health,
    };

    // 1. Cold Brakes (`AutomatedReview`, Stage-2 `AdversarialVerify`) + leak-sensitive/pre-repo
    //    roles (`PublicRelease`, `Inception`) MUST receive zero discoveries and zero ci-health.
    for denied_role in [
        AgentTaskRole::AutomatedReview,
        AgentTaskRole::AdversarialVerify,
        AgentTaskRole::PublicRelease,
        AgentTaskRole::Inception,
    ] {
        assert!(!can_read_context_stream(
            denied_role,
            ContextStreamKind::Discoveries
        ));
        assert!(!can_read_context_stream(
            denied_role,
            ContextStreamKind::CiHealth
        ));
        assert!(!can_call_tool(denied_role, McpToolKind::RecordDiscovery));

        let rendered = render_evidence_blackboard_for_role(denied_role, &input);
        assert!(
            rendered.markdown.is_empty(),
            "role {denied_role} must never receive blackboard markdown"
        );
        assert_eq!(rendered.included_discoveries, 0);
        assert_eq!(rendered.discoveries_bytes, 0);
        assert_eq!(rendered.included_ci_health, 0);
        assert_eq!(rendered.ci_health_bytes, 0);
    }

    // 2. `Implement`, `Rework`, `Explore`, `Decompose`, `Wayfinder`:
    //    authorized for `<project>/discoveries` ONLY (`ci_health` hidden!), bounded `<= 20` & `<= 8 KiB`.
    for disc_only_role in [
        AgentTaskRole::Implement,
        AgentTaskRole::Rework,
        AgentTaskRole::Explore,
        AgentTaskRole::Decompose,
        AgentTaskRole::Wayfinder,
    ] {
        assert!(can_read_context_stream(
            disc_only_role,
            ContextStreamKind::Discoveries
        ));
        assert!(!can_read_context_stream(
            disc_only_role,
            ContextStreamKind::CiHealth
        ));

        let rendered = render_evidence_blackboard_for_role(disc_only_role, &input);
        assert!(rendered.included_discoveries > 0);
        assert!(rendered.included_discoveries <= 20);
        assert!(rendered.discoveries_bytes <= 8 * 1024);
        assert_eq!(rendered.included_ci_health, 0);
        assert_eq!(rendered.ci_health_bytes, 0);
        assert!(rendered.markdown.len() <= 8 * 1024);
        assert!(rendered.markdown.contains("## Project Discoveries"));
        assert!(!rendered.markdown.contains("CI Health"));
    }

    // 3. `Scout`, `Ratchet`, `Retro`:
    //    authorized for BOTH `<project>/discoveries` AND `<project>/ci-health`, bounded `<= 20` & `<= 8 KiB`.
    for both_role in [
        AgentTaskRole::Scout,
        AgentTaskRole::Ratchet,
        AgentTaskRole::Retro,
    ] {
        assert!(can_read_context_stream(
            both_role,
            ContextStreamKind::Discoveries
        ));
        assert!(can_read_context_stream(
            both_role,
            ContextStreamKind::CiHealth
        ));

        let rendered = render_evidence_blackboard_for_role(both_role, &input);
        assert!(rendered.included_discoveries > 0);
        assert!(rendered.included_discoveries <= 20);
        assert!(rendered.included_ci_health > 0);
        assert!(rendered.included_ci_health <= 20);
        assert!(rendered.discoveries_bytes <= 8 * 1024);
        assert!(rendered.ci_health_bytes <= 8 * 1024);
        assert!(
            rendered.markdown.len() <= 8 * 1024,
            "combined blackboard section ({}) must respect 8 KiB cap",
            rendered.markdown.len()
        );
        assert!(rendered.markdown.contains("## Project Discoveries"));
        assert!(rendered.markdown.contains("## Rolling 30-Day CI Health"));
    }
}

#[test]
fn discovery_anchor_hash_canonicalizes_paths_and_path_staleness_matches_exact_dir_and_globs_per_repo() {
    let norm_a = normalize_discovery_paths(&[
        "./Sources/Player/AudioEngine.swift".into(),
        "Sources/Player/Queue.swift".into(),
        "Sources/Player/AudioEngine.swift".into(),
    ]);
    let norm_b = normalize_discovery_paths(&[
        "/Sources/Player/Queue.swift".into(),
        "Sources/Player/AudioEngine.swift/".into(),
    ]);
    assert_eq!(
        norm_a,
        vec![
            "Sources/Player/AudioEngine.swift".to_string(),
            "Sources/Player/Queue.swift".to_string(),
        ]
    );
    assert_eq!(norm_a, norm_b);

    let h1 = compute_discovery_anchor_hash(
        "audiobookshelf-ios",
        "mikeacjones/audiobookshelf-ios",
        DiscoveryKind::Invariant,
        &norm_a,
        Some(" AudioEngine.start "),
    );
    let h2 = compute_discovery_anchor_hash(
        "audiobookshelf-ios",
        "mikeacjones/audiobookshelf-ios",
        DiscoveryKind::Invariant,
        &norm_b,
        Some("AudioEngine.start"),
    );
    assert_eq!(h1, h2);
    assert_eq!(discovery_id_from_anchor_hash(&h1).len(), 21); // "disc-" + 16 hex

    // Exact file touch on matching repo -> stale
    assert!(is_discovery_staled_by_push(
        "mikeacjones/audiobookshelf-ios",
        &["Sources/Player/AudioEngine.swift".into()],
        "mikeacjones",
        "audiobookshelf-ios",
        &["README.md".into(), "Sources/Player/AudioEngine.swift".into()],
    ));

    // Short repo slug in discovery matches pushed repo name
    assert!(is_discovery_staled_by_push(
        "audiobookshelf-ios",
        &["Sources/Player".into()],
        "mikeacjones",
        "audiobookshelf-ios",
        &["Sources/Player/Nested/Track.swift".into()],
    ));

    // Glob pattern in discovery paths matches touched file
    assert!(is_discovery_staled_by_push(
        "mikeacjones/audiobookshelf-ios",
        &["Sources/**/Player*.swift".into()],
        "mikeacjones",
        "audiobookshelf-ios",
        &["Sources/UI/PlayerView.swift".into()],
    ));

    // False segment prefix ("Sources/Play" vs "Sources/Player.swift") MUST NOT false-match!
    assert!(!is_discovery_staled_by_push(
        "mikeacjones/audiobookshelf-ios",
        &["Sources/Play".into()],
        "mikeacjones",
        "audiobookshelf-ios",
        &["Sources/Player.swift".into()],
    ));

    // Push on a sibling companion repo MUST NOT stale a discovery anchored to primary repo!
    assert!(!is_discovery_staled_by_push(
        "mikeacjones/audiobookshelf-ios",
        &["Sources/Player/AudioEngine.swift".into()],
        "mikeacjones",
        "abs-companion",
        &["Sources/Player/AudioEngine.swift".into()],
    ));
}

#[test]
fn webhook_routing_extracts_base_branch_push_paths_and_drops_non_base_or_deleted_or_public_pushes() {
    let projects = sample_projects();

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

    match route_github_webhook("push", &base_push, &projects, DEFAULT_OPERATOR_LOGIN).unwrap() {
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

    // Custom `.tsf.toml` base_branch override (`develop`) routes push on `refs/heads/develop`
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
    match route_github_webhook_with_base_branch_override(
        "push",
        &develop_push,
        &projects,
        DEFAULT_OPERATOR_LOGIN,
        Some("develop"),
    )
    .unwrap()
    {
        WebhookRouteDecision::BaseBranchPush(p) => {
            assert_eq!(p.source_repo_name, "abs-companion");
            assert_eq!(p.branch, "develop");
            assert_eq!(p.modified_paths, vec!["Companion/Sync.swift".to_string()]);
        }
        other => panic!("expected BaseBranchPush with override, got {other:?}"),
    }

    // Feature branch push drops quietly without workflow dispatch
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
        route_github_webhook("push", &feature_push, &projects, DEFAULT_OPERATOR_LOGIN).unwrap(),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::IgnoredPushRef { .. }
        }
    ));

    // PublicRelease repo push remains passive (`PassivePublicReleaseRepo`)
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
        route_github_webhook("push", &public_push, &projects, DEFAULT_OPERATOR_LOGIN).unwrap(),
        WebhookRouteDecision::Drop {
            reason: WebhookDropReason::PassivePublicReleaseRepo
        }
    );
}
