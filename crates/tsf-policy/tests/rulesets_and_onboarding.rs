use serde_json::json;
use tsf_policy::config::{
    AutonomyMode, ConfigError, ProjectEntry, ProjectRepoEntry, ProjectsConfig,
    PublicSanitizationConfig, RepoRole, ScheduledTicketPolicy,
};
use tsf_policy::rulesets::{
    ExistingRuleset, ImmutableReleasesAction, RulesetAction, desired_default_branch_ruleset,
    desired_immutable_tags_ruleset, plan_immutable_releases, plan_ruleset_reconciliation,
};

#[test]
fn working_repo_human_merge_default_branch_ruleset_matches_spec() {
    let spec = desired_default_branch_ruleset(RepoRole::Primary, AutonomyMode::HumanMerge, None);
    let val = serde_json::to_value(&spec).expect("serialize ruleset");

    assert_eq!(val["name"], json!("tsf-default-branch"));
    assert_eq!(val["target"], json!("branch"));
    assert_eq!(val["enforcement"], json!("active"));
    assert_eq!(
        val["conditions"],
        json!({
            "ref_name": {
                "include": ["~DEFAULT_BRANCH"],
                "exclude": []
            }
        })
    );
    assert_eq!(
        val["bypass_actors"],
        json!([
            {
                "actor_id": 5,
                "actor_type": "RepositoryRole",
                "bypass_mode": "pull_request"
            }
        ])
    );

    let rules = val["rules"].as_array().expect("rules array");
    assert!(rules.contains(&json!({"type": "deletion"})));
    assert!(rules.contains(&json!({"type": "non_fast_forward"})));
    assert!(rules.contains(&json!({"type": "required_signatures"})));
    assert!(rules.contains(&json!({
        "type": "pull_request",
        "parameters": {
            "required_approving_review_count": 1,
            "dismiss_stale_reviews_on_push": true,
            "require_code_owner_review": false,
            "require_last_push_approval": false,
            "required_review_thread_resolution": true,
            "allowed_merge_methods": ["squash", "rebase", "merge"]
        }
    })));
    assert!(rules.contains(&json!({
        "type": "required_status_checks",
        "parameters": {
            "strict_required_status_checks_policy": false,
            "do_not_enforce_on_create": false,
            "required_status_checks": [
                {"context": "tsf/check"},
                {"context": "tsf/automated-review"}
            ]
        }
    })));
}

#[test]
fn companion_working_repo_includes_bot_checks_and_optional_integration_id() {
    let spec = desired_default_branch_ruleset(
        RepoRole::CompanionWorking,
        AutonomyMode::HumanMerge,
        Some(424242),
    );
    let val = serde_json::to_value(&spec).expect("serialize ruleset");
    let rules = val["rules"].as_array().expect("rules array");
    assert!(rules.contains(&json!({
        "type": "required_status_checks",
        "parameters": {
            "strict_required_status_checks_policy": false,
            "do_not_enforce_on_create": false,
            "required_status_checks": [
                {"context": "tsf/check", "integration_id": 424242},
                {"context": "tsf/automated-review", "integration_id": 424242}
            ]
        }
    })));
}

#[test]
fn public_release_default_branch_ruleset_omits_all_tsf_bot_checks() {
    let spec = desired_default_branch_ruleset(
        RepoRole::PublicRelease,
        AutonomyMode::AutonomousSquash,
        Some(424242),
    );
    let val = serde_json::to_value(&spec).expect("serialize ruleset");

    assert_eq!(val["name"], json!("tsf-default-branch"));
    assert_eq!(
        val["bypass_actors"],
        json!([
            {
                "actor_id": 5,
                "actor_type": "RepositoryRole",
                "bypass_mode": "pull_request"
            }
        ])
    );

    let rules = val["rules"].as_array().expect("rules array");
    assert!(rules.contains(&json!({"type": "deletion"})));
    assert!(rules.contains(&json!({"type": "non_fast_forward"})));
    assert!(rules.contains(&json!({"type": "required_signatures"})));
    assert!(rules.contains(&json!({
        "type": "pull_request",
        "parameters": {
            "required_approving_review_count": 1,
            "dismiss_stale_reviews_on_push": true,
            "require_code_owner_review": false,
            "require_last_push_approval": false,
            "required_review_thread_resolution": true,
            "allowed_merge_methods": ["squash", "rebase", "merge"]
        }
    })));
    assert!(
        !rules.iter().any(|r| r["type"] == "required_status_checks"),
        "public_release repos must omit required_status_checks"
    );

    let raw = serde_json::to_string(&val).expect("stringify");
    assert!(
        !raw.contains("tsf/"),
        "public_release ruleset must have zero tsf/* bot check footprint: {raw}"
    );
}

#[test]
fn autonomous_squash_working_repo_reconciles_zero_approvals_squash_only_and_adversarial_check() {
    let spec =
        desired_default_branch_ruleset(RepoRole::Primary, AutonomyMode::AutonomousSquash, None);
    let val = serde_json::to_value(&spec).expect("serialize ruleset");

    // Never adds a bot bypass actor; keeps only RepositoryRole 5 pull_request bypass.
    assert_eq!(
        val["bypass_actors"],
        json!([
            {
                "actor_id": 5,
                "actor_type": "RepositoryRole",
                "bypass_mode": "pull_request"
            }
        ])
    );

    let rules = val["rules"].as_array().expect("rules array");
    assert!(rules.contains(&json!({
        "type": "pull_request",
        "parameters": {
            "required_approving_review_count": 0,
            "dismiss_stale_reviews_on_push": true,
            "require_code_owner_review": false,
            "require_last_push_approval": false,
            "required_review_thread_resolution": true,
            "allowed_merge_methods": ["squash"]
        }
    })));
    assert!(rules.contains(&json!({
        "type": "required_status_checks",
        "parameters": {
            "strict_required_status_checks_policy": false,
            "do_not_enforce_on_create": false,
            "required_status_checks": [
                {"context": "tsf/check"},
                {"context": "tsf/automated-review"},
                {"context": "tsf/adversarial-verify"}
            ]
        }
    })));
}

#[test]
fn immutable_tags_ruleset_blocks_all_tag_mutations_with_zero_bypass() {
    let spec = desired_immutable_tags_ruleset();
    let val = serde_json::to_value(&spec).expect("serialize ruleset");

    assert_eq!(val["name"], json!("tsf-immutable-tags"));
    assert_eq!(val["target"], json!("tag"));
    assert_eq!(val["enforcement"], json!("active"));
    assert_eq!(
        val["conditions"],
        json!({
            "ref_name": {
                "include": ["~ALL"],
                "exclude": []
            }
        })
    );
    assert_eq!(val["bypass_actors"], json!([]));
    assert_eq!(
        val["rules"],
        json!([
            {"type": "update"},
            {"type": "deletion"},
            {"type": "non_fast_forward"}
        ])
    );
}

#[test]
fn plan_ruleset_reconciliation_creates_updates_or_skips_idempotently() {
    let desired = desired_default_branch_ruleset(RepoRole::Primary, AutonomyMode::HumanMerge, None);

    // 1. Not present -> Create
    assert_eq!(
        plan_ruleset_reconciliation(&[], &desired),
        RulesetAction::Create(desired.clone())
    );

    // 2. Present with matching semantics plus GitHub server metadata -> Unchanged
    let mut server_obj = serde_json::to_value(&desired).expect("serialize");
    server_obj["id"] = json!(777);
    server_obj["node_id"] = json!("RRS_lAC...");
    server_obj["source"] = json!("mikeacjones/demo");
    server_obj["created_at"] = json!("2026-12-09T00:00:00Z");
    let existing: ExistingRuleset =
        serde_json::from_value(server_obj).expect("parse existing ruleset");
    assert_eq!(
        plan_ruleset_reconciliation(&[existing], &desired),
        RulesetAction::Unchanged { id: 777 }
    );

    // 3. Present with drifted rules (e.g. missing required_signatures) -> Update
    let mut drifted_val = serde_json::to_value(&desired).expect("serialize");
    drifted_val["id"] = json!(888);
    drifted_val["rules"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["type"] != "required_signatures");
    let drifted: ExistingRuleset = serde_json::from_value(drifted_val).expect("parse drifted");
    assert_eq!(
        plan_ruleset_reconciliation(&[drifted], &desired),
        RulesetAction::Update {
            id: 888,
            spec: desired
        }
    );

    // 4. Immutable releases planner
    assert_eq!(
        plan_immutable_releases(Some(true)),
        ImmutableReleasesAction::AlreadyEnabled
    );
    assert_eq!(
        plan_immutable_releases(Some(false)),
        ImmutableReleasesAction::Enable
    );
    assert_eq!(
        plan_immutable_releases(None),
        ImmutableReleasesAction::Enable
    );
}

#[test]
fn projects_config_slug_parsing_upsert_and_pause_resume_work() {
    let parsed = ProjectRepoEntry::parse_slug("mikeacjones/temporal-sdk-zig", RepoRole::Primary)
        .expect("valid slug");
    assert_eq!(parsed.owner, "mikeacjones");
    assert_eq!(parsed.name, "temporal-sdk-zig");
    assert_eq!(parsed.full_name(), "mikeacjones/temporal-sdk-zig");

    for bad in [
        "",
        "noslash",
        "/repo",
        "owner/",
        "a/b/c",
        "../evil",
        "owner/..",
        "owner/repo name",
    ] {
        assert!(
            ProjectRepoEntry::parse_slug(bad, RepoRole::Primary).is_err(),
            "slug '{bad}' must be rejected"
        );
    }

    let mut cfg = ProjectsConfig {
        version: 1,
        projects: Vec::new(),
    };
    let entry = ProjectEntry {
        project_id: "audiobookshelf-ios".into(),
        enabled: true,
        autonomy_mode: AutonomyMode::HumanMerge,
        max_timeout_minutes: 35,
        max_concurrent_workitems: 2,
        explore_auto_ready: false,
        schedules_enabled: false,
        max_scheduled_runs_per_day: 4,
        scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
        repos: vec![
            ProjectRepoEntry::parse_slug("mikeacjones/audiobookshelf-ios", RepoRole::Primary)
                .unwrap(),
            ProjectRepoEntry::parse_slug("mikeacjones/SpokenShelf", RepoRole::PublicRelease)
                .unwrap(),
        ],
        public_sanitization: Some(PublicSanitizationConfig {
            include_paths: vec!["SpokenShelf/**".into()],
            public_owned_paths: vec!["LICENSE".into()],
            forbidden_patterns: vec!["audiobookshelf-ios".into()],
            public_pages_urls: vec![],
            ingest_public_issues: true,
            asset_copies: vec![],
        }),
        testflight: None,
        feature_planning: None,
        ci: Default::default(),
        ticket_tracker: None,
    };

    cfg.upsert_project(entry.clone())
        .expect("initial upsert succeeds");
    assert_eq!(cfg.projects.len(), 1);

    // Re-upserting same project_id replaces in place cleanly.
    let mut updated = entry.clone();
    updated.max_timeout_minutes = 30;
    cfg.upsert_project(updated)
        .expect("idempotent re-upsert succeeds");
    assert_eq!(cfg.projects.len(), 1);
    assert_eq!(cfg.projects[0].max_timeout_minutes, 30);

    // Pause and resume toggle enabled state cleanly.
    let was_enabled = cfg
        .set_project_enabled("audiobookshelf-ios", false)
        .expect("pause succeeds");
    assert!(was_enabled);
    assert!(!cfg.projects[0].enabled);
    assert!(
        cfg.find_enrolled_repo("mikeacjones", "audiobookshelf-ios")
            .is_none(),
        "paused project must not match find_enrolled_repo"
    );

    let was_enabled = cfg
        .set_project_enabled("audiobookshelf-ios", true)
        .expect("resume succeeds");
    assert!(!was_enabled);
    assert!(cfg.projects[0].enabled);

    // Unknown project errors cleanly.
    assert!(matches!(
        cfg.set_project_enabled("nonexistent", false),
        Err(ConfigError::Validation(_))
    ));

    // Multiple public_release repos in one project are rejected.
    let mut two_public = entry;
    two_public.project_id = "two-public".into();
    two_public.repos = vec![
        ProjectRepoEntry::parse_slug("mikeacjones/priv-two", RepoRole::Primary).unwrap(),
        ProjectRepoEntry::parse_slug("mikeacjones/pub-a", RepoRole::PublicRelease).unwrap(),
        ProjectRepoEntry::parse_slug("mikeacjones/pub-b", RepoRole::PublicRelease).unwrap(),
    ];
    assert!(matches!(
        cfg.upsert_project(two_public),
        Err(ConfigError::Validation(_))
    ));
}

#[test]
fn autonomous_ruleset_supports_configurable_merge_method_rebase_merge_and_squash() {
    use tsf_policy::config::MergeMethod;
    use tsf_policy::rulesets::desired_default_branch_ruleset_with_merge_method;

    for (method, expected) in [
        (MergeMethod::Rebase, "rebase"),
        (MergeMethod::Merge, "merge"),
        (MergeMethod::Squash, "squash"),
    ] {
        let spec = desired_default_branch_ruleset_with_merge_method(
            RepoRole::Primary,
            AutonomyMode::AutonomousSquash,
            None,
            method,
        );
        let val = serde_json::to_value(&spec).unwrap();
        let pr_rule = val["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["type"] == "pull_request")
            .unwrap();
        assert_eq!(
            pr_rule["parameters"]["allowed_merge_methods"],
            json!([expected])
        );
    }
}
