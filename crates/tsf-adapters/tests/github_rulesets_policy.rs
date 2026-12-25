//! GitHub Repository Rulesets payload construction, idempotent reconciliation planning,
//! and fail-closed [`evaluate_protection_floor`] verification (ADR-0004, ADR-0011, ADR-0020).

use serde_json::json;
use tsf_adapters::github_rulesets::{
    ExistingGitHubRuleset, GitHubImmutableReleasesAction, GitHubRulesetAction,
    build_github_protection_report, desired_github_default_branch_ruleset,
    desired_github_immutable_tags_ruleset, plan_github_immutable_releases,
    plan_github_ruleset_reconciliation,
};
use tsf_policy::config::{AutonomyMode, MergeMethod, RepoRole};
use tsf_policy::protection::{
    NativeGuaranteeLevel, ProtectionCapability, ProtectionIntent, evaluate_protection_floor,
};

#[test]
fn working_repo_human_merge_default_branch_ruleset_matches_spec() {
    let spec = desired_github_default_branch_ruleset(
        RepoRole::Primary,
        AutonomyMode::HumanMerge,
        None,
        MergeMethod::Squash,
    );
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
    let spec = desired_github_default_branch_ruleset(
        RepoRole::CompanionWorking,
        AutonomyMode::HumanMerge,
        Some(424242),
        MergeMethod::Squash,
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
    let spec = desired_github_default_branch_ruleset(
        RepoRole::PublicRelease,
        AutonomyMode::AutonomousSquash,
        Some(424242),
        MergeMethod::Squash,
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
    let spec = desired_github_default_branch_ruleset(
        RepoRole::Primary,
        AutonomyMode::AutonomousSquash,
        None,
        MergeMethod::Squash,
    );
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
    let spec = desired_github_immutable_tags_ruleset();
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
    let desired = desired_github_default_branch_ruleset(
        RepoRole::Primary,
        AutonomyMode::HumanMerge,
        None,
        MergeMethod::Squash,
    );

    // 1. Not present -> Create
    assert_eq!(
        plan_github_ruleset_reconciliation(&[], &desired),
        GitHubRulesetAction::Create(desired.clone())
    );

    // 2. Present with matching semantics plus GitHub server metadata -> Unchanged
    let mut server_obj = serde_json::to_value(&desired).expect("serialize");
    server_obj["id"] = json!(777);
    server_obj["node_id"] = json!("RRS_lAC...");
    server_obj["source"] = json!("mikeacjones/demo");
    server_obj["created_at"] = json!("2026-12-09T00:00:00Z");
    let existing: ExistingGitHubRuleset =
        serde_json::from_value(server_obj).expect("parse existing ruleset");
    assert_eq!(
        plan_github_ruleset_reconciliation(&[existing], &desired),
        GitHubRulesetAction::Unchanged { id: 777 }
    );

    // 3. Present with drifted rules (e.g. missing required_signatures) -> Update
    let mut drifted_val = serde_json::to_value(&desired).expect("serialize");
    drifted_val["id"] = json!(888);
    drifted_val["rules"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["type"] != "required_signatures");
    let drifted: ExistingGitHubRuleset = serde_json::from_value(drifted_val).expect("parse drifted");
    assert_eq!(
        plan_github_ruleset_reconciliation(&[drifted], &desired),
        GitHubRulesetAction::Update {
            id: 888,
            spec: desired
        }
    );

    // 4. Immutable releases planner
    assert_eq!(
        plan_github_immutable_releases(Some(true)),
        GitHubImmutableReleasesAction::AlreadyEnabled
    );
    assert_eq!(
        plan_github_immutable_releases(Some(false)),
        GitHubImmutableReleasesAction::Enable
    );
    assert_eq!(
        plan_github_immutable_releases(None),
        GitHubImmutableReleasesAction::Enable
    );
}

#[test]
fn autonomous_ruleset_supports_configurable_merge_method_rebase_merge_and_squash() {
    for (method, expected) in [
        (MergeMethod::Rebase, "rebase"),
        (MergeMethod::Merge, "merge"),
        (MergeMethod::Squash, "squash"),
    ] {
        let spec = desired_github_default_branch_ruleset(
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

#[test]
fn github_protection_report_evaluates_autonomy_protection_floor_fail_closed() {
    let intent = ProtectionIntent::for_working_repository(AutonomyMode::AutonomousSquash);
    let pinned_branch = desired_github_default_branch_ruleset(
        RepoRole::Primary,
        AutonomyMode::AutonomousSquash,
        Some(424242),
        MergeMethod::Squash,
    );
    let tags = desired_github_immutable_tags_ruleset();

    let installed = vec![
        ExistingGitHubRuleset {
            id: 1,
            name: pinned_branch.name.clone(),
            target: pinned_branch.target.clone(),
            enforcement: pinned_branch.enforcement.clone(),
            conditions: pinned_branch.conditions.clone(),
            bypass_actors: pinned_branch.bypass_actors.clone(),
            rules: pinned_branch.rules.clone(),
        },
        ExistingGitHubRuleset {
            id: 2,
            name: tags.name.clone(),
            target: tags.target.clone(),
            enforcement: tags.enforcement.clone(),
            conditions: tags.conditions.clone(),
            bypass_actors: tags.bypass_actors.clone(),
            rules: tags.rules.clone(),
        },
    ];

    let verified_report =
        build_github_protection_report(&intent, &installed, Some(true), Some(424242));
    assert!(verified_report.integration_id_verified);
    assert_eq!(
        verified_report.required_checks,
        NativeGuaranteeLevel::VerifiedNative
    );
    let ok_eval = evaluate_protection_floor(
        &intent,
        &verified_report,
        AutonomyMode::AutonomousSquash,
        false,
    );
    assert!(ok_eval.eligible);
    assert!(ok_eval.blocking_reasons.is_empty());

    // Unpinned checks (omitted integration_id) MUST fail closed under autonomous_squash!
    let unpinned_branch = desired_github_default_branch_ruleset(
        RepoRole::Primary,
        AutonomyMode::AutonomousSquash,
        None,
        MergeMethod::Squash,
    );
    let unpinned_installed = vec![
        ExistingGitHubRuleset {
            id: 1,
            name: unpinned_branch.name,
            target: unpinned_branch.target,
            enforcement: unpinned_branch.enforcement,
            conditions: unpinned_branch.conditions,
            bypass_actors: unpinned_branch.bypass_actors,
            rules: unpinned_branch.rules,
        },
        installed[1].clone(),
    ];
    let unpinned_report =
        build_github_protection_report(&intent, &unpinned_installed, Some(true), None);
    assert!(!unpinned_report.integration_id_verified);
    let fail_eval = evaluate_protection_floor(
        &intent,
        &unpinned_report,
        AutonomyMode::AutonomousSquash,
        true,
    );
    assert!(!fail_eval.eligible);
    assert!(fail_eval
        .degraded_guarantees
        .iter()
        .any(|d| d.capability == ProtectionCapability::SourcePinnedRequiredChecks));
}

#[test]
fn codex_p4b_p1_4_protection_report_rejects_unknown_expected_app_id_bypass_actors_and_excludes() {
    use tsf_adapters::github_rulesets::BypassActor;

    let intent = ProtectionIntent::for_working_repository(AutonomyMode::AutonomousSquash);
    let pinned_branch = desired_github_default_branch_ruleset(
        RepoRole::Primary,
        AutonomyMode::AutonomousSquash,
        Some(424242),
        MergeMethod::Squash,
    );
    let tags = desired_github_immutable_tags_ruleset();

    let base_branch = ExistingGitHubRuleset {
        id: 1,
        name: pinned_branch.name,
        target: pinned_branch.target,
        enforcement: pinned_branch.enforcement,
        conditions: pinned_branch.conditions,
        bypass_actors: pinned_branch.bypass_actors,
        rules: pinned_branch.rules,
    };
    let base_tags = ExistingGitHubRuleset {
        id: 2,
        name: tags.name,
        target: tags.target,
        enforcement: tags.enforcement,
        conditions: tags.conditions,
        bypass_actors: tags.bypass_actors,
        rules: tags.rules,
    };

    // 1. Unknown expected_integration_id (`None`) MUST NEVER produce VerifiedNative / integration_id_verified,
    //    even when the live ruleset carries a positive integration_id (424242)!
    let unknown_expected = build_github_protection_report(
        &intent,
        &[base_branch.clone(), base_tags.clone()],
        Some(true),
        None,
    );
    assert!(
        !unknown_expected.integration_id_verified,
        "expected_integration_id=None must NEVER mark integration_id_verified=true"
    );
    assert_ne!(
        unknown_expected.required_checks,
        NativeGuaranteeLevel::VerifiedNative,
        "expected_integration_id=None must NEVER mark required_checks=VerifiedNative"
    );
    let unknown_eval = evaluate_protection_floor(
        &intent,
        &unknown_expected,
        AutonomyMode::AutonomousSquash,
        true,
    );
    assert!(!unknown_eval.eligible);

    // 2. Unauthorized bypass_actors (bot Integration bypass, non-admin role, or bypass_mode='always')
    //    MUST NEVER produce VerifiedNative default_branch_protection!
    for bad_actor in [
        BypassActor {
            actor_id: 424242,
            actor_type: "Integration".into(),
            bypass_mode: "always".into(),
        },
        BypassActor {
            actor_id: 4,
            actor_type: "RepositoryRole".into(),
            bypass_mode: "pull_request".into(),
        },
        BypassActor {
            actor_id: 5,
            actor_type: "RepositoryRole".into(),
            bypass_mode: "always".into(),
        },
    ] {
        let mut bypassed = base_branch.clone();
        bypassed.bypass_actors.push(bad_actor);
        let report = build_github_protection_report(
            &intent,
            &[bypassed, base_tags.clone()],
            Some(true),
            Some(424242),
        );
        assert_ne!(
            report.default_branch_protection,
            NativeGuaranteeLevel::VerifiedNative,
            "unauthorized bypass_actor must downgrade default_branch_protection"
        );
        let eval = evaluate_protection_floor(&intent, &report, AutonomyMode::AutonomousSquash, true);
        assert!(!eval.eligible);
        assert!(eval
            .degraded_guarantees
            .iter()
            .any(|d| d.capability == ProtectionCapability::DefaultBranchProtection));
    }

    // 3. Excluded `~DEFAULT_BRANCH` (or `*` or `refs/heads/main`) in `conditions.ref_name.exclude`
    //    MUST NEVER produce VerifiedNative default_branch_protection!
    for excluded_pattern in ["~DEFAULT_BRANCH", "*", "refs/heads/main"] {
        let mut excluded = base_branch.clone();
        excluded
            .conditions
            .ref_name
            .exclude
            .push(excluded_pattern.into());
        let report = build_github_protection_report(
            &intent,
            &[excluded, base_tags.clone()],
            Some(true),
            Some(424242),
        );
        assert_ne!(
            report.default_branch_protection,
            NativeGuaranteeLevel::VerifiedNative,
            "ref_name.exclude=['{excluded_pattern}'] must downgrade default_branch_protection"
        );
        let eval = evaluate_protection_floor(&intent, &report, AutonomyMode::AutonomousSquash, true);
        assert!(!eval.eligible);
    }

    // 4. Excluded tags in `tsf-immutable-tags` MUST NEVER produce VerifiedNative immutable_tags!
    let mut excluded_tags = base_tags;
    excluded_tags
        .conditions
        .ref_name
        .exclude
        .push("refs/tags/v*".into());
    let tags_report = build_github_protection_report(
        &intent,
        &[base_branch, excluded_tags],
        Some(true),
        Some(424242),
    );
    assert_ne!(
        tags_report.immutable_tags,
        NativeGuaranteeLevel::VerifiedNative
    );
    let tags_eval =
        evaluate_protection_floor(&intent, &tags_report, AutonomyMode::AutonomousSquash, true);
    assert!(!tags_eval.eligible);
}

#[test]
fn human_merge_ruleset_disallows_squash_unless_explicitly_configured_in_tsf_toml() {
    for method in [MergeMethod::Rebase, MergeMethod::Merge] {
        let spec = desired_github_default_branch_ruleset(
            RepoRole::Primary,
            AutonomyMode::HumanMerge,
            Some(6139565),
            method,
        );
        let pr_rule = spec
            .rules
            .iter()
            .find(|r| r.rule_type == "pull_request")
            .expect("pull_request rule present");
        let allowed = pr_rule
            .parameters
            .as_ref()
            .unwrap()
            .get("allowed_merge_methods")
            .unwrap();
        assert_eq!(
            allowed,
            &serde_json::json!(["rebase", "merge"]),
            "human_merge ruleset for merge_method={method:?} must exclude squash to prevent tsf-factory[bot] author leaks"
        );
    }

    let opt_in_squash = desired_github_default_branch_ruleset(
        RepoRole::Primary,
        AutonomyMode::HumanMerge,
        Some(6139565),
        MergeMethod::Squash,
    );
    let pr_rule = opt_in_squash
        .rules
        .iter()
        .find(|r| r.rule_type == "pull_request")
        .unwrap();
    assert_eq!(
        pr_rule.parameters.as_ref().unwrap()["allowed_merge_methods"],
        serde_json::json!(["squash", "rebase", "merge"])
    );
}
