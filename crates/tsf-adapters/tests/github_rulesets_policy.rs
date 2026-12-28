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
    let pr_gate = tsf_adapters::github_rulesets::desired_github_pr_gate_ruleset(
        &intent,
        Some(424242),
        MergeMethod::Squash,
    )
    .expect("companion tsf-default-branch-pr ruleset for autonomous_squash + squash");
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
        ExistingGitHubRuleset {
            id: 3,
            name: pr_gate.name.clone(),
            target: pr_gate.target.clone(),
            enforcement: pr_gate.enforcement.clone(),
            conditions: pr_gate.conditions.clone(),
            bypass_actors: pr_gate.bypass_actors.clone(),
            rules: pr_gate.rules.clone(),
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

#[test]
fn autonomous_rebase_splits_pr_gate_ruleset_and_verifies_fail_closed() {
    use tsf_adapters::github_rulesets::{
        BypassActor, DEFAULT_BRANCH_PR_RULESET_NAME, RulesetRule, desired_github_pr_gate_ruleset,
    };

    let intent = ProtectionIntent::for_working_repository(AutonomyMode::AutonomousSquash);
    let app_id = 6139565;

    // 1. Under autonomous_squash + rebase + verified app_id:
    //    - tsf-default-branch omits `pull_request` and keeps ZERO Integration bypass actors.
    //    - tsf-default-branch-pr holds ONLY `pull_request` with Integration(app_id, always).
    let branch_spec = desired_github_default_branch_ruleset(
        RepoRole::Primary,
        AutonomyMode::AutonomousSquash,
        Some(app_id),
        MergeMethod::Rebase,
    );
    assert!(
        !branch_spec.rules.iter().any(|r| r.rule_type == "pull_request"),
        "tsf-default-branch must delegate pull_request to tsf-default-branch-pr under autonomous_squash + rebase"
    );
    assert!(
        branch_spec.rules.iter().any(|r| r.rule_type == "required_signatures")
            && branch_spec.rules.iter().any(|r| r.rule_type == "non_fast_forward")
            && branch_spec.rules.iter().any(|r| r.rule_type == "deletion")
            && branch_spec.rules.iter().any(|r| r.rule_type == "required_status_checks")
    );
    assert_eq!(
        serde_json::to_value(&branch_spec.bypass_actors).unwrap(),
        json!([{
            "actor_id": 5,
            "actor_type": "RepositoryRole",
            "bypass_mode": "pull_request"
        }])
    );

    let pr_gate_spec = desired_github_pr_gate_ruleset(&intent, Some(app_id), MergeMethod::Rebase)
        .expect("companion tsf-default-branch-pr ruleset expected");
    assert_eq!(pr_gate_spec.name, DEFAULT_BRANCH_PR_RULESET_NAME);
    assert_eq!(pr_gate_spec.rules.len(), 1);
    assert_eq!(pr_gate_spec.rules[0].rule_type, "pull_request");
    assert_eq!(
        pr_gate_spec.rules[0].parameters.as_ref().unwrap()["allowed_merge_methods"],
        json!(["merge", "rebase"])
    );
    assert_eq!(
        serde_json::to_value(&pr_gate_spec.bypass_actors).unwrap(),
        json!([
            {
                "actor_id": 5,
                "actor_type": "RepositoryRole",
                "bypass_mode": "pull_request"
            },
            {
                "actor_id": app_id,
                "actor_type": "Integration",
                "bypass_mode": "always"
            }
        ])
    );

    let tags_spec = desired_github_immutable_tags_ruleset();
    let installed_branch = ExistingGitHubRuleset {
        id: 10,
        name: branch_spec.name,
        target: branch_spec.target,
        enforcement: branch_spec.enforcement,
        conditions: branch_spec.conditions,
        bypass_actors: branch_spec.bypass_actors,
        rules: branch_spec.rules,
    };
    let installed_pr_gate = ExistingGitHubRuleset {
        id: 11,
        name: pr_gate_spec.name,
        target: pr_gate_spec.target,
        enforcement: pr_gate_spec.enforcement,
        conditions: pr_gate_spec.conditions,
        bypass_actors: pr_gate_spec.bypass_actors,
        rules: pr_gate_spec.rules,
    };
    let installed_tags = ExistingGitHubRuleset {
        id: 12,
        name: tags_spec.name,
        target: tags_spec.target,
        enforcement: tags_spec.enforcement,
        conditions: tags_spec.conditions,
        bypass_actors: tags_spec.bypass_actors,
        rules: tags_spec.rules,
    };

    // 2. Live protection floor verifies VerifiedNative + eligible == true when all 3 rulesets match.
    let ok_report = build_github_protection_report(
        &intent,
        &[
            installed_branch.clone(),
            installed_pr_gate.clone(),
            installed_tags.clone(),
        ],
        Some(true),
        Some(app_id),
    );
    assert_eq!(
        ok_report.default_branch_protection,
        NativeGuaranteeLevel::VerifiedNative
    );
    assert_eq!(ok_report.signed_commits, NativeGuaranteeLevel::VerifiedNative);
    assert_eq!(ok_report.required_checks, NativeGuaranteeLevel::VerifiedNative);
    assert_eq!(ok_report.immutable_tags, NativeGuaranteeLevel::VerifiedNative);
    assert_eq!(
        ok_report.review_thread_resolution,
        NativeGuaranteeLevel::VerifiedNative
    );
    let ok_eval =
        evaluate_protection_floor(&intent, &ok_report, AutonomyMode::AutonomousSquash, false);
    assert!(ok_eval.eligible, "blocking reasons: {:?}", ok_eval.blocking_reasons);

    // 3. Fail-closed: missing companion tsf-default-branch-pr downgrades default_branch_protection.
    let missing_pr = build_github_protection_report(
        &intent,
        &[installed_branch.clone(), installed_tags.clone()],
        Some(true),
        Some(app_id),
    );
    assert_ne!(
        missing_pr.default_branch_protection,
        NativeGuaranteeLevel::VerifiedNative
    );
    assert!(
        !evaluate_protection_floor(&intent, &missing_pr, AutonomyMode::AutonomousSquash, true)
            .eligible
    );

    // 4. Fail-closed: unauthorized Integration bypass on tsf-default-branch itself is rejected.
    let mut bypassed_branch = installed_branch.clone();
    bypassed_branch.bypass_actors.push(BypassActor {
        actor_id: app_id,
        actor_type: "Integration".into(),
        bypass_mode: "always".into(),
    });
    let bypassed_report = build_github_protection_report(
        &intent,
        &[
            bypassed_branch,
            installed_pr_gate.clone(),
            installed_tags.clone(),
        ],
        Some(true),
        Some(app_id),
    );
    assert_ne!(
        bypassed_report.default_branch_protection,
        NativeGuaranteeLevel::VerifiedNative
    );

    // 5. Fail-closed: extra non-PR rule or unexpected Integration on tsf-default-branch-pr is rejected.
    let mut polluted_pr = installed_pr_gate.clone();
    polluted_pr.rules.push(RulesetRule {
        rule_type: "required_signatures".into(),
        parameters: None,
    });
    let polluted_report = build_github_protection_report(
        &intent,
        &[installed_branch.clone(), polluted_pr, installed_tags.clone()],
        Some(true),
        Some(app_id),
    );
    assert_ne!(
        polluted_report.default_branch_protection,
        NativeGuaranteeLevel::VerifiedNative
    );

    let mut wrong_app_pr = installed_pr_gate;
    wrong_app_pr.bypass_actors.push(BypassActor {
        actor_id: 9999999,
        actor_type: "Integration".into(),
        bypass_mode: "always".into(),
    });
    let wrong_app_report = build_github_protection_report(
        &intent,
        &[installed_branch, wrong_app_pr, installed_tags],
        Some(true),
        Some(app_id),
    );
    assert_ne!(
        wrong_app_report.default_branch_protection,
        NativeGuaranteeLevel::VerifiedNative
    );

    // 6. Squash also uses split tsf-default-branch-pr (host SSH-signed local squash + fast-forward,
    //    Fix #61), while HumanMerge+Rebase and AutonomousSquash+Merge keep pull_request inline.
    assert!(
        desired_github_pr_gate_ruleset(
            &ProtectionIntent::for_working_repository(AutonomyMode::HumanMerge),
            Some(app_id),
            MergeMethod::Rebase,
        )
        .is_none()
    );
    assert!(desired_github_pr_gate_ruleset(&intent, Some(app_id), MergeMethod::Merge).is_none());
    let squash_pr_gate = desired_github_pr_gate_ruleset(&intent, Some(app_id), MergeMethod::Squash)
        .expect("companion tsf-default-branch-pr expected for autonomous_squash + squash (Fix #61)");
    assert_eq!(
        squash_pr_gate.rules[0].parameters.as_ref().unwrap()["allowed_merge_methods"],
        json!(["merge", "rebase"])
    );
}
