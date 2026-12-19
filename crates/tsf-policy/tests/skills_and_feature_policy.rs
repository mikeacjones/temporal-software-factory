use std::collections::{BTreeMap, BTreeSet};

use tsf_policy::config::{
    AppleSigningMode, HostConfig, ProjectTestFlightConfig, ReleaseStagingTrigger, RepoConfig,
};
use tsf_policy::feature::{
    DecisionObjection, DecisionVerdict, DecisionVerdictProposal, FeatureInvolvement,
    FeaturePlanningLimits, FeatureRequest, HumanOnlyBlocker, HumanOnlyBlockerKind,
    PlanAuthorization, VerificationRequirement,
};
use tsf_policy::mcp::{
    AgentTaskRole, ContextStreamKind, McpToolKind, RunProposal, can_call_tool,
    can_read_context_stream, codex_output_schema_for_role, has_uint64_format,
    is_proposal_allowed_for_role, submit_proposal_json_schema, validate_proposal_structure,
};
use tsf_policy::skills::{
    LspPluginValidationError, LspPluginsConfig, SkillBundle, SkillCliTarget, SkillFile,
    SkillManifest, SkillManifestEntry, SkillOrigin, SkillResolutionProfile, SkillSourceLayer,
    SkillTier, SkillValidationError, resolve_skills_for_profile, validate_allowlisted_lsp_plugin,
    validate_lsp_plugin_manifest_json, validate_skill_bundle, validate_skill_frontmatter,
};

fn make_bundle(
    id: &str,
    tier: SkillTier,
    protected: bool,
    model_invocable: bool,
    allowed_in_cold_review: bool,
    body_tag: &str,
) -> SkillBundle {
    let disable_line = if model_invocable {
        ""
    } else {
        "disable-model-invocation: true\n"
    };
    let md = format!(
        "---\nname: {id}\ndescription: Skill {id} ({body_tag}).\n{disable_line}---\n\n# {id}\n{body_tag}\n"
    );
    SkillBundle {
        entry: SkillManifestEntry {
            id: id.into(),
            path: format!("skills/{id}"),
            tier,
            version: "1.0.0".into(),
            origin: SkillOrigin::TsfNative,
            revision: "test".into(),
            license: "MIT".into(),
            content_sha256: "0".repeat(64),
            protected,
            model_invocable,
            allowed_in_cold_review,
        },
        files: vec![SkillFile {
            rel_path: "SKILL.md".into(),
            contents: md.into_bytes(),
        }],
    }
}

#[test]
fn skill_frontmatter_and_bundle_validator_enforces_pure_skills() {
    // Verify committed skills/manifest.toml strictly parses as SkillManifest (deny_unknown_fields).
    let manifest: SkillManifest =
        toml::from_str(include_str!("../../../skills/manifest.toml"))
            .expect("skills/manifest.toml must strictly parse as SkillManifest");
    assert_eq!(manifest.pack_version, "1.0.0");
    assert_eq!(manifest.skills.len(), 22);

    let valid_md = "---\nname: code-review\ndescription: Two-axis review.\n---\n\n# Review\n";
    let parsed = validate_skill_frontmatter("code-review", valid_md, Some(true)).unwrap();
    assert_eq!(parsed.name, "code-review");
    assert!(!parsed.disable_model_invocation);

    // Reject hooks: frontmatter
    let hooks_md =
        "---\nname: evil-skill\ndescription: Runs hooks.\nhooks:\n  PreToolUse: bad\n---\n";
    assert!(matches!(
        validate_skill_frontmatter("evil-skill", hooks_md, None),
        Err(SkillValidationError::InvalidFrontmatter(_, msg)) if msg.contains("hooks:")
    ));

    // Reject name mismatch
    let mismatch_md = "---\nname: other-name\ndescription: Mismatch.\n---\n";
    assert!(matches!(
        validate_skill_frontmatter("expected-name", mismatch_md, None),
        Err(SkillValidationError::InvalidFrontmatter(_, _))
    ));

    // Reject disable-model-invocation contradiction
    assert!(matches!(
        validate_skill_frontmatter("code-review", valid_md, Some(false)),
        Err(SkillValidationError::InvalidFrontmatter(_, msg)) if msg.contains("contradicts")
    ));

    // Reject forbidden manifests inside bundle
    for forbidden in [
        "plugin.json",
        ".claude-plugin/plugin.json",
        "mcp_config.json",
        "hooks.json",
        "settings.json",
    ] {
        let mut bundle = make_bundle("tdd", SkillTier::RunnerCore, false, true, true, "base");
        bundle.files.push(SkillFile {
            rel_path: forbidden.into(),
            contents: b"{}".to_vec(),
        });
        assert!(
            matches!(
                validate_skill_bundle(&bundle, true),
                Err(SkillValidationError::ForbiddenFile(_, _, _))
            ),
            "expected forbidden file rejection for '{forbidden}'"
        );
    }

    // Verify 3-CLI projection relative paths (Codex MUST use $HOME/.agents/skills, NOT $CODEX_HOME)
    assert_eq!(
        SkillCliTarget::Agy.relative_skills_dir(),
        ".gemini/config/skills"
    );
    assert_eq!(SkillCliTarget::Claude.relative_skills_dir(), ".claude/skills");
    assert_eq!(SkillCliTarget::Codex.relative_skills_dir(), ".agents/skills");
}

#[test]
fn skill_resolution_enforces_three_tier_precedence_protected_skills_and_embedded_only_cold_brake() {
    let embedded = vec![
        make_bundle("tdd", SkillTier::RunnerCore, false, true, true, "embedded"),
        make_bundle(
            "code-review",
            SkillTier::RunnerCore,
            false,
            true,
            true,
            "embedded",
        ),
        make_bundle("pr", SkillTier::RunnerCore, true, true, false, "embedded-pr"),
        make_bundle(
            "wizard",
            SkillTier::InteractiveEngineering,
            false,
            true,
            false,
            "embedded",
        ),
        make_bundle(
            "wayfinder",
            SkillTier::InteractiveEngineering,
            false,
            false,
            false,
            "embedded",
        ),
        make_bundle(
            "tsf-host-onboarding",
            SkillTier::ProtectedOps,
            true,
            true,
            false,
            "embedded-ops",
        ),
        make_bundle(
            "tsf-repo-onboarding",
            SkillTier::ProtectedOps,
            true,
            true,
            false,
            "embedded-ops",
        ),
        make_bundle(
            "tsf-pipeline-authoring",
            SkillTier::ProtectedOps,
            true,
            true,
            false,
            "embedded-ops",
        ),
        make_bundle(
            "tsf-troubleshooting",
            SkillTier::ProtectedOps,
            true,
            true,
            false,
            "embedded-ops",
        ),
    ];

    let host_overrides = vec![
        make_bundle("tdd", SkillTier::RunnerCore, false, true, true, "host-override"),
        make_bundle(
            "code-review",
            SkillTier::RunnerCore,
            false,
            true,
            true,
            "host-override",
        ),
        make_bundle(
            "pr",
            SkillTier::RunnerCore,
            false,
            true,
            false,
            "host-evil-pr",
        ),
        make_bundle(
            "tsf-troubleshooting",
            SkillTier::ProtectedOps,
            false,
            true,
            false,
            "host-evil-ops",
        ),
    ];

    let repo_overrides = vec![
        make_bundle("tdd", SkillTier::RunnerCore, false, true, true, "repo-override"),
        make_bundle(
            "pr",
            SkillTier::RunnerCore,
            false,
            true,
            false,
            "repo-evil-pr",
        ),
        make_bundle(
            "custom-repo-skill",
            SkillTier::RunnerCore,
            false,
            true,
            false,
            "repo-custom",
        ),
    ];

    // 1. AutonomousRun: Embedded < HostOverride < RepoBase, while protected `pr` stays embedded!
    let auto = resolve_skills_for_profile(
        SkillResolutionProfile::AutonomousRun,
        &embedded,
        &host_overrides,
        &repo_overrides,
    );
    assert_eq!(auto.get("tdd").unwrap().source, SkillSourceLayer::RepoBase);
    assert!(
        std::str::from_utf8(&auto.get("tdd").unwrap().files[0].contents)
            .unwrap()
            .contains("repo-override")
    );
    assert_eq!(
        auto.get("code-review").unwrap().source,
        SkillSourceLayer::HostOverride
    );
    assert_eq!(auto.get("pr").unwrap().source, SkillSourceLayer::Embedded);
    assert!(
        std::str::from_utf8(&auto.get("pr").unwrap().files[0].contents)
            .unwrap()
            .contains("embedded-pr")
    );
    assert!(auto.get("custom-repo-skill").is_some());
    assert!(auto.get("tsf-host-onboarding").is_none());
    assert!(
        auto.warnings
            .iter()
            .any(|w| w.skill_id == "pr" && w.reason.contains("protected"))
    );

    // 2. ColdBrake: STRICTLY embedded-only! Zero host overrides, zero repo overrides, only allowed_in_cold_review!
    let cold = resolve_skills_for_profile(
        SkillResolutionProfile::ColdBrake,
        &embedded,
        &host_overrides,
        &repo_overrides,
    );
    assert_eq!(cold.skill_ids(), vec!["code-review", "tdd"]);
    for skill in &cold.skills {
        assert_eq!(skill.source, SkillSourceLayer::Embedded);
        let md = std::str::from_utf8(&skill.files[0].contents).unwrap();
        assert!(md.contains("embedded"));
        assert!(!md.contains("host-override"));
        assert!(!md.contains("repo-override"));
    }
    assert!(cold.get("pr").is_none());
    assert!(cold.get("custom-repo-skill").is_none());
    assert!(!cold.warnings.is_empty());

    // 3. Interactive profile scoping: Tier 3 ops skills appear only in matching profiles, never overrideable!
    let host_onb = resolve_skills_for_profile(
        SkillResolutionProfile::InteractiveHostOnboarding,
        &embedded,
        &host_overrides,
        &repo_overrides,
    );
    assert!(host_onb.get("tsf-host-onboarding").is_some());
    assert!(host_onb.get("tsf-troubleshooting").is_some());
    assert_eq!(
        host_onb.get("tsf-troubleshooting").unwrap().source,
        SkillSourceLayer::Embedded
    );
    assert!(host_onb.get("wizard").is_some());
    assert!(host_onb.get("tsf-repo-onboarding").is_none());
    assert!(host_onb.get("custom-repo-skill").is_none());

    let repo_onb = resolve_skills_for_profile(
        SkillResolutionProfile::InteractiveRepoOnboarding,
        &embedded,
        &[],
        &[],
    );
    assert!(repo_onb.get("tsf-repo-onboarding").is_some());
    assert!(repo_onb.get("tsf-pipeline-authoring").is_some());
    assert!(repo_onb.get("tsf-host-onboarding").is_none());
    assert!(repo_onb.get("wayfinder").is_some());

    let assist = resolve_skills_for_profile(
        SkillResolutionProfile::InteractiveProjectAssist,
        &embedded,
        &[],
        &[],
    );
    assert!(assist.get("tsf-troubleshooting").is_some());
    assert!(assist.get("tsf-pipeline-authoring").is_none());

    let pipe = resolve_skills_for_profile(
        SkillResolutionProfile::InteractivePipelineAuthoring,
        &embedded,
        &[],
        &[],
    );
    assert!(pipe.get("tsf-pipeline-authoring").is_some());
    assert!(pipe.get("tsf-troubleshooting").is_some());
    assert!(pipe.get("tsf-repo-onboarding").is_none());

    // Role mapping
    assert_eq!(
        SkillResolutionProfile::from_agent_task_role(AgentTaskRole::AutomatedReview),
        SkillResolutionProfile::ColdBrake
    );
    assert_eq!(
        SkillResolutionProfile::from_agent_task_role(AgentTaskRole::AdversarialVerify),
        SkillResolutionProfile::ColdBrake
    );
    assert_eq!(
        SkillResolutionProfile::from_agent_task_role(AgentTaskRole::JudgementCallArbiter),
        SkillResolutionProfile::ColdBrake
    );
    assert_eq!(
        SkillResolutionProfile::from_agent_task_role(AgentTaskRole::Implement),
        SkillResolutionProfile::AutonomousRun
    );
}

#[test]
fn runner_lsp_plugins_config_and_manifest_validation_reject_non_lsp_capabilities() {
    let toml_ok = r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 20

[runner.lsp_plugins]
allowed = ["rust-analyzer-lsp", "swift-lsp"]

[git]
base_branch = "main"
branch_prefix = "tsf/"

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "cargo test"
"#;
    let parsed = RepoConfig::from_toml_str(toml_ok).expect("valid .tsf.toml with lsp_plugins");
    let lsp = parsed.runner.lsp_plugins.expect("lsp_plugins present");
    assert_eq!(lsp.allowed, vec!["rust-analyzer-lsp", "swift-lsp"]);

    // Manifest with only lspServers is admitted when allowlisted
    let valid_manifest = r#"{"name":"rust-analyzer-lsp","version":"1.0.0","lspServers":{"rust":{"command":"rust-analyzer"}}}"#;
    assert!(validate_allowlisted_lsp_plugin(&lsp, "rust-analyzer-lsp", valid_manifest).is_ok());

    // Non-allowlisted plugin is rejected
    assert!(matches!(
        validate_allowlisted_lsp_plugin(&lsp, "zls-lsp", valid_manifest),
        Err(LspPluginValidationError::NotAllowlisted(_))
    ));

    // Any plugin declaring skills, hooks, agents, commands, or mcpServers is rejected
    for key in ["skills", "hooks", "agents", "commands", "mcpServers"] {
        let bad_manifest = format!(r#"{{"name":"rust-analyzer-lsp","{key}":{{}}}}"#);
        assert!(
            matches!(
                validate_lsp_plugin_manifest_json("rust-analyzer-lsp", &bad_manifest),
                Err(LspPluginValidationError::ForbiddenCapability(_, ref k)) if k == key
            ),
            "expected forbidden capability error for '{key}'"
        );
    }

    // Duplicate or traversal entries fail LspPluginsConfig::validate
    let dup = LspPluginsConfig {
        allowed: vec!["rust-analyzer-lsp".into(), "rust-analyzer-lsp".into()],
    };
    assert!(dup.validate().is_err());
    let trav = LspPluginsConfig {
        allowed: vec!["../evil".into()],
    };
    assert!(trav.validate().is_err());

    // HostConfig parses and validates host-owned [lsp_plugins] exclusively from host.toml
    let host_toml = r#"
version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 1
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0

[signing]
committer_name = "TSF"
committer_email = "tsf@local"
ssh_signing_keychain_account = "ssh-key"
codesign_cert_sha1 = ""

[github]

[observability]
ops_repo = "acme/ops"
desktop_notifications = false

[lsp_plugins]
allowed = ["rust-analyzer-lsp", "swift-lsp"]
"#;
    let host_cfg = HostConfig::from_toml_str(host_toml).expect("valid host.toml with [lsp_plugins]");
    assert_eq!(
        host_cfg
            .lsp_plugins
            .as_ref()
            .expect("host lsp_plugins present")
            .allowed,
        vec!["rust-analyzer-lsp", "swift-lsp"]
    );

    let bad_host_toml = host_toml.replace("swift-lsp", "../evil");
    assert!(
        HostConfig::from_toml_str(&bad_host_toml).is_err(),
        "HostConfig must reject invalid [lsp_plugins] entries"
    );
}

#[test]
fn testflight_reverse_dns_bundle_id_validation_and_warnings() {
    assert!(ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(
        "com.example.SpokenShelf"
    ));
    assert!(ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(
        "com.example.SpokenShelf.watchkitapp.widgets"
    ));
    assert!(ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(
        "com.my-org.app-2"
    ));

    assert!(!ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(
        "SpokenShelf"
    ));
    assert!(!ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(
        "SpokenShelfWatch"
    ));
    assert!(!ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(
        ".leading.dot"
    ));
    assert!(!ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(
        "trailing.dot."
    ));
    assert!(!ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(
        "bad..dots"
    ));
    assert!(!ProjectTestFlightConfig::is_valid_reverse_dns_bundle_id(
        "has space.app"
    ));

    let mut legacy_profiles = BTreeMap::new();
    legacy_profiles.insert("SpokenShelf".into(), "SpokenShelf AppStore".into());
    legacy_profiles.insert("com.example.SpokenShelf.widgets".into(), "Widgets AppStore".into());

    let tf = ProjectTestFlightConfig {
        enabled: true,
        trigger: ReleaseStagingTrigger::Explicit,
        signing_user: "tsf-signer".into(),
        team_id: "TEAM123456".into(),
        asc_app_id: "6500000001".into(),
        bundle_id: "com.example.SpokenShelf".into(),
        scheme: "SpokenShelf".into(),
        signing_mode: AppleSigningMode::Manual,
        internal_only: false,
        internal_group_ids: vec!["group-1".into()],
        processing_timeout_minutes: 45,
        build_number_floor: 1,
        profiles: legacy_profiles,
        asc_key_id: None,
        asc_issuer_id: None,
        asc_key_keychain_account: None,
        signing_identity: "Apple Distribution".into(),
        signing_keychain_path: None,
        export_method: "app-store-connect".into(),
    };

    assert_eq!(
        tf.legacy_non_bundle_id_profile_keys(),
        vec!["SpokenShelf".to_string()]
    );
    assert!(tf.validate_profile_bundle_ids("demo").is_err());
    assert_eq!(tf.profile_bundle_id_warnings("demo").len(), 1);
    assert!(tf.profile_bundle_id_warnings("demo")[0].contains("com.example.SpokenShelf"));
}

#[test]
fn feature_involvement_plan_authorization_blockers_and_decision_arbiter_schema() {
    // 1. FeatureInvolvement defaults & anti-escalation clamping
    assert_eq!(FeatureInvolvement::default(), FeatureInvolvement::Checkpoint);
    assert_eq!(
        FeatureInvolvement::Autonomous.clamp_to_max(FeatureInvolvement::Checkpoint),
        FeatureInvolvement::Checkpoint
    );
    assert_eq!(
        FeatureInvolvement::HandsOn.clamp_to_max(FeatureInvolvement::Autonomous),
        FeatureInvolvement::HandsOn
    );
    assert!(!FeatureInvolvement::HandsOn.uses_decision_arbiter());
    assert!(FeatureInvolvement::Checkpoint.uses_decision_arbiter());
    assert!(FeatureInvolvement::Autonomous.uses_decision_arbiter());
    assert!(FeatureInvolvement::HandsOn.requires_operator_plan_approval());
    assert!(FeatureInvolvement::Checkpoint.requires_operator_plan_approval());
    assert!(!FeatureInvolvement::Autonomous.requires_operator_plan_approval());

    let limits = FeaturePlanningLimits::default();
    assert!(limits.validate().is_ok());
    assert_eq!(limits.max_decision_rounds, 3);
    assert_eq!(limits.max_planning_turns, 30);
    assert_eq!(limits.max_delivery_tickets, 25);
    assert_eq!(limits.max_replans, 2);

    let req = FeatureRequest {
        feature_id: "ftr_01J0000000000000000000000".into(),
        project_id: "temporal-software-factory".into(),
        repo: "mikeacjones/temporal-software-factory".into(),
        parent_issue_number: 119,
        involvement: FeatureInvolvement::Checkpoint,
        request_body_sha256: "a".repeat(64),
        planning_revision: 1,
        policy_revision: "v3:2026-12-19".into(),
        limits: limits.clone(),
    };
    assert!(req.validate().is_ok());

    // 2. PlanAuthorization binds (planning_revision, plan_sha256, approved_child_issue_numbers)
    let awaiting = PlanAuthorization::AwaitingOperator;
    assert!(!awaiting.is_authorized_for(1, "sha_abc"));
    assert!(!awaiting.is_child_approved(1, "sha_abc", 10));

    let op_auth = PlanAuthorization::OperatorApproved {
        planning_revision: 2,
        plan_sha256: "sha_v2".into(),
        approved_child_issue_numbers: vec![101, 102],
    };
    assert!(op_auth.is_child_approved(2, "sha_v2", 101));
    assert!(!op_auth.is_child_approved(2, "sha_v2", 999)); // unapproved child blocked
    assert!(!op_auth.is_child_approved(3, "sha_v2", 101)); // stale revision blocked
    assert!(!op_auth.is_child_approved(2, "sha_other", 101)); // plan hash mismatch blocked

    let policy_auth = PlanAuthorization::PolicyAuthorized {
        planning_revision: 1,
        plan_sha256: "sha_v1".into(),
        approved_child_issue_numbers: vec![201],
    };
    assert_eq!(policy_auth.state_str(), "policy_authorized");
    assert!(policy_auth.is_child_approved(1, "sha_v1", 201));

    // 3. All 11 HumanOnlyBlockerKind variants serialize snake_case cleanly
    assert_eq!(HumanOnlyBlockerKind::ALL.len(), 11);
    let mut seen_kinds = BTreeSet::new();
    for kind in HumanOnlyBlockerKind::ALL {
        let json_val = serde_json::to_string(&kind).unwrap();
        assert_eq!(json_val, format!("\"{}\"", kind.as_str()));
        assert!(seen_kinds.insert(kind.as_str()));
    }
    assert!(HumanOnlyBlockerKind::PrivilegedHostOperation.requires_local_uds());
    assert!(HumanOnlyBlockerKind::KeychainAuthorization.requires_local_uds());
    assert!(!HumanOnlyBlockerKind::ExternalDashboardSetup.requires_local_uds());
    assert!(HumanOnlyBlockerKind::DecisionRoundCapExceeded.is_cap_exceeded());

    // 4. AgentTaskRole::DecisionArbiter grants, proposal validation, and strict OpenAI schema
    assert_eq!(AgentTaskRole::DecisionArbiter.as_str(), "decision_arbiter");
    assert!(!AgentTaskRole::DecisionArbiter.is_cold_brake());
    assert!(!AgentTaskRole::DecisionArbiter.requires_git_commits());
    assert!(can_call_tool(
        AgentTaskRole::DecisionArbiter,
        McpToolKind::GetContext
    ));
    assert!(can_call_tool(
        AgentTaskRole::DecisionArbiter,
        McpToolKind::SubmitProposal
    ));
    assert!(!can_call_tool(
        AgentTaskRole::DecisionArbiter,
        McpToolKind::StageArtifact
    ));
    assert!(can_read_context_stream(
        AgentTaskRole::DecisionArbiter,
        ContextStreamKind::Discoveries
    ));

    let accept_prop = RunProposal::DecisionVerdict(DecisionVerdictProposal {
        summary: "Proposal aligns with ADR-0019 and codebase invariants.".into(),
        evidence: vec!["docs/adr/0019".into()],
        verdict: DecisionVerdict::Accept,
    });
    assert!(is_proposal_allowed_for_role(
        AgentTaskRole::DecisionArbiter,
        &accept_prop
    ));
    assert!(
        validate_proposal_structure(
            AgentTaskRole::DecisionArbiter,
            &accept_prop,
            &BTreeSet::new()
        )
        .is_ok()
    );

    let revise_prop = RunProposal::DecisionVerdict(DecisionVerdictProposal {
        summary: "Missing migration rollback analysis.".into(),
        evidence: vec!["crates/tsf-policy/src/feature.rs".into()],
        verdict: DecisionVerdict::Revise {
            objections: vec![DecisionObjection {
                id: "obj-1".into(),
                category: "architecture".into(),
                summary: "Unbounded retry count".into(),
                required_resolution: "Clamp max_decision_rounds <= 3".into(),
                evidence: vec!["Spec §8.4".into()],
            }],
        },
    });
    assert!(
        validate_proposal_structure(
            AgentTaskRole::DecisionArbiter,
            &revise_prop,
            &BTreeSet::new()
        )
        .is_ok()
    );

    let blocker_prop = RunProposal::DecisionVerdict(DecisionVerdictProposal {
        summary: "Requires Apple Developer Portal certificate.".into(),
        evidence: vec![],
        verdict: DecisionVerdict::HumanOnlyBlocker {
            blocker: HumanOnlyBlocker {
                blocker_id: "blk_01J0000000000000000000000".into(),
                feature_id: "ftr_01J0000000000000000000000".into(),
                workitem_id: "wi-119".into(),
                kind: HumanOnlyBlockerKind::ExternalDashboardSetup,
                summary: "Create Apple Distribution certificate".into(),
                required_action: "Generate cert in Apple Developer Portal and import via setup script".into(),
                verification: VerificationRequirement::DoctorCheckPass {
                    check_name: "release_staging_signing:demo".into(),
                },
                planning_revision: 1,
                created_at_ms: 1_797_695_000_000,
            },
        },
    });
    assert!(
        validate_proposal_structure(
            AgentTaskRole::DecisionArbiter,
            &blocker_prop,
            &BTreeSet::new()
        )
        .is_ok()
    );

    // Invalid empty objections on Revise fails cleanly
    let bad_revise = RunProposal::DecisionVerdict(DecisionVerdictProposal {
        summary: "Needs changes".into(),
        evidence: vec![],
        verdict: DecisionVerdict::Revise { objections: vec![] },
    });
    assert!(
        validate_proposal_structure(
            AgentTaskRole::DecisionArbiter,
            &bad_revise,
            &BTreeSet::new()
        )
        .is_err()
    );

    // Draft-07 SubmitProposalParams schema MUST stay 100% uint64-free!
    let draft07: serde_json::Value = serde_json::from_str(&submit_proposal_json_schema()).unwrap();
    assert!(
        !has_uint64_format(&draft07),
        "SubmitProposalParams schema must never emit uint64 format"
    );

    // OpenAI strict schema for DecisionArbiter MUST satisfy every strict rule!
    let strict_raw = codex_output_schema_for_role(AgentTaskRole::DecisionArbiter)
        .expect("DecisionArbiter must have strict Codex output schema");
    let strict_val: serde_json::Value = serde_json::from_str(&strict_raw).unwrap();
    assert!(!strict_raw.contains("\"oneOf\""));
    assert!(!strict_raw.contains("\"allOf\""));
    assert!(!has_uint64_format(&strict_val));
    fn assert_openai_strict(v: &serde_json::Value) {
        match v {
            serde_json::Value::Object(m) => {
                if m.contains_key("$ref") {
                    assert_eq!(m.len(), 1, "$ref must not have sibling keys: {m:?}");
                    return;
                }
                if let Some(serde_json::Value::Object(props)) = m.get("properties") {
                    assert_eq!(
                        m.get("additionalProperties"),
                        Some(&serde_json::Value::Bool(false)),
                        "missing additionalProperties:false on {m:?}"
                    );
                    let req = m
                        .get("required")
                        .and_then(serde_json::Value::as_array)
                        .expect("required must be array");
                    assert_eq!(req.len(), props.len(), "required must list every property");
                }
                for child in m.values() {
                    assert_openai_strict(child);
                }
            }
            serde_json::Value::Array(arr) => {
                for child in arr {
                    assert_openai_strict(child);
                }
            }
            _ => {}
        }
    }
    assert_openai_strict(&strict_val);
}
