use tsf_policy::config::{AutonomyMode, RepoConfig, RuleFileSource, RuleSeverity, repo_config_json_schema};
use tsf_policy::contract::evaluate_base_anchored_repo_config;
use tsf_policy::fault::FaultCode;
use tsf_policy::mcp::AgentTaskRole;
use tsf_policy::prompts::{
    LoadedProjectRuleFile, MAX_INLINE_PROJECT_RULES_BYTES, render_project_rules_for_role,
    role_enforcement_directive, role_matches_targets,
};

fn base_v2_toml(extra: &str) -> String {
    format!(
        r#"
version = 2

[runner]
os = "linux"
arch = "arm64"
resources = "standard"
requires = ["linux"]
pool = "linux-standard"
timeout_minutes = 25

[git]
base_branch = "main"
branch_prefix = "tsf/"
merge_method = "squash"

[[checks]]
name = "unit"
tier = "hermetic"
cmd = "true"

{extra}
"#
    )
}

#[test]
fn repo_config_parses_prompts_defaults_and_anchors_against_pr_tampering() {
    let base_toml = base_v2_toml(
        r#"
[prompts]
global_rules = [
  "Never introduce _json suffix variants on public SDK APIs.",
]

[[prompts.rules]]
id = "deep-modules"
title = "Keep Modules Deep (< 1,000 LOC)"
text = "Split oversized files by cohesive domain responsibility."

[[prompts.rules]]
id = "review-only-check"
severity = "advisory"
applies_to = ["review", "implement"]
text = "Check error messages for actionability."

[[prompts.rule_files]]
path = "rules/architecture.md"

[[prompts.rule_files]]
path = "AGENTS.md"
source = "repo_base"
applies_to = ["coding", "automated_review"]
optional = true
"#,
    );

    let base_cfg = RepoConfig::from_toml_str(&base_toml).expect("valid [prompts] config");
    assert!(base_cfg.prompts.is_active());
    assert_eq!(base_cfg.prompts.global_rules.len(), 1);
    assert_eq!(base_cfg.prompts.rules.len(), 2);
    assert_eq!(base_cfg.prompts.rules[0].severity, RuleSeverity::Hard);
    assert_eq!(base_cfg.prompts.rules[0].applies_to, vec!["all"]);
    assert_eq!(base_cfg.prompts.rules[1].severity, RuleSeverity::Advisory);
    assert_eq!(base_cfg.prompts.rule_files.len(), 2);
    assert_eq!(base_cfg.prompts.rule_files[0].source, RuleFileSource::Auto);
    assert!(!base_cfg.prompts.rule_files[0].optional);
    assert_eq!(base_cfg.prompts.rule_files[1].source, RuleFileSource::RepoBase);
    assert!(base_cfg.prompts.rule_files[1].optional);

    // JSON Schema must include `prompts`.
    let schema = repo_config_json_schema();
    let schema_str = serde_json::to_string(&schema).unwrap();
    assert!(schema_str.contains("PromptsConfig"));
    assert!(schema_str.contains("rule_files"));

    // PR attempting to remove/alter `[prompts]` fails closed under autonomous_squash and forces human merge under human_merge.
    let weakened_cfg = RepoConfig::from_toml_str(&base_v2_toml("")).expect("valid base");
    let floor_auto = evaluate_base_anchored_repo_config(
        Some(&base_cfg),
        &weakened_cfg,
        AutonomyMode::AutonomousSquash,
    );
    assert_eq!(floor_auto.rejected_fault, Some(FaultCode::ForbiddenPath));
    assert!(
        floor_auto.relaxations.iter().any(|r| r.contains("[prompts]")),
        "expected [prompts] relaxation, got {:?}",
        floor_auto.relaxations
    );

    let floor_human = evaluate_base_anchored_repo_config(
        Some(&base_cfg),
        &weakened_cfg,
        AutonomyMode::HumanMerge,
    );
    assert!(floor_human.force_human_merge);
    assert_eq!(floor_human.rejected_fault, None);
}

#[test]
fn prompts_validation_rejects_bad_ids_roles_duplicates_and_unsafe_paths() {
    let cases = [
        // Invalid slug id
        r#"[prompts]
[[prompts.rules]]
id = "Bad_Slug!"
text = "rule"
"#,
        // Duplicate slug id
        r#"[prompts]
[[prompts.rules]]
id = "dup-rule"
text = "first"
[[prompts.rules]]
id = "dup-rule"
text = "second"
"#,
        // Empty text
        r#"[prompts]
[[prompts.rules]]
id = "empty-text"
text = "   "
"#,
        // Unknown role selector
        r#"[prompts]
[[prompts.rules]]
id = "bad-role"
applies_to = ["nonexistent_role"]
text = "rule"
"#,
        // Empty applies_to
        r#"[prompts]
[[prompts.rules]]
id = "empty-roles"
applies_to = []
text = "rule"
"#,
        // Path traversal in rule_files
        r#"[prompts]
[[prompts.rule_files]]
path = "../secrets.md"
"#,
        // Absolute path in rule_files
        r#"[prompts]
[[prompts.rule_files]]
path = "/etc/passwd"
"#,
        // Empty global rule
        r#"[prompts]
global_rules = ["   "]
"#,
    ];

    for (idx, extra) in cases.iter().enumerate() {
        let toml = base_v2_toml(extra);
        let res = RepoConfig::from_toml_str(&toml);
        assert!(
            res.is_err(),
            "case {idx} should fail validation:\n{extra}"
        );
    }
}

#[test]
fn role_matching_covers_all_20_roles_and_group_aliases() {
    for role in AgentTaskRole::ALL {
        assert_eq!(
            AgentTaskRole::parse(role.as_str()),
            Some(role),
            "round-trip parse for {:?}",
            role
        );
        assert!(role_matches_targets(role, &["all".into()]));
        assert!(role_matches_targets(role, &[role.as_str().into()]));
    }

    assert!(role_matches_targets(AgentTaskRole::Implement, &["coding".into()]));
    assert!(role_matches_targets(AgentTaskRole::Rework, &["coding".into()]));
    assert!(!role_matches_targets(AgentTaskRole::AutomatedReview, &["coding".into()]));

    assert!(role_matches_targets(AgentTaskRole::AutomatedReview, &["review".into()]));
    assert!(role_matches_targets(AgentTaskRole::AdversarialVerify, &["review".into()]));
    assert!(role_matches_targets(AgentTaskRole::JudgementCallArbiter, &["review".into()]));
    assert!(role_matches_targets(AgentTaskRole::DesignStepBack, &["review".into()]));
    assert!(!role_matches_targets(AgentTaskRole::Implement, &["review".into()]));

    assert!(role_matches_targets(AgentTaskRole::Decompose, &["planning".into()]));
    assert!(role_matches_targets(AgentTaskRole::Wayfinder, &["planning".into()]));
    assert!(role_matches_targets(AgentTaskRole::Explore, &["planning".into()]));
    assert!(role_matches_targets(AgentTaskRole::DecisionArbiter, &["planning".into()]));

    assert!(role_matches_targets(AgentTaskRole::ReleaseSteward, &["maintenance".into()]));
    assert!(role_matches_targets(AgentTaskRole::UpstreamAssess, &["maintenance".into()]));
}

#[test]
fn role_enforcement_directives_and_truncation_budget_behave_deterministically() {
    assert!(role_enforcement_directive(AgentTaskRole::AutomatedReview).contains("blocking"));
    assert!(role_enforcement_directive(AgentTaskRole::JudgementCallArbiter).contains("rework"));
    assert!(role_enforcement_directive(AgentTaskRole::AdversarialVerify).contains("counterexample_found"));
    assert!(role_enforcement_directive(AgentTaskRole::Decompose).contains("ChildSpec"));
    assert!(role_enforcement_directive(AgentTaskRole::DesignStepBack).contains("structural_pivot"));
    assert!(role_enforcement_directive(AgentTaskRole::Implement).contains("Implementation"));

    let cfg = RepoConfig::from_toml_str(&base_v2_toml(
        r#"
[prompts]
[[prompts.rules]]
id = "no-json-suffix"
title = "Canonical Temporal Names"
applies_to = ["all"]
text = "Never suffix public API methods with _json."

[[prompts.rules]]
id = "only-decompose"
applies_to = ["decompose"]
text = "Keep child specs narrowly scoped."
"#,
    ))
    .unwrap();

    // Non-matching role omits decompose-only rule.
    let rendered_review = render_project_rules_for_role(
        AgentTaskRole::AutomatedReview,
        &cfg.prompts,
        &[],
        "/run/context/project-rules.md",
    )
    .expect("must render rules for AutomatedReview");
    assert_eq!(rendered_review.inline_rule_count, 1);
    assert!(!rendered_review.truncated_for_inline);
    assert!(rendered_review.system_prompt_section.contains("[rule:no-json-suffix]"));
    assert!(!rendered_review.system_prompt_section.contains("[rule:only-decompose]"));
    assert!(rendered_review.system_prompt_section.contains("Reviewer Enforcement Mandate"));
    assert!(rendered_review.staged_markdown.contains("[rule:no-json-suffix]"));

    // Large external rule file triggers inline truncation while preserving full staged_markdown
    // AND keeping inline rules ahead of the truncated file!
    let huge_doc = "X".repeat(MAX_INLINE_PROJECT_RULES_BYTES + 4096);
    let rendered_huge = render_project_rules_for_role(
        AgentTaskRole::Decompose,
        &cfg.prompts,
        &[LoadedProjectRuleFile {
            path: "rules/big.md".into(),
            origin_label: "host-config".into(),
            severity: RuleSeverity::Hard,
            content: huge_doc.clone(),
        }],
        "/run/context/project-rules.md",
    )
    .expect("must render truncated rules");

    assert!(rendered_huge.truncated_for_inline);
    assert!(
        rendered_huge.system_prompt_section.len() <= MAX_INLINE_PROJECT_RULES_BYTES + 64,
        "inline section should respect 16 KiB budget, got {} bytes",
        rendered_huge.system_prompt_section.len()
    );
    assert!(rendered_huge.system_prompt_section.contains("[rule:no-json-suffix]"));
    assert!(rendered_huge.system_prompt_section.contains("[rule:only-decompose]"));
    assert!(rendered_huge.system_prompt_section.contains("/run/context/project-rules.md"));
    assert!(rendered_huge.staged_markdown.contains(&huge_doc));
}
