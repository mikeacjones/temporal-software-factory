use std::collections::BTreeSet;

use tsf_policy::ci_workflow_policy::{
    is_release_or_deploy_workflow_path, is_workflow_path, is_workflow_path_authorized,
    validate_ci_workflow_policy_diff,
};
use tsf_policy::config::{CheckTier, CiAutomationConfig, RepoConfig};
use tsf_policy::contract::{ContractCheck, VerificationContract};
use tsf_policy::decompose::topological_order_children_with_ci_config;
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, ChildSpec, DecomposePlanProposal, ExploreOutcome, ExploreProposal,
    RunProposal, validate_changed_paths_with_ci_policy, validate_proposal_structure_with_ci_config,
};

const BASE_CI_YAML: &str = r#"name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  unit-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd
      - name: Run unit tests
        run: blood test --skip-tag core-ffi
"#;

const VALID_ADDITIVE_CI_YAML: &str = r#"name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  unit-tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd
      - name: Run unit tests
        run: blood test --skip-tag core-ffi
  samples-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd
      - uses: ./.github/actions/setup-blood
      - name: Compile samples
        run: ./samples/run_all.sh
"#;

fn enabled_ci_cfg() -> CiAutomationConfig {
    CiAutomationConfig {
        enabled: true,
        allowed_workflow_globs: Vec::new(),
        forbidden_workflow_globs: Vec::new(),
    }
}

#[test]
fn repo_config_ci_automation_defaults_disabled_and_parses_opt_in() {
    let default_cfg = RepoConfig::from_toml_str(
        r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 30

[git]
base_branch = "main"
branch_prefix = "feat/"

[[checks]]
name = "test"
cmd = "true"
tier = "hermetic"
"#,
    )
    .expect("default RepoConfig");
    assert!(!default_cfg.ci_automation.enabled);
    assert_eq!(
        default_cfg.ci_automation.effective_allowed_globs(),
        vec![".github/workflows/ci.yml", ".github/workflows/ci.yaml"]
    );

    let opted_in = RepoConfig::from_toml_str(
        r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 30

[git]
base_branch = "main"
branch_prefix = "feat/"

[[checks]]
name = "test"
cmd = "true"
tier = "hermetic"

[ci_automation]
enabled = true
allowed_workflow_globs = [".github/workflows/ci.yml", ".github/workflows/samples.yml"]
forbidden_workflow_globs = [".github/workflows/custom-secret.yml"]
"#,
    )
    .expect("opt-in RepoConfig");
    assert!(opted_in.ci_automation.enabled);
    assert_eq!(
        opted_in.ci_automation.effective_allowed_globs(),
        vec![".github/workflows/ci.yml", ".github/workflows/samples.yml"]
    );
}

#[test]
fn separation_of_duties_requires_opt_in_and_explicit_contract_authorization() {
    let disabled = CiAutomationConfig::default();
    let enabled = enabled_ci_cfg();

    assert!(is_workflow_path(".github/workflows/ci.yml"));
    assert!(is_release_or_deploy_workflow_path(
        ".github/workflows/release.yml"
    ));
    assert!(is_release_or_deploy_workflow_path(
        ".github/workflows/codeql-analysis.yaml"
    ));
    assert!(!is_release_or_deploy_workflow_path(
        ".github/workflows/ci.yml"
    ));

    // Disabled repo -> always forbidden even with matching contract glob.
    assert!(!is_workflow_path_authorized(
        ".github/workflows/ci.yml",
        &disabled,
        &[".github/workflows/ci.yml".into()],
    ));

    // Feature PR (contract only mentions src/**) -> forbidden even when enabled!
    assert!(!is_workflow_path_authorized(
        ".github/workflows/ci.yml",
        &enabled,
        &["src/**".into()],
    ));

    // Broad wildcard glob `**` MUST NOT accidentally authorize workflow edits!
    assert!(!is_workflow_path_authorized(
        ".github/workflows/ci.yml",
        &enabled,
        &["**".into()],
    ));

    // Dedicated CI ticket explicitly listing `.github/workflows/ci.yml` -> authorized!
    assert!(is_workflow_path_authorized(
        ".github/workflows/ci.yml",
        &enabled,
        &[".github/workflows/ci.yml".into()],
    ));

    // Release workflow is NEVER authorized even when explicitly listed in both config and contract.
    let permissive = CiAutomationConfig {
        enabled: true,
        allowed_workflow_globs: vec![".github/workflows/*.yml".into()],
        forbidden_workflow_globs: Vec::new(),
    };
    assert!(!is_workflow_path_authorized(
        ".github/workflows/release.yml",
        &permissive,
        &[".github/workflows/release.yml".into()],
    ));

    // validate_changed_paths_with_ci_policy enforces the exact same separation of duties.
    assert!(
        validate_changed_paths_with_ci_policy(
            &[".github/workflows/ci.yml".into(), "samples/run_all.sh".into()],
            &[],
            Some(&enabled),
            &[".github/workflows/ci.yml".into()],
        )
        .is_ok()
    );
    let err = validate_changed_paths_with_ci_policy(
        &[".github/workflows/ci.yml".into(), "src/lib.rs".into()],
        &[],
        Some(&enabled),
        &["src/**".into()],
    )
    .expect_err("feature PR must not touch ci.yml");
    assert!(err[0].contains("ForbiddenPath"));
}

#[test]
fn workflow_yaml_policy_accepts_safe_additive_ci_diff() {
    let cfg = enabled_ci_cfg();
    validate_ci_workflow_policy_diff(
        ".github/workflows/ci.yml",
        Some(BASE_CI_YAML),
        VALID_ADDITIVE_CI_YAML,
        &cfg,
    )
    .expect("additive SHA-pinned read-only CI job must pass");
}

#[test]
fn workflow_yaml_policy_rejects_triggers_permissions_secrets_unpinned_and_weakened_jobs() {
    let cfg = enabled_ci_cfg();

    // 1. pull_request_target trigger
    let pr_target = BASE_CI_YAML.replace("pull_request:", "pull_request_target:");
    let errs = validate_ci_workflow_policy_diff(
        ".github/workflows/ci.yml",
        Some(BASE_CI_YAML),
        &pr_target,
        &cfg,
    )
    .expect_err("pull_request_target must be rejected");
    assert!(errs.iter().any(|e| e.contains("pull_request_target")));

    // 2. workflow_run trigger
    let wf_run = BASE_CI_YAML.replace("pull_request:", "workflow_run:\n    workflows: [CI]");
    let errs = validate_ci_workflow_policy_diff(
        ".github/workflows/ci.yml",
        Some(BASE_CI_YAML),
        &wf_run,
        &cfg,
    )
    .expect_err("workflow_run must be rejected");
    assert!(errs.iter().any(|e| e.contains("workflow_run")));

    // 3. Privilege escalation to contents: write
    let write_perm = BASE_CI_YAML.replace("contents: read", "contents: write");
    let errs = validate_ci_workflow_policy_diff(
        ".github/workflows/ci.yml",
        Some(BASE_CI_YAML),
        &write_perm,
        &cfg,
    )
    .expect_err("write permission must be rejected");
    assert!(errs.iter().any(|e| e.contains("permission")));

    // 4. Removing top-level permissions block
    let no_perm = BASE_CI_YAML.replace("permissions:\n  contents: read\n", "");
    let errs = validate_ci_workflow_policy_diff(
        ".github/workflows/ci.yml",
        Some(BASE_CI_YAML),
        &no_perm,
        &cfg,
    )
    .expect_err("missing top-level permissions must be rejected");
    assert!(errs.iter().any(|e| e.contains("top-level")));

    // 5. Newly introduced secret reference
    let new_secret = BASE_CI_YAML.replace(
        "run: blood test --skip-tag core-ffi",
        "run: blood test --skip-tag core-ffi\n        env:\n          TOKEN: ${{ secrets.MY_API_KEY }}",
    );
    let errs = validate_ci_workflow_policy_diff(
        ".github/workflows/ci.yml",
        Some(BASE_CI_YAML),
        &new_secret,
        &cfg,
    )
    .expect_err("newly introduced secret must be rejected");
    assert!(errs.iter().any(|e| e.contains("MY_API_KEY")));

    // 6. Floating action tag (@v4) instead of 40-char commit SHA
    let unpinned = BASE_CI_YAML.replace(
        "actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd",
        "actions/checkout@v4",
    );
    let errs = validate_ci_workflow_policy_diff(
        ".github/workflows/ci.yml",
        Some(BASE_CI_YAML),
        &unpinned,
        &cfg,
    )
    .expect_err("floating @v4 tag must be rejected");
    assert!(errs.iter().any(|e| e.contains("40-char hexadecimal commit SHA")));

    // 7. Deleting an existing CI job
    let deleted_job = r#"name: CI
on: [push, pull_request]
permissions:
  contents: read
jobs:
  lint-only:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd
      - run: echo ok
"#;
    let errs = validate_ci_workflow_policy_diff(
        ".github/workflows/ci.yml",
        Some(BASE_CI_YAML),
        deleted_job,
        &cfg,
    )
    .expect_err("deleting existing job must be rejected");
    assert!(errs.iter().any(|e| e.contains("deletes existing CI job")));

    // 8. Disabling an existing job with `if: false`
    let disabled_job = BASE_CI_YAML.replace(
        "  unit-tests:\n",
        "  unit-tests:\n    if: false\n",
    );
    let errs = validate_ci_workflow_policy_diff(
        ".github/workflows/ci.yml",
        Some(BASE_CI_YAML),
        &disabled_job,
        &cfg,
    )
    .expect_err("if: false must be rejected");
    assert!(errs.iter().any(|e| e.contains("if: false")));

    // 9. Adding continue-on-error: true
    let coe = BASE_CI_YAML.replace(
        "      - name: Run unit tests\n",
        "      - name: Run unit tests\n        continue-on-error: true\n",
    );
    let errs = validate_ci_workflow_policy_diff(
        ".github/workflows/ci.yml",
        Some(BASE_CI_YAML),
        &coe,
        &cfg,
    )
    .expect_err("continue-on-error: true must be rejected");
    assert!(errs.iter().any(|e| e.contains("continue-on-error")));

    // 10. Weakening command with `|| true`
    let or_true = BASE_CI_YAML.replace(
        "run: blood test --skip-tag core-ffi",
        "run: blood test --skip-tag core-ffi || true",
    );
    let errs = validate_ci_workflow_policy_diff(
        ".github/workflows/ci.yml",
        Some(BASE_CI_YAML),
        &or_true,
        &cfg,
    )
    .expect_err("|| true must be rejected");
    assert!(errs.iter().any(|e| e.contains("|| true")));
}

#[test]
fn decompose_and_explore_planning_respect_ci_automation_opt_in() {
    let enabled = enabled_ci_cfg();
    let disabled = CiAutomationConfig::default();

    let make_contract = |glob: &str| VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        must_touch_globs: vec![glob.into()],
        must_not_modify_globs: Vec::new(),
        verifications: vec![ContractCheck {
            name: "samples-check".into(),
            cmd: "./samples/run_all.sh".into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        behavioral_criteria: vec!["Add samples job to CI workflow".into()],
    };

    let plan = DecomposePlanProposal {
        rationale_md: Some("Wire samples CI job".into()),
        children: vec![ChildSpec {
            id: "ci-samples".into(),
            title: "Add samples compile job to CI".into(),
            body_md: "Add an additive SHA-pinned samples job to .github/workflows/ci.yml".into(),
            depends_on: Vec::new(),
            external_blocked_by: Vec::new(),
            contract: Some(make_contract(".github/workflows/ci.yml")),
        }],
    };

    // Disabled -> rejected
    assert!(topological_order_children_with_ci_config(&plan, Some(&disabled)).is_err());
    // Enabled -> accepted!
    assert!(topological_order_children_with_ci_config(&plan, Some(&enabled)).is_ok());

    // ExploreProposal with `.github/workflows/ci.yml`
    let explore = RunProposal::ExploreProposal(ExploreProposal {
        outcome: ExploreOutcome::ReadyWithFindings,
        close_reason: None,
        findings_md: "Add an additive SHA-pinned samples job to CI".into(),
        repro_cmd: None,
        contract: Some(make_contract(".github/workflows/ci.yml")),
    });
    assert!(
        validate_proposal_structure_with_ci_config(
            AgentTaskRole::Explore,
            &explore,
            &BTreeSet::new(),
            Some(&disabled),
        )
        .is_err()
    );
    assert!(
        validate_proposal_structure_with_ci_config(
            AgentTaskRole::Explore,
            &explore,
            &BTreeSet::new(),
            Some(&enabled),
        )
        .is_ok()
    );

    // Release workflow in ExploreProposal -> STILL rejected even when enabled!
    let bad_explore = RunProposal::ExploreProposal(ExploreProposal {
        outcome: ExploreOutcome::ReadyWithFindings,
        close_reason: None,
        findings_md: "Nope".into(),
        repro_cmd: None,
        contract: Some(make_contract(".github/workflows/release.yml")),
    });
    assert!(
        validate_proposal_structure_with_ci_config(
            AgentTaskRole::Explore,
            &bad_explore,
            &BTreeSet::new(),
            Some(&enabled),
        )
        .is_err()
    );
}
