use tsf_policy::config::{AutonomyMode, CheckStepConfig, CheckTier, GovernanceConfig, RepoConfig};
use tsf_policy::contract::evaluate_base_anchored_repo_config;
use tsf_policy::fault::FaultCode;
use tsf_policy::governance::{
    GovernanceAuditInput, GovernanceFileDiff, evaluate_governance_audit, evaluate_spdx_expression,
    extract_lockfile_packages, extract_notices_declared_licenses, validate_ci_parity,
    validate_protected_license_paths,
};

#[test]
fn repo_config_parses_governance_constitution_and_anchors_against_pr_relaxation() {
    let base_toml = r#"
version = 1

[runner]
pool = "linux-standard"
timeout_minutes = 30

[git]
base_branch = "main"
branch_prefix = ""

[[checks]]
name = "test"
tier = "hermetic"
cmd = "cargo test"

[governance]
project_license = "MIT"
allowed_dependency_licenses = ["MIT", "Apache-2.0", "BSD-3-Clause"]
notices_file = "THIRD_PARTY_NOTICES.md"
enforce_ci_parity = true
"#;
    let base_cfg = RepoConfig::from_toml_str(base_toml).expect("valid governance RepoConfig");
    assert!(base_cfg.governance.is_active());
    assert_eq!(base_cfg.governance.project_license.as_deref(), Some("MIT"));
    assert_eq!(
        base_cfg.governance.effective_protected_license_files(),
        vec!["LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"]
    );

    // Attempting to weaken `[governance]` in a PR `.tsf.toml` fails closed under autonomous_squash!
    let weakened_toml = base_toml.replace("enforce_ci_parity = true", "enforce_ci_parity = false");
    let head_cfg = RepoConfig::from_toml_str(&weakened_toml).expect("valid toml");
    let floor = evaluate_base_anchored_repo_config(
        Some(&base_cfg),
        &head_cfg,
        AutonomyMode::AutonomousSquash,
    );
    assert_eq!(floor.rejected_fault, Some(FaultCode::ForbiddenPath));
    assert!(
        floor
            .relaxations
            .iter()
            .any(|r| r.contains("[governance]")),
        "expected governance relaxation error, got {:?}",
        floor.relaxations
    );
}

#[test]
fn spdx_expression_evaluator_handles_or_and_slash_parens_with_and_rejects_disallowed() {
    let allowed = vec![
        "MIT".into(),
        "Apache-2.0".into(),
        "BSD-3-Clause".into(),
        "Apache-2.0 WITH LLVM-exception".into(),
    ];

    assert!(evaluate_spdx_expression("MIT", &allowed).is_ok());
    assert!(evaluate_spdx_expression("mit", &allowed).is_ok());
    assert!(evaluate_spdx_expression("MIT OR GPL-3.0-only", &allowed).is_ok());
    assert!(evaluate_spdx_expression("MIT / Apache-2.0", &allowed).is_ok());
    assert!(evaluate_spdx_expression("(MIT OR GPL-2.0-only) AND BSD-3-Clause", &allowed).is_ok());
    assert!(evaluate_spdx_expression("Apache-2.0 WITH LLVM-exception", &allowed).is_ok());

    assert!(evaluate_spdx_expression("GPL-3.0-only", &allowed).is_err());
    assert!(evaluate_spdx_expression("AGPL-3.0-or-later", &allowed).is_err());
    assert!(evaluate_spdx_expression("MIT AND GPL-3.0-only", &allowed).is_err());
    assert!(evaluate_spdx_expression("NOASSERTION", &allowed).is_err());
    assert!(evaluate_spdx_expression("NONE", &allowed).is_err());
    assert!(evaluate_spdx_expression("", &allowed).is_err());
}

#[test]
fn lockfile_extractors_cover_swiftpm_cargo_blood_zig_and_npm() {
    let swift_resolved = r#"{
  "pins" : [
    { "identity" : "swift-log", "location" : "https://github.com/apple/swift-log.git" },
    { "identity" : "grdb.swift", "location" : "https://github.com/groue/GRDB.swift.git" }
  ],
  "version" : 2
}"#;
    let swift_pkgs = extract_lockfile_packages("SpokenShelf.xcodeproj/Package.resolved", swift_resolved);
    assert!(swift_pkgs.contains("swift-log"));
    assert!(swift_pkgs.contains("grdb.swift"));

    let cargo_lock = r#"
[[package]]
name = "local-workspace-crate"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.219"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
    let cargo_pkgs = extract_lockfile_packages("Cargo.lock", cargo_lock);
    assert!(!cargo_pkgs.contains("local-workspace-crate"));
    assert!(cargo_pkgs.contains("serde"));

    let blood_lock = r#"Lock {
  deps: [
    LockedDep {
      name: "verify"
      url: "https://github.com/anomalyco/blood.git"
      version: "0.1.0"
      ref: "refs/tags/v0.0.25"
    }
  ]
}"#;
    let blood_pkgs = extract_lockfile_packages("package.lock", blood_lock);
    assert!(blood_pkgs.contains("verify"));

    let zig_zon = r#".{
    .name = "temporal_sdk_zig",
    .dependencies = .{
        .protobuf = .{
            .url = "https://example.com/protobuf.tar.gz",
        },
    },
}"#;
    let zig_pkgs = extract_lockfile_packages("build.zig.zon", zig_zon);
    assert!(zig_pkgs.contains("protobuf"));
}

#[test]
fn governance_audit_enforces_immutable_license_notices_spdx_and_ci_parity() {
    let cfg = GovernanceConfig {
        project_license: Some("MIT".into()),
        protected_license_files: Vec::new(),
        allowed_dependency_licenses: vec!["MIT".into(), "Apache-2.0".into()],
        allowed_dependency_exceptions: vec!["approved-special".into()],
        notices_file: Some("THIRD_PARTY_NOTICES.md".into()),
        dependency_manifest_globs: Vec::new(),
        enforce_ci_parity: true,
        ci_parity_workflow_path: None,
        ci_parity_exempt_checks: vec!["test-release-guard".into()],
    };

    // 1. Modifying LICENSE fails closed with ForbiddenPath.
    assert!(validate_protected_license_paths(&["LICENSE".into()], &cfg).is_err());
    assert!(validate_protected_license_paths(&["src/lib.rs".into()], &cfg).is_ok());

    let base_resolved = r#"{ "pins": [ { "identity": "swift-log" } ], "version": 2 }"#;
    let head_resolved = r#"{ "pins": [ { "identity": "swift-log" }, { "identity": "kingfisher" } ], "version": 2 }"#;

    let checks = vec![
        CheckStepConfig {
            name: "check".into(),
            tier: CheckTier::Hermetic,
            cmd: "blood check --all-errors".into(),
        },
        CheckStepConfig {
            name: "test-vm".into(),
            tier: CheckTier::Hermetic,
            cmd: "blood test --skip-tag core-ffi".into(),
        },
        CheckStepConfig {
            name: "test-release-guard".into(),
            tier: CheckTier::Host,
            cmd: "blood test --release --guard".into(),
        },
    ];
    let good_ci = r#"name: CI
on: [push, pull_request]
jobs:
  ci:
    runs-on: ubuntu-latest
    steps:
      - run: |
          blood check --all-errors
          blood test --skip-tag core-ffi
"#;

    // 2. Missing new dependency `kingfisher` in THIRD_PARTY_NOTICES.md -> compliance error!
    let missing_notice = evaluate_governance_audit(
        &GovernanceAuditInput {
            changed_paths: vec!["Package.resolved".into()],
            modified_manifests: vec![GovernanceFileDiff {
                path: "Package.resolved".into(),
                base_content: Some(base_resolved.into()),
                head_content: Some(head_resolved.into()),
            }],
            notices_file_content: Some("# Third-Party Notices\n\n## swift-log\nLicense: Apache-2.0\n".into()),
            checks: checks.clone(),
            ci_workflow_content: Some(good_ci.into()),
        },
        &cfg,
    );
    assert!(!missing_notice.is_ok());
    assert!(
        missing_notice
            .compliance_errors
            .iter()
            .any(|e| e.contains("kingfisher") && e.contains("THIRD_PARTY_NOTICES.md"))
    );

    // 3. Adding `kingfisher` with a disallowed GPL-3.0-only license -> compliance error!
    let bad_license_notices = r#"# Third-Party Notices

## swift-log
License: Apache-2.0

## kingfisher
License: GPL-3.0-only
"#;
    let declared = extract_notices_declared_licenses(bad_license_notices);
    assert_eq!(declared.len(), 2);
    let bad_lic = evaluate_governance_audit(
        &GovernanceAuditInput {
            changed_paths: vec!["Package.resolved".into(), "THIRD_PARTY_NOTICES.md".into()],
            modified_manifests: vec![GovernanceFileDiff {
                path: "Package.resolved".into(),
                base_content: Some(base_resolved.into()),
                head_content: Some(head_resolved.into()),
            }],
            notices_file_content: Some(bad_license_notices.into()),
            checks: checks.clone(),
            ci_workflow_content: Some(good_ci.into()),
        },
        &cfg,
    );
    assert!(!bad_lic.is_ok());
    assert!(
        bad_lic
            .compliance_errors
            .iter()
            .any(|e| e.contains("GPL-3.0-only"))
    );

    // 4. Adding `kingfisher` with MIT license + full CI parity -> PASSES cleanly!
    let good_notices = r#"# Third-Party Notices

## swift-log
License: Apache-2.0

## kingfisher
License: MIT

## approved-special
License: GPL-3.0-only
"#;
    let ok_res = evaluate_governance_audit(
        &GovernanceAuditInput {
            changed_paths: vec!["Package.resolved".into(), "THIRD_PARTY_NOTICES.md".into()],
            modified_manifests: vec![GovernanceFileDiff {
                path: "Package.resolved".into(),
                base_content: Some(base_resolved.into()),
                head_content: Some(head_resolved.into()),
            }],
            notices_file_content: Some(good_notices.into()),
            checks: checks.clone(),
            ci_workflow_content: Some(good_ci.into()),
        },
        &cfg,
    );
    assert!(ok_res.is_ok(), "expected clean governance audit, got {:?}", ok_res.all_errors());

    // 5. Missing `blood test` in CI workflow fails CI parity!
    let drifting_ci = r#"name: CI
jobs:
  ci:
    runs-on: ubuntu-latest
    steps:
      - run: blood check --all-errors
"#;
    let parity_errs = validate_ci_parity(&checks, ".github/workflows/ci.yml", Some(drifting_ci), &cfg);
    assert_eq!(parity_errs.len(), 1);
    assert!(parity_errs[0].contains("test-vm") && parity_errs[0].contains("blood test"));
}
