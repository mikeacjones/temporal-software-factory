use std::collections::BTreeSet;

use tsf_policy::config::{AutonomyMode, ProjectsConfig, RepoConfig, RunnerCache, RunnerPool};
use tsf_policy::inception::{
    INCEPTION_WAYFINDER_LABEL, InceptionOwner, InceptionSeedSpec, InceptionVisibility,
    build_inception_project_entry, build_inception_prompt_packet, inception_issue_dedupe_marker,
    render_inception_seed_files, render_wayfinder_seed_issue_body, resolve_inception_slug_choice,
    validate_inception_repo_slug, workitem_inception_workflow_id,
};
use tsf_policy::mcp::{
    AgentTaskRole, InceptionSlugsProposal, RunProposal, SlugOption, validate_proposal_structure,
    validate_tsf_toml_update,
};
use tsf_policy::workitem::WorkItemKind;

fn sample_candidates() -> Vec<SlugOption> {
    vec![
        SlugOption {
            slug: "temporal-chronicle".into(),
            rationale: "Highlights durable event-sourced factory chronicles.".into(),
        },
        SlugOption {
            slug: "chronicle-forge".into(),
            rationale: "Short two-word CLI-friendly repository slug.".into(),
        },
        SlugOption {
            slug: "durable-ledger-cli".into(),
            rationale: "Explicitly names the CLI surface and ledger model.".into(),
        },
    ]
}

#[test]
fn inception_slug_validation_enforces_safe_github_slug_syntax_and_rationale() {
    assert!(validate_inception_repo_slug("temporal-chronicle").is_ok());
    assert!(validate_inception_repo_slug("sdk_v2.0").is_ok());

    for bad in [
        "",
        ".",
        "..",
        ".git",
        "my-repo.git",
        "-leading-dash",
        "_leading-underscore",
        ".leading-dot",
        "owner/repo",
        "repo..traversal",
        "UpperCaseRepo",
        "has space",
        &"a".repeat(101),
    ] {
        assert!(
            validate_inception_repo_slug(bad).is_err(),
            "expected slug '{bad}' to be rejected"
        );
    }

    let valid_proposal = RunProposal::InceptionSlugs(InceptionSlugsProposal {
        candidates: sample_candidates(),
        summary_md: "Three distinct greenfield slug options.".into(),
    });
    assert!(
        validate_proposal_structure(AgentTaskRole::Inception, &valid_proposal, &BTreeSet::new())
            .is_ok()
    );

    // Reject malformed slug or empty rationale inside `validate_proposal_structure`.
    let bad_proposal = RunProposal::InceptionSlugs(InceptionSlugsProposal {
        candidates: vec![
            SlugOption {
                slug: "owner/slash-slug".into(),
                rationale: "Contains a slash.".into(),
            },
            SlugOption {
                slug: "valid-second".into(),
                rationale: "   ".into(),
            },
            SlugOption {
                slug: "bad.git".into(),
                rationale: "Ends with .git.".into(),
            },
        ],
        summary_md: "Invalid slug candidates.".into(),
    });
    let errs =
        validate_proposal_structure(AgentTaskRole::Inception, &bad_proposal, &BTreeSet::new())
            .expect_err("must reject invalid slug syntax and empty rationale");
    assert!(errs.iter().any(|e| e.contains("candidates[0].slug")));
    assert!(errs.iter().any(|e| e.contains("candidates[1].rationale")));
    assert!(errs.iter().any(|e| e.contains("candidates[2].slug")));
}

#[test]
fn owner_visibility_and_choice_resolution_follow_inception_contract() {
    assert_eq!(InceptionOwner::default(), InceptionOwner::Mikeacjones);
    assert_eq!(
        "mikeacjones".parse::<InceptionOwner>().unwrap(),
        InceptionOwner::Mikeacjones
    );
    assert_eq!(
        "temporal-sa".parse::<InceptionOwner>().unwrap(),
        InceptionOwner::TemporalSa
    );
    assert!("evil-org".parse::<InceptionOwner>().is_err());

    assert_eq!(
        InceptionVisibility::default(),
        InceptionVisibility::Private
    );
    assert_eq!(InceptionVisibility::Private.gh_create_flag(), "--private");
    assert_eq!(InceptionVisibility::Public.gh_create_flag(), "--public");
    assert_eq!(
        "public".parse::<InceptionVisibility>().unwrap(),
        InceptionVisibility::Public
    );
    assert!("internal".parse::<InceptionVisibility>().is_err());

    let cands = sample_candidates();
    assert_eq!(
        resolve_inception_slug_choice("1", &cands).unwrap().slug,
        "temporal-chronicle"
    );
    assert_eq!(
        resolve_inception_slug_choice("2", &cands).unwrap().slug,
        "chronicle-forge"
    );
    assert_eq!(
        resolve_inception_slug_choice("3", &cands).unwrap().slug,
        "durable-ledger-cli"
    );
    assert_eq!(
        resolve_inception_slug_choice("chronicle-forge", &cands)
            .unwrap()
            .slug,
        "chronicle-forge"
    );
    assert!(resolve_inception_slug_choice("0", &cands).is_err());
    assert!(resolve_inception_slug_choice("4", &cands).is_err());
    assert!(resolve_inception_slug_choice("unlisted-slug", &cands).is_err());
}

#[test]
fn inception_seed_files_wayfinder_body_and_registry_entry_are_valid_and_deterministic() {
    let wf_id = workitem_inception_workflow_id("01JFG8K3N4P5Q6R7S8T9V0WXYZ");
    assert_eq!(wf_id, "workitem/inception/01JFG8K3N4P5Q6R7S8T9V0WXYZ");
    assert_eq!(
        serde_json::to_string(&WorkItemKind::Inception).unwrap(),
        "\"inception\""
    );

    let files = render_inception_seed_files(&InceptionSeedSpec {
        owner: InceptionOwner::Mikeacjones,
        slug: "temporal-chronicle".into(),
        idea: "Build a local-first durable event chronicle CLI in Rust.".into(),
        rationale: "Highlights durable event-sourced factory chronicles.".into(),
        pool: RunnerPool::LinuxStandard,
    });
    assert!(files.contains_key("README.md"));
    assert!(files.contains_key("AGENTS.md"));
    let raw_tsf_toml = files.get(".tsf.toml").expect("seed .tsf.toml");
    let parsed_repo_cfg =
        RepoConfig::from_toml_str(raw_tsf_toml).expect("seed .tsf.toml must be valid RepoConfig v1");
    assert_eq!(parsed_repo_cfg.version, 1);
    assert_eq!(parsed_repo_cfg.runner.pool, RunnerPool::LinuxStandard);
    assert_eq!(parsed_repo_cfg.runner.timeout_minutes, 25);
    assert!(parsed_repo_cfg.runner.caches.is_empty());
    assert!(parsed_repo_cfg.preflight.is_none());
    assert!(!parsed_repo_cfg.checks.is_empty());
    validate_tsf_toml_update(raw_tsf_toml).expect("seed .tsf.toml must pass MCP update check");

    let marker = inception_issue_dedupe_marker("01JFG8K3N4P5Q6R7S8T9V0WXYZ");
    assert_eq!(
        marker,
        "<!-- tsf-inception: 01JFG8K3N4P5Q6R7S8T9V0WXYZ -->"
    );
    let issue_body = render_wayfinder_seed_issue_body(
        "01JFG8K3N4P5Q6R7S8T9V0WXYZ",
        "Build a local-first durable event chronicle CLI in Rust.",
        "temporal-chronicle",
        "Highlights durable event-sourced factory chronicles.",
    );
    assert!(issue_body.contains(&marker));
    assert!(issue_body.contains("Build a local-first durable event chronicle CLI in Rust."));
    assert_eq!(INCEPTION_WAYFINDER_LABEL, "wayfinder:map");

    let prompt_packet = build_inception_prompt_packet(
        "01JFG8K3N4P5Q6R7S8T9V0WXYZ",
        InceptionOwner::Mikeacjones,
        InceptionVisibility::Private,
        "Build a local-first durable event chronicle CLI in Rust.",
    );
    assert!(prompt_packet.contains("mikeacjones"));
    assert!(prompt_packet.contains("private"));
    assert!(prompt_packet.contains("submit_proposal"));

    let entry = build_inception_project_entry(InceptionOwner::Mikeacjones, "temporal-chronicle");
    assert_eq!(entry.project_id, "temporal-chronicle");
    assert_eq!(entry.autonomy_mode, AutonomyMode::HumanMerge);
    assert!(entry.enabled);

    let mut cfg = ProjectsConfig {
        version: 1,
        projects: Vec::new(),
    };
    cfg.upsert_project(entry).unwrap();
    let serialized = cfg.to_toml_string().unwrap();
    let round_tripped = ProjectsConfig::from_toml_str(&serialized).unwrap();
    assert_eq!(round_tripped, cfg);
}

#[test]
fn inception_seed_spec_supports_all_runner_pools_and_backwards_compatible_serde_default() {
    // RunnerPool Default, Display, and FromStr
    assert_eq!(RunnerPool::default(), RunnerPool::LinuxStandard);
    assert_eq!(
        "linux-standard".parse::<RunnerPool>().unwrap(),
        RunnerPool::LinuxStandard
    );
    assert_eq!(
        "linux-heavy".parse::<RunnerPool>().unwrap(),
        RunnerPool::LinuxHeavy
    );
    assert_eq!(
        "macos-xcode".parse::<RunnerPool>().unwrap(),
        RunnerPool::MacosXcode
    );
    assert!("windows-gpu".parse::<RunnerPool>().is_err());
    assert_eq!(RunnerPool::MacosXcode.to_string(), "macos-xcode");

    // Backwards-compatible serde default when `pool` is omitted in JSON
    let legacy_seed: InceptionSeedSpec = serde_json::from_str(
        r#"{
            "owner": "mikeacjones",
            "slug": "tsf-console",
            "idea": "Multiplatform SwiftUI Operator console",
            "rationale": "Dedicated enrolled repository"
        }"#,
    )
    .expect("deserialize legacy InceptionSeedSpec without pool");
    assert_eq!(legacy_seed.pool, RunnerPool::LinuxStandard);

    let project_entry = build_inception_project_entry(InceptionOwner::Mikeacjones, "tsf-console");

    // 1. linux-standard
    let std_files = render_inception_seed_files(&InceptionSeedSpec {
        pool: RunnerPool::LinuxStandard,
        ..legacy_seed.clone()
    });
    let std_toml = std_files.get(".tsf.toml").unwrap();
    let std_cfg = RepoConfig::from_toml_str(std_toml).expect("valid linux-standard .tsf.toml");
    std_cfg
        .validate_against_project(&project_entry)
        .expect("within project ceiling");
    validate_tsf_toml_update(std_toml).expect("valid MCP .tsf.toml");
    assert_eq!(std_cfg.runner.pool, RunnerPool::LinuxStandard);
    assert_eq!(std_cfg.runner.timeout_minutes, 25);

    // 2. linux-heavy
    let heavy_files = render_inception_seed_files(&InceptionSeedSpec {
        pool: RunnerPool::LinuxHeavy,
        ..legacy_seed.clone()
    });
    let heavy_toml = heavy_files.get(".tsf.toml").unwrap();
    let heavy_cfg = RepoConfig::from_toml_str(heavy_toml).expect("valid linux-heavy .tsf.toml");
    heavy_cfg
        .validate_against_project(&project_entry)
        .expect("within project ceiling");
    validate_tsf_toml_update(heavy_toml).expect("valid MCP .tsf.toml");
    assert_eq!(heavy_cfg.runner.pool, RunnerPool::LinuxHeavy);
    assert_eq!(heavy_cfg.runner.timeout_minutes, 35);
    assert!(heavy_cfg.runner.caches.is_empty());
    assert!(heavy_cfg.preflight.is_none());

    // 3. macos-xcode
    let macos_files = render_inception_seed_files(&InceptionSeedSpec {
        pool: RunnerPool::MacosXcode,
        ..legacy_seed
    });
    let macos_toml = macos_files.get(".tsf.toml").unwrap();
    let macos_cfg = RepoConfig::from_toml_str(macos_toml).expect("valid macos-xcode .tsf.toml");
    macos_cfg
        .validate_against_project(&project_entry)
        .expect("within project ceiling");
    validate_tsf_toml_update(macos_toml).expect("valid MCP .tsf.toml");
    assert_eq!(macos_cfg.runner.pool, RunnerPool::MacosXcode);
    assert_eq!(macos_cfg.runner.timeout_minutes, 35);
    assert_eq!(macos_cfg.runner.caches, vec![RunnerCache::Swiftpm]);
    let preflight = macos_cfg
        .preflight
        .expect("macos-xcode seed must include [preflight]");
    assert_eq!(
        preflight.require_bins,
        vec!["xcodebuild", "xcrun", "xcodegen"]
    );
    assert_eq!(
        preflight.commands,
        vec!["xcodebuild -version", "xcodegen --version"]
    );
    assert_eq!(macos_cfg.checks.len(), 1);
    assert_eq!(macos_cfg.checks[0].name, "bootstrap-verify");
}
