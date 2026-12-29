use std::collections::BTreeSet;

use tsf_policy::config::{AutonomyMode, ReleaseConfig, RepoConfig};
use tsf_policy::contract::evaluate_base_anchored_repo_config;
use tsf_policy::fault::FaultCode;
use tsf_policy::mcp::{
    AgentTaskRole, McpToolKind, RunProposal, can_call_tool, validate_proposal_structure,
};
use tsf_policy::release_pipeline::{
    ReleaseBumpKind, ReleaseEligibilityInput, ReleaseEligibilityOutcome, ReleaseProposal,
    ReleaseStewardAction, SemverVersion, compute_next_release_version,
    evaluate_release_eligibility, render_release_notes_markdown, render_sha256sums,
};

#[test]
fn release_config_parses_per_project_pipeline_and_anchors_to_base() {
    let toml = r#"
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
cmd = "blood test"

[release]
enabled = true
tag_prefix = "v"
version_files = ["pkg/temporal/package.blood", "pkg/temporal.core/package.blood"]
changelog_file = "CHANGELOG.md"
allow_autonomous_patch = true
allow_autonomous_minor = true
allow_autonomous_prerelease = true
require_human_approval_for_major = true
pre_tag_smoke_commands = ["scripts/release-smoke.sh"]
post_tag_smoke_commands = ["scripts/release-smoke.sh --live"]

[[release.artifacts]]
name = "libtemporal_blood_core-linux-arm64.tar.gz"
build_cmd = "scripts/build-core.sh"
output_path = "dist/libtemporal_blood_core-linux-arm64.tar.gz"
os = "linux"
arch = "arm64"
"#;
    let base_cfg = RepoConfig::from_toml_str(toml).expect("valid release RepoConfig");
    assert!(base_cfg.release.enabled);
    assert_eq!(base_cfg.release.artifacts.len(), 1);
    assert_eq!(base_cfg.release.pre_tag_smoke_commands.len(), 1);
    assert_eq!(base_cfg.release.post_tag_smoke_commands.len(), 1);

    // PR attempting to disable major-release human approval fails closed!
    let weakened = toml.replace(
        "require_human_approval_for_major = true",
        "require_human_approval_for_major = false",
    );
    let head_cfg = RepoConfig::from_toml_str(&weakened).expect("valid toml");
    let floor = evaluate_base_anchored_repo_config(
        Some(&base_cfg),
        &head_cfg,
        AutonomyMode::AutonomousSquash,
    );
    assert_eq!(floor.rejected_fault, Some(FaultCode::ForbiddenPath));
    assert!(floor.relaxations.iter().any(|r| r.contains("[release]")));
}

#[test]
fn semver_ordering_and_monotonic_version_bumps_cover_stable_and_prerelease() {
    let a1 = SemverVersion::parse("v0.1.0-alpha.1").unwrap();
    let rc1 = SemverVersion::parse("v0.1.0-rc.1").unwrap();
    let rc2 = SemverVersion::parse("v0.1.0-rc.2").unwrap();
    let stable = SemverVersion::parse("v0.1.0").unwrap();
    let next = SemverVersion::parse("v0.2.0").unwrap();

    assert!(a1 < rc1);
    assert!(rc1 < rc2);
    assert!(rc2 < stable);
    assert!(stable < next);

    // First release with no prior tags -> 0.1.0 (or 0.1.0-rc.1 for prerelease, 1.0.0 for major).
    assert_eq!(
        compute_next_release_version(None, ReleaseBumpKind::Minor, None).unwrap(),
        stable
    );
    assert_eq!(
        compute_next_release_version(None, ReleaseBumpKind::Prerelease, Some("rc")).unwrap(),
        rc1
    );
    assert_eq!(
        compute_next_release_version(Some(&rc1), ReleaseBumpKind::Prerelease, Some("rc")).unwrap(),
        rc2
    );
    // Promoting rc2 -> stable 0.1.0 via Patch or Minor bump.
    assert_eq!(
        compute_next_release_version(Some(&rc2), ReleaseBumpKind::Patch, None).unwrap(),
        stable
    );
    // Minor bump from 0.1.0 -> 0.2.0, Major -> 1.0.0.
    assert_eq!(
        compute_next_release_version(Some(&stable), ReleaseBumpKind::Minor, None).unwrap(),
        next
    );
    assert_eq!(
        compute_next_release_version(Some(&stable), ReleaseBumpKind::Major, None)
            .unwrap()
            .to_string(),
        "1.0.0"
    );
}

#[test]
fn eligibility_gates_enforce_checks_ci_quarantine_governance_and_major_human_gate() {
    let cfg = ReleaseConfig {
        enabled: true,
        ..Default::default()
    };
    let clean_input = ReleaseEligibilityInput {
        latest_version: Some(SemverVersion::parse("v0.1.0").unwrap()),
        commits_since_last_tag: 5,
        head_sha: "abcdef1234567890abcdef1234567890abcdef12".into(),
        post_merge_check_passed: true,
        external_ci_passed: true,
        active_quarantine_exists: false,
        governance_clean: true,
        open_self_heal_issues: 0,
        human_approved: false,
    };
    let minor_prop = ReleaseProposal {
        action: ReleaseStewardAction::CutRelease,
        bump: Some(ReleaseBumpKind::Minor),
        prerelease_channel: None,
        rationale: "Epic #1 and #2 landed".into(),
        release_notes_md: Some("## Added\n- Live client and core FFI bridge".into()),
        blocker_title: None,
        blocker_dedupe_key: None,
        blocker_details_md: None,
    };

    // 1. All gates green -> Approved for autonomous minor release `v0.2.0`!
    assert_eq!(
        evaluate_release_eligibility(&minor_prop, &clean_input, &cfg),
        ReleaseEligibilityOutcome::Approved {
            target_version: SemverVersion::parse("v0.2.0").unwrap(),
            tag_name: "v0.2.0".into(),
            is_prerelease: false,
        }
    );

    // 2. Failing external CI + active quarantine -> Blocked with crisp reasons!
    let mut dirty = clean_input.clone();
    dirty.external_ci_passed = false;
    dirty.active_quarantine_exists = true;
    match evaluate_release_eligibility(&minor_prop, &dirty, &cfg) {
        ReleaseEligibilityOutcome::Blocked { reasons } => {
            assert!(reasons.iter().any(|r| r.contains("external CI")));
            assert!(reasons.iter().any(|r| r.contains("quarantine")));
        }
        other => panic!("expected Blocked, got {other:?}"),
    }

    // 3. Major bump requires human approval until `human_approved = true`.
    let major_prop = ReleaseProposal {
        action: ReleaseStewardAction::CutRelease,
        bump: Some(ReleaseBumpKind::Major),
        prerelease_channel: None,
        rationale: "Ready for 1.0 GA".into(),
        release_notes_md: Some("## 1.0.0 GA".into()),
        blocker_title: None,
        blocker_dedupe_key: None,
        blocker_details_md: None,
    };
    assert!(matches!(
        evaluate_release_eligibility(&major_prop, &clean_input, &cfg),
        ReleaseEligibilityOutcome::RequiresHumanApproval { ref tag_name, .. } if tag_name == "v1.0.0"
    ));

    // 3b. ReportBlocker validates required fields and yields BlockerReported with normalized dedupe key.
    let blocker_prop = ReleaseProposal {
        action: ReleaseStewardAction::ReportBlocker,
        bump: None,
        prerelease_channel: None,
        rationale: "Clean-room consumer smoke fails on external package capability check".into(),
        release_notes_md: None,
        blocker_title: Some("fix(release): remove host Env/Fs caps from pkg/temporal".into()),
        blocker_dedupe_key: Some("Consumer Smoke: pkg/temporal caps!".into()),
        blocker_details_md: Some("15 definitions refused by blood check".into()),
    };
    assert_eq!(
        evaluate_release_eligibility(&blocker_prop, &clean_input, &cfg),
        ReleaseEligibilityOutcome::BlockerReported {
            title: "fix(release): remove host Env/Fs caps from pkg/temporal".into(),
            dedupe_key: "consumer-smoke--pkg-temporal-caps".into(),
            details_md: "15 definitions refused by blood check".into(),
            rationale: "Clean-room consumer smoke fails on external package capability check".into(),
        }
    );
    let mut approved_input = clean_input;
    approved_input.human_approved = true;
    assert!(matches!(
        evaluate_release_eligibility(&major_prop, &approved_input, &cfg),
        ReleaseEligibilityOutcome::Approved { ref tag_name, .. } if tag_name == "v1.0.0"
    ));

    // 4. Role lock & checksum formatting.
    assert!(!AgentTaskRole::ReleaseSteward.requires_git_commits());
    assert!(can_call_tool(AgentTaskRole::ReleaseSteward, McpToolKind::GetContext));
    assert!(can_call_tool(AgentTaskRole::ReleaseSteward, McpToolKind::SubmitProposal));
    assert!(!can_call_tool(AgentTaskRole::ReleaseSteward, McpToolKind::StageArtifact));
    validate_proposal_structure(
        AgentTaskRole::ReleaseSteward,
        &RunProposal::ReleaseProposal(minor_prop),
        &BTreeSet::new(),
    )
    .expect("ReleaseSteward may submit ReleaseProposal");

    let sums = render_sha256sums(&[
        ("b.tar.gz".into(), "2222".into()),
        ("a.tar.gz".into(), "1111".into()),
    ]);
    assert_eq!(sums, "1111  a.tar.gz\n2222  b.tar.gz\n");
    let notes = render_release_notes_markdown("v0.2.0", "Notes", &[("a.tar.gz".into(), "1111".into())]);
    assert!(notes.contains("SHA-256 Checksums") && notes.contains("`a.tar.gz`"));
}
