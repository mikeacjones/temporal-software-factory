use std::collections::{BTreeMap, BTreeSet};

use tsf_policy::config::{ProjectsConfig, RepoConfig, RepoRole};
use tsf_policy::implement::render_coordinated_draft_pr_body;
use tsf_policy::macos::{
    SIMCTL_BOOTSTATUS_TIMEOUT_SECS, TART_EXEC_READY_TIMEOUT_SECS, TART_MACOS_CPUS,
    TART_MACOS_MEMORY_MIB, SimulatorDeviceSource, mobilebuildmcp_telemetry_disabled_env,
    plan_simulator_provisioning, simulator_adhoc_signing_env, verify_zero_codesign_identities,
};
use tsf_policy::mcp::{ChangeKind, CodeChangeProposal, validate_required_screenshots};

#[test]
fn simulator_provisioning_reuses_premigrated_ios_and_creates_unpaired_watchos_devices() {
    assert_eq!(TART_EXEC_READY_TIMEOUT_SECS, 60);
    assert_eq!(SIMCTL_BOOTSTATUS_TIMEOUT_SECS, 90);
    assert_eq!(TART_MACOS_CPUS, 6);
    assert_eq!(TART_MACOS_MEMORY_MIB, 24_576);

    let repo_toml = r#"
version = 1

[runner]
pool = "macos-xcode"
timeout_minutes = 35
caches = ["swiftpm"]

[git]
base_branch = "main"
branch_prefix = "tsf/"

[preflight]
require_bins = ["xcodebuild", "xcrun"]
commands = ["xcodebuild -version"]

[[simulator.devices]]
name = "iPhone 18 Pro"
device_type = "com.apple.CoreSimulator.SimDeviceType.iPhone-18-Pro"
runtime = "com.apple.CoreSimulator.SimRuntime.iOS-27-2"
paired = false
boot = true

[[simulator.devices]]
name = "Apple Watch Series 12 (46mm)"
device_type = "com.apple.CoreSimulator.SimDeviceType.Apple-Watch-Series-12-46mm"
runtime = "com.apple.CoreSimulator.SimRuntime.watchOS-27-2"
paired = false
boot = true

[[checks]]
name = "ios-and-watch-tests"
tier = "simulator"
cmd = "xcodebuild test -scheme SpokenShelf"

[evidence]
require_pr_screenshots_on_globs = ["**/*View.swift", "SpokenShelfUITests/**"]
max_screenshots = 5
"#;

    let cfg = RepoConfig::from_toml_str(repo_toml).expect("valid macos-xcode .tsf.toml");
    let sim_devices = &cfg.simulator.as_ref().unwrap().devices;

    let simctl_json = r#"{
      "devices": {
        "com.apple.CoreSimulator.SimRuntime.iOS-27-2": [
          {
            "udid": "7D804C64-F218-4B6F-B3D1-5DFEC4ED968A",
            "name": "iPhone 18 Pro",
            "state": "Shutdown",
            "isAvailable": true
          }
        ],
        "com.apple.CoreSimulator.SimRuntime.watchOS-27-2": []
      }
    }"#;

    let plan =
        plan_simulator_provisioning(simctl_json, sim_devices).expect("valid provisioning plan");
    assert_eq!(plan.len(), 2);

    assert_eq!(
        plan[0].source,
        SimulatorDeviceSource::Existing {
            udid: "7D804C64-F218-4B6F-B3D1-5DFEC4ED968A".into(),
            already_booted: false,
        }
    );
    assert!(!plan[0].paired);
    assert!(plan[0].boot);

    assert_eq!(
        plan[1].source,
        SimulatorDeviceSource::Create {
            name: "Apple Watch Series 12 (46mm)".into(),
            device_type: "com.apple.CoreSimulator.SimDeviceType.Apple-Watch-Series-12-46mm".into(),
            runtime: "com.apple.CoreSimulator.SimRuntime.watchOS-27-2".into(),
        }
    );
    assert!(!plan[1].paired);
    assert!(plan[1].boot);
}

#[test]
fn simulator_adhoc_signing_zero_cert_guard_and_mobilebuildmcp_sentry_disabled_env() {
    let signing_env: BTreeMap<&str, &str> = simulator_adhoc_signing_env().into_iter().collect();
    assert_eq!(signing_env.get("CODE_SIGNING_ALLOWED"), Some(&"YES"));
    assert_eq!(signing_env.get("CODE_SIGN_IDENTITY"), Some(&"-"));
    assert_eq!(
        signing_env.get("AD_HOC_CODE_SIGNING_ALLOWED"),
        Some(&"YES")
    );
    assert_eq!(signing_env.get("CODE_SIGNING_REQUIRED"), Some(&"NO"));
    assert!(
        signing_env
            .get("TSF_XCODEBUILD_SIMULATOR_FLAGS")
            .unwrap()
            .contains("AD_HOC_CODE_SIGNING_ALLOWED=YES")
    );

    let mcp_env: BTreeMap<&str, &str> = mobilebuildmcp_telemetry_disabled_env()
        .into_iter()
        .collect();
    assert_eq!(mcp_env.get("SENTRY_DSN"), Some(&""));
    assert_eq!(mcp_env.get("SENTRY_DISABLED"), Some(&"true"));
    assert_eq!(
        mcp_env.get("MOBILEBUILDMCP_DISABLE_TELEMETRY"),
        Some(&"1")
    );
    assert_eq!(mcp_env.get("DO_NOT_TRACK"), Some(&"1"));

    assert!(verify_zero_codesign_identities("     0 valid identities found\n").is_ok());
    let leak_err = verify_zero_codesign_identities(
        "  1) ABCDEF123456 \"Apple Development: example@icloud.com\"\n     1 valid identities found\n",
    )
    .expect_err("must reject Apple Developer certificate inside disposable Runner");
    assert!(leak_err.contains("zero Apple Developer"));
}

#[test]
fn require_pr_screenshots_on_globs_rejects_missing_screenshot_and_accepts_staged_embed() {
    let globs = vec![
        "**/*View.swift".to_string(),
        "SpokenShelfUITests/**".to_string(),
    ];
    let proposal_no_shot = CodeChangeProposal {
        pr_title: "feat: add sleep timer".into(),
        summary_md: "Adds sleep timer sheet.".into(),
        evidence_md: "Ran XCTest suite.".into(),
        merge_danger_md: "Low risk.".into(),
        change_kind: ChangeKind::NewFeature,
        review_replies: vec![],
    };

    // Non-UI backend file passes without screenshots.
    assert!(
        validate_required_screenshots(
            &["Sources/Playback/AudioEngine.swift".into()],
            &globs,
            &proposal_no_shot,
            &BTreeSet::new(),
        )
        .is_ok()
    );

    // UI file matching `**/*View.swift` fails when no screenshot was staged/embedded.
    let errs = validate_required_screenshots(
        &["SpokenShelf/Player/NowPlayingView.swift".into()],
        &globs,
        &proposal_no_shot,
        &BTreeSet::new(),
    )
    .expect_err("UI change without screenshot must fail");
    assert!(errs[0].contains("require_pr_screenshots_on_globs"));
    assert!(errs[0].contains("NowPlayingView.swift"));
    assert!(errs[0].contains("stage_artifact"));

    // Staging an artifact WITHOUT embedding `tsf-artifact://<id>` in the PR body also fails.
    let mut staged = BTreeSet::new();
    staged.insert("deadbeef.png".to_string());
    assert!(
        validate_required_screenshots(
            &["SpokenShelf/Player/NowPlayingView.swift".into()],
            &globs,
            &proposal_no_shot,
            &staged,
        )
        .is_err()
    );

    // Staging AND embedding `![Now Playing](tsf-artifact://deadbeef.png)` passes!
    let mut proposal_with_shot = proposal_no_shot;
    proposal_with_shot.evidence_md =
        "Verified UI in Simulator:\n\n![Now Playing](tsf-artifact://deadbeef.png)".into();
    assert!(
        validate_required_screenshots(
            &["SpokenShelf/Player/NowPlayingView.swift".into()],
            &globs,
            &proposal_with_shot,
            &staged,
        )
        .is_ok()
    );
}

#[test]
fn multi_repo_project_selects_primary_and_companion_working_excluding_public_release() {
    let toml_text = r#"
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
name = "abs-companion-kit"
role = "companion_working"

[[projects.repos]]
owner = "mikeacjones"
name = "SpokenShelf"
role = "public_release"

[projects.public_sanitization]
include_paths = ["SpokenShelf/**"]
public_owned_paths = ["README.md", "LICENSE"]
forbidden_patterns = ["audiobookshelf-ios", ".tsf.toml"]
public_pages_urls = []
ingest_public_issues = true
"#;

    let projects = ProjectsConfig::from_toml_str(toml_text).expect("valid projects.toml");
    let project = &projects.projects[0];

    let working = project.working_repos();
    assert_eq!(working.len(), 2);
    assert_eq!(working[0].name, "audiobookshelf-ios");
    assert_eq!(working[0].role, RepoRole::Primary);
    assert_eq!(working[1].name, "abs-companion-kit");
    assert_eq!(working[1].role, RepoRole::CompanionWorking);
    assert!(
        working.iter().all(|r| r.name != "SpokenShelf"),
        "public_release SpokenShelf must NEVER be staged as a working repo"
    );
    assert_eq!(
        project.public_release_repo().map(|r| r.name.as_str()),
        Some("SpokenShelf")
    );

    let proposal = CodeChangeProposal {
        pr_title: "feat: sync chapter markers".into(),
        summary_md: "Syncs chapter models across app and kit.".into(),
        evidence_md: "![Chapters](tsf-artifact://shot1.png)".into(),
        merge_danger_md: "Coordinate merge across primary and companion.".into(),
        change_kind: ChangeKind::NewFeature,
        review_replies: vec![],
    };
    let mut rewrites = BTreeMap::new();
    rewrites.insert(
        "shot1.png".into(),
        "https://raw.githubusercontent.com/mikeacjones/abs-companion-kit/_tsf-artifacts/pr-22/shot1.png".into(),
    );
    let companion_body = render_coordinated_draft_pr_body(
        42,
        "mikeacjones/audiobookshelf-ios",
        "mikeacjones/abs-companion-kit",
        &proposal,
        &rewrites,
        &[(
            "mikeacjones/audiobookshelf-ios".into(),
            17,
            "https://github.com/mikeacjones/audiobookshelf-ios/pull/17".into(),
        )],
    );
    assert!(companion_body.contains("<!-- tsf-workitem: issue/42 -->"));
    assert!(companion_body.contains("Part of mikeacjones/audiobookshelf-ios#42"));
    assert!(!companion_body.contains("Closes #42"));
    assert!(companion_body.contains("## Coordinated Pull Requests"));
    assert!(companion_body.contains("https://github.com/mikeacjones/audiobookshelf-ios/pull/17"));
    assert!(companion_body.contains(
        "https://raw.githubusercontent.com/mikeacjones/abs-companion-kit/_tsf-artifacts/pr-22/shot1.png"
    ));
}
