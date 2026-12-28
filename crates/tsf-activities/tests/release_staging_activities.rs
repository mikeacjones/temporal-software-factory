use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_sdk::activities::ActivityError;
use temporalio_sdk::testing::{ActivityEnvironment, ActivityEnvironmentError};
use tsf_activities::public_release::{LivePublicReleaseConfig, LivePublicReleaseExecutor};
use tsf_activities::release_staging::{
    ArchiveCommandRequest, ArchiveCommandResult, ArchivedBundleSignature, EntitlementCheckSpec,
    EntitlementVerificationError, ExportUploadOutcome, ExportUploadRequest,
    FASTLANE_EN_US_RELEASE_NOTES_PATH, LiveReleaseStagingExecutor,
    OrchestratorReleaseStagingConfig, OrchestratorReleaseStagingExecutor, ReleaseCommandRunner,
    StaticAscClientProvider, build_isolated_archive_command, build_xcodebuild_archive_args,
    build_xcodebuild_export_args, discover_archive_bundles, redact_secrets,
    render_export_options_plist, render_xcodegen_manual_signing_overlay,
    verify_archive_bundles, verify_entitlements_plist,
};
use tsf_activities::{OrchestratorActivitiesImpl, TrustedReleaseActivitiesImpl};
use tsf_adapters::app_store_connect::{
    AppStoreConnectApi, AscAppInfo, AscBetaBuildLocalization, AscBetaGroupInfo,
    AscBuildProcessingState, AscBuildSummary, AscError,
};
use tsf_adapters::github::{
    CreatePullRequestRequest, GitHubError, HumanSurface, OpsIssueSummary, PullRequestInfo,
};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::signing::generate_ed25519_signing_key;
use tsf_policy::config::{
    AppleSigningMode, AutonomyMode, ProjectEntry, ProjectRepoEntry, ProjectTestFlightConfig,
    ProjectsConfig, ReleaseStagingTrigger, RepoRole, ScheduledTicketPolicy,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::id::RunId;
use tsf_workflows::activities::{
    ArchiveAndUploadTestFlightInput, PollTestFlightProcessingInput, StageReleaseMetadataInput,
    TestFlightProcessingStatus, UpsertTestFlightWhatToTestInput,
};

fn sample_testflight_config() -> ProjectTestFlightConfig {
    let mut profiles = BTreeMap::new();
    profiles.insert("com.example.SpokenShelf".into(), "SpokenShelf AppStore".into());
    profiles.insert(
        "com.example.SpokenShelf.watchkitapp".into(),
        "SpokenShelfWatch AppStore".into(),
    );
    profiles.insert(
        "com.example.SpokenShelf.widgets".into(),
        "SpokenShelfWidgets AppStore".into(),
    );
    profiles.insert(
        "com.example.SpokenShelf.watchkitapp.widgets".into(),
        "SpokenShelfWatchWidgets AppStore".into(),
    );
    ProjectTestFlightConfig {
        enabled: true,
        trigger: ReleaseStagingTrigger::Explicit,
        signing_user: "tsf-signer".into(),
        team_id: "TEAM123456".into(),
        asc_app_id: "6500000001".into(),
        bundle_id: "com.example.SpokenShelf".into(),
        scheme: "SpokenShelf".into(),
        signing_mode: AppleSigningMode::Manual,
        internal_only: false,
        internal_group_ids: vec!["group-internal-qa".into()],
        processing_timeout_minutes: 45,
        build_number_floor: 10,
        profiles,
        asc_key_id: Some("ABC1234DEF".into()),
        asc_issuer_id: Some("11111111-2222-3333-4444-555555555555".into()),
        asc_key_keychain_account: None,
        signing_identity: "Apple Distribution".into(),
        signing_keychain_path: Some("/tmp/tsf-release-signing.keychain-db".into()),
        export_method: "app-store-connect".into(),
    }
}

fn sample_projects_config(tf: ProjectTestFlightConfig) -> Arc<ProjectsConfig> {
    Arc::new(ProjectsConfig {
        version: 1,
        projects: vec![ProjectEntry {
            project_id: "audiobookshelf-ios".into(),
            enabled: true,
            autonomy_mode: AutonomyMode::HumanMerge,
            max_timeout_minutes: 60,
            max_concurrent_workitems: 2,
            explore_auto_ready: false,
            schedules_enabled: false,
            max_scheduled_runs_per_day: 4,
            scheduled_ticket_policy: ScheduledTicketPolicy::Intake,
            repos: vec![ProjectRepoEntry {
                owner: "mikeacjones".into(),
                name: "audiobookshelf-ios".into(),
                role: RepoRole::Primary,
                git_host: None,
                repository: None,
            }],
            public_sanitization: None,
            testflight: Some(tf),
            feature_planning: None,
            ci: Default::default(),
            ticket_tracker: None,
            ticket_tracker_repository: None,
            operator_acknowledged_protection_limitations: false,
            models: None,
        }],
    })
}

fn valid_main_entitlements_xml() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>application-identifier</key>
    <string>TEAM123456.com.example.SpokenShelf</string>
    <key>com.apple.security.application-groups</key>
    <array>
        <string>group.com.example.SpokenShelf</string>
    </array>
    <key>com.apple.developer.ubiquity-kvstore-identifier</key>
    <string>TEAM123456.com.example.SpokenShelf</string>
    <key>com.apple.developer.carplay-audio</key>
    <true/>
    <key>get-task-allow</key>
    <false/>
</dict>
</plist>
"#
    .to_string()
}

#[derive(Default)]
struct FakeAscApi {
    builds: Mutex<Vec<AscBuildSummary>>,
    groups: Mutex<BTreeMap<String, AscBetaGroupInfo>>,
    localizations: Mutex<Vec<(String, String, String)>>,
    attachments: Mutex<Vec<(String, String)>>,
}

impl FakeAscApi {
    fn with_internal_group(self, id: &str, app_id: &str) -> Self {
        self.groups.lock().unwrap().insert(
            id.into(),
            AscBetaGroupInfo {
                id: id.into(),
                name: "Internal QA".into(),
                is_internal_group: true,
                public_link_enabled: false,
                app_id: Some(app_id.into()),
            },
        );
        self
    }

    fn with_external_group(self, id: &str, app_id: &str) -> Self {
        self.groups.lock().unwrap().insert(
            id.into(),
            AscBetaGroupInfo {
                id: id.into(),
                name: "External Beta".into(),
                is_internal_group: false,
                public_link_enabled: false,
                app_id: Some(app_id.into()),
            },
        );
        self
    }
}

impl AppStoreConnectApi for FakeAscApi {
    fn verify_app_access<'a>(
        &'a self,
        asc_app_id: &'a str,
        _now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscAppInfo, AscError>> + Send + 'a>> {
        Box::pin(async move {
            Ok(AscAppInfo {
                id: asc_app_id.into(),
                name: "SpokenShelf".into(),
                bundle_id: "com.example.SpokenShelf".into(),
            })
        })
    }

    fn list_builds_for_version<'a>(
        &'a self,
        _asc_app_id: &'a str,
        _marketing_version: &'a str,
        build_number: Option<&'a str>,
        _now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<AscBuildSummary>, AscError>> + Send + 'a>> {
        Box::pin(async move {
            let guard = self.builds.lock().unwrap();
            let filtered = guard
                .iter()
                .filter(|b| match build_number {
                    Some(bn) => b.build_number == bn,
                    None => true,
                })
                .cloned()
                .collect();
            Ok(filtered)
        })
    }

    fn get_build_processing_state<'a>(
        &'a self,
        asc_build_id: &'a str,
        _now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscBuildSummary, AscError>> + Send + 'a>> {
        Box::pin(async move {
            let guard = self.builds.lock().unwrap();
            guard
                .iter()
                .find(|b| b.id == asc_build_id)
                .cloned()
                .ok_or_else(|| AscError::Api {
                    status: 404,
                    message: format!("build {asc_build_id} not found"),
                })
        })
    }

    fn upsert_beta_build_localization<'a>(
        &'a self,
        asc_build_id: &'a str,
        locale: &'a str,
        whats_new: &'a str,
        _now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscBetaBuildLocalization, AscError>> + Send + 'a>> {
        Box::pin(async move {
            self.localizations.lock().unwrap().push((
                asc_build_id.into(),
                locale.into(),
                whats_new.into(),
            ));
            Ok(AscBetaBuildLocalization {
                id: "loc-1".into(),
                locale: locale.into(),
                whats_new: whats_new.into(),
            })
        })
    }

    fn verify_internal_beta_group<'a>(
        &'a self,
        beta_group_id: &'a str,
        _expected_asc_app_id: Option<&'a str>,
        _now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscBetaGroupInfo, AscError>> + Send + 'a>> {
        Box::pin(async move {
            let guard = self.groups.lock().unwrap();
            let g = guard
                .get(beta_group_id)
                .cloned()
                .ok_or_else(|| AscError::Api {
                    status: 404,
                    message: "group not found".into(),
                })?;
            if !g.is_internal_group {
                return Err(AscError::ExternalBetaGroupForbidden {
                    group_id: g.id,
                    name: g.name,
                });
            }
            Ok(g)
        })
    }

    fn add_build_to_beta_group<'a>(
        &'a self,
        asc_build_id: &'a str,
        beta_group_id: &'a str,
        expected_asc_app_id: Option<&'a str>,
        now_secs: u64,
    ) -> Pin<Box<dyn Future<Output = Result<AscBetaGroupInfo, AscError>> + Send + 'a>> {
        Box::pin(async move {
            let verified = self
                .verify_internal_beta_group(beta_group_id, expected_asc_app_id, now_secs)
                .await?;
            self.attachments
                .lock()
                .unwrap()
                .push((asc_build_id.into(), beta_group_id.into()));
            Ok(verified)
        })
    }
}

fn valid_entitlements_xml_for(team_id: &str, bundle_id: &str, debug_task_allow: bool) -> String {
    let task_allow_tag = if debug_task_allow { "<true/>" } else { "<false/>" };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>application-identifier</key>
    <string>{team_id}.{bundle_id}</string>
    <key>com.apple.security.application-groups</key>
    <array>
        <string>group.com.example.SpokenShelf</string>
    </array>
    <key>get-task-allow</key>
    {task_allow_tag}
</dict>
</plist>
"#
    )
}

fn valid_mobileprovision_xml_for(
    team_id: &str,
    bundle_id: &str,
    profile_name: &str,
    debug_task_allow: bool,
) -> String {
    let task_allow_tag = if debug_task_allow { "<true/>" } else { "<false/>" };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>AppIDName</key>
    <string>{profile_name}</string>
    <key>CreationDate</key>
    <date>2026-01-01T00:00:00Z</date>
    <key>DeveloperCertificates</key>
    <array>
        <data>MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A</data>
    </array>
    <key>Entitlements</key>
    <dict>
        <key>application-identifier</key>
        <string>{team_id}.{bundle_id}</string>
        <key>com.apple.developer.team-identifier</key>
        <string>{team_id}</string>
        <key>get-task-allow</key>
        {task_allow_tag}
    </dict>
    <key>Name</key>
    <string>{profile_name}</string>
    <key>TeamIdentifier</key>
    <array>
        <string>{team_id}</string>
    </array>
    <key>TimeToLive</key>
    <integer>365</integer>
    <key>UUID</key>
    <string>11111111-2222-3333-4444-555555555555</string>
</dict>
</plist>
"#
    )
}

fn valid_four_target_bundle_signatures() -> Vec<ArchivedBundleSignature> {
    vec![
        ArchivedBundleSignature {
            bundle_rel_path: "SpokenShelf.app".into(),
            target_name: "SpokenShelf".into(),
            bundle_id: "com.example.SpokenShelf".into(),
            entitlements_xml: valid_main_entitlements_xml(),
            mobileprovision_plist_xml: valid_mobileprovision_xml_for(
                "TEAM123456",
                "com.example.SpokenShelf",
                "SpokenShelf AppStore",
                false,
            ),
        },
        ArchivedBundleSignature {
            bundle_rel_path: "SpokenShelf.app/PlugIns/SpokenShelfWidgets.appex".into(),
            target_name: "SpokenShelfWidgets".into(),
            bundle_id: "com.example.SpokenShelf.widgets".into(),
            entitlements_xml: valid_entitlements_xml_for(
                "TEAM123456",
                "com.example.SpokenShelf.widgets",
                false,
            ),
            mobileprovision_plist_xml: valid_mobileprovision_xml_for(
                "TEAM123456",
                "com.example.SpokenShelf.widgets",
                "SpokenShelfWidgets AppStore",
                false,
            ),
        },
        ArchivedBundleSignature {
            bundle_rel_path: "SpokenShelf.app/Watch/SpokenShelfWatch.app".into(),
            target_name: "SpokenShelfWatch".into(),
            bundle_id: "com.example.SpokenShelf.watchkitapp".into(),
            entitlements_xml: valid_entitlements_xml_for(
                "TEAM123456",
                "com.example.SpokenShelf.watchkitapp",
                false,
            ),
            mobileprovision_plist_xml: valid_mobileprovision_xml_for(
                "TEAM123456",
                "com.example.SpokenShelf.watchkitapp",
                "SpokenShelfWatch AppStore",
                false,
            ),
        },
        ArchivedBundleSignature {
            bundle_rel_path: "SpokenShelf.app/Watch/SpokenShelfWatch.app/PlugIns/SpokenShelfWatchWidgets.appex".into(),
            target_name: "SpokenShelfWatchWidgets".into(),
            bundle_id: "com.example.SpokenShelf.watchkitapp.widgets".into(),
            entitlements_xml: valid_entitlements_xml_for(
                "TEAM123456",
                "com.example.SpokenShelf.watchkitapp.widgets",
                false,
            ),
            mobileprovision_plist_xml: valid_mobileprovision_xml_for(
                "TEAM123456",
                "com.example.SpokenShelf.watchkitapp.widgets",
                "SpokenShelfWatchWidgets AppStore",
                false,
            ),
        },
    ]
}

struct FakeCommandRunner {
    entitlements_xml: Mutex<BTreeMap<String, String>>,
    bundle_signatures: Mutex<Vec<ArchivedBundleSignature>>,
    next_upload_outcome: Mutex<ExportUploadOutcome>,
    archive_calls: Mutex<Vec<u64>>,
    upload_calls: Mutex<Vec<u64>>,
    captured_plists: Mutex<Vec<String>>,
}

impl FakeCommandRunner {
    fn new(entitlements_xml: BTreeMap<String, String>, outcome: ExportUploadOutcome) -> Self {
        let mut bundles = valid_four_target_bundle_signatures();
        if let Some(main_xml) = entitlements_xml.get("SpokenShelf") {
            bundles[0].entitlements_xml = main_xml.clone();
        }
        Self {
            entitlements_xml: Mutex::new(entitlements_xml),
            bundle_signatures: Mutex::new(bundles),
            next_upload_outcome: Mutex::new(outcome),
            archive_calls: Mutex::new(Vec::new()),
            upload_calls: Mutex::new(Vec::new()),
            captured_plists: Mutex::new(Vec::new()),
        }
    }

    fn with_bundles(mut self, bundles: Vec<ArchivedBundleSignature>) -> Self {
        self.bundle_signatures = Mutex::new(bundles);
        self
    }
}

impl ReleaseCommandRunner for FakeCommandRunner {
    fn archive_signed_app<'a>(
        &'a self,
        req: &'a ArchiveCommandRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ArchiveCommandResult, String>> + Send + 'a>> {
        Box::pin(async move {
            self.archive_calls.lock().unwrap().push(req.build_number);
            Ok(ArchiveCommandResult {
                xcarchive_path: PathBuf::from("/tmp/SpokenShelf.xcarchive"),
                target_entitlements_xml: self.entitlements_xml.lock().unwrap().clone(),
                bundle_signatures: self.bundle_signatures.lock().unwrap().clone(),
            })
        })
    }

    fn export_and_upload_archive<'a>(
        &'a self,
        req: &'a ExportUploadRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ExportUploadOutcome, String>> + Send + 'a>> {
        Box::pin(async move {
            self.upload_calls.lock().unwrap().push(req.build_number);
            self.captured_plists
                .lock()
                .unwrap()
                .push(req.export_options_plist_xml.clone());
            Ok(self.next_upload_outcome.lock().unwrap().clone())
        })
    }
}

#[test]
fn export_options_plist_and_xcodebuild_args_enforce_decision_a_and_manual_signing() {
    let tf = sample_testflight_config();
    let plist = render_export_options_plist(&tf);

    assert!(plist.contains("<key>method</key>\n    <string>app-store-connect</string>"));
    assert!(plist.contains("<key>destination</key>\n    <string>upload</string>"));
    assert!(plist.contains("<key>signingStyle</key>\n    <string>manual</string>"));
    assert!(plist.contains("<key>manageAppVersionAndBuildNumber</key>\n    <false/>"));
    assert!(
        plist.contains("<key>testFlightInternalTestingOnly</key>\n    <false/>"),
        "Decision A requires testFlightInternalTestingOnly = false for reusable QA binary"
    );
    assert!(plist.contains("<key>com.example.SpokenShelf</key>"));
    assert!(plist.contains("<string>SpokenShelf AppStore</string>"));
    assert!(plist.contains("<key>com.example.SpokenShelf.watchkitapp</key>"));
    assert!(plist.contains("<key>com.example.SpokenShelf.widgets</key>"));
    assert!(plist.contains("<key>com.example.SpokenShelf.watchkitapp.widgets</key>"));
    assert!(!plist.contains("allowProvisioningUpdates"));

    let archive_args =
        build_xcodebuild_archive_args(&tf, "v1.4.0", 42, &PathBuf::from("/tmp/app.xcarchive"));
    assert!(archive_args.contains(&"CODE_SIGN_STYLE=Manual".to_string()));
    assert!(archive_args.contains(&"MARKETING_VERSION=1.4.0".to_string()));
    assert!(archive_args.contains(&"CURRENT_PROJECT_VERSION=42".to_string()));
    assert!(!archive_args.iter().any(|a| a.contains("allowProvisioningUpdates")));

    let export_args = build_xcodebuild_export_args(
        &PathBuf::from("/tmp/app.xcarchive"),
        &PathBuf::from("/tmp/ExportOptions.plist"),
        &PathBuf::from("/tmp/export"),
        &PathBuf::from("/tmp/AuthKey_ABC.p8"),
        "ABC1234DEF",
        "11111111-2222-3333-4444-555555555555",
    );
    assert!(export_args.contains(&"-exportArchive".to_string()));
    assert!(export_args.contains(&"-authenticationKeyPath".to_string()));
    assert!(!export_args.iter().any(|a| a.contains("allowProvisioningUpdates")));
}

#[test]
fn entitlement_verification_enforces_carplay_app_groups_kvs_and_forbids_get_task_allow() {
    let spec = EntitlementCheckSpec {
        target_name: "SpokenShelf".into(),
        expected_application_identifier: "TEAM123456.com.example.SpokenShelf".into(),
        required_app_groups: vec!["group.com.example.SpokenShelf".into()],
        require_icloud_kvs: true,
        require_carplay_audio: true,
        forbid_get_task_allow: true,
    };

    verify_entitlements_plist(&valid_main_entitlements_xml(), &spec)
        .expect("valid distribution entitlements must pass");

    // get-task-allow = true MUST fail closed
    let debug_plist = valid_main_entitlements_xml().replace(
        "<key>get-task-allow</key>\n    <false/>",
        "<key>get-task-allow</key>\n    <true/>",
    );
    assert!(matches!(
        verify_entitlements_plist(&debug_plist, &spec),
        Err(EntitlementVerificationError::ForbiddenGetTaskAllow { .. })
    ));

    // Missing CarPlay Audio entitlement MUST fail closed
    let no_carplay = valid_main_entitlements_xml().replace(
        "<key>com.apple.developer.carplay-audio</key>\n    <true/>",
        "",
    );
    assert!(matches!(
        verify_entitlements_plist(&no_carplay, &spec),
        Err(EntitlementVerificationError::MissingCarPlayAudio { .. })
    ));

    // Wrong application-identifier MUST fail closed
    let wrong_id = valid_main_entitlements_xml().replace(
        "TEAM123456.com.example.SpokenShelf",
        "WRONGTEAM1.com.example.SpokenShelf",
    );
    assert!(matches!(
        verify_entitlements_plist(&wrong_id, &spec),
        Err(EntitlementVerificationError::ApplicationIdentifierMismatch { .. })
    ));
}

#[tokio::test]
async fn durable_build_allocator_immutable_records_and_upload_unknown_reconciliation() {
    let tf = sample_testflight_config();
    let projects = sample_projects_config(tf);
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));

    let asc = Arc::new(FakeAscApi::default().with_internal_group("group-internal-qa", "6500000001"));
    // Seed ASC with existing build #15 (> floor 10), so next allocated build MUST be 16!
    asc.builds.lock().unwrap().push(AscBuildSummary {
        id: "asc-b15".into(),
        build_number: "15".into(),
        processing_state: AscBuildProcessingState::Valid,
        uploaded_date: None,
        expired: false,
        uses_non_exempt_encryption: Some(false),
    });

    let mut ent = BTreeMap::new();
    ent.insert("SpokenShelf".into(), valid_main_entitlements_xml());
    let runner = Arc::new(FakeCommandRunner::new(
        ent,
        ExportUploadOutcome::UploadOutcomeUnknown {
            detail: "connection reset while uploading with token eyJhbGciOiJFUzI1NiIsImtpZCI6IkFCQyJ9.eyJpc3MiOiJ0ZXN0In0.sig1234567890".into(),
        },
    ));

    let executor = Arc::new(LiveReleaseStagingExecutor::new(
        projects,
        Arc::clone(&ledger),
        Arc::new(StaticAscClientProvider::new(Arc::clone(&asc) as Arc<dyn AppStoreConnectApi>)),
        Arc::clone(&runner) as Arc<dyn ReleaseCommandRunner>,
    ));

    let env = ActivityEnvironment::builder()
        .register_activities(TrustedReleaseActivitiesImpl::default().with_executor(executor))
        .build();

    // 1. First attempt: allocates build 16 = max(watermark=0, asc_max=15, floor=10) + 1,
    //    hits UploadOutcomeUnknown, and redacts JWT from summary!
    let out1 = env
        .run(
            TrustedReleaseActivitiesImpl::archive_and_upload_testflight,
            ArchiveAndUploadTestFlightInput {
                run_id: RunId::from_parts(1_765_500_000_000, 1),
                candidate_id: "cand-v1.4.0-g1".into(),
                project_id: "audiobookshelf-ios".into(),
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                version: "1.4.0".into(),
                source_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                resume_build_number: None,
                now_ms: 1_765_500_000_000,
            },
        )
        .await
        .expect("activity must return structured UploadOutcomeUnknown");

    assert_eq!(out1.build_number, 16);
    assert!(out1.upload_outcome_unknown);
    assert!(!out1.succeeded);
    assert!(!out1.summary.contains("eyJhbGciOiJFUzI1Ni"));
    assert!(out1.summary.contains("<REDACTED_JWT>"));

    // Verify immutable release_staging_records was persisted with source_sha and build_number = 16.
    {
        let lg = ledger.lock().unwrap();
        let rec = lg
            .get_release_staging_record("cand-v1.4.0-g1")
            .unwrap()
            .expect("candidate record persisted");
        assert_eq!(rec.source_sha, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(rec.build_number, Some(16));
        assert_eq!(rec.generation, 1);

        let bld = lg
            .get_release_staging_build("audiobookshelf-ios", "6500000001", "1.4.0", 16)
            .unwrap()
            .expect("build row persisted");
        assert_eq!(bld.state, "upload_unknown");
    }

    // 2. Mutating source_sha for an existing candidate_id MUST fail closed!
    let mismatch_err = env
        .run(
            TrustedReleaseActivitiesImpl::archive_and_upload_testflight,
            ArchiveAndUploadTestFlightInput {
                run_id: RunId::from_parts(1_765_500_001_000, 2),
                candidate_id: "cand-v1.4.0-g1".into(),
                project_id: "audiobookshelf-ios".into(),
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                version: "1.4.0".into(),
                source_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                resume_build_number: Some(16),
                now_ms: 1_765_500_001_000,
            },
        )
        .await
        .expect_err("mutating immutable source_sha on existing candidate_id MUST fail closed");
    assert!(mismatch_err.to_string().contains("immutable release_staging_records mismatch"));

    // 3. Now simulate Apple actually having received build 16: retry reconciles WITHOUT allocating build 17
    //    and WITHOUT re-running archive/upload!
    asc.builds.lock().unwrap().push(AscBuildSummary {
        id: "asc-b16".into(),
        build_number: "16".into(),
        processing_state: AscBuildProcessingState::Processing,
        uploaded_date: None,
        expired: false,
        uses_non_exempt_encryption: Some(false),
    });

    let out2 = env
        .run(
            TrustedReleaseActivitiesImpl::archive_and_upload_testflight,
            ArchiveAndUploadTestFlightInput {
                run_id: RunId::from_parts(1_765_500_002_000, 3),
                candidate_id: "cand-v1.4.0-g1".into(),
                project_id: "audiobookshelf-ios".into(),
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                version: "1.4.0".into(),
                source_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                resume_build_number: Some(16),
                now_ms: 1_765_500_002_000,
            },
        )
        .await
        .expect("reconciliation must succeed");

    assert!(out2.succeeded);
    assert!(!out2.upload_outcome_unknown);
    assert_eq!(out2.build_number, 16);
    assert_eq!(out2.asc_build_id.as_deref(), Some("asc-b16"));
    // Archive & upload were only called once (not re-executed on reconciliation).
    assert_eq!(*runner.archive_calls.lock().unwrap(), vec![16]);
    assert_eq!(*runner.upload_calls.lock().unwrap(), vec![16]);

    // 4. Poll processing: Processing -> Valid
    let poll1 = env
        .run(
            TrustedReleaseActivitiesImpl::poll_testflight_processing,
            PollTestFlightProcessingInput {
                candidate_id: "cand-v1.4.0-g1".into(),
                project_id: "audiobookshelf-ios".into(),
                version: "1.4.0".into(),
                build_number: 16,
                asc_build_id: Some("asc-b16".into()),
                now_ms: 1_765_500_030_000,
            },
        )
        .await
        .unwrap();
    assert_eq!(poll1.status, TestFlightProcessingStatus::Processing);

    asc.builds
        .lock()
        .unwrap()
        .iter_mut()
        .find(|b| b.id == "asc-b16")
        .unwrap()
        .processing_state = AscBuildProcessingState::Valid;

    let poll2 = env
        .run(
            TrustedReleaseActivitiesImpl::poll_testflight_processing,
            PollTestFlightProcessingInput {
                candidate_id: "cand-v1.4.0-g1".into(),
                project_id: "audiobookshelf-ios".into(),
                version: "1.4.0".into(),
                build_number: 16,
                asc_build_id: Some("asc-b16".into()),
                now_ms: 1_765_500_090_000,
            },
        )
        .await
        .unwrap();
    assert_eq!(poll2.status, TestFlightProcessingStatus::Valid);

    // 5. Upsert What to Test + attach strictly to verified internal beta group
    let wtt = env
        .run(
            TrustedReleaseActivitiesImpl::upsert_testflight_what_to_test,
            UpsertTestFlightWhatToTestInput {
                candidate_id: "cand-v1.4.0-g1".into(),
                project_id: "audiobookshelf-ios".into(),
                version: "1.4.0".into(),
                build_number: 16,
                asc_build_id: "asc-b16".into(),
                what_to_test_en_us: "Verify CarPlay queue & offline downloads".into(),
                now_ms: 1_765_500_100_000,
            },
        )
        .await
        .expect("What to Test + internal beta group must succeed");
    assert!(wtt.localization_updated);
    assert_eq!(wtt.attached_internal_groups, vec!["group-internal-qa".to_string()]);
    assert_eq!(
        *asc.attachments.lock().unwrap(),
        vec![("asc-b16".to_string(), "group-internal-qa".to_string())]
    );

    // 6. Second candidate allocates build 17 (> watermark 16) and generation = 2
    *runner.next_upload_outcome.lock().unwrap() = ExportUploadOutcome::Uploaded;
    let out3 = env
        .run(
            TrustedReleaseActivitiesImpl::archive_and_upload_testflight,
            ArchiveAndUploadTestFlightInput {
                run_id: RunId::from_parts(1_765_500_200_000, 4),
                candidate_id: "cand-v1.4.0-g2".into(),
                project_id: "audiobookshelf-ios".into(),
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                version: "1.4.0".into(),
                source_sha: "cccccccccccccccccccccccccccccccccccccccc".into(),
                resume_build_number: None,
                now_ms: 1_765_500_200_000,
            },
        )
        .await
        .unwrap();
    assert!(out3.succeeded);
    assert_eq!(out3.build_number, 17);
    let rec2 = ledger
        .lock()
        .unwrap()
        .get_release_staging_record("cand-v1.4.0-g2")
        .unwrap()
        .unwrap();
    assert_eq!(rec2.generation, 2);
}

#[tokio::test]
async fn bad_entitlements_halt_before_upload_and_external_beta_group_fails_closed() {
    let mut tf = sample_testflight_config();
    tf.internal_group_ids = vec!["group-external-beta".into()];
    let projects = sample_projects_config(tf);
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let asc = Arc::new(
        FakeAscApi::default().with_external_group("group-external-beta", "6500000001"),
    );

    // Inject get-task-allow=true into archive entitlements -> MUST fail before upload!
    let mut bad_ent = BTreeMap::new();
    bad_ent.insert(
        "SpokenShelf".into(),
        valid_main_entitlements_xml().replace(
            "<key>get-task-allow</key>\n    <false/>",
            "<key>get-task-allow</key>\n    <true/>",
        ),
    );
    let runner = Arc::new(FakeCommandRunner::new(bad_ent, ExportUploadOutcome::Uploaded));

    let executor = Arc::new(LiveReleaseStagingExecutor::new(
        projects,
        ledger,
        Arc::new(StaticAscClientProvider::new(Arc::clone(&asc) as Arc<dyn AppStoreConnectApi>)),
        Arc::clone(&runner) as Arc<dyn ReleaseCommandRunner>,
    ));

    let env = ActivityEnvironment::builder()
        .register_activities(TrustedReleaseActivitiesImpl::default().with_executor(executor))
        .build();

    let out = env
        .run(
            TrustedReleaseActivitiesImpl::archive_and_upload_testflight,
            ArchiveAndUploadTestFlightInput {
                run_id: RunId::from_parts(1_765_500_300_000, 5),
                candidate_id: "cand-bad-ent".into(),
                project_id: "audiobookshelf-ios".into(),
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                version: "1.4.0".into(),
                source_sha: "dddddddddddddddddddddddddddddddddddddddd".into(),
                resume_build_number: None,
                now_ms: 1_765_500_300_000,
            },
        )
        .await
        .unwrap();
    assert!(!out.succeeded);
    assert_eq!(out.fault_code, Some(FaultCode::ForbiddenPath));
    assert!(out.summary.contains("get-task-allow"));
    assert!(
        runner.upload_calls.lock().unwrap().is_empty(),
        "upload MUST NOT execute when post-archive entitlement verification fails"
    );

    // Attempting to attach build to external beta group MUST fail closed as PolicyStop!
    let err = env
        .run(
            TrustedReleaseActivitiesImpl::upsert_testflight_what_to_test,
            UpsertTestFlightWhatToTestInput {
                candidate_id: "cand-bad-ent".into(),
                project_id: "audiobookshelf-ios".into(),
                version: "1.4.0".into(),
                build_number: 11,
                asc_build_id: "asc-b11".into(),
                what_to_test_en_us: "Notes".into(),
                now_ms: 1_765_500_301_000,
            },
        )
        .await
        .expect_err("external beta group MUST be rejected");
    assert!(err.to_string().contains("external distribution is forbidden"));
    assert!(asc.attachments.lock().unwrap().is_empty());
}

#[test]
fn secret_redactor_strips_pem_blocks_jwts_and_keychain_passwords() {
    let raw = "upload failed: -----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEH\n-----END PRIVATE KEY-----\n\
               bearer eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiIxMjM0In0.abcdef0123456789 \
               pass=super-secret-kc-pass-999";
    let redacted = redact_secrets(raw, &["super-secret-kc-pass-999"]);
    assert!(!redacted.contains("BEGIN PRIVATE KEY"));
    assert!(!redacted.contains("MIGHAgEAMBMG"));
    assert!(!redacted.contains("eyJhbGciOiJFUzI1Ni"));
    assert!(!redacted.contains("super-secret-kc-pass-999"));
    assert!(redacted.contains("<REDACTED_PEM>"));
    assert!(redacted.contains("<REDACTED_JWT>"));
    assert!(redacted.contains("<REDACTED>"));
}

#[tokio::test]
async fn live_release_staging_executor_reloads_projects_toml_dynamically_from_disk() {
    let dir = tempfile::tempdir().unwrap();
    let projects_path = dir.path().join("projects.toml");

    let disabled_toml = r#"
version = 1

[[projects]]
project_id = "audiobookshelf-ios"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "audiobookshelf-ios"
role = "primary"

[projects.testflight]
enabled = false
team_id = "TEAM123456"
asc_app_id = "6500000001"
bundle_id = "com.example.SpokenShelf"
scheme = "SpokenShelf"
internal_group_ids = ["group-internal-qa"]
build_number_floor = 10

[projects.testflight.profiles]
"com.example.SpokenShelf" = "SpokenShelf AppStore"
"#;
    std::fs::write(&projects_path, disabled_toml).unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let asc = Arc::new(
        FakeAscApi::default().with_internal_group("group-internal-qa", "6500000001"),
    );
    let mut ent = BTreeMap::new();
    ent.insert("SpokenShelf".into(), valid_main_entitlements_xml());
    let runner = Arc::new(
        FakeCommandRunner::new(ent, ExportUploadOutcome::Uploaded)
            .with_bundles(vec![valid_four_target_bundle_signatures().remove(0)]),
    );

    let executor = Arc::new(
        LiveReleaseStagingExecutor::new(
            Arc::new(ProjectsConfig {
                version: 1,
                projects: Vec::new(),
            }),
            Arc::clone(&ledger),
            Arc::new(StaticAscClientProvider::new(
                Arc::clone(&asc) as Arc<dyn AppStoreConnectApi>
            )),
            Arc::clone(&runner) as Arc<dyn ReleaseCommandRunner>,
        )
        .with_projects_path(&projects_path),
    );

    let env = ActivityEnvironment::builder()
        .register_activities(TrustedReleaseActivitiesImpl::default().with_executor(executor))
        .build();

    let err = env
        .run(
            TrustedReleaseActivitiesImpl::archive_and_upload_testflight,
            ArchiveAndUploadTestFlightInput {
                run_id: RunId::from_parts(1_765_600_000_000, 1),
                candidate_id: "cand-reload-1".into(),
                project_id: "audiobookshelf-ios".into(),
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                version: "1.5.0".into(),
                source_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                resume_build_number: None,
                now_ms: 1_765_600_000_000,
            },
        )
        .await
        .expect_err("must fail closed while [projects.testflight].enabled = false");
    assert!(
        err.to_string().contains("enabled = false"),
        "unexpected error: {err}"
    );

    // Flip `enabled = true` on disk without rebuilding or restarting the executor.
    let enabled_toml = disabled_toml.replace("enabled = false", "enabled = true");
    std::fs::write(&projects_path, enabled_toml).unwrap();

    let out = env
        .run(
            TrustedReleaseActivitiesImpl::archive_and_upload_testflight,
            ArchiveAndUploadTestFlightInput {
                run_id: RunId::from_parts(1_765_600_010_000, 2),
                candidate_id: "cand-reload-2".into(),
                project_id: "audiobookshelf-ios".into(),
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                version: "1.5.0".into(),
                source_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                resume_build_number: None,
                now_ms: 1_765_600_010_000,
            },
        )
        .await
        .expect("dynamic projects.toml reload must pick up enabled = true");
    assert!(out.succeeded);
    assert_eq!(out.build_number, 11);
}

#[derive(Default)]
struct RecordingReleaseHumanSurface {
    prs: Mutex<Vec<PullRequestInfo>>,
    created_requests: Mutex<Vec<CreatePullRequestRequest>>,
    updated_calls: Mutex<Vec<(u64, Option<String>, String)>>,
}

impl HumanSurface for RecordingReleaseHumanSurface {
    fn list_open_ops_issues<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _label: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<OpsIssueSummary>, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn create_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _title: &'a str,
        _body: &'a str,
        _labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(1) })
    }

    fn create_issue_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _issue_number: u64,
        _body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn find_open_pr_for_branch<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        head_branch: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<PullRequestInfo>, GitHubError>> + Send + 'a>>
    {
        let found = self
            .prs
            .lock()
            .unwrap()
            .iter()
            .find(|p| p.head_ref == head_branch)
            .cloned();
        Box::pin(async move { Ok(found) })
    }

    fn create_draft_pull_request<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        req: &'a CreatePullRequestRequest,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestInfo, GitHubError>> + Send + 'a>> {
        self.created_requests.lock().unwrap().push(req.clone());
        let mut prs = self.prs.lock().unwrap();
        let number = 101 + prs.len() as u64;
        let info = PullRequestInfo {
            number,
            title: req.title.clone(),
            body: req.body.clone(),
            draft: req.draft,
            html_url: Some(format!("https://github.com/{owner}/{repo}/pull/{number}")),
            head_ref: req.head.clone(),
            head_sha: String::new(),
            base_ref: req.base.clone(),
            base_sha: String::new(),
        };
        prs.push(info.clone());
        Box::pin(async move { Ok(info) })
    }

    fn update_pull_request_body<'a>(
        &'a self,
        owner: &'a str,
        repo: &'a str,
        pr_number: u64,
        title: Option<&'a str>,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<PullRequestInfo, GitHubError>> + Send + 'a>> {
        self.updated_calls.lock().unwrap().push((
            pr_number,
            title.map(str::to_string),
            body.to_string(),
        ));
        let mut prs = self.prs.lock().unwrap();
        let pr = prs
            .iter_mut()
            .find(|p| p.number == pr_number)
            .expect("existing PR must be present");
        if let Some(t) = title {
            pr.title = t.to_string();
        }
        pr.body = body.to_string();
        let cloned = pr.clone();
        let _ = (owner, repo);
        Box::pin(async move { Ok(cloned) })
    }
}

fn run_git_ok(cwd: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "tag.forceSignAnnotated=false",
        ])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[tokio::test]
async fn orchestrator_release_staging_executor_stages_signed_metadata_pr_and_rejects_trusted_ops() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let remotes_root = tmp.path().join("remotes");
    let remote_bare = remotes_root.join("mikeacjones").join("audiobookshelf-ios.git");
    std::fs::create_dir_all(&remote_bare).unwrap();
    run_git_ok(&remote_bare, &["init", "--bare", "--initial-branch=main"]);

    let work = tmp.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    run_git_ok(&work, &["init", "--initial-branch=main"]);
    std::fs::write(work.join("README.md"), "SpokenShelf\n").unwrap();
    run_git_ok(&work, &["add", "."]);
    run_git_ok(&work, &["commit", "-m", "initial release"]);
    run_git_ok(&work, &["tag", "v1.2.3"]);

    std::fs::write(work.join("Player.swift"), "// fix chapter skip\n").unwrap();
    run_git_ok(&work, &["add", "."]);
    run_git_ok(&work, &["commit", "-m", "fix: smooth chapter scrubbing in CarPlay"]);

    std::fs::write(work.join("Downloads.swift"), "// offline queue\n").unwrap();
    run_git_ok(&work, &["add", "."]);
    run_git_ok(&work, &["commit", "-m", "feat: resume paused offline downloads automatically"]);
    let sha1 = run_git_ok(&work, &["rev-parse", "HEAD"]);
    run_git_ok(&work, &["remote", "add", "origin", remote_bare.to_str().unwrap()]);
    run_git_ok(&work, &["push", "origin", "main", "--tags"]);

    let keypair = generate_ed25519_signing_key("tsf-test").unwrap();
    let secret_store = Arc::new(InMemorySecretStore::new());
    secret_store
        .set_secret(
            "tsf-ssh-signing-key",
            keypair.private_key_openssh_pem.as_bytes(),
        )
        .unwrap();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let github = Arc::new(RecordingReleaseHumanSurface::default());
    let public_release = Arc::new(LivePublicReleaseExecutor::new(LivePublicReleaseConfig {
        state_dir: state_dir.clone(),
        ledger: Arc::clone(&ledger),
        github: Arc::clone(&github) as Arc<dyn HumanSurface>,
        secret_store: Arc::clone(&secret_store) as Arc<dyn tsf_adapters::keychain::SecretStore>,
        signing_key_account: "tsf-ssh-signing-key".into(),
        committer_name: "Mike Jones".into(),
        committer_email: "mike@example.com".into(),
        gh_bin: None,
        git_remote_base_url: Some(remotes_root.to_str().unwrap().to_string()),
        git_host_override: None,
    }));

    let exec = Arc::new(OrchestratorReleaseStagingExecutor::new(
        OrchestratorReleaseStagingConfig {
            state_dir: state_dir.clone(),
            ledger: Arc::clone(&ledger),
            github: Arc::clone(&github) as Arc<dyn HumanSurface>,
            secret_store: Arc::clone(&secret_store)
                as Arc<dyn tsf_adapters::keychain::SecretStore>,
            signing_key_account: "tsf-ssh-signing-key".into(),
            committer_name: "Mike Jones".into(),
            committer_email: "mike@example.com".into(),
            git_remote_base_url: Some(remotes_root.to_str().unwrap().to_string()),
            public_release,
        },
    ));

    let env = ActivityEnvironment::builder()
        .register_activities(OrchestratorActivitiesImpl::default().with_release_staging_executor(exec))
        .build();

    let out = env
        .run(
            OrchestratorActivitiesImpl::stage_release_metadata,
            StageReleaseMetadataInput {
                run_id: RunId::from_parts(1_765_700_000_000, 1),
                candidate_id: "audiobookshelf-ios-1.2.4-g1".into(),
                project_id: "audiobookshelf-ios".into(),
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                version: "1.2.4".into(),
                source_sha: sha1.clone(),
                base_branch: "main".into(),
                previous_tag: None,
                operator_login: "mikeacjones".into(),
                now_ms: 1_765_700_000_000,
            },
        )
        .await
        .expect("stage_release_metadata should succeed");

    assert!(!out.skipped_empty_diff);
    assert_eq!(out.private_pr_number, Some(101));
    assert_eq!(out.branch_name.as_deref(), Some("tsf/stage-release-v1.2.4"));
    assert!(out.qa_test_plan_md.contains("Manual QA Verification Checklist"));
    assert!(out.qa_test_plan_md.contains("Rollback & Human Authority Reminder"));
    assert!(out.qa_test_plan_md.contains("smooth chapter scrubbing in CarPlay"));
    assert!(out.what_to_test_en_us.chars().count() <= 4_000);

    // Verify Draft PR was opened with draft=true and exact title.
    {
        let created = github.created_requests.lock().unwrap();
        assert_eq!(created.len(), 1);
        assert!(created[0].draft);
        assert_eq!(created[0].title, "[Release Staging] v1.2.4");
        assert_eq!(created[0].head, "tsf/stage-release-v1.2.4");
    }

    // Verify remote branch commit is SSH-signed, updates release_notes.txt, and creates NO v1.2.4 tag.
    let remote_head = run_git_ok(
        &remote_bare,
        &["rev-parse", "refs/heads/tsf/stage-release-v1.2.4"],
    );
    assert_eq!(out.private_pr_head_sha.as_deref(), Some(remote_head.as_str()));
    let raw_commit = run_git_ok(&remote_bare, &["cat-file", "-p", &remote_head]);
    assert!(raw_commit.contains("gpgsig -----BEGIN SSH SIGNATURE-----"));
    let notes_blob = run_git_ok(
        &remote_bare,
        &[
            "show",
            &format!("{remote_head}:{FASTLANE_EN_US_RELEASE_NOTES_PATH}"),
        ],
    );
    assert!(notes_blob.contains("v1.2.4"));
    assert!(notes_blob.contains("resume paused offline downloads"));
    assert!(notes_blob.chars().count() <= 4_000);
    let tags = run_git_ok(&remote_bare, &["tag", "-l"]);
    assert_eq!(tags, "v1.2.3", "stage_release_metadata MUST NEVER create a tag");

    // Verify ledger row persisted.
    let row = ledger
        .lock()
        .unwrap()
        .get_release_staging_record("audiobookshelf-ios-1.2.4-g1")
        .unwrap()
        .expect("ledger row must be persisted");
    assert_eq!(row.private_pr_number, Some(101));
    assert_eq!(row.private_pr_head_sha.as_deref(), Some(remote_head.as_str()));
    assert_eq!(row.state, "staging");

    // Restage (gen 2) on a newer commit updates the same Draft PR via CAS --force-with-lease.
    std::fs::write(work.join("Widget.swift"), "// widget fix\n").unwrap();
    run_git_ok(&work, &["add", "."]);
    run_git_ok(&work, &["commit", "-m", "fix: lock screen widget progress bar"]);
    let sha2 = run_git_ok(&work, &["rev-parse", "HEAD"]);
    run_git_ok(&work, &["push", "origin", "main"]);

    let out2 = env
        .run(
            OrchestratorActivitiesImpl::stage_release_metadata,
            StageReleaseMetadataInput {
                run_id: RunId::from_parts(1_765_700_050_000, 2),
                candidate_id: "audiobookshelf-ios-1.2.4-g2".into(),
                project_id: "audiobookshelf-ios".into(),
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                version: "1.2.4".into(),
                source_sha: sha2,
                base_branch: "main".into(),
                previous_tag: None,
                operator_login: "mikeacjones".into(),
                now_ms: 1_765_700_050_000,
            },
        )
        .await
        .expect("restage gen 2 should update existing Draft PR via CAS force-with-lease");
    assert_eq!(out2.private_pr_number, Some(101));
    assert_eq!(github.created_requests.lock().unwrap().len(), 1);
    assert_eq!(github.updated_calls.lock().unwrap().len(), 1);
    assert!(out2.qa_test_plan_md.contains("lock screen widget progress bar"));

    // Trusted host activities MUST fail closed on OrchestratorReleaseStagingExecutor.
    let err1 = env
        .run(
            OrchestratorActivitiesImpl::archive_and_upload_testflight,
            ArchiveAndUploadTestFlightInput {
                run_id: RunId::from_parts(1_765_700_060_000, 3),
                candidate_id: "audiobookshelf-ios-1.2.4-g2".into(),
                project_id: "audiobookshelf-ios".into(),
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                version: "1.2.4".into(),
                source_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                resume_build_number: None,
                now_ms: 1_765_700_060_000,
            },
        )
        .await
        .expect_err("archive_and_upload_testflight must fail closed on orchestrator executor");
    assert!(err1.to_string().contains("trusted-macos-release"));

    let err2 = env
        .run(
            OrchestratorActivitiesImpl::poll_testflight_processing,
            PollTestFlightProcessingInput {
                candidate_id: "audiobookshelf-ios-1.2.4-g2".into(),
                project_id: "audiobookshelf-ios".into(),
                version: "1.2.4".into(),
                build_number: 11,
                asc_build_id: None,
                now_ms: 1_765_700_061_000,
            },
        )
        .await
        .expect_err("poll_testflight_processing must fail closed on orchestrator executor");
    assert!(err2.to_string().contains("trusted-macos-release"));

    let err3 = env
        .run(
            OrchestratorActivitiesImpl::upsert_testflight_what_to_test,
            UpsertTestFlightWhatToTestInput {
                candidate_id: "audiobookshelf-ios-1.2.4-g2".into(),
                project_id: "audiobookshelf-ios".into(),
                version: "1.2.4".into(),
                build_number: 11,
                asc_build_id: "asc-b11".into(),
                what_to_test_en_us: "Notes".into(),
                now_ms: 1_765_700_062_000,
            },
        )
        .await
        .expect_err("upsert_testflight_what_to_test must fail closed on orchestrator executor");
    assert!(err3.to_string().contains("trusted-macos-release"));
}

#[test]
fn isolated_archive_command_enforces_sudo_sanitized_env_keychain_and_zero_asc_credentials() {
    let mut tf = sample_testflight_config();
    tf.signing_keychain_path = None; // Must default to /Users/tsf-signer/Library/Keychains/tsf-signing.keychain-db

    let spec = build_isolated_archive_command(
        &tf,
        "v2.3.0",
        77,
        &PathBuf::from("/var/tsf/staging/src"),
        &PathBuf::from("/var/tsf/staging/SpokenShelf.xcarchive"),
        &PathBuf::from("/var/tsf/staging/tmp"),
        Some("/Applications/Xcode.app/Contents/Developer"),
    )
    .expect("valid isolated archive command spec");

    assert_eq!(spec.program, PathBuf::from("/usr/bin/sudo"));
    assert_eq!(spec.signing_user, "tsf-signer");
    assert_eq!(
        spec.keychain_path,
        PathBuf::from("/Users/tsf-signer/Library/Keychains/tsf-signing.keychain-db")
    );
    assert_eq!(&spec.args[..5], &["-n", "-u", "tsf-signer", "/usr/bin/env", "-i"]);
    assert!(
        spec.args.iter().any(|a| a == "/usr/bin/xcodebuild"),
        "expected /usr/bin/xcodebuild in isolated argv: {:?}",
        spec.args
    );
    assert!(
        spec.args.iter().any(|a| {
            a == "OTHER_CODE_SIGN_FLAGS=--keychain /Users/tsf-signer/Library/Keychains/tsf-signing.keychain-db"
        }),
        "expected isolated keychain flag in argv: {:?}",
        spec.args
    );
    assert!(
        !spec.args.iter().any(|a| a.contains("authenticationKey") || a.contains(".p8") || a.contains("allowProvisioningUpdates")),
        "archive side must NEVER receive ASC credentials or -allowProvisioningUpdates: {:?}",
        spec.args
    );

    // Minimal sanitized env ONLY — zero operator tokens, SSH sockets, or ASC secrets.
    let expected_keys: std::collections::BTreeSet<&str> =
        ["PATH", "HOME", "TMPDIR", "LANG", "DEVELOPER_DIR"]
            .into_iter()
            .collect();
    let actual_keys: std::collections::BTreeSet<&str> =
        spec.env.keys().map(String::as_str).collect();
    assert_eq!(actual_keys, expected_keys);
    assert_eq!(spec.env.get("HOME").map(String::as_str), Some("/Users/tsf-signer"));
    assert_eq!(spec.env.get("LANG").map(String::as_str), Some("en_US.UTF-8"));
    assert!(!spec.env.contains_key("GH_TOKEN"));
    assert!(!spec.env.contains_key("GITHUB_TOKEN"));
    assert!(!spec.env.contains_key("SSH_AUTH_SOCK"));

    // Operator login.keychain-db MUST be rejected fail-closed.
    tf.signing_keychain_path = Some("/Users/mike/Library/Keychains/login.keychain-db".into());
    let err = build_isolated_archive_command(
        &tf,
        "2.3.0",
        77,
        &PathBuf::from("/tmp/src"),
        &PathBuf::from("/tmp/app.xcarchive"),
        &PathBuf::from("/tmp/tmp"),
        None,
    )
    .expect_err("login.keychain-db MUST be rejected");
    assert!(err.contains("login Keychain"));

    // root signing_user MUST be rejected fail-closed.
    tf.signing_keychain_path = Some("/Users/tsf-signer/Library/Keychains/tsf-signing.keychain-db".into());
    tf.signing_user = "root".into();
    assert!(build_isolated_archive_command(
        &tf,
        "2.3.0",
        77,
        &PathBuf::from("/tmp/src"),
        &PathBuf::from("/tmp/app.xcarchive"),
        &PathBuf::from("/tmp/tmp"),
        None,
    )
    .is_err());

    // XcodeGen manual-signing overlay forces manual Release settings.
    let overlay = render_xcodegen_manual_signing_overlay(&sample_testflight_config());
    assert!(overlay.contains("include:\n  - project.yml"));
    assert!(overlay.contains("CODE_SIGN_STYLE: Manual"));
    assert!(overlay.contains("DEVELOPMENT_TEAM: \"TEAM123456\""));
    assert!(overlay.contains("CODE_SIGN_IDENTITY: \"Apple Distribution\""));
}

#[test]
fn multi_bundle_signing_and_mobileprovision_verification_covers_all_four_targets_and_fails_closed() {
    let tf = sample_testflight_config();
    let main_spec = EntitlementCheckSpec {
        target_name: "SpokenShelf".into(),
        expected_application_identifier: "TEAM123456.com.example.SpokenShelf".into(),
        required_app_groups: vec!["group.com.example.SpokenShelf".into()],
        require_icloud_kvs: true,
        require_carplay_audio: true,
        forbid_get_task_allow: true,
    };

    // 1. All 4 targets (main + iOS widgets + watch + watch widgets) with valid entitlements and
    //    decoded embedded.mobileprovision plists pass cleanly.
    let valid_bundles = valid_four_target_bundle_signatures();
    verify_archive_bundles(&tf, &valid_bundles, Some(std::slice::from_ref(&main_spec)))
        .expect("valid 4-target archive must pass multi-bundle verification");

    // 2. ANY extension (e.g. Watch Widgets) with get-task-allow=true MUST fail closed.
    let mut bad_ext_bundles = valid_bundles.clone();
    bad_ext_bundles[3].entitlements_xml = valid_entitlements_xml_for(
        "TEAM123456",
        "com.example.SpokenShelf.watchkitapp.widgets",
        true,
    );
    assert!(matches!(
        verify_archive_bundles(&tf, &bad_ext_bundles, Some(std::slice::from_ref(&main_spec))),
        Err(EntitlementVerificationError::ForbiddenGetTaskAllow { target })
            if target == "com.example.SpokenShelf.watchkitapp.widgets"
    ));

    // 3. ANY extension with get-task-allow=true inside embedded.mobileprovision MUST fail closed.
    let mut bad_prov_debug = valid_bundles.clone();
    bad_prov_debug[1].mobileprovision_plist_xml = valid_mobileprovision_xml_for(
        "TEAM123456",
        "com.example.SpokenShelf.widgets",
        "SpokenShelfWidgets AppStore",
        true,
    );
    assert!(matches!(
        verify_archive_bundles(&tf, &bad_prov_debug, Some(std::slice::from_ref(&main_spec))),
        Err(EntitlementVerificationError::MobileProvisionForbiddenGetTaskAllow { target })
            if target == "com.example.SpokenShelf.widgets"
    ));

    // 4. Missing ANY configured extension/watch bundle from .xcarchive MUST fail closed.
    let missing_watch_widgets = valid_bundles[..3].to_vec();
    assert!(matches!(
        verify_archive_bundles(&tf, &missing_watch_widgets, Some(std::slice::from_ref(&main_spec))),
        Err(EntitlementVerificationError::MissingConfiguredBundle { bundle_id, .. })
            if bundle_id == "com.example.SpokenShelf.watchkitapp.widgets"
    ));

    // 5. Mismatched provisioning profile Name MUST fail closed.
    let mut wrong_profile_name = valid_bundles.clone();
    wrong_profile_name[2].mobileprovision_plist_xml = valid_mobileprovision_xml_for(
        "TEAM123456",
        "com.example.SpokenShelf.watchkitapp",
        "SpokenShelfWatch Development",
        false,
    );
    assert!(matches!(
        verify_archive_bundles(&tf, &wrong_profile_name, Some(std::slice::from_ref(&main_spec))),
        Err(EntitlementVerificationError::MobileProvisionNameMismatch { .. })
    ));

    // 6. Mismatched TeamIdentifier inside embedded.mobileprovision MUST fail closed.
    let mut wrong_team = valid_bundles.clone();
    wrong_team[2].mobileprovision_plist_xml = valid_mobileprovision_xml_for(
        "WRONGTEAM9",
        "com.example.SpokenShelf.watchkitapp",
        "SpokenShelfWatch AppStore",
        false,
    );
    assert!(matches!(
        verify_archive_bundles(&tf, &wrong_team, Some(std::slice::from_ref(&main_spec))),
        Err(EntitlementVerificationError::MobileProvisionTeamMismatch { .. })
    ));

    // 7. Missing embedded.mobileprovision payload MUST fail closed.
    let mut empty_prov = valid_bundles.clone();
    empty_prov[0].mobileprovision_plist_xml.clear();
    assert!(matches!(
        verify_archive_bundles(&tf, &empty_prov, Some(&[main_spec])),
        Err(EntitlementVerificationError::MissingMobileProvision { .. })
    ));
}

#[test]
fn discover_archive_bundles_enumerates_main_plugins_watch_and_watch_plugins() {
    let tmp = tempfile::tempdir().unwrap();
    let apps = tmp.path().join("SpokenShelf.xcarchive/Products/Applications");
    let main_app = apps.join("SpokenShelf.app");
    let ios_widget = main_app.join("PlugIns/SpokenShelfWidgets.appex");
    let watch_app = main_app.join("Watch/SpokenShelfWatch.app");
    let watch_widget = watch_app.join("PlugIns/SpokenShelfWatchWidgets.appex");
    for dir in [&main_app, &ios_widget, &watch_app, &watch_widget] {
        std::fs::create_dir_all(dir).unwrap();
    }

    let discovered = discover_archive_bundles(&tmp.path().join("SpokenShelf.xcarchive"))
        .expect("should discover all 4 nested Apple bundles");
    let rels: Vec<String> = discovered
        .iter()
        .map(|p| p.strip_prefix(&apps).unwrap().display().to_string())
        .collect();
    assert_eq!(
        rels,
        vec![
            "SpokenShelf.app",
            "SpokenShelf.app/PlugIns/SpokenShelfWidgets.appex",
            "SpokenShelf.app/Watch/SpokenShelfWatch.app",
            "SpokenShelf.app/Watch/SpokenShelfWatch.app/PlugIns/SpokenShelfWatchWidgets.appex",
        ]
    );
}

#[tokio::test]
async fn archive_and_upload_emits_continuous_heartbeats_and_cancels_in_flight_subprocess_cleanly() {
    struct SlowCancellableRunner {
        archive_delay: Duration,
        upload_delay: Duration,
        archive_dropped: Arc<AtomicBool>,
    }

    struct DropFlag(Arc<AtomicBool>);
    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    impl ReleaseCommandRunner for SlowCancellableRunner {
        fn archive_signed_app<'a>(
            &'a self,
            _req: &'a ArchiveCommandRequest,
        ) -> Pin<Box<dyn Future<Output = Result<ArchiveCommandResult, String>> + Send + 'a>> {
            let delay = self.archive_delay;
            let drop_flag = Arc::clone(&self.archive_dropped);
            Box::pin(async move {
                let _guard = DropFlag(drop_flag);
                tokio::time::sleep(delay).await;
                Ok(ArchiveCommandResult {
                    xcarchive_path: PathBuf::from("/tmp/SpokenShelf.xcarchive"),
                    target_entitlements_xml: BTreeMap::new(),
                    bundle_signatures: valid_four_target_bundle_signatures(),
                })
            })
        }

        fn export_and_upload_archive<'a>(
            &'a self,
            _req: &'a ExportUploadRequest,
        ) -> Pin<Box<dyn Future<Output = Result<ExportUploadOutcome, String>> + Send + 'a>> {
            let delay = self.upload_delay;
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                Ok(ExportUploadOutcome::Uploaded)
            })
        }
    }

    // Part A: Continuous heartbeats are emitted during both archive and upload phases.
    let tf = sample_testflight_config();
    let projects = sample_projects_config(tf);
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let asc = Arc::new(
        FakeAscApi::default().with_internal_group("group-internal-qa", "6500000001"),
    );
    let dropped_a = Arc::new(AtomicBool::new(false));
    let runner_a = Arc::new(SlowCancellableRunner {
        archive_delay: Duration::from_millis(75),
        upload_delay: Duration::from_millis(75),
        archive_dropped: Arc::clone(&dropped_a),
    });
    let executor_a = Arc::new(
        LiveReleaseStagingExecutor::new(
            Arc::clone(&projects),
            Arc::clone(&ledger),
            Arc::new(StaticAscClientProvider::new(Arc::clone(&asc) as Arc<dyn AppStoreConnectApi>)),
            runner_a,
        )
        .with_heartbeat_interval(Duration::from_millis(20)),
    );

    let heartbeats = Arc::new(Mutex::new(Vec::<String>::new()));
    let hb_cl = Arc::clone(&heartbeats);
    let env_a = ActivityEnvironment::builder()
        .register_activities(TrustedReleaseActivitiesImpl::default().with_executor(executor_a))
        .on_heartbeat(move |details| {
            if let Some(s) = details.downcast_ref::<String>() {
                hb_cl.lock().unwrap().push(s.clone());
            }
        })
        .build();

    let out = env_a
        .run(
            TrustedReleaseActivitiesImpl::archive_and_upload_testflight,
            ArchiveAndUploadTestFlightInput {
                run_id: RunId::from_parts(1_765_800_000_000, 1),
                candidate_id: "cand-hb-1".into(),
                project_id: "audiobookshelf-ios".into(),
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                version: "2.3.0".into(),
                source_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                resume_build_number: None,
                now_ms: 1_765_800_000_000,
            },
        )
        .await
        .expect("activity with periodic heartbeats must succeed");
    assert!(out.succeeded);
    let beats = heartbeats.lock().unwrap().clone();
    assert!(
        beats.iter().any(|b| b.starts_with("archiving:cand-hb-1:2.3.0:b11:tick")),
        "expected continuous archiving heartbeat ticks, got: {beats:?}"
    );
    assert!(
        beats.iter().any(|b| b.starts_with("uploading:cand-hb-1:2.3.0:b11:tick")),
        "expected continuous uploading heartbeat ticks, got: {beats:?}"
    );

    // Part B: Activity cancellation immediately drops the in-flight archive future and returns Cancelled.
    let dropped_b = Arc::new(AtomicBool::new(false));
    let runner_b = Arc::new(SlowCancellableRunner {
        archive_delay: Duration::from_secs(30),
        upload_delay: Duration::from_secs(30),
        archive_dropped: Arc::clone(&dropped_b),
    });
    let executor_b = Arc::new(
        LiveReleaseStagingExecutor::new(
            projects,
            ledger,
            Arc::new(StaticAscClientProvider::new(asc)),
            runner_b,
        )
        .with_heartbeat_interval(Duration::from_millis(20)),
    );
    let env_b = Arc::new(
        ActivityEnvironment::builder()
            .register_activities(TrustedReleaseActivitiesImpl::default().with_executor(executor_b))
            .build(),
    );
    let env_cancel = Arc::clone(&env_b);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        env_cancel.cancel();
    });

    let cancel_res = tokio::time::timeout(
        Duration::from_secs(2),
        env_b.run(
            TrustedReleaseActivitiesImpl::archive_and_upload_testflight,
            ArchiveAndUploadTestFlightInput {
                run_id: RunId::from_parts(1_765_800_010_000, 2),
                candidate_id: "cand-cancel-1".into(),
                project_id: "audiobookshelf-ios".into(),
                owner: "mikeacjones".into(),
                repo: "audiobookshelf-ios".into(),
                version: "2.3.0".into(),
                source_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                resume_build_number: None,
                now_ms: 1_765_800_010_000,
            },
        ),
    )
    .await
    .expect("cancellation must complete promptly without waiting 30s");

    assert!(
        matches!(
            cancel_res,
            Err(ActivityEnvironmentError::Activity(ActivityError::Cancelled { .. }))
        ),
        "expected ActivityError::Cancelled, got: {cancel_res:?}"
    );
    assert!(
        dropped_b.load(Ordering::SeqCst),
        "cancelling activity MUST immediately drop in-flight archive future (triggering kill_on_drop)"
    );
}
