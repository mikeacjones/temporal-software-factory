use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use temporalio_sdk::testing::ActivityEnvironment;
use tsf_activities::TrustedReleaseActivitiesImpl;
use tsf_activities::release_staging::{
    ArchiveCommandRequest, ArchiveCommandResult, EntitlementCheckSpec,
    EntitlementVerificationError, ExportUploadOutcome, ExportUploadRequest,
    LiveReleaseStagingExecutor, ReleaseCommandRunner, StaticAscClientProvider,
    build_xcodebuild_archive_args, build_xcodebuild_export_args, redact_secrets,
    render_export_options_plist, verify_entitlements_plist,
};
use tsf_adapters::app_store_connect::{
    AppStoreConnectApi, AscAppInfo, AscBetaBuildLocalization, AscBetaGroupInfo,
    AscBuildProcessingState, AscBuildSummary, AscError,
};
use tsf_adapters::ledger::RunsLedger;
use tsf_policy::config::{
    AppleSigningMode, AutonomyMode, ProjectEntry, ProjectRepoEntry, ProjectTestFlightConfig,
    ProjectsConfig, ReleaseStagingTrigger, RepoRole, ScheduledTicketPolicy,
};
use tsf_policy::fault::FaultCode;
use tsf_policy::id::RunId;
use tsf_workflows::activities::{
    ArchiveAndUploadTestFlightInput, PollTestFlightProcessingInput, TestFlightProcessingStatus,
    UpsertTestFlightWhatToTestInput,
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
            }],
            public_sanitization: None,
            testflight: Some(tf),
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

struct FakeCommandRunner {
    entitlements_xml: Mutex<BTreeMap<String, String>>,
    next_upload_outcome: Mutex<ExportUploadOutcome>,
    archive_calls: Mutex<Vec<u64>>,
    upload_calls: Mutex<Vec<u64>>,
    captured_plists: Mutex<Vec<String>>,
}

impl FakeCommandRunner {
    fn new(entitlements_xml: BTreeMap<String, String>, outcome: ExportUploadOutcome) -> Self {
        Self {
            entitlements_xml: Mutex::new(entitlements_xml),
            next_upload_outcome: Mutex::new(outcome),
            archive_calls: Mutex::new(Vec::new()),
            upload_calls: Mutex::new(Vec::new()),
            captured_plists: Mutex::new(Vec::new()),
        }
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
