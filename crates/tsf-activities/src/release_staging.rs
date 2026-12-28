//! Trusted host-side iOS release staging activities (`LiveReleaseStagingExecutor`, Spec §4, ADR-0015).
//!
//! Executes strictly on the isolated host `trusted-macos-release` Task Queue (never inside disposable
//! Tart VMs or Linux Docker Runners, preserving Gate-0 `verify_macos_zero_apple_certs`).
//!
//! # Security & Durability Invariants
//! - Transactional single-writer build-number allocation via `RunsLedger::allocate_release_build_number`
//!   (`next = max(ledger_high_watermark, asc_max_build, floor) + 1`).
//! - Immutable `release_staging_records` binding `(candidate_id, project_id, version, generation, source_sha)`.
//! - Ambiguous upload timeouts (`UploadOutcomeUnknown`) reconcile by `(marketing_version, build_number)`
//!   against App Store Connect without allocating a duplicate build number.
//! - Explicit `ExportOptions.plist` (`method = app-store-connect`, `signingStyle = manual`,
//!   `manageAppVersionAndBuildNumber = false`, `testFlightInternalTestingOnly = false`, explicit
//!   `provisioningProfiles` map, omitting `-allowProvisioningUpdates`).
//! - Post-archive entitlement verification (`codesign -d --entitlements :-`) forbidding `get-task-allow`
//!   and checking `application-identifier`, App Groups, iCloud KVS, and CarPlay Audio before upload.
//! - Zero secret material (`.p8` private keys, ES256 JWTs, or keychain passwords) is ever emitted to
//!   stdout, stderr, tracing logs, Temporal heartbeats, or `ActivityError` strings.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use thiserror::Error;
use tsf_adapters::app_store_connect::{
    AppStoreConnectApi, AppStoreConnectClient, AscBuildProcessingState, AscError,
    asc_keychain_account, load_asc_key_from_store,
};
use tsf_adapters::git_mirror::{BareMirrorStore, GitAuth, MirrorSyncRequest};
use tsf_adapters::github::{CreatePullRequestRequest, HumanSurface};
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::{ReleaseStagingRecordRow, RunsLedger};
use tsf_adapters::signing::{CommitMetadata, SshCommitSigner};
use tsf_adapters::time::{current_unix_ms, current_unix_secs};
use tsf_policy::config::{ProjectEntry, ProjectTestFlightConfig, ProjectsConfig};
use tsf_policy::fault::FaultCode;
use tsf_policy::public_release::SemverReleaseTag;
use tsf_policy::release_staging::{
    ReleaseBuildState, ReleaseStagingState, TRUSTED_MACOS_RELEASE_TASK_QUEUE,
    stage_release_private_branch_name,
};
use tsf_workflows::activities::{
    ArchiveAndUploadTestFlightInput, ArchiveAndUploadTestFlightOutput,
    PollTestFlightProcessingInput, PollTestFlightProcessingOutput, StageReleaseMetadataInput,
    StageReleaseMetadataOutput, StageSpokenShelfDraftPrInput, StageSpokenShelfDraftPrOutput,
    TestFlightProcessingStatus, UpsertTestFlightWhatToTestInput, UpsertTestFlightWhatToTestOutput,
};

use crate::public_release::LivePublicReleaseExecutor;
use crate::{ReleaseStagingExecutor, github_error_to_activity_error};

/// Default locale used for TestFlight `"What to Test"` notes (`betaBuildLocalizations`).
pub const DEFAULT_WHAT_TO_TEST_LOCALE: &str = "en-US";

/// Default heartbeat cadence while trusted host `xcodebuild` archive/export subprocesses execute.
pub const DEFAULT_RELEASE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// Minimal sanitized `PATH` exposed to isolated trusted-signing host subprocesses.
pub const ISOLATED_SIGNING_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin";

#[derive(Debug, Error)]
pub enum EntitlementVerificationError {
    #[error("target '{target}': malformed entitlements plist XML ({detail})")]
    MalformedPlist { target: String, detail: String },

    #[error(
        "target '{target}': forbidden debug entitlement 'get-task-allow' is true in distribution archive"
    )]
    ForbiddenGetTaskAllow { target: String },

    #[error(
        "target '{target}': application-identifier mismatch (expected '{expected}', found '{actual}')"
    )]
    ApplicationIdentifierMismatch {
        target: String,
        expected: String,
        actual: String,
    },

    #[error("target '{target}': missing required App Group entitlement '{group}'")]
    MissingAppGroup { target: String, group: String },

    #[error(
        "target '{target}': missing required iCloud KVS entitlement 'com.apple.developer.ubiquity-kvstore-identifier'"
    )]
    MissingIcloudKvs { target: String },

    #[error(
        "target '{target}': missing required CarPlay Audio entitlement 'com.apple.developer.carplay-audio'"
    )]
    MissingCarPlayAudio { target: String },

    #[error("archive contains no verifiable .app/.appex bundles ({detail})")]
    MissingArchiveBundles { detail: String },

    #[error(
        "configured bundle '{bundle_id}' (expected profile '{expected_profile}') is missing from .xcarchive"
    )]
    MissingConfiguredBundle {
        bundle_id: String,
        expected_profile: String,
    },

    #[error(
        "unexpected signed bundle '{bundle_id}' at '{bundle_rel_path}' is not declared in [projects.testflight].profiles"
    )]
    UnexpectedArchiveBundle {
        bundle_id: String,
        bundle_rel_path: String,
    },

    #[error("target '{target}': missing embedded.mobileprovision payload")]
    MissingMobileProvision { target: String },

    #[error("target '{target}': malformed embedded.mobileprovision plist XML ({detail})")]
    MalformedMobileProvision { target: String, detail: String },

    #[error(
        "target '{target}': embedded.mobileprovision TeamIdentifier mismatch (expected '{expected}', found {actual:?})"
    )]
    MobileProvisionTeamMismatch {
        target: String,
        expected: String,
        actual: Vec<String>,
    },

    #[error(
        "target '{target}': embedded.mobileprovision application-identifier mismatch (expected '{expected}', found '{actual}')"
    )]
    MobileProvisionAppIdMismatch {
        target: String,
        expected: String,
        actual: String,
    },

    #[error(
        "target '{target}': embedded.mobileprovision Name mismatch (expected '{expected}', found '{actual}')"
    )]
    MobileProvisionNameMismatch {
        target: String,
        expected: String,
        actual: String,
    },

    #[error(
        "target '{target}': embedded.mobileprovision enables forbidden debug entitlement 'get-task-allow'"
    )]
    MobileProvisionForbiddenGetTaskAllow { target: String },
}

/// Expected post-archive entitlements for one signed Apple target inside an `.xcarchive`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntitlementCheckSpec {
    pub target_name: String,
    pub expected_application_identifier: String,
    pub required_app_groups: Vec<String>,
    pub require_icloud_kvs: bool,
    pub require_carplay_audio: bool,
    pub forbid_get_task_allow: bool,
}

impl EntitlementCheckSpec {
    /// Construct a default distribution check forbidding `get-task-allow` and requiring exact
    /// `<team_id>.<bundle_id>` `application-identifier`.
    pub fn distribution_target(
        target_name: impl Into<String>,
        team_id: &str,
        bundle_id: &str,
    ) -> Self {
        Self {
            target_name: target_name.into(),
            expected_application_identifier: format!("{team_id}.{bundle_id}"),
            required_app_groups: Vec::new(),
            require_icloud_kvs: false,
            require_carplay_audio: false,
            forbid_get_task_allow: true,
        }
    }
}

/// Generate a deterministic Apple XML `ExportOptions.plist` for trusted host-side distribution
/// export/upload (Spec §4.3, §4.4, ADR-0015).
///
/// Always configures `signingStyle = manual`, `destination = upload`,
/// `manageAppVersionAndBuildNumber = false`, explicit `provisioningProfiles` mapping, and
/// `testFlightInternalTestingOnly = tf.internal_only` (`false` under Decision A so the exact
/// QA'd TestFlight binary can later be selected for App Store submission by the human operator).
pub fn render_export_options_plist(tf: &ProjectTestFlightConfig) -> String {
    let internal_only_tag = if tf.internal_only {
        "<true/>"
    } else {
        "<false/>"
    };

    let mut profiles_xml = String::new();
    for (bundle_or_target, profile_specifier) in &tf.profiles {
        profiles_xml.push_str(&format!(
            "        <key>{}</key>\n        <string>{}</string>\n",
            xml_escape(bundle_or_target),
            xml_escape(profile_specifier),
        ));
    }

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>destination</key>
    <string>upload</string>
    <key>manageAppVersionAndBuildNumber</key>
    <false/>
    <key>method</key>
    <string>{method}</string>
    <key>provisioningProfiles</key>
    <dict>
{profiles}    </dict>
    <key>signingCertificate</key>
    <string>{signing_cert}</string>
    <key>signingStyle</key>
    <string>manual</string>
    <key>stripSwiftSymbols</key>
    <true/>
    <key>teamID</key>
    <string>{team_id}</string>
    <key>testFlightInternalTestingOnly</key>
    {internal_only}
    <key>uploadSymbols</key>
    <true/>
</dict>
</plist>
"#,
        method = xml_escape(&tf.export_method),
        profiles = profiles_xml,
        signing_cert = xml_escape(&tf.signing_identity),
        team_id = xml_escape(&tf.team_id),
        internal_only = internal_only_tag,
    )
}

/// Build deterministic `xcodebuild archive` CLI arguments enforcing manual distribution signing
/// and strictly omitting `-allowProvisioningUpdates`.
pub fn build_xcodebuild_archive_args(
    tf: &ProjectTestFlightConfig,
    marketing_version: &str,
    build_number: u64,
    archive_path: &Path,
) -> Vec<String> {
    let clean_ver = marketing_version.trim().trim_start_matches('v');
    vec![
        "archive".into(),
        "-scheme".into(),
        tf.scheme.clone(),
        "-configuration".into(),
        "Release".into(),
        "-destination".into(),
        "generic/platform=iOS".into(),
        "-archivePath".into(),
        archive_path.display().to_string(),
        "-jobs".into(),
        "4".into(),
        "CODE_SIGN_STYLE=Manual".into(),
        format!("CODE_SIGN_IDENTITY={}", tf.signing_identity),
        format!("DEVELOPMENT_TEAM={}", tf.team_id),
        format!("MARKETING_VERSION={clean_ver}"),
        format!("CURRENT_PROJECT_VERSION={build_number}"),
    ]
}

/// Specification of a privilege-isolated, environment-sanitized `xcodebuild archive` invocation
/// running under the dedicated signing user (`sudo -n -u <signing_user> /usr/bin/env -i ...`)
/// with an isolated signing Keychain and zero operator or App Store Connect credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsolatedArchiveCommandSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub current_dir: PathBuf,
    pub env: BTreeMap<String, String>,
    pub signing_user: String,
    pub keychain_path: PathBuf,
}

impl IsolatedArchiveCommandSpec {
    /// Materialize a `tokio::process::Command` with cleared environment, minimal sanitized env,
    /// and `.kill_on_drop(true)` so activity cancellation immediately terminates the subprocess.
    pub fn to_tokio_command(&self) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(&self.program);
        cmd.env_clear();
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        cmd.current_dir(&self.current_dir)
            .args(&self.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        cmd
    }
}

/// Validate `signing_user` and resolve the isolated signing Keychain path (defaulting to
/// `/Users/<signing_user>/Library/Keychains/tsf-signing.keychain-db`), failing closed if the
/// path points to an operator `login.keychain` / `login.keychain-db`.
pub fn resolve_isolated_signing_identity(
    tf: &ProjectTestFlightConfig,
) -> Result<(String, PathBuf), String> {
    let signing_user = tf.signing_user.trim();
    if signing_user.is_empty()
        || signing_user == "root"
        || signing_user.contains("..")
        || !signing_user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(format!(
            "invalid isolated signing_user '{signing_user}'; expected non-root macOS user name (e.g. 'tsf-signer')"
        ));
    }

    let keychain_path = match tf.signing_keychain_path.as_deref().map(str::trim) {
        Some(path) if !path.is_empty() => PathBuf::from(path),
        _ => PathBuf::from(format!(
            "/Users/{signing_user}/Library/Keychains/tsf-signing.keychain-db"
        )),
    };

    let lower = keychain_path.to_string_lossy().to_ascii_lowercase();
    if lower.ends_with("login.keychain-db") || lower.ends_with("login.keychain") {
        return Err(format!(
            "refusing operator login Keychain '{}'; signing_keychain_path must be an isolated signing Keychain (ADR-0015)",
            keychain_path.display()
        ));
    }
    if keychain_path
        .to_string_lossy()
        .bytes()
        .any(|b| b == b'\n' || b == b'\r' || b == 0)
    {
        return Err("signing_keychain_path contains invalid control characters".into());
    }

    Ok((signing_user.to_string(), keychain_path))
}

fn minimal_sanitized_env(
    home_dir: &Path,
    tmp_dir: &Path,
    developer_dir: Option<&str>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("PATH".into(), ISOLATED_SIGNING_PATH.into());
    env.insert("HOME".into(), home_dir.display().to_string());
    env.insert("TMPDIR".into(), tmp_dir.display().to_string());
    env.insert("LANG".into(), "en_US.UTF-8".into());
    if let Some(dev_dir) = developer_dir.map(str::trim).filter(|s| !s.is_empty()) {
        env.insert("DEVELOPER_DIR".into(), dev_dir.to_string());
    }
    env
}

fn build_isolated_signer_subcommand(
    signing_user: &str,
    tmp_dir: &Path,
    developer_dir: Option<&str>,
    target_program: &str,
    target_args: &[String],
) -> (PathBuf, Vec<String>, BTreeMap<String, String>) {
    let signer_home = PathBuf::from(format!("/Users/{signing_user}"));
    let env = minimal_sanitized_env(&signer_home, tmp_dir, developer_dir);

    let mut args = vec![
        "-n".to_string(),
        "-u".to_string(),
        signing_user.to_string(),
        "/usr/bin/env".to_string(),
        "-i".to_string(),
    ];
    for (k, v) in &env {
        args.push(format!("{k}={v}"));
    }
    args.push(target_program.to_string());
    args.extend(target_args.iter().cloned());

    (PathBuf::from("/usr/bin/sudo"), args, env)
}

fn format_other_code_sign_flags(keychain_path: &Path) -> String {
    let display = keychain_path.display().to_string();
    if display.chars().any(char::is_whitespace) {
        format!(
            "OTHER_CODE_SIGN_FLAGS=--keychain \"{}\"",
            display.replace('"', "\\\"")
        )
    } else {
        format!("OTHER_CODE_SIGN_FLAGS=--keychain {display}")
    }
}

/// Build an isolated trusted-signing `xcodebuild archive` command running under
/// `sudo -n -u <signing_user> /usr/bin/env -i ...` with an isolated keychain flag, minimal
/// sanitized environment, and ZERO operator tokens or App Store Connect `.p8` credentials.
pub fn build_isolated_archive_command(
    tf: &ProjectTestFlightConfig,
    marketing_version: &str,
    build_number: u64,
    checkout_dir: &Path,
    archive_path: &Path,
    tmp_dir: &Path,
    developer_dir: Option<&str>,
) -> Result<IsolatedArchiveCommandSpec, String> {
    let (signing_user, keychain_path) = resolve_isolated_signing_identity(tf)?;
    let mut xb_args =
        build_xcodebuild_archive_args(tf, marketing_version, build_number, archive_path);
    xb_args.push(format_other_code_sign_flags(&keychain_path));

    let (program, args, env) = build_isolated_signer_subcommand(
        &signing_user,
        tmp_dir,
        developer_dir,
        "/usr/bin/xcodebuild",
        &xb_args,
    );

    Ok(IsolatedArchiveCommandSpec {
        program,
        args,
        current_dir: checkout_dir.to_path_buf(),
        env,
        signing_user,
        keychain_path,
    })
}

/// Render a trusted host-owned XcodeGen manual-signing overlay (`tsf-release-signing.yml`) that
/// includes the repository's `project.yml` and forces Release manual distribution signing settings.
pub fn render_xcodegen_manual_signing_overlay(tf: &ProjectTestFlightConfig) -> String {
    format!(
        "include:\n  - project.yml\nsettings:\n  configs:\n    Release:\n      CODE_SIGN_STYLE: Manual\n      DEVELOPMENT_TEAM: \"{}\"\n      CODE_SIGN_IDENTITY: \"{}\"\n",
        tf.team_id.replace('"', "\\\""),
        tf.signing_identity.replace('"', "\\\""),
    )
}

/// Build deterministic `xcodebuild -exportArchive` CLI arguments using ASC API key file path
/// (never passing `-allowProvisioningUpdates` and never passing raw `.p8` key bytes on CLI).
pub fn build_xcodebuild_export_args(
    archive_path: &Path,
    export_options_plist: &Path,
    export_dir: &Path,
    asc_key_path: &Path,
    asc_key_id: &str,
    asc_issuer_id: &str,
) -> Vec<String> {
    vec![
        "-exportArchive".into(),
        "-archivePath".into(),
        archive_path.display().to_string(),
        "-exportOptionsPlist".into(),
        export_options_plist.display().to_string(),
        "-exportPath".into(),
        export_dir.display().to_string(),
        "-authenticationKeyPath".into(),
        asc_key_path.display().to_string(),
        "-authenticationKeyID".into(),
        asc_key_id.to_string(),
        "-authenticationKeyIssuerID".into(),
        asc_issuer_id.to_string(),
    ]
}

/// Verify post-archive XML entitlements output from `codesign -d --entitlements :- <bundle>`
/// against [`EntitlementCheckSpec`] before allowing TestFlight upload (Spec §4.3, ADR-0015).
pub fn verify_entitlements_plist(
    plist_xml: &str,
    spec: &EntitlementCheckSpec,
) -> Result<(), EntitlementVerificationError> {
    let dict = parse_simple_plist_dict(plist_xml).map_err(|detail| {
        EntitlementVerificationError::MalformedPlist {
            target: spec.target_name.clone(),
            detail,
        }
    })?;

    if spec.forbid_get_task_allow
        && matches!(dict.get("get-task-allow"), Some(PlistValue::Bool(true)))
    {
        return Err(EntitlementVerificationError::ForbiddenGetTaskAllow {
            target: spec.target_name.clone(),
        });
    }

    let actual_app_id = dict
        .get("application-identifier")
        .or_else(|| dict.get("com.apple.application-identifier"))
        .and_then(|v| match v {
            PlistValue::String(s) => Some(s.as_str()),
            _ => None,
        })
        .unwrap_or("");
    if actual_app_id != spec.expected_application_identifier {
        return Err(
            EntitlementVerificationError::ApplicationIdentifierMismatch {
                target: spec.target_name.clone(),
                expected: spec.expected_application_identifier.clone(),
                actual: actual_app_id.to_string(),
            },
        );
    }

    let groups: Vec<&str> = match dict.get("com.apple.security.application-groups") {
        Some(PlistValue::StringArray(arr)) => arr.iter().map(String::as_str).collect(),
        _ => Vec::new(),
    };
    for required in &spec.required_app_groups {
        if !groups.contains(&required.as_str()) {
            return Err(EntitlementVerificationError::MissingAppGroup {
                target: spec.target_name.clone(),
                group: required.clone(),
            });
        }
    }

    if spec.require_icloud_kvs {
        let has_kvs = matches!(
            dict.get("com.apple.developer.ubiquity-kvstore-identifier"),
            Some(PlistValue::String(s)) if !s.trim().is_empty()
        );
        if !has_kvs {
            return Err(EntitlementVerificationError::MissingIcloudKvs {
                target: spec.target_name.clone(),
            });
        }
    }

    if spec.require_carplay_audio {
        let has_carplay = matches!(
            dict.get("com.apple.developer.carplay-audio"),
            Some(PlistValue::Bool(true))
        );
        if !has_carplay {
            return Err(EntitlementVerificationError::MissingCarPlayAudio {
                target: spec.target_name.clone(),
            });
        }
    }

    Ok(())
}

/// Verify decoded XML output of `security cms -D -i <bundle>/embedded.mobileprovision` against
/// the configured Apple Team ID, exact `<team_id>.<bundle_id>`, and expected provisioning profile
/// name (forbidding `get-task-allow` inside profile entitlements as well).
pub fn verify_mobileprovision_plist(
    target_label: &str,
    mobileprovision_xml: &str,
    expected_team_id: &str,
    expected_bundle_id: &str,
    expected_profile_name: Option<&str>,
) -> Result<(), EntitlementVerificationError> {
    if mobileprovision_xml.trim().is_empty() {
        return Err(EntitlementVerificationError::MissingMobileProvision {
            target: target_label.to_string(),
        });
    }
    let dict = parse_simple_plist_dict(mobileprovision_xml).map_err(|detail| {
        EntitlementVerificationError::MalformedMobileProvision {
            target: target_label.to_string(),
            detail,
        }
    })?;

    let teams: Vec<String> = match dict.get("TeamIdentifier") {
        Some(PlistValue::StringArray(arr)) => arr.clone(),
        Some(PlistValue::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    };
    if !teams.iter().any(|t| t == expected_team_id) {
        return Err(EntitlementVerificationError::MobileProvisionTeamMismatch {
            target: target_label.to_string(),
            expected: expected_team_id.to_string(),
            actual: teams,
        });
    }

    if let Some(expected_name) = expected_profile_name {
        let actual_name = match dict.get("Name") {
            Some(PlistValue::String(s)) => s.as_str(),
            _ => "",
        };
        if actual_name != expected_name {
            return Err(EntitlementVerificationError::MobileProvisionNameMismatch {
                target: target_label.to_string(),
                expected: expected_name.to_string(),
                actual: actual_name.to_string(),
            });
        }
    }

    let Some(PlistValue::Dict(ent_dict)) = dict.get("Entitlements") else {
        return Err(EntitlementVerificationError::MalformedMobileProvision {
            target: target_label.to_string(),
            detail: "missing nested <key>Entitlements</key><dict>".into(),
        });
    };

    if matches!(ent_dict.get("get-task-allow"), Some(PlistValue::Bool(true))) {
        return Err(
            EntitlementVerificationError::MobileProvisionForbiddenGetTaskAllow {
                target: target_label.to_string(),
            },
        );
    }

    let expected_app_id = format!("{expected_team_id}.{expected_bundle_id}");
    let actual_app_id = ent_dict
        .get("application-identifier")
        .or_else(|| ent_dict.get("com.apple.application-identifier"))
        .and_then(|v| match v {
            PlistValue::String(s) => Some(s.as_str()),
            _ => None,
        })
        .unwrap_or("");
    if actual_app_id != expected_app_id {
        return Err(EntitlementVerificationError::MobileProvisionAppIdMismatch {
            target: target_label.to_string(),
            expected: expected_app_id,
            actual: actual_app_id.to_string(),
        });
    }

    Ok(())
}

/// Recursively discover ALL `.app` and `.appex` bundles inside `<xcarchive>/Products/Applications/`
/// (including main `.app`, `PlugIns/*.appex`, `Watch/*.app`, and `Watch/*.app/PlugIns/*.appex`) in
/// deterministic sorted path order.
pub fn discover_archive_bundles(xcarchive_path: &Path) -> Result<Vec<PathBuf>, String> {
    let apps_dir = xcarchive_path.join("Products").join("Applications");
    if !apps_dir.is_dir() {
        return Err(format!(
            "xcarchive Products/Applications directory not found at '{}'",
            apps_dir.display()
        ));
    }

    fn walk(dir: &Path, found: &mut Vec<PathBuf>) -> Result<(), String> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| format!("failed to read archive directory '{}': {e}", dir.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("failed to iterate archive directory '{}': {e}", dir.display()))?;
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_dir() {
                continue;
            }
            let path = entry.path();
            if matches!(
                path.extension().and_then(|e| e.to_str()),
                Some("app" | "appex")
            ) {
                found.push(path.clone());
            }
            walk(&path, found)?;
        }
        Ok(())
    }

    let mut bundles = Vec::new();
    walk(&apps_dir, &mut bundles)?;
    if bundles.is_empty() {
        return Err(format!(
            "no .app or .appex bundles found inside '{}'",
            apps_dir.display()
        ));
    }
    Ok(bundles)
}

/// Verify ALL discovered `.app` and `.appex` bundles inside an `.xcarchive` against:
/// 1. Post-archive `codesign -d --entitlements :-` XML (forbidding `get-task-allow` on EVERY bundle,
///    enforcing `<team_id>.<CFBundleIdentifier>`, and any explicit `EntitlementCheckSpec`).
/// 2. Decoded `<bundle>/embedded.mobileprovision` XML (`TeamIdentifier`, `Entitlements.application-identifier`,
///    forbidden `get-task-allow`, and profile `Name` matching `tf.profiles`).
/// 3. Completeness: EVERY bundle key declared in `tf.profiles` MUST be present and verified inside
///    the `.xcarchive` (fail closed if any configured extension or Watch bundle is missing).
pub fn verify_archive_bundles(
    tf: &ProjectTestFlightConfig,
    bundles: &[ArchivedBundleSignature],
    custom_specs: Option<&[EntitlementCheckSpec]>,
) -> Result<(), EntitlementVerificationError> {
    if bundles.is_empty() {
        return Err(EntitlementVerificationError::MissingArchiveBundles {
            detail: "no signed .app/.appex bundle signatures captured from .xcarchive".into(),
        });
    }

    let mut verified_profile_keys = BTreeSet::new();
    let mut verified_custom_targets = BTreeSet::new();

    for bundle in bundles {
        let target_label = if bundle.bundle_id.trim().is_empty() {
            bundle.target_name.as_str()
        } else {
            bundle.bundle_id.as_str()
        };

        let expected_app_id = format!("{}.{}", tf.team_id, bundle.bundle_id);
        let matched_custom = custom_specs.and_then(|specs| {
            specs.iter().find(|s| {
                s.target_name == bundle.target_name
                    || s.target_name == bundle.bundle_id
                    || s.expected_application_identifier == expected_app_id
            })
        });

        let mut spec = match matched_custom {
            Some(custom) => {
                verified_custom_targets.insert(custom.target_name.clone());
                custom.clone()
            }
            None => EntitlementCheckSpec::distribution_target(
                target_label,
                &tf.team_id,
                &bundle.bundle_id,
            ),
        };
        // NEVER allow debug `get-task-allow` on any bundle in a distribution archive.
        spec.forbid_get_task_allow = true;

        let expected_profile = if tf.profiles.is_empty() {
            None
        } else if let Some(prof) = tf.profiles.get(&bundle.bundle_id) {
            verified_profile_keys.insert(bundle.bundle_id.clone());
            Some(prof.as_str())
        } else if let Some(prof) = tf.profiles.get(&bundle.target_name) {
            verified_profile_keys.insert(bundle.target_name.clone());
            Some(prof.as_str())
        } else {
            return Err(EntitlementVerificationError::UnexpectedArchiveBundle {
                bundle_id: bundle.bundle_id.clone(),
                bundle_rel_path: bundle.bundle_rel_path.clone(),
            });
        };

        verify_mobileprovision_plist(
            target_label,
            &bundle.mobileprovision_plist_xml,
            &tf.team_id,
            &bundle.bundle_id,
            expected_profile,
        )?;

        // Derive profile-authorized capability requirements (App Groups, iCloud KVS, CarPlay Audio)
        // directly from the verified embedded.mobileprovision so production archives enforce
        // target-specific entitlements without requiring separate CLI registration.
        if let Ok(prov_dict) = parse_simple_plist_dict(&bundle.mobileprovision_plist_xml)
            && let Some(PlistValue::Dict(prov_ent)) = prov_dict.get("Entitlements")
        {
            if let Some(PlistValue::StringArray(groups)) =
                prov_ent.get("com.apple.security.application-groups")
            {
                for group in groups {
                    if !group.contains('*') && !spec.required_app_groups.contains(group) {
                        spec.required_app_groups.push(group.clone());
                    }
                }
            }
            if matches!(
                prov_ent.get("com.apple.developer.ubiquity-kvstore-identifier"),
                Some(PlistValue::String(s)) if !s.trim().is_empty()
            ) {
                spec.require_icloud_kvs = true;
            }
            if matches!(
                prov_ent.get("com.apple.developer.carplay-audio"),
                Some(PlistValue::Bool(true))
            ) {
                spec.require_carplay_audio = true;
            }
        }

        verify_entitlements_plist(&bundle.entitlements_xml, &spec)?;
    }

    for (configured_key, expected_profile) in &tf.profiles {
        if !verified_profile_keys.contains(configured_key) {
            return Err(EntitlementVerificationError::MissingConfiguredBundle {
                bundle_id: configured_key.clone(),
                expected_profile: expected_profile.clone(),
            });
        }
    }

    if let Some(specs) = custom_specs {
        for spec in specs {
            if !verified_custom_targets.contains(&spec.target_name) {
                return Err(EntitlementVerificationError::MissingConfiguredBundle {
                    bundle_id: spec.target_name.clone(),
                    expected_profile: spec.expected_application_identifier.clone(),
                });
            }
        }
    }

    Ok(())
}

/// Redact PEM private key blocks, compact JWT strings, and any explicit secret values from text
/// before emitting logs, Temporal heartbeats, or error summaries.
pub fn redact_secrets(input: &str, explicit_secrets: &[&str]) -> String {
    let mut out = input.to_string();

    for secret in explicit_secrets {
        let trimmed = secret.trim();
        if trimmed.len() >= 4 {
            out = out.replace(trimmed, "<REDACTED>");
        }
    }

    // Strip any PEM private key blocks.
    while let Some(start) = out.find("-----BEGIN ") {
        if let Some(rel_end) = out[start..].find("-----END ") {
            let end_marker = start + rel_end;
            let block_end = out[end_marker..]
                .find("-----")
                .and_then(|first| {
                    let after_first = end_marker + first + 5;
                    out[after_first..]
                        .find("-----")
                        .map(|second| after_first + second + 5)
                })
                .unwrap_or(out.len());
            out.replace_range(start..block_end, "<REDACTED_PEM>");
        } else {
            out.replace_range(start.., "<REDACTED_PEM>");
            break;
        }
    }

    // Redact compact JWTs (`eyJ<b64>.<b64>.<b64>`).
    let mut redacted_tokens = Vec::with_capacity(out.len());
    let bytes = out.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if out[i..].starts_with("eyJ") {
            let mut j = i;
            let mut dots = 0usize;
            while j < bytes.len() {
                let b = bytes[j];
                if b == b'.' {
                    dots += 1;
                    j += 1;
                } else if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                    j += 1;
                } else {
                    break;
                }
            }
            if dots == 2 && j - i >= 20 {
                redacted_tokens.extend_from_slice(b"<REDACTED_JWT>");
                i = j;
                continue;
            }
        }
        redacted_tokens.push(bytes[i]);
        i += 1;
    }

    String::from_utf8_lossy(&redacted_tokens).into_owned()
}

/// Request passed to [`ReleaseCommandRunner::archive_signed_app`].
#[derive(Debug, Clone)]
pub struct ArchiveCommandRequest {
    pub project_id: String,
    pub owner: String,
    pub repo: String,
    pub source_sha: String,
    pub marketing_version: String,
    pub build_number: u64,
    pub testflight: ProjectTestFlightConfig,
    pub export_options_plist_xml: String,
}

/// Post-archive signing & provisioning evidence captured for one `.app` or `.appex` bundle inside
/// `.xcarchive/Products/Applications/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchivedBundleSignature {
    /// Relative path inside `.xcarchive/Products/Applications` (e.g. `SpokenShelf.app`,
    /// `SpokenShelf.app/PlugIns/SpokenShelfWidgets.appex`).
    pub bundle_rel_path: String,
    /// Target/bundle stem (e.g. `SpokenShelf`, `SpokenShelfWidgets`).
    pub target_name: String,
    /// `CFBundleIdentifier` read from `<bundle>/Info.plist`.
    pub bundle_id: String,
    /// Raw XML output of `codesign -d --entitlements :- <bundle>`.
    pub entitlements_xml: String,
    /// Raw XML output of `security cms -D -i <bundle>/embedded.mobileprovision`.
    pub mobileprovision_plist_xml: String,
}

/// Result returned by [`ReleaseCommandRunner::archive_signed_app`].
#[derive(Debug, Clone)]
pub struct ArchiveCommandResult {
    pub xcarchive_path: PathBuf,
    /// Post-archive entitlements XML captured via `codesign -d --entitlements :-` per target name.
    pub target_entitlements_xml: BTreeMap<String, String>,
    /// Complete per-bundle signing & decoded `embedded.mobileprovision` evidence discovered under
    /// `.xcarchive/Products/Applications/`.
    pub bundle_signatures: Vec<ArchivedBundleSignature>,
}

/// Request passed to [`ReleaseCommandRunner::export_and_upload_archive`].
#[derive(Debug, Clone)]
pub struct ExportUploadRequest {
    pub project_id: String,
    pub marketing_version: String,
    pub build_number: u64,
    pub xcarchive_path: PathBuf,
    pub export_options_plist_xml: String,
    pub testflight: ProjectTestFlightConfig,
}

/// Outcome returned by [`ReleaseCommandRunner::export_and_upload_archive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportUploadOutcome {
    Uploaded,
    UploadOutcomeUnknown { detail: String },
    Failed { detail: String },
}

/// Injectable host command execution seam for archive, entitlement extraction, and TestFlight upload.
pub trait ReleaseCommandRunner: Send + Sync {
    fn archive_signed_app<'a>(
        &'a self,
        req: &'a ArchiveCommandRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ArchiveCommandResult, String>> + Send + 'a>>;

    fn export_and_upload_archive<'a>(
        &'a self,
        req: &'a ExportUploadRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ExportUploadOutcome, String>> + Send + 'a>>;
}

/// Injectable factory producing [`AppStoreConnectApi`] clients for a configured project.
pub trait AscClientProvider: Send + Sync {
    fn client_for_project(
        &self,
        project_id: &str,
        tf: &ProjectTestFlightConfig,
    ) -> Result<Arc<dyn AppStoreConnectApi>, AscError>;
}

/// Production [`AscClientProvider`] reading `tsf-asc-key-<project_id>` from [`SecretStore`].
pub struct KeychainAscClientProvider {
    secret_store: Arc<dyn SecretStore>,
    api_base_url: Option<String>,
}

impl KeychainAscClientProvider {
    pub fn new(secret_store: Arc<dyn SecretStore>) -> Self {
        Self {
            secret_store,
            api_base_url: None,
        }
    }

    pub fn with_api_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.api_base_url = Some(base_url.into());
        self
    }
}

impl AscClientProvider for KeychainAscClientProvider {
    fn client_for_project(
        &self,
        project_id: &str,
        tf: &ProjectTestFlightConfig,
    ) -> Result<Arc<dyn AppStoreConnectApi>, AscError> {
        let account = tf
            .asc_key_keychain_account
            .clone()
            .unwrap_or_else(|| asc_keychain_account(project_id));
        let mut client = AppStoreConnectClient::from_secret_store(
            Arc::clone(&self.secret_store),
            account,
            tf.asc_key_id.clone(),
            tf.asc_issuer_id.clone(),
        )?;
        if let Some(base) = &self.api_base_url {
            client = client.with_api_base_url(base.clone());
        }
        Ok(Arc::new(client))
    }
}

/// Hermetic [`AscClientProvider`] returning a pre-built or mock [`AppStoreConnectApi`] client.
pub struct StaticAscClientProvider {
    client: Arc<dyn AppStoreConnectApi>,
}

impl StaticAscClientProvider {
    pub fn new(client: Arc<dyn AppStoreConnectApi>) -> Self {
        Self { client }
    }
}

impl AscClientProvider for StaticAscClientProvider {
    fn client_for_project(
        &self,
        _project_id: &str,
        _tf: &ProjectTestFlightConfig,
    ) -> Result<Arc<dyn AppStoreConnectApi>, AscError> {
        Ok(Arc::clone(&self.client))
    }
}

/// Production host-side command runner executing clean bare-mirror checkout, manual-signed
/// `xcodebuild archive`, post-archive `codesign -d --entitlements :-`, and `xcodebuild -exportArchive`.
pub struct DefaultHostReleaseCommandRunner {
    state_dir: PathBuf,
    secret_store: Arc<dyn SecretStore>,
}

impl DefaultHostReleaseCommandRunner {
    pub fn new(state_dir: impl Into<PathBuf>, secret_store: Arc<dyn SecretStore>) -> Self {
        Self {
            state_dir: state_dir.into(),
            secret_store,
        }
    }
}

impl ReleaseCommandRunner for DefaultHostReleaseCommandRunner {
    fn archive_signed_app<'a>(
        &'a self,
        req: &'a ArchiveCommandRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ArchiveCommandResult, String>> + Send + 'a>> {
        Box::pin(async move { run_host_archive(&self.state_dir, req).await })
    }

    fn export_and_upload_archive<'a>(
        &'a self,
        req: &'a ExportUploadRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ExportUploadOutcome, String>> + Send + 'a>> {
        Box::pin(async move {
            run_host_export_upload(&self.state_dir, self.secret_store.as_ref(), req).await
        })
    }
}

async fn run_tokio_cmd_output(mut cmd: tokio::process::Command, label: &str) -> Result<std::process::Output, String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let child = cmd
        .spawn()
        .map_err(|e| format!("failed to spawn {label}: {e}"))?;
    child
        .wait_with_output()
        .await
        .map_err(|e| format!("failed waiting for {label}: {e}"))
}

async fn run_host_archive(
    state_dir: &Path,
    req: &ArchiveCommandRequest,
) -> Result<ArchiveCommandResult, String> {
    let (signing_user, keychain_path) = resolve_isolated_signing_identity(&req.testflight)?;

    let mirrors = BareMirrorStore::in_state_dir(state_dir);
    let mirror = mirrors
        .repo_mirror_path(&req.owner, &req.repo)
        .map_err(|e| format!("invalid bare mirror path for {}/{}: {e}", req.owner, req.repo))?;
    if !mirror.exists() {
        return Err(format!(
            "bare mirror '{}' not found for trusted archive",
            mirror.display()
        ));
    }

    let staging_root = state_dir
        .join("release-staging")
        .join(&req.project_id)
        .join(format!(
            "{}-b{}",
            req.marketing_version.trim().trim_start_matches('v'),
            req.build_number
        ));
    let checkout_dir = staging_root.join("src");
    let signer_work_root = PathBuf::from("/tmp").join(format!(
        "tsf-signer-release-{}-{}-b{}",
        sanitize_path_component(&req.project_id),
        sanitize_path_component(req.marketing_version.trim().trim_start_matches('v')),
        req.build_number
    ));
    let isolated_tmp_dir = signer_work_root.join("tmp");
    let archive_path = signer_work_root.join(format!("{}.xcarchive", req.testflight.scheme));
    if checkout_dir.exists() {
        fs::remove_dir_all(&checkout_dir)
            .map_err(|e| format!("failed to clear prior checkout dir: {e}"))?;
    }
    fs::create_dir_all(&checkout_dir)
        .map_err(|e| format!("failed to create staging checkout dir: {e}"))?;

    // Extract exact source_sha cleanly from bare mirror (zero working-tree dirt).
    let archive_tar = staging_root.join("source.tar");
    let mut git_cmd = tokio::process::Command::new("/usr/bin/git");
    git_cmd
        .env_clear()
        .env("PATH", ISOLATED_SIGNING_PATH)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args([
            "--git-dir",
            mirror.to_str().unwrap_or_default(),
            "archive",
            "--format=tar",
            "-o",
            archive_tar.to_str().unwrap_or_default(),
            &req.source_sha,
        ]);
    let git_out = run_tokio_cmd_output(git_cmd, "git archive").await?;
    if !git_out.status.success() {
        return Err(format!(
            "git archive failed for {}: {}",
            req.source_sha,
            redact_secrets(&String::from_utf8_lossy(&git_out.stderr), &[])
        ));
    }

    let mut tar_cmd = tokio::process::Command::new("/usr/bin/tar");
    tar_cmd
        .env_clear()
        .env("PATH", ISOLATED_SIGNING_PATH)
        .args([
            "-xf",
            archive_tar.to_str().unwrap_or_default(),
            "-C",
            checkout_dir.to_str().unwrap_or_default(),
        ]);
    let tar_out = run_tokio_cmd_output(tar_cmd, "tar extract").await?;
    let _ = fs::remove_file(&archive_tar);
    if !tar_out.status.success() {
        return Err(format!(
            "tar extract failed: {}",
            redact_secrets(&String::from_utf8_lossy(&tar_out.stderr), &[])
        ));
    }

    let developer_dir = std::env::var("DEVELOPER_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // Provision signer-owned work & tmp directories under `/tmp` via `sudo -n -u <signing_user>`
    // so `tsf-signer` owns its archive output, derived data, and temp directory cleanly.
    let (prep_prog, prep_args, prep_env) = build_isolated_signer_subcommand(
        &signing_user,
        Path::new("/tmp"),
        developer_dir.as_deref(),
        "/bin/sh",
        &[
            "-c".into(),
            "rm -rf \"$1\" && mkdir -p \"$2\" && chmod 0755 \"$1\" \"$2\"".into(),
            "tsf-signer-prep".into(),
            signer_work_root.display().to_string(),
            isolated_tmp_dir.display().to_string(),
        ],
    );
    let mut prep_cmd = tokio::process::Command::new(&prep_prog);
    prep_cmd.env_clear();
    for (k, v) in &prep_env {
        prep_cmd.env(k, v);
    }
    prep_cmd.args(&prep_args);
    let prep_out = run_tokio_cmd_output(prep_cmd, "provision signer-owned work directory").await?;
    if !prep_out.status.success() {
        let stderr = redact_secrets(&String::from_utf8_lossy(&prep_out.stderr), &[]);
        return Err(format!(
            "isolated signing boundary unavailable (`sudo -n -u {signing_user}`, exit {}): {}",
            prep_out.status.code().unwrap_or(-1),
            stderr.trim()
        ));
    }

    // Enforce isolated keychain search list under the dedicated signing user (`sudo -n -u <user>`).
    // Fails closed immediately with a clear diagnostic if passwordless sudo to `signing_user` is
    // unavailable or misconfigured.
    let (kc_prog, kc_args, kc_env) = build_isolated_signer_subcommand(
        &signing_user,
        &isolated_tmp_dir,
        developer_dir.as_deref(),
        "/usr/bin/security",
        &[
            "list-keychains".into(),
            "-d".into(),
            "user".into(),
            "-s".into(),
            keychain_path.display().to_string(),
        ],
    );
    let mut kc_cmd = tokio::process::Command::new(&kc_prog);
    kc_cmd.env_clear();
    for (k, v) in &kc_env {
        kc_cmd.env(k, v);
    }
    kc_cmd.args(&kc_args);
    let kc_out = run_tokio_cmd_output(kc_cmd, "isolated signing keychain search list").await?;
    if !kc_out.status.success() {
        let stderr = redact_secrets(&String::from_utf8_lossy(&kc_out.stderr), &[]);
        return Err(format!(
            "isolated signing boundary unavailable (`sudo -n -u {signing_user}` / keychain '{}', exit {}): {}",
            keychain_path.display(),
            kc_out.status.code().unwrap_or(-1),
            stderr.trim()
        ));
    }

    // If the repository defines a regular (non-symlink) `project.yml`, generate the Xcode project
    // via a trusted manual-signing XcodeGen overlay written with `O_CREAT | O_EXCL | O_NOFOLLOW`
    // (failing closed if the repo pre-populated `tsf-release-signing.yml` or a symlink).
    let project_yml = checkout_dir.join("project.yml");
    let has_regular_project_yml = match fs::symlink_metadata(&project_yml) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err("refusing repository symlink at 'project.yml' during release signing".into());
        }
        Ok(meta) => meta.is_file(),
        Err(_) => false,
    };
    if has_regular_project_yml {
        let overlay_path = checkout_dir.join("tsf-release-signing.yml");
        write_file_exclusive_nofollow(
            &overlay_path,
            render_xcodegen_manual_signing_overlay(&req.testflight).as_bytes(),
        )
        .map_err(|e| format!("failed to write trusted XcodeGen manual-signing overlay: {e}"))?;

        let (xg_prog, xg_args, xg_env) = build_isolated_signer_subcommand(
            &signing_user,
            &isolated_tmp_dir,
            developer_dir.as_deref(),
            "xcodegen",
            &[
                "generate".into(),
                "--spec".into(),
                "tsf-release-signing.yml".into(),
                "--project".into(),
                ".".into(),
            ],
        );
        let mut xg_cmd = tokio::process::Command::new(&xg_prog);
        xg_cmd.env_clear();
        for (k, v) in &xg_env {
            xg_cmd.env(k, v);
        }
        xg_cmd.current_dir(&checkout_dir).args(&xg_args);
        let xg_out = run_tokio_cmd_output(xg_cmd, "isolated xcodegen generate").await?;
        if !xg_out.status.success() {
            return Err(format!(
                "isolated xcodegen generate failed (exit {}): {}",
                xg_out.status.code().unwrap_or(-1),
                redact_secrets(&String::from_utf8_lossy(&xg_out.stderr), &[])
            ));
        }
    }

    // Execute `xcodebuild archive` under `sudo -n -u <signing_user> /usr/bin/env -i ...` with
    // minimal sanitized env, isolated keychain flag, and ZERO operator or ASC `.p8` credentials.
    let archive_spec = build_isolated_archive_command(
        &req.testflight,
        &req.marketing_version,
        req.build_number,
        &checkout_dir,
        &archive_path,
        &isolated_tmp_dir,
        developer_dir.as_deref(),
    )?;
    let xb_out =
        run_tokio_cmd_output(archive_spec.to_tokio_command(), "isolated xcodebuild archive").await?;
    if !xb_out.status.success() {
        return Err(format!(
            "xcodebuild archive exited {}: {}",
            xb_out.status.code().unwrap_or(-1),
            redact_secrets(&String::from_utf8_lossy(&xb_out.stderr), &[])
        ));
    }

    // Enumerate ALL `.app` and `.appex` bundles inside `.xcarchive/Products/Applications/`
    // (main `.app`, `PlugIns/*.appex`, `Watch/*.app`, `Watch/*.app/PlugIns/*.appex`), capturing
    // `CFBundleIdentifier`, `codesign -d --entitlements :-`, and decoded `embedded.mobileprovision`.
    let apps_root = archive_path.join("Products").join("Applications");
    let discovered_bundles = discover_archive_bundles(&archive_path)?;
    let mut target_entitlements_xml = BTreeMap::new();
    let mut bundle_signatures = Vec::with_capacity(discovered_bundles.len());

    for bundle_path in discovered_bundles {
        let rel_path = bundle_path
            .strip_prefix(&apps_root)
            .unwrap_or(&bundle_path)
            .display()
            .to_string();
        let target_name = bundle_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or(&rel_path)
            .to_string();

        let info_plist = bundle_path.join("Info.plist");
        if !info_plist.is_file() {
            return Err(format!(
                "signed archive bundle '{rel_path}' is missing Info.plist"
            ));
        }
        let mut plutil_cmd = tokio::process::Command::new("/usr/bin/plutil");
        plutil_cmd
            .env_clear()
            .env("PATH", ISOLATED_SIGNING_PATH)
            .args([
                "-extract",
                "CFBundleIdentifier",
                "raw",
                "-o",
                "-",
                info_plist.to_str().unwrap_or_default(),
            ]);
        let id_out = run_tokio_cmd_output(plutil_cmd, "plutil CFBundleIdentifier").await?;
        if !id_out.status.success() {
            return Err(format!(
                "failed to extract CFBundleIdentifier from '{rel_path}/Info.plist': {}",
                redact_secrets(&String::from_utf8_lossy(&id_out.stderr), &[])
            ));
        }
        let bundle_id = String::from_utf8_lossy(&id_out.stdout).trim().to_string();
        if bundle_id.is_empty() {
            return Err(format!(
                "signed archive bundle '{rel_path}' has empty CFBundleIdentifier"
            ));
        }

        let mut cs_cmd = tokio::process::Command::new("/usr/bin/codesign");
        cs_cmd
            .env_clear()
            .env("PATH", ISOLATED_SIGNING_PATH)
            .args([
                "-d",
                "--entitlements",
                ":-",
                bundle_path.to_str().unwrap_or_default(),
            ]);
        let cs_out = run_tokio_cmd_output(cs_cmd, "codesign entitlements inspection").await?;
        if !cs_out.status.success() {
            return Err(format!(
                "codesign entitlements inspection failed for '{rel_path}': {}",
                redact_secrets(&String::from_utf8_lossy(&cs_out.stderr), &[])
            ));
        }
        let entitlements_xml = String::from_utf8_lossy(&cs_out.stdout).into_owned();

        let prov_path = bundle_path.join("embedded.mobileprovision");
        if !prov_path.is_file() {
            return Err(format!(
                "signed archive bundle '{rel_path}' ({bundle_id}) is missing embedded.mobileprovision"
            ));
        }
        let mut cms_cmd = tokio::process::Command::new("/usr/bin/security");
        cms_cmd
            .env_clear()
            .env("PATH", ISOLATED_SIGNING_PATH)
            .args([
                "cms",
                "-D",
                "-i",
                prov_path.to_str().unwrap_or_default(),
            ]);
        let cms_out = run_tokio_cmd_output(cms_cmd, "security cms decode mobileprovision").await?;
        if !cms_out.status.success() {
            return Err(format!(
                "failed to decode embedded.mobileprovision for '{rel_path}' ({bundle_id}): {}",
                redact_secrets(&String::from_utf8_lossy(&cms_out.stderr), &[])
            ));
        }
        let mobileprovision_plist_xml = String::from_utf8_lossy(&cms_out.stdout).into_owned();

        target_entitlements_xml.insert(bundle_id.clone(), entitlements_xml.clone());
        target_entitlements_xml.insert(target_name.clone(), entitlements_xml.clone());
        bundle_signatures.push(ArchivedBundleSignature {
            bundle_rel_path: rel_path,
            target_name,
            bundle_id,
            entitlements_xml,
            mobileprovision_plist_xml,
        });
    }

    Ok(ArchiveCommandResult {
        xcarchive_path: archive_path,
        target_entitlements_xml,
        bundle_signatures,
    })
}

async fn run_host_export_upload(
    state_dir: &Path,
    secret_store: &dyn SecretStore,
    req: &ExportUploadRequest,
) -> Result<ExportUploadOutcome, String> {
    let account = req
        .testflight
        .asc_key_keychain_account
        .clone()
        .unwrap_or_else(|| asc_keychain_account(&req.project_id));
    let key = load_asc_key_from_store(
        secret_store,
        &account,
        req.testflight.asc_key_id.as_deref(),
        req.testflight.asc_issuer_id.as_deref(),
    )
    .map_err(|e| format!("failed to load ASC key from Keychain: {e}"))?;

    let work_dir = state_dir
        .join("release-staging")
        .join(&req.project_id)
        .join(format!("export-b{}", req.build_number));
    let export_tmp = work_dir.join("tmp");
    fs::create_dir_all(&export_tmp).map_err(|e| format!("failed to create export dir: {e}"))?;

    let plist_path = work_dir.join("ExportOptions.plist");
    fs::write(&plist_path, &req.export_options_plist_xml)
        .map_err(|e| format!("failed to write ExportOptions.plist: {e}"))?;

    // Write temporary 0600 .p8 file with guaranteed zeroize+unlink on drop (even on cancellation!).
    let key_file = EphemeralSecretFile::write_0600(
        &work_dir.join(format!("AuthKey_{}.p8", key.key_id)),
        key.private_key_pem.as_bytes(),
    )
    .map_err(|e| format!("failed to stage ephemeral ASC key file: {e}"))?;

    let args = build_xcodebuild_export_args(
        &req.xcarchive_path,
        &plist_path,
        &work_dir,
        key_file.path(),
        &key.key_id,
        &key.issuer_id,
    );

    let developer_dir = std::env::var("DEVELOPER_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let home_dir = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| work_dir.clone());
    let sanitized_env = minimal_sanitized_env(&home_dir, &export_tmp, developer_dir.as_deref());

    let mut xb_cmd = tokio::process::Command::new("/usr/bin/xcodebuild");
    xb_cmd.env_clear();
    for (k, v) in &sanitized_env {
        xb_cmd.env(k, v);
    }
    xb_cmd.args(&args);

    let out = run_tokio_cmd_output(xb_cmd, "xcodebuild -exportArchive").await?;

    drop(key_file);

    if out.status.success() {
        return Ok(ExportUploadOutcome::Uploaded);
    }

    let stderr_redacted = redact_secrets(
        &String::from_utf8_lossy(&out.stderr),
        &[key.private_key_pem.as_str()],
    );
    let lower = stderr_redacted.to_ascii_lowercase();
    if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("connection reset")
        || lower.contains("network connection was lost")
        || lower.contains("already been used")
    {
        return Ok(ExportUploadOutcome::UploadOutcomeUnknown {
            detail: format!(
                "xcodebuild -exportArchive returned ambiguous transport error (exit {}): {}",
                out.status.code().unwrap_or(-1),
                truncate_str(&stderr_redacted, 400)
            ),
        });
    }

    Ok(ExportUploadOutcome::Failed {
        detail: format!(
            "xcodebuild -exportArchive failed (exit {}): {}",
            out.status.code().unwrap_or(-1),
            truncate_str(&stderr_redacted, 400)
        ),
    })
}

async fn run_with_heartbeats_and_cancellation<T, F>(
    ctx: &ActivityContext,
    phase: &str,
    candidate_id: &str,
    version: &str,
    build_number: u64,
    heartbeat_interval: Duration,
    fut: F,
) -> Result<T, ActivityError>
where
    F: Future<Output = T>,
{
    tokio::pin!(fut);
    let interval = if heartbeat_interval.is_zero() {
        DEFAULT_RELEASE_HEARTBEAT_INTERVAL
    } else {
        heartbeat_interval
    };
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Initial heartbeat for the phase is already recorded before entering; wait for the next interval.
    ticker.tick().await;
    let mut beat_seq: u64 = 0;

    loop {
        tokio::select! {
            biased;
            _ = ctx.cancelled() => {
                // Dropping `fut` here immediately terminates any in-flight `tokio::process::Child`
                // configured with `.kill_on_drop(true)`.
                return Err(ActivityError::Cancelled { details: None });
            }
            result = &mut fut => {
                return Ok(result);
            }
            _ = ticker.tick() => {
                beat_seq = beat_seq.saturating_add(1);
                let _ = ctx
                    .record_heartbeat(format!(
                        "{phase}:{candidate_id}:{version}:b{build_number}:tick{beat_seq}"
                    ))
                    .await;
            }
        }
    }
}

/// Live host-side implementation of [`ReleaseStagingExecutor`] with injectable ASC API and
/// command runner seams for hermetic testing (Spec §4, ADR-0015).
pub struct LiveReleaseStagingExecutor {
    projects: Arc<ProjectsConfig>,
    projects_path: Option<PathBuf>,
    ledger: Arc<Mutex<RunsLedger>>,
    asc_provider: Arc<dyn AscClientProvider>,
    command_runner: Arc<dyn ReleaseCommandRunner>,
    entitlement_specs: BTreeMap<String, Vec<EntitlementCheckSpec>>,
    heartbeat_interval: Duration,
}

impl LiveReleaseStagingExecutor {
    pub fn new(
        projects: Arc<ProjectsConfig>,
        ledger: Arc<Mutex<RunsLedger>>,
        asc_provider: Arc<dyn AscClientProvider>,
        command_runner: Arc<dyn ReleaseCommandRunner>,
    ) -> Self {
        Self {
            projects,
            projects_path: None,
            ledger,
            asc_provider,
            command_runner,
            entitlement_specs: BTreeMap::new(),
            heartbeat_interval: DEFAULT_RELEASE_HEARTBEAT_INTERVAL,
        }
    }

    /// Configure an on-disk `projects.toml` path to reload dynamically on every activity call so
    /// `[projects.testflight]` updates take effect without restarting `tsf worker`.
    pub fn with_projects_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.projects_path = Some(path.into());
        self
    }

    /// Register explicit post-archive entitlement verification specs for `project_id`.
    pub fn with_entitlement_specs(
        mut self,
        project_id: impl Into<String>,
        specs: Vec<EntitlementCheckSpec>,
    ) -> Self {
        self.entitlement_specs.insert(project_id.into(), specs);
        self
    }

    /// Override the periodic heartbeat interval while archive/upload subprocesses are running
    /// (defaults to [`DEFAULT_RELEASE_HEARTBEAT_INTERVAL`], 15s).
    pub fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval;
        self
    }

    fn lookup_testflight_project(
        &self,
        project_id: &str,
    ) -> Result<(ProjectEntry, ProjectTestFlightConfig), ActivityError> {
        let loaded_from_disk = if let Some(path) = &self.projects_path {
            let raw = fs::read_to_string(path).map_err(|e| {
                non_retryable(format!(
                    "failed to read projects.toml '{}': {e}",
                    path.display()
                ))
            })?;
            let cfg = ProjectsConfig::from_toml_str(&raw).map_err(|e| {
                non_retryable(format!(
                    "invalid projects.toml '{}': {e}",
                    path.display()
                ))
            })?;
            Some(cfg)
        } else {
            None
        };
        let cfg_ref = loaded_from_disk.as_ref().unwrap_or(self.projects.as_ref());

        let project = cfg_ref
            .projects
            .iter()
            .find(|p| p.project_id == project_id)
            .ok_or_else(|| {
                non_retryable(format!(
                    "project '{project_id}' not found in projects.toml"
                ))
            })?;
        if !project.enabled {
            return Err(ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!(
                    "project '{project_id}' is disabled in projects.toml"
                ))
                .type_name(tsf_policy::fault::PROJECT_DISABLED_ERROR_TYPE.to_string())
                .non_retryable(true)
                .build(),
            )));
        }
        let tf = project.testflight.as_ref().ok_or_else(|| {
            non_retryable(format!(
                "project '{project_id}' has no [projects.testflight] configuration"
            ))
        })?;
        if !tf.enabled {
            return Err(non_retryable(format!(
                "project '{project_id}' has [projects.testflight].enabled = false"
            )));
        }
        Ok((project.clone(), tf.clone()))
    }

    fn ensure_immutable_candidate_record(
        &self,
        candidate_id: &str,
        project_id: &str,
        version: &str,
        source_sha: &str,
        now_ms: i64,
    ) -> Result<ReleaseStagingRecordRow, ActivityError> {
        let ledger = self
            .ledger
            .lock()
            .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
        if let Some(existing) = ledger
            .get_release_staging_record(candidate_id)
            .map_err(|e| retryable(format!("ledger read failed: {e}")))?
        {
            if existing.project_id != project_id
                || existing.version != version
                || existing.source_sha != source_sha
            {
                return Err(non_retryable(format!(
                    "immutable release_staging_records mismatch for candidate '{candidate_id}': expected ({}, {}, {}), got ({}, {}, {})",
                    existing.project_id,
                    existing.version,
                    existing.source_sha,
                    project_id,
                    version,
                    source_sha
                )));
            }
            return Ok(existing);
        }

        let next_gen = ledger
            .latest_release_staging_record(project_id, version)
            .map_err(|e| retryable(format!("ledger read failed: {e}")))?
            .map(|r| r.generation.saturating_add(1))
            .unwrap_or(1);

        let record = ReleaseStagingRecordRow {
            candidate_id: candidate_id.to_string(),
            project_id: project_id.to_string(),
            version: version.to_string(),
            generation: next_gen,
            source_sha: source_sha.to_string(),
            private_pr_number: None,
            private_pr_head_sha: None,
            public_pr_number: None,
            public_head_sha: None,
            public_tree_sha: None,
            build_number: None,
            asc_build_id: None,
            state: ReleaseStagingState::Staging.as_str().to_string(),
            updated_at_ms: now_ms,
        };
        ledger
            .insert_release_staging_record(&record)
            .map_err(|e| retryable(format!("failed to persist release_staging_records: {e}")))?;
        Ok(record)
    }
}

impl ReleaseStagingExecutor for LiveReleaseStagingExecutor {
    fn stage_release_metadata<'a>(
        &'a self,
        input: StageReleaseMetadataInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<StageReleaseMetadataOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            Err(non_retryable(format!(
                "stage_release_metadata for candidate '{}' runs on disposable Runner queue, not LiveReleaseStagingExecutor",
                input.candidate_id
            )))
        })
    }

    fn archive_and_upload_testflight<'a>(
        &'a self,
        ctx: ActivityContext,
        input: ArchiveAndUploadTestFlightInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ArchiveAndUploadTestFlightOutput, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let (_project, tf) = self.lookup_testflight_project(&input.project_id)?;
            let now_secs = (input.now_ms.max(0) as u64) / 1_000;
            let clean_version = input.version.trim().trim_start_matches('v').to_string();

            let mut candidate_record = self.ensure_immutable_candidate_record(
                &input.candidate_id,
                &input.project_id,
                &clean_version,
                &input.source_sha,
                input.now_ms,
            )?;

            let asc = self
                .asc_provider
                .client_for_project(&input.project_id, &tf)
                .map_err(|e| asc_error_to_activity_error("construct ASC client", e))?;

            // 1. Check whether we are resuming an existing build number (e.g. after UploadOutcomeUnknown).
            let existing_build = {
                let ledger = self
                    .ledger
                    .lock()
                    .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
                if let Some(resume_bn) = input.resume_build_number {
                    ledger
                        .get_release_staging_build(
                            &input.project_id,
                            &tf.asc_app_id,
                            &clean_version,
                            resume_bn as i64,
                        )
                        .map_err(|e| retryable(format!("ledger read failed: {e}")))?
                } else {
                    ledger
                        .latest_release_staging_build_for_candidate(&input.candidate_id)
                        .map_err(|e| retryable(format!("ledger read failed: {e}")))?
                        .filter(|b| {
                            matches!(
                                b.state.as_str(),
                                "allocated" | "archiving" | "uploading" | "upload_unknown"
                            )
                        })
                }
            };

            let build_number: u64 = if let Some(existing) = existing_build {
                let bn = existing.build_number as u64;
                let bn_str = bn.to_string();
                let found_on_asc = asc
                    .list_builds_for_version(
                        &tf.asc_app_id,
                        &clean_version,
                        Some(&bn_str),
                        now_secs,
                    )
                    .await
                    .map_err(|e| asc_error_to_activity_error("reconcile build on ASC", e))?
                    .into_iter()
                    .find(|b| b.build_number.trim() == bn_str);

                if let Some(asc_build) = found_on_asc {
                    // Apple already received this build — resume straight into processing!
                    let ledger = self
                        .ledger
                        .lock()
                        .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
                    ledger
                        .update_release_staging_build_state(
                            &input.project_id,
                            &tf.asc_app_id,
                            &clean_version,
                            existing.build_number,
                            ReleaseBuildState::Processing.as_str(),
                            Some(&asc_build.id),
                            input.now_ms,
                        )
                        .map_err(|e| retryable(format!("ledger update failed: {e}")))?;
                    candidate_record.build_number = Some(existing.build_number);
                    candidate_record.asc_build_id = Some(asc_build.id.clone());
                    candidate_record.updated_at_ms = input.now_ms;
                    ledger
                        .update_release_staging_record(&candidate_record)
                        .map_err(|e| retryable(format!("ledger record update failed: {e}")))?;

                    return Ok(ArchiveAndUploadTestFlightOutput {
                        candidate_id: input.candidate_id,
                        build_number: bn,
                        asc_build_id: Some(asc_build.id),
                        upload_outcome_unknown: false,
                        succeeded: true,
                        fault_code: None,
                        summary: format!(
                            "Reconciled existing build {clean_version} ({bn}) already received by App Store Connect"
                        ),
                    });
                }
                bn
            } else {
                // Allocate next build number transactionally: max(ledger_watermark, asc_max, floor) + 1.
                let asc_builds = asc
                    .list_builds_for_version(&tf.asc_app_id, &clean_version, None, now_secs)
                    .await
                    .map_err(|e| asc_error_to_activity_error("query ASC build floor", e))?;
                let asc_max = asc_builds
                    .iter()
                    .filter_map(|b| b.build_number.trim().parse::<i64>().ok())
                    .max();

                let ledger = self
                    .ledger
                    .lock()
                    .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
                let allocated = ledger
                    .allocate_release_build_number(
                        &input.project_id,
                        &tf.asc_app_id,
                        &clean_version,
                        &input.source_sha,
                        &input.candidate_id,
                        asc_max,
                        tf.build_number_floor as i64,
                        input.now_ms,
                    )
                    .map_err(|e| retryable(format!("build number allocation failed: {e}")))?;
                candidate_record.build_number = Some(allocated.build_number);
                candidate_record.updated_at_ms = input.now_ms;
                ledger
                    .update_release_staging_record(&candidate_record)
                    .map_err(|e| retryable(format!("ledger record update failed: {e}")))?;
                allocated.build_number as u64
            };

            // 2. Render ExportOptions.plist and transition ledger state to 'archiving'.
            let export_options_plist_xml = render_export_options_plist(&tf);
            {
                let ledger = self
                    .ledger
                    .lock()
                    .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
                ledger
                    .update_release_staging_build_state(
                        &input.project_id,
                        &tf.asc_app_id,
                        &clean_version,
                        build_number as i64,
                        ReleaseBuildState::Archiving.as_str(),
                        None,
                        input.now_ms,
                    )
                    .map_err(|e| retryable(format!("ledger update failed: {e}")))?;
            }

            // Safe heartbeat metadata only (zero secrets).
            let _ = ctx
                .record_heartbeat(format!(
                    "archiving:{}:{clean_version}:b{build_number}",
                    input.candidate_id
                ))
                .await;
            tracing::info!(
                project_id = %input.project_id,
                candidate_id = %input.candidate_id,
                version = %clean_version,
                build_number,
                "starting trusted host archive"
            );

            // 3. Run signed archive with continuous heartbeats and cancellation support.
            let archive_req = ArchiveCommandRequest {
                project_id: input.project_id.clone(),
                owner: input.owner.clone(),
                repo: input.repo.clone(),
                source_sha: input.source_sha.clone(),
                marketing_version: clean_version.clone(),
                build_number,
                testflight: tf.clone(),
                export_options_plist_xml: export_options_plist_xml.clone(),
            };
            let archive_res = match run_with_heartbeats_and_cancellation(
                &ctx,
                "archiving",
                &input.candidate_id,
                &clean_version,
                build_number,
                self.heartbeat_interval,
                self.command_runner.archive_signed_app(&archive_req),
            )
            .await?
            {
                Ok(res) => res,
                Err(err) => {
                    let safe_err = redact_secrets(&err, &[]);
                    let ledger = self
                        .ledger
                        .lock()
                        .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
                    let _ = ledger.update_release_staging_build_state(
                        &input.project_id,
                        &tf.asc_app_id,
                        &clean_version,
                        build_number as i64,
                        ReleaseBuildState::Failed.as_str(),
                        None,
                        input.now_ms,
                    );
                    return Ok(ArchiveAndUploadTestFlightOutput {
                        candidate_id: input.candidate_id,
                        build_number,
                        asc_build_id: None,
                        upload_outcome_unknown: false,
                        succeeded: false,
                        fault_code: Some(FaultCode::CheckFailed),
                        summary: format!("Trusted archive failed: {safe_err}"),
                    });
                }
            };

            // 4. Verify post-archive multi-bundle entitlements AND decoded embedded.mobileprovision
            //    profiles BEFORE upload (fail closed across all .app and .appex bundles).
            let custom_specs = self.entitlement_specs.get(&input.project_id).map(Vec::as_slice);
            if let Err(err) = verify_archive_bundles(&tf, &archive_res.bundle_signatures, custom_specs) {
                let ledger = self
                    .ledger
                    .lock()
                    .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
                let _ = ledger.update_release_staging_build_state(
                    &input.project_id,
                    &tf.asc_app_id,
                    &clean_version,
                    build_number as i64,
                    ReleaseBuildState::Failed.as_str(),
                    None,
                    input.now_ms,
                );
                return Ok(ArchiveAndUploadTestFlightOutput {
                    candidate_id: input.candidate_id,
                    build_number,
                    asc_build_id: None,
                    upload_outcome_unknown: false,
                    succeeded: false,
                    fault_code: Some(FaultCode::ForbiddenPath),
                    summary: format!("Post-archive signing/entitlement verification failed: {err}"),
                });
            }

            // 5. Persist state = 'uploading' BEFORE invoking upload (Spec §4.4).
            {
                let ledger = self
                    .ledger
                    .lock()
                    .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
                ledger
                    .update_release_staging_build_state(
                        &input.project_id,
                        &tf.asc_app_id,
                        &clean_version,
                        build_number as i64,
                        ReleaseBuildState::Uploading.as_str(),
                        None,
                        input.now_ms,
                    )
                    .map_err(|e| retryable(format!("ledger update failed: {e}")))?;
            }
            let _ = ctx
                .record_heartbeat(format!(
                    "uploading:{}:{clean_version}:b{build_number}",
                    input.candidate_id
                ))
                .await;

            let export_req = ExportUploadRequest {
                project_id: input.project_id.clone(),
                marketing_version: clean_version.clone(),
                build_number,
                xcarchive_path: archive_res.xcarchive_path,
                export_options_plist_xml,
                testflight: tf.clone(),
            };
            let upload_outcome = run_with_heartbeats_and_cancellation(
                &ctx,
                "uploading",
                &input.candidate_id,
                &clean_version,
                build_number,
                self.heartbeat_interval,
                self.command_runner.export_and_upload_archive(&export_req),
            )
            .await?
            .map_err(|e| retryable(format!("upload runner error: {}", redact_secrets(&e, &[]))))?;

            match upload_outcome {
                ExportUploadOutcome::Uploaded => {
                    let bn_str = build_number.to_string();
                    let asc_build_id = asc
                        .list_builds_for_version(
                            &tf.asc_app_id,
                            &clean_version,
                            Some(&bn_str),
                            now_secs,
                        )
                        .await
                        .ok()
                        .and_then(|list| {
                            list.into_iter()
                                .find(|b| b.build_number.trim() == bn_str)
                                .map(|b| b.id)
                        });
                    let ledger = self
                        .ledger
                        .lock()
                        .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
                    ledger
                        .update_release_staging_build_state(
                            &input.project_id,
                            &tf.asc_app_id,
                            &clean_version,
                            build_number as i64,
                            ReleaseBuildState::Processing.as_str(),
                            asc_build_id.as_deref(),
                            input.now_ms,
                        )
                        .map_err(|e| retryable(format!("ledger update failed: {e}")))?;
                    candidate_record.build_number = Some(build_number as i64);
                    if let Some(id) = &asc_build_id {
                        candidate_record.asc_build_id = Some(id.clone());
                    }
                    candidate_record.updated_at_ms = input.now_ms;
                    ledger
                        .update_release_staging_record(&candidate_record)
                        .map_err(|e| retryable(format!("ledger record update failed: {e}")))?;

                    Ok(ArchiveAndUploadTestFlightOutput {
                        candidate_id: input.candidate_id,
                        build_number,
                        asc_build_id,
                        upload_outcome_unknown: false,
                        succeeded: true,
                        fault_code: None,
                        summary: format!(
                            "Uploaded TestFlight build {clean_version} ({build_number}); awaiting ASC processing"
                        ),
                    })
                }
                ExportUploadOutcome::UploadOutcomeUnknown { detail } => {
                    let safe_detail = redact_secrets(&detail, &[]);
                    // Immediately check ASC by (version, build_number) in case Apple accepted it.
                    let bn_str = build_number.to_string();
                    let reconciled = asc
                        .list_builds_for_version(
                            &tf.asc_app_id,
                            &clean_version,
                            Some(&bn_str),
                            now_secs,
                        )
                        .await
                        .ok()
                        .and_then(|list| {
                            list.into_iter().find(|b| b.build_number.trim() == bn_str)
                        });

                    let ledger = self
                        .ledger
                        .lock()
                        .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
                    if let Some(asc_build) = reconciled {
                        ledger
                            .update_release_staging_build_state(
                                &input.project_id,
                                &tf.asc_app_id,
                                &clean_version,
                                build_number as i64,
                                ReleaseBuildState::Processing.as_str(),
                                Some(&asc_build.id),
                                input.now_ms,
                            )
                            .map_err(|e| retryable(format!("ledger update failed: {e}")))?;
                        candidate_record.build_number = Some(build_number as i64);
                        candidate_record.asc_build_id = Some(asc_build.id.clone());
                        candidate_record.updated_at_ms = input.now_ms;
                        ledger
                            .update_release_staging_record(&candidate_record)
                            .map_err(|e| retryable(format!("ledger record update failed: {e}")))?;
                        return Ok(ArchiveAndUploadTestFlightOutput {
                            candidate_id: input.candidate_id,
                            build_number,
                            asc_build_id: Some(asc_build.id),
                            upload_outcome_unknown: false,
                            succeeded: true,
                            fault_code: None,
                            summary: format!(
                                "Recovered build {clean_version} ({build_number}) on App Store Connect after ambiguous upload"
                            ),
                        });
                    }

                    ledger
                        .update_release_staging_build_state(
                            &input.project_id,
                            &tf.asc_app_id,
                            &clean_version,
                            build_number as i64,
                            ReleaseBuildState::UploadUnknown.as_str(),
                            None,
                            input.now_ms,
                        )
                        .map_err(|e| retryable(format!("ledger update failed: {e}")))?;

                    Ok(ArchiveAndUploadTestFlightOutput {
                        candidate_id: input.candidate_id,
                        build_number,
                        asc_build_id: None,
                        upload_outcome_unknown: true,
                        succeeded: false,
                        fault_code: Some(FaultCode::NetworkBlip),
                        summary: format!(
                            "UploadOutcomeUnknown for build {clean_version} ({build_number}): {safe_detail}"
                        ),
                    })
                }
                ExportUploadOutcome::Failed { detail } => {
                    let safe_detail = redact_secrets(&detail, &[]);
                    let ledger = self
                        .ledger
                        .lock()
                        .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
                    let _ = ledger.update_release_staging_build_state(
                        &input.project_id,
                        &tf.asc_app_id,
                        &clean_version,
                        build_number as i64,
                        ReleaseBuildState::Failed.as_str(),
                        None,
                        input.now_ms,
                    );
                    Ok(ArchiveAndUploadTestFlightOutput {
                        candidate_id: input.candidate_id,
                        build_number,
                        asc_build_id: None,
                        upload_outcome_unknown: false,
                        succeeded: false,
                        fault_code: Some(FaultCode::CheckFailed),
                        summary: format!(
                            "TestFlight export/upload failed for {clean_version} ({build_number}): {safe_detail}"
                        ),
                    })
                }
            }
        })
    }

    fn poll_testflight_processing<'a>(
        &'a self,
        input: PollTestFlightProcessingInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PollTestFlightProcessingOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let (_project, tf) = self.lookup_testflight_project(&input.project_id)?;
            let now_secs = (input.now_ms.max(0) as u64) / 1_000;
            let clean_version = input.version.trim().trim_start_matches('v').to_string();

            let asc = self
                .asc_provider
                .client_for_project(&input.project_id, &tf)
                .map_err(|e| asc_error_to_activity_error("construct ASC client", e))?;

            let build_opt = if let Some(build_id) = input.asc_build_id.as_deref() {
                Some(
                    asc.get_build_processing_state(build_id, now_secs)
                        .await
                        .map_err(|e| asc_error_to_activity_error("poll build state", e))?,
                )
            } else {
                let bn_str = input.build_number.to_string();
                asc.list_builds_for_version(
                    &tf.asc_app_id,
                    &clean_version,
                    Some(&bn_str),
                    now_secs,
                )
                .await
                .map_err(|e| asc_error_to_activity_error("list builds for poll", e))?
                .into_iter()
                .find(|b| b.build_number.trim() == bn_str)
            };

            let Some(build) = build_opt else {
                return Ok(PollTestFlightProcessingOutput {
                    status: TestFlightProcessingStatus::NotFound,
                    asc_build_id: None,
                    detail: format!(
                        "build {clean_version} ({}) not yet visible on App Store Connect",
                        input.build_number
                    ),
                });
            };

            let (status, ledger_state, detail) = match build.processing_state {
                AscBuildProcessingState::Processing => (
                    TestFlightProcessingStatus::Processing,
                    ReleaseBuildState::Processing,
                    format!(
                        "build {} ({clean_version} b{}) is PROCESSING on App Store Connect",
                        build.id, input.build_number
                    ),
                ),
                AscBuildProcessingState::Valid => (
                    TestFlightProcessingStatus::Valid,
                    ReleaseBuildState::Valid,
                    format!(
                        "build {} ({clean_version} b{}) is VALID on App Store Connect",
                        build.id, input.build_number
                    ),
                ),
                AscBuildProcessingState::Failed => (
                    TestFlightProcessingStatus::Failed,
                    ReleaseBuildState::Failed,
                    format!(
                        "build {} ({clean_version} b{}) FAILED processing on App Store Connect",
                        build.id, input.build_number
                    ),
                ),
                AscBuildProcessingState::Invalid => (
                    TestFlightProcessingStatus::Invalid,
                    ReleaseBuildState::Invalid,
                    format!(
                        "build {} ({clean_version} b{}) marked INVALID by App Store Connect",
                        build.id, input.build_number
                    ),
                ),
                AscBuildProcessingState::ExportComplianceMissing => (
                    TestFlightProcessingStatus::Invalid,
                    ReleaseBuildState::Invalid,
                    format!(
                        "build {} ({clean_version} b{}) is missing export compliance (ITSAppUsesNonExemptEncryption)",
                        build.id, input.build_number
                    ),
                ),
            };

            {
                let ledger = self
                    .ledger
                    .lock()
                    .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
                let _ = ledger.update_release_staging_build_state(
                    &input.project_id,
                    &tf.asc_app_id,
                    &clean_version,
                    input.build_number as i64,
                    ledger_state.as_str(),
                    Some(&build.id),
                    input.now_ms,
                );
                if let Ok(Some(mut rec)) = ledger.get_release_staging_record(&input.candidate_id) {
                    rec.asc_build_id = Some(build.id.clone());
                    rec.build_number = Some(input.build_number as i64);
                    rec.updated_at_ms = input.now_ms;
                    let _ = ledger.update_release_staging_record(&rec);
                }
            }

            Ok(PollTestFlightProcessingOutput {
                status,
                asc_build_id: Some(build.id),
                detail,
            })
        })
    }

    fn upsert_testflight_what_to_test<'a>(
        &'a self,
        input: UpsertTestFlightWhatToTestInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UpsertTestFlightWhatToTestOutput, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let (_project, tf) = self.lookup_testflight_project(&input.project_id)?;
            let now_secs = (input.now_ms.max(0) as u64) / 1_000;

            let asc = self
                .asc_provider
                .client_for_project(&input.project_id, &tf)
                .map_err(|e| asc_error_to_activity_error("construct ASC client", e))?;

            let safe_notes = redact_secrets(&input.what_to_test_en_us, &[]);
            asc.upsert_beta_build_localization(
                &input.asc_build_id,
                DEFAULT_WHAT_TO_TEST_LOCALE,
                &safe_notes,
                now_secs,
            )
            .await
            .map_err(|e| asc_error_to_activity_error("upsert What to Test localization", e))?;

            let mut attached_internal_groups = Vec::with_capacity(tf.internal_group_ids.len());
            for group_id in &tf.internal_group_ids {
                let verified = asc
                    .add_build_to_beta_group(
                        &input.asc_build_id,
                        group_id,
                        Some(&tf.asc_app_id),
                        now_secs,
                    )
                    .await
                    .map_err(|e| {
                        asc_error_to_activity_error("attach build to internal beta group", e)
                    })?;
                attached_internal_groups.push(verified.id);
            }

            Ok(UpsertTestFlightWhatToTestOutput {
                asc_build_id: input.asc_build_id.clone(),
                localization_updated: true,
                summary: format!(
                    "Updated {DEFAULT_WHAT_TO_TEST_LOCALE} What to Test and attached build {} to {} internal beta group(s)",
                    input.asc_build_id,
                    attached_internal_groups.len()
                ),
                attached_internal_groups,
            })
        })
    }

    fn stage_spokenshelf_draft_pr<'a>(
        &'a self,
        input: StageSpokenShelfDraftPrInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<StageSpokenShelfDraftPrOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            Err(non_retryable(format!(
                "stage_spokenshelf_draft_pr for candidate '{}' runs on orchestrator/public_release executor, not LiveReleaseStagingExecutor",
                input.candidate_id
            )))
        })
    }
}

/// Fastlane en-US release notes path updated during `stage_release_metadata`.
pub const FASTLANE_EN_US_RELEASE_NOTES_PATH: &str = "fastlane/metadata/en-US/release_notes.txt";

/// Maximum character count enforced for Fastlane en-US `release_notes.txt` and TestFlight `"What to Test"`.
pub const MAX_RELEASE_NOTES_CHARS: usize = 4_000;

/// Maximum number of commits summarized in staged release notes and Manual QA Test Plans.
const MAX_STAGE_RELEASE_COMMITS: usize = 40;

/// Configuration for [`OrchestratorReleaseStagingExecutor`] (`ORCHESTRATOR_TASK_QUEUE`).
#[derive(Clone)]
pub struct OrchestratorReleaseStagingConfig {
    pub state_dir: PathBuf,
    pub ledger: Arc<Mutex<RunsLedger>>,
    pub github: Arc<dyn HumanSurface>,
    pub secret_store: Arc<dyn SecretStore>,
    pub signing_key_account: String,
    pub committer_name: String,
    pub committer_email: String,
    pub git_remote_base_url: Option<String>,
    pub public_release: Arc<LivePublicReleaseExecutor>,
}

/// Orchestrator-queue implementation of [`ReleaseStagingExecutor`] handling pre-tag private
/// metadata Draft PR staging (`stage_release_metadata`) and delegating paired sanitized
/// `SpokenShelf` Draft PR staging (`stage_spokenshelf_draft_pr`) to [`LivePublicReleaseExecutor`].
///
/// Apple signing, archive, upload, processing poll, and `"What to Test"` activities fail closed
/// here because they execute strictly on `trusted-macos-release` (`TRUSTED_MACOS_RELEASE_TASK_QUEUE`).
pub struct OrchestratorReleaseStagingExecutor {
    cfg: OrchestratorReleaseStagingConfig,
}

impl OrchestratorReleaseStagingExecutor {
    pub fn new(cfg: OrchestratorReleaseStagingConfig) -> Self {
        Self { cfg }
    }

    fn resolve_remote_url(&self, owner: &str, repo: &str) -> (String, bool) {
        match &self.cfg.git_remote_base_url {
            Some(base) => {
                let trimmed = base.trim_end_matches('/');
                let url = if trimmed.ends_with(".git") {
                    trimmed.to_string()
                } else {
                    format!("{trimmed}/{owner}/{repo}.git")
                };
                let is_local = url.starts_with('/')
                    || url.starts_with("./")
                    || url.starts_with("../")
                    || url.starts_with("file://");
                (url, is_local)
            }
            None => (format!("https://github.com/{owner}/{repo}.git"), false),
        }
    }

    fn load_signer(&self) -> Result<SshCommitSigner, ActivityError> {
        let pem_bytes = self
            .cfg
            .secret_store
            .read_secret(&self.cfg.signing_key_account)
            .map_err(|e| {
                ActivityError::Application(Box::new(
                    ApplicationFailure::builder(format!(
                        "failed to read SSH signing key '{}' from keychain: {e}",
                        self.cfg.signing_key_account
                    ))
                    .type_name(FaultCode::AuthFailed.as_str().to_string())
                    .non_retryable(true)
                    .build(),
                ))
            })?;
        let pem_str = std::str::from_utf8(pem_bytes.as_slice()).map_err(|e| {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!("SSH signing key is not valid UTF-8: {e}"))
                    .type_name(FaultCode::AuthFailed.as_str().to_string())
                    .non_retryable(true)
                    .build(),
            ))
        })?;
        SshCommitSigner::from_openssh_pem(pem_str).map_err(|e| {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(format!("invalid Ed25519 SSH signing key: {e}"))
                    .type_name(FaultCode::AuthFailed.as_str().to_string())
                    .non_retryable(true)
                    .build(),
            ))
        })
    }

    fn persist_private_pr_record(
        &self,
        input: &StageReleaseMetadataInput,
        clean_version: &str,
        private_pr_number: Option<u64>,
        private_pr_head_sha: Option<String>,
    ) -> Result<(), ActivityError> {
        let ledger = self
            .cfg
            .ledger
            .lock()
            .map_err(|_| non_retryable("runs-ledger mutex poisoned"))?;
        if let Some(mut existing) = ledger
            .get_release_staging_record(&input.candidate_id)
            .map_err(|e| retryable(format!("ledger read failed: {e}")))?
        {
            if let Some(num) = private_pr_number {
                existing.private_pr_number = Some(num as i64);
            }
            if let Some(sha) = private_pr_head_sha {
                existing.private_pr_head_sha = Some(sha);
            }
            existing.state = ReleaseStagingState::Staging.as_str().to_string();
            existing.updated_at_ms = input.now_ms;
            ledger
                .update_release_staging_record(&existing)
                .map_err(|e| retryable(format!("ledger update failed: {e}")))?;
            return Ok(());
        }

        let generation = parse_generation_from_candidate_id(&input.candidate_id).unwrap_or_else(
            || {
                ledger
                    .latest_release_staging_record(&input.project_id, clean_version)
                    .ok()
                    .flatten()
                    .map(|r| r.generation.saturating_add(1))
                    .unwrap_or(1)
            },
        );
        let row = ReleaseStagingRecordRow {
            candidate_id: input.candidate_id.clone(),
            project_id: input.project_id.clone(),
            version: clean_version.to_string(),
            generation,
            source_sha: input.source_sha.clone(),
            private_pr_number: private_pr_number.map(|n| n as i64),
            private_pr_head_sha,
            public_pr_number: None,
            public_head_sha: None,
            public_tree_sha: None,
            build_number: None,
            asc_build_id: None,
            state: ReleaseStagingState::Staging.as_str().to_string(),
            updated_at_ms: input.now_ms,
        };
        ledger
            .insert_release_staging_record(&row)
            .map_err(|e| retryable(format!("failed to insert release_staging_records: {e}")))?;
        Ok(())
    }
}

impl ReleaseStagingExecutor for OrchestratorReleaseStagingExecutor {
    fn stage_release_metadata<'a>(
        &'a self,
        input: StageReleaseMetadataInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<StageReleaseMetadataOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let raw_tag = if input.version.trim().starts_with('v') {
                input.version.trim().to_string()
            } else {
                format!("v{}", input.version.trim())
            };
            let tag = SemverReleaseTag::parse(&raw_tag).ok_or_else(|| {
                non_retryable(format!(
                    "invalid SemVer version '{}' for stage_release_metadata",
                    input.version
                ))
            })?;
            let clean_version = tag.version().to_string();
            let branch_name = stage_release_private_branch_name(&clean_version);
            let base_branch = if input.base_branch.trim().is_empty() {
                "main".to_string()
            } else {
                input.base_branch.trim().to_string()
            };

            let signer = self.load_signer()?;
            let (remote_url, is_local) = self.resolve_remote_url(&input.owner, &input.repo);
            let git_auth = if is_local {
                GitAuth::None
            } else {
                let tok = self
                    .cfg
                    .github
                    .mint_git_write_token(&input.owner, &input.repo)
                    .await
                    .map_err(|err| github_error_to_activity_error("mint_git_write_token", err))?;
                GitAuth::HttpsBearerToken(tok)
            };

            let state_dir = self.cfg.state_dir.clone();
            let ledger = Arc::clone(&self.cfg.ledger);
            let committer_name = self.cfg.committer_name.clone();
            let committer_email = self.cfg.committer_email.clone();
            let input_clone = input.clone();
            let clean_version_blocking = clean_version.clone();
            let branch_name_blocking = branch_name.clone();
            let base_branch_blocking = base_branch.clone();

            struct StagedGitMetadata {
                skipped_empty_diff: bool,
                signed_commit_sha: String,
                release_notes_txt: String,
                what_to_test_en_us: String,
                qa_test_plan_md: String,
            }

            let staged = tokio::task::spawn_blocking(move || {
                let mirrors = BareMirrorStore::in_state_dir(&state_dir);
                mirrors
                    .sync_repo(&MirrorSyncRequest {
                        owner: input_clone.owner.clone(),
                        repo: input_clone.repo.clone(),
                        remote_url: remote_url.clone(),
                        auth: git_auth.clone(),
                        extra_refspecs: vec![
                            "+refs/heads/*:refs/heads/*".into(),
                            "+refs/tags/*:refs/tags/*".into(),
                        ],
                        target_rev: Some(input_clone.source_sha.clone()),
                    })
                    .map_err(|e| {
                        retryable(format!(
                            "failed to sync primary mirror {}/{} for source_sha '{}': {e}",
                            input_clone.owner, input_clone.repo, input_clone.source_sha
                        ))
                    })?;

                let verified_source_sha = mirrors
                    .resolve_commit_sha(
                        &input_clone.owner,
                        &input_clone.repo,
                        &input_clone.source_sha,
                    )
                    .map_err(|e| {
                        non_retryable(format!(
                            "source_sha '{}' not found on primary mirror {}/{}: {e}",
                            input_clone.source_sha, input_clone.owner, input_clone.repo
                        ))
                    })?;

                let mirror_path = mirrors
                    .repo_mirror_path(&input_clone.owner, &input_clone.repo)
                    .map_err(|e| non_retryable(e.to_string()))?;

                let prev_tag = input_clone
                    .previous_tag
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| find_latest_reachable_semver_tag(&mirror_path, &verified_source_sha));

                let commits = collect_commit_summaries(
                    &mirror_path,
                    prev_tag.as_deref(),
                    &verified_source_sha,
                    MAX_STAGE_RELEASE_COMMITS,
                );

                let release_notes_txt = render_fastlane_release_notes_en_us(
                    &clean_version_blocking,
                    &commits,
                );
                let what_to_test_en_us = render_testflight_what_to_test_en_us(
                    &clean_version_blocking,
                    &verified_source_sha,
                    prev_tag.as_deref(),
                    &commits,
                );
                let qa_test_plan_md = render_manual_qa_test_plan_md(
                    &input_clone.candidate_id,
                    &clean_version_blocking,
                    &verified_source_sha,
                    &base_branch_blocking,
                    prev_tag.as_deref(),
                    &branch_name_blocking,
                    &commits,
                );

                let base_tree_sha = run_git_bare(
                    &mirror_path,
                    &["rev-parse", &format!("{verified_source_sha}^{{tree}}")],
                )?
                .trim()
                .to_string();

                let new_tree_sha = write_tree_updating_single_file(
                    &mirror_path,
                    &verified_source_sha,
                    FASTLANE_EN_US_RELEASE_NOTES_PATH,
                    release_notes_txt.as_bytes(),
                )?;

                if new_tree_sha == base_tree_sha {
                    return Ok::<StagedGitMetadata, ActivityError>(StagedGitMetadata {
                        skipped_empty_diff: true,
                        signed_commit_sha: verified_source_sha,
                        release_notes_txt,
                        what_to_test_en_us,
                        qa_test_plan_md,
                    });
                }

                let now_secs = if input_clone.now_ms > 0 {
                    input_clone.now_ms / 1_000
                } else {
                    current_unix_secs() as i64
                };
                let commit_message = format!(
                    "chore(release): stage v{clean_version_blocking} Fastlane release notes\n"
                );
                let signed_commit_sha = signer
                    .write_signed_commit(
                        &mirror_path,
                        &CommitMetadata {
                            tree: new_tree_sha,
                            parents: vec![verified_source_sha.clone()],
                            author_name: committer_name.clone(),
                            author_email: committer_email.clone(),
                            author_timestamp_secs: now_secs,
                            author_tz: "+0000".into(),
                            committer_name,
                            committer_email,
                            committer_timestamp_secs: now_secs,
                            committer_tz: "+0000".into(),
                            message: commit_message,
                        },
                    )
                    .map_err(|e| {
                        non_retryable(format!(
                            "failed to SSH-sign release staging metadata commit: {e}"
                        ))
                    })?;

                let target_ref = format!("refs/heads/{branch_name_blocking}");
                let published_tracker_ref =
                    format!("refs/tsf-stage-release-published/{branch_name_blocking}");
                let expected_remote_sha = resolve_expected_private_stage_tip(
                    &mirror_path,
                    &published_tracker_ref,
                    &ledger,
                    &input_clone.project_id,
                    &clean_version_blocking,
                );

                {
                    let _sync_lock =
                        tsf_adapters::git_mirror::MirrorSyncLockGuard::acquire(&mirror_path)
                            .map_err(|e| non_retryable(format!("acquire mirror sync lock: {e}")))?;
                    run_git_bare(&mirror_path, &["update-ref", &target_ref, &signed_commit_sha])?;
                }
                push_ref_cas_primary(
                    &mirror_path,
                    &remote_url,
                    &git_auth,
                    is_local,
                    &signed_commit_sha,
                    &target_ref,
                    expected_remote_sha.as_deref(),
                )?;
                {
                    let _sync_lock =
                        tsf_adapters::git_mirror::MirrorSyncLockGuard::acquire(&mirror_path).ok();
                    let _ = run_git_bare(
                        &mirror_path,
                        &["update-ref", &published_tracker_ref, &signed_commit_sha],
                    );
                }

                Ok(StagedGitMetadata {
                    skipped_empty_diff: false,
                    signed_commit_sha,
                    release_notes_txt,
                    what_to_test_en_us,
                    qa_test_plan_md,
                })
            })
            .await
            .map_err(|e| non_retryable(format!("stage_release_metadata task panicked: {e}")))??;

            if staged.skipped_empty_diff {
                self.persist_private_pr_record(
                    &input,
                    &clean_version,
                    None,
                    Some(staged.signed_commit_sha.clone()),
                )?;
                return Ok(StageReleaseMetadataOutput {
                    candidate_id: input.candidate_id,
                    skipped_empty_diff: true,
                    private_pr_number: None,
                    private_pr_url: None,
                    private_pr_head_sha: Some(staged.signed_commit_sha),
                    branch_name: Some(branch_name),
                    qa_test_plan_md: staged.qa_test_plan_md,
                    what_to_test_en_us: staged.what_to_test_en_us,
                    summary: format!(
                        "Fastlane release notes already up to date for v{clean_version}; skipped private Draft PR"
                    ),
                });
            }

            let pr_title = format!("[Release Staging] v{clean_version}");
            let pr_body = format!(
                "{}\n\n### Staged Fastlane Release Notes (`{}`)\n\n```text\n{}\n```\n\n<!-- tsf-release-staging: candidate={} -->\n",
                staged.qa_test_plan_md,
                FASTLANE_EN_US_RELEASE_NOTES_PATH,
                staged.release_notes_txt.trim_end(),
                input.candidate_id,
            );

            let existing_pr = self
                .cfg
                .github
                .find_open_pr_for_branch(&input.owner, &input.repo, &branch_name)
                .await
                .map_err(|err| github_error_to_activity_error("find_open_pr_for_branch", err))?;

            let pr = match existing_pr {
                Some(found) => self
                    .cfg
                    .github
                    .update_pull_request_body(
                        &input.owner,
                        &input.repo,
                        found.number,
                        Some(&pr_title),
                        &pr_body,
                    )
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("update_pull_request_body", err)
                    })?,
                None => self
                    .cfg
                    .github
                    .create_draft_pull_request(
                        &input.owner,
                        &input.repo,
                        &CreatePullRequestRequest {
                            title: pr_title,
                            head: branch_name.clone(),
                            base: base_branch,
                            body: pr_body,
                            draft: true,
                        },
                    )
                    .await
                    .map_err(|err| {
                        github_error_to_activity_error("create_draft_pull_request", err)
                    })?,
            };

            self.persist_private_pr_record(
                &input,
                &clean_version,
                Some(pr.number),
                Some(staged.signed_commit_sha.clone()),
            )?;

            let pr_url = pr.html_url.or_else(|| {
                Some(format!(
                    "https://github.com/{}/{}/pull/{}",
                    input.owner, input.repo, pr.number
                ))
            });

            Ok(StageReleaseMetadataOutput {
                candidate_id: input.candidate_id,
                skipped_empty_diff: false,
                private_pr_number: Some(pr.number),
                private_pr_url: pr_url,
                private_pr_head_sha: Some(staged.signed_commit_sha),
                branch_name: Some(branch_name),
                qa_test_plan_md: staged.qa_test_plan_md,
                what_to_test_en_us: staged.what_to_test_en_us,
                summary: format!(
                    "Staged private Draft PR #{} for v{clean_version} on {}/{}",
                    pr.number, input.owner, input.repo
                ),
            })
        })
    }

    fn archive_and_upload_testflight<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ArchiveAndUploadTestFlightInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ArchiveAndUploadTestFlightOutput, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            Err(non_retryable(format!(
                "archive_and_upload_testflight for candidate '{}' runs strictly on '{TRUSTED_MACOS_RELEASE_TASK_QUEUE}', not OrchestratorReleaseStagingExecutor",
                input.candidate_id
            )))
        })
    }

    fn poll_testflight_processing<'a>(
        &'a self,
        input: PollTestFlightProcessingInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PollTestFlightProcessingOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            Err(non_retryable(format!(
                "poll_testflight_processing for candidate '{}' runs strictly on '{TRUSTED_MACOS_RELEASE_TASK_QUEUE}', not OrchestratorReleaseStagingExecutor",
                input.candidate_id
            )))
        })
    }

    fn upsert_testflight_what_to_test<'a>(
        &'a self,
        input: UpsertTestFlightWhatToTestInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<UpsertTestFlightWhatToTestOutput, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            Err(non_retryable(format!(
                "upsert_testflight_what_to_test for candidate '{}' runs strictly on '{TRUSTED_MACOS_RELEASE_TASK_QUEUE}', not OrchestratorReleaseStagingExecutor",
                input.candidate_id
            )))
        })
    }

    fn stage_spokenshelf_draft_pr<'a>(
        &'a self,
        input: StageSpokenShelfDraftPrInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<StageSpokenShelfDraftPrOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let candidate_id = input.candidate_id.clone();
            let now_ms = input.now_ms;
            let out = self
                .cfg
                .public_release
                .stage_pre_tag_public_draft_pr(input)
                .await?;

            if let Ok(ledger) = self.cfg.ledger.lock()
                && let Ok(Some(mut rec)) = ledger.get_release_staging_record(&candidate_id)
            {
                rec.public_pr_number = Some(out.public_pr_number as i64);
                rec.public_head_sha = Some(out.public_head_sha.clone());
                rec.public_tree_sha = Some(out.public_tree_sha.clone());
                rec.state = ReleaseStagingState::Staged.as_str().to_string();
                rec.updated_at_ms = now_ms;
                let _ = ledger.update_release_staging_record(&rec);
            }

            Ok(out)
        })
    }
}

fn parse_generation_from_candidate_id(candidate_id: &str) -> Option<i64> {
    let (_, tail) = candidate_id.rsplit_once("-g")?;
    let g = tail.parse::<i64>().ok()?;
    (g >= 1).then_some(g)
}

fn run_git_bare(mirror_path: &Path, args: &[&str]) -> Result<String, ActivityError> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| non_retryable(format!("failed to spawn git {args:?}: {e}")))?;
    if !out.status.success() {
        return Err(non_retryable(format!(
            "git {args:?} failed in '{}': {}",
            mirror_path.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

fn find_latest_reachable_semver_tag(mirror_path: &Path, commit_sha: &str) -> Option<String> {
    let out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["tag", "--merged", commit_sha])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(SemverReleaseTag::parse)
        .max()
        .map(|t| t.tag().to_string())
}

fn collect_commit_summaries(
    mirror_path: &Path,
    previous_tag: Option<&str>,
    verified_source_sha: &str,
    max_commits: usize,
) -> Vec<(String, String)> {
    let range = match previous_tag {
        Some(tag)
            if run_git_bare(mirror_path, &["rev-parse", "--verify", &format!("{tag}^{{commit}}")])
                .is_ok() =>
        {
            format!("{tag}..{verified_source_sha}")
        }
        _ => verified_source_sha.to_string(),
    };
    let max_arg = format!("--max-count={max_commits}");
    let Ok(out) = run_git_bare(
        mirror_path,
        &["log", &max_arg, "--format=%h%x09%s", &range],
    ) else {
        return Vec::new();
    };
    out.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let (sha, subject) = trimmed.split_once('\t')?;
            let subject = subject.trim();
            if subject.is_empty() {
                return None;
            }
            Some((sha.trim().to_string(), subject.to_string()))
        })
        .collect()
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.chars().count() <= max_chars {
        return input.to_string();
    }
    let mut out: String = input.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn render_fastlane_release_notes_en_us(version: &str, commits: &[(String, String)]) -> String {
    let mut out = format!("What's New in v{version}:\n\n");
    if commits.is_empty() {
        out.push_str("- Maintenance, reliability, and performance improvements.\n");
    } else {
        for (_sha, subject) in commits {
            let line = format!("- {subject}\n");
            if out.chars().count() + line.chars().count() > MAX_RELEASE_NOTES_CHARS {
                break;
            }
            out.push_str(&line);
        }
    }
    truncate_chars(&out, MAX_RELEASE_NOTES_CHARS)
}

fn render_testflight_what_to_test_en_us(
    version: &str,
    verified_source_sha: &str,
    previous_tag: Option<&str>,
    commits: &[(String, String)],
) -> String {
    let short_sha = &verified_source_sha[..verified_source_sha.len().min(12)];
    let mut out = match previous_tag {
        Some(prev) => format!(
            "SpokenShelf v{version} (commit {short_sha}, since {prev})\n\nPlease verify:\n"
        ),
        None => format!("SpokenShelf v{version} (commit {short_sha})\n\nPlease verify:\n"),
    };
    if commits.is_empty() {
        out.push_str("- Core app launch, playback, downloads, and sync flows.\n");
    } else {
        for (sha, subject) in commits {
            let line = format!("- {subject} ({sha})\n");
            if out.chars().count() + line.chars().count() > MAX_RELEASE_NOTES_CHARS {
                break;
            }
            out.push_str(&line);
        }
    }
    truncate_chars(&out, MAX_RELEASE_NOTES_CHARS)
}

fn render_manual_qa_test_plan_md(
    candidate_id: &str,
    version: &str,
    verified_source_sha: &str,
    base_branch: &str,
    previous_tag: Option<&str>,
    branch_name: &str,
    commits: &[(String, String)],
) -> String {
    let short_sha = &verified_source_sha[..verified_source_sha.len().min(12)];
    let prev_label = previous_tag.unwrap_or("(initial release)");
    let mut md = String::new();
    let _ = writeln!(md, "## Release Staging Manual QA Test Plan — v{version}");
    let _ = writeln!(md);
    let _ = writeln!(md, "- **Candidate ID:** `{candidate_id}`");
    let _ = writeln!(md, "- **Pinned Source SHA:** `{verified_source_sha}` (`{short_sha}`)");
    let _ = writeln!(md, "- **Base Branch:** `{base_branch}`");
    let _ = writeln!(md, "- **Previous Tag:** `{prev_label}`");
    let _ = writeln!(md, "- **Staging Branch:** `{branch_name}`");
    let _ = writeln!(md);
    let _ = writeln!(md, "### User-Facing Change Highlights");
    let _ = writeln!(md);
    if commits.is_empty() {
        let _ = writeln!(md, "- No new commits detected since `{prev_label}`.");
    } else {
        for (sha, subject) in commits {
            let _ = writeln!(md, "- `{sha}` — {subject}");
        }
    }
    let _ = writeln!(md);
    let _ = writeln!(md, "### Manual QA Verification Checklist");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- [ ] Install the staged TestFlight build for `v{version}` on a physical iOS device and confirm clean cold launch."
    );
    let _ = writeln!(
        md,
        "- [ ] Smoke-test each user-facing change listed above and confirm expected behavior."
    );
    let _ = writeln!(
        md,
        "- [ ] Verify core playback, offline download, background audio, CarPlay / Watch / Widget sync flows."
    );
    let _ = writeln!(
        md,
        "- [ ] Review `fastlane/metadata/en-US/release_notes.txt` for accuracy, tone, and App Store character limits (<= 4000 chars)."
    );
    let _ = writeln!(
        md,
        "- [ ] Review the paired sanitized `SpokenShelf` Draft PR (if configured) before merging either PR."
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "### Rollback & Human Authority Reminder");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- This Draft PR is **never** auto-merged and **no git tag** (`v{version}`) has been created or pushed."
    );
    let _ = writeln!(
        md,
        "- If QA finds a regression, fix on `{base_branch}` and run `tsf ctl release restage <project> {version}` (or close this Draft PR to abort cleanly with zero tags published)."
    );
    md
}

struct ScopedTempIndexDir(PathBuf);

impl ScopedTempIndexDir {
    fn new() -> Result<Self, ActivityError> {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tsf-stage-meta-idx-{}-{}-{seq}",
            std::process::id(),
            current_unix_ms()
        ));
        fs::create_dir_all(&dir)
            .map_err(|e| non_retryable(format!("failed to create temp git index dir: {e}")))?;
        Ok(Self(dir))
    }

    fn index_path(&self) -> PathBuf {
        self.0.join("index")
    }
}

impl Drop for ScopedTempIndexDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn write_tree_updating_single_file(
    mirror_path: &Path,
    base_commit_sha: &str,
    rel_path: &str,
    content: &[u8],
) -> Result<String, ActivityError> {
    let mut hash_child = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| non_retryable(format!("failed to spawn git hash-object: {e}")))?;
    hash_child
        .stdin
        .take()
        .expect("stdin")
        .write_all(content)
        .map_err(|e| non_retryable(format!("failed to write blob to git hash-object: {e}")))?;
    let hash_out = hash_child
        .wait_with_output()
        .map_err(|e| non_retryable(format!("git hash-object wait failed: {e}")))?;
    if !hash_out.status.success() {
        return Err(non_retryable(format!(
            "git hash-object failed: {}",
            String::from_utf8_lossy(&hash_out.stderr).trim()
        )));
    }
    let blob_sha = String::from_utf8_lossy(&hash_out.stdout).trim().to_string();

    let temp_dir = ScopedTempIndexDir::new()?;
    let index_file = temp_dir.index_path();

    let read_out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["read-tree", base_commit_sha])
        .env("GIT_INDEX_FILE", &index_file)
        .output()
        .map_err(|e| non_retryable(format!("failed to spawn git read-tree: {e}")))?;
    if !read_out.status.success() {
        return Err(non_retryable(format!(
            "git read-tree {base_commit_sha} failed: {}",
            String::from_utf8_lossy(&read_out.stderr).trim()
        )));
    }

    let cacheinfo = format!("100644,{blob_sha},{rel_path}");
    let upd_out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .args(["update-index", "--add", "--cacheinfo", &cacheinfo])
        .env("GIT_INDEX_FILE", &index_file)
        .output()
        .map_err(|e| non_retryable(format!("failed to spawn git update-index: {e}")))?;
    if !upd_out.status.success() {
        return Err(non_retryable(format!(
            "git update-index failed for '{rel_path}': {}",
            String::from_utf8_lossy(&upd_out.stderr).trim()
        )));
    }

    let wt_out = Command::new("git")
        .arg("--git-dir")
        .arg(mirror_path)
        .arg("write-tree")
        .env("GIT_INDEX_FILE", &index_file)
        .output()
        .map_err(|e| non_retryable(format!("failed to spawn git write-tree: {e}")))?;
    if !wt_out.status.success() {
        return Err(non_retryable(format!(
            "git write-tree failed: {}",
            String::from_utf8_lossy(&wt_out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&wt_out.stdout).trim().to_string())
}

fn resolve_expected_private_stage_tip(
    mirror_path: &Path,
    published_tracker_ref: &str,
    ledger: &Arc<Mutex<RunsLedger>>,
    project_id: &str,
    clean_version: &str,
) -> Option<String> {
    if let Ok(out) = run_git_bare(mirror_path, &["rev-parse", "--verify", published_tracker_ref]) {
        let sha = out.trim();
        if !sha.is_empty() {
            return Some(sha.to_string());
        }
    }
    if let Ok(guard) = ledger.lock()
        && let Ok(Some(row)) = guard.latest_release_staging_record(project_id, clean_version)
        && let Some(head_sha) = row.private_pr_head_sha
        && !head_sha.trim().is_empty()
    {
        return Some(head_sha);
    }
    None
}

fn push_ref_cas_primary(
    mirror_path: &Path,
    remote_url: &str,
    auth: &GitAuth,
    is_local: bool,
    local_sha: &str,
    target_ref: &str,
    expected_remote_sha: Option<&str>,
) -> Result<(), ActivityError> {
    let expected = expected_remote_sha.unwrap_or("");
    let lease_arg = format!("--force-with-lease={target_ref}:{expected}");
    let refspec = format!("{local_sha}:{target_ref}");

    let mut cmd = Command::new("git");
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_HTTP_LOW_SPEED_LIMIT", "1000")
        .env("GIT_HTTP_LOW_SPEED_TIME", "20")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_CONFIG")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT");
    if is_local {
        cmd.env("GIT_ALLOW_PROTOCOL", "file")
            .args(["-c", "protocol.file.allow=always"]);
    }
    if let GitAuth::HttpsBearerToken(token) = auth {
        let basic = encode_basic_auth(&format!("x-access-token:{}", token.as_str()));
        cmd.env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", "http.https://github.com/.extraHeader")
            .env("GIT_CONFIG_VALUE_0", format!("AUTHORIZATION: basic {basic}"));
    }
    cmd.arg("--git-dir")
        .arg(mirror_path)
        .args(["push", "--quiet", &lease_arg, remote_url, &refspec]);
    let out = cmd
        .output()
        .map_err(|e| non_retryable(format!("failed to spawn CAS git push: {e}")))?;
    if !out.status.success() {
        let stderr = redact_secrets(String::from_utf8_lossy(&out.stderr).trim(), &[]);
        let lower = stderr.to_ascii_lowercase();
        let is_cas_conflict = lower.contains("stale info")
            || lower.contains("rejected")
            || lower.contains("non-fast-forward")
            || lower.contains("fetch first")
            || lower.contains("already exists")
            || lower.contains("failed to push some refs");
        if is_cas_conflict {
            return Err(non_retryable(format!(
                "CAS push rejected ({lease_arg}): remote branch '{target_ref}' diverged from expected tip '{}'; refusing to overwrite human edits: {stderr}",
                if expected.is_empty() { "<absent>" } else { expected }
            )));
        }
        return Err(retryable(format!(
            "git push {lease_arg} {refspec} failed: {stderr}"
        )));
    }
    Ok(())
}

fn encode_basic_auth(raw: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let input = raw.as_bytes();
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn asc_error_to_activity_error(context: &str, err: AscError) -> ActivityError {
    let msg = redact_secrets(&format!("{context}: {err}"), &[]);
    match err {
        AscError::RateLimited { retry_after, .. } => ActivityError::Application(Box::new(
            ApplicationFailure::builder(msg)
                .type_name(FaultCode::UpstreamOverloaded.as_str().to_string())
                .next_retry_delay(retry_after)
                .build(),
        )),
        AscError::ExternalBetaGroupForbidden { .. }
        | AscError::PublicLinkBetaGroupForbidden { .. }
        | AscError::BetaGroupAppMismatch { .. }
        | AscError::ForbiddenEndpoint(_) => ActivityError::Application(Box::new(
            ApplicationFailure::builder(msg)
                .type_name(FaultCode::ForbiddenPath.as_str().to_string())
                .non_retryable(true)
                .build(),
        )),
        AscError::InvalidCredentials(_) | AscError::InvalidPrivateKey(_) => {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(msg)
                    .type_name(FaultCode::AuthFailed.as_str().to_string())
                    .non_retryable(true)
                    .build(),
            ))
        }
        AscError::Api { status, .. } if status == 401 || status == 403 => {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(msg)
                    .type_name(FaultCode::AuthFailed.as_str().to_string())
                    .non_retryable(true)
                    .build(),
            ))
        }
        AscError::Api { status, .. } if (400..500).contains(&status) && status != 429 => {
            ActivityError::Application(Box::new(
                ApplicationFailure::builder(msg)
                    .type_name(FaultCode::CiRefused.as_str().to_string())
                    .non_retryable(true)
                    .build(),
            ))
        }
        _ => ActivityError::Application(Box::new(
            ApplicationFailure::builder(msg)
                .type_name(FaultCode::NetworkBlip.as_str().to_string())
                .build(),
        )),
    }
}

fn non_retryable(msg: impl Into<String>) -> ActivityError {
    ActivityError::Application(Box::new(ApplicationFailure::non_retryable(redact_secrets(
        &msg.into(),
        &[],
    ))))
}

fn retryable(msg: impl Into<String>) -> ActivityError {
    ActivityError::Application(Box::new(
        ApplicationFailure::builder(redact_secrets(&msg.into(), &[]))
            .type_name(FaultCode::NetworkBlip.as_str().to_string())
            .build(),
    ))
}

fn truncate_str(s: &str, max_len: usize) -> &str {
    if s.len() <= max_len {
        return s;
    }
    let mut idx = max_len;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    &s[..idx]
}

fn xml_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn xml_unescape(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PlistValue {
    Bool(bool),
    String(String),
    StringArray(Vec<String>),
    Dict(BTreeMap<String, PlistValue>),
    Other,
}

/// Recursive deterministic Apple XML plist top-level `<dict>` parser supporting nested `<dict>`,
/// `<array>`, `<string>`, `<true/>`, `<false/>`, `<data>`, `<date>`, `<integer>`, and `<real>`
/// for both `codesign` entitlements and `security cms -D -i` provisioning profiles.
fn parse_simple_plist_dict(xml: &str) -> Result<BTreeMap<String, PlistValue>, String> {
    let dict_start = xml
        .find("<dict>")
        .ok_or_else(|| "missing top-level <dict> element".to_string())?;
    let mut pos = dict_start + "<dict>".len();
    parse_plist_dict_body(xml, &mut pos)
}

fn skip_xml_ws_and_comments(xml: &str, pos: &mut usize) {
    loop {
        while *pos < xml.len() && xml.as_bytes()[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if xml[*pos..].starts_with("<!--") {
            if let Some(end) = xml[*pos + 4..].find("-->") {
                *pos += 4 + end + 3;
                continue;
            }
            *pos = xml.len();
        }
        break;
    }
}

fn parse_plist_dict_body(xml: &str, pos: &mut usize) -> Result<BTreeMap<String, PlistValue>, String> {
    let mut out = BTreeMap::new();
    loop {
        skip_xml_ws_and_comments(xml, pos);
        if *pos >= xml.len() {
            return Err("unterminated <dict> element".into());
        }
        if xml[*pos..].starts_with("</dict>") {
            *pos += "</dict>".len();
            return Ok(out);
        }
        if !xml[*pos..].starts_with("<key>") {
            return Err(format!(
                "expected <key> or </dict> inside <dict>, found '{}'",
                truncate_str(&xml[*pos..], 32)
            ));
        }
        *pos += "<key>".len();
        let Some(key_end_rel) = xml[*pos..].find("</key>") else {
            return Err("unterminated <key> tag".into());
        };
        let key = xml_unescape(xml[*pos..*pos + key_end_rel].trim());
        *pos += key_end_rel + "</key>".len();

        let val = parse_plist_value(xml, pos)?;
        out.insert(key, val);
    }
}

fn parse_plist_value(xml: &str, pos: &mut usize) -> Result<PlistValue, String> {
    skip_xml_ws_and_comments(xml, pos);
    if *pos >= xml.len() {
        return Err("unexpected EOF expecting plist value".into());
    }
    let rest = &xml[*pos..];
    if rest.starts_with("<true/>") {
        *pos += "<true/>".len();
        return Ok(PlistValue::Bool(true));
    }
    if rest.starts_with("<false/>") {
        *pos += "<false/>".len();
        return Ok(PlistValue::Bool(false));
    }
    if rest.starts_with("<string/>") {
        *pos += "<string/>".len();
        return Ok(PlistValue::String(String::new()));
    }
    if rest.starts_with("<string>") {
        *pos += "<string>".len();
        let Some(end_rel) = xml[*pos..].find("</string>") else {
            return Err("unterminated <string> element".into());
        };
        let val = xml_unescape(xml[*pos..*pos + end_rel].trim());
        *pos += end_rel + "</string>".len();
        return Ok(PlistValue::String(val));
    }
    if rest.starts_with("<dict/>") {
        *pos += "<dict/>".len();
        return Ok(PlistValue::Dict(BTreeMap::new()));
    }
    if rest.starts_with("<dict>") {
        *pos += "<dict>".len();
        return Ok(PlistValue::Dict(parse_plist_dict_body(xml, pos)?));
    }
    if rest.starts_with("<array/>") {
        *pos += "<array/>".len();
        return Ok(PlistValue::StringArray(Vec::new()));
    }
    if rest.starts_with("<array>") {
        *pos += "<array>".len();
        let mut strings = Vec::new();
        loop {
            skip_xml_ws_and_comments(xml, pos);
            if *pos >= xml.len() {
                return Err("unterminated <array> element".into());
            }
            if xml[*pos..].starts_with("</array>") {
                *pos += "</array>".len();
                return Ok(PlistValue::StringArray(strings));
            }
            let elem = parse_plist_value(xml, pos)?;
            if let PlistValue::String(s) = elem {
                strings.push(s);
            }
        }
    }
    for tag in ["data", "date", "integer", "real"] {
        let open = format!("<{tag}>");
        let empty = format!("<{tag}/>");
        if rest.starts_with(&empty) {
            *pos += empty.len();
            return Ok(PlistValue::Other);
        }
        if rest.starts_with(&open) {
            *pos += open.len();
            let close = format!("</{tag}>");
            let Some(end_rel) = xml[*pos..].find(&close) else {
                return Err(format!("unterminated <{tag}> element"));
            };
            *pos += end_rel + close.len();
            return Ok(PlistValue::Other);
        }
    }

    Err(format!(
        "unsupported or malformed plist value near '{}'",
        truncate_str(rest, 32)
    ))
}

/// Ephemeral `0600` secret file that overwrites its contents with zeros and unlinks on drop.
struct EphemeralSecretFile {
    path: PathBuf,
    len: usize,
}

impl EphemeralSecretFile {
    fn write_0600(path: &Path, bytes: &[u8]) -> std::io::Result<Self> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        Ok(Self {
            path: path.to_path_buf(),
            len: bytes.len(),
        })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for EphemeralSecretFile {
    fn drop(&mut self) {
        if self.len > 0
            && let Ok(mut f) = OpenOptions::new().write(true).open(&self.path)
        {
            let zeros = vec![0u8; self.len];
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
        let _ = fs::remove_file(&self.path);
    }
}

#[cfg(target_os = "macos")]
const PLATFORM_O_NOFOLLOW: i32 = 0x0100;
#[cfg(not(target_os = "macos"))]
const PLATFORM_O_NOFOLLOW: i32 = 0x20000;

/// Create a brand-new regular file atomically with `O_CREAT | O_EXCL | O_NOFOLLOW`, rejecting
/// any pre-existing regular file or symlink (including dangling symlinks) without following it.
pub fn write_file_exclusive_nofollow(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!("refusing to overwrite existing path or symlink '{}'", path.display()),
        ));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(PLATFORM_O_NOFOLLOW)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn sanitize_path_component(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean == "." || clean == ".." {
        "candidate".to_string()
    } else {
        clean
    }
}
