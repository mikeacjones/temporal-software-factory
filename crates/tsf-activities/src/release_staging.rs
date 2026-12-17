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

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::future::Future;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};

use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use thiserror::Error;
use tsf_adapters::app_store_connect::{
    AppStoreConnectApi, AppStoreConnectClient, AscBuildProcessingState, AscError,
    asc_keychain_account, load_asc_key_from_store,
};
use tsf_adapters::keychain::SecretStore;
use tsf_adapters::ledger::{ReleaseStagingRecordRow, RunsLedger};
use tsf_policy::config::{ProjectEntry, ProjectTestFlightConfig, ProjectsConfig};
use tsf_policy::fault::FaultCode;
use tsf_policy::release_staging::{ReleaseBuildState, ReleaseStagingState};
use tsf_workflows::activities::{
    ArchiveAndUploadTestFlightInput, ArchiveAndUploadTestFlightOutput,
    PollTestFlightProcessingInput, PollTestFlightProcessingOutput, StageReleaseMetadataInput,
    StageReleaseMetadataOutput, StageSpokenShelfDraftPrInput, StageSpokenShelfDraftPrOutput,
    TestFlightProcessingStatus, UpsertTestFlightWhatToTestInput, UpsertTestFlightWhatToTestOutput,
};

use crate::ReleaseStagingExecutor;

/// Default locale used for TestFlight `"What to Test"` notes (`betaBuildLocalizations`).
pub const DEFAULT_WHAT_TO_TEST_LOCALE: &str = "en-US";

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

/// Result returned by [`ReleaseCommandRunner::archive_signed_app`].
#[derive(Debug, Clone)]
pub struct ArchiveCommandResult {
    pub xcarchive_path: PathBuf,
    /// Post-archive entitlements XML captured via `codesign -d --entitlements :-` per target name.
    pub target_entitlements_xml: BTreeMap<String, String>,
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
        Box::pin(async move {
            let state_dir = self.state_dir.clone();
            let req = req.clone();
            tokio::task::spawn_blocking(move || run_host_archive(&state_dir, &req))
                .await
                .map_err(|e| format!("host archive task join failure: {e}"))?
        })
    }

    fn export_and_upload_archive<'a>(
        &'a self,
        req: &'a ExportUploadRequest,
    ) -> Pin<Box<dyn Future<Output = Result<ExportUploadOutcome, String>> + Send + 'a>> {
        Box::pin(async move {
            let state_dir = self.state_dir.clone();
            let secret_store = Arc::clone(&self.secret_store);
            let req = req.clone();
            tokio::task::spawn_blocking(move || {
                run_host_export_upload(&state_dir, secret_store.as_ref(), &req)
            })
            .await
            .map_err(|e| format!("host export/upload task join failure: {e}"))?
        })
    }
}

fn run_host_archive(
    state_dir: &Path,
    req: &ArchiveCommandRequest,
) -> Result<ArchiveCommandResult, String> {
    let mirror = state_dir
        .join("mirrors")
        .join(&req.owner)
        .join(format!("{}.git", req.repo));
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
    let archive_path = staging_root.join(format!("{}.xcarchive", req.testflight.scheme));
    if checkout_dir.exists() {
        fs::remove_dir_all(&checkout_dir)
            .map_err(|e| format!("failed to clear prior checkout dir: {e}"))?;
    }
    fs::create_dir_all(&checkout_dir)
        .map_err(|e| format!("failed to create staging checkout dir: {e}"))?;

    // Extract exact source_sha cleanly from bare mirror (zero working-tree dirt).
    let archive_tar = staging_root.join("source.tar");
    let git_out = Command::new("/usr/bin/git")
        .args([
            "--git-dir",
            mirror.to_str().unwrap_or_default(),
            "archive",
            "--format=tar",
            "-o",
            archive_tar.to_str().unwrap_or_default(),
            &req.source_sha,
        ])
        .output()
        .map_err(|e| format!("failed to execute git archive: {e}"))?;
    if !git_out.status.success() {
        return Err(format!(
            "git archive failed for {}: {}",
            req.source_sha,
            redact_secrets(&String::from_utf8_lossy(&git_out.stderr), &[])
        ));
    }

    let tar_out = Command::new("/usr/bin/tar")
        .args([
            "-xf",
            archive_tar.to_str().unwrap_or_default(),
            "-C",
            checkout_dir.to_str().unwrap_or_default(),
        ])
        .output()
        .map_err(|e| format!("failed to extract source archive: {e}"))?;
    let _ = fs::remove_file(&archive_tar);
    if !tar_out.status.success() {
        return Err(format!(
            "tar extract failed: {}",
            redact_secrets(&String::from_utf8_lossy(&tar_out.stderr), &[])
        ));
    }

    let args = build_xcodebuild_archive_args(
        &req.testflight,
        &req.marketing_version,
        req.build_number,
        &archive_path,
    );
    let xb_out = Command::new("/usr/bin/xcodebuild")
        .current_dir(&checkout_dir)
        .args(&args)
        .output()
        .map_err(|e| format!("failed to spawn xcodebuild archive: {e}"))?;
    if !xb_out.status.success() {
        return Err(format!(
            "xcodebuild archive exited {}: {}",
            xb_out.status.code().unwrap_or(-1),
            redact_secrets(&String::from_utf8_lossy(&xb_out.stderr), &[])
        ));
    }

    // Capture post-archive entitlements for the primary .app bundle.
    let mut target_entitlements_xml = BTreeMap::new();
    let app_bundle = archive_path
        .join("Products")
        .join("Applications")
        .join(format!("{}.app", req.testflight.scheme));
    if app_bundle.exists() {
        let cs_out = Command::new("/usr/bin/codesign")
            .args([
                "-d",
                "--entitlements",
                ":-",
                app_bundle.to_str().unwrap_or_default(),
            ])
            .output()
            .map_err(|e| format!("failed to execute codesign entitlements inspection: {e}"))?;
        if !cs_out.status.success() {
            return Err(format!(
                "codesign entitlements inspection failed: {}",
                redact_secrets(&String::from_utf8_lossy(&cs_out.stderr), &[])
            ));
        }
        target_entitlements_xml.insert(
            req.testflight.scheme.clone(),
            String::from_utf8_lossy(&cs_out.stdout).into_owned(),
        );
    }

    Ok(ArchiveCommandResult {
        xcarchive_path: archive_path,
        target_entitlements_xml,
    })
}

fn run_host_export_upload(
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
    fs::create_dir_all(&work_dir).map_err(|e| format!("failed to create export dir: {e}"))?;

    let plist_path = work_dir.join("ExportOptions.plist");
    fs::write(&plist_path, &req.export_options_plist_xml)
        .map_err(|e| format!("failed to write ExportOptions.plist: {e}"))?;

    // Write temporary 0600 .p8 file with guaranteed zeroize+unlink on drop.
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

    let out = Command::new("/usr/bin/xcodebuild")
        .args(&args)
        .output()
        .map_err(|e| format!("failed to execute xcodebuild -exportArchive: {e}"))?;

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

/// Live host-side implementation of [`ReleaseStagingExecutor`] with injectable ASC API and
/// command runner seams for hermetic testing (Spec §4, ADR-0015).
pub struct LiveReleaseStagingExecutor {
    projects: Arc<ProjectsConfig>,
    ledger: Arc<Mutex<RunsLedger>>,
    asc_provider: Arc<dyn AscClientProvider>,
    command_runner: Arc<dyn ReleaseCommandRunner>,
    entitlement_specs: BTreeMap<String, Vec<EntitlementCheckSpec>>,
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
            ledger,
            asc_provider,
            command_runner,
            entitlement_specs: BTreeMap::new(),
        }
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

    fn lookup_testflight_project(
        &self,
        project_id: &str,
    ) -> Result<(&ProjectEntry, &ProjectTestFlightConfig), ActivityError> {
        let project = self
            .projects
            .projects
            .iter()
            .find(|p| p.project_id == project_id)
            .ok_or_else(|| {
                non_retryable(format!(
                    "project '{project_id}' not found in projects.toml"
                ))
            })?;
        if !project.enabled {
            return Err(non_retryable(format!(
                "project '{project_id}' is disabled in projects.toml"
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
        Ok((project, tf))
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

    fn entitlement_specs_for(
        &self,
        project_id: &str,
        tf: &ProjectTestFlightConfig,
    ) -> Vec<EntitlementCheckSpec> {
        if let Some(custom) = self.entitlement_specs.get(project_id) {
            return custom.clone();
        }
        vec![EntitlementCheckSpec::distribution_target(
            tf.scheme.clone(),
            &tf.team_id,
            &tf.bundle_id,
        )]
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
            let tf = tf.clone();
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

            // 3. Run signed archive.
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
            let archive_res = match self.command_runner.archive_signed_app(&archive_req).await {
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

            // 4. Verify post-archive entitlements BEFORE upload (fail closed).
            let specs = self.entitlement_specs_for(&input.project_id, &tf);
            for spec in &specs {
                let Some(xml) = archive_res.target_entitlements_xml.get(&spec.target_name) else {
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
                        summary: format!(
                            "Post-archive entitlement verification failed: missing entitlements capture for target '{}'",
                            spec.target_name
                        ),
                    });
                };
                if let Err(err) = verify_entitlements_plist(xml, spec) {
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
                        summary: format!("Post-archive entitlement verification failed: {err}"),
                    });
                }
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
            let upload_outcome = self
                .command_runner
                .export_and_upload_archive(&export_req)
                .await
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
            let tf = tf.clone();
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
            let tf = tf.clone();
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
    Other,
}

/// Minimal deterministic Apple XML plist top-level `<dict>` parser for entitlements verification.
fn parse_simple_plist_dict(xml: &str) -> Result<BTreeMap<String, PlistValue>, String> {
    let dict_start = xml
        .find("<dict>")
        .ok_or_else(|| "missing top-level <dict> element".to_string())?;
    let body = &xml[dict_start + "<dict>".len()..];
    let mut pos = 0usize;
    let mut out = BTreeMap::new();

    while let Some(next_key_rel) = body[pos..].find("<key>") {
        let key_start = pos + next_key_rel + "<key>".len();
        let Some(key_end_rel) = body[key_start..].find("</key>") else {
            return Err("unterminated <key> tag".into());
        };
        let key = xml_unescape(body[key_start..key_start + key_end_rel].trim());
        pos = key_start + key_end_rel + "</key>".len();

        // Advance to next XML tag after </key>.
        let Some(tag_rel) = body[pos..].find('<') else {
            return Err(format!("missing value for key '{key}'"));
        };
        pos += tag_rel;

        if body[pos..].starts_with("<true/>") {
            out.insert(key, PlistValue::Bool(true));
            pos += "<true/>".len();
        } else if body[pos..].starts_with("<false/>") {
            out.insert(key, PlistValue::Bool(false));
            pos += "<false/>".len();
        } else if body[pos..].starts_with("<string>") {
            let val_start = pos + "<string>".len();
            let Some(val_end_rel) = body[val_start..].find("</string>") else {
                return Err(format!("unterminated <string> for key '{key}'"));
            };
            let val = xml_unescape(body[val_start..val_start + val_end_rel].trim());
            out.insert(key, PlistValue::String(val));
            pos = val_start + val_end_rel + "</string>".len();
        } else if body[pos..].starts_with("<array>") {
            let arr_start = pos + "<array>".len();
            let Some(arr_end_rel) = body[arr_start..].find("</array>") else {
                return Err(format!("unterminated <array> for key '{key}'"));
            };
            let arr_body = &body[arr_start..arr_start + arr_end_rel];
            let mut items = Vec::new();
            let mut a_pos = 0usize;
            while let Some(s_rel) = arr_body[a_pos..].find("<string>") {
                let s_start = a_pos + s_rel + "<string>".len();
                let Some(s_end_rel) = arr_body[s_start..].find("</string>") else {
                    return Err(format!("unterminated <string> inside <array> for '{key}'"));
                };
                items.push(xml_unescape(arr_body[s_start..s_start + s_end_rel].trim()));
                a_pos = s_start + s_end_rel + "</string>".len();
            }
            out.insert(key, PlistValue::StringArray(items));
            pos = arr_start + arr_end_rel + "</array>".len();
        } else if body[pos..].starts_with("<array/>") {
            out.insert(key, PlistValue::StringArray(Vec::new()));
            pos += "<array/>".len();
        } else if body[pos..].starts_with("</dict>") {
            break;
        } else {
            out.insert(key, PlistValue::Other);
            if let Some(gt) = body[pos..].find('>') {
                pos += gt + 1;
            } else {
                break;
            }
        }
    }

    Ok(out)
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
