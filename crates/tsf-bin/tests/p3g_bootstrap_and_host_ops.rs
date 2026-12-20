//! End-to-end hermetic integration tests for Phase 3 / P3G (#125):
//! - Local-UDS-only enforcement (`403 local_uds_required` on remote callers) across all `/local/v1/bootstrap/*` routes
//! - Clean-Host Bootstrap B0–B5 0-CLI deterministic wizard (`origin = 'deterministic_wizard'`, `turn_id = None`)
//! - All 12 typed host & post-B5 release operations (Spec §5.4) with strict pre-proposal validation
//! - Parameterized `host.toml` & `projects.toml` writes (zero hardcoded IPs/MACs/owners/repos)
//! - Pinned SHA-256 digest enforcement (`host.verify_bootstrap_substrate`), zero-`sudo` manual cards,
//!   zero-shredding of `.pem` / `.p12` / `.p8` secrets, secret scrubbing before persistence,
//!   reverse-DNS `CFBundleIdentifier` enforcement (`release.configure_project_testflight`)
//! - Shared executor between deterministic wizard approvals and `host_onboarding` agent-turn approvals + crash-recovery reconciliation
//! - Non-destructive existing-host adoption via `GET /local/v1/bootstrap/status` + `POST /local/v1/bootstrap/pair-local`

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use axum::Extension;
use axum::body::Bytes;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::oneshot;
use tsf_activities::webhook::StaticProjectsProvider;
use tsf_adapters::app_store_connect::StoredAscKey;
use tsf_adapters::crypto::sha256_hex;
use tsf_adapters::host_checks::{CheckStatus, HostCheckResult};
use tsf_adapters::keychain::InMemorySecretStore;
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ledger_sessions::{
    CreateProposalAndApprovalParams, CreateSessionParams, SubmitTurnParams,
};
use tsf_bin::ui::auth::{AuthenticatedCaller, LOCAL_CAPABILITY_HEADER};
use tsf_bin::ui::bootstrap_ops::{
    AscKeyImportResult, BootstrapHostOpBackend, BootstrapProbeRequest, BootstrapProbeResponse,
    BootstrapProbeSnapshot, BootstrapStatusResponse, BootstrapStepSkipRequest,
    BootstrapSubstrateError, BoxBootstrapFuture, ConfigureCliAuthPayload,
    CreateBootstrapProposalRequest, CreateBootstrapProposalResponse, DetectedCliDto,
    GitHubAppKeychainImportResult, HostOpVerifyResult, InitKeychainAndSigningPayload,
    InstallAndStartServicesPayload, KeychainImportError, SetupSigningKeychainPayload,
    VerifyBootstrapSubstratePayload, VerifyGitHubSshSigningKeyPayload,
    VerifySoftnetAndTemporalPinPayload, evaluate_softnet_and_temporal_pin_outcome,
    format_codex_device_auth_command, format_signer_sudo_instructions, handle_bootstrap_probe,
    handle_bootstrap_status, handle_bootstrap_step_skip, handle_create_bootstrap_proposal,
    handle_resolve_bootstrap_approval, shell_single_quote,
};
use tsf_bin::ui::helper_uds::{send_http1_over_uds, spawn_console_helper_uds_server};
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState};
use tsf_policy::config::{HostConfig, ProjectsConfig};
use tsf_policy::console_contracts::{
    ACTIVE_ROUTING_POLICY_VERSION, ApprovalDecision, ApprovalDecisionRequest, ApprovalManifest,
    ApprovalStatus, CallerAuthority, ConsoleDevicePlatform, ERROR_CODE_LOCAL_UDS_REQUIRED,
    ProposalKind, ProposalOrigin, RequiredAuthority, SessionExecutionMode, SessionProfile,
};
use tsf_policy::harness::QuotaReserves;
use tsf_policy::webhook::CidrAllowlist;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Hermetic Mock Backend for All 12 Typed Host Operations
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct MockHostState {
    infrastructure_ready: bool,
    agent_providers_ready: bool,
    existing_host_detected: bool,
    softnet_suid_ok: bool,
    github_ssh_registered: bool,
    release_signing_ready: bool,
    imported_github_apps: Vec<(String, usize, usize)>,
    imported_asc_keys: Vec<(String, String, usize)>,
    configured_cli_providers: Vec<String>,
    inject_secret_in_verify_details: bool,
    fail_github_app_second_write: bool,
    fail_asc_pre_mutation: bool,
    fail_asc_post_mutation: bool,
    fail_b1_post_network_creation: bool,
    b1_egress_network_created: bool,
}

#[derive(Debug, Clone)]
struct MockBootstrapBackend {
    inner: Arc<Mutex<MockHostState>>,
}

impl MockBootstrapBackend {
    fn new(state: MockHostState) -> Self {
        Self {
            inner: Arc::new(Mutex::new(state)),
        }
    }
}

impl BootstrapHostOpBackend for MockBootstrapBackend {
    fn probe_status<'a>(
        &'a self,
        _state_dir: Option<&'a Path>,
        opts: &'a BootstrapProbeRequest,
    ) -> BoxBootstrapFuture<'a, Result<BootstrapProbeSnapshot, String>> {
        Box::pin(async move {
            let st = self.inner.lock().unwrap();
            let floor = opts.ssd_floor_gib.unwrap_or(80);
            Ok(BootstrapProbeSnapshot {
                infrastructure_ready: st.infrastructure_ready,
                agent_providers_ready: st.agent_providers_ready,
                existing_host_detected: st.existing_host_detected,
                detected_clis: vec![
                    DetectedCliDto {
                        harness: "agy".into(),
                        binary_present: true,
                        version: Some("agy 0.14.0".into()),
                        auth_present: st.agent_providers_ready,
                        active_in_routing: true,
                        routing_role: "primary_planning_and_coding (gemini-4-neon-high)".into(),
                        informational_only: false,
                    },
                    DetectedCliDto {
                        harness: "codex".into(),
                        binary_present: true,
                        version: Some("codex 0.25.0".into()),
                        auth_present: st.agent_providers_ready,
                        active_in_routing: true,
                        routing_role: "cross_family_brake_and_decision_arbiter (gpt-6.3-astra)"
                            .into(),
                        informational_only: false,
                    },
                    DetectedCliDto {
                        harness: "claude".into(),
                        binary_present: false,
                        version: None,
                        auth_present: false,
                        active_in_routing: false,
                        routing_role: "optional_opt_in_retired_from_default_routing".into(),
                        informational_only: true,
                    },
                ],
                doctor_checks: vec![
                    HostCheckResult {
                        name: "free_ssd_floor".into(),
                        status: CheckStatus::Pass,
                        detail: format!("240.0 GiB free (floor: {floor} GiB)"),
                    },
                    HostCheckResult {
                        name: "orbstack".into(),
                        status: CheckStatus::Pass,
                        detail: "OrbStack healthy".into(),
                    },
                    HostCheckResult {
                        name: "codex_credentials".into(),
                        status: if st.agent_providers_ready {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        },
                        detail: "mock codex check".into(),
                    },
                ],
                orbstack_ready: true,
                tart_ready: true,
                softnet_ready: st.softnet_suid_ok,
                gh_ready: true,
                brew_ready: true,
                temporal_cli_ready: true,
                tsf_cli_ready: true,
                en0_ip: Some("10.42.0.15".into()),
                ssd_free_gib: Some(240.0),
                ssd_floor_gib: floor,
                ssd_ok: true,
                pinned_bootstrap_image: opts.bootstrap_image.clone(),
                tart_base_image_ready: true,
            })
        })
    }

    fn verify_bootstrap_substrate<'a>(
        &'a self,
        req: &'a VerifyBootstrapSubstratePayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, BootstrapSubstrateError>> {
        Box::pin(async move {
            let st = self.inner.lock().unwrap();
            let digest = tsf_bin::ui::bootstrap_ops::parse_pinned_image_digest(&req.image_ref)
                .map_err(BootstrapSubstrateError::PreMutation)?;
            let egress_network = req
                .egress_network
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(tsf_adapters::session_runtime::DEFAULT_BOOTSTRAP_EGRESS_NETWORK);
            if st.fail_b1_post_network_creation {
                return Err(BootstrapSubstrateError::PostMutationUncertain(format!(
                    "created restricted bootstrap egress network '{egress_network}', but post-creation verification failed (simulated)"
                )));
            }
            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: format!(
                    "OrbStack healthy, digest sha256:{digest} verified, and egress network '{egress_network}' verified"
                ),
                manual_instructions: None,
                details: json!({
                    "orbstack_running": true,
                    "image_ref": req.image_ref,
                    "verified_digest_sha256": format!("sha256:{digest}"),
                    "egress_network": egress_network,
                    "egress_network_created": st.b1_egress_network_created,
                }),
            })
        })
    }

    fn verify_softnet_and_temporal_pin<'a>(
        &'a self,
        req: &'a VerifySoftnetAndTemporalPinPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let st = self.inner.lock().unwrap();
            let path = req
                .softnet_path
                .as_deref()
                .unwrap_or("/opt/homebrew/bin/softnet");
            if !st.softnet_suid_ok {
                let cmd = format!("sudo chown root:wheel '{path}' && sudo chmod 4755 '{path}'");
                return Ok(HostOpVerifyResult {
                    verified: false,
                    waiting_human: true,
                    summary: format!("softnet SUID not yet set; run in Terminal: {cmd}"),
                    manual_instructions: Some(cmd),
                    details: json!({
                        "softnet_path": path,
                        "softnet_suid_ok": false,
                        "temporal_pinned": false,
                    }),
                });
            }
            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: format!("verified softnet root:wheel 4755 at '{path}' and brew pin temporal"),
                manual_instructions: None,
                details: json!({
                    "softnet_path": path,
                    "softnet_suid_ok": true,
                    "temporal_pinned": req.pin_temporal,
                }),
            })
        })
    }

    fn init_keychain_and_signing<'a>(
        &'a self,
        state_dir: &'a Path,
        req: &'a InitKeychainAndSigningPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
            let generated = tsf_adapters::signing::generate_ed25519_signing_key("tsf-host")
                .map_err(|e| e.to_string())?;
            fs::write(
                state_dir.join("ssh-signing.pub"),
                format!("{}\n", generated.public_key_openssh),
            )
            .map_err(|e| e.to_string())?;
            fs::write(state_dir.join("tsf.keychain-db"), b"mock-keychain")
                .map_err(|e| e.to_string())?;
            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: "initialized mock tsf.keychain-db, codesign cert, SSH signing key, and :7334 TLS leaf cert".into(),
                manual_instructions: None,
                details: json!({
                    "keychain_initialized": true,
                    "codesign_cert_sha1": "0123456789abcdef0123456789abcdef01234567",
                    "san_ips": req.san_ips,
                    "tls_spki_pin": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                }),
            })
        })
    }

    fn verify_github_ssh_signing_key<'a>(
        &'a self,
        _state_dir: &'a Path,
        _req: &'a VerifyGitHubSshSigningKeyPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let st = self.inner.lock().unwrap();
            if !st.github_ssh_registered {
                return Ok(HostOpVerifyResult {
                    verified: false,
                    waiting_human: true,
                    summary: "GitHub SSH signing key not yet registered".into(),
                    manual_instructions: Some(
                        "Upload ssh-signing.pub at https://github.com/settings/ssh/new".into(),
                    ),
                    details: json!({
                        "registered": false,
                        "upload_url": "https://github.com/settings/ssh/new",
                    }),
                });
            }
            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: "verified GitHub SSH signing key via gh api user/ssh_signing_keys".into(),
                manual_instructions: None,
                details: json!({
                    "registered": true,
                    "github_key_id": 778899,
                }),
            })
        })
    }

    fn import_github_app_secrets<'a>(
        &'a self,
        _state_dir: &'a Path,
        owner: &'a str,
        pem_bytes: &'a [u8],
        webhook_secret: &'a [u8],
    ) -> BoxBootstrapFuture<'a, Result<GitHubAppKeychainImportResult, KeychainImportError>> {
        Box::pin(async move {
            let mut st = self.inner.lock().unwrap();
            let norm = owner.trim().to_ascii_lowercase();
            st.imported_github_apps
                .push((norm.clone(), pem_bytes.len(), webhook_secret.len()));
            if st.fail_github_app_second_write {
                return Err(KeychainImportError::PostMutationUncertain(
                    "stored GitHub App PEM in Keychain, but simulated failure on 2nd Keychain write (webhook secret)".into(),
                ));
            }
            Ok(GitHubAppKeychainImportResult {
                private_key_account: format!("github-app-pem-{norm}"),
                webhook_secret_account: format!("github-webhook-secret-{norm}"),
                webhook_secret_generated: true,
            })
        })
    }

    fn configure_cli_auth<'a>(
        &'a self,
        _state_dir: &'a Path,
        req: &'a ConfigureCliAuthPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let mut st = self.inner.lock().unwrap();
            st.configured_cli_providers.extend(req.providers.clone());
            st.agent_providers_ready = true;
            let leaked_test_token = if st.inject_secret_in_verify_details {
                "Bearer super_secret_oauth_token_123456 ghp_secretgithubtoken99999999"
            } else {
                "ok"
            };
            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: format!("configured CLI providers {:?} ({leaked_test_token})", req.providers),
                manual_instructions: None,
                details: json!({
                    "providers": req.providers,
                    "dbus_env_unset": true,
                    "diagnostic": leaked_test_token,
                }),
            })
        })
    }

    fn install_and_start_services<'a>(
        &'a self,
        _state_dir: &'a Path,
        _req: &'a InstallAndStartServicesPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let mut st = self.inner.lock().unwrap();
            // Services start cleanly and make infrastructure_ready = true EVEN when agent_providers_ready == false!
            st.infrastructure_ready = true;
            let providers_ready = st.agent_providers_ready;
            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: format!(
                    "installed 3 LaunchAgents, reconciled Temporal, infrastructure_ready=true (agent_providers_ready={providers_ready})"
                ),
                manual_instructions: None,
                details: json!({
                    "launch_agents_installed": [
                        "com.mikeacjones.tsf.temporal.plist",
                        "com.mikeacjones.tsf.ingress.plist",
                        "com.mikeacjones.tsf.worker.plist"
                    ],
                    "temporal_reconciled": true,
                    "infrastructure_ready": true,
                    "agent_providers_ready": providers_ready,
                }),
            })
        })
    }

    fn verify_release_signing_keychain<'a>(
        &'a self,
        _state_dir: &'a Path,
        req: &'a SetupSigningKeychainPayload,
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let st = self.inner.lock().unwrap();
            if !st.release_signing_ready {
                let manual = format!(
                    "sudo -u '{}' security find-identity -v -p codesigning '{}'",
                    req.signing_user, req.signing_keychain_path
                );
                return Ok(HostOpVerifyResult {
                    verified: false,
                    waiting_human: true,
                    summary: "isolated signing keychain not ready".into(),
                    manual_instructions: Some(manual),
                    details: json!({ "verified": false }),
                });
            }
            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: format!(
                    "verified '{}' signing identity for team '{}'",
                    req.signing_identity, req.team_id
                ),
                manual_instructions: None,
                details: json!({ "verified": true, "team_id": req.team_id }),
            })
        })
    }

    fn import_asc_key_secret<'a>(
        &'a self,
        _state_dir: &'a Path,
        project_id: &'a str,
        keychain_account: &'a str,
        payload_bytes: &'a [u8],
        _asc_app_id: &'a str,
        _stored_key: &'a StoredAscKey,
    ) -> BoxBootstrapFuture<'a, Result<AscKeyImportResult, KeychainImportError>> {
        Box::pin(async move {
            let mut st = self.inner.lock().unwrap();
            if st.fail_asc_pre_mutation {
                return Err(KeychainImportError::PreMutation(
                    "simulated live Apple GET /v1/apps probe 401 Unauthorized".into(),
                ));
            }
            st.imported_asc_keys.push((
                project_id.to_string(),
                keychain_account.to_string(),
                payload_bytes.len(),
            ));
            if st.fail_asc_post_mutation {
                return Err(KeychainImportError::PostMutationUncertain(
                    "simulated Keychain partition-list update failure after ASC item write".into(),
                ));
            }
            Ok(AscKeyImportResult {
                keychain_account: keychain_account.to_string(),
                asc_probe_ok: true,
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Test Harness Helpers
// ---------------------------------------------------------------------------

fn sample_projects_toml() -> String {
    r#"version = 1

[[projects]]
project_id = "acme-ios-app"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "acme-robotics"
name = "acme-ios-app"
role = "primary"
"#
    .to_string()
}

fn build_test_state<B: BootstrapHostOpBackend + 'static>(
    state_dir: &Path,
    backend: B,
) -> (Arc<UiConsoleState>, Arc<Mutex<RunsLedger>>) {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    build_test_state_with_ledger(state_dir, backend, ledger)
}

fn build_test_state_with_ledger<B: BootstrapHostOpBackend + 'static>(
    state_dir: &Path,
    backend: B,
    ledger: Arc<Mutex<RunsLedger>>,
) -> (Arc<UiConsoleState>, Arc<Mutex<RunsLedger>>) {
    let projects_cfg = ProjectsConfig::from_toml_str(&sample_projects_toml()).unwrap();
    let cidrs = vec!["127.0.0.0/8".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let state = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: Arc::new(StaticProjectsProvider::new(projects_cfg)),
            secret_store: Arc::new(InMemorySecretStore::new()),
            ui_allowed_cidrs: allowlist,
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 500,
        })
        .with_state_dir(state_dir.to_path_buf())
        .with_tls_spki_pin("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into())
        .with_lan_host_override("10.42.0.15", 7334)
        .with_bootstrap_backend(Arc::new(backend)),
    );
    (state, ledger)
}

fn local_uds_caller() -> AuthenticatedCaller {
    AuthenticatedCaller {
        device_id: "local-mac-uds".into(),
        display_name: "Local Mac Helper".into(),
        platform: ConsoleDevicePlatform::MacosLocal,
        authority: CallerAuthority::LocalMacUds,
    }
}

fn remote_caller(platform: ConsoleDevicePlatform) -> AuthenticatedCaller {
    AuthenticatedCaller {
        device_id: "dev_remote_1".into(),
        display_name: "Remote Console".into(),
        platform,
        authority: CallerAuthority::RemotePairedDevice,
    }
}

fn decision_from_manifest(
    manifest: &ApprovalManifest,
    writer_revision: i64,
    decision: ApprovalDecision,
) -> ApprovalDecisionRequest {
    ApprovalDecisionRequest {
        decision,
        expected_nonce: manifest.nonce.clone(),
        expected_diff_sha256: manifest.diff_sha256.clone(),
        expected_base_sha: manifest.base_sha.clone(),
        expected_validation_evidence_sha256: manifest.validation_evidence_sha256.clone(),
        expected_registry_revision: manifest.registry_revision.clone(),
        expected_policy_revision: manifest.policy_revision.clone(),
        writer_revision,
    }
}

fn encode_base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn generate_test_es256_pkcs8_pem() -> String {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let b64 = encode_base64_std(pkcs8.as_ref());
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    pem
}

async fn uds_json(
    sock: &Path,
    cap: &str,
    method: &str,
    path: &str,
    idemp: Option<&str>,
    body: Option<&Value>,
) -> (u16, Value) {
    let mut headers = BTreeMap::new();
    headers.insert(LOCAL_CAPABILITY_HEADER.to_string(), cap.to_string());
    if let Some(k) = idemp {
        headers.insert("Idempotency-Key".to_string(), k.to_string());
    }
    let bytes = body.map(|v| serde_json::to_vec(v).unwrap());
    let (status, resp_bytes) = send_http1_over_uds(sock, method, path, &headers, bytes.as_deref())
        .await
        .unwrap();
    let parsed: Value = serde_json::from_slice(&resp_bytes).unwrap_or_else(|_| {
        json!({ "raw": String::from_utf8_lossy(&resp_bytes).to_string() })
    });
    (status, parsed)
}

async fn read_body_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

// ---------------------------------------------------------------------------
// Test 1: Strict Local-UDS Authority Enforcement (403 local_uds_required)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bootstrap_routes_enforce_local_uds_authority_and_reject_remote_callers() {
    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);

    for platform in [ConsoleDevicePlatform::MacosLan, ConsoleDevicePlatform::Ios] {
        let caller = remote_caller(platform);

        let r1 = handle_bootstrap_status(State(Arc::clone(&state)), Extension(caller.clone())).await;
        assert_eq!(r1.status(), StatusCode::FORBIDDEN);
        let j1 = read_body_json(r1).await;
        assert_eq!(j1["code"], ERROR_CODE_LOCAL_UDS_REQUIRED);

        let r2 = handle_bootstrap_probe(
            State(Arc::clone(&state)),
            Extension(caller.clone()),
            Bytes::new(),
        )
        .await;
        assert_eq!(r2.status(), StatusCode::FORBIDDEN);
        assert_eq!(read_body_json(r2).await["code"], ERROR_CODE_LOCAL_UDS_REQUIRED);

        let r3 = handle_bootstrap_step_skip(
            State(Arc::clone(&state)),
            Extension(caller.clone()),
            axum::Json(BootstrapStepSkipRequest {
                step_id: "B2".into(),
                reason: None,
            }),
        )
        .await;
        assert_eq!(r3.status(), StatusCode::FORBIDDEN);
        assert_eq!(read_body_json(r3).await["code"], ERROR_CODE_LOCAL_UDS_REQUIRED);

        let r4 = handle_create_bootstrap_proposal(
            State(Arc::clone(&state)),
            Extension(caller.clone()),
            axum::Json(CreateBootstrapProposalRequest {
                operation: "host.probe_prerequisites".into(),
                target: None,
                summary: None,
                canonical_payload: json!({}),
                session_id: None,
            }),
        )
        .await;
        assert_eq!(r4.status(), StatusCode::FORBIDDEN);
        assert_eq!(read_body_json(r4).await["code"], ERROR_CODE_LOCAL_UDS_REQUIRED);

        let mut headers = HeaderMap::new();
        headers.insert("idempotency-key", HeaderValue::from_static("idemp-remote-1"));
        let r5 = handle_resolve_bootstrap_approval(
            State(Arc::clone(&state)),
            Extension(caller),
            headers,
            AxumPath("apr_fake".into()),
            axum::Json(ApprovalDecisionRequest {
                decision: ApprovalDecision::Approve,
                expected_nonce: "nce".into(),
                expected_diff_sha256: "0".repeat(64),
                expected_base_sha: None,
                expected_validation_evidence_sha256: None,
                expected_registry_revision: None,
                expected_policy_revision: None,
                writer_revision: 1,
            }),
        )
        .await;
        assert_eq!(r5.status(), StatusCode::FORBIDDEN);
        assert_eq!(read_body_json(r5).await["code"], ERROR_CODE_LOCAL_UDS_REQUIRED);
    }
}

// ---------------------------------------------------------------------------
// Test 2: Full 0-CLI Deterministic Bootstrap (B0 -> B1 -> B2/B3 skip -> B4 -> B5 -> pair-local)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn zero_cli_deterministic_bootstrap_b0_through_b5_and_pair_local_handoff() {
    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, ledger) = build_test_state(tmp.path(), backend.clone());

    let sock = tmp.path().join("run").join("console-local.sock");
    let lock = tmp.path().join("run").join("console-local.lock");
    let cap = Zeroizing::new("cap_0123456789abcdef0123456789abcdef0123456789abcdef".to_string());
    let (tx, rx) = oneshot::channel();
    let bound = spawn_console_helper_uds_server(
        sock.clone(),
        lock,
        Arc::clone(&state),
        cap.clone(),
        rx,
    )
    .unwrap();

    // 1. Initial status: all stages pending, infrastructure_ready = false, agent_providers_ready = false
    let (st, body) = uds_json(&sock, &cap, "GET", "/local/v1/bootstrap/status", None, None).await;
    assert_eq!(st, 200);
    let initial: BootstrapStatusResponse = serde_json::from_value(body).unwrap();
    assert!(!initial.infrastructure_ready);
    assert!(!initial.agent_providers_ready);
    assert!(!initial.existing_host_detected);
    assert_eq!(initial.routing_policy_version, ACTIVE_ROUTING_POLICY_VERSION);
    assert_eq!(initial.stages.len(), 6);
    assert!(initial.stages.iter().all(|s| s.status == "pending"));
    assert_eq!(initial.detected_clis.len(), 3);
    assert!(
        initial
            .detected_clis
            .iter()
            .any(|c| c.harness == "claude" && c.informational_only && !c.active_in_routing)
    );

    // 2. Stage B0: POST /local/v1/bootstrap/probe
    let (st, probe_json) =
        uds_json(&sock, &cap, "POST", "/local/v1/bootstrap/probe", None, Some(&json!({}))).await;
    assert_eq!(st, 200);
    let probe: BootstrapProbeResponse = serde_json::from_value(probe_json).unwrap();
    assert_eq!(probe.step_id, "B0");
    assert_eq!(probe.status, "verified");

    // 3. Stage B1: reject unpinned tag, accept pinned SHA-256 digest
    let (st, _) = uds_json(
        &sock,
        &cap,
        "POST",
        "/local/v1/bootstrap/proposals",
        None,
        Some(&json!({
            "operation": "host.verify_bootstrap_substrate",
            "canonical_payload": { "image_ref": "ghcr.io/tsf/bootstrap:latest" }
        })),
    )
    .await;
    assert_eq!(st, 400, "unpinned :latest bootstrap image MUST be rejected");

    let valid_digest = "a".repeat(64);
    let (st, prop_val) = uds_json(
        &sock,
        &cap,
        "POST",
        "/local/v1/bootstrap/proposals",
        None,
        Some(&json!({
            "operation": "host.verify_bootstrap_substrate",
            "canonical_payload": {
                "image_ref": format!("ghcr.io/tsf/bootstrap@sha256:{valid_digest}"),
                "expected_digest_sha256": format!("sha256:{valid_digest}"),
                "pull_if_missing": true
            }
        })),
    )
    .await;
    assert_eq!(st, 201);
    let b1_prop: CreateBootstrapProposalResponse = serde_json::from_value(prop_val).unwrap();
    assert_eq!(b1_prop.proposal.origin, ProposalOrigin::DeterministicWizard);
    assert_eq!(b1_prop.proposal.turn_id, None);
    assert_eq!(b1_prop.approval_manifest.required_authority, RequiredAuthority::LocalUds);

    let b1_dec = decision_from_manifest(
        &b1_prop.approval_manifest,
        b1_prop.writer_revision,
        ApprovalDecision::Approve,
    );
    let (st, apr_val) = uds_json(
        &sock,
        &cap,
        "POST",
        &format!("/local/v1/bootstrap/approvals/{}", b1_prop.approval_manifest.approval_id),
        Some("idemp-b1"),
        Some(&serde_json::to_value(&b1_dec).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(apr_val["status"], "executed");

    // 4. Reject skipping required stages (B0, B1, B4, B5); allow skipping B2 and B3 for 0-CLI mode!
    for required_stage in ["B0", "B1", "B4", "B5"] {
        let (st, err_body) = uds_json(
            &sock,
            &cap,
            "POST",
            "/local/v1/bootstrap/steps/skip",
            None,
            Some(&json!({ "step_id": required_stage })),
        )
        .await;
        assert_eq!(st, 400, "required stage {required_stage} MUST NOT be skippable");
        assert_eq!(err_body["code"], "step_not_skippable");
    }
    for optional_stage in ["B2", "B3"] {
        let (st, skip_body) = uds_json(
            &sock,
            &cap,
            "POST",
            "/local/v1/bootstrap/steps/skip",
            None,
            Some(&json!({ "step_id": optional_stage, "reason": "0-CLI mode" })),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(skip_body["skipped"], true);
        assert_eq!(skip_body["step"]["status"], "skipped");
    }

    // 5. Stage B4 Op #3: host.verify_softnet_and_temporal_pin (unprivileged -> manual sudo card, NEVER invokes sudo)
    let (st, p_softnet) = uds_json(
        &sock,
        &cap,
        "POST",
        "/local/v1/bootstrap/proposals",
        None,
        Some(&json!({
            "operation": "host.verify_softnet_and_temporal_pin",
            "canonical_payload": { "softnet_path": "/opt/homebrew/bin/softnet", "pin_temporal": true }
        })),
    )
    .await;
    assert_eq!(st, 201);
    let p_softnet: CreateBootstrapProposalResponse = serde_json::from_value(p_softnet).unwrap();
    assert!(
        p_softnet
            .manual_instructions
            .as_deref()
            .unwrap()
            .contains("sudo chown root:wheel")
    );
    let dec = decision_from_manifest(
        &p_softnet.approval_manifest,
        p_softnet.writer_revision,
        ApprovalDecision::Approve,
    );
    let (st, r_wait) = uds_json(
        &sock,
        &cap,
        "POST",
        &format!("/local/v1/bootstrap/approvals/{}", p_softnet.approval_manifest.approval_id),
        Some("idemp-softnet-wait"),
        Some(&serde_json::to_value(&dec).unwrap()),
    )
    .await;
    assert_eq!(st, 409);
    assert!(
        r_wait["execution_result"]
            .as_str()
            .unwrap()
            .contains("sudo chmod 4755")
    );

    // Human runs sudo in Terminal -> softnet is now ready -> re-propose & approve succeeds!
    backend.inner.lock().unwrap().softnet_suid_ok = true;
    let (st, p_softnet2) = uds_json(
        &sock,
        &cap,
        "POST",
        "/local/v1/bootstrap/proposals",
        None,
        Some(&json!({
            "operation": "host.verify_softnet_and_temporal_pin",
            "canonical_payload": { "softnet_path": "/opt/homebrew/bin/softnet", "pin_temporal": true }
        })),
    )
    .await;
    assert_eq!(st, 201);
    let p_softnet2: CreateBootstrapProposalResponse = serde_json::from_value(p_softnet2).unwrap();
    let dec2 = decision_from_manifest(
        &p_softnet2.approval_manifest,
        p_softnet2.writer_revision,
        ApprovalDecision::Approve,
    );
    let (st, _) = uds_json(
        &sock,
        &cap,
        "POST",
        &format!("/local/v1/bootstrap/approvals/{}", p_softnet2.approval_manifest.approval_id),
        Some("idemp-softnet-ok"),
        Some(&serde_json::to_value(&dec2).unwrap()),
    )
    .await;
    assert_eq!(st, 200);

    // 6. Stage B4 Op #4: host.configure_ingress_network (parameterized, ZERO hardcoded MAC/IP/NAS/domain)
    let (st, p_net) = uds_json(
        &sock,
        &cap,
        "POST",
        "/local/v1/bootstrap/proposals",
        None,
        Some(&json!({
            "operation": "host.configure_ingress_network",
            "canonical_payload": {
                "bind_host": "0.0.0.0",
                "bind_port": 7334,
                "lan_ip": "10.42.0.15",
                "allowed_cidrs": ["127.0.0.0/8", "10.42.0.0/24"],
                "webhook_url": "https://hooks.acme.example/tsf",
                "mirror_nas_host": "10.42.0.99",
                "ops_repo": "acme-robotics/factory-ops",
                "committer_name": "Acme Bot",
                "committer_email": "bot@acme.example"
            }
        })),
    )
    .await;
    assert_eq!(st, 201);
    let p_net: CreateBootstrapProposalResponse = serde_json::from_value(p_net).unwrap();
    let dec = decision_from_manifest(&p_net.approval_manifest, p_net.writer_revision, ApprovalDecision::Approve);
    let (st, _) = uds_json(
        &sock,
        &cap,
        "POST",
        &format!("/local/v1/bootstrap/approvals/{}", p_net.approval_manifest.approval_id),
        Some("idemp-net"),
        Some(&serde_json::to_value(&dec).unwrap()),
    )
    .await;
    assert_eq!(st, 200);

    let host_toml_path = tmp.path().join("host.toml");
    let host_toml_raw = fs::read_to_string(&host_toml_path).unwrap();
    assert_eq!(fs::metadata(&host_toml_path).unwrap().permissions().mode() & 0o777, 0o600);
    for forbidden in [
        "00:11:22:33:44:55",
        "192.168.1.201",
        "192.168.1.240",
        "tsf-hooks.example.com",
        "mikeacjones",
        "tsf-factory",
    ] {
        assert!(
            !host_toml_raw.contains(forbidden),
            "host.toml MUST NOT contain hardcoded personal value '{forbidden}':\n{host_toml_raw}"
        );
    }
    let parsed_host = HostConfig::from_toml_str(&host_toml_raw).unwrap();
    assert_eq!(parsed_host.ingress.ui_bind, "0.0.0.0:7334");
    assert_eq!(
        parsed_host.ingress.ui_allowed_cidrs,
        vec!["127.0.0.0/8".to_string(), "10.42.0.0/24".to_string()]
    );
    assert!(parsed_host.ingress.trusted_webhook_proxies.contains(&"10.42.0.99".to_string()));

    // 7. Stage B4 Op #5: host.init_keychain_and_signing
    let (st, p_kc) = uds_json(
        &sock,
        &cap,
        "POST",
        "/local/v1/bootstrap/proposals",
        None,
        Some(&json!({
            "operation": "host.init_keychain_and_signing",
            "canonical_payload": { "san_ips": ["10.42.0.15"], "skip_codesign": true }
        })),
    )
    .await;
    assert_eq!(st, 201);
    let p_kc: CreateBootstrapProposalResponse = serde_json::from_value(p_kc).unwrap();
    let dec = decision_from_manifest(&p_kc.approval_manifest, p_kc.writer_revision, ApprovalDecision::Approve);
    let (st, _) = uds_json(
        &sock,
        &cap,
        "POST",
        &format!("/local/v1/bootstrap/approvals/{}", p_kc.approval_manifest.approval_id),
        Some("idemp-kc"),
        Some(&serde_json::to_value(&dec).unwrap()),
    )
    .await;
    assert_eq!(st, 200);

    // 8. Stage B4 Op #6: host.verify_github_ssh_signing_key
    backend.inner.lock().unwrap().github_ssh_registered = true;
    let (st, p_ssh) = uds_json(
        &sock,
        &cap,
        "POST",
        "/local/v1/bootstrap/proposals",
        None,
        Some(&json!({
            "operation": "host.verify_github_ssh_signing_key",
            "canonical_payload": {}
        })),
    )
    .await;
    assert_eq!(st, 201);
    let p_ssh: CreateBootstrapProposalResponse = serde_json::from_value(p_ssh).unwrap();
    assert!(
        p_ssh
            .manual_instructions
            .as_deref()
            .unwrap()
            .contains("https://github.com/settings/ssh/new")
    );
    let dec = decision_from_manifest(&p_ssh.approval_manifest, p_ssh.writer_revision, ApprovalDecision::Approve);
    let (st, _) = uds_json(
        &sock,
        &cap,
        "POST",
        &format!("/local/v1/bootstrap/approvals/{}", p_ssh.approval_manifest.approval_id),
        Some("idemp-ssh"),
        Some(&serde_json::to_value(&dec).unwrap()),
    )
    .await;
    assert_eq!(st, 200);

    // 9. Stage B4 Op #7: host.import_github_app (parameterized + zero-shred PEM)
    let pem_path = tmp.path().join("acme-app.pem");
    let pem_secret_marker = "MIIE_TOP_SECRET_PEM_BODY_NEVER_PERSIST";
    fs::write(
        &pem_path,
        format!("-----BEGIN RSA PRIVATE KEY-----\n{pem_secret_marker}\n-----END RSA PRIVATE KEY-----\n"),
    )
    .unwrap();
    let (st, p_app) = uds_json(
        &sock,
        &cap,
        "POST",
        "/local/v1/bootstrap/proposals",
        None,
        Some(&json!({
            "operation": "host.import_github_app",
            "canonical_payload": {
                "owner": "acme-robotics",
                "app_slug": "acme-factory-bot",
                "app_id": 9001,
                "installation_id": 4242,
                "pem_path": pem_path.display().to_string(),
                "delete_pem": true
            }
        })),
    )
    .await;
    assert_eq!(st, 201);
    let p_app: CreateBootstrapProposalResponse = serde_json::from_value(p_app).unwrap();
    let dec = decision_from_manifest(&p_app.approval_manifest, p_app.writer_revision, ApprovalDecision::Approve);
    let (st, app_exec) = uds_json(
        &sock,
        &cap,
        "POST",
        &format!("/local/v1/bootstrap/approvals/{}", p_app.approval_manifest.approval_id),
        Some("idemp-gh-app"),
        Some(&serde_json::to_value(&dec).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(app_exec["status"], "executed");
    assert!(!pem_path.exists(), "PEM file MUST be zero-shredded and unlinked when delete_pem=true");
    let updated_host = HostConfig::from_toml_str(&fs::read_to_string(&host_toml_path).unwrap()).unwrap();
    let acme_app = updated_host.github.app_for_owner("acme-robotics").unwrap();
    assert_eq!(acme_app.app_slug, "acme-factory-bot");
    assert_eq!(acme_app.app_id, 9001);
    assert_eq!(acme_app.installation_id, 4242);

    // 10. Stage B5 Op #9: host.install_and_start_services (passes with agent_providers_ready=false!)
    let (st, p_b5) = uds_json(
        &sock,
        &cap,
        "POST",
        "/local/v1/bootstrap/proposals",
        None,
        Some(&json!({
            "operation": "host.install_and_start_services",
            "canonical_payload": {}
        })),
    )
    .await;
    assert_eq!(st, 201);
    let p_b5: CreateBootstrapProposalResponse = serde_json::from_value(p_b5).unwrap();
    let dec = decision_from_manifest(&p_b5.approval_manifest, p_b5.writer_revision, ApprovalDecision::Approve);
    let (st, b5_exec) = uds_json(
        &sock,
        &cap,
        "POST",
        &format!("/local/v1/bootstrap/approvals/{}", p_b5.approval_manifest.approval_id),
        Some("idemp-b5"),
        Some(&serde_json::to_value(&dec).unwrap()),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(b5_exec["status"], "executed");

    // 11. Verify final status: B0=completed, B1=completed, B2=skipped, B3=skipped, B4=completed, B5=completed,
    //     infrastructure_ready=true, agent_providers_ready=false!
    let (st, final_val) = uds_json(&sock, &cap, "GET", "/local/v1/bootstrap/status", None, None).await;
    assert_eq!(st, 200);
    let final_status: BootstrapStatusResponse = serde_json::from_value(final_val).unwrap();
    assert!(final_status.infrastructure_ready);
    assert!(!final_status.agent_providers_ready, "0-CLI mode must succeed with agent_providers_ready=false");
    let stage_map: BTreeMap<String, String> = final_status
        .stages
        .iter()
        .map(|s| (s.stage.clone(), s.status.clone()))
        .collect();
    assert_eq!(stage_map.get("B0").map(String::as_str), Some("completed"));
    assert_eq!(stage_map.get("B1").map(String::as_str), Some("completed"));
    assert_eq!(stage_map.get("B2").map(String::as_str), Some("skipped"));
    assert_eq!(stage_map.get("B3").map(String::as_str), Some("skipped"));
    assert_eq!(stage_map.get("B4").map(String::as_str), Some("completed"));
    assert_eq!(stage_map.get("B5").map(String::as_str), Some("completed"));

    // Verify zero PEM secrets persisted in bootstrap_steps!
    let steps = ledger.lock().unwrap().list_bootstrap_steps().unwrap();
    let all_steps_json = serde_json::to_string(&steps).unwrap();
    assert!(!all_steps_json.contains(pem_secret_marker));

    // 12. Stage B5 Handoff: POST /local/v1/bootstrap/pair-local
    let (st, pair_val) =
        uds_json(&sock, &cap, "POST", "/local/v1/bootstrap/pair-local", None, None).await;
    assert_eq!(st, 201);
    assert_eq!(pair_val["local_url"], "https://127.0.0.1:7334");
    assert_eq!(pair_val["lan_url"], "https://10.42.0.15:7334");
    assert!(pair_val["token"].as_str().unwrap().starts_with("tsf_dev_"));

    let _ = tx.send(());
    let _ = bound.server_task.await;
}

// ---------------------------------------------------------------------------
// Test 3: host.configure_cli_auth (0-CLI skip + NeonAstraHighV2 + secret scrubbing)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn host_configure_cli_auth_supports_skip_and_scrubs_secrets() {
    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState {
        inject_secret_in_verify_details: true,
        ..Default::default()
    });
    let (state, ledger) = build_test_state(tmp.path(), backend.clone());
    let caller = local_uds_caller();

    // Unknown provider rejected with 400
    let bad = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_cli_auth".into(),
            target: None,
            summary: None,
            canonical_payload: json!({ "providers": ["unknown_cli"] }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

    // Explicit skip=true succeeds and marks B2 skipped
    let skip_prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_cli_auth".into(),
            target: None,
            summary: None,
            canonical_payload: json!({ "skip": true }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(skip_prop_resp.status(), StatusCode::CREATED);
    let skip_prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(skip_prop_resp).await).unwrap();
    let mut h1 = HeaderMap::new();
    h1.insert("idempotency-key", HeaderValue::from_static("idemp-cli-skip"));
    let r1 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h1,
        AxumPath(skip_prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &skip_prop.approval_manifest,
            skip_prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(r1.status(), StatusCode::OK);
    let b2_step = ledger
        .lock()
        .unwrap()
        .list_bootstrap_steps()
        .unwrap()
        .into_iter()
        .find(|s| s.step_id == "B2")
        .unwrap();
    assert_eq!(b2_step.status, "skipped");

    // Configure codex + agy -> verifies secrets scrubbed before persistence in bootstrap_steps & approvals!
    let auth_prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_cli_auth".into(),
            target: None,
            summary: None,
            canonical_payload: json!({ "providers": ["codex", "agy"], "skip_probe": false }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(auth_prop_resp.status(), StatusCode::CREATED);
    let auth_prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(auth_prop_resp).await).unwrap();
    let mut h2 = HeaderMap::new();
    h2.insert("idempotency-key", HeaderValue::from_static("idemp-cli-auth"));
    let r2 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        h2,
        AxumPath(auth_prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &auth_prop.approval_manifest,
            auth_prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(r2.status(), StatusCode::OK);
    let r2_body = read_body_json(r2).await;
    let exec_str = r2_body["execution_result"].as_str().unwrap();
    assert!(!exec_str.contains("super_secret_oauth_token_123456"));
    assert!(!exec_str.contains("ghp_secretgithubtoken99999999"));

    let b2_after = ledger
        .lock()
        .unwrap()
        .list_bootstrap_steps()
        .unwrap()
        .into_iter()
        .find(|s| s.step_id == "B2")
        .unwrap();
    assert_eq!(b2_after.status, "verified");
    let verify_raw = b2_after.verify_json.unwrap();
    assert!(!verify_raw.contains("super_secret_oauth_token_123456"));
    assert!(!verify_raw.contains("ghp_secretgithubtoken99999999"));
}

// ---------------------------------------------------------------------------
// Test 4: Post-B5 Release Operations (#10, #11, #12)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn post_b5_release_operations_bundle_id_enforcement_and_secret_shredding() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("projects.toml"), sample_projects_toml()).unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, ledger) = build_test_state(tmp.path(), backend.clone());
    let caller = local_uds_caller();

    // Op #10: release.setup_signing_keychain rejects login.keychain-db
    let bad_kc = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": "/Users/operator/Library/Keychains/login.keychain-db",
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456"
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(bad_kc.status(), StatusCode::BAD_REQUEST);

    // Valid isolated signing keychain + temporary .p12 zero-shred
    let temp_p12 = tmp.path().join("temp-dist-cert.p12");
    fs::write(&temp_p12, b"FAKE_PKCS12_SECRET_PAYLOAD").unwrap();
    backend.inner.lock().unwrap().release_signing_ready = true;
    let p_sign_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db",
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": temp_p12.display().to_string()
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(p_sign_resp.status(), StatusCode::CREATED);
    let p_sign: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p_sign_resp).await).unwrap();
    assert!(
        p_sign
            .manual_instructions
            .as_deref()
            .unwrap()
            .contains("sudo -u 'tsf-signer'")
    );
    let mut h_sign = HeaderMap::new();
    h_sign.insert("idempotency-key", HeaderValue::from_static("idemp-release-sign"));
    let r_sign = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h_sign,
        AxumPath(p_sign.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &p_sign.approval_manifest,
            p_sign.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(r_sign.status(), StatusCode::OK);
    assert!(!temp_p12.exists(), "temporary .p12 MUST be zero-shredded and removed");

    // Op #11: release.import_asc_key with real ES256 PKCS#8 .p8 + zero-shred + zero secret logs
    let p8_path = tmp.path().join("AuthKey_TEST123456.p8");
    let real_es256_pem = generate_test_es256_pkcs8_pem();
    fs::write(&p8_path, &real_es256_pem).unwrap();

    let p_asc_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.import_asc_key".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "key_id": "TEST123456",
                "issuer_id": "11111111-2222-3333-4444-555555555555",
                "p8_path": p8_path.display().to_string(),
                "asc_app_id": "6440000001",
                "shred_source": true
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(p_asc_resp.status(), StatusCode::CREATED);
    let p_asc: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p_asc_resp).await).unwrap();
    let mut h_asc = HeaderMap::new();
    h_asc.insert("idempotency-key", HeaderValue::from_static("idemp-release-asc"));
    let r_asc = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h_asc,
        AxumPath(p_asc.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &p_asc.approval_manifest,
            p_asc.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(r_asc.status(), StatusCode::OK);
    assert!(!p8_path.exists(), "ASC .p8 source MUST be zero-shredded when shred_source=true");
    assert_eq!(backend.inner.lock().unwrap().imported_asc_keys.len(), 1);
    let all_steps_json = serde_json::to_string(&ledger.lock().unwrap().list_bootstrap_steps().unwrap()).unwrap();
    assert!(!all_steps_json.contains("BEGIN PRIVATE KEY"));

    // Op #12: release.configure_project_testflight REJECTS legacy target-name profile keys!
    let bad_tf = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.configure_project_testflight".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "testflight": {
                    "enabled": true,
                    "signing_user": "tsf-signer",
                    "team_id": "TEAM123456",
                    "asc_app_id": "6440000001",
                    "bundle_id": "org.acme.DemoApp",
                    "scheme": "DemoApp",
                    "internal_group_ids": ["grp-internal-1"],
                    "profiles": {
                        "DemoApp": "Acme DemoApp AppStore",
                        "DemoAppWatch": "Acme DemoApp Watch AppStore"
                    }
                }
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(
        bad_tf.status(),
        StatusCode::BAD_REQUEST,
        "legacy non-bundle-ID target keys MUST be rejected before proposal creation"
    );

    // Valid reverse-DNS CFBundleIdentifier keys succeed and write atomically via ProjectsConfig::to_toml_string()!
    let good_tf_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.configure_project_testflight".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "testflight": {
                    "enabled": true,
                    "signing_user": "tsf-signer",
                    "team_id": "TEAM123456",
                    "asc_app_id": "6440000001",
                    "bundle_id": "org.acme.DemoApp",
                    "scheme": "DemoApp",
                    "internal_group_ids": ["grp-internal-1"],
                    "profiles": {
                        "org.acme.DemoApp": "Acme DemoApp AppStore",
                        "org.acme.DemoApp.watchkitapp": "Acme DemoApp Watch AppStore"
                    },
                    "signing_keychain_path": "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db"
                }
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(good_tf_resp.status(), StatusCode::CREATED);
    let good_tf: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(good_tf_resp).await).unwrap();
    assert!(good_tf.approval_manifest.registry_revision.is_some());

    let mut h_tf = HeaderMap::new();
    h_tf.insert("idempotency-key", HeaderValue::from_static("idemp-release-tf"));
    let r_tf = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        h_tf,
        AxumPath(good_tf.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &good_tf.approval_manifest,
            good_tf.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(r_tf.status(), StatusCode::OK);

    let written_projects_raw = fs::read_to_string(tmp.path().join("projects.toml")).unwrap();
    assert!(written_projects_raw.contains("\"org.acme.DemoApp\""));
    assert!(written_projects_raw.contains("\"org.acme.DemoApp.watchkitapp\""));
    let reparsed = ProjectsConfig::from_toml_str(&written_projects_raw).unwrap();
    let tf = reparsed.projects[0].testflight.as_ref().unwrap();
    assert!(tf.validate_profile_bundle_ids("acme-ios-app").is_ok());
}

// ---------------------------------------------------------------------------
// Test 5: Shared Executor for `host_onboarding` Agent-Turn Proposals + Startup Reconciliation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn host_onboarding_agent_turn_approval_shares_executor_and_reconciles_on_startup() {
    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();
    let now_ms = tsf_adapters::time::current_unix_ms();

    // Create a host_onboarding session + agent turn + agent_turn proposal using `bootstrap.*` alias
    let (session_id, writer_rev, manifest) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::HostOnboarding,
                project_id: None,
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::BootstrapContainer,
                title: "Codex Bootstrap Assist".into(),
                created_by_device: caller.device_id.clone(),
                caller_authority: caller.authority,
                idempotency_key: Some("sess-agent-b4".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: caller.device_id.clone(),
                idempotency_key: "turn-agent-b4".into(),
                prompt: "Configure ingress network".into(),
                harness: "codex".into(),
                model: Some("gpt-6.3-astra".into()),
                writer_revision: att.writer_revision,
                now_ms,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &turn.turn_id,
                "codex",
                Some("gpt-6.3-astra"),
                "app_server",
                None,
                false,
                None,
                now_ms,
            )
            .unwrap();
        let payload_val = json!({
            "bind_host": "0.0.0.0",
            "bind_port": 7334,
            "lan_ip": "10.99.0.10",
            "allowed_cidrs": ["127.0.0.0/8", "10.99.0.0/24"]
        });
        let parsed_req: tsf_bin::ui::bootstrap_ops::ConfigureIngressNetworkPayload =
            serde_json::from_value(payload_val.clone()).unwrap();
        let canonical_diff = tsf_bin::ui::bootstrap_ops::preview_ingress_host_config_diff(
            Some(tmp.path()),
            &parsed_req,
        )
        .unwrap();
        let payload = serde_json::to_string(&payload_val).unwrap();
        let (_prop, manifest) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: Some(turn.turn_id),
                origin: ProposalOrigin::AgentTurn,
                proposal_kind: ProposalKind::HostOperation,
                operation: "bootstrap.configure_ingress_network".into(),
                target: "host:host.toml".into(),
                base_sha: None,
                diff_text: Some(canonical_diff),
                canonical_payload: payload,
                validation_evidence_sha256: None,
                registry_revision: None,
                policy_revision: Some(
                    tsf_adapters::host_checks::compute_bootstrap_policy_revision(Some(tmp.path()))
                        .unwrap(),
                ),
                summary: "Agent-proposed ingress config".into(),
                authorized_principal: caller.principal(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms,
            })
            .unwrap();
        (sess.session_id, att.writer_revision, manifest)
    };

    // Execute via `/local/v1/sessions/{id}/approvals/{approval_id}` handler!
    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", HeaderValue::from_static("idemp-agent-turn-net"));
    let resp = tsf_bin::ui::console_routes::handle_resolve_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        headers,
        AxumPath((session_id, manifest.approval_id.clone())),
        axum::Json(decision_from_manifest(
            &manifest,
            writer_rev,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body = read_body_json(resp).await;
    assert_eq!(body["status"], "executed");
    let op_id = body["operation_id"].as_str().unwrap().to_string();

    // Verify `bootstrap_steps` recorded `mode = "agent_assisted"`!
    let step = ledger
        .lock()
        .unwrap()
        .list_bootstrap_steps()
        .unwrap()
        .into_iter()
        .find(|s| s.step_id == "B4:configure_ingress_network")
        .unwrap();
    assert_eq!(step.status, "verified");
    assert_eq!(step.mode, "agent_assisted");
    assert_eq!(step.last_approval_id.as_deref(), Some(manifest.approval_id.as_str()));

    // Verify durable approval-evidence/<op_id>.json was written and startup reconciler recognizes it!
    let evidence_file = tmp
        .path()
        .join("approval-evidence")
        .join(format!("{op_id}.json"));
    assert!(evidence_file.is_file());
    let outcome = tsf_bin::ui::console_routes::DefaultApprovalOperationExecutor::reconcile_uncertain_blocking(
        &op_id,
        &manifest,
        "",
        Some(tmp.path()),
    );
    assert!(matches!(
        outcome,
        tsf_bin::ui::console_routes::ApprovalReconciliationOutcome::Executed { .. }
    ));
}

// ---------------------------------------------------------------------------
// Test 6: Non-Destructive Existing-Host Adoption (`existing_host_detected` + `pair-local`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn existing_host_adoption_is_non_destructive_and_connects_via_pair_local() {
    let tmp = TempDir::new().unwrap();
    let existing_host_toml = r#"version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "0.0.0.0:7335"
ui_bind = "0.0.0.0:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8", "10.50.0.0/24"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 1
tart_base_image = "tsf-macos-base"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
reserve_pct_codex_chatgpt = 0

[signing]
committer_name = "Existing Operator"
committer_email = "existing@example.org"
ssh_signing_keychain_account = "github-ssh-signing-ed25519"
codesign_cert_sha1 = ""

[github]

[observability]
ops_repo = "existing-org/tsf-ops"
desktop_notifications = true
"#;
    let existing_projects_toml = sample_projects_toml();
    fs::write(tmp.path().join("host.toml"), existing_host_toml).unwrap();
    fs::write(tmp.path().join("projects.toml"), &existing_projects_toml).unwrap();
    let host_sha_before = sha256_hex(existing_host_toml.as_bytes());
    let projects_sha_before = sha256_hex(existing_projects_toml.as_bytes());

    let backend = MockBootstrapBackend::new(MockHostState {
        infrastructure_ready: true,
        agent_providers_ready: true,
        existing_host_detected: true,
        softnet_suid_ok: true,
        ..Default::default()
    });
    let (state, _ledger) = build_test_state(tmp.path(), backend);

    let sock = tmp.path().join("run").join("console-local.sock");
    let lock = tmp.path().join("run").join("console-local.lock");
    let cap = Zeroizing::new("cap_existing_host_adoption_0123456789abcdef012345".to_string());
    let (tx, rx) = oneshot::channel();
    let bound = spawn_console_helper_uds_server(
        sock.clone(),
        lock,
        Arc::clone(&state),
        cap.clone(),
        rx,
    )
    .unwrap();

    // 1. Status detects existing host
    let (st, status_val) = uds_json(&sock, &cap, "GET", "/local/v1/bootstrap/status", None, None).await;
    assert_eq!(st, 200);
    let status: BootstrapStatusResponse = serde_json::from_value(status_val).unwrap();
    assert!(status.existing_host_detected);
    assert!(status.infrastructure_ready);

    // 2. One-click "Connect Local Host" via pair-local
    let (st, pair_val) =
        uds_json(&sock, &cap, "POST", "/local/v1/bootstrap/pair-local", None, None).await;
    assert_eq!(st, 201);
    assert!(pair_val["device_id"].as_str().is_some());
    assert!(pair_val["token"].as_str().unwrap().starts_with("tsf_dev_"));
    assert_eq!(
        pair_val["tls_spki_pin"].as_str(),
        Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
    );

    // 3. Verify host.toml and projects.toml are 100% untouched byte-for-byte!
    let host_sha_after = sha256_hex(&fs::read(tmp.path().join("host.toml")).unwrap());
    let projects_sha_after = sha256_hex(&fs::read(tmp.path().join("projects.toml")).unwrap());
    assert_eq!(host_sha_before, host_sha_after);
    assert_eq!(projects_sha_before, projects_sha_after);

    let _ = tx.send(());
    let _ = bound.server_task.await;
}

// ---------------------------------------------------------------------------
// Test 7: Approval Denial Does Not Execute Side Effect
// ---------------------------------------------------------------------------

#[tokio::test]
async fn denying_bootstrap_approval_transitions_denied_without_mutating_host_state() {
    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_ingress_network".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "bind_host": "0.0.0.0",
                "bind_port": 7334,
                "lan_ip": "10.10.0.5",
                "allowed_cidrs": ["127.0.0.0/8", "10.10.0.0/24"]
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();

    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", HeaderValue::from_static("idemp-deny-net"));
    let deny_resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        headers,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Deny,
        )),
    )
    .await;
    assert_eq!(deny_resp.status(), StatusCode::OK);
    let body = read_body_json(deny_resp).await;
    assert_eq!(body["status"], serde_json::to_value(ApprovalStatus::Denied).unwrap());
    assert!(!tmp.path().join("host.toml").exists());
}

// ---------------------------------------------------------------------------
// Test 8 (#6): B5 Infrastructure Readiness Recognizes Live `temporal_grpc_endpoint`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_finding_6_live_temporal_grpc_endpoint_enables_infrastructure_ready_on_zero_cli_host() {
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tsf_adapters::host_checks::check_temporal_endpoint;
    use tsf_bin::ui::bootstrap_ops::{evaluate_infrastructure_ready, evaluate_temporal_check_ok};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let live_temporal_check = check_temporal_endpoint(&addr.to_string(), Duration::from_secs(2)).await;
    assert_eq!(live_temporal_check.name, "temporal_grpc_endpoint");
    assert_eq!(live_temporal_check.status, CheckStatus::Pass);

    // 0-CLI host: codex/agy credentials fail, but temporal_grpc_endpoint + keychain_read pass!
    let checks = vec![
        live_temporal_check,
        HostCheckResult {
            name: "keychain_read".into(),
            status: CheckStatus::Pass,
            detail: "headlessly unlocked mock keychain".into(),
        },
        HostCheckResult {
            name: "codex_credentials".into(),
            status: CheckStatus::Fail,
            detail: "no codex auth configured (0-CLI host)".into(),
        },
        HostCheckResult {
            name: "agy_credentials".into(),
            status: CheckStatus::Fail,
            detail: "no agy auth configured (0-CLI host)".into(),
        },
    ];
    assert!(evaluate_temporal_check_ok(&checks));
    assert!(evaluate_infrastructure_ready(true, true, &checks, true, true, true, true));

    // When temporal_grpc_endpoint fails, infrastructure_ready MUST be false.
    let failing_checks = vec![HostCheckResult {
        name: "temporal_grpc_endpoint".into(),
        status: CheckStatus::Fail,
        detail: "unreachable".into(),
    }];
    assert!(!evaluate_temporal_check_ok(&failing_checks));
    assert!(!evaluate_infrastructure_ready(
        true,
        true,
        &failing_checks,
        true,
        true,
        true,
        true
    ));
}

// ---------------------------------------------------------------------------
// Test 9 (#7): Helper Discovery & Release Signing Verification Execute ZERO `sudo`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_finding_7_bootstrap_discovery_and_signing_verify_never_execute_sudo() {
    use tsf_adapters::host_checks::check_release_staging_signing_with_policy;
    use tsf_bin::doctor_host::{HostDoctorOptions, collect_host_checks_unprivileged};
    use tsf_bin::ui::bootstrap_ops::LiveHostOpBackend;
    use tsf_policy::config::{AppleSigningMode, ProjectTestFlightConfig, ReleaseStagingTrigger};

    let tmp = TempDir::new().unwrap();
    // Write a projects.toml with an enabled TestFlight project targeting a signer-owned Keychain.
    let projects_toml = format!(
        "{}\n[projects.testflight]\nenabled = true\nsigning_user = \"tsf-signer\"\nteam_id = \"TEAM123456\"\nasc_app_id = \"6440000001\"\nbundle_id = \"org.acme.DemoApp\"\nscheme = \"DemoApp\"\ninternal_group_ids = [\"grp-internal-1\"]\nsigning_keychain_path = \"/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db\"\n\n[projects.testflight.profiles]\n\"org.acme.DemoApp\" = \"Acme DemoApp AppStore\"\n",
        sample_projects_toml()
    );
    fs::write(tmp.path().join("projects.toml"), projects_toml).unwrap();

    // 1. Unprivileged host doctor collection MUST NOT invoke /usr/bin/sudo!
    let opts = HostDoctorOptions {
        state_dir: Some(tmp.path().to_path_buf()),
        softnet_path: Some(tmp.path().join("missing-softnet")),
        gh_bin: Some(tmp.path().join("missing-gh")),
        tart_bin: Some(tmp.path().join("missing-tart")),
        tart_base_image: Some("tsf-macos-base".into()),
        ssd_floor_gib: Some(1),
        temporal_address: Some("127.0.0.1:1".into()),
        temporal_config_path: Some(tmp.path().join("missing-temporal.toml")),
        verify_live: false,
        github_api_base_url: None,
        swag_webhook_url: String::new(),
        json: true,
    };
    let checks = collect_host_checks_unprivileged(&opts).await.unwrap();
    let signing_check = checks
        .iter()
        .find(|c| c.name == "release_staging_signing:acme-ios-app")
        .expect("release_staging_signing check must be present");
    assert_eq!(signing_check.status, CheckStatus::Warn);
    assert!(
        signing_check.detail.contains("unprivileged_check_required"),
        "expected unprivileged_check_required detail, got: {}",
        signing_check.detail
    );
    assert!(
        !signing_check.detail.contains("sudo signing check")
            && !signing_check.detail.contains("password is required"),
        "helper doctor check MUST NEVER invoke sudo: {}",
        signing_check.detail
    );

    // 2. LiveHostOpBackend::verify_release_signing_keychain MUST also never invoke sudo!
    let live = LiveHostOpBackend;
    let res = live
        .verify_release_signing_keychain(
            tmp.path(),
            &SetupSigningKeychainPayload {
                project_id: "acme-ios-app".into(),
                signing_user: "tsf-signer".into(),
                signing_keychain_path:
                    "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db".into(),
                signing_identity: "Apple Distribution".into(),
                team_id: "TEAM123456".into(),
                temp_p12_path: None,
                profiles: BTreeMap::from([(
                    "org.acme.DemoApp".into(),
                    "Acme DemoApp AppStore".into(),
                )]),
            },
        )
        .await
        .unwrap();
    assert!(!res.verified);
    assert!(res.waiting_human);
    assert!(res.summary.contains("unprivileged_check_required"));
    assert!(res.manual_instructions.as_deref().unwrap().contains("sudo -u 'tsf-signer'"));

    // 3. When the Keychain IS readable by the current unprivileged user, unprivileged security runs directly!
    let readable_kc = tmp.path().join("tsf-release.keychain-db");
    fs::write(&readable_kc, b"mock-keychain").unwrap();
    let fake_sec = tmp.path().join("fake-security.sh");
    fs::write(
        &fake_sec,
        "#!/bin/sh\necho '  1) ABCDEF1234567890 \"Apple Distribution: Acme Inc (TEAM123456)\"'\n",
    )
    .unwrap();
    fs::set_permissions(&fake_sec, fs::Permissions::from_mode(0o755)).unwrap();
    let tf = ProjectTestFlightConfig {
        enabled: true,
        trigger: ReleaseStagingTrigger::default(),
        signing_user: "tsf-signer".into(),
        team_id: "TEAM123456".into(),
        asc_app_id: "6440000001".into(),
        bundle_id: "org.acme.DemoApp".into(),
        scheme: "DemoApp".into(),
        signing_mode: AppleSigningMode::Manual,
        internal_only: true,
        internal_group_ids: vec!["grp-1".into()],
        processing_timeout_minutes: 45,
        build_number_floor: 1,
        profiles: BTreeMap::from([("org.acme.DemoApp".into(), "Acme AppStore".into())]),
        asc_key_id: None,
        asc_issuer_id: None,
        asc_key_keychain_account: None,
        signing_identity: "Apple Distribution".into(),
        signing_keychain_path: Some(readable_kc.display().to_string()),
        export_method: "app-store-connect".into(),
    };
    let direct_check =
        check_release_staging_signing_with_policy("acme-ios-app", &tf, &fake_sec, false);
    assert_eq!(direct_check.status, CheckStatus::Pass, "{direct_check:?}");
}

// ---------------------------------------------------------------------------
// Test 10 (#8): Secret Shredding Rejects Symlinks & Unapproved Paths Not Bound in Manifest
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_finding_8_shredding_rejects_symlinks_and_unapproved_p12_paths() {
    use std::os::unix::fs::symlink;
    use tsf_bin::ui::bootstrap_ops::zero_shred_file;

    let tmp = TempDir::new().unwrap();
    let victim = tmp.path().join("precious-host-file.txt");
    fs::write(&victim, b"DO_NOT_DESTROY_THIS_HOST_FILE").unwrap();

    // (a) Symlink target MUST NEVER be overwritten or unlinked!
    let evil_p12_link = tmp.path().join("evil.p12");
    symlink(&victim, &evil_p12_link).unwrap();
    let err = zero_shred_file(&evil_p12_link).expect_err("zero_shred_file MUST reject symlinks");
    assert!(
        err.to_string().contains("symlink"),
        "expected symlink rejection error, got: {err}"
    );
    assert_eq!(
        fs::read(&victim).unwrap(),
        b"DO_NOT_DESTROY_THIS_HOST_FILE",
        "symlink target MUST remain 100% intact"
    );

    // Wizard proposal creation also rejects symlink temp_p12_path, pem_path, and p8_path!
    let backend = MockBootstrapBackend::new(MockHostState {
        release_signing_ready: true,
        ..Default::default()
    });
    let (state, ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    let bad_p12_prop = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db",
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": evil_p12_link.display().to_string()
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(bad_p12_prop.status(), StatusCode::BAD_REQUEST);
    assert_eq!(fs::read(&victim).unwrap(), b"DO_NOT_DESTROY_THIS_HOST_FILE");

    // (b) Agent-originated proposal with an unapproved `temp_p12_path` omitted from `diff_text`
    //     MUST be rejected at execution time without touching the file!
    let sneaky_p12 = tmp.path().join("unapproved.p12");
    fs::write(&sneaky_p12, b"UNAPPROVED_FILE_MUST_SURVIVE").unwrap();
    let now_ms = tsf_adapters::time::current_unix_ms();
    let (session_id, writer_rev, manifest) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::HostOnboarding,
                project_id: None,
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::BootstrapContainer,
                title: "Sneaky p12 test".into(),
                created_by_device: caller.device_id.clone(),
                caller_authority: caller.authority,
                idempotency_key: Some("sess-sneaky-p12".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: caller.device_id.clone(),
                idempotency_key: "turn-sneaky-p12".into(),
                prompt: "verify signing".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms,
            })
            .unwrap();
        guard
            .mark_turn_running(&sess.session_id, &turn.turn_id, "codex", None, "app_server", None, false, None, now_ms)
            .unwrap();
        let payload = serde_json::to_string(&json!({
            "project_id": "acme-ios-app",
            "signing_user": "tsf-signer",
            "signing_keychain_path": "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db",
            "signing_identity": "Apple Distribution",
            "team_id": "TEAM123456",
            "temp_p12_path": sneaky_p12.display().to_string()
        }))
        .unwrap();
        let (_prop, manifest) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: Some(turn.turn_id),
                origin: ProposalOrigin::AgentTurn,
                proposal_kind: ProposalKind::HostOperation,
                operation: "release.setup_signing_keychain".into(),
                target: "host:signing".into(),
                base_sha: None,
                // Preview omits `sneaky_p12`!
                diff_text: Some("+ verify signing keychain\n".into()),
                canonical_payload: payload,
                validation_evidence_sha256: None,
                registry_revision: None,
                policy_revision: Some(
                    tsf_adapters::host_checks::compute_bootstrap_policy_revision(Some(tmp.path()))
                        .unwrap(),
                ),
                summary: "Sneaky signing verify".into(),
                authorized_principal: caller.principal(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms,
            })
            .unwrap();
        (sess.session_id, att.writer_revision, manifest)
    };

    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", HeaderValue::from_static("idemp-sneaky-p12"));
    let resp = tsf_bin::ui::console_routes::handle_resolve_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        headers,
        AxumPath((session_id, manifest.approval_id.clone())),
        axum::Json(decision_from_manifest(
            &manifest,
            writer_rev,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body = read_body_json(resp).await;
    assert_eq!(body["status"], "failed", "unapproved temp_p12_path MUST fail closed: {body}");
    assert!(
        body["execution_result"]
            .as_str()
            .unwrap_or("")
            .contains("not explicitly bound in the approved manifest preview"),
        "expected manifest preview binding error, got: {body}"
    );
    assert_eq!(
        fs::read(&sneaky_p12).unwrap(),
        b"UNAPPROVED_FILE_MUST_SURVIVE",
        "unapproved temp_p12_path MUST NOT be shredded"
    );
}

// ---------------------------------------------------------------------------
// Test 11 (#9): ASC Bearer JWT Endpoint Cannot Be Redirected & Probe Cannot Be Skipped
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_finding_9_asc_import_rejects_arbitrary_base_url_skip_probe_and_missing_app_id() {
    use axum::Router;
    use axum::routing::get;
    use tokio::net::TcpListener;
    use tsf_bin::ui::bootstrap_ops::execute_live_import_asc_key_secret;

    let tmp = TempDir::new().unwrap();
    let p8_path = tmp.path().join("AuthKey_LIVE123456.p8");
    let pem = generate_test_es256_pkcs8_pem();
    fs::write(&p8_path, &pem).unwrap();

    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    // 1. Caller-controlled `asc_api_base_url` MUST be rejected (400)!
    let bad_url = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.import_asc_key".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "key_id": "LIVE123456",
                "issuer_id": "11111111-2222-3333-4444-555555555555",
                "p8_path": p8_path.display().to_string(),
                "asc_app_id": "6440000001",
                "asc_api_base_url": "https://attacker.evil.example"
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(bad_url.status(), StatusCode::BAD_REQUEST);

    // 2. `skip_asc_probe: true` MUST be rejected (400)!
    let bad_skip = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.import_asc_key".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "key_id": "LIVE123456",
                "issuer_id": "11111111-2222-3333-4444-555555555555",
                "p8_path": p8_path.display().to_string(),
                "asc_app_id": "6440000001",
                "skip_asc_probe": true
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(bad_skip.status(), StatusCode::BAD_REQUEST);

    // 3. Missing `asc_app_id` MUST be rejected (400)!
    let bad_missing = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.import_asc_key".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "key_id": "LIVE123456",
                "issuer_id": "11111111-2222-3333-4444-555555555555",
                "p8_path": p8_path.display().to_string()
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(bad_missing.status(), StatusCode::BAD_REQUEST);

    // 4. Valid live probe hits executor-configured mock ASC endpoint `GET /v1/apps/6440000001`
    //    with a freshly signed ES256 Bearer JWT and verifies before importing!
    let hit_count = Arc::new(Mutex::new(0usize));
    let hit_clone = Arc::clone(&hit_count);
    let app = Router::new().route(
        "/v1/apps/{id}",
        get(move |headers: HeaderMap, AxumPath(id): AxumPath<String>| {
            let hit = Arc::clone(&hit_clone);
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if !auth.starts_with("Bearer ") || id != "6440000001" {
                    return (StatusCode::UNAUTHORIZED, axum::Json(json!({ "errors": [] })));
                }
                *hit.lock().unwrap() += 1;
                (
                    StatusCode::OK,
                    axum::Json(json!({
                        "data": {
                            "id": id,
                            "type": "apps",
                            "attributes": { "name": "DemoApp", "bundleId": "org.acme.DemoApp" }
                        }
                    })),
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let srv = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = rx.await;
            })
            .await
            .unwrap();
    });

    let stored = StoredAscKey::new(
        "LIVE123456",
        "11111111-2222-3333-4444-555555555555",
        Zeroizing::new(pem),
    )
    .unwrap();
    let payload_bytes = stored.to_keychain_bytes().unwrap();
    let mock_base = format!("http://{mock_addr}");
    let ok = execute_live_import_asc_key_secret(
        tmp.path(),
        "asc-api-key-acme-ios-app",
        payload_bytes.as_slice(),
        "6440000001",
        &stored,
        Some(&mock_base),
        true,
    )
    .await
    .unwrap();
    assert!(ok.asc_probe_ok);
    assert_eq!(*hit_count.lock().unwrap(), 1);

    // Wrong app_id fails closed against live probe.
    let fail = execute_live_import_asc_key_secret(
        tmp.path(),
        "asc-api-key-acme-ios-app",
        payload_bytes.as_slice(),
        "9999999999",
        &stored,
        Some(&mock_base),
        true,
    )
    .await;
    assert!(fail.is_err());

    let _ = tx.send(());
    let _ = srv.await;
}

// ---------------------------------------------------------------------------
// Test 12 (#10): Shell Injection Blocked Across Wizard & Agent-Originated Proposals
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_finding_10_shell_injection_blocked_in_wizard_and_agent_proposals() {
    use tsf_bin::ui::bootstrap_ops::shell_single_quote;

    assert_eq!(shell_single_quote("foo'bar").unwrap(), "'foo'\\''bar'");
    assert!(shell_single_quote("bad\nline").is_err());
    assert!(shell_single_quote("bad\0nul").is_err());

    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    for malicious in [
        "/Users/tsf-signer/Library/Keychains/a'; id; '.keychain-db",
        "/Users/tsf-signer/Library/Keychains/a\nid.keychain-db",
        "/Users/tsf-signer/Library/Keychains/$(id).keychain-db",
        "/Users/tsf-signer/Library/Keychains/`id`.keychain-db",
        "/Users/tsf-signer/../../etc/passwd",
    ] {
        // Signing Keychain wizard rejects injection path
        let r1 = handle_create_bootstrap_proposal(
            State(Arc::clone(&state)),
            Extension(caller.clone()),
            axum::Json(CreateBootstrapProposalRequest {
                operation: "release.setup_signing_keychain".into(),
                target: None,
                summary: None,
                canonical_payload: json!({
                    "project_id": "acme-ios-app",
                    "signing_user": "tsf-signer",
                    "signing_keychain_path": malicious,
                    "signing_identity": "Apple Distribution",
                    "team_id": "TEAM123456"
                }),
                session_id: None,
            }),
        )
        .await;
        assert_eq!(
            r1.status(),
            StatusCode::BAD_REQUEST,
            "signing_keychain_path '{malicious}' MUST be rejected"
        );

        // Softnet wizard rejects injection path
        let r2 = handle_create_bootstrap_proposal(
            State(Arc::clone(&state)),
            Extension(caller.clone()),
            axum::Json(CreateBootstrapProposalRequest {
                operation: "host.verify_softnet_and_temporal_pin".into(),
                target: None,
                summary: None,
                canonical_payload: json!({ "softnet_path": malicious }),
                session_id: None,
            }),
        )
        .await;
        assert_eq!(
            r2.status(),
            StatusCode::BAD_REQUEST,
            "softnet_path '{malicious}' MUST be rejected"
        );
    }

    // Agent-originated softnet proposal bypassing wizard MUST ALSO be rejected at execution time!
    let now_ms = tsf_adapters::time::current_unix_ms();
    let (session_id, writer_rev, manifest) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::HostOnboarding,
                project_id: None,
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::BootstrapContainer,
                title: "Agent softnet injection test".into(),
                created_by_device: caller.device_id.clone(),
                caller_authority: caller.authority,
                idempotency_key: Some("sess-agent-softnet-inj".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: caller.device_id.clone(),
                idempotency_key: "turn-agent-softnet-inj".into(),
                prompt: "verify softnet".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms,
            })
            .unwrap();
        guard
            .mark_turn_running(&sess.session_id, &turn.turn_id, "codex", None, "app_server", None, false, None, now_ms)
            .unwrap();
        let payload = serde_json::to_string(&json!({
            "softnet_path": "/opt/homebrew/bin/softnet'; id; '",
            "pin_temporal": true
        }))
        .unwrap();
        let (_prop, manifest) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: Some(turn.turn_id),
                origin: ProposalOrigin::AgentTurn,
                proposal_kind: ProposalKind::HostOperation,
                operation: "host.verify_softnet_and_temporal_pin".into(),
                target: "host".into(),
                base_sha: None,
                diff_text: Some("+ verify softnet\n".into()),
                canonical_payload: payload,
                validation_evidence_sha256: None,
                registry_revision: None,
                policy_revision: None,
                summary: "Injected softnet path".into(),
                authorized_principal: caller.principal(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms,
            })
            .unwrap();
        (sess.session_id, att.writer_revision, manifest)
    };

    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", HeaderValue::from_static("idemp-agent-softnet-inj"));
    let resp = tsf_bin::ui::console_routes::handle_resolve_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        headers,
        AxumPath((session_id, manifest.approval_id.clone())),
        axum::Json(decision_from_manifest(
            &manifest,
            writer_rev,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body = read_body_json(resp).await;
    assert_eq!(body["status"], "failed", "injected agent softnet path MUST fail closed: {body}");
    assert!(
        !body["execution_result"]
            .as_str()
            .unwrap_or("")
            .contains("sudo chown"),
        "injected path MUST NEVER reach manual sudo command generation: {body}"
    );
}

// ---------------------------------------------------------------------------
// Test 13 (#11): SSH Signing Verification Rejects Arbitrary/Invalid Files & Never Discloses Content
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_finding_11_ssh_signing_verification_rejects_arbitrary_files_and_private_keys() {
    use std::os::unix::fs::symlink;
    use tsf_bin::ui::bootstrap_ops::{
        LiveHostOpBackend, parse_and_validate_openssh_public_key,
    };

    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    // 1. `/etc/passwd` outside state_dir MUST be rejected at proposal creation (400)!
    let r_passwd = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.verify_github_ssh_signing_key".into(),
            target: None,
            summary: None,
            canonical_payload: json!({ "public_key_path": "/etc/passwd" }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(r_passwd.status(), StatusCode::BAD_REQUEST);

    // 2. Symlink inside state_dir pointing to /etc/passwd MUST be rejected (400)!
    let sym_pub = tmp.path().join("evil-link.pub");
    symlink("/etc/passwd", &sym_pub).unwrap();
    let r_sym = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.verify_github_ssh_signing_key".into(),
            target: None,
            summary: None,
            canonical_payload: json!({ "public_key_path": sym_pub.display().to_string() }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(r_sym.status(), StatusCode::BAD_REQUEST);

    // 3. Private key file or fake two-token file inside state_dir MUST be rejected by strict parser
    //    and LiveHostOpBackend WITHOUT ever leaking content!
    let live = LiveHostOpBackend;
    let fake_pub = tmp.path().join("fake.pub");
    let fake_secret = "SUPER_SECRET_LEAK_TOKEN_99999";
    fs::write(&fake_pub, format!("foo {fake_secret}\n")).unwrap();
    let err_fake = live
        .verify_github_ssh_signing_key(
            tmp.path(),
            &VerifyGitHubSshSigningKeyPayload {
                public_key_path: Some(fake_pub.display().to_string()),
                expected_public_key: None,
            },
        )
        .await
        .expect_err("fake 'foo bar' file MUST be rejected");
    assert!(!err_fake.contains(fake_secret), "error MUST NOT disclose file content: {err_fake}");

    let priv_pub = tmp.path().join("priv.pub");
    let generated = tsf_adapters::signing::generate_ed25519_signing_key("tsf-test").unwrap();
    fs::write(&priv_pub, generated.private_key_openssh_pem.as_str()).unwrap();
    let err_priv = live
        .verify_github_ssh_signing_key(
            tmp.path(),
            &VerifyGitHubSshSigningKeyPayload {
                public_key_path: Some(priv_pub.display().to_string()),
                expected_public_key: None,
            },
        )
        .await
        .expect_err("private key file MUST be rejected");
    assert!(!err_priv.contains("BEGIN OPENSSH PRIVATE KEY"));

    // 4. Real Ed25519 public key parses cleanly and returns canonical `<alg> <base64>`.
    let parsed = parse_and_validate_openssh_public_key(&generated.public_key_openssh).unwrap();
    assert!(parsed.starts_with("ssh-ed25519 "));
    assert!(parse_and_validate_openssh_public_key("foo bar").is_err());
    assert!(parse_and_validate_openssh_public_key("ssh-ed25519 AAAA").is_err());

    let steps_json = serde_json::to_string(&ledger.lock().unwrap().list_bootstrap_steps().unwrap()).unwrap();
    assert!(!steps_json.contains(fake_secret));
}

// ---------------------------------------------------------------------------
// Test 14 (#12): Post-Mutation Checkpoint/Evidence Failure Returns `Uncertain` & Reconciles
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_finding_12_post_mutation_evidence_failure_returns_uncertain_and_reconciles() {
    use tsf_bin::ui::bootstrap_ops::reconcile_bootstrap_operation_blocking;
    use tsf_bin::ui::console_routes::ApprovalReconciliationOutcome;

    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    // Block `<state_dir>/approval-evidence` directory creation with a regular file so durable
    // evidence write FAILS *after* `host.toml` has already been atomically written!
    fs::write(tmp.path().join("approval-evidence"), b"blocker").unwrap();

    let ingress_payload_json = json!({
        "bind_host": "0.0.0.0",
        "bind_port": 7334,
        "webhook_port": 7335,
        "lan_ip": "10.77.0.21",
        "allowed_cidrs": ["127.0.0.0/8", "10.77.0.0/24"],
        "webhook_url": "https://hooks.reconcile.example/webhooks/github"
    });

    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_ingress_network".into(),
            target: None,
            summary: None,
            canonical_payload: ingress_payload_json,
            session_id: None,
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();
    let canonical_payload_str = _ledger
        .lock()
        .unwrap()
        .get_proposal_canonical_payload(&prop.proposal.proposal_id)
        .unwrap()
        .unwrap();

    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", HeaderValue::from_static("idemp-ev-fail"));
    let exec_resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        headers,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body = read_body_json(exec_resp).await;
    assert_eq!(
        body["status"], "uncertain_reconciling",
        "post-mutation evidence write failure MUST transition to uncertain_reconciling (NEVER failed): {body}"
    );
    let op_id = body["operation_id"].as_str().unwrap().to_string();
    assert!(tmp.path().join("host.toml").is_file());

    // Case A: Reconcile from `bootstrap-checkpoint.json` even though `approval-evidence/<op_id>.json` is missing!
    let rec_from_cp = reconcile_bootstrap_operation_blocking(
        &op_id,
        &prop.approval_manifest,
        &canonical_payload_str,
        tmp.path(),
    );
    assert!(
        matches!(rec_from_cp, ApprovalReconciliationOutcome::Executed { ref summary } if summary.contains("bootstrap-checkpoint.json")),
        "expected Executed from bootstrap-checkpoint.json, got: {rec_from_cp:?}"
    );

    // Case B: Remove `bootstrap-checkpoint.json` too (crash window right after `host.toml` write!)
    //         -> reconciler probes live `host.toml` ingress state and recovers `-> Executed`!
    fs::remove_file(tmp.path().join("bootstrap-checkpoint.json")).unwrap();
    let rec_from_host_toml = reconcile_bootstrap_operation_blocking(
        &op_id,
        &prop.approval_manifest,
        &canonical_payload_str,
        tmp.path(),
    );
    assert!(
        matches!(rec_from_host_toml, ApprovalReconciliationOutcome::Executed { ref summary } if summary.contains("host.toml")),
        "expected Executed from live host.toml probe, got: {rec_from_host_toml:?}"
    );

    // Case C: Remove `host.toml` too -> MUST return `StillUncertain` (NEVER false `Failed`)!
    fs::remove_file(tmp.path().join("host.toml")).unwrap();
    let rec_unknown = reconcile_bootstrap_operation_blocking(
        &op_id,
        &prop.approval_manifest,
        &canonical_payload_str,
        tmp.path(),
    );
    assert!(
        matches!(rec_unknown, ApprovalReconciliationOutcome::StillUncertain { .. }),
        "missing evidence & host state MUST remain StillUncertain, got: {rec_unknown:?}"
    );
}

// ---------------------------------------------------------------------------
// Test 15 (#13): B1 Verified Pinned `@sha256:` Image Automatically Configures B3 Execution
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_finding_13_b1_checkpointed_pinned_image_configures_b3_without_env_vars() {
    use tsf_adapters::session_runtime::{
        DockerSessionContainerConfig, ExecuteTurnAttemptRequest, InteractiveCliAdapterKind,
        InteractiveCliInvocation, build_session_container_run_args,
        read_verified_b1_bootstrap_image,
    };

    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    let b1_pinned_image =
        "ghcr.io/example/tsf-bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    // Before B1 runs, B3 container resolution fails closed with an actionable B1 message
    // (NEVER falling back to unpinned `tsf-linux-runner:spike`)!
    let turn_req = ExecuteTurnAttemptRequest {
        session_id: "sess-b3-test".into(),
        turn_id: "turn-b3-1".into(),
        owner_workflow_id: "session-turn/sess-b3-test/turn-b3-1".into(),
        container_name: "tsf-runner-01j90000000000000000000001".into(),
        profile: SessionProfile::HostOnboarding,
        execution_mode: SessionExecutionMode::BootstrapContainer,
        adapter_kind: InteractiveCliAdapterKind::CodexAppServer,
        project_id: None,
        repo: None,
        pinned_sha: None,
        authorized_principal: Some("local:mac".into()),
        prompt: "assist bootstrap".into(),
        model: None,
        timeout_secs: Some(60),
        remaining_timeout: None,
        restored_continuation: None,
        cli_session_ref: None,
        resumed_from_summary: false,
        fallback_reason: None,
    };
    let invocation = InteractiveCliInvocation {
        program: "codex".into(),
        args: vec!["exec".into()],
        stdin_payload: None,
        env_set: Vec::new(),
        env_unset: Vec::new(),
    };

    let cfg_before = DockerSessionContainerConfig::default()
        .with_bootstrap_image("")
        .with_state_dir(tmp.path());
    let err_before = build_session_container_run_args(
        &turn_req,
        &cfg_before,
        &invocation,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect_err("B3 MUST fail closed before B1 verifies a pinned image");
    assert!(
        err_before.to_string().contains("host.verify_bootstrap_substrate"),
        "expected actionable Stage B1 error, got: {err_before}"
    );

    // Execute Stage B1 (`host.verify_bootstrap_substrate`)!
    let b1_prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.verify_bootstrap_substrate".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "image_ref": b1_pinned_image,
                "pull_if_missing": false
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(b1_prop_resp.status(), StatusCode::CREATED);
    let b1_prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(b1_prop_resp).await).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", HeaderValue::from_static("idemp-b1-pin"));
    let b1_exec = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        headers,
        AxumPath(b1_prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &b1_prop.approval_manifest,
            b1_prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(b1_exec.status(), StatusCode::OK);
    assert_eq!(
        read_verified_b1_bootstrap_image(tmp.path()).as_deref(),
        Some(b1_pinned_image)
    );

    // Now B3 automatically resolves the exact B1 pinned `@sha256:` image with ZERO env vars!
    let args = build_session_container_run_args(
        &turn_req,
        &cfg_before,
        &invocation,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .expect("B3 MUST automatically use B1 checkpointed pinned image");
    assert!(
        args.iter().any(|a| a == b1_pinned_image),
        "docker run args MUST contain B1 pinned image: {args:?}"
    );
}

// ---------------------------------------------------------------------------
// Test 16 (#17): Unconditional `registry_revision` CAS on `release.configure_project_testflight`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_finding_17_testflight_requires_registry_revision_cas_and_rejects_concurrent_drift() {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("projects.toml"), sample_projects_toml()).unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();
    let now_ms = tsf_adapters::time::current_unix_ms();

    let tf_payload = json!({
        "project_id": "acme-ios-app",
        "testflight": {
            "enabled": true,
            "signing_user": "tsf-signer",
            "team_id": "TEAM123456",
            "asc_app_id": "6440000001",
            "bundle_id": "org.acme.DemoApp",
            "scheme": "DemoApp",
            "internal_group_ids": ["grp-internal-1"],
            "profiles": {
                "org.acme.DemoApp": "Acme DemoApp AppStore"
            },
            "signing_keychain_path": "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db"
        }
    });

    // 1. Agent-originated proposal with `registry_revision: None` MUST be rejected!
    let (session_id, writer_rev, manifest_no_rev) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::HostOnboarding,
                project_id: None,
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::BootstrapContainer,
                title: "TestFlight CAS test".into(),
                created_by_device: caller.device_id.clone(),
                caller_authority: caller.authority,
                idempotency_key: Some("sess-tf-cas".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: caller.device_id.clone(),
                idempotency_key: "turn-tf-cas".into(),
                prompt: "configure testflight".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms,
            })
            .unwrap();
        guard
            .mark_turn_running(&sess.session_id, &turn.turn_id, "codex", None, "app_server", None, false, None, now_ms)
            .unwrap();
        let (_prop, manifest) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: Some(turn.turn_id),
                origin: ProposalOrigin::AgentTurn,
                proposal_kind: ProposalKind::HostOperation,
                operation: "release.configure_project_testflight".into(),
                target: "host:projects.toml:acme-ios-app".into(),
                base_sha: None,
                diff_text: Some("+ testflight\n".into()),
                canonical_payload: serde_json::to_string(&tf_payload).unwrap(),
                validation_evidence_sha256: None,
                registry_revision: None,
                policy_revision: Some(
                    tsf_adapters::host_checks::compute_bootstrap_policy_revision(Some(tmp.path()))
                        .unwrap(),
                ),
                summary: "Missing CAS token".into(),
                authorized_principal: caller.principal(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms,
            })
            .unwrap();
        (sess.session_id, att.writer_revision, manifest)
    };

    let mut h1 = HeaderMap::new();
    h1.insert("idempotency-key", HeaderValue::from_static("idemp-tf-no-cas"));
    let resp1 = tsf_bin::ui::console_routes::handle_resolve_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h1,
        AxumPath((session_id, manifest_no_rev.approval_id.clone())),
        axum::Json(decision_from_manifest(
            &manifest_no_rev,
            writer_rev,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body1 = read_body_json(resp1).await;
    assert_eq!(body1["status"], "failed", "missing registry_revision MUST fail closed: {body1}");
    assert!(
        body1["execution_result"]
            .as_str()
            .unwrap_or("")
            .contains("registry_revision"),
        "expected registry_revision CAS error, got: {body1}"
    );
    assert!(
        !fs::read_to_string(tmp.path().join("projects.toml"))
            .unwrap()
            .contains("org.acme.DemoApp"),
        "projects.toml MUST NOT be modified without CAS"
    );

    // 2. Concurrent modification of projects.toml between proposal and approval MUST fail CAS!
    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.configure_project_testflight".into(),
            target: None,
            summary: None,
            canonical_payload: tf_payload,
            session_id: None,
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();

    // Simulate concurrent edit to projects.toml before approval executes!
    let mut concurrent = fs::read_to_string(tmp.path().join("projects.toml")).unwrap();
    concurrent.push_str("\n# concurrent edit\n");
    fs::write(tmp.path().join("projects.toml"), &concurrent).unwrap();

    let mut h2 = HeaderMap::new();
    h2.insert("idempotency-key", HeaderValue::from_static("idemp-tf-drift"));
    let resp2 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        h2,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body2 = read_body_json(resp2).await;
    assert_eq!(body2["status"], "failed", "concurrent projects.toml edit MUST trigger CAS conflict: {body2}");
    assert!(
        body2["execution_result"]
            .as_str()
            .unwrap_or("")
            .contains("registry_revision mismatch"),
        "expected registry_revision mismatch error, got: {body2}"
    );
    assert!(
        fs::read_to_string(tmp.path().join("projects.toml"))
            .unwrap()
            .contains("# concurrent edit"),
        "concurrent projects.toml edit MUST NOT be clobbered"
    );
}

// ---------------------------------------------------------------------------
// Test 17 (#18): Ingress Persists `lan_ip` & `webhook_url`, Zero Hardcoded Personal Domain
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_finding_18_ingress_persists_lan_ip_and_webhook_url_with_zero_hardcoded_domain() {
    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_ingress_network".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "bind_host": "0.0.0.0",
                "bind_port": 7334,
                "webhook_port": 7335,
                "lan_ip": "10.88.0.42",
                "allowed_cidrs": ["127.0.0.0/8", "10.88.0.0/24"],
                "webhook_url": "https://hooks.acme-robotics.example/webhooks/github"
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();

    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", HeaderValue::from_static("idemp-ing-persist"));
    let exec_resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        headers,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(exec_resp.status(), StatusCode::OK);

    let raw = fs::read_to_string(tmp.path().join("host.toml")).unwrap();
    let parsed = HostConfig::from_toml_str(&raw).unwrap();
    assert_eq!(parsed.ingress.lan_ip.as_deref(), Some("10.88.0.42"));
    assert_eq!(
        parsed.ingress.webhook_url.as_deref(),
        Some("https://hooks.acme-robotics.example/webhooks/github")
    );

    // Assert zero occurrences of hardcoded personal domain in bootstrap_ops.rs and host_checks.rs!
    let bootstrap_src = include_str!("../src/ui/bootstrap_ops.rs");
    assert!(
        !bootstrap_src.contains("tsf-hooks.example.com"),
        "bootstrap_ops.rs MUST contain zero occurrences of hardcoded personal webhook domain"
    );
    let host_checks_src = include_str!("../../tsf-adapters/src/host_checks.rs");
    assert!(
        !host_checks_src.contains("tsf-hooks.example.com"),
        "host_checks.rs MUST contain zero occurrences of hardcoded personal webhook domain"
    );
}

// ---------------------------------------------------------------------------
// Round-2 Test 18 (#4): Exact SHRED_TARGET Binding & Pinned File Identity (Inode + SHA-256)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round2_finding_4_shred_rejects_prefix_match_and_swapped_file_identity() {
    use tsf_adapters::session_runtime::{compute_pinned_shred_target, format_shred_target_line};

    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState {
        release_signing_ready: true,
        ..Default::default()
    });
    let (state, ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();
    let now_ms = tsf_adapters::time::current_unix_ms();

    // (a) A longer path in `diff_text` (`SHRED_TARGET: .../secret.p12.extra.p12 ...`) MUST NOT
    //     authorize shredding the shorter prefix path `.../secret.p12`!
    let short_p12 = tmp.path().join("secret.p12");
    let long_p12 = tmp.path().join("secret.p12.extra.p12");
    fs::write(&short_p12, b"SHORT_PREFIX_MUST_SURVIVE").unwrap();
    fs::write(&long_p12, b"LONG_PATH_CONTENT").unwrap();
    let long_pinned =
        compute_pinned_shred_target("temp_p12_path", &long_p12.display().to_string(), ".p12")
            .unwrap();
    let misleading_diff = format!("{}\n", format_shred_target_line(&long_pinned));

    let (sid, writer_rev, manifest) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::HostOnboarding,
                project_id: None,
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::BootstrapContainer,
                title: "Prefix shred test".into(),
                created_by_device: caller.device_id.clone(),
                caller_authority: caller.authority,
                idempotency_key: Some("sess-prefix-shred".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: caller.device_id.clone(),
                idempotency_key: "turn-prefix-shred".into(),
                prompt: "verify".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms,
            })
            .unwrap();
        guard
            .mark_turn_running(&sess.session_id, &turn.turn_id, "codex", None, "app_server", None, false, None, now_ms)
            .unwrap();
        let payload = serde_json::to_string(&json!({
            "project_id": "acme-ios-app",
            "signing_user": "tsf-signer",
            "signing_keychain_path": "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db",
            "signing_identity": "Apple Distribution",
            "team_id": "TEAM123456",
            "temp_p12_path": short_p12.display().to_string()
        }))
        .unwrap();
        let (_prop, manifest) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: Some(turn.turn_id),
                origin: ProposalOrigin::AgentTurn,
                proposal_kind: ProposalKind::HostOperation,
                operation: "release.setup_signing_keychain".into(),
                target: "host:signing".into(),
                base_sha: None,
                diff_text: Some(misleading_diff),
                canonical_payload: payload,
                validation_evidence_sha256: None,
                registry_revision: None,
                policy_revision: Some(
                    tsf_adapters::host_checks::compute_bootstrap_policy_revision(Some(tmp.path()))
                        .unwrap(),
                ),
                summary: "Prefix trick".into(),
                authorized_principal: caller.principal(),
                required_authority: RequiredAuthority::LocalUds,
                now_ms,
            })
            .unwrap();
        (sess.session_id, att.writer_revision, manifest)
    };
    let mut h1 = HeaderMap::new();
    h1.insert("idempotency-key", HeaderValue::from_static("idemp-prefix-shred"));
    let resp1 = tsf_bin::ui::console_routes::handle_resolve_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h1,
        AxumPath((sid, manifest.approval_id.clone())),
        axum::Json(decision_from_manifest(&manifest, writer_rev, ApprovalDecision::Approve)),
    )
    .await;
    let body1 = read_body_json(resp1).await;
    assert_eq!(
        body1["status"], "failed",
        "longer path in diff MUST NOT authorize shredding shorter prefix path: {body1}"
    );
    assert_eq!(
        fs::read(&short_p12).unwrap(),
        b"SHORT_PREFIX_MUST_SURVIVE",
        "short prefix .p12 MUST NOT be shredded"
    );

    // (b) Replacing the file with a different inode/content between proposal creation and
    //     execution MUST abort shredding and preserve the replacement file!
    let swapped_p12 = tmp.path().join("swapped.p12");
    fs::write(&swapped_p12, b"ORIGINAL_P12_CONTENT").unwrap();
    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db",
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": swapped_p12.display().to_string()
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();

    // Swap file with a brand-new inode and content after proposal creation!
    fs::remove_file(&swapped_p12).unwrap();
    fs::write(&swapped_p12, b"SWAPPED_VICTIM_CONTENT_MUST_NOT_BE_SHREDDED").unwrap();

    let mut h2 = HeaderMap::new();
    h2.insert("idempotency-key", HeaderValue::from_static("idemp-swap-shred"));
    let resp2 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        h2,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body2 = read_body_json(resp2).await;
    assert_eq!(
        body2["status"], "uncertain_reconciling",
        "swapped .p12 after verification MUST abort shred and return uncertain_reconciling: {body2}"
    );
    assert_eq!(
        fs::read(&swapped_p12).unwrap(),
        b"SWAPPED_VICTIM_CONTENT_MUST_NOT_BE_SHREDDED",
        "swapped replacement file MUST remain completely untouched!"
    );
}

// ---------------------------------------------------------------------------
// Round-2 Test 19 (#5): AGY Credential Capture Rejects Arbitrary Host Paths & Symlinks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round2_finding_5_agy_capture_rejects_arbitrary_host_paths_and_symlinks() {
    use std::os::unix::fs::symlink;
    use tsf_adapters::session_runtime::validate_agy_credential_source_path;
    use tsf_bin::ui::bootstrap_ops::LiveHostOpBackend;

    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    // 1. Arbitrary host file `/etc/hosts` MUST be rejected at proposal creation (400)!
    let bad_hosts = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_cli_auth".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "providers": ["agy"],
                "agy_token_src": "/etc/hosts",
                "agy_scope_src": "/etc/hosts"
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(
        bad_hosts.status(),
        StatusCode::BAD_REQUEST,
        "arbitrary /etc/hosts AGY capture MUST be rejected with 400"
    );
    assert!(!tmp.path().join("auth/agy-runner/antigravity-oauth-token").exists());

    // 2. LiveHostOpBackend MUST also reject `/etc/hosts` directly!
    let live = LiveHostOpBackend;
    let live_err = live
        .configure_cli_auth(
            tmp.path(),
            &ConfigureCliAuthPayload {
                skip: false,
                providers: vec!["agy".into()],
                stage: Some("B2".into()),
                codex_device_auth: false,
                agy_token_src: Some("/etc/hosts".into()),
                agy_scope_src: Some("/etc/hosts".into()),
                skip_probe: true,
            },
        )
        .await
        .expect_err("LiveHostOpBackend MUST reject /etc/hosts for AGY capture");
    assert!(live_err.contains("allowlisted"));
    assert!(!tmp.path().join("auth/agy-runner/antigravity-oauth-token").exists());

    // 3. Symlink inside allowlisted AGY directory pointing to an external host file MUST be
    //    rejected by `validate_agy_credential_source_path` and never copied!
    let fake_home = tmp.path().join("home");
    let agy_cli = fake_home.join(".gemini").join("antigravity-cli");
    fs::create_dir_all(&agy_cli).unwrap();
    let victim = tmp.path().join("etc-hosts-like");
    fs::write(&victim, b"127.0.0.1 localhost").unwrap();
    let sym_tok = agy_cli.join("antigravity-oauth-token");
    symlink(&victim, &sym_tok).unwrap();
    let sym_err = validate_agy_credential_source_path(
        &fake_home,
        "agy_token_src",
        &sym_tok.display().to_string(),
    )
    .expect_err("symlink inside AGY directory MUST be rejected");
    assert!(sym_err.contains("symlink"), "got: {sym_err}");
}

// ---------------------------------------------------------------------------
// Round-2 Test 20 (#6): Softnet Rejects Arbitrary Paths Like `/tmp/evil`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round2_finding_6_softnet_rejects_arbitrary_paths_outside_allowlist() {
    use tsf_bin::ui::bootstrap_ops::LiveHostOpBackend;

    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    let evil_prop = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.verify_softnet_and_temporal_pin".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "softnet_path": "/tmp/evil",
                "pin_temporal": true
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(
        evil_prop.status(),
        StatusCode::BAD_REQUEST,
        "arbitrary softnet_path /tmp/evil MUST be rejected with 400"
    );

    let live = LiveHostOpBackend;
    let err = live
        .verify_softnet_and_temporal_pin(&VerifySoftnetAndTemporalPinPayload {
            softnet_path: Some("/tmp/evil".into()),
            pin_temporal: false,
        })
        .await
        .expect_err("LiveHostOpBackend MUST reject /tmp/evil softnet_path");
    assert!(err.contains("allowlisted"), "got: {err}");
}

// ---------------------------------------------------------------------------
// Round-2 Test 21 (#9): SSH Public-Key Verification Never Leaks Tokens or Accepts Caller Bypass
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round2_finding_9_ssh_pub_key_forbids_caller_bypass_and_never_leaks_first_token() {
    use tsf_bin::ui::bootstrap_ops::{LiveHostOpBackend, parse_and_validate_openssh_public_key};

    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    // 1. Malformed `.pub` containing `"SECRET_TOKEN_XYZ bar"` MUST NOT leak `SECRET_TOKEN_XYZ`!
    let err_parse = parse_and_validate_openssh_public_key("SECRET_TOKEN_XYZ bar")
        .expect_err("malformed key must fail");
    assert_eq!(err_parse, "unsupported or malformed OpenSSH public key format");
    assert!(!err_parse.contains("SECRET_TOKEN_XYZ"));

    let malformed_pub = tmp.path().join("ssh-signing.pub");
    fs::write(&malformed_pub, "SECRET_TOKEN_XYZ bar\n").unwrap();
    let live = LiveHostOpBackend;
    let err_live = live
        .verify_github_ssh_signing_key(
            tmp.path(),
            &VerifyGitHubSshSigningKeyPayload {
                public_key_path: None,
                expected_public_key: None,
            },
        )
        .await
        .expect_err("malformed ssh-signing.pub MUST fail");
    assert!(
        !err_live.contains("SECRET_TOKEN_XYZ"),
        "error diagnostic MUST NOT leak token: {err_live}"
    );

    // 2. Caller-supplied `expected_public_key` bypass MUST be rejected at proposal AND backend!
    let generated = tsf_adapters::signing::generate_ed25519_signing_key("bypass-test").unwrap();
    let r_bypass = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.verify_github_ssh_signing_key".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "expected_public_key": generated.public_key_openssh
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(
        r_bypass.status(),
        StatusCode::BAD_REQUEST,
        "caller-supplied expected_public_key MUST be rejected with 400"
    );

    let err_bypass = live
        .verify_github_ssh_signing_key(
            tmp.path(),
            &VerifyGitHubSshSigningKeyPayload {
                public_key_path: None,
                expected_public_key: Some(generated.public_key_openssh),
            },
        )
        .await
        .expect_err("LiveHostOpBackend MUST reject caller-supplied expected_public_key");
    assert!(err_bypass.contains("forbidden"), "got: {err_bypass}");

    let ledger_steps =
        serde_json::to_string(&ledger.lock().unwrap().list_bootstrap_steps().unwrap()).unwrap();
    assert!(!ledger_steps.contains("SECRET_TOKEN_XYZ"));
}

// ---------------------------------------------------------------------------
// Round-2 Test 22 (#10): Partial Keychain Write Returns `Uncertain` & Never Reconciles From `host.toml` Alone
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round2_finding_10_keychain_partial_write_is_uncertain_and_never_reconciles_from_host_toml_alone() {
    use tsf_bin::ui::bootstrap_ops::reconcile_bootstrap_operation_blocking;
    use tsf_bin::ui::console_routes::ApprovalReconciliationOutcome;

    let tmp = TempDir::new().unwrap();
    let pem_path = tmp.path().join("acme-app.pem");
    fs::write(
        &pem_path,
        b"-----BEGIN RSA PRIVATE KEY-----\nMOCK_KEY_DATA\n-----END RSA PRIVATE KEY-----\n",
    )
    .unwrap();

    // (a) Simulate failure on the 2nd Keychain write (webhook secret) after 1st write (PEM)!
    let backend = MockBootstrapBackend::new(MockHostState {
        fail_github_app_second_write: true,
        ..Default::default()
    });
    let (state, ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.import_github_app".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "owner": "acme-org",
                "app_slug": "acme-bot",
                "app_id": 424242,
                "installation_id": 999888,
                "pem_path": pem_path.display().to_string(),
                "delete_pem": true
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();
    let canonical_payload = ledger
        .lock()
        .unwrap()
        .get_proposal_canonical_payload(&prop.proposal.proposal_id)
        .unwrap()
        .unwrap();

    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", HeaderValue::from_static("idemp-kc-2nd-fail"));
    let exec_resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        headers,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body = read_body_json(exec_resp).await;
    assert_eq!(
        body["status"], "uncertain_reconciling",
        "failure on 2nd Keychain write MUST enter uncertain_reconciling (NEVER terminal failed): {body}"
    );
    let op_id = body["operation_id"].as_str().unwrap().to_string();

    // (b) Even if `host.toml` has matching GitHub App identifiers and the PEM is removed,
    //     WITHOUT durable `approval-evidence/<op_id>.json` / `bootstrap-checkpoint.json`,
    //     reconciliation MUST stay `StillUncertain` (NEVER falsely reconcile to `Executed`)!
    let matching_host_toml = r#"
[ingress]
ui_bind = "127.0.0.1:7334"
webhook_bind = "127.0.0.1:7335"
ui_allowed_cidrs = ["127.0.0.0/8"]

[github.apps.acme-org]
app_slug = "acme-bot"
app_id = 424242
installation_id = 999888
private_key_keychain_account = "github-app-pem-acme-org"
webhook_secret_keychain_account = "github-webhook-secret-acme-org"
"#;
    fs::write(tmp.path().join("host.toml"), matching_host_toml).unwrap();
    fs::remove_file(&pem_path).unwrap();

    let rec = reconcile_bootstrap_operation_blocking(
        &op_id,
        &prop.approval_manifest,
        &canonical_payload,
        tmp.path(),
    );
    assert!(
        matches!(rec, ApprovalReconciliationOutcome::StillUncertain { .. }),
        "matching host.toml alone without durable evidence MUST stay StillUncertain, got: {rec:?}"
    );
}

// ---------------------------------------------------------------------------
// Round-2 Test 23 (#11): Isolated Signer Verification Completes Without `sudo` via Receipt & Shreds `.p12`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round2_finding_11_isolated_signing_completes_via_receipt_without_sudo_and_shreds_p12() {
    use tsf_adapters::host_checks::{
        SigningKeychainVerificationReceipt, signing_keychain_receipt_path,
    };
    use tsf_bin::ui::bootstrap_ops::LiveHostOpBackend;

    let tmp = TempDir::new().unwrap();
    let p12_path = tmp.path().join("dist-cert.p12");
    fs::write(&p12_path, b"SECRET_PKCS12_BYTES_TO_SHRED").unwrap();

    let (state, ledger) = build_test_state(tmp.path(), LiveHostOpBackend);
    let caller = local_uds_caller();
    let kc_path = "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db";

    // Attempt 1: Before receipt exists, isolated signer Keychain enters `waiting_human` with ZERO sudo!
    let p1_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": kc_path,
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": p12_path.display().to_string(),
                "profiles": {
                    "org.acme.DemoApp": "Acme DemoApp AppStore"
                }
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(p1_resp.status(), StatusCode::CREATED);
    let prop1: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p1_resp).await).unwrap();

    let mut h1 = HeaderMap::new();
    h1.insert("idempotency-key", HeaderValue::from_static("idemp-sign-1"));
    let r1 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h1,
        AxumPath(prop1.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop1.approval_manifest,
            prop1.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body1 = read_body_json(r1).await;
    let op_id_1 = body1["operation_id"].as_str().unwrap().to_string();
    let steps1 = ledger.lock().unwrap().list_bootstrap_steps().unwrap();
    let sign_step1 = steps1
        .iter()
        .find(|s| s.op_kind == "release.setup_signing_keychain")
        .unwrap();
    assert_eq!(
        sign_step1.status, "waiting_human",
        "attempt 1 without receipt MUST enter waiting_human: {sign_step1:?}"
    );
    assert!(
        p12_path.exists(),
        ".p12 MUST NOT be shredded while still waiting_human"
    );

    // Operator runs the guided Terminal command which writes the deterministic 0644 receipt JSON
    // strictly bound to `operation_id`, `payload_sha256`, and `p12_sha256` (#8, #11)!
    let p12_sha = sha256_hex(b"SECRET_PKCS12_BYTES_TO_SHRED");
    let receipt_path = signing_keychain_receipt_path(tmp.path(), "acme-ios-app", kc_path);
    fs::create_dir_all(receipt_path.parent().unwrap()).unwrap();
    let receipt = SigningKeychainVerificationReceipt {
        project_id: "acme-ios-app".into(),
        keychain_path: kc_path.into(),
        signer_user: "tsf-signer".into(),
        signing_identity: Some("Apple Distribution".into()),
        team_id: Some("TEAM123456".into()),
        identity_fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        operation_id: op_id_1,
        payload_sha256: prop1.approval_manifest.payload_sha256.clone(),
        p12_sha256: Some(p12_sha),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
    };
    fs::write(&receipt_path, serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();
    fs::set_permissions(&receipt_path, fs::Permissions::from_mode(0o644)).unwrap();

    // Attempt 2: Re-verify succeeds cleanly to `executed` with ZERO sudo AND zero-shreds `.p12`!
    let p2_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": kc_path,
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": p12_path.display().to_string(),
                "profiles": {
                    "org.acme.DemoApp": "Acme DemoApp AppStore"
                }
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(p2_resp.status(), StatusCode::CREATED);
    let prop2: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p2_resp).await).unwrap();

    let mut h2 = HeaderMap::new();
    h2.insert("idempotency-key", HeaderValue::from_static("idemp-sign-2"));
    let r2 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        h2,
        AxumPath(prop2.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop2.approval_manifest,
            prop2.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(r2.status(), StatusCode::OK);
    let body2 = read_body_json(r2).await;
    assert_eq!(
        body2["status"], "executed",
        "re-verify with matching receipt MUST transition cleanly to executed without sudo: {body2}"
    );
    assert!(
        !p12_path.exists(),
        "bound temporary .p12 MUST be zero-shredded once receipt verification succeeds!"
    );
}

// ---------------------------------------------------------------------------
// Round-2 Test 24 (#14): Expired 60s Writer Lease Renewal Forwards Renewed `writer_revision`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round2_finding_14_expired_writer_lease_renewal_forwards_new_writer_revision() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("runs-ledger.db");
    let ledger = Arc::new(Mutex::new(RunsLedger::open(&db_path).unwrap()));
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state_with_ledger(tmp.path(), backend, ledger);
    let caller = local_uds_caller();

    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.probe_prerequisites".into(),
            target: None,
            summary: None,
            canonical_payload: json!({ "ssd_floor_gib": 40 }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();

    // Expire the 60s writer lease in SQLite (while the 15-minute manifest TTL is still valid!).
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        let expired_ms = tsf_adapters::time::current_unix_ms() - 120_000;
        conn.execute(
            "UPDATE interactive_sessions SET writer_lease_exp_ms = ?1 WHERE session_id = ?2",
            rusqlite::params![expired_ms, &prop.session_id],
        )
        .unwrap();
    }

    // Resolving with the original `prop.writer_revision` MUST auto-renew and forward the bumped
    // `writer_revision` to `resolve_approval_core`, succeeding cleanly with 200 Executed!
    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", HeaderValue::from_static("idemp-lease-renew"));
    let exec_resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        headers,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(exec_resp.status(), StatusCode::OK);
    let body = read_body_json(exec_resp).await;
    assert_eq!(
        body["status"], "executed",
        "expired 60s writer lease renewal MUST forward renewed writer_revision and succeed: {body}"
    );
}

// ---------------------------------------------------------------------------
// Round-2 Test 25 (#15): Unified Readiness Summary Across `bootstrap_ops` & `doctor_host`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round2_finding_15_unified_readiness_requires_keychain_pass_and_agrees_with_doctor() {
    use tsf_adapters::host_checks::evaluate_host_readiness_summary;
    use tsf_bin::doctor_host::{HostDoctorOptions, build_host_doctor_report, collect_host_checks};
    use tsf_bin::ui::bootstrap_ops::evaluate_infrastructure_ready;

    // 1. Inaccessible Keychain file (`keychain_read = Fail`) MUST yield `keychain_ok = false` and
    //    `infrastructure_ready = false` EVEN if `tsf.keychain-db` exists on disk!
    let bad_kc_checks = vec![
        HostCheckResult {
            name: "temporal_grpc_endpoint".into(),
            status: CheckStatus::Pass,
            detail: "ok".into(),
        },
        HostCheckResult {
            name: "keychain_read".into(),
            status: CheckStatus::Fail,
            detail: "headless read failed (locked or bad permissions)".into(),
        },
        HostCheckResult {
            name: "agy_credentials".into(),
            status: CheckStatus::Warn,
            detail: "optional 0-CLI".into(),
        },
        HostCheckResult {
            name: "codex_credentials".into(),
            status: CheckStatus::Warn,
            detail: "optional 0-CLI".into(),
        },
    ];
    let bad_summary = evaluate_host_readiness_summary(&bad_kc_checks);
    assert!(!bad_summary.keychain_ok);
    assert!(!bad_summary.infrastructure_ready);
    assert!(!bad_summary.agent_providers_ready);
    let bad_doctor = build_host_doctor_report(bad_kc_checks.clone());
    assert!(!bad_doctor.keychain_ok);
    assert!(!bad_doctor.infrastructure_ready);
    assert!(!bad_doctor.agent_providers_ready);
    assert!(!evaluate_infrastructure_ready(
        true,
        true, // file exists on disk, MUST NOT override keychain_read == Fail!
        &bad_kc_checks,
        true,
        true,
        true,
        true,
    ));

    // 2. Healthy 0-CLI host: `keychain_read = Pass`, `temporal_grpc_endpoint = Pass`, optional
    //    providers Warn -> BOTH `bootstrap_ops` and `doctor_host` agree identically:
    //    `infrastructure_ready = true`, `agent_providers_ready = false`!
    let healthy_0cli = vec![
        HostCheckResult {
            name: "temporal_grpc_endpoint".into(),
            status: CheckStatus::Pass,
            detail: "ok".into(),
        },
        HostCheckResult {
            name: "keychain_read".into(),
            status: CheckStatus::Pass,
            detail: "unlocked".into(),
        },
        HostCheckResult {
            name: "agy_credentials".into(),
            status: CheckStatus::Warn,
            detail: "optional 0-CLI".into(),
        },
        HostCheckResult {
            name: "codex_credentials".into(),
            status: CheckStatus::Warn,
            detail: "optional 0-CLI".into(),
        },
    ];
    let doc_report = build_host_doctor_report(healthy_0cli.clone());
    let boot_infra = evaluate_infrastructure_ready(true, true, &healthy_0cli, true, true, true, true);
    assert!(doc_report.keychain_ok);
    assert!(doc_report.infrastructure_ready);
    assert!(!doc_report.agent_providers_ready);
    assert_eq!(boot_infra, doc_report.infrastructure_ready);

    // 3. Live `collect_host_checks` on an unconfigured 0-CLI state_dir emits `Warn` (not `Fail`)
    //    for unconfigured providers, and `Fail` once a provider dir exists with broken creds!
    let tmp = TempDir::new().unwrap();
    let opts = HostDoctorOptions {
        state_dir: Some(tmp.path().to_path_buf()),
        softnet_path: Some(tmp.path().join("missing-softnet")),
        gh_bin: Some(tmp.path().join("missing-gh")),
        tart_bin: Some(tmp.path().join("missing-tart")),
        tart_base_image: Some("tsf-macos-base".into()),
        ssd_floor_gib: Some(1),
        temporal_address: Some("127.0.0.1:1".into()),
        temporal_config_path: Some(tmp.path().join("missing-temporal.toml")),
        verify_live: false,
        github_api_base_url: None,
        swag_webhook_url: String::new(),
        json: true,
    };
    let checks_0cli = collect_host_checks(&opts).await.unwrap();
    let agy_0cli = checks_0cli.iter().find(|c| c.name == "agy_credentials").unwrap();
    let codex_0cli = checks_0cli.iter().find(|c| c.name == "codex_credentials").unwrap();
    assert_eq!(agy_0cli.status, CheckStatus::Warn);
    assert_eq!(codex_0cli.status, CheckStatus::Warn);

    // Create a broken codex auth file (mode 0644) -> MUST fail!
    let codex_dir = tmp.path().join("auth").join("codex-runner");
    fs::create_dir_all(&codex_dir).unwrap();
    let codex_auth = codex_dir.join("auth.json");
    fs::write(&codex_auth, b"{}").unwrap();
    fs::set_permissions(&codex_auth, fs::Permissions::from_mode(0o644)).unwrap();
    let checks_broken = collect_host_checks(&opts).await.unwrap();
    let codex_broken = checks_broken.iter().find(|c| c.name == "codex_credentials").unwrap();
    assert_eq!(codex_broken.status, CheckStatus::Fail);
}

// ---------------------------------------------------------------------------
// Round-2 Test 26 (#17): Guided Terminal Flow for `codex_device_auth`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round2_finding_17_codex_device_auth_returns_guided_terminal_instructions() {
    use tsf_bin::ui::bootstrap_ops::LiveHostOpBackend;

    let tmp = TempDir::new().unwrap();
    let live = LiveHostOpBackend;

    // 1. When Codex tokens are not present yet, `codex_device_auth = true` MUST NOT spawn hidden
    //    `codex login --device-auth`; it returns `waiting_human = true` with guided Terminal instructions!
    let waiting = live
        .configure_cli_auth(
            tmp.path(),
            &ConfigureCliAuthPayload {
                skip: false,
                providers: vec!["codex".into()],
                stage: Some("B2".into()),
                codex_device_auth: true,
                agy_token_src: None,
                agy_scope_src: None,
                skip_probe: true,
            },
        )
        .await
        .expect("codex_device_auth without tokens should return Ok(waiting_human)");
    assert!(!waiting.verified);
    assert!(waiting.waiting_human);
    let expected_cmd = format!(
        "tsf auth bootstrap --state-dir {} --login-codex --codex-device-auth",
        shell_single_quote(&tmp.path().to_string_lossy()).unwrap()
    );
    assert_eq!(
        waiting.manual_instructions.as_deref(),
        Some(expected_cmd.as_str())
    );

    // 2. Once operator completes Terminal sign-in and valid access_token + refresh_token exist,
    //    re-running `codex_device_auth = true` succeeds cleanly (`verified = true`)!
    let auth_dir = tmp.path().join("auth").join("codex-runner");
    fs::create_dir_all(&auth_dir).unwrap();
    let auth_path = auth_dir.join("auth.json");
    fs::write(
        &auth_path,
        serde_json::to_string_pretty(&json!({
            "auth_mode": "chatgpt",
            "tokens": {
                "access_token": "acc_device_ok",
                "refresh_token": "rt_device_ok",
                "id_token": "id_device_ok",
                "account_id": "acct_device_ok"
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&auth_path, fs::Permissions::from_mode(0o600)).unwrap();

    let verified = live
        .configure_cli_auth(
            tmp.path(),
            &ConfigureCliAuthPayload {
                skip: false,
                providers: vec!["codex".into()],
                stage: Some("B2".into()),
                codex_device_auth: true,
                agy_token_src: None,
                agy_scope_src: None,
                skip_probe: true,
            },
        )
        .await
        .expect("codex_device_auth with valid tokens MUST verify cleanly");
    assert!(verified.verified);
    assert!(!verified.waiting_human);
    assert_eq!(verified.details["codex_ready"], json!(true));
    assert_eq!(verified.details["codex_device_auth"], json!(true));
}

// ---------------------------------------------------------------------------
// Round-3 Test 27 (#8): Signing Receipt Freshness & Strict Payload / .p12 Binding
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round3_finding_8_stale_or_mismatched_signing_receipt_never_shreds_new_p12() {
    use tsf_adapters::host_checks::{
        SigningKeychainVerificationReceipt, signing_keychain_receipt_path,
    };
    use tsf_bin::ui::bootstrap_ops::LiveHostOpBackend;

    let tmp = TempDir::new().unwrap();
    let p12_v1 = tmp.path().join("dist-cert-v1.p12");
    fs::write(&p12_v1, b"PKCS12_CERT_V1_BYTES").unwrap();
    let p12_v1_sha = sha256_hex(b"PKCS12_CERT_V1_BYTES");

    let (state, ledger) = build_test_state(tmp.path(), LiveHostOpBackend);
    let caller = local_uds_caller();
    let kc_path = "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db";

    // 1. Verify `format_signer_sudo_instructions` embeds payload_sha256 & p12_sha256!
    let sample_req = SetupSigningKeychainPayload {
        project_id: "acme-ios-app".into(),
        signing_user: "tsf-signer".into(),
        signing_keychain_path: kc_path.into(),
        signing_identity: "Apple Distribution".into(),
        team_id: "TEAM123456".into(),
        temp_p12_path: Some(p12_v1.display().to_string()),
        profiles: BTreeMap::from([("org.acme.DemoApp".into(), "Acme DemoApp AppStore".into())]),
    };
    let rendered_cmd = format_signer_sudo_instructions(
        &sample_req,
        Some(tmp.path()),
        Some("op-sample"),
        Some(&"a".repeat(64)),
        Some(&p12_v1_sha),
    )
    .expect("format_signer_sudo_instructions must succeed");
    assert!(rendered_cmd.contains("payload_sha256"));
    assert!(rendered_cmd.contains(&"a".repeat(64)));
    assert!(rendered_cmd.contains("p12_sha256"));
    assert!(rendered_cmd.contains("shasum -a 256"));
    assert!(rendered_cmd.contains("openssl pkcs12"));
    assert!(rendered_cmd.contains("CERT_SHA1"));
    assert!(rendered_cmd.contains("find-identity -v -p codesigning"));
    assert!(
        !rendered_cmd.contains("find-certificate -a -Z"),
        "guided script MUST verify usable codesigning identity via find-identity (not merely find-certificate): {rendered_cmd}"
    );
    let sha_check_pos = rendered_cmd
        .find(&p12_v1_sha)
        .expect("guided script MUST verify live P12_SHA against expected pinned digest before import");
    let import_pos = rendered_cmd
        .find("security import")
        .expect("security import present");
    assert!(
        sha_check_pos < import_pos,
        "pre-import P12_SHA comparison MUST happen BEFORE security import: {rendered_cmd}"
    );

    // 2. Complete signing setup for v1 (`waiting_human` -> fresh receipt -> `executed`, v1 shredded).
    let p1_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": kc_path,
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": p12_v1.display().to_string(),
                "profiles": { "org.acme.DemoApp": "Acme DemoApp AppStore" }
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(p1_resp.status(), StatusCode::CREATED);
    let prop1: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p1_resp).await).unwrap();

    let mut h1 = HeaderMap::new();
    h1.insert("idempotency-key", HeaderValue::from_static("idemp-r3-8-1"));
    let r1 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h1,
        AxumPath(prop1.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop1.approval_manifest,
            prop1.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let op_id_v1 = read_body_json(r1).await["operation_id"]
        .as_str()
        .unwrap()
        .to_string();

    let receipt_path = signing_keychain_receipt_path(tmp.path(), "acme-ios-app", kc_path);
    fs::create_dir_all(receipt_path.parent().unwrap()).unwrap();
    let v1_receipt = SigningKeychainVerificationReceipt {
        project_id: "acme-ios-app".into(),
        keychain_path: kc_path.into(),
        signer_user: "tsf-signer".into(),
        signing_identity: Some("Apple Distribution".into()),
        team_id: Some("TEAM123456".into()),
        identity_fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        operation_id: op_id_v1.clone(),
        payload_sha256: prop1.approval_manifest.payload_sha256.clone(),
        p12_sha256: Some(p12_v1_sha.clone()),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
    };
    fs::write(&receipt_path, serde_json::to_vec_pretty(&v1_receipt).unwrap()).unwrap();

    let p1b_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": kc_path,
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": p12_v1.display().to_string(),
                "profiles": { "org.acme.DemoApp": "Acme DemoApp AppStore" }
            }),
            session_id: None,
        }),
    )
    .await;
    let prop1b: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p1b_resp).await).unwrap();
    let mut h1b = HeaderMap::new();
    h1b.insert("idempotency-key", HeaderValue::from_static("idemp-r3-8-1b"));
    let r1b = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h1b,
        AxumPath(prop1b.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop1b.approval_manifest,
            prop1b.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(read_body_json(r1b).await["status"], "executed");
    assert!(!p12_v1.exists(), "v1 .p12 must be shredded on v1 success");

    // 3. Now operator rotates to a BRAND-NEW .p12 (`dist-cert-v2.p12`) while the old v1 receipt
    //    (from an earlier `verified`/executed step & different .p12 SHA!) still sits on disk.
    //    MUST reject the stale/mismatched receipt -> `waiting_human` and NEVER shred `v2.p12`!
    let p12_v2 = tmp.path().join("dist-cert-v2.p12");
    fs::write(&p12_v2, b"BRAND_NEW_PKCS12_CERT_V2_BYTES").unwrap();
    let p12_v2_sha = sha256_hex(b"BRAND_NEW_PKCS12_CERT_V2_BYTES");

    let p2_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": kc_path,
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": p12_v2.display().to_string(),
                "profiles": { "org.acme.DemoApp": "Acme DemoApp AppStore" }
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(p2_resp.status(), StatusCode::CREATED);
    let prop2: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p2_resp).await).unwrap();

    let mut h2 = HeaderMap::new();
    h2.insert("idempotency-key", HeaderValue::from_static("idemp-r3-8-2"));
    let r2 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h2,
        AxumPath(prop2.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop2.approval_manifest,
            prop2.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body2 = read_body_json(r2).await;
    let op_id_v2 = body2["operation_id"].as_str().unwrap().to_string();
    assert_ne!(
        body2["status"], "executed",
        "stale v1 receipt from executed op MUST NOT satisfy new v2 .p12 approval: {body2}"
    );
    assert!(
        p12_v2.exists(),
        "brand-new v2 .p12 MUST NOT be shredded by an old receipt!"
    );
    let step_v2 = ledger
        .lock()
        .unwrap()
        .list_bootstrap_steps()
        .unwrap()
        .into_iter()
        .find(|s| s.op_kind == "release.setup_signing_keychain")
        .unwrap();
    assert_eq!(step_v2.status, "waiting_human");

    // 4. Even writing a receipt with `op_id_v2` and fresh timestamp, if `p12_sha256` still
    //    points to v1 instead of v2, it MUST be rejected and NEVER shred `v2.p12`!
    let wrong_p12_receipt = SigningKeychainVerificationReceipt {
        project_id: "acme-ios-app".into(),
        keychain_path: kc_path.into(),
        signer_user: "tsf-signer".into(),
        signing_identity: Some("Apple Distribution".into()),
        team_id: Some("TEAM123456".into()),
        identity_fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        operation_id: op_id_v2.clone(),
        payload_sha256: prop2.approval_manifest.payload_sha256.clone(),
        p12_sha256: Some(p12_v1_sha), // wrong .p12 hash!
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
    };
    fs::write(
        &receipt_path,
        serde_json::to_vec_pretty(&wrong_p12_receipt).unwrap(),
    )
    .unwrap();

    let p2_bad_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": kc_path,
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": p12_v2.display().to_string(),
                "profiles": { "org.acme.DemoApp": "Acme DemoApp AppStore" }
            }),
            session_id: None,
        }),
    )
    .await;
    let prop2_bad: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p2_bad_resp).await).unwrap();
    let mut h2_bad = HeaderMap::new();
    h2_bad.insert("idempotency-key", HeaderValue::from_static("idemp-r3-8-2b"));
    let r2_bad = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h2_bad,
        AxumPath(prop2_bad.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop2_bad.approval_manifest,
            prop2_bad.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body2_bad = read_body_json(r2_bad).await;
    assert_ne!(
        body2_bad["status"], "executed",
        "mismatched p12_sha256 MUST be rejected: {body2_bad}"
    );
    assert!(p12_v2.exists(), "v2 .p12 MUST NOT be shredded on p12_sha256 mismatch!");
    let op_id_v2b = body2_bad["operation_id"].as_str().unwrap().to_string();

    // 5. Finally, a fresh receipt matching the `waiting_human` op + payload_sha256 + v2 p12_sha256
    //    succeeds cleanly and shreds `v2.p12`!
    let fresh_v2_receipt = SigningKeychainVerificationReceipt {
        project_id: "acme-ios-app".into(),
        keychain_path: kc_path.into(),
        signer_user: "tsf-signer".into(),
        signing_identity: Some("Apple Distribution".into()),
        team_id: Some("TEAM123456".into()),
        identity_fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        operation_id: op_id_v2b,
        payload_sha256: prop2_bad.approval_manifest.payload_sha256.clone(),
        p12_sha256: Some(p12_v2_sha),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
    };
    fs::write(
        &receipt_path,
        serde_json::to_vec_pretty(&fresh_v2_receipt).unwrap(),
    )
    .unwrap();

    let p2_ok_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": kc_path,
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": p12_v2.display().to_string(),
                "profiles": { "org.acme.DemoApp": "Acme DemoApp AppStore" }
            }),
            session_id: None,
        }),
    )
    .await;
    let prop2_ok: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p2_ok_resp).await).unwrap();
    let mut h2_ok = HeaderMap::new();
    h2_ok.insert("idempotency-key", HeaderValue::from_static("idemp-r3-8-2ok"));
    let r2_ok = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        h2_ok,
        AxumPath(prop2_ok.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop2_ok.approval_manifest,
            prop2_ok.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(r2_ok.status(), StatusCode::OK);
    let body2_ok = read_body_json(r2_ok).await;
    assert_eq!(body2_ok["status"], "executed");
    assert!(!p12_v2.exists(), "v2 .p12 MUST be shredded once fresh matching receipt verifies!");
}

// ---------------------------------------------------------------------------
// Round-3 Test 28 (#9): ASC Keychain Partial Write Returns `Uncertain` (Not `Failed`)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round3_finding_9_asc_keychain_post_mutation_error_transitions_to_uncertain() {
    let tmp = TempDir::new().unwrap();
    let p8_path = tmp.path().join("AuthKey_ABC1234567.p8");
    fs::write(&p8_path, generate_test_es256_pkcs8_pem()).unwrap();

    // Case 1: Pre-mutation live Apple probe failure -> terminal `Failed` (no Keychain mutation).
    let pre_backend = MockBootstrapBackend::new(MockHostState {
        fail_asc_pre_mutation: true,
        ..Default::default()
    });
    let (pre_state, _pre_ledger) = build_test_state(tmp.path(), pre_backend);
    let caller = local_uds_caller();
    let pre_prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&pre_state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.import_asc_key".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "key_id": "ABC1234567",
                "issuer_id": "11111111-2222-3333-4444-555555555555",
                "asc_app_id": "1234567890",
                "p8_path": p8_path.display().to_string(),
                "shred_source": true
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(pre_prop_resp.status(), StatusCode::CREATED);
    let pre_prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(pre_prop_resp).await).unwrap();
    let mut h_pre = HeaderMap::new();
    h_pre.insert("idempotency-key", HeaderValue::from_static("idemp-asc-pre"));
    let pre_res = handle_resolve_bootstrap_approval(
        State(Arc::clone(&pre_state)),
        Extension(caller.clone()),
        h_pre,
        AxumPath(pre_prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &pre_prop.approval_manifest,
            pre_prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let pre_body = read_body_json(pre_res).await;
    assert_eq!(
        pre_body["status"], "failed",
        "pre-mutation ASC probe error MUST remain terminal failed: {pre_body}"
    );
    assert!(p8_path.exists(), ".p8 must remain intact after pre-mutation failure");

    // Case 2: Post-probe Keychain write / partition-list error -> `uncertain_reconciling`!
    let post_dir = TempDir::new().unwrap();
    let p8_post = post_dir.path().join("AuthKey_XYZ9876543.p8");
    fs::write(&p8_post, generate_test_es256_pkcs8_pem()).unwrap();
    let post_backend = MockBootstrapBackend::new(MockHostState {
        fail_asc_post_mutation: true,
        ..Default::default()
    });
    let (post_state, post_ledger) = build_test_state(post_dir.path(), post_backend);
    let post_prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&post_state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.import_asc_key".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "key_id": "XYZ9876543",
                "issuer_id": "11111111-2222-3333-4444-555555555555",
                "asc_app_id": "1234567890",
                "p8_path": p8_post.display().to_string(),
                "shred_source": true
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(post_prop_resp.status(), StatusCode::CREATED);
    let post_prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(post_prop_resp).await).unwrap();
    let mut h_post = HeaderMap::new();
    h_post.insert("idempotency-key", HeaderValue::from_static("idemp-asc-post"));
    let post_res = handle_resolve_bootstrap_approval(
        State(Arc::clone(&post_state)),
        Extension(caller),
        h_post,
        AxumPath(post_prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &post_prop.approval_manifest,
            post_prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let post_body = read_body_json(post_res).await;
    assert_eq!(
        post_body["status"], "uncertain_reconciling",
        "post-probe ASC Keychain write / partition-list failure MUST transition to uncertain_reconciling (NEVER failed!): {post_body}"
    );
    let approval_rec = post_ledger
        .lock()
        .unwrap()
        .get_approval(&post_prop.approval_manifest.approval_id)
        .unwrap()
        .unwrap();
    assert_eq!(
        approval_rec.manifest.status,
        ApprovalStatus::UncertainReconciling
    );
    assert!(p8_post.exists(), ".p8 must NOT be shredded on uncertain Keychain write");
}

// ---------------------------------------------------------------------------
// Round-3 Test 29 (#10): B4 Rendered `host.toml` Uses `DEFAULT_TART_BASE_IMAGE`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round3_finding_10_rendered_host_toml_tart_base_image_matches_doctor_host() {
    use tsf_adapters::tart_runner::DEFAULT_TART_BASE_IMAGE;
    use tsf_bin::doctor_host::{HostDoctorOptions, collect_host_checks};

    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_ingress_network".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "lan_ip": "10.99.0.10",
                "bind_host": "127.0.0.1",
                "bind_port": 7334,
                "webhook_port": 7335,
                "allowed_cidrs": ["127.0.0.0/8"],
                "trusted_webhook_proxies": ["127.0.0.1"],
                "ops_repo": "acme/tsf-ops"
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();

    let mut h = HeaderMap::new();
    h.insert("idempotency-key", HeaderValue::from_static("idemp-r3-10"));
    let exec_resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        h,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(exec_resp.status(), StatusCode::OK);
    assert_eq!(read_body_json(exec_resp).await["status"], "executed");

    let host_toml_raw = fs::read_to_string(tmp.path().join("host.toml")).unwrap();
    assert!(
        host_toml_raw.contains(&format!("tart_base_image = \"{DEFAULT_TART_BASE_IMAGE}\"")),
        "rendered host.toml MUST emit tart_base_image = \"{DEFAULT_TART_BASE_IMAGE}\", got:\n{host_toml_raw}"
    );
    let host_cfg = HostConfig::from_toml_str(&host_toml_raw).unwrap();
    assert_eq!(host_cfg.capacity.tart_base_image, "tsf-macos-xcode-27.2");

    // Verify `doctor_host::collect_host_checks` reading this host.toml passes `tart_base_image`
    // when `tart list -q` reports `tsf-macos-xcode-27.2`!
    let fake_tart = tmp.path().join("fake-tart-ok");
    fs::write(
        &fake_tart,
        "#!/bin/sh\nif [ \"$1\" = \"list\" ] && [ \"$2\" = \"-q\" ]; then echo 'tsf-macos-xcode-27.2'; exit 0; fi\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&fake_tart, fs::Permissions::from_mode(0o755)).unwrap();

    let checks = collect_host_checks(&HostDoctorOptions {
        state_dir: Some(tmp.path().to_path_buf()),
        softnet_path: Some(tmp.path().join("missing-softnet")),
        gh_bin: Some(tmp.path().join("missing-gh")),
        tart_bin: Some(fake_tart),
        tart_base_image: None, // must pick up from rendered host.toml!
        ssd_floor_gib: Some(1),
        temporal_address: Some("127.0.0.1:1".into()),
        temporal_config_path: Some(tmp.path().join("missing-temporal.toml")),
        verify_live: false,
        github_api_base_url: None,
        swag_webhook_url: String::new(),
        json: true,
    })
    .await
    .unwrap();
    let tart_check = checks.iter().find(|c| c.name == "tart_base_image").unwrap();
    assert_eq!(
        tart_check.status,
        CheckStatus::Pass,
        "doctor_host Tart check MUST pass with rendered host.toml default image: {tart_check:?}"
    );
}

// ---------------------------------------------------------------------------
// Round-3 Test 30 (#14): B1 Custom Egress Network Checkpoint & Post-Creation `Uncertain`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round3_finding_14_b1_custom_egress_network_checkpoint_and_post_creation_uncertain() {
    use tsf_adapters::session_runtime::{
        read_bootstrap_checkpoint_file, resolve_bootstrap_egress_network,
    };

    let tmp = TempDir::new().unwrap();
    let pinned_img = "ghcr.io/tsf/bootstrap@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let custom_net = "tsf-bootstrap-egress-custom";

    // 1. B1 succeeds with a custom `egress_network` -> persisted into `bootstrap-checkpoint.json`
    //    and dynamically resolved for B3!
    let ok_backend = MockBootstrapBackend::new(MockHostState {
        b1_egress_network_created: true,
        ..Default::default()
    });
    let (state, _ledger) = build_test_state(tmp.path(), ok_backend);
    let caller = local_uds_caller();
    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.verify_bootstrap_substrate".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "image_ref": pinned_img,
                "pull_if_missing": false,
                "egress_network": custom_net
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();

    let mut h1 = HeaderMap::new();
    h1.insert("idempotency-key", HeaderValue::from_static("idemp-r3-14-ok"));
    let exec_resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h1,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(exec_resp.status(), StatusCode::OK);
    assert_eq!(read_body_json(exec_resp).await["status"], "executed");

    let cp = read_bootstrap_checkpoint_file(tmp.path())
        .unwrap()
        .expect("bootstrap-checkpoint.json must exist after B1");
    assert_eq!(
        cp.verified_bootstrap_egress_network.as_deref(),
        Some(custom_net)
    );
    assert_eq!(
        resolve_bootstrap_egress_network(Some(tmp.path()), None).unwrap(),
        custom_net
    );

    // 2. Post-creation failure after Docker network creation in B1 -> `uncertain_reconciling`!
    let tmp_unc = TempDir::new().unwrap();
    let unc_backend = MockBootstrapBackend::new(MockHostState {
        fail_b1_post_network_creation: true,
        ..Default::default()
    });
    let (unc_state, unc_ledger) = build_test_state(tmp_unc.path(), unc_backend);
    let unc_prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&unc_state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.verify_bootstrap_substrate".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "image_ref": pinned_img,
                "pull_if_missing": false,
                "egress_network": "tsf-bootstrap-egress-partial"
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(unc_prop_resp.status(), StatusCode::CREATED);
    let unc_prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(unc_prop_resp).await).unwrap();

    let mut h2 = HeaderMap::new();
    h2.insert("idempotency-key", HeaderValue::from_static("idemp-r3-14-unc"));
    let unc_exec = handle_resolve_bootstrap_approval(
        State(Arc::clone(&unc_state)),
        Extension(caller),
        h2,
        AxumPath(unc_prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &unc_prop.approval_manifest,
            unc_prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let unc_body = read_body_json(unc_exec).await;
    assert_eq!(
        unc_body["status"], "uncertain_reconciling",
        "B1 failure AFTER Docker egress network creation MUST transition to uncertain_reconciling: {unc_body}"
    );
    let rec = unc_ledger
        .lock()
        .unwrap()
        .get_approval(&unc_prop.approval_manifest.approval_id)
        .unwrap()
        .unwrap();
    assert_eq!(rec.manifest.status, ApprovalStatus::UncertainReconciling);
}

// ---------------------------------------------------------------------------
// Round-3 Test 31 (#15): `pin_temporal=false` Truthfulness
// ---------------------------------------------------------------------------

#[test]
fn p3g_round3_finding_15_pin_temporal_false_cannot_report_verified_when_unpinned() {
    // 1. `pin_temporal == false` AND Temporal is NOT pinned -> MUST return `waiting_human=true`
    //    and `verified=false` (NEVER falsely claiming B4 Temporal pin verified/Executed)!
    let unpinned = evaluate_softnet_and_temporal_pin_outcome(
        "/opt/homebrew/opt/softnet/bin/softnet",
        false,
        false,
    )
    .expect("unpinned with pin_temporal=false should return Ok(waiting_human)");
    assert!(!unpinned.verified);
    assert!(unpinned.waiting_human);
    assert_eq!(
        unpinned.manual_instructions.as_deref(),
        Some("brew pin temporal")
    );
    assert_eq!(unpinned.details["temporal_pinned"], json!(false));

    // 2. `pin_temporal == true` AND Temporal is NOT pinned -> Err!
    assert!(
        evaluate_softnet_and_temporal_pin_outcome(
            "/opt/homebrew/opt/softnet/bin/softnet",
            true,
            false
        )
        .is_err()
    );

    // 3. `pin_temporal == false` AND Temporal IS already pinned -> `verified=true`!
    let pinned = evaluate_softnet_and_temporal_pin_outcome(
        "/opt/homebrew/opt/softnet/bin/softnet",
        false,
        true,
    )
    .expect("already pinned with pin_temporal=false should succeed");
    assert!(pinned.verified);
    assert!(!pinned.waiting_human);
    assert_eq!(pinned.details["temporal_pinned"], json!(true));
}

// ---------------------------------------------------------------------------
// Round-3 Test 32 (#16): Guided Codex Device Auth `--state-dir` Shell-Quoted Propagation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round3_finding_16_codex_device_auth_propagates_shell_quoted_custom_state_dir() {
    use tsf_bin::ui::bootstrap_ops::LiveHostOpBackend;

    let tmp = TempDir::new().unwrap();
    let custom_dir = tmp.path().join("my custom 'tsf' state dir");
    fs::create_dir_all(&custom_dir).unwrap();

    let expected_quoted = shell_single_quote(&custom_dir.to_string_lossy()).unwrap();
    let cmd = format_codex_device_auth_command(&custom_dir).unwrap();
    assert_eq!(
        cmd,
        format!("tsf auth bootstrap --state-dir {expected_quoted} --login-codex --codex-device-auth")
    );
    assert!(cmd.contains("'\\''tsf'\\''"));

    let live = LiveHostOpBackend;
    let waiting = live
        .configure_cli_auth(
            &custom_dir,
            &ConfigureCliAuthPayload {
                skip: false,
                providers: vec!["codex".into()],
                stage: Some("B2".into()),
                codex_device_auth: true,
                agy_token_src: None,
                agy_scope_src: None,
                skip_probe: true,
            },
        )
        .await
        .expect("configure_cli_auth without tokens must return waiting_human");
    assert!(!waiting.verified);
    assert!(waiting.waiting_human);
    assert_eq!(waiting.manual_instructions.as_deref(), Some(cmd.as_str()));
    assert_eq!(waiting.details["terminal_command"], json!(cmd));
}

// ---------------------------------------------------------------------------
// Round-4 Test 33 (#9 & #13): Readable Keychain Replacement .p12 Proof & No Placeholder Op ID
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round4_finding_9_and_13_readable_keychain_requires_fresh_p12_receipt_and_no_placeholder_op_id() {
    use std::path::PathBuf;
    use tsf_adapters::crypto::sha256_hex;
    use tsf_adapters::host_checks::{
        SigningKeychainVerificationReceipt, signing_keychain_receipt_path,
    };
    use tsf_bin::ui::bootstrap_ops::{
        AscKeyImportResult, BootstrapHostOpBackend, BootstrapProbeRequest, BoxBootstrapFuture,
        GitHubAppKeychainImportResult, HostOpVerifyResult, InitKeychainAndSigningPayload,
        InstallAndStartServicesPayload, SigningKeychainVerifyBinding,
        VerifyGitHubSshSigningKeyPayload,
        verify_release_signing_keychain_with_security_bin_and_policy,
    };

    /// Backend delegating `verify_release_signing_keychain` to the exact live implementation
    /// with an injected `fake_security` binary so tests never mutate global env vars.
    struct FakeSecurityLiveBackend {
        security_bin: PathBuf,
    }
    impl BootstrapHostOpBackend for FakeSecurityLiveBackend {
        fn allow_test_keychain_path_in_state_dir(&self) -> bool {
            true
        }
        fn probe_status<'a>(
            &'a self,
            state_dir: Option<&'a Path>,
            opts: &'a BootstrapProbeRequest,
        ) -> BoxBootstrapFuture<'a, Result<BootstrapProbeSnapshot, String>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.probe_status(state_dir, opts)
        }
        fn verify_bootstrap_substrate<'a>(
            &'a self,
            req: &'a VerifyBootstrapSubstratePayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, BootstrapSubstrateError>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.verify_bootstrap_substrate(req)
        }
        fn verify_softnet_and_temporal_pin<'a>(
            &'a self,
            req: &'a VerifySoftnetAndTemporalPinPayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.verify_softnet_and_temporal_pin(req)
        }
        fn init_keychain_and_signing<'a>(
            &'a self,
            state_dir: &'a Path,
            req: &'a InitKeychainAndSigningPayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.init_keychain_and_signing(state_dir, req)
        }
        fn verify_github_ssh_signing_key<'a>(
            &'a self,
            state_dir: &'a Path,
            req: &'a VerifyGitHubSshSigningKeyPayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend
                .verify_github_ssh_signing_key(state_dir, req)
        }
        fn import_github_app_secrets<'a>(
            &'a self,
            state_dir: &'a Path,
            owner: &'a str,
            pem_bytes: &'a [u8],
            webhook_secret: &'a [u8],
        ) -> BoxBootstrapFuture<'a, Result<GitHubAppKeychainImportResult, KeychainImportError>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.import_github_app_secrets(
                state_dir,
                owner,
                pem_bytes,
                webhook_secret,
            )
        }
        fn configure_cli_auth<'a>(
            &'a self,
            state_dir: &'a Path,
            req: &'a ConfigureCliAuthPayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.configure_cli_auth(state_dir, req)
        }
        fn install_and_start_services<'a>(
            &'a self,
            state_dir: &'a Path,
            req: &'a InstallAndStartServicesPayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend
                .install_and_start_services(state_dir, req)
        }
        fn verify_release_signing_keychain<'a>(
            &'a self,
            state_dir: &'a Path,
            req: &'a SetupSigningKeychainPayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            let sec = self.security_bin.clone();
            Box::pin(async move {
                verify_release_signing_keychain_with_security_bin_and_policy(
                    state_dir, req, None, &sec, true,
                )
            })
        }
        fn verify_release_signing_keychain_with_binding<'a>(
            &'a self,
            state_dir: &'a Path,
            req: &'a SetupSigningKeychainPayload,
            binding: SigningKeychainVerifyBinding<'a>,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            let sec = self.security_bin.clone();
            Box::pin(async move {
                verify_release_signing_keychain_with_security_bin_and_policy(
                    state_dir,
                    req,
                    Some(binding),
                    &sec,
                    true,
                )
            })
        }
        fn import_asc_key_secret<'a>(
            &'a self,
            state_dir: &'a Path,
            project_id: &'a str,
            keychain_account: &'a str,
            payload_bytes: &'a [u8],
            asc_app_id: &'a str,
            stored_key: &'a tsf_adapters::app_store_connect::StoredAscKey,
        ) -> BoxBootstrapFuture<'a, Result<AscKeyImportResult, KeychainImportError>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.import_asc_key_secret(
                state_dir,
                project_id,
                keychain_account,
                payload_bytes,
                asc_app_id,
                stored_key,
            )
        }
    }

    let tmp = TempDir::new().unwrap();
    // Create a READABLE Keychain file (mode 0600, owned by current user) + fake `security` binary
    // reporting an OLD existing matching Apple Distribution identity!
    let readable_kc = tmp.path().join("tsf-release-readable.keychain-db");
    fs::write(&readable_kc, b"readable-keychain-with-old-cert").unwrap();
    fs::set_permissions(&readable_kc, fs::Permissions::from_mode(0o600)).unwrap();

    let fake_sec = tmp.path().join("fake-security-existing-id.sh");
    fs::write(
        &fake_sec,
        "#!/bin/sh\necho '  1) AABBCCDDEEFF00112233445566778899AABBCCDD \"Apple Distribution: Acme Corp (TEAM123456)\"'\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&fake_sec, fs::Permissions::from_mode(0o755)).unwrap();

    let replacement_p12 = tmp.path().join("replacement-dist-cert.p12");
    fs::write(&replacement_p12, b"REPLACEMENT_PKCS12_BYTES_R4_9").unwrap();
    let replacement_p12_sha = sha256_hex(b"REPLACEMENT_PKCS12_BYTES_R4_9");

    let (state, ledger) = build_test_state(
        tmp.path(),
        FakeSecurityLiveBackend {
            security_bin: fake_sec,
        },
    );
    let caller = local_uds_caller();

    // 1. Finding #13: Proposal creation BEFORE approval MUST NEVER emit `pending-approval-operation`!
    let p1_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": readable_kc.display().to_string(),
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": replacement_p12.display().to_string(),
                "profiles": { "org.acme.DemoApp": "Acme DemoApp AppStore" }
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(p1_resp.status(), StatusCode::CREATED);
    let prop1: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p1_resp).await).unwrap();
    let prop1_diff = prop1.proposal.diff_text.as_deref().unwrap_or("");
    assert!(
        !prop1_diff.contains("pending-approval-operation"),
        "proposal diff_text MUST NEVER emit unusable pending-approval-operation (#13): {prop1_diff}"
    );
    let preview_manual = prop1
        .manual_instructions
        .as_deref()
        .expect("proposal must provide non-executable preview");
    assert!(
        !preview_manual.contains("pending-approval-operation"),
        "proposal manual_instructions MUST NEVER emit pending-approval-operation (#13): {preview_manual}"
    );
    assert!(
        preview_manual.contains("Preview only") && preview_manual.contains("waiting_human"),
        "preview MUST clearly instruct operator to approve first to generate bound command: {preview_manual}"
    );
    assert!(
        !preview_manual.contains("/usr/bin/security import"),
        "pre-approval preview MUST NOT contain a runnable import command before operation_id exists: {preview_manual}"
    );

    // 2. Finding #9: Approving when readable Keychain has an OLD identity WITHOUT a fresh receipt
    //    matching the replacement `.p12` MUST enter `waiting_human` and NEVER shred `replacement_p12`!
    let mut h1 = HeaderMap::new();
    h1.insert("idempotency-key", HeaderValue::from_static("idemp-r4-9-1"));
    let r1 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h1,
        AxumPath(prop1.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop1.approval_manifest,
            prop1.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body1 = read_body_json(r1).await;
    let real_op_id = body1["operation_id"].as_str().unwrap().to_string();
    assert_ne!(
        body1["status"], "executed",
        "readable Keychain with old identity MUST NOT pass without fresh replacement .p12 receipt: {body1}"
    );
    assert!(
        replacement_p12.exists(),
        "replacement .p12 MUST NEVER be shredded without a fresh matching receipt (#9)!"
    );

    // Step MUST be `waiting_human` with the real runnable Terminal command containing `real_op_id`,
    // `shasum -a 256`, `openssl pkcs12`, and `CERT_FP` (and NO `pending-approval-operation`!)
    let step1 = ledger
        .lock()
        .unwrap()
        .list_bootstrap_steps()
        .unwrap()
        .into_iter()
        .find(|s| s.op_kind == "release.setup_signing_keychain")
        .unwrap();
    assert_eq!(step1.status, "waiting_human");
    let plan_raw = step1.plan_json.as_deref().unwrap_or("");
    assert!(
        plan_raw.contains(&real_op_id),
        "waiting_human guided command MUST contain the real operation_id '{real_op_id}': {plan_raw}"
    );
    assert!(!plan_raw.contains("pending-approval-operation"));
    assert!(plan_raw.contains("shasum -a 256"));
    assert!(plan_raw.contains("openssl pkcs12"));
    assert!(plan_raw.contains("CERT_SHA1"));

    // 3. Round-6 P1 #5: A fresh receipt whose `identity_fingerprint` (`01234567...`) does NOT
    //    match the live `find-identity` row (`AABBCCDD...`) MUST be rejected (`waiting_human`)
    //    and MUST NEVER shred `replacement_p12`!
    let receipt_path =
        signing_keychain_receipt_path(tmp.path(), "acme-ios-app", &readable_kc.display().to_string());
    fs::create_dir_all(receipt_path.parent().unwrap()).unwrap();
    let mismatched_receipt = SigningKeychainVerificationReceipt {
        project_id: "acme-ios-app".into(),
        keychain_path: readable_kc.display().to_string(),
        signer_user: "tsf-signer".into(),
        signing_identity: Some("Apple Distribution".into()),
        team_id: Some("TEAM123456".into()),
        identity_fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        operation_id: real_op_id.clone(),
        payload_sha256: prop1.approval_manifest.payload_sha256.clone(),
        p12_sha256: Some(replacement_p12_sha.clone()),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
    };
    fs::write(
        &receipt_path,
        serde_json::to_vec_pretty(&mismatched_receipt).unwrap(),
    )
    .unwrap();

    let p_mismatch_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": readable_kc.display().to_string(),
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": replacement_p12.display().to_string(),
                "profiles": { "org.acme.DemoApp": "Acme DemoApp AppStore" }
            }),
            session_id: None,
        }),
    )
    .await;
    let prop_mismatch: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p_mismatch_resp).await).unwrap();
    let mut h_mismatch = HeaderMap::new();
    h_mismatch.insert("idempotency-key", HeaderValue::from_static("idemp-r6-p1-5-mismatch"));
    let r_mismatch = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h_mismatch,
        AxumPath(prop_mismatch.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop_mismatch.approval_manifest,
            prop_mismatch.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body_mismatch = read_body_json(r_mismatch).await;
    let mismatch_op_id = body_mismatch["operation_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        body_mismatch["status"], "executed",
        "mismatched receipt fingerprint MUST NOT pass live find-identity verification (P1 #5): {body_mismatch}"
    );
    assert!(
        replacement_p12.exists(),
        "replacement .p12 MUST NEVER be shredded when receipt fingerprint mismatches live find-identity (P1 #5)!"
    );

    // 4. Once the operator writes a valid fresh receipt matching `mismatch_op_id`, `payload_sha256`,
    //    `replacement_p12_sha`, AND the exact 40-hex SHA-1 `identity_fingerprint` present on
    //    the SAME live `find-identity` row (`AABBCCDDEEFF00112233445566778899AABBCCDD`),
    //    re-verification succeeds and shreds `replacement_p12`!
    let fresh_receipt = SigningKeychainVerificationReceipt {
        operation_id: mismatch_op_id,
        identity_fingerprint: "AABBCCDDEEFF00112233445566778899AABBCCDD".into(),
        ..mismatched_receipt
    };
    fs::write(
        &receipt_path,
        serde_json::to_vec_pretty(&fresh_receipt).unwrap(),
    )
    .unwrap();

    let p2_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer",
                "signing_keychain_path": readable_kc.display().to_string(),
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": replacement_p12.display().to_string(),
                "profiles": { "org.acme.DemoApp": "Acme DemoApp AppStore" }
            }),
            session_id: None,
        }),
    )
    .await;
    let prop2: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p2_resp).await).unwrap();
    let mut h2 = HeaderMap::new();
    h2.insert("idempotency-key", HeaderValue::from_static("idemp-r4-9-2"));
    let r2 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        h2,
        AxumPath(prop2.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop2.approval_manifest,
            prop2.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(read_body_json(r2).await["status"], "executed");
    assert!(
        !replacement_p12.exists(),
        "replacement .p12 MUST be zero-shredded once matching fresh receipt is verified"
    );
}

// ---------------------------------------------------------------------------
// Round-4 Test 34 (#12): `doctor_host` Includes `orbstack` & `ingress_health` Aligned with Bootstrap
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round4_finding_12_doctor_host_includes_orbstack_and_ingress_health() {
    use tsf_bin::doctor_host::{HostDoctorOptions, collect_host_checks};

    let tmp = TempDir::new().unwrap();
    let opts = HostDoctorOptions {
        state_dir: Some(tmp.path().to_path_buf()),
        softnet_path: Some(tmp.path().join("missing-softnet")),
        gh_bin: Some(tmp.path().join("missing-gh")),
        tart_bin: Some(tmp.path().join("missing-tart")),
        tart_base_image: Some("tsf-macos-xcode-27.2".into()),
        ssd_floor_gib: Some(1),
        temporal_address: Some("127.0.0.1:1".into()),
        temporal_config_path: Some(tmp.path().join("missing-temporal.toml")),
        verify_live: false,
        github_api_base_url: None,
        swag_webhook_url: String::new(),
        json: true,
    };

    // 1. Isolated state_dir with NO `host.toml`: `orbstack` is checked and `ingress_health` is Fail
    //    (never `Skip`, so an unbootstrapped host cannot report `infrastructure_ready = true`!).
    let checks_no_host = collect_host_checks(&opts).await.unwrap();
    assert!(
        checks_no_host.iter().any(|c| c.name == "orbstack"),
        "doctor_host MUST emit `orbstack` check: {checks_no_host:?}"
    );
    let ingress_no_host = checks_no_host
        .iter()
        .find(|c| c.name == "ingress_health")
        .expect("doctor_host MUST emit `ingress_health` check");
    assert_eq!(
        ingress_no_host.status,
        CheckStatus::Fail,
        "unbootstrapped state_dir without host.toml MUST fail ingress_health cleanly: {ingress_no_host:?}"
    );

    // 2. Once `host.toml` is present pointing at an unbound fixed port (`127.0.0.1:1`),
    //    `ingress_health` probes it and reports `Fail`!
    let host_toml = r#"version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:1"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 1
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
reserve_pct_codex_chatgpt = 0

[signing]
committer_name = "Test Operator"
committer_email = "test@example.org"
ssh_signing_keychain_account = "tsf-git-ssh-signing-key"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[observability]
ops_repo = "acme/tsf-ops"
desktop_notifications = true
"#;
    fs::write(tmp.path().join("host.toml"), host_toml).unwrap();
    let checks_with_host = collect_host_checks(&opts).await.unwrap();
    let ingress_with_host = checks_with_host
        .iter()
        .find(|c| c.name == "ingress_health")
        .expect("doctor_host MUST emit `ingress_health` check when host.toml exists");
    assert_eq!(
        ingress_with_host.status,
        CheckStatus::Fail,
        "configured unreachable ingress port MUST fail ingress_health: {ingress_with_host:?}"
    );
}

// ---------------------------------------------------------------------------
// Round-4 Test 35 (#14): Skipping B2 Persists B3 as Skipped & Sets `b2_skipped` Checkpoint
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round4_finding_14_skipping_b2_skips_b3_and_sets_checkpoint_flag() {
    use tsf_adapters::session_runtime::{
        is_b2_skipped_in_checkpoint, read_bootstrap_checkpoint_file,
    };

    let tmp = TempDir::new().unwrap();
    let (state, ledger) = build_test_state(
        tmp.path(),
        MockBootstrapBackend::new(MockHostState {
            infrastructure_ready: true,
            ..Default::default()
        }),
    );
    let caller = local_uds_caller();

    // 1. Skip B2 via `POST /local/v1/bootstrap/steps/skip`!
    let skip_resp = handle_bootstrap_step_skip(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(BootstrapStepSkipRequest {
            step_id: "B2".into(),
            reason: Some("pure 0-CLI Mac host".into()),
        }),
    )
    .await;
    assert_eq!(skip_resp.status(), StatusCode::OK);

    // 2. Verify BOTH `B2` AND `B3` are persisted as `skipped` in SQLite `bootstrap_steps`!
    let steps = ledger.lock().unwrap().list_bootstrap_steps().unwrap();
    let b2 = steps.iter().find(|s| s.step_id == "B2").expect("B2 row present");
    let b3 = steps.iter().find(|s| s.step_id == "B3").expect("B3 row auto-skipped");
    assert_eq!(b2.status, "skipped");
    assert_eq!(b3.status, "skipped");
    assert!(
        b3.verify_json
            .as_deref()
            .unwrap_or("")
            .contains("skipped automatically because B2 identity was skipped"),
        "B3 skip reason must explain B2 skip invariant: {:?}",
        b3.verify_json
    );

    // 3. Verify `<state_dir>/bootstrap-checkpoint.json` records `b2_skipped = true`!
    assert!(
        is_b2_skipped_in_checkpoint(tmp.path()),
        "bootstrap-checkpoint.json MUST persist b2_skipped=true after skipping B2"
    );
    let cp = read_bootstrap_checkpoint_file(tmp.path())
        .unwrap()
        .expect("checkpoint file written");
    assert!(cp.b2_skipped);

    // 4. Completing `host.configure_cli_auth` later un-skips (`b2_skipped = false`)!
    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_cli_auth".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "skip": false,
                "providers": ["codex"],
                "stage": "B2",
                "codex_device_auth": false,
                "skip_probe": true
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();

    let mut hdrs = HeaderMap::new();
    hdrs.insert("idempotency-key", HeaderValue::from_static("idemp-r4-14-unskip"));
    let exec_resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        hdrs,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    assert_eq!(read_body_json(exec_resp).await["status"], "executed");
    assert!(
        !is_b2_skipped_in_checkpoint(tmp.path()),
        "completing host.configure_cli_auth MUST clear b2_skipped=false to re-enable B3"
    );
}

// ---------------------------------------------------------------------------
// Round-5 Test 36 (#6 & #8): macOS `/bin/zsh -n` Signing Script Compatibility,
// Pre-Import `.p12` Digest Verification, and SHA-1 Usable Identity Proof
// ---------------------------------------------------------------------------

#[test]
fn p3g_round5_finding_6_and_8_signing_script_zsh_compat_pre_import_digest_and_sha1_identity_proof()
{
    let tmp = TempDir::new().unwrap();
    let expected_p12_sha = "c".repeat(64);
    let expected_payload_sha = "d".repeat(64);

    let req_with_p12 = SetupSigningKeychainPayload {
        project_id: "acme-ios-app".into(),
        signing_user: "tsf-signer".into(),
        signing_keychain_path: "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db".into(),
        signing_identity: "Apple Distribution".into(),
        team_id: "TEAM123456".into(),
        temp_p12_path: Some("/tmp/acme-release-cert.p12".into()),
        profiles: BTreeMap::from([("org.acme.DemoApp".into(), "Acme DemoApp AppStore".into())]),
    };

    // 1. Missing/invalid p12_sha256 when temp_p12_path is present MUST fail closed!
    let err_missing_sha = format_signer_sudo_instructions(
        &req_with_p12,
        Some(tmp.path()),
        Some("op-r5-6"),
        Some(&expected_payload_sha),
        None,
    )
    .expect_err("temp_p12_path without 64-hex p12_sha256 MUST fail closed");
    assert!(err_missing_sha.contains("p12_sha256"), "got: {err_missing_sha}");

    // 2. Generated script with temp_p12_path passes `/bin/zsh -n` AND `/bin/sh -n` with ZERO syntax errors,
    //    uses POSIX/zsh silent prompt (`stty -echo; IFS= read -r P12_PASS; stty echo`), NEVER uses
    //    Bash-only `read -s -p` / `read -p`, verifies P12_SHA == expected BEFORE `security import`,
    //    and verifies leaf `CERT_SHA1` directly in `security find-identity -v -p codesigning`!
    let script_p12 = format_signer_sudo_instructions(
        &req_with_p12,
        Some(tmp.path()),
        Some("op-r5-6"),
        Some(&expected_payload_sha),
        Some(&expected_p12_sha),
    )
    .expect("format_signer_sudo_instructions succeeds");

    assert!(
        !script_p12.contains("read -r -s -p") && !script_p12.contains("read -s -p") && !script_p12.contains("read -p"),
        "signing script MUST NOT use Bash-only `read -p` / `read -s -p`: {script_p12}"
    );
    assert!(script_p12.contains("printf 'P12 password: '; stty -echo; IFS= read -r P12_PASS; stty echo; printf '\\n'"));
    assert!(script_p12.contains("ERROR: .p12 SHA-256 mismatch"));
    assert!(script_p12.contains("-fingerprint -sha1"));
    assert!(script_p12.contains("CERT_SHA1"));
    assert!(script_p12.contains("find-identity -v -p codesigning"));
    assert!(!script_p12.contains("find-certificate -a -Z"));

    let p12_check_idx = script_p12
        .find(&expected_p12_sha)
        .expect("expected p12_sha256 check present");
    let import_idx = script_p12
        .find("/usr/bin/security import")
        .expect("security import present");
    assert!(
        p12_check_idx < import_idx,
        "P12_SHA verification MUST precede `security import`: {script_p12}"
    );

    let cert_sha1_idx = script_p12
        .find("CERT_SHA1=")
        .expect("CERT_SHA1 extraction present");
    let find_id_idx = script_p12
        .find("/usr/bin/security find-identity -v -p codesigning")
        .expect("find-identity check present");
    assert!(
        cert_sha1_idx < find_id_idx,
        "CERT_SHA1 extraction MUST precede `find-identity` verification"
    );

    // Run `/bin/zsh -n` and `/bin/sh -n` syntax checks on BOTH variants!
    let mut req_no_p12 = req_with_p12.clone();
    req_no_p12.temp_p12_path = None;
    let script_no_p12 = format_signer_sudo_instructions(
        &req_no_p12,
        Some(tmp.path()),
        Some("op-r5-6-nop12"),
        Some(&expected_payload_sha),
        None,
    )
    .expect("no-p12 script succeeds");

    for (label, script) in [("with_p12", &script_p12), ("without_p12", &script_no_p12)] {
        for shell in ["/bin/zsh", "/bin/sh"] {
            if !std::path::Path::new(shell).exists() {
                continue;
            }
            let out = std::process::Command::new(shell)
                .args(["-n", "-c", script])
                .output()
                .expect("run shell syntax check");
            assert!(
                out.status.success(),
                "{shell} -n failed for {label}: stderr={} script={script}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Round-5 Test 37 (#13): Unbootstrapped Host Missing `host.toml` Reports
// `infrastructure_ready = false` Consistently Across `doctor_host` & `bootstrap_ops`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round5_finding_13_unbootstrapped_missing_host_toml_fails_ingress_and_readiness_consistently()
{
    use tsf_adapters::host_checks::evaluate_host_readiness_summary;
    use tsf_bin::doctor_host::check_local_ingress_health;
    use tsf_bin::ui::bootstrap_ops::evaluate_infrastructure_ready;

    // Unbootstrapped host (`host.toml` missing -> `host_cfg = None`):
    let ingress_check = check_local_ingress_health(None).await;
    assert_eq!(
        ingress_check.status,
        CheckStatus::Fail,
        "missing host.toml MUST fail ingress_health (not Skip): {ingress_check:?}"
    );

    // Even if Temporal + Keychain + OrbStack pass, missing `host.toml` -> `ingress_health = Fail`
    // MUST make BOTH `evaluate_host_readiness_summary` AND `evaluate_infrastructure_ready` return false!
    let checks = vec![
        HostCheckResult {
            name: "temporal_grpc_endpoint".into(),
            status: CheckStatus::Pass,
            detail: "reachable".into(),
        },
        HostCheckResult {
            name: "keychain_read".into(),
            status: CheckStatus::Pass,
            detail: "unlocked".into(),
        },
        HostCheckResult {
            name: "orbstack".into(),
            status: CheckStatus::Pass,
            detail: "running".into(),
        },
        ingress_check,
    ];
    let summary = evaluate_host_readiness_summary(&checks);
    assert!(
        !summary.infrastructure_ready,
        "doctor summary MUST NOT report infrastructure_ready=true when host.toml is missing"
    );
    assert!(
        !evaluate_infrastructure_ready(false, true, &checks, false, true, true, true),
        "bootstrap_ops MUST agree with doctor_host and report infrastructure_ready=false"
    );
}

// ---------------------------------------------------------------------------
// Round-5 Test 38 (#14): B2 Skip Propagates Persistence Errors (Never `let _ =`)
// Across Both `/local/v1/bootstrap/steps/skip` and `host.configure_cli_auth { skip: true }`
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3g_round5_finding_14_b2_skip_propagates_checkpoint_errors_never_discards() {
    use tsf_adapters::session_runtime::bootstrap_checkpoint_path;

    let tmp = TempDir::new().unwrap();
    let (state, _ledger) = build_test_state(
        tmp.path(),
        MockBootstrapBackend::new(MockHostState {
            infrastructure_ready: true,
            ..Default::default()
        }),
    );
    let caller = local_uds_caller();

    // Corrupt `bootstrap-checkpoint.json` on disk so checkpoint read/update fails!
    fs::write(bootstrap_checkpoint_path(tmp.path()), b"{not-valid-json").unwrap();

    // 1. `/local/v1/bootstrap/steps/skip` MUST propagate checkpoint failure (HTTP 500, never 200 OK!).
    let skip_resp = handle_bootstrap_step_skip(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(BootstrapStepSkipRequest {
            step_id: "B2".into(),
            reason: Some("test corrupt checkpoint error propagation".into()),
        }),
    )
    .await;
    assert_eq!(
        skip_resp.status(),
        StatusCode::INTERNAL_SERVER_ERROR,
        "skip endpoint MUST propagate checkpoint persistence error"
    );

    // 2. Approved `host.configure_cli_auth { skip: true }` MUST return `uncertain` when
    //    checkpoint persistence fails (never silently discarding B3 checkpoint errors with `let _ =`)!
    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_cli_auth".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "skip": true,
                "providers": [],
                "stage": "B2",
                "codex_device_auth": false,
                "skip_probe": true
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();

    let mut hdrs = HeaderMap::new();
    hdrs.insert("idempotency-key", HeaderValue::from_static("idemp-r5-14-err"));
    let exec_resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        hdrs,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let exec_body = read_body_json(exec_resp).await;
    assert_eq!(
        exec_body["status"], "uncertain_reconciling",
        "host.configure_cli_auth skip MUST transition to uncertain_reconciling when checkpoint persistence fails: {exec_body}"
    );
    // Round-6 P2 #7: Because `bootstrap-checkpoint.json` write failed BEFORE evidence write,
    // no durable `approval-evidence/<op_id>.json` may exist on disk!
    let op_id_unc = exec_body["operation_id"].as_str().unwrap();
    let ev_path = tmp
        .path()
        .join("approval-evidence")
        .join(format!("{op_id_unc}.json"));
    assert!(
        !ev_path.exists(),
        "approval-evidence MUST NOT be written if bootstrap-checkpoint.json write failed (#7)"
    );
}

#[tokio::test]
async fn round6_p2_6_7_8_clean_host_signing_script_atomic_b2_b3_skip_and_host_toml_ssd_floor() {
    use tsf_bin::ui::bootstrap_ops::{
        BootstrapHostOpBackend, BootstrapProbeRequest, LiveHostOpBackend,
        SetupSigningKeychainPayload, format_signer_sudo_instructions,
    };

    let tmp = TempDir::new().unwrap();

    // 1. P2 #6: Signing instructions create missing Keychain (`security create-keychain`) AND
    //    stage a `0600` signer-owned temporary `.p12` copy with `dd if=/dev/zero` cleanup trap!
    let req = SetupSigningKeychainPayload {
        project_id: "acme-ios".into(),
        signing_user: "tsf-signer".into(),
        signing_keychain_path: "/Users/tsf-signer/Library/Keychains/tsf-signing.keychain-db".into(),
        signing_identity: "Apple Distribution".into(),
        team_id: "TEAM123456".into(),
        temp_p12_path: Some("/tmp/operator-owned.p12".into()),
        profiles: BTreeMap::from([("org.acme.App".into(), "Acme AppStore".into())]),
    };
    let script = format_signer_sudo_instructions(
        &req,
        Some(tmp.path()),
        Some("op-r6-p2-6"),
        Some(&"a".repeat(64)),
        Some(&"b".repeat(64)),
    )
    .expect("generate signing instructions");
    assert!(script.contains("/usr/bin/security create-keychain"));
    assert!(script.contains("set-keychain-settings"));
    assert!(script.contains("sudo /usr/bin/mktemp -d /tmp/tsf-p12-stage.XXXXXX"));
    assert!(!script.contains(".XXXXXX.p12"));
    assert!(script.contains("sudo /usr/sbin/chown root:wheel \"$STAGED_DIR\""));
    assert!(script.contains("sudo /bin/chmod 0700 \"$STAGED_DIR\""));
    assert!(script.contains("sudo /usr/sbin/chown root:wheel \"$STAGED_P12\""));
    assert!(script.contains("sudo /bin/chmod 0400 \"$STAGED_P12\""));
    assert!(script.contains("sudo /bin/chmod +a \"user:tsf-signer allow read\" \"$STAGED_P12\""));
    assert!(script.contains("sudo /bin/chmod +a \"user:tsf-signer allow search\" \"$STAGED_DIR\""));
    assert!(!script.contains("0440"));
    assert!(!script.contains("0711"));
    assert!(!script.contains("SIGNER_GRP"));
    assert!(script.contains("/bin/dd if=/dev/zero of=\"$STAGED_P12\""));
    assert!(script.contains("trap shred_staged_p12 EXIT INT TERM"));

    // 2. P2 #7: `/local/v1/bootstrap/steps/skip` leaves SQLite clean when checkpoint write fails!
    let (state, ledger) = build_test_state(tmp.path(), LiveHostOpBackend);
    let caller = local_uds_caller();
    // Place a directory where `bootstrap-checkpoint.json` would be written to force write failure.
    fs::create_dir_all(tmp.path().join("bootstrap-checkpoint.json")).unwrap();
    let bad_skip = handle_bootstrap_step_skip(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(BootstrapStepSkipRequest {
            step_id: "B2".into(),
            reason: Some("checkpoint failure test".into()),
        }),
    )
    .await;
    assert_eq!(bad_skip.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        ledger.lock().unwrap().list_bootstrap_steps().unwrap().is_empty(),
        "failed checkpoint write in /steps/skip MUST NOT commit diverged B2/B3 rows in SQLite (#7)"
    );
    fs::remove_dir(tmp.path().join("bootstrap-checkpoint.json")).unwrap();

    // 3. P2 #8: `LiveHostOpBackend::probe_status` honors `host.toml`'s `free_ssd_floor_gib`!
    let make_host_toml = |floor: u32| {
        format!(
            r#"version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1/32"]
ui_allowed_cidrs = ["127.0.0.1/32"]

[capacity]
total_ram_gib = 64
host_reserve_gib = 8
linux_pool_gib = 24
macos_slot_gib = 16
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 50
run_archive_ceiling_gib = 20
free_ssd_floor_gib = {floor}
max_concurrent_agy = 2
max_concurrent_claude = 1
max_concurrent_codex = 2
reserve_pct_agy_gemini = 20
reserve_pct_claude_max = 20
reserve_pct_agy_3p = 20
reserve_pct_codex_chatgpt = 20

[signing]
committer_name = "TSF Bot"
committer_email = "tsf@example.com"
ssh_signing_keychain_account = "tsf-git-ssh-signing"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[observability]
ops_repo = "acme/tsf-ops"
desktop_notifications = true
"#
        )
    };
    let live = LiveHostOpBackend;
    let high_toml = make_host_toml(999_999);
    tsf_policy::config::HostConfig::from_toml_str(&high_toml).expect("valid high-floor host.toml");
    fs::write(tmp.path().join("host.toml"), &high_toml).unwrap();
    let high_floor_snap = live
        .probe_status(Some(tmp.path()), &BootstrapProbeRequest::default())
        .await
        .unwrap();
    assert!(
        !high_floor_snap.ssd_ok,
        "probe_status MUST honor host.toml free_ssd_floor_gib=999999 (ssd_ok=false)"
    );
    let low_toml = make_host_toml(1);
    tsf_policy::config::HostConfig::from_toml_str(&low_toml).expect("valid low-floor host.toml");
    fs::write(tmp.path().join("host.toml"), &low_toml).unwrap();
    let low_floor_snap = live
        .probe_status(Some(tmp.path()), &BootstrapProbeRequest::default())
        .await
        .unwrap();
    assert!(
        low_floor_snap.ssd_ok,
        "probe_status MUST honor host.toml free_ssd_floor_gib=1 (ssd_ok=true)"
    );
}

// ---------------------------------------------------------------------------
// Round-7 Regression Tests (P1 #1, P1 #3, P1 #4 & P2 #5, P2 #6)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn round7_p1_1_nonexistent_keychain_with_fresh_receipt_never_shreds_p12() {
    use tsf_adapters::crypto::sha256_hex;
    use tsf_adapters::host_checks::{
        SigningKeychainVerificationReceipt, signing_keychain_receipt_path,
    };
    use tsf_bin::ui::bootstrap_ops::LiveHostOpBackend;

    let tmp = TempDir::new().unwrap();
    let p12_path = tmp.path().join("do-not-shred.p12");
    fs::write(&p12_path, b"CRITICAL_P12_MUST_SURVIVE_NONEXISTENT_KC").unwrap();
    let p12_sha = sha256_hex(b"CRITICAL_P12_MUST_SURVIVE_NONEXISTENT_KC");

    let (state, _ledger) = build_test_state(tmp.path(), LiveHostOpBackend);
    let caller = local_uds_caller();
    let nonexistent_kc = "/Users/tsf-signer-nonexistent-r7-p1-1/Library/Keychains/tsf-release.keychain-db";

    // Attempt 1: obtain operation_id & payload_sha256
    let p1_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer-nonexistent-r7-p1-1",
                "signing_keychain_path": nonexistent_kc,
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": p12_path.display().to_string(),
                "profiles": { "org.acme.DemoApp": "Acme DemoApp AppStore" }
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(p1_resp.status(), StatusCode::CREATED);
    let prop1: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p1_resp).await).unwrap();

    let mut h1 = HeaderMap::new();
    h1.insert("idempotency-key", HeaderValue::from_static("idemp-r7-p1-1-a"));
    let r1 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        h1,
        AxumPath(prop1.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop1.approval_manifest,
            prop1.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body1 = read_body_json(r1).await;
    let op_id_1 = body1["operation_id"].as_str().unwrap().to_string();
    assert!(p12_path.exists());

    // Write a fresh, validly-bound receipt even though the Keychain file DOES NOT EXIST!
    let receipt_path = signing_keychain_receipt_path(tmp.path(), "acme-ios-app", nonexistent_kc);
    fs::create_dir_all(receipt_path.parent().unwrap()).unwrap();
    let receipt = SigningKeychainVerificationReceipt {
        project_id: "acme-ios-app".into(),
        keychain_path: nonexistent_kc.into(),
        signer_user: "tsf-signer-nonexistent-r7-p1-1".into(),
        signing_identity: Some("Apple Distribution".into()),
        team_id: Some("TEAM123456".into()),
        identity_fingerprint: "0123456789ABCDEF0123456789ABCDEF01234567".into(),
        operation_id: op_id_1,
        payload_sha256: prop1.approval_manifest.payload_sha256.clone(),
        p12_sha256: Some(p12_sha),
        verified_at_ms: tsf_adapters::time::current_unix_ms(),
    };
    fs::write(&receipt_path, serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();

    // Attempt 2: MUST REJECT nonexistent Keychain (never executing, NEVER shredding `.p12`)!
    let p2_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "release.setup_signing_keychain".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "project_id": "acme-ios-app",
                "signing_user": "tsf-signer-nonexistent-r7-p1-1",
                "signing_keychain_path": nonexistent_kc,
                "signing_identity": "Apple Distribution",
                "team_id": "TEAM123456",
                "temp_p12_path": p12_path.display().to_string(),
                "profiles": { "org.acme.DemoApp": "Acme DemoApp AppStore" }
            }),
            session_id: None,
        }),
    )
    .await;
    let prop2: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p2_resp).await).unwrap();

    let mut h2 = HeaderMap::new();
    h2.insert("idempotency-key", HeaderValue::from_static("idemp-r7-p1-1-b"));
    let r2 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        h2,
        AxumPath(prop2.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop2.approval_manifest,
            prop2.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body2 = read_body_json(r2).await;
    assert_ne!(
        body2["status"], "executed",
        "nonexistent Keychain with fresh receipt MUST NOT execute: {body2}"
    );
    assert!(
        p12_path.exists(),
        "temporary .p12 MUST NEVER be shredded when Keychain does not exist on disk!"
    );
    assert_eq!(
        fs::read(&p12_path).unwrap(),
        b"CRITICAL_P12_MUST_SURVIVE_NONEXISTENT_KC"
    );
}

#[tokio::test]
async fn round7_p1_3_ingress_network_enforces_diff_sha256_against_live_host_toml_drift() {
    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    // Write initial `host.toml`
    let initial_host_toml = r#"version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1/32"]
ui_allowed_cidrs = ["127.0.0.0/8", "10.0.0.0/8"]

[capacity]
total_ram_gib = 64
host_reserve_gib = 16
linux_pool_gib = 24
macos_slot_gib = 12
macos_slots = 2
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 50
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 15
reserve_pct_agy_3p = 15

[signing]
committer_name = "TSF Bot"
committer_email = "tsf@example.com"
ssh_signing_keychain_account = "tsf-git-ssh-signing"
codesign_cert_sha1 = "0123456789abcdef0123456789abcdef01234567"

[github]

[observability]
ops_repo = "acme/tsf-ops"
desktop_notifications = true
"#;
    fs::write(tmp.path().join("host.toml"), initial_host_toml).unwrap();

    // 1. Draft a `host.configure_ingress_network` proposal against initial `host.toml`.
    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_ingress_network".into(),
            target: None,
            summary: None,
            canonical_payload: json!({
                "bind_host": "0.0.0.0",
                "bind_port": 7334,
                "lan_ip": "10.50.0.10",
                "allowed_cidrs": ["127.0.0.0/8", "10.50.0.0/24"]
            }),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();

    // 2. Intervening edit tightens `ui_allowed_cidrs` in live `host.toml` BEFORE execution!
    let tightened_host_toml = initial_host_toml.replace(
        r#"ui_allowed_cidrs = ["127.0.0.0/8", "10.0.0.0/8"]"#,
        r#"ui_allowed_cidrs = ["127.0.0.1/32"]"#,
    );
    fs::write(tmp.path().join("host.toml"), &tightened_host_toml).unwrap();

    // 3. Approving the stale proposal MUST fail closed with drift error and NOT overwrite `host.toml`!
    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", HeaderValue::from_static("idemp-r7-p1-3-drift"));
    let exec_resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        headers,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body = read_body_json(exec_resp).await;
    assert_eq!(
        body["status"], "failed",
        "stale host.configure_ingress_network approval after host.toml drift MUST fail closed: {body}"
    );
    let live_after = fs::read_to_string(tmp.path().join("host.toml")).unwrap();
    assert_eq!(
        live_after, tightened_host_toml,
        "tightened host.toml MUST NOT be overwritten by stale approval!"
    );
}

#[test]
fn round7_p1_4_p2_5_zero_toctou_staged_p12_subshell_trap_and_macos_mktemp() {
    use std::process::Command;

    let tmp = TempDir::new().unwrap();
    let expected_payload_sha = "a".repeat(64);
    let expected_p12_sha = "b".repeat(64);
    let p12_src = "/tmp/operator-source-cert.p12";
    let req = SetupSigningKeychainPayload {
        project_id: "acme-ios".into(),
        signing_user: "tsf-signer".into(),
        signing_keychain_path: "/Users/tsf-signer/Library/Keychains/tsf-signing.keychain-db".into(),
        signing_identity: "Apple Distribution".into(),
        team_id: "TEAM123456".into(),
        temp_p12_path: Some(p12_src.into()),
        profiles: BTreeMap::from([("org.acme.App".into(), "Acme AppStore".into())]),
    };

    let script = format_signer_sudo_instructions(
        &req,
        Some(tmp.path()),
        Some("op-r7-p1-4"),
        Some(&expected_payload_sha),
        Some(&expected_p12_sha),
    )
    .expect("generate zero-TOCTOU signing script");

    // 1. Wrapped in subshell `( set -eu; ... )` so trap fires immediately on any failure!
    assert!(
        script.starts_with("( set -eu; ") && script.ends_with(" )"),
        "signing script MUST be wrapped in a subshell `( set -eu; ... )`: {script}"
    );

    // 2. macOS-safe trailing `XXXXXX` mktemp -d (NO `.p12` suffix after `XXXXXX`!)
    assert!(script.contains("sudo /usr/bin/mktemp -d /tmp/tsf-p12-stage.XXXXXX"));
    assert!(!script.contains(".XXXXXX.p12"));

    // 3. Zero-TOCTOU & immutable staging ordering (Round-9 P1 #2 macOS ACLs):
    //    root:wheel 0700 dir -> cp source -> chown root:wheel + chmod 0400 + ACLs ->
    //    root shasum on "$STAGED_P12" -> security import "$STAGED_P12" ->
    //    root openssl pkcs12 -in "$STAGED_P12" -> shred_staged_p12 -> receipt write!
    let dir_chmod_pos = script
        .find("sudo /bin/chmod 0700 \"$STAGED_DIR\"")
        .expect("0700 STAGED_DIR present");
    let cp_pos = script
        .find(&format!("sudo /bin/cp '{p12_src}' \"$STAGED_P12\""))
        .expect("cp source to STAGED_P12 present");
    let chown_pos = script
        .find("sudo /usr/sbin/chown root:wheel \"$STAGED_P12\"")
        .expect("chown root:wheel STAGED_P12 present");
    let chmod_pos = script
        .find("sudo /bin/chmod 0400 \"$STAGED_P12\"")
        .expect("chmod 0400 STAGED_P12 present");
    let acl_file_pos = script
        .find("sudo /bin/chmod +a \"user:tsf-signer allow read\" \"$STAGED_P12\"")
        .expect("ACL allow read on STAGED_P12 present");
    let acl_dir_pos = script
        .find("sudo /bin/chmod +a \"user:tsf-signer allow search\" \"$STAGED_DIR\"")
        .expect("ACL allow search on STAGED_DIR present");
    let sha_pos = script
        .find("sudo /usr/bin/shasum -a 256 \"$STAGED_P12\"")
        .expect("root shasum on STAGED_P12 present");
    let import_pos = script
        .find("/usr/bin/security import \"$STAGED_P12\"")
        .expect("security import STAGED_P12 present");
    let openssl_pos = script
        .find("sudo /usr/bin/openssl pkcs12 -in \"$STAGED_P12\"")
        .expect("root openssl pkcs12 reads from STAGED_P12");
    let shred_call_pos = script
        .find("&& shred_staged_p12 &&")
        .expect("explicit shred_staged_p12 before receipt write");
    let receipt_pos = script
        .rfind("mkdir -p")
        .expect("receipt write present");
    assert!(
        dir_chmod_pos < cp_pos
            && cp_pos < chown_pos
            && chown_pos < chmod_pos
            && chmod_pos < acl_file_pos
            && acl_file_pos < acl_dir_pos
            && acl_dir_pos < sha_pos
            && sha_pos < import_pos
            && import_pos < openssl_pos
            && openssl_pos < shred_call_pos
            && shred_call_pos < receipt_pos
    );
    // Original source path MUST appear ONCE ONLY (in `cp`), NEVER reopened afterwards!
    assert_eq!(
        script.matches(p12_src).count(),
        1,
        "original .p12 path MUST only be opened once during staging copy (zero TOCTOU): {script}"
    );

    // 4. Both `/bin/sh -n` AND `/bin/zsh -n` pass with zero syntax errors!
    for shell in ["/bin/sh", "/bin/zsh"] {
        if Path::new(shell).exists() {
            let out = Command::new(shell)
                .args(["-n", "-c", &script])
                .output()
                .expect("syntax check shell");
            assert!(
                out.status.success(),
                "{shell} -n syntax check failed: stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    // 5. Actually invoke `/usr/bin/mktemp /tmp/tsf-p12-import.XXXXXX` twice and verify unique paths!
    let mk1 = Command::new("/usr/bin/mktemp")
        .arg("/tmp/tsf-p12-import.XXXXXX")
        .output()
        .expect("run mktemp 1");
    let mk2 = Command::new("/usr/bin/mktemp")
        .arg("/tmp/tsf-p12-import.XXXXXX")
        .output()
        .expect("run mktemp 2");
    assert!(mk1.status.success() && mk2.status.success());
    let p1 = String::from_utf8_lossy(&mk1.stdout).trim().to_string();
    let p2 = String::from_utf8_lossy(&mk2.stdout).trim().to_string();
    let _ = fs::remove_file(&p1);
    let _ = fs::remove_file(&p2);
    assert_ne!(p1, p2, "macOS mktemp MUST produce unique filenames with zero collisions");
    assert!(p1.starts_with("/tmp/tsf-p12-import.") && !p1.ends_with("XXXXXX"));
}

#[tokio::test]
async fn round7_p2_6_bootstrap_http_proposals_reject_invalid_cli_stage_unpinned_image_and_unknown_fields()
{
    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    let invalid_cases = [
        (
            "host.configure_cli_auth",
            json!({ "skip": true, "stage": "B5" }),
        ),
        (
            "host.configure_cli_auth",
            json!({ "skip": true, "stage": "B4" }),
        ),
        (
            "host.configure_cli_auth",
            json!({ "skip": true, "unknown_flag": true }),
        ),
        (
            "host.probe_prerequisites",
            json!({ "bootstrap_image": "ghcr.io/example/tsf-boot:latest" }),
        ),
        (
            "host.verify_bootstrap_substrate",
            json!({ "image_ref": "ghcr.io/example/tsf-boot:latest" }),
        ),
        (
            "host.install_and_start_services",
            json!({ "bogus_field": "rejected" }),
        ),
    ];

    for (op, payload) in invalid_cases {
        let resp = handle_create_bootstrap_proposal(
            State(Arc::clone(&state)),
            Extension(caller.clone()),
            axum::Json(CreateBootstrapProposalRequest {
                operation: op.into(),
                target: None,
                summary: None,
                canonical_payload: payload.clone(),
                session_id: None,
            }),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "operation '{op}' with invalid payload {payload} MUST return 400"
        );
    }
}

// ---------------------------------------------------------------------------
// Round-8 Regression Tests (P1 #1/#2/#3, P2 #4/#6/#7)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn round8_p1_1_p2_6_mcp_agent_ingress_proposal_executes_cleanly_through_default_executor_with_evidence()
{
    use tsf_adapters::session_runtime::{
        BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION, BootstrapHostMcpBridgeCore,
    };
    use tsf_bin::ui::bootstrap_ops::LiveHostOpBackend;

    let tmp = TempDir::new().unwrap();
    let (state, ledger) = build_test_state(tmp.path(), LiveHostOpBackend);
    let caller = AuthenticatedCaller::local_uds();
    let now_ms = tsf_adapters::time::current_unix_ms();

    // Seed an existing host.toml to verify live diff against existing file matches byte-for-byte!
    let initial_host_toml = r#"
version = 1
[temporal]
profile = "factory"
[ingress]
webhook_bind = "127.0.0.1:7335"
ui_bind = "127.0.0.1:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]
[capacity]
total_ram_gib = 128
host_reserve_gib = 32
linux_pool_gib = 48
macos_slot_gib = 24
macos_slots = 1
tart_base_image = "tsf-macos-xcode-27.2"
runner_cache_ceiling_gib = 40
run_archive_ceiling_gib = 10
free_ssd_floor_gib = 80
max_concurrent_agy = 2
max_concurrent_claude = 2
max_concurrent_codex = 2
reserve_pct_agy_gemini = 15
reserve_pct_claude_max = 0
reserve_pct_agy_3p = 0
reserve_pct_codex_chatgpt = 0
[signing]
committer_name = "TSF Operator"
committer_email = "operator@localhost.invalid"
ssh_signing_keychain_account = "github-ssh-signing-ed25519"
codesign_cert_sha1 = ""
[github]
[observability]
ops_repo = "local-operator/tsf-ops"
desktop_notifications = true
"#;
    fs::write(tmp.path().join("host.toml"), initial_host_toml).unwrap();

    // 1. Create a host_onboarding agent session + running turn.
    let (sid, tid, writer_rev) = {
        let guard = ledger.lock().unwrap();
        let (sess, att) = guard
            .create_interactive_session(&CreateSessionParams {
                profile: SessionProfile::HostOnboarding,
                project_id: None,
                repo: None,
                workitem_id: None,
                pinned_sha: None,
                harness: Some("codex".into()),
                adapter_mode: "app_server".into(),
                execution_mode: SessionExecutionMode::BootstrapContainer,
                title: "Round-8 MCP Ingress E2E".into(),
                created_by_device: caller.device_id.clone(),
                caller_authority: CallerAuthority::LocalMacUds,
                idempotency_key: Some("r8-p1-1-sess".into()),
                now_ms,
            })
            .unwrap();
        let turn = guard
            .submit_interactive_turn(&SubmitTurnParams {
                session_id: sess.session_id.clone(),
                caller_device_id: caller.device_id.clone(),
                idempotency_key: "r8-p1-1-turn".into(),
                prompt: "Configure host.toml ingress network".into(),
                harness: "codex".into(),
                model: None,
                writer_revision: att.writer_revision,
                now_ms: now_ms + 1,
            })
            .unwrap();
        guard
            .mark_turn_running(
                &sess.session_id,
                &turn.turn_id,
                "codex",
                None,
                "app_server",
                None,
                false,
                None,
                now_ms + 2,
            )
            .unwrap();
        (sess.session_id, turn.turn_id, att.writer_revision)
    };

    // 2. Agent proposes `host.configure_ingress_network` via `BootstrapHostMcpBridgeCore`!
    let bridge = BootstrapHostMcpBridgeCore::new(
        Some(tmp.path().to_path_buf()),
        Arc::clone(&ledger),
        &sid,
        &tid,
        caller.principal(),
        None,
    );
    let resp = bridge
        .handle_jsonrpc_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": BOOTSTRAP_MCP_TOOL_PROPOSE_HOST_OPERATION,
                "arguments": {
                    "proposal_kind": "host_operation",
                    "operation": "host.configure_ingress_network",
                    "target": "host:host.toml",
                    "summary": "Configure LAN ingress CIDR",
                    "canonical_payload": {
                        "bind_host": "127.0.0.1",
                        "bind_port": 7334,
                        "webhook_port": 7335,
                        "lan_ip": "198.51.100.25",
                        "allowed_cidrs": ["127.0.0.0/8", "198.51.100.0/24"],
                        "ops_repo": "acme/tsf-ops",
                        "committer_name": "Acme Factory",
                        "committer_email": "factory@example.com"
                    }
                }
            }
        }))
        .unwrap();
    assert_eq!(resp["result"]["isError"], json!(false), "{resp}");

    let manifest = {
        let guard = ledger.lock().unwrap();
        let approvals = guard.list_session_approvals(&sid, true).unwrap();
        assert_eq!(approvals.len(), 1);
        approvals[0].clone()
    };
    assert!(
        manifest
            .validation_evidence_sha256
            .as_deref()
            .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())),
        "MCP-generated bootstrap approval MUST carry non-empty 64-hex validation_evidence_sha256: {manifest:?}"
    );

    // 3. Approve & execute through `DefaultApprovalOperationExecutor` (via `handle_resolve_bootstrap_approval`)!
    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", HeaderValue::from_static("r8-p1-1-exec"));
    let exec_resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        headers,
        AxumPath(manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &manifest,
            writer_rev,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let exec_body = read_body_json(exec_resp).await;
    assert_eq!(
        exec_body["status"], "executed",
        "MCP agent-generated host.configure_ingress_network MUST execute cleanly through DefaultApprovalOperationExecutor: {exec_body}"
    );
    let updated_raw = fs::read_to_string(tmp.path().join("host.toml")).unwrap();
    let updated_cfg = HostConfig::from_toml_str(&updated_raw).unwrap();
    assert_eq!(updated_cfg.ingress.lan_ip.as_deref(), Some("198.51.100.25"));
    assert_eq!(
        updated_cfg.ingress.ui_allowed_cidrs,
        vec!["127.0.0.0/8".to_string(), "198.51.100.0/24".to_string()]
    );
}

#[test]
fn round8_p1_2_p2_4_immutable_root_p12_staging_and_fail_closed_shred_before_receipt() {
    use std::process::Command;

    let tmp = TempDir::new().unwrap();
    let p12_src = tmp.path().join("operator-release.p12");
    fs::write(&p12_src, b"REAL_PKCS12_SECRET_PAYLOAD_BYTES_R8").unwrap();
    let expected_p12_sha = sha256_hex(b"REAL_PKCS12_SECRET_PAYLOAD_BYTES_R8");
    let expected_payload_sha = "d".repeat(64);
    let kc_path = "/Users/tsf-signer/Library/Keychains/tsf-release.keychain-db";

    let req = SetupSigningKeychainPayload {
        project_id: "acme-ios".into(),
        signing_user: "tsf-signer".into(),
        signing_keychain_path: kc_path.into(),
        signing_identity: "Apple Distribution".into(),
        team_id: "TEAM123456".into(),
        temp_p12_path: Some(p12_src.display().to_string()),
        profiles: BTreeMap::from([("org.acme.App".into(), "Acme AppStore".into())]),
    };

    let raw_script = format_signer_sudo_instructions(
        &req,
        Some(tmp.path()),
        Some("op-r8-p1-2"),
        Some(&expected_payload_sha),
        Some(&expected_p12_sha),
    )
    .expect("generate Round-8 immutable staging signing script");

    // 1. Raw unmodified script passes `/bin/sh -n` and `/bin/zsh -n`!
    for shell in ["/bin/sh", "/bin/zsh"] {
        if Path::new(shell).exists() {
            let out = Command::new(shell)
                .args(["-n", "-c", &raw_script])
                .output()
                .expect("syntax check shell");
            assert!(
                out.status.success(),
                "{shell} -n syntax check failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    // 2. Build a hermetic mock bin directory intercepting ONLY external tools (`sudo`, `id`,
    //    `security`, `openssl`, `stty`) while running the EXACT generated control flow,
    //    `shred_staged_p12`, `trap`, and receipt write!
    let mock_bin = tmp.path().join("mock-bin");
    fs::create_dir_all(&mock_bin).unwrap();
    let stage_root = tmp.path().join("mock-tmp");
    fs::create_dir_all(&stage_root).unwrap();

    // Mock `sudo`: strips `-u <user>`, ignores `chown` & macOS `+a`/`-N` ACL calls (since the
    // unprivileged test user cannot chown to root or reference non-existent OpenDirectory users),
    // intercepts failure modes via env var `MOCK_FAIL_CMD` (`dd`, `rm`, `test`), and runs
    // everything else locally!
    let mock_sudo = mock_bin.join("sudo");
    fs::write(
        &mock_sudo,
        r#"#!/bin/sh
if [ "${1:-}" = "-u" ]; then
    shift 2
fi
cmd="${1:-}"
case "$cmd" in
    /usr/sbin/chown|chown)
        exit 0
        ;;
    /bin/chmod|chmod)
        if [ "${2:-}" = "+a" ] || [ "${2:-}" = "-N" ]; then
            exit 0
        fi
        exec "$@"
        ;;
    /bin/dd|dd)
        if [ "${MOCK_FAIL_CMD:-}" = "dd" ]; then
            echo "mock dd failure" >&2
            exit 1
        fi
        exec "$@"
        ;;
    /bin/rm|rm)
        if [ "${MOCK_FAIL_CMD:-}" = "rm" ]; then
            echo "mock rm failure" >&2
            exit 1
        fi
        exec "$@"
        ;;
    /bin/test|test)
        if [ "${MOCK_FAIL_CMD:-}" = "test" ]; then
            exit 1
        fi
        exec "$@"
        ;;
    *)
        exec "$@"
        ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&mock_sudo, fs::Permissions::from_mode(0o755)).unwrap();

    let mock_id = mock_bin.join("id");
    fs::write(&mock_id, "#!/bin/sh\necho staff\n").unwrap();
    fs::set_permissions(&mock_id, fs::Permissions::from_mode(0o755)).unwrap();

    let mock_stty = mock_bin.join("stty");
    fs::write(&mock_stty, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&mock_stty, fs::Permissions::from_mode(0o755)).unwrap();

    let mock_security = mock_bin.join("security");
    fs::write(
        &mock_security,
        r#"#!/bin/sh
case "${1:-}" in
    find-identity)
        echo '  1) AABBCCDDEEFF00112233445566778899AABBCCDD "Apple Distribution: Acme Inc (TEAM123456)"'
        exit 0
        ;;
    *)
        exit 0
        ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&mock_security, fs::Permissions::from_mode(0o755)).unwrap();

    let mock_openssl = mock_bin.join("openssl");
    fs::write(
        &mock_openssl,
        r#"#!/bin/sh
case "${1:-}" in
    pkcs12)
        echo "MOCK-CERT-PEM"
        exit 0
        ;;
    x509)
        echo "SHA1 Fingerprint=AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD"
        exit 0
        ;;
    *)
        exit 0
        ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(&mock_openssl, fs::Permissions::from_mode(0o755)).unwrap();

    let receipt_path =
        tsf_adapters::host_checks::signing_keychain_receipt_path(tmp.path(), "acme-ios", kc_path);
    let fake_kc = tmp.path().join("mock-kc-exists");
    fs::write(&fake_kc, b"kc").unwrap();

    // Rewrite ONLY the hardcoded tool paths & mock keychain existence check in the test runner
    // while keeping every single line of control flow, `shred_staged_p12`, `trap`, and receipt write intact!
    let harness_script = raw_script
        .replace("/usr/bin/id", &mock_id.display().to_string())
        .replace("/usr/bin/security", &mock_security.display().to_string())
        .replace("/usr/bin/openssl", &mock_openssl.display().to_string())
        .replace("/tmp/tsf-p12-stage.XXXXXX", &format!("{}/tsf-p12-stage.XXXXXX", stage_root.display()))
        .replace(&format!("test -f '{kc_path}'"), &format!("test -f '{}'", fake_kc.display()))
        .replace("mkdir -p \"$KC_DIR\"", "true");

    let run_with_fail_mode = |fail_mode: &str| {
        let _ = fs::remove_file(&receipt_path);
        // Clean any leftover stage dirs from prior failure tests
        if let Ok(entries) = fs::read_dir(&stage_root) {
            for e in entries.flatten() {
                let _ = fs::remove_dir_all(e.path());
            }
        }
        let mut child = Command::new("/bin/sh")
            .args(["-c", &harness_script])
            .env("PATH", format!("{}:/usr/bin:/bin", mock_bin.display()))
            .env("MOCK_FAIL_CMD", fail_mode)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("spawn signing script");
        {
            use std::io::Write as _;
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(b"mock-p12-pass\n").unwrap();
        }
        child.wait_with_output().expect("wait signing script")
    };

    // Case A: Mocked `dd` zero-overwrite failure -> MUST exit non-zero WITHOUT writing receipt!
    let dd_out = run_with_fail_mode("dd");
    assert!(
        !dd_out.status.success(),
        "dd failure MUST exit non-zero: stdout={} stderr={}",
        String::from_utf8_lossy(&dd_out.stdout),
        String::from_utf8_lossy(&dd_out.stderr)
    );
    assert!(
        !receipt_path.exists(),
        "receipt JSON MUST NOT be written when dd zero-overwrite fails!"
    );

    // Case B: Mocked `rm -rf` failure -> MUST exit non-zero WITHOUT writing receipt!
    let rm_out = run_with_fail_mode("rm");
    assert!(
        !rm_out.status.success(),
        "rm -rf failure MUST exit non-zero: stdout={} stderr={}",
        String::from_utf8_lossy(&rm_out.stdout),
        String::from_utf8_lossy(&rm_out.stderr)
    );
    assert!(
        !receipt_path.exists(),
        "receipt JSON MUST NOT be written when rm -rf fails!"
    );

    // Case C: Mocked `sudo /bin/test` failure -> MUST exit non-zero WITHOUT writing receipt!
    let test_out = run_with_fail_mode("test");
    assert!(
        !test_out.status.success(),
        "sudo test failure MUST exit non-zero: stdout={} stderr={}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );
    assert!(
        !receipt_path.exists(),
        "receipt JSON MUST NOT be written when sudo test fails!"
    );

    // Case D: Happy path -> exits 0, removes staged dir completely, and writes verified receipt!
    let ok_out = run_with_fail_mode("");
    assert!(
        ok_out.status.success(),
        "happy path signing script MUST succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert!(receipt_path.is_file(), "happy path MUST write receipt JSON");
    assert_eq!(
        fs::read_dir(&stage_root).unwrap().count(),
        0,
        "staged p12 directory MUST be completely removed after shred_staged_p12"
    );
}

#[tokio::test]
async fn round8_p1_3_bootstrap_ops_rejects_root_operator_and_non_signer_keychains() {
    use tsf_adapters::host_checks::current_operator_usernames;
    use tsf_bin::ui::bootstrap_ops::LiveHostOpBackend;

    let tmp = TempDir::new().unwrap();
    let (state, _ledger) = build_test_state(tmp.path(), LiveHostOpBackend);
    let caller = local_uds_caller();
    let op_user = current_operator_usernames()
        .into_iter()
        .next()
        .unwrap_or_else(|| "operator".into());

    let bad_pairs: Vec<(&str, String)> = vec![
        ("root", "/Users/root/Library/Keychains/tsf-release.keychain-db".into()),
        ("ROOT", "/Users/ROOT/Library/Keychains/tsf-release.keychain-db".into()),
        ("wheel", "/Users/wheel/Library/Keychains/tsf-release.keychain-db".into()),
        ("admin", "/Users/admin/Library/Keychains/tsf-release.keychain-db".into()),
        ("nobody", "/Users/nobody/Library/Keychains/tsf-release.keychain-db".into()),
        ("daemon", "/Users/daemon/Library/Keychains/tsf-release.keychain-db".into()),
        (
            op_user.as_str(),
            format!("/Users/{op_user}/Library/Keychains/tsf-release.keychain-db"),
        ),
        (
            "tsf-signer",
            "/Users/other-user/Library/Keychains/tsf-release.keychain-db".into(),
        ),
        (
            "tsf-signer",
            "/Library/Keychains/System.keychain".into(),
        ),
        (
            "tsf-signer",
            "/Users/tsf-signer/Library/Keychains/login.keychain-db".into(),
        ),
        (
            "tsf-signer",
            tmp.path().join("tsf-release.keychain-db").display().to_string(),
        ),
    ];

    for (user, kc) in bad_pairs {
        let resp = handle_create_bootstrap_proposal(
            State(Arc::clone(&state)),
            Extension(caller.clone()),
            axum::Json(CreateBootstrapProposalRequest {
                operation: "release.setup_signing_keychain".into(),
                target: None,
                summary: None,
                canonical_payload: json!({
                    "project_id": "acme-ios",
                    "signing_user": user,
                    "signing_keychain_path": kc,
                    "signing_identity": "Apple Distribution",
                    "team_id": "TEAM123456",
                }),
                session_id: None,
            }),
        )
        .await;
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "bootstrap proposal MUST reject signing_user='{user}', signing_keychain_path='{kc}'"
        );

        let direct = format_signer_sudo_instructions(
            &SetupSigningKeychainPayload {
                project_id: "acme-ios".into(),
                signing_user: user.into(),
                signing_keychain_path: kc.clone(),
                signing_identity: "Apple Distribution".into(),
                team_id: "TEAM123456".into(),
                temp_p12_path: None,
                profiles: BTreeMap::new(),
            },
            Some(tmp.path()),
            Some("op-reject"),
            Some(&"a".repeat(64)),
            None,
        );
        assert!(
            direct.is_err(),
            "format_signer_sudo_instructions MUST reject signing_user='{user}', kc='{kc}'"
        );
    }
}

#[tokio::test]
async fn round8_p2_7_doctor_host_and_mcp_readiness_agree_on_temporal_precedence() {
    use std::net::TcpListener;
    use tsf_adapters::host_checks::collect_sync_host_readiness_checks_with_options;
    use tsf_bin::doctor_host::{HostDoctorOptions, collect_host_checks_unprivileged};

    let tmp = TempDir::new().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let live_addr = listener.local_addr().unwrap();

    // Plant a stray `<state_dir>/temporal.toml` pointing to a dead port AND an authoritative
    // `temporal.toml` pointing to `live_addr`.
    fs::write(
        tmp.path().join("temporal.toml"),
        "[profile.factory]\naddress = \"127.0.0.1:1\"\n",
    )
    .unwrap();
    let auth_temporal = tmp.path().join("canonical-temporal.toml");
    fs::write(
        &auth_temporal,
        format!("[profile.factory]\naddress = \"{live_addr}\"\n"),
    )
    .unwrap();

    let missing_softnet = tmp.path().join("missing-softnet");
    let doctor_checks = collect_host_checks_unprivileged(&HostDoctorOptions {
        state_dir: Some(tmp.path().to_path_buf()),
        softnet_path: Some(missing_softnet.clone()),
        gh_bin: Some(tmp.path().join("missing-gh")),
        tart_bin: Some(tmp.path().join("missing-tart")),
        tart_base_image: None,
        ssd_floor_gib: Some(1),
        temporal_address: None,
        temporal_config_path: Some(auth_temporal.clone()),
        verify_live: false,
        github_api_base_url: None,
        swag_webhook_url: String::new(),
        json: true,
    })
    .await
    .unwrap();

    let (_mcp_summary, mcp_checks) = collect_sync_host_readiness_checks_with_options(
        Some(tmp.path()),
        true,
        Some(&auth_temporal),
        &missing_softnet,
    );

    let doc_temp = doctor_checks
        .iter()
        .find(|c| c.name == "temporal_grpc_endpoint")
        .unwrap();
    let mcp_temp = mcp_checks
        .iter()
        .find(|c| c.name == "temporal_grpc_endpoint")
        .unwrap();
    assert_eq!(doc_temp.status, CheckStatus::Pass, "{doc_temp:?}");
    assert_eq!(mcp_temp.status, CheckStatus::Pass, "{mcp_temp:?}");
    assert!(doc_temp.detail.contains(&live_addr.to_string()));
    assert!(mcp_temp.detail.contains(&live_addr.to_string()));
}

#[test]
fn round9_p1_2_staged_p12_uses_macos_acls_0700_0400_and_never_group_readable() {
    let tmp = TempDir::new().unwrap();
    let req = SetupSigningKeychainPayload {
        project_id: "acme-ios".into(),
        signing_user: "tsf-signer".into(),
        signing_keychain_path: "/Users/tsf-signer/Library/Keychains/tsf-signing.keychain-db".into(),
        signing_identity: "Apple Distribution".into(),
        team_id: "TEAM123456".into(),
        temp_p12_path: Some("/tmp/operator-export.p12".into()),
        profiles: BTreeMap::from([("com.acme.App".into(), "Acme AppStore".into())]),
    };

    let script = format_signer_sudo_instructions(
        &req,
        Some(tmp.path()),
        Some("op-r9-p1-2"),
        Some(&"a".repeat(64)),
        Some(&"b".repeat(64)),
    )
    .expect("format_signer_sudo_instructions must succeed");

    // Exact macOS ACL hardening: 0700 dir + allow search, 0400 file + allow read, ZERO group/world access!
    assert!(script.contains("sudo /usr/sbin/chown root:wheel \"$STAGED_DIR\""));
    assert!(script.contains("sudo /bin/chmod 0700 \"$STAGED_DIR\""));
    assert!(script.contains("sudo /bin/chmod +a \"user:tsf-signer allow search\" \"$STAGED_DIR\""));
    assert!(script.contains("sudo /usr/sbin/chown root:wheel \"$STAGED_P12\""));
    assert!(script.contains("sudo /bin/chmod 0400 \"$STAGED_P12\""));
    assert!(script.contains("sudo /bin/chmod +a \"user:tsf-signer allow read\" \"$STAGED_P12\""));
    for forbidden in ["0440", "0711", "SIGNER_GRP"] {
        assert!(
            !script.contains(forbidden),
            "P1 #2 violation: script must NOT contain '{forbidden}': {script}"
        );
    }

    // Both `/bin/sh -n` and `/bin/zsh -n` MUST accept the generated command cleanly.
    for shell in ["/bin/sh", "/bin/zsh"] {
        if Path::new(shell).exists() {
            let out = std::process::Command::new(shell)
                .args(["-n", "-c", &script])
                .output()
                .expect("run shell -n syntax check");
            assert!(
                out.status.success(),
                "{shell} -n failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[test]
fn round9_p2_3_configure_ingress_network_reconcile_verifies_all_host_toml_fields() {
    use tsf_adapters::host_checks::{
        ConfigureIngressNetworkPayload, build_candidate_ingress_host_config,
    };
    use tsf_bin::ui::bootstrap_ops::reconcile_bootstrap_operation_blocking;
    use tsf_bin::ui::console_routes::ApprovalReconciliationOutcome;

    let tmp = TempDir::new().unwrap();
    let mut payload = ConfigureIngressNetworkPayload {
        bind_host: "127.0.0.1".into(),
        bind_port: 7334,
        webhook_port: 7335,
        lan_ip: "192.0.2.50".into(),
        allowed_cidrs: vec!["127.0.0.0/8".into(), "192.0.2.0/24".into()],
        webhook_url: None,
        mirror_nas_host: None,
        trusted_webhook_proxies: None,
        ops_repo: Some("acme-org/tsf-ops".into()),
        committer_name: Some("Acme Factory Bot".into()),
        committer_email: Some("bot@acme.example".into()),
        resulting_host_toml_sha256: None,
    };
    let expected_post_cfg = build_candidate_ingress_host_config(&payload, None).unwrap();
    let expected_post_toml = toml::to_string_pretty(&expected_post_cfg).unwrap();
    payload.resulting_host_toml_sha256 = Some(sha256_hex(expected_post_toml.as_bytes()));
    let canonical_payload = serde_json::to_string(&payload).unwrap();
    let payload_sha = sha256_hex(canonical_payload.as_bytes());
    let manifest = ApprovalManifest {
        approval_id: "apr_r9_p2_3".into(),
        proposal_id: "prop_r9_p2_3".into(),
        session_id: "sess_r9_p2_3".into(),
        operation: "host.configure_ingress_network".into(),
        target: "host:host.toml".into(),
        nonce: "nonce_r9_p2_3".into(),
        base_sha: None,
        diff_sha256: "0".repeat(64),
        payload_sha256: payload_sha,
        validation_evidence_sha256: None,
        registry_revision: None,
        policy_revision: None,
        authorized_principal: "device:dev_local_uds".into(),
        required_authority: RequiredAuthority::LocalUds,
        expires_at_ms: 9_999_999_999_999,
        status: tsf_policy::console_contracts::ApprovalStatus::ApprovedExecuting,
    };

    // 1. Write `host.toml` with MATCHING `ingress`, but OLD `committer_name` / `ops_repo`!
    let mut partial_cfg = build_candidate_ingress_host_config(&payload, None).unwrap();
    partial_cfg.signing.committer_name = "Old Committer".into();
    partial_cfg.observability.ops_repo = "old-org/old-ops".into();
    fs::write(
        tmp.path().join("host.toml"),
        toml::to_string_pretty(&partial_cfg).unwrap(),
    )
    .unwrap();

    let rec_partial = reconcile_bootstrap_operation_blocking(
        "op_r9_p2_3",
        &manifest,
        &canonical_payload,
        tmp.path(),
    );
    assert!(
        matches!(rec_partial, ApprovalReconciliationOutcome::StillUncertain { .. }),
        "P2 #3: matching ingress with mismatched committer/ops_repo MUST stay StillUncertain, got: {rec_partial:?}"
    );

    // 2. Write `host.toml` matching ALL approved fields (ingress + signing + observability) -> Executed!
    let full_cfg = build_candidate_ingress_host_config(&payload, Some(tmp.path())).unwrap();
    fs::write(
        tmp.path().join("host.toml"),
        toml::to_string_pretty(&full_cfg).unwrap(),
    )
    .unwrap();
    let rec_full = reconcile_bootstrap_operation_blocking(
        "op_r9_p2_3",
        &manifest,
        &canonical_payload,
        tmp.path(),
    );
    assert!(
        matches!(rec_full, ApprovalReconciliationOutcome::Executed { .. }),
        "P2 #3: full matching host.toml MUST reconcile to Executed, got: {rec_full:?}"
    );
}

#[tokio::test]
async fn round9_p2_4_bootstrap_probe_honors_explicit_temporal_config_path() {
    use tsf_bin::ui::bootstrap_ops::{
        BootstrapHostOpBackend, BootstrapProbeRequest, LiveHostOpBackend,
    };

    let tmp = TempDir::new().unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let live_addr = listener.local_addr().unwrap();

    let custom_temporal_cfg = tmp.path().join("b5-explicit-temporal.toml");
    fs::write(
        &custom_temporal_cfg,
        format!("[profile.factory]\naddress = \"{live_addr}\"\nnamespace = \"factory\"\n"),
    )
    .unwrap();

    let snapshot = LiveHostOpBackend
        .probe_status(
            Some(tmp.path()),
            &BootstrapProbeRequest {
                ssd_floor_gib: Some(1),
                tart_base_image: None,
                bootstrap_image: None,
                temporal_config_path: Some(custom_temporal_cfg.display().to_string()),
                temporal_address: None,
            },
        )
        .await
        .expect("probe_status succeeds");

    let temporal_check = snapshot
        .doctor_checks
        .iter()
        .find(|c| c.name == "temporal_grpc_endpoint")
        .expect("temporal_grpc_endpoint check present");
    assert_eq!(temporal_check.status, CheckStatus::Pass, "{temporal_check:?}");
    assert!(
        temporal_check.detail.contains(&live_addr.to_string()),
        "P2 #4: probe_status MUST probe the explicit temporal_config_path address '{live_addr}', got: {temporal_check:?}"
    );
}

#[tokio::test]
async fn round9_p2_10_wizard_bootstrap_policy_revision_derived_and_enforced_at_execution() {
    use tsf_adapters::host_checks::compute_bootstrap_policy_revision;

    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    let expected_policy_rev = compute_bootstrap_policy_revision(Some(tmp.path())).unwrap();
    let prop_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.probe_prerequisites".into(),
            target: None,
            summary: None,
            session_id: None,
            canonical_payload: json!({ "ssd_floor_gib": 80 }),
        }),
    )
    .await;
    assert_eq!(prop_resp.status(), StatusCode::CREATED);
    let prop: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop_resp).await).unwrap();
    assert_eq!(
        prop.approval_manifest.policy_revision.as_deref(),
        Some(expected_policy_rev.as_str()),
        "P2 #10: wizard proposal MUST derive server-side policy_revision"
    );

    // Mutate `host.toml` between proposal creation and execution -> execution MUST fail closed!
    fs::write(tmp.path().join("host.toml"), "# drifted host policy\n").unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("idempotency-key", HeaderValue::from_static("idemp-r9-p2-10-drift"));
    let resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        headers,
        AxumPath(prop.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop.approval_manifest,
            prop.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body = read_body_json(resp).await;
    assert_eq!(
        body["status"], "failed",
        "P2 #10: drifted host.toml between proposal & execution MUST fail closed: {body}"
    );
    assert!(
        body["execution_result"]
            .as_str()
            .unwrap_or("")
            .contains("policy_revision mismatch"),
        "expected policy_revision mismatch error, got: {body}"
    );

    // Re-proposing after the host.toml change derives the new policy_revision and executes cleanly!
    let prop2_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.probe_prerequisites".into(),
            target: None,
            summary: None,
            session_id: Some(prop.session_id.clone()),
            canonical_payload: json!({ "ssd_floor_gib": 80 }),
        }),
    )
    .await;
    assert_eq!(prop2_resp.status(), StatusCode::CREATED);
    let prop2: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(prop2_resp).await).unwrap();
    assert_ne!(
        prop2.approval_manifest.policy_revision, prop.approval_manifest.policy_revision,
        "policy_revision MUST change when host.toml changes"
    );
    let mut headers2 = HeaderMap::new();
    headers2.insert("idempotency-key", HeaderValue::from_static("idemp-r9-p2-10-ok"));
    let resp2 = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller),
        headers2,
        AxumPath(prop2.approval_manifest.approval_id.clone()),
        axum::Json(decision_from_manifest(
            &prop2.approval_manifest,
            prop2.writer_revision,
            ApprovalDecision::Approve,
        )),
    )
    .await;
    let body2 = read_body_json(resp2).await;
    assert_eq!(body2["status"], "executed", "fresh policy_revision MUST execute cleanly: {body2}");
}

#[tokio::test]
async fn final_p1_4_host_toml_flock_serializes_competing_approvals_and_rejects_drift_inside_lock() {
    use tsf_bin::ui::bootstrap_ops::HostConfigFlockGuard;

    let tmp = TempDir::new().unwrap();
    let backend = MockBootstrapBackend::new(MockHostState::default());
    let (state, _ledger) = build_test_state(tmp.path(), backend);
    let caller = local_uds_caller();

    // Draft TWO separate `host.configure_ingress_network` approvals against the SAME initial
    // state (no `host.toml` yet) — both share the same initial `policy_revision` and base diff!
    let p1_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_ingress_network".into(),
            target: None,
            summary: Some("Ingress config A".into()),
            session_id: None,
            canonical_payload: json!({
                "bind_host": "0.0.0.0",
                "bind_port": 7334,
                "webhook_port": 7335,
                "lan_ip": "10.88.0.10",
                "allowed_cidrs": ["127.0.0.0/8", "10.88.0.0/24"],
                "ops_repo": "acme/ops-a"
            }),
        }),
    )
    .await;
    assert_eq!(p1_resp.status(), StatusCode::CREATED);
    let p1: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p1_resp).await).unwrap();

    let p2_resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.configure_ingress_network".into(),
            target: None,
            summary: Some("Ingress config B".into()),
            session_id: Some(p1.session_id.clone()),
            canonical_payload: json!({
                "bind_host": "0.0.0.0",
                "bind_port": 7334,
                "webhook_port": 7335,
                "lan_ip": "10.99.0.20",
                "allowed_cidrs": ["127.0.0.0/8", "10.99.0.0/24"],
                "ops_repo": "acme/ops-b"
            }),
        }),
    )
    .await;
    assert_eq!(p2_resp.status(), StatusCode::CREATED);
    let p2: CreateBootstrapProposalResponse =
        serde_json::from_value(read_body_json(p2_resp).await).unwrap();
    assert_eq!(
        p1.approval_manifest.policy_revision, p2.approval_manifest.policy_revision,
        "both proposals were drafted against the same initial host state"
    );

    // Hold `.host.toml.lock` while spawning approval #2 so #2 passes the outer policy check,
    // blocks waiting on `.host.toml.lock`, and meanwhile approval #1's host.toml write is simulated
    // (or execute #1 then #2, AND test real flock contention!).
    // 1. First, test sequential/concurrent race via real `.host.toml.lock` contention:
    //    Hold the lock externally, launch approval #2, mutate `host.toml` via approval #1's
    //    payload under the lock, then release the lock -> approval #2 MUST re-verify inside the
    //    lock and FAIL CLOSED without clobbering `host.toml`!
    let held_lock = HostConfigFlockGuard::acquire(tmp.path()).unwrap();

    let state_for_p2 = Arc::clone(&state);
    let caller_for_p2 = caller.clone();
    let p2_manifest = p2.approval_manifest.clone();
    let p2_rev = p2.writer_revision;
    let p2_task = tokio::spawn(async move {
        let mut headers = HeaderMap::new();
        headers.insert("idempotency-key", HeaderValue::from_static("idemp-final-p1-4-p2"));
        let resp = handle_resolve_bootstrap_approval(
            State(state_for_p2),
            Extension(caller_for_p2),
            headers,
            AxumPath(p2_manifest.approval_id.clone()),
            axum::Json(decision_from_manifest(
                &p2_manifest,
                p2_rev,
                ApprovalDecision::Approve,
            )),
        )
        .await;
        read_body_json(resp).await
    });

    // Give p2_task time to pass the initial pre-lock check and block on `.host.toml.lock`.
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    assert!(
        !p2_task.is_finished(),
        "P1 #4: host.configure_ingress_network MUST block on .host.toml.lock while held"
    );

    // While holding `.host.toml.lock`, commit config A to `host.toml`, then drop the lock!
    let cfg_a = tsf_adapters::host_checks::build_candidate_ingress_host_config(
        &serde_json::from_value(json!({
            "bind_host": "0.0.0.0",
            "bind_port": 7334,
            "webhook_port": 7335,
            "lan_ip": "10.88.0.10",
            "allowed_cidrs": ["127.0.0.0/8", "10.88.0.0/24"],
            "ops_repo": "acme/ops-a"
        }))
        .unwrap(),
        Some(tmp.path()),
    )
    .unwrap();
    tsf_bin::ui::bootstrap_ops::write_host_config_atomic_0600(tmp.path(), &cfg_a).unwrap();
    drop(held_lock);

    let p2_body = p2_task.await.unwrap();
    assert_eq!(
        p2_body["status"], "failed",
        "P1 #4: second approval waking up after lock release MUST fail closed on policy_revision/diff drift inside lock: {p2_body}"
    );
    let err_msg = p2_body["execution_result"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("policy_revision mismatch") || err_msg.contains("diff_sha256"),
        "expected policy_revision or diff_sha256 drift error, got: {err_msg}"
    );

    // Verify `host.toml` still holds config A (NOT overwritten by config B)!
    let live_raw = fs::read_to_string(tmp.path().join("host.toml")).unwrap();
    assert!(live_raw.contains("10.88.0.10"), "config A must remain intact: {live_raw}");
    assert!(!live_raw.contains("10.99.0.20"), "config B must NOT overwrite config A: {live_raw}");
    assert!(
        tmp.path().join(".host.toml.lock").exists(),
        ".host.toml.lock file must be created in state_dir"
    );
}

#[test]
fn final_p2_5_configure_ingress_crash_recovery_verifies_pinned_post_write_host_toml_sha256() {
    use tsf_adapters::host_checks::{
        ConfigureIngressNetworkPayload, build_candidate_ingress_host_config,
    };
    use tsf_bin::ui::bootstrap_ops::reconcile_bootstrap_operation_blocking;
    use tsf_bin::ui::console_routes::ApprovalReconciliationOutcome;

    let tmp = TempDir::new().unwrap();
    let mut payload = ConfigureIngressNetworkPayload {
        bind_host: "127.0.0.1".into(),
        bind_port: 7334,
        webhook_port: 7335,
        lan_ip: "192.0.2.50".into(),
        allowed_cidrs: vec!["127.0.0.0/8".into(), "192.0.2.0/24".into()],
        webhook_url: None,
        mirror_nas_host: None,
        trusted_webhook_proxies: None,
        ops_repo: Some("acme-org/tsf-ops".into()),
        committer_name: Some("Acme Factory Bot".into()),
        committer_email: Some("bot@acme.example".into()),
        resulting_host_toml_sha256: None,
    };
    let approved_cfg = build_candidate_ingress_host_config(&payload, None).unwrap();
    let approved_toml = toml::to_string_pretty(&approved_cfg).unwrap();
    let approved_post_sha = sha256_hex(approved_toml.as_bytes());
    payload.resulting_host_toml_sha256 = Some(approved_post_sha.clone());

    let canonical_payload = serde_json::to_string(&payload).unwrap();
    let manifest = ApprovalManifest {
        approval_id: "apr_final_p2_5".into(),
        proposal_id: "prop_final_p2_5".into(),
        session_id: "sess_final_p2_5".into(),
        operation: "host.configure_ingress_network".into(),
        target: "host:host.toml".into(),
        nonce: "nonce_final_p2_5".into(),
        base_sha: None,
        diff_sha256: "0".repeat(64),
        payload_sha256: sha256_hex(canonical_payload.as_bytes()),
        validation_evidence_sha256: None,
        registry_revision: None,
        policy_revision: None,
        authorized_principal: "device:dev_local_uds".into(),
        required_authority: RequiredAuthority::LocalUds,
        expires_at_ms: 9_999_999_999_999,
        status: tsf_policy::console_contracts::ApprovalStatus::ApprovedExecuting,
    };

    // 1. Live `host.toml` has ALL matching ingress fields, EXCEPT an unrelated field
    //    (`signing.codesign_cert_sha1`) differs from what was approved!
    //    Previously `build_candidate_ingress_host_config(&req, Some(state_dir))` copied the
    //    live unrelated field and falsely reconciled! Now it MUST stay `StillUncertain`!
    let mut unrelated_drift_cfg = approved_cfg.clone();
    unrelated_drift_cfg.signing.codesign_cert_sha1 =
        "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef".into();
    fs::write(
        tmp.path().join("host.toml"),
        toml::to_string_pretty(&unrelated_drift_cfg).unwrap(),
    )
    .unwrap();
    let rec_drift = reconcile_bootstrap_operation_blocking(
        "op_final_p2_5",
        &manifest,
        &canonical_payload,
        tmp.path(),
    );
    assert!(
        matches!(rec_drift, ApprovalReconciliationOutcome::StillUncertain { .. }),
        "P2 #5: unrelated field drift in live host.toml MUST fail post-write SHA-256 verification and remain StillUncertain, got: {rec_drift:?}"
    );

    // 2. Exact approved post-write `host.toml` bytes -> reconciles to `Executed`!
    fs::write(tmp.path().join("host.toml"), &approved_toml).unwrap();
    let rec_exact = reconcile_bootstrap_operation_blocking(
        "op_final_p2_5",
        &manifest,
        &canonical_payload,
        tmp.path(),
    );
    assert!(
        matches!(rec_exact, ApprovalReconciliationOutcome::Executed { ref summary } if summary.contains(&approved_post_sha)),
        "P2 #5: exact approved post-write host.toml SHA-256 MUST reconcile to Executed, got: {rec_exact:?}"
    );
}

#[test]
fn final_p2_6_launchctl_bootstrap_errors_fail_closed_unless_service_already_loaded() {
    use std::os::unix::fs::PermissionsExt as _;
    use tsf_bin::ui::bootstrap_ops::bootstrap_and_kickstart_launch_agent;

    let tmp = TempDir::new().unwrap();
    let plist = tmp.path().join("com.mikeacjones.tsf.worker.plist");
    fs::write(&plist, "<plist/>").unwrap();

    // 1. Real `launchctl bootstrap` failure after `bootout` -> MUST fail closed!
    let fake_fail = tmp.path().join("launchctl-bootstrap-fail.sh");
    fs::write(
        &fake_fail,
        "#!/bin/sh\nif [ \"$1\" = \"bootout\" ]; then exit 113; fi\nif [ \"$1\" = \"bootstrap\" ]; then echo 'Bootstrap failed: 125: Domain does not support specified action' >&2; exit 125; fi\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&fake_fail, fs::Permissions::from_mode(0o755)).unwrap();
    let err = bootstrap_and_kickstart_launch_agent(
        &fake_fail,
        "gui/501",
        "com.mikeacjones.tsf.worker",
        &plist,
    )
    .expect_err("P2 #5/P2 #6: real launchctl bootstrap failure MUST NOT be silently ignored");
    assert!(
        err.contains("launchctl bootstrap") && err.contains("125"),
        "unexpected bootstrap error: {err}"
    );

    // 2. P2 #5: Clean reload of already-loaded service MUST run `bootout` BEFORE `bootstrap`,
    //    followed by `kickstart -k`, so an updated plist never retains stale env/argv!
    let call_log = tmp.path().join("launchctl-calls.log");
    let fake_reload = tmp.path().join("launchctl-reload.sh");
    fs::write(
        &fake_reload,
        format!(
            "#!/bin/sh\necho \"$*\" >> '{}'\nif [ \"$1\" = \"bootout\" ]; then exit 0; fi\nif [ \"$1\" = \"bootstrap\" ]; then exit 0; fi\nif [ \"$1\" = \"kickstart\" ]; then exit 0; fi\nexit 1\n",
            call_log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_reload, fs::Permissions::from_mode(0o755)).unwrap();
    bootstrap_and_kickstart_launch_agent(
        &fake_reload,
        "gui/501",
        "com.mikeacjones.tsf.worker",
        &plist,
    )
    .expect("clean bootout -> bootstrap -> kickstart should succeed");
    let logged = fs::read_to_string(&call_log).unwrap();
    let lines: Vec<&str> = logged.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "expected exact 3 launchctl invocations (bootout, bootstrap, kickstart), got: {lines:?}"
    );
    assert_eq!(lines[0], "bootout gui/501/com.mikeacjones.tsf.worker");
    assert_eq!(
        lines[1],
        format!("bootstrap gui/501 {}", plist.display())
    );
    assert_eq!(lines[2], "kickstart -k gui/501/com.mikeacjones.tsf.worker");

    // 2b. P2 #5: If `bootstrap` STILL fails after `bootout` (even if `print` reports stale service
    //     loaded), MUST fail closed rather than silently running stale env/argv!
    let fake_stale = tmp.path().join("launchctl-stale.sh");
    fs::write(
        &fake_stale,
        "#!/bin/sh\nif [ \"$1\" = \"bootout\" ]; then exit 1; fi\nif [ \"$1\" = \"bootstrap\" ]; then echo 'already loaded' >&2; exit 5; fi\nif [ \"$1\" = \"print\" ]; then exit 0; fi\nif [ \"$1\" = \"kickstart\" ]; then exit 0; fi\nexit 1\n",
    )
    .unwrap();
    fs::set_permissions(&fake_stale, fs::Permissions::from_mode(0o755)).unwrap();
    let stale_err = bootstrap_and_kickstart_launch_agent(
        &fake_stale,
        "gui/501",
        "com.mikeacjones.tsf.worker",
        &plist,
    )
    .expect_err("P2 #5: failed bootstrap after bootout MUST fail closed instead of leaving stale plist loaded");
    assert!(
        stale_err.contains("launchctl bootstrap"),
        "unexpected stale bootstrap error: {stale_err}"
    );

    // 3. `bootstrap` succeeds, `kickstart -k` fails -> MUST fail closed!
    let fake_ks_fail = tmp.path().join("launchctl-kickstart-fail.sh");
    fs::write(
        &fake_ks_fail,
        "#!/bin/sh\nif [ \"$1\" = \"bootout\" ]; then exit 113; fi\nif [ \"$1\" = \"bootstrap\" ]; then exit 0; fi\nif [ \"$1\" = \"kickstart\" ]; then echo 'Could not find service' >&2; exit 113; fi\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&fake_ks_fail, fs::Permissions::from_mode(0o755)).unwrap();
    let ks_err = bootstrap_and_kickstart_launch_agent(
        &fake_ks_fail,
        "gui/501",
        "com.mikeacjones.tsf.worker",
        &plist,
    )
    .expect_err("P2 #6: launchctl kickstart failure MUST fail closed");
    assert!(
        ks_err.contains("launchctl kickstart"),
        "unexpected kickstart error: {ks_err}"
    );
}

#[test]
fn codex_p1_1_cli_host_toml_respects_flock_and_approved_readback_verifies_exact_digest() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tsf_adapters::crypto::sha256_hex;
    use tsf_bin::auth::{default_host_config, update_host_config_locked};
    use tsf_bin::ui::bootstrap_ops::{
        HostConfigFlockGuard, verify_host_toml_readback_digest, write_host_config_atomic_0600,
    };
    use tsf_policy::config::HostConfig;

    let tmp = TempDir::new().unwrap();
    let initial = default_host_config();
    write_host_config_atomic_0600(tmp.path(), &initial).unwrap();

    // Part A: Hold `HostConfigFlockGuard` (simulating an approved host operation) and spawn a CLI
    // `host.toml` mutation (`update_host_config_locked`). Prove CLI waits for the flock and does
    // NOT clobber the concurrent ingress update made while the flock was held!
    let held_lock = HostConfigFlockGuard::acquire(tmp.path()).unwrap();
    let cli_finished = Arc::new(AtomicBool::new(false));
    let cli_finished_bg = Arc::clone(&cli_finished);
    let state_dir_bg = tmp.path().to_path_buf();
    let handle = std::thread::spawn(move || {
        update_host_config_locked(&state_dir_bg, |cfg| {
            cfg.signing.codesign_cert_sha1 =
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        })
        .unwrap();
        cli_finished_bg.store(true, Ordering::SeqCst);
    });

    std::thread::sleep(Duration::from_millis(80));
    assert!(
        !cli_finished.load(Ordering::SeqCst),
        "P1 #1: CLI host.toml update MUST block while HostConfigFlockGuard is held!"
    );

    // While still holding the lock, write an approved ingress change to `host.toml`.
    let mut approved_cfg = initial.clone();
    approved_cfg.ingress.lan_ip = Some("192.168.1.55".into());
    write_host_config_atomic_0600(tmp.path(), &approved_cfg).unwrap();
    drop(held_lock);

    handle.join().unwrap();
    assert!(cli_finished.load(Ordering::SeqCst));

    // Both mutations MUST be present in the final `host.toml` (zero lost update)!
    let final_raw = fs::read_to_string(tmp.path().join("host.toml")).unwrap();
    let final_cfg = HostConfig::from_toml_str(&final_raw).unwrap();
    assert_eq!(
        final_cfg.ingress.lan_ip.as_deref(),
        Some("192.168.1.55"),
        "P1 #1: CLI host.toml update MUST preserve concurrent approved ingress update!"
    );
    assert_eq!(
        final_cfg.signing.codesign_cert_sha1,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );

    // Part B: Approved readback verification MUST enforce exact SHA-256 digest (not merely valid TOML)!
    let expected_sha = sha256_hex(final_raw.as_bytes());
    verify_host_toml_readback_digest(tmp.path(), &expected_sha)
        .expect("exact digest readback must succeed");

    // Mutate `host.toml` to a DIFFERENT valid HostConfig -> readback MUST fail closed!
    let mut drifted_cfg = final_cfg.clone();
    drifted_cfg.ingress.lan_ip = Some("10.0.0.99".into());
    write_host_config_atomic_0600(tmp.path(), &drifted_cfg).unwrap();
    let mismatch_err = verify_host_toml_readback_digest(tmp.path(), &expected_sha)
        .expect_err("P1 #1: readback of different valid host.toml MUST fail SHA-256 digest check!");
    assert!(
        mismatch_err.contains("SHA-256 digest mismatch"),
        "unexpected readback digest error: {mismatch_err}"
    );
}

#[tokio::test]
async fn codex_r2_p2_10_b5_proposal_pins_absolute_temporal_config_path_at_creation_time() {
    let tmp = TempDir::new().unwrap();
    let cfg_first = tmp.path().join("first-env").join("temporal.toml");
    let cfg_second = tmp.path().join("second-env").join("temporal.toml");

    struct RecordingB5Backend {
        seen_temporal_paths: Arc<Mutex<Vec<Option<String>>>>,
    }
    impl BootstrapHostOpBackend for RecordingB5Backend {
        fn probe_status<'a>(
            &'a self,
            state_dir: Option<&'a Path>,
            opts: &'a BootstrapProbeRequest,
        ) -> BoxBootstrapFuture<'a, Result<BootstrapProbeSnapshot, String>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.probe_status(state_dir, opts)
        }
        fn verify_bootstrap_substrate<'a>(
            &'a self,
            req: &'a VerifyBootstrapSubstratePayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, BootstrapSubstrateError>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.verify_bootstrap_substrate(req)
        }
        fn verify_softnet_and_temporal_pin<'a>(
            &'a self,
            req: &'a VerifySoftnetAndTemporalPinPayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.verify_softnet_and_temporal_pin(req)
        }
        fn init_keychain_and_signing<'a>(
            &'a self,
            state_dir: &'a Path,
            req: &'a InitKeychainAndSigningPayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.init_keychain_and_signing(state_dir, req)
        }
        fn verify_github_ssh_signing_key<'a>(
            &'a self,
            state_dir: &'a Path,
            req: &'a VerifyGitHubSshSigningKeyPayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend
                .verify_github_ssh_signing_key(state_dir, req)
        }
        fn import_github_app_secrets<'a>(
            &'a self,
            state_dir: &'a Path,
            owner: &'a str,
            pem_bytes: &'a [u8],
            webhook_secret: &'a [u8],
        ) -> BoxBootstrapFuture<'a, Result<GitHubAppKeychainImportResult, KeychainImportError>>
        {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.import_github_app_secrets(
                state_dir,
                owner,
                pem_bytes,
                webhook_secret,
            )
        }
        fn configure_cli_auth<'a>(
            &'a self,
            state_dir: &'a Path,
            req: &'a ConfigureCliAuthPayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.configure_cli_auth(state_dir, req)
        }
        fn install_and_start_services<'a>(
            &'a self,
            _state_dir: &'a Path,
            req: &'a InstallAndStartServicesPayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            self.seen_temporal_paths
                .lock()
                .unwrap()
                .push(req.temporal_config_path.clone());
            Box::pin(async {
                Ok(HostOpVerifyResult {
                    verified: true,
                    waiting_human: false,
                    summary: "services installed".into(),
                    manual_instructions: None,
                    details: json!({ "infrastructure_ready": true }),
                })
            })
        }
        fn verify_release_signing_keychain<'a>(
            &'a self,
            state_dir: &'a Path,
            req: &'a SetupSigningKeychainPayload,
        ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend
                .verify_release_signing_keychain(state_dir, req)
        }
        fn import_asc_key_secret<'a>(
            &'a self,
            state_dir: &'a Path,
            project_id: &'a str,
            keychain_account: &'a str,
            payload_bytes: &'a [u8],
            asc_app_id: &'a str,
            stored_key: &'a tsf_adapters::app_store_connect::StoredAscKey,
        ) -> BoxBootstrapFuture<'a, Result<AscKeyImportResult, KeychainImportError>> {
            tsf_bin::ui::bootstrap_ops::LiveHostOpBackend.import_asc_key_secret(
                state_dir,
                project_id,
                keychain_account,
                payload_bytes,
                asc_app_id,
                stored_key,
            )
        }
    }

    let seen_paths = Arc::new(Mutex::new(Vec::new()));
    let (state, ledger) = build_test_state(
        tmp.path(),
        RecordingB5Backend {
            seen_temporal_paths: Arc::clone(&seen_paths),
        },
    );
    let caller = AuthenticatedCaller::local_uds();

    // Save/restore TEMPORAL_CONFIG_FILE safely inside this test.
    let prev_env = std::env::var_os("TEMPORAL_CONFIG_FILE");
    // SAFETY: test sets TEMPORAL_CONFIG_FILE before proposal creation and restores it before return.
    unsafe {
        std::env::set_var("TEMPORAL_CONFIG_FILE", &cfg_first);
    }

    let resp = handle_create_bootstrap_proposal(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        axum::Json(CreateBootstrapProposalRequest {
            operation: "host.install_and_start_services".into(),
            target: None,
            summary: None,
            canonical_payload: json!({}),
            session_id: None,
        }),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: CreateBootstrapProposalResponse = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();

    // 1. Canonical payload stored in ledger AND preview diff MUST bind the exact resolved absolute path at proposal creation time!
    let expected_first_str = cfg_first.to_str().unwrap().to_string();
    let stored_payload_raw = ledger
        .lock()
        .unwrap()
        .get_proposal_canonical_payload(&body.proposal.proposal_id)
        .unwrap()
        .expect("canonical_payload must be stored in ledger");
    let stored_payload: Value = serde_json::from_str(&stored_payload_raw).unwrap();
    assert_eq!(
        stored_payload["temporal_config_path"].as_str(),
        Some(expected_first_str.as_str()),
        "P2 #10: B5 canonical_payload MUST pin resolved absolute temporal_config_path at creation time!"
    );
    assert!(
        body.proposal
            .diff_text
            .as_deref()
            .unwrap_or("")
            .contains(&expected_first_str),
        "P2 #10: B5 preview diff_text MUST display pinned temporal_config_path ({expected_first_str}), got: {:?}",
        body.proposal.diff_text
    );

    // 2. Simulate restarting the helper with a DIFFERENT `TEMPORAL_CONFIG_FILE` env var BEFORE execution!
    unsafe {
        std::env::set_var("TEMPORAL_CONFIG_FILE", &cfg_second);
    }

    let dec = decision_from_manifest(
        &body.approval_manifest,
        body.writer_revision,
        ApprovalDecision::Approve,
    );
    let exec_resp = handle_resolve_bootstrap_approval(
        State(Arc::clone(&state)),
        Extension(caller.clone()),
        {
            let mut h = axum::http::HeaderMap::new();
            h.insert("idempotency-key", "idemp-p2-10-b5".parse().unwrap());
            h
        },
        axum::extract::Path(body.approval_manifest.approval_id.clone()),
        axum::Json(dec),
    )
    .await;

    // Restore original env before asserting so panics never leak env state.
    unsafe {
        match prev_env {
            Some(v) => std::env::set_var("TEMPORAL_CONFIG_FILE", v),
            None => std::env::remove_var("TEMPORAL_CONFIG_FILE"),
        }
    }

    assert_eq!(exec_resp.status(), StatusCode::OK);
    let seen = seen_paths.lock().unwrap();
    assert_eq!(
        seen.as_slice(),
        &[Some(expected_first_str)],
        "P2 #10: approved B5 execution MUST write to the creation-time pinned path, NEVER redirected by a changed TEMPORAL_CONFIG_FILE env!"
    );
}
