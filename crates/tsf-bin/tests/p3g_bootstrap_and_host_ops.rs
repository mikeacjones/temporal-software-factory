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
    BootstrapProbeSnapshot, BootstrapStatusResponse, BootstrapStepSkipRequest, BoxBootstrapFuture,
    ConfigureCliAuthPayload, CreateBootstrapProposalRequest, CreateBootstrapProposalResponse,
    DetectedCliDto, GitHubAppKeychainImportResult, HostOpVerifyResult,
    InitKeychainAndSigningPayload, InstallAndStartServicesPayload, SetupSigningKeychainPayload,
    VerifyBootstrapSubstratePayload, VerifyGitHubSshSigningKeyPayload,
    VerifySoftnetAndTemporalPinPayload, handle_bootstrap_probe, handle_bootstrap_status,
    handle_bootstrap_step_skip, handle_create_bootstrap_proposal,
    handle_resolve_bootstrap_approval,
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
    ) -> BoxBootstrapFuture<'a, Result<HostOpVerifyResult, String>> {
        Box::pin(async move {
            let digest = tsf_bin::ui::bootstrap_ops::parse_pinned_image_digest(&req.image_ref)?;
            Ok(HostOpVerifyResult {
                verified: true,
                waiting_human: false,
                summary: format!("OrbStack healthy and digest sha256:{digest} verified"),
                manual_instructions: None,
                details: json!({
                    "orbstack_running": true,
                    "image_ref": req.image_ref,
                    "verified_digest_sha256": format!("sha256:{digest}"),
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
            fs::write(
                state_dir.join("ssh-signing.pub"),
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyForBootstrapOps tsf-host\n",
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
    ) -> BoxBootstrapFuture<'a, Result<GitHubAppKeychainImportResult, String>> {
        Box::pin(async move {
            let mut st = self.inner.lock().unwrap();
            let norm = owner.trim().to_ascii_lowercase();
            st.imported_github_apps
                .push((norm.clone(), pem_bytes.len(), webhook_secret.len()));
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
        _asc_app_id: Option<&'a str>,
        _skip_probe: bool,
        _asc_api_base_url: Option<&'a str>,
        _stored_key: &'a StoredAscKey,
    ) -> BoxBootstrapFuture<'a, Result<AscKeyImportResult, String>> {
        Box::pin(async move {
            let mut st = self.inner.lock().unwrap();
            st.imported_asc_keys.push((
                project_id.to_string(),
                keychain_account.to_string(),
                payload_bytes.len(),
            ));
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

fn build_test_state(
    state_dir: &Path,
    backend: MockBootstrapBackend,
) -> (Arc<UiConsoleState>, Arc<Mutex<RunsLedger>>) {
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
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
                "shred_source": true,
                "skip_asc_probe": true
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
        let payload = serde_json::to_string(&json!({
            "bind_host": "0.0.0.0",
            "bind_port": 7334,
            "lan_ip": "10.99.0.10",
            "allowed_cidrs": ["127.0.0.0/8", "10.99.0.0/24"]
        }))
        .unwrap();
        let (_prop, manifest) = guard
            .create_proposal_with_approval(&CreateProposalAndApprovalParams {
                session_id: sess.session_id.clone(),
                turn_id: Some(turn.turn_id),
                origin: ProposalOrigin::AgentTurn,
                proposal_kind: ProposalKind::HostOperation,
                operation: "bootstrap.configure_ingress_network".into(),
                target: "host:host.toml".into(),
                base_sha: None,
                diff_text: Some("+ configure ingress 10.99.0.0/24\n".into()),
                canonical_payload: payload,
                validation_evidence_sha256: None,
                registry_revision: None,
                policy_revision: None,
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
