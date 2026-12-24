//! Host readiness doctor checks (`tsf doctor`) separated cleanly from CLI contract
//! verification (`--verify-contracts`, ticket #24).

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::host_checks::{
    CheckStatus, DEFAULT_GH_BIN, DEFAULT_SECURITY_BIN, DEFAULT_SOFTNET_PATH, DEFAULT_SSD_FLOOR_GIB,
    DEFAULT_TART_BIN, HostCheckResult, HostReadinessSummary, check_agy_credentials,
    check_claude_credentials, check_codex_credentials, check_codex_quota_live,
    check_free_ssd_floor, check_gh_auth_status, check_github_app_health, check_keychain_read,
    check_orbstack_runtime, check_release_staging_asc_live,
    check_release_staging_readiness_with_state_dir, check_softnet_suid,
    check_swag_webhook_reachability, check_tart_base_image, check_temporal_endpoint,
    check_temporal_sqlite_wal, evaluate_host_readiness_summary, resolve_temporal_profile_endpoint,
};
use tsf_adapters::keychain::{FactoryKeychain, KeychainError, SecretStore, default_state_dir};
use tsf_adapters::tart_runner::DEFAULT_TART_BASE_IMAGE;
use tsf_adapters::time::current_unix_secs;
use tsf_policy::config::{ConfigError, GitHostAdapterKind, HostConfig, ProjectsConfig};
use tsf_policy::identity::GitHostId;

use crate::auth::DEFAULT_SSH_SIGNING_ACCOUNT;

#[derive(Debug, Error)]
pub enum DoctorHostError {
    #[error("keychain error: {0}")]
    Keychain(#[from] KeychainError),

    #[error("host.toml configuration error: {0}")]
    Config(#[from] ConfigError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("{failed} host doctor check(s) failed")]
    ChecksFailed { failed: usize },
}

#[derive(Debug, Clone)]
pub struct HostDoctorOptions {
    pub state_dir: Option<PathBuf>,
    pub softnet_path: Option<PathBuf>,
    pub gh_bin: Option<PathBuf>,
    pub tart_bin: Option<PathBuf>,
    pub tart_base_image: Option<String>,
    pub ssd_floor_gib: Option<u64>,
    pub temporal_address: Option<String>,
    pub temporal_config_path: Option<PathBuf>,
    pub verify_live: bool,
    pub github_api_base_url: Option<String>,
    pub swag_webhook_url: String,
    pub json: bool,
}

/// Structured summary emitted by `tsf doctor`, separating `infrastructure_ready` from
/// `agent_providers_ready` via the single shared [`evaluate_host_readiness_summary`] helper (#15).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDoctorReport {
    pub infrastructure_ready: bool,
    pub agent_providers_ready: bool,
    pub temporal_ok: bool,
    pub keychain_ok: bool,
    pub active_providers: Vec<String>,
    pub checks: Vec<HostCheckResult>,
}

/// Build a [`HostDoctorReport`] from collected host checks using the single shared
/// [`evaluate_host_readiness_summary`] predicate consumed identically by `bootstrap_ops` (#15).
pub fn build_host_doctor_report(checks: Vec<HostCheckResult>) -> HostDoctorReport {
    let summary: HostReadinessSummary = evaluate_host_readiness_summary(&checks);
    HostDoctorReport {
        infrastructure_ready: summary.infrastructure_ready,
        agent_providers_ready: summary.agent_providers_ready,
        temporal_ok: summary.temporal_ok,
        keychain_ok: summary.keychain_ok,
        active_providers: summary.active_providers,
        checks,
    }
}

/// Run host readiness checks and print either JSON or a human-readable summary.
///
/// CLI `tsf doctor` permits isolated `sudo -n -u <signing_user>` signing-Keychain probes.
pub async fn run_host_doctor(args: HostDoctorOptions) -> Result<(), DoctorHostError> {
    let checks = collect_host_checks_with_sudo_policy(&args, true).await?;
    let report = build_host_doctor_report(checks);

    if args.json {
        // Spec #11: Preserve backwards-compatible JSON array of `HostCheckResult` on stdout for
        // CLI scripts and existing contract tests (`auth_and_doctor`, `ingress_and_replay`), while
        // keeping `build_host_doctor_report` / `HostReadinessSummary` as the shared Rust API.
        let rendered = serde_json::to_string_pretty(&report.checks)
            .expect("HostCheckResult JSON serialization cannot fail");
        println!("{rendered}");
    } else {
        for check in &report.checks {
            let badge = match check.status {
                CheckStatus::Pass => "PASS",
                CheckStatus::Fail => "FAIL",
                CheckStatus::Warn => "WARN",
                CheckStatus::Skip => "SKIP",
            };
            println!("[{badge}] {:<24} {}", check.name, check.detail);
        }
        println!(
            "Summary: infrastructure_ready={} agent_providers_ready={} active_providers={:?}",
            report.infrastructure_ready, report.agent_providers_ready, report.active_providers
        );
    }

    let failed = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    if failed > 0 {
        return Err(DoctorHostError::ChecksFailed { failed });
    }
    Ok(())
}

/// Execute all host readiness checks in strict unprivileged mode (NEVER invokes `sudo`)
/// and return structured results.
pub async fn collect_host_checks(
    args: &HostDoctorOptions,
) -> Result<Vec<HostCheckResult>, DoctorHostError> {
    collect_host_checks_with_sudo_policy(args, false).await
}

/// Explicit unprivileged alias for [`collect_host_checks`] used by `tsf console helper`
/// and Clean-Host Bootstrap probes (Spec §5.3–§5.4: helper MUST NEVER invoke `sudo`).
pub async fn collect_host_checks_unprivileged(
    args: &HostDoctorOptions,
) -> Result<Vec<HostCheckResult>, DoctorHostError> {
    collect_host_checks_with_sudo_policy(args, false).await
}

/// Execute all host readiness checks with explicit `allow_sudo_probes` policy.
///
/// - CLI `tsf doctor` passes `allow_sudo_probes = true`.
/// - `tsf console helper` and bootstrap discovery MUST pass `allow_sudo_probes = false`.
pub async fn collect_host_checks_with_sudo_policy(
    args: &HostDoctorOptions,
    allow_sudo_probes: bool,
) -> Result<Vec<HostCheckResult>, DoctorHostError> {
    let state_dir = match &args.state_dir {
        Some(dir) => dir.clone(),
        None => default_state_dir()?,
    };

    let host_cfg = load_host_config_if_present(&state_dir)?;
    let projects_cfg = load_projects_config_if_present(&state_dir)?;
    let ssh_account = host_cfg
        .as_ref()
        .map(|c| c.signing.ssh_signing_keychain_account.as_str())
        .unwrap_or(DEFAULT_SSH_SIGNING_ACCOUNT);
    let ssd_floor_gib = args.ssd_floor_gib.unwrap_or_else(|| {
        host_cfg
            .as_ref()
            .map(|c| u64::from(c.capacity.free_ssd_floor_gib))
            .unwrap_or(DEFAULT_SSD_FLOOR_GIB)
    });

    let kc = FactoryKeychain::in_dir(&state_dir);
    let softnet_path = args
        .softnet_path
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SOFTNET_PATH));
    let gh_bin = args
        .gh_bin
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_GH_BIN));
    let tart_bin = args.tart_bin.clone().unwrap_or_else(|| {
        let brew = PathBuf::from(DEFAULT_TART_BIN);
        if brew.exists() {
            brew
        } else {
            PathBuf::from("tart")
        }
    });
    let tart_base_image = args
        .tart_base_image
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            host_cfg
                .as_ref()
                .map(|c| c.capacity.tart_base_image.trim())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or(DEFAULT_TART_BASE_IMAGE);
    let ssd_probe_path: &Path = if state_dir.exists() {
        &state_dir
    } else {
        Path::new("/")
    };

    let temporal_addr = resolve_temporal_profile_endpoint(
        args.temporal_address.as_deref(),
        args.temporal_config_path.as_deref(),
        host_cfg.as_ref(),
    );

    let now_secs = current_unix_secs();
    let security_bin = std::env::var_os("TSF_SECURITY_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_SECURITY_BIN));

    let agy_check = {
        let res = check_agy_credentials(&state_dir);
        let agy_configured = state_dir.join("auth").join("agy-runner").exists();
        if res.status == CheckStatus::Fail && !agy_configured {
            HostCheckResult {
                name: res.name,
                status: CheckStatus::Warn,
                detail: format!(
                    "optional CLI provider agy not configured yet (0-CLI host): {}",
                    res.detail
                ),
            }
        } else {
            res
        }
    };
    let codex_check = {
        let res = check_codex_credentials(&state_dir);
        let codex_configured = tsf_adapters::codex_auth::codex_runner_auth_path(&state_dir)
            .exists()
            || tsf_adapters::codex_auth::codex_runner_auth_dir(&state_dir).exists();
        if res.status == CheckStatus::Fail && !codex_configured {
            HostCheckResult {
                name: res.name,
                status: CheckStatus::Warn,
                detail: format!(
                    "optional CLI provider codex not configured yet (0-CLI host): {}",
                    res.detail
                ),
            }
        } else {
            res
        }
    };

    let orbstack_check = tokio::task::spawn_blocking(check_orbstack_runtime)
        .await
        .unwrap_or_else(|_| HostCheckResult {
            name: "orbstack".into(),
            status: CheckStatus::Fail,
            detail: "OrbStack / Docker daemon health probe task failed".into(),
        });
    let ingress_health_check = check_local_ingress_health(host_cfg.as_ref()).await;

    let claude_check = check_claude_credentials(&kc);

    let mut results = vec![
        check_keychain_read(&kc, ssh_account),
        check_softnet_suid(&softnet_path),
        check_tart_base_image(&tart_bin, tart_base_image),
        check_free_ssd_floor(ssd_probe_path, ssd_floor_gib),
        agy_check,
        claude_check,
        codex_check,
        check_gh_auth_status(&gh_bin),
        check_temporal_sqlite_wal(&state_dir.join("temporal.db")),
        check_temporal_endpoint(&temporal_addr, Duration::from_secs(5)).await,
        orbstack_check,
        ingress_health_check,
    ];

    results.extend(check_release_staging_readiness_with_state_dir(
        &kc,
        projects_cfg.as_ref(),
        &security_bin,
        now_secs,
        allow_sudo_probes,
        Some(&state_dir),
    ));

    // Verify every host-configured `[[runner_platforms]]` image is actually present locally so
    // `tsf doctor` cannot report `infrastructure_ready=true` when configured runner images are missing.
    if let Some(ref cfg) = host_cfg {
        let docker_bin = tsf_adapters::host_checks::resolve_docker_bin();
        for plat in &cfg.runner_platforms {
            let check_name = format!("runner_platform:{}", plat.id);
            match plat.adapter {
                tsf_policy::config::RunnerAdapterKind::Docker => {
                    if let Some(image) = plat.image.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                        let docker_bin = docker_bin.clone();
                        let image_owned = image.to_string();
                        let res = tokio::task::spawn_blocking(move || {
                            match tsf_adapters::session_runtime::run_command_with_timeout(
                                &docker_bin,
                                &["image", "inspect", "--format", "{{.Id}}", &image_owned],
                                Duration::from_secs(5),
                            ) {
                                Ok(out) if out.status.success() => HostCheckResult {
                                    name: check_name,
                                    status: CheckStatus::Pass,
                                    detail: format!("Docker image '{image_owned}' is present locally"),
                                },
                                Ok(out) => {
                                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                                    HostCheckResult {
                                        name: check_name,
                                        status: CheckStatus::Fail,
                                        detail: format!(
                                            "Docker image '{image_owned}' missing locally ({stderr})"
                                        ),
                                    }
                                }
                                Err(err) => HostCheckResult {
                                    name: check_name,
                                    status: CheckStatus::Fail,
                                    detail: format!(
                                        "failed to inspect Docker image '{image_owned}': {err}"
                                    ),
                                },
                            }
                        })
                        .await
                        .unwrap_or_else(|_| HostCheckResult {
                            name: format!("runner_platform:{}", plat.id),
                            status: CheckStatus::Fail,
                            detail: "runner platform image probe task failed".into(),
                        });
                        results.push(res);
                    }
                }
                tsf_policy::config::RunnerAdapterKind::TartLinux
                | tsf_policy::config::RunnerAdapterKind::TartMacos => {
                    if let Some(base_ref) = plat
                        .base_image
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        let base_name = base_ref.split('@').next().unwrap_or(base_ref);
                        let mut res = check_tart_base_image(&tart_bin, base_name);
                        res.name = check_name;
                        results.push(res);
                    }
                }
            }
        }
    }

    if args.verify_live {
        let active_owners = collect_active_github_owners(host_cfg.as_ref(), projects_cfg.as_ref());

        if active_owners.is_empty() {
            results.push(HostCheckResult {
                name: "github_app".into(),
                status: CheckStatus::Fail,
                detail: format!(
                    "no [github.apps.<owner>] entries found in '{}'",
                    state_dir.join("host.toml").display()
                ),
            });
        } else {
            let client_res = host_cfg.as_ref().map(|cfg| {
                let store: Arc<dyn SecretStore> = Arc::new(kc.clone());
                GitHubAppClient::new(cfg.github.apps.clone(), store).map(|mut client| {
                    if let Some(base_url) = &args.github_api_base_url {
                        client = client.with_api_base_url(base_url.clone());
                    }
                    client
                })
            });

            match client_res {
                Some(Err(err)) => results.push(HostCheckResult {
                    name: "github_app".into(),
                    status: CheckStatus::Fail,
                    detail: format!("failed to construct GitHubAppClient: {err}"),
                }),
                client_opt => {
                    let client = client_opt.and_then(Result::ok);
                    for owner in active_owners {
                        let Some(app) = host_cfg
                            .as_ref()
                            .and_then(|cfg| cfg.github.app_for_owner(&owner))
                        else {
                            results.push(HostCheckResult {
                                name: format!("github_app:{owner}"),
                                status: CheckStatus::Fail,
                                detail: format!(
                                    "active owner '{owner}' in projects.toml has no [github.apps.{owner}] entry in '{}'",
                                    state_dir.join("host.toml").display()
                                ),
                            });
                            continue;
                        };

                        if app.app_id == 0 || app.installation_id == 0 {
                            results.push(HostCheckResult {
                                name: format!("github_app:{owner}"),
                                status: CheckStatus::Fail,
                                detail: format!(
                                    "github.apps.{owner} has placeholder app_id={} or installation_id={}",
                                    app.app_id, app.installation_id
                                ),
                            });
                            continue;
                        }

                        match kc.read_generic_password(&app.webhook_secret_keychain_account) {
                            Ok(secret) if !secret.is_empty() => {}
                            Ok(_) => {
                                results.push(HostCheckResult {
                                    name: format!("github_app:{owner}"),
                                    status: CheckStatus::Fail,
                                    detail: format!(
                                        "keychain webhook secret '{}' for '{owner}' is empty",
                                        app.webhook_secret_keychain_account
                                    ),
                                });
                                continue;
                            }
                            Err(err) => {
                                results.push(HostCheckResult {
                                    name: format!("github_app:{owner}"),
                                    status: CheckStatus::Fail,
                                    detail: format!(
                                        "failed to read keychain webhook secret '{}' for '{owner}': {err}",
                                        app.webhook_secret_keychain_account
                                    ),
                                });
                                continue;
                            }
                        }

                        if let Some(gh) = &client {
                            results.push(check_github_app_health(gh, &owner, now_secs).await);
                        } else {
                            results.push(HostCheckResult {
                                name: format!("github_app:{owner}"),
                                status: CheckStatus::Fail,
                                detail: format!(
                                    "missing host.toml while verifying active owner '{owner}'"
                                ),
                            });
                        }
                    }
                }
            }
        }

        results.push(check_codex_quota_live(&state_dir).await);
        let effective_webhook_url = {
            let explicit = args.swag_webhook_url.trim();
            if !explicit.is_empty() {
                Some(explicit.to_string())
            } else {
                host_cfg
                    .as_ref()
                    .and_then(|c| c.ingress.webhook_url.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            }
        };
        if let Some(url) = effective_webhook_url {
            results.push(check_swag_webhook_reachability(&url, Duration::from_secs(10)).await);
        } else {
            results.push(HostCheckResult {
                name: "swag_webhook_reachability".into(),
                status: CheckStatus::Skip,
                detail: "webhook_url not configured in host.toml or --swag-webhook-url; skipping live webhook reachability probe".into(),
            });
        }

        if let Some(projects) = &projects_cfg {
            let asc_base = std::env::var("TSF_ASC_API_BASE_URL").ok();
            let store: Arc<dyn SecretStore> = Arc::new(kc.clone());
            for project in projects.projects.iter().filter(|p| p.enabled) {
                if let Some(tf) = &project.testflight
                    && tf.enabled
                {
                    results.push(
                        check_release_staging_asc_live(
                            Arc::clone(&store),
                            &project.project_id,
                            tf,
                            asc_base.as_deref(),
                            now_secs,
                        )
                        .await,
                    );
                }
            }
        }
    }

    Ok(results)
}

/// Return sorted lowercase GitHub owners across `host.toml` `[github.apps.<owner>]` and
/// every enabled Project's working repositories (`primary` + `companion_working`) in `projects.toml`.
pub fn collect_active_github_owners(
    host_cfg: Option<&HostConfig>,
    projects_cfg: Option<&ProjectsConfig>,
) -> BTreeSet<String> {
    let mut owners = BTreeSet::new();
    if let Some(cfg) = host_cfg {
        for owner in cfg.github.apps.keys() {
            let norm = owner.trim().to_ascii_lowercase();
            if !norm.is_empty() {
                owners.insert(norm);
            }
        }
    }
    if let Some(projects) = projects_cfg {
        let effective_hosts = host_cfg.map(HostConfig::effective_git_hosts);
        for project in projects.projects.iter().filter(|p| p.enabled) {
            for repo in project.working_repos() {
                let host_id = repo.effective_git_host_id();
                let is_github_host = effective_hosts
                    .as_ref()
                    .and_then(|hosts| hosts.get(&host_id))
                    .map(|cfg| cfg.adapter == GitHostAdapterKind::Github)
                    .unwrap_or_else(|| host_id == GitHostId::github());
                if is_github_host
                    && let Some((owner, _)) = repo.effective_owner_and_name()
                {
                    let norm = owner.trim().to_ascii_lowercase();
                    if !norm.is_empty() {
                        owners.insert(norm);
                    }
                }
            }
        }
    }
    owners
}

fn load_host_config_if_present(state_dir: &Path) -> Result<Option<HostConfig>, DoctorHostError> {
    let path = state_dir.join("host.toml");
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)?;
    Ok(Some(HostConfig::from_toml_str(&raw)?))
}

fn load_projects_config_if_present(
    state_dir: &Path,
) -> Result<Option<ProjectsConfig>, DoctorHostError> {
    let path = state_dir.join("projects.toml");
    if !path.exists() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)?;
    Ok(Some(ProjectsConfig::from_toml_str(&raw)?))
}

fn parse_ui_bind_port(ui_bind: &str) -> Option<u16> {
    let trimmed = ui_bind.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return (sock.port() > 0).then_some(sock.port());
    }
    trimmed
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .filter(|&p| p > 0)
}

/// Shared local TLS ingress `/ui/health` check aligned across CLI `tsf doctor`, Console
/// `/api/v1/doctor`, and Clean-Host Bootstrap (`bootstrap_ops.rs`) (#12, Round-5 #13).
///
/// Fails closed (`CheckStatus::Fail`) when `host.toml` is missing or `ingress.ui_bind` has no
/// fixed port so an unbootstrapped host NEVER reports `infrastructure_ready = true` via `Skip`.
pub async fn check_local_ingress_health(host_cfg: Option<&HostConfig>) -> HostCheckResult {
    let Some(cfg) = host_cfg else {
        return HostCheckResult {
            name: "ingress_health".into(),
            status: CheckStatus::Fail,
            detail: "host.toml not configured; local ingress health unready".into(),
        };
    };
    let Some(port) = parse_ui_bind_port(&cfg.ingress.ui_bind) else {
        return HostCheckResult {
            name: "ingress_health".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "ingress ui_bind '{}' has no fixed port; local ingress health unverified",
                cfg.ingress.ui_bind
            ),
        };
    };
    if probe_local_ingress_health_port(port).await {
        HostCheckResult {
            name: "ingress_health".into(),
            status: CheckStatus::Pass,
            detail: format!("https://127.0.0.1:{port}/ui/health reachable"),
        }
    } else {
        HostCheckResult {
            name: "ingress_health".into(),
            status: CheckStatus::Fail,
            detail: format!("https://127.0.0.1:{port}/ui/health unreachable"),
        }
    }
}

/// Probe `https://127.0.0.1:<port>/ui/health` over loopback TLS (bounded timeout) (#12).
pub async fn probe_local_ingress_health_port(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(Ok(stream)) =
        tokio::time::timeout(Duration::from_millis(500), tokio::net::TcpStream::connect(addr))
            .await
    else {
        return false;
    };
    let verifier = Arc::new(LoopbackHealthProbeVerifier);
    let tls_cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let Ok(server_name) = rustls_pki_types::ServerName::try_from("127.0.0.1".to_string()) else {
        return false;
    };
    let Ok(Ok(mut tls)) =
        tokio::time::timeout(Duration::from_millis(750), connector.connect(server_name, stream))
            .await
    else {
        return false;
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let req = format!(
        "GET /ui/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    if tls.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(750), tls.read(&mut buf)).await
    else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..n]);
    head.starts_with("HTTP/1.1 200") || head.starts_with("HTTP/1.0 200")
}

#[derive(Debug)]
struct LoopbackHealthProbeVerifier;

impl rustls::client::danger::ServerCertVerifier for LoopbackHealthProbeVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}
