use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use serde::Deserialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_adapters::github::{
    GitHubAppClient, GitHubError, HumanSurface, Notifier, NotifyError, OpsFaultOutcome,
    OpsFaultReport, OpsFaultReporter, OpsIssueSummary, TerminalNotifier, TokenScope,
    compute_retry_delay, mint_app_jwt, parse_rfc3339_utc_secs,
};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_policy::config::GitHubAppConfig;
use tsf_policy::fault::FaultCode;

fn generate_test_rsa_keypair() -> (Vec<u8>, Vec<u8>) {
    let dir = TempDir::new().unwrap();
    let priv_path = dir.path().join("app.pem");
    let pub_path = dir.path().join("app.pub.pem");

    let status = Command::new("/usr/bin/openssl")
        .args([
            "genrsa",
            "-out",
            priv_path.to_str().unwrap(),
            "2048",
        ])
        .status()
        .expect("openssl genrsa failed");
    assert!(status.success());

    let status = Command::new("/usr/bin/openssl")
        .args([
            "rsa",
            "-in",
            priv_path.to_str().unwrap(),
            "-pubout",
            "-out",
            pub_path.to_str().unwrap(),
        ])
        .status()
        .expect("openssl rsa -pubout failed");
    assert!(status.success());

    (
        std::fs::read(&priv_path).unwrap(),
        std::fs::read(&pub_path).unwrap(),
    )
}

#[derive(Debug, Deserialize)]
struct TestClaims {
    iat: u64,
    exp: u64,
    iss: String,
}

#[test]
fn mint_app_jwt_produces_valid_rs256_token_with_github_claims() {
    let (priv_pem, pub_pem) = generate_test_rsa_keypair();
    let now = 1_765_300_000u64;

    let token = mint_app_jwt(123_456, &priv_pem, now).expect("should mint RS256 JWT");

    let mut validation = Validation::new(Algorithm::RS256);
    validation.validate_exp = false;
    let decoded = decode::<TestClaims>(
        &token,
        &DecodingKey::from_rsa_pem(&pub_pem).unwrap(),
        &validation,
    )
    .expect("JWT should verify against matching RSA public key");

    assert_eq!(decoded.claims.iss, "123456");
    assert_eq!(decoded.claims.iat, now - 60);
    assert_eq!(decoded.claims.exp, now + 540);
}

#[test]
fn compute_retry_delay_maps_403_and_429_headers_accurately() {
    let now = 1_765_300_000u64;

    // 1. 429 with Retry-After delta seconds
    let mut headers = HeaderMap::new();
    headers.insert("retry-after", "45".parse().unwrap());
    assert_eq!(
        compute_retry_delay(429, &headers, now),
        Some(Duration::from_secs(45))
    );

    // 2. 403 secondary rate limit with Retry-After
    assert_eq!(
        compute_retry_delay(403, &headers, now),
        Some(Duration::from_secs(45))
    );

    // 3. 403 primary rate limit with x-ratelimit-remaining: 0 and x-ratelimit-reset
    let mut primary = HeaderMap::new();
    primary.insert("x-ratelimit-remaining", "0".parse().unwrap());
    primary.insert("x-ratelimit-reset", (now + 123).to_string().parse().unwrap());
    assert_eq!(
        compute_retry_delay(403, &primary, now),
        Some(Duration::from_secs(123))
    );

    // 4. 403 permission error (remaining > 0, no retry-after) is NOT a rate limit
    let mut forbidden = HeaderMap::new();
    forbidden.insert("x-ratelimit-remaining", "4999".parse().unwrap());
    assert_eq!(compute_retry_delay(403, &forbidden, now), None);

    // 5. 500 server error is not mapped by rate-limit helper
    assert_eq!(compute_retry_delay(500, &headers, now), None);

    // 6. RFC 3339 UTC timestamp parser matches known epoch
    assert_eq!(
        parse_rfc3339_utc_secs("2026-12-09T18:00:00Z").unwrap(),
        1_796_839_200
    );
}

#[derive(Clone)]
struct MockGitHubState {
    token_requests: Arc<AtomicUsize>,
    last_body: Arc<Mutex<Option<Value>>>,
    rate_limit_next: Arc<AtomicUsize>,
    issues: Arc<Mutex<Vec<OpsIssueSummary>>>,
    comments: Arc<Mutex<Vec<(u64, String)>>>,
}

async fn start_mock_github_server(state: MockGitHubState) -> String {
    let app = Router::new()
        .route(
            "/app/installations/{installation_id}/access_tokens",
            post(
                |State(st): State<MockGitHubState>,
                 AxumPath(installation_id): AxumPath<u64>,
                 Json(body): Json<Value>| async move {
                    let rl = st.rate_limit_next.load(Ordering::SeqCst);
                    if rl > 0 {
                        st.rate_limit_next.fetch_sub(1, Ordering::SeqCst);
                        let mut headers = HeaderMap::new();
                        headers.insert("retry-after", "37".parse().unwrap());
                        return (
                            StatusCode::TOO_MANY_REQUESTS,
                            headers,
                            Json(json!({"message": "secondary rate limit"})),
                        );
                    }
                    let count = st.token_requests.fetch_add(1, Ordering::SeqCst) + 1;
                    *st.last_body.lock().unwrap() = Some(body);
                    (
                        StatusCode::CREATED,
                        HeaderMap::new(),
                        Json(json!({
                            "token": format!("ghs_inst_{installation_id}_n{count}"),
                            "expires_at": "2026-12-09T19:00:00Z"
                        })),
                    )
                },
            ),
        )
        .route(
            "/app",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({"id": 1001, "slug": "tsf-factory"})),
                )
            }),
        )
        .route(
            "/app/installations/{installation_id}",
            get(|AxumPath(installation_id): AxumPath<u64>| async move {
                (
                    StatusCode::OK,
                    Json(json!({"id": installation_id, "account": {"login": "mikeacjones"}})),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues",
            get(|State(st): State<MockGitHubState>| async move {
                let items: Vec<Value> = st
                    .issues
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|i| json!({"number": i.number, "title": i.title, "body": i.body}))
                    .collect();
                (StatusCode::OK, Json(Value::Array(items)))
            })
            .post(
                |State(st): State<MockGitHubState>, Json(body): Json<Value>| async move {
                    let mut guard = st.issues.lock().unwrap();
                    let number = (guard.len() as u64) + 1;
                    guard.push(OpsIssueSummary {
                        number,
                        title: body["title"].as_str().unwrap_or_default().to_string(),
                        body: body["body"].as_str().unwrap_or_default().to_string(),
                    });
                    (StatusCode::CREATED, Json(json!({"number": number})))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}/comments",
            post(
                |State(st): State<MockGitHubState>,
                 AxumPath((_owner, _repo, number)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    st.comments
                        .lock()
                        .unwrap()
                        .push((number, body["body"].as_str().unwrap_or_default().to_string()));
                    (StatusCode::CREATED, Json(json!({"id": 999})))
                },
            ),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn per_owner_client_caches_downscoped_tokens_and_maps_rate_limits() {
    let (priv_a, _) = generate_test_rsa_keypair();
    let (priv_b, _) = generate_test_rsa_keypair();

    let store = Arc::new(InMemorySecretStore::new());
    store.set_secret("github-app-pem-mikeacjones", &priv_a).unwrap();
    store.set_secret("github-app-pem-temporal-sa", &priv_b).unwrap();

    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 1001,
            installation_id: 5001,
            private_key_keychain_account: "github-app-pem-mikeacjones".into(),
            webhook_secret_keychain_account: "github-webhook-secret-mikeacjones".into(),
        },
    );
    apps.insert(
        "temporal-sa".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory-temporal-sa".into(),
            app_id: 2002,
            installation_id: 6002,
            private_key_keychain_account: "github-app-pem-temporal-sa".into(),
            webhook_secret_keychain_account: "github-webhook-secret-temporal-sa".into(),
        },
    );

    let mock_state = MockGitHubState {
        token_requests: Arc::new(AtomicUsize::new(0)),
        last_body: Arc::new(Mutex::new(None)),
        rate_limit_next: Arc::new(AtomicUsize::new(0)),
        issues: Arc::new(Mutex::new(Vec::new())),
        comments: Arc::new(Mutex::new(Vec::new())),
    };
    let base_url = start_mock_github_server(mock_state.clone()).await;

    let client = GitHubAppClient::new(apps, store)
        .unwrap()
        .with_api_base_url(base_url);

    // 2026-12-09T18:00:00Z (1 hour before expires_at 19:00:00Z)
    let t0 = parse_rfc3339_utc_secs("2026-12-09T18:00:00Z").unwrap();
    let scope = TokenScope::for_repo("temporal-software-factory")
        .with_permission("issues", "write")
        .with_permission("checks", "write");

    // First call hits mock GitHub API with downscoped body
    let tok1 = client
        .installation_token("mikeacjones", &scope, t0)
        .await
        .expect("should mint token for mikeacjones");
    assert_eq!(tok1.as_str(), "ghs_inst_5001_n1");
    assert_eq!(mock_state.token_requests.load(Ordering::SeqCst), 1);

    let recorded_body = mock_state.last_body.lock().unwrap().clone().unwrap();
    assert_eq!(recorded_body["repositories"], json!(["temporal-software-factory"]));
    assert_eq!(recorded_body["permissions"]["issues"], json!("write"));
    assert_eq!(recorded_body["permissions"]["checks"], json!("write"));

    // Second call 10 minutes later returns cached token with 0 extra HTTP requests
    let tok2 = client
        .installation_token("mikeacjones", &scope, t0 + 600)
        .await
        .unwrap();
    assert_eq!(tok2.as_str(), "ghs_inst_5001_n1");
    assert_eq!(mock_state.token_requests.load(Ordering::SeqCst), 1);

    // Call within 120s of expiry refreshes
    let near_expiry = parse_rfc3339_utc_secs("2026-12-09T18:59:00Z").unwrap();
    let tok3 = client
        .installation_token("mikeacjones", &scope, near_expiry)
        .await
        .unwrap();
    assert_eq!(tok3.as_str(), "ghs_inst_5001_n2");
    assert_eq!(mock_state.token_requests.load(Ordering::SeqCst), 2);

    // Distinct owner uses distinct installation ID
    let tok_org = client
        .installation_token("temporal-sa", &TokenScope::installation_wide(), t0)
        .await
        .unwrap();
    assert_eq!(tok_org.as_str(), "ghs_inst_6002_n3");

    // Unknown owner fails cleanly
    let unknown_err = client
        .installation_token("unconfigured-owner", &scope, t0)
        .await
        .expect_err("unconfigured owner must fail");
    assert!(matches!(unknown_err, GitHubError::UnknownOwner(_)));

    // 429 Retry-After maps into GitHubError::RateLimited { retry_after: 37s }
    mock_state.rate_limit_next.store(1, Ordering::SeqCst);
    let rl_err = client
        .installation_token("mikeacjones", &TokenScope::for_repo("other-repo"), t0)
        .await
        .expect_err("429 should return RateLimited error");
    match rl_err {
        GitHubError::RateLimited {
            status,
            retry_after,
            ..
        } => {
            assert_eq!(status, 429);
            assert_eq!(retry_after, Duration::from_secs(37));
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }

    // App health check verifies JWT + installation
    let health = client.verify_app_health("mikeacjones", t0).await.unwrap();
    assert_eq!(health.app_id, 1001);
    assert_eq!(health.installation_id, 5001);

    // End-to-end OpsFaultReporter wired to GitHubAppClient over REST API
    let reporter = OpsFaultReporter::new(
        "mikeacjones/temporal-software-factory".into(),
        false,
        client,
        RecordingNotifier::default(),
    );
    let first = reporter
        .report_fault(&OpsFaultReport {
            fault_code: FaultCode::BackupFailed,
            summary: "VACUUM INTO failed".into(),
            detail: "disk busy".into(),
            occurred_at_utc: "2026-12-09T18:15:00Z".into(),
        })
        .await
        .unwrap();
    assert_eq!(
        first,
        OpsFaultOutcome::Created {
            issue_number: 1,
            desktop_notified: false,
        }
    );
    let second = reporter
        .report_fault(&OpsFaultReport {
            fault_code: FaultCode::BackupFailed,
            summary: "VACUUM INTO failed again".into(),
            detail: "disk busy 2".into(),
            occurred_at_utc: "2026-12-09T18:20:00Z".into(),
        })
        .await
        .unwrap();
    assert_eq!(
        second,
        OpsFaultOutcome::UpdatedExisting {
            issue_number: 1,
            desktop_notified: false,
        }
    );
    assert_eq!(mock_state.issues.lock().unwrap().len(), 1);
    assert_eq!(mock_state.comments.lock().unwrap().len(), 1);
}

#[derive(Default, Clone)]
struct FakeHumanSurface {
    issues: Arc<Mutex<Vec<OpsIssueSummary>>>,
    comments: Arc<Mutex<Vec<(u64, String)>>>,
}

impl HumanSurface for FakeHumanSurface {
    fn list_open_ops_issues<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        _label: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<OpsIssueSummary>, GitHubError>> + Send + 'a>> {
        Box::pin(async move { Ok(self.issues.lock().unwrap().clone()) })
    }

    fn create_issue<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        title: &'a str,
        body: &'a str,
        _labels: &'a [String],
    ) -> Pin<Box<dyn Future<Output = Result<u64, GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            let mut guard = self.issues.lock().unwrap();
            let number = (guard.len() as u64) + 100;
            guard.push(OpsIssueSummary {
                number,
                title: title.to_string(),
                body: body.to_string(),
            });
            Ok(number)
        })
    }

    fn create_issue_comment<'a>(
        &'a self,
        _owner: &'a str,
        _repo: &'a str,
        issue_number: u64,
        body: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<(), GitHubError>> + Send + 'a>> {
        Box::pin(async move {
            self.comments
                .lock()
                .unwrap()
                .push((issue_number, body.to_string()));
            Ok(())
        })
    }
}

#[derive(Default, Clone)]
struct RecordingNotifier {
    calls: Arc<Mutex<Vec<(String, String, String)>>>,
}

impl Notifier for RecordingNotifier {
    fn notify(&self, title: &str, subtitle: &str, message: &str) -> Result<(), NotifyError> {
        self.calls.lock().unwrap().push((
            title.to_string(),
            subtitle.to_string(),
            message.to_string(),
        ));
        Ok(())
    }
}

#[tokio::test]
async fn ops_fault_reporter_deduplicates_per_class_and_respects_desktop_alert_matrix() {
    let surface = FakeHumanSurface::default();
    let notifier = RecordingNotifier::default();
    let reporter = OpsFaultReporter::new(
        "mikeacjones/temporal-software-factory".into(),
        true,
        surface.clone(),
        notifier.clone(),
    );

    // 1. First AuthFailed creates a new issue AND sends a desktop alert
    let r1 = reporter
        .report_fault(&OpsFaultReport {
            fault_code: FaultCode::AuthFailed,
            summary: "GitHub App JWT rejected".into(),
            detail: "HTTP 401 from /app".into(),
            occurred_at_utc: "2026-12-09T18:00:00Z".into(),
        })
        .await
        .unwrap();
    assert_eq!(
        r1,
        OpsFaultOutcome::Created {
            issue_number: 100,
            desktop_notified: true,
        }
    );

    // 2. Second AuthFailed deduplicates into a comment on issue #100 (no duplicate issue)
    let r2 = reporter
        .report_fault(&OpsFaultReport {
            fault_code: FaultCode::AuthFailed,
            summary: "GitHub App JWT still failing".into(),
            detail: "HTTP 401 retry".into(),
            occurred_at_utc: "2026-12-09T18:05:00Z".into(),
        })
        .await
        .unwrap();
    assert_eq!(
        r2,
        OpsFaultOutcome::UpdatedExisting {
            issue_number: 100,
            desktop_notified: true,
        }
    );
    assert_eq!(surface.issues.lock().unwrap().len(), 1);
    assert_eq!(surface.comments.lock().unwrap().len(), 1);

    // 3. Distinct fault codes (DiskFloorRefused, DrainStalled, DoctorContractFailed, IngressReplayFailed, BackupFailed)
    // each get their own deduplicated issue; IngressReplayFailed & BackupFailed skip desktop alerts per spec §2.4.
    let classes_and_alerts = [
        (FaultCode::DiskFloorRefused, true),
        (FaultCode::DrainStalled, true),
        (FaultCode::DoctorContractFailed, true),
        (FaultCode::IngressReplayFailed, false),
        (FaultCode::BackupFailed, false),
    ];

    let mut expected_notifications = 2usize; // 2 AuthFailed calls above
    for (idx, (fault_code, expect_alert)) in classes_and_alerts.iter().enumerate() {
        let outcome = reporter
            .report_fault(&OpsFaultReport {
                fault_code: *fault_code,
                summary: format!("fault {}", fault_code.as_str()),
                detail: "diagnostic context".into(),
                occurred_at_utc: "2026-12-09T18:10:00Z".into(),
            })
            .await
            .unwrap();
        assert_eq!(
            outcome,
            OpsFaultOutcome::Created {
                issue_number: 101 + idx as u64,
                desktop_notified: *expect_alert,
            }
        );
        if *expect_alert {
            expected_notifications += 1;
        }
    }

    assert_eq!(surface.issues.lock().unwrap().len(), 6);
    assert_eq!(notifier.calls.lock().unwrap().len(), expected_notifications);
}

#[test]
fn terminal_notifier_invokes_configured_executable() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let log_file = dir.path().join("args.log");
    let fake_bin = dir.path().join("terminal-notifier");
    std::fs::write(
        &fake_bin,
        format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\n", log_file.display()),
    )
    .unwrap();
    std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

    let notifier = TerminalNotifier::with_binary(&fake_bin);
    notifier
        .notify("TSF Ops Fault", "DiskFloorRefused", "Free SSD below 80 GiB")
        .expect("fake terminal-notifier should succeed");

    let logged = std::fs::read_to_string(&log_file).unwrap();
    assert!(logged.contains("-title"));
    assert!(logged.contains("TSF Ops Fault"));
    assert!(logged.contains("-subtitle"));
    assert!(logged.contains("DiskFloorRefused"));
    assert!(logged.contains("-message"));
    assert!(logged.contains("Free SSD below 80 GiB"));
}

#[tokio::test]
async fn verify_app_health_and_webhook_secret_matching_enforce_per_owner_isolation() {
    use tsf_adapters::crypto::{
        compute_github_webhook_signature, matching_webhook_secret_owners,
    };
    use zeroize::Zeroizing;

    let (priv_personal, pub_personal) = generate_test_rsa_keypair();
    let (priv_org, pub_org) = generate_test_rsa_keypair();

    let app = Router::new()
        .route(
            "/app",
            get({
                let pub_p = pub_personal.clone();
                let pub_o = pub_org.clone();
                move |headers: HeaderMap| {
                    let pub_p = pub_p.clone();
                    let pub_o = pub_o.clone();
                    async move {
                        let bearer = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.strip_prefix("Bearer "))
                            .unwrap_or("");
                        let mut val = Validation::new(Algorithm::RS256);
                        val.validate_exp = false;
                        if let Ok(tok) =
                            decode::<TestClaims>(bearer, &DecodingKey::from_rsa_pem(&pub_p).unwrap(), &val)
                        {
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "id": 1001,
                                    "slug": "tsf-factory",
                                    "iss_seen": tok.claims.iss,
                                })),
                            );
                        }
                        if let Ok(tok) =
                            decode::<TestClaims>(bearer, &DecodingKey::from_rsa_pem(&pub_o).unwrap(), &val)
                        {
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "id": 2002,
                                    "slug": "tsf-factory-temporal-sa",
                                    "iss_seen": tok.claims.iss,
                                })),
                            );
                        }
                        (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"message": "bad JWT signature"})),
                        )
                    }
                }
            }),
        )
        .route(
            "/app/installations/{installation_id}",
            get(|AxumPath(installation_id): AxumPath<u64>| async move {
                let login = match installation_id {
                    5001 => "mikeacjones",
                    6002 => "temporal-sa",
                    _ => "wrong-account",
                };
                (
                    StatusCode::OK,
                    Json(json!({"id": installation_id, "account": {"login": login}})),
                )
            }),
        )
        .route(
            "/app/installations/{installation_id}/access_tokens",
            post(|AxumPath(installation_id): AxumPath<u64>| async move {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": format!("ghs_{installation_id}"),
                        "expires_at": "2026-12-09T19:00:00Z"
                    })),
                )
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let t0 = parse_rfc3339_utc_secs("2026-12-09T18:00:00Z").unwrap();
    let store = Arc::new(InMemorySecretStore::new());
    store.set_secret("pem-personal", &priv_personal).unwrap();
    store.set_secret("pem-org", &priv_org).unwrap();

    // 1. Both properly configured owners pass JWT + installation account check
    let mut good_apps = BTreeMap::new();
    good_apps.insert(
        "mikeacjones".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 1001,
            installation_id: 5001,
            private_key_keychain_account: "pem-personal".into(),
            webhook_secret_keychain_account: "wh-personal".into(),
        },
    );
    good_apps.insert(
        "temporal-sa".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory-temporal-sa".into(),
            app_id: 2002,
            installation_id: 6002,
            private_key_keychain_account: "pem-org".into(),
            webhook_secret_keychain_account: "wh-org".into(),
        },
    );
    let good_client = GitHubAppClient::new(good_apps, store.clone())
        .unwrap()
        .with_api_base_url(&base_url);
    let h_p = good_client.verify_app_health("mikeacjones", t0).await.unwrap();
    assert_eq!(h_p.app_id, 1001);
    assert_eq!(h_p.installation_id, 5001);
    let h_o = good_client.verify_app_health("temporal-sa", t0).await.unwrap();
    assert_eq!(h_o.app_id, 2002);
    assert_eq!(h_o.installation_id, 6002);

    // 2. Cross-wired installation_id (temporal-sa pointing at mikeacjones's installation 5001) MUST fail!
    let mut wrong_inst_apps = BTreeMap::new();
    wrong_inst_apps.insert(
        "temporal-sa".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory-temporal-sa".into(),
            app_id: 2002,
            installation_id: 5001,
            private_key_keychain_account: "pem-org".into(),
            webhook_secret_keychain_account: "wh-org".into(),
        },
    );
    let wrong_inst_client = GitHubAppClient::new(wrong_inst_apps, store.clone())
        .unwrap()
        .with_api_base_url(&base_url);
    let err = wrong_inst_client
        .verify_app_health("temporal-sa", t0)
        .await
        .expect_err("installation belonging to mikeacjones must fail temporal-sa health check");
    assert!(err.to_string().contains("mikeacjones"));

    // 3. Cross-wired PEM / app_id (temporal-sa using personal PEM whose /app id=1001 != 2002) MUST fail!
    let mut wrong_pem_apps = BTreeMap::new();
    wrong_pem_apps.insert(
        "temporal-sa".into(),
        GitHubAppConfig {
            app_slug: "tsf-factory-temporal-sa".into(),
            app_id: 2002,
            installation_id: 6002,
            private_key_keychain_account: "pem-personal".into(),
            webhook_secret_keychain_account: "wh-org".into(),
        },
    );
    let wrong_pem_client = GitHubAppClient::new(wrong_pem_apps, store)
        .unwrap()
        .with_api_base_url(&base_url);
    let pem_err = wrong_pem_client
        .verify_app_health("temporal-sa", t0)
        .await
        .expect_err("mismatched PEM / app_id must fail health check");
    assert!(pem_err.to_string().contains("1001"));

    // 4. Multi-owner webhook HMAC matching identifies exact signing owner(s)
    let secrets = vec![
        ("mikeacjones".to_string(), Zeroizing::new(b"sec-personal".to_vec())),
        ("temporal-sa".to_string(), Zeroizing::new(b"sec-org".to_vec())),
    ];
    let payload = br#"{"repository":{"owner":{"login":"temporal-sa"}}}"#;
    let org_sig = compute_github_webhook_signature(b"sec-org", payload);
    assert_eq!(
        matching_webhook_secret_owners(&secrets, payload, &org_sig),
        vec!["temporal-sa".to_string()]
    );
    let personal_sig = compute_github_webhook_signature(b"sec-personal", payload);
    assert_eq!(
        matching_webhook_secret_owners(&secrets, payload, &personal_sig),
        vec!["mikeacjones".to_string()]
    );
}

