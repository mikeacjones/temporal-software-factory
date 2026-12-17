use std::process::Command;
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_adapters::app_store_connect::{
    ASC_JWT_AUDIENCE, ASC_JWT_MAX_TTL_SECS, AppStoreConnectClient, AscBuildProcessingState,
    AscError, DEFAULT_ASC_API_BASE_URL, FORBIDDEN_ASC_ENDPOINTS, StoredAscKey, mint_asc_jwt,
    validate_asc_p8_pem,
};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use zeroize::Zeroizing;

/// Generate a fresh ECDSA P-256 PKCS#8 `.p8` private key and matching SPKI public key PEM
/// using `/usr/bin/openssl` for hermetic ES256 testing.
fn generate_test_p256_keypair() -> (Zeroizing<String>, String) {
    let dir = TempDir::new().unwrap();
    let ec_path = dir.path().join("ec.pem");
    let p8_path = dir.path().join("AuthKey_TEST123456.p8");
    let pub_path = dir.path().join("pub.pem");

    let s1 = Command::new("/usr/bin/openssl")
        .args([
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            ec_path.to_str().unwrap(),
        ])
        .status()
        .expect("openssl ecparam");
    assert!(s1.success());

    let s2 = Command::new("/usr/bin/openssl")
        .args([
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            ec_path.to_str().unwrap(),
            "-out",
            p8_path.to_str().unwrap(),
        ])
        .status()
        .expect("openssl pkcs8");
    assert!(s2.success());

    let s3 = Command::new("/usr/bin/openssl")
        .args([
            "pkey",
            "-in",
            p8_path.to_str().unwrap(),
            "-pubout",
            "-out",
            pub_path.to_str().unwrap(),
        ])
        .status()
        .expect("openssl pkey -pubout");
    assert!(s3.success());

    let priv_pem = Zeroizing::new(std::fs::read_to_string(&p8_path).unwrap());
    let pub_pem = std::fs::read_to_string(&pub_path).unwrap();
    (priv_pem, pub_pem)
}

#[derive(Debug, Deserialize)]
struct DecodedAscClaims {
    iss: String,
    iat: u64,
    exp: u64,
    aud: String,
}

#[test]
fn es256_jwt_minting_verifies_claims_ttl_and_redacts_secrets() {
    let (priv_pem, pub_pem) = generate_test_p256_keypair();
    validate_asc_p8_pem(priv_pem.as_bytes()).expect("valid P-256 PKCS#8 PEM must pass");

    // Reject garbage and RSA keys.
    assert!(matches!(
        validate_asc_p8_pem(b"not-a-pem-key"),
        Err(AscError::InvalidPrivateKey(_))
    ));
    let dir = TempDir::new().unwrap();
    let rsa_path = dir.path().join("rsa.pem");
    let rsa_status = Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", rsa_path.to_str().unwrap(), "2048"])
        .status()
        .unwrap();
    assert!(rsa_status.success());
    let rsa_pem = std::fs::read(&rsa_path).unwrap();
    assert!(matches!(
        validate_asc_p8_pem(&rsa_pem),
        Err(AscError::InvalidPrivateKey(_))
    ));

    let now_secs = 1_750_000_000u64;
    let jwt = mint_asc_jwt(
        "ABC1234DEF",
        "11111111-2222-3333-4444-555555555555",
        priv_pem.as_bytes(),
        now_secs,
        9_999, // intentionally oversized to prove clamping to <= 15m
    )
    .expect("ES256 JWT minting must succeed");

    let header = decode_header(jwt.as_str()).expect("decode JWT header");
    assert_eq!(header.alg, Algorithm::ES256);
    assert_eq!(header.kid.as_deref(), Some("ABC1234DEF"));
    assert_eq!(header.typ.as_deref(), Some("JWT"));

    let mut validation = Validation::new(Algorithm::ES256);
    validation.validate_exp = false;
    validation.set_audience(&[ASC_JWT_AUDIENCE]);
    let decoded = decode::<DecodedAscClaims>(
        jwt.as_str(),
        &DecodingKey::from_ec_pem(pub_pem.as_bytes()).unwrap(),
        &validation,
    )
    .expect("ES256 signature must verify with matching P-256 public key");
    assert_eq!(decoded.claims.iss, "11111111-2222-3333-4444-555555555555");
    assert_eq!(decoded.claims.aud, ASC_JWT_AUDIENCE);
    assert_eq!(decoded.claims.iat, now_secs);
    assert!(decoded.claims.exp <= now_secs + ASC_JWT_MAX_TTL_SECS);
    assert!(decoded.claims.exp - decoded.claims.iat <= ASC_JWT_MAX_TTL_SECS);

    // Verify Debug impls never leak private key material.
    let stored = StoredAscKey::new(
        "ABC1234DEF",
        "11111111-2222-3333-4444-555555555555",
        priv_pem.clone(),
    )
    .unwrap();
    let stored_dbg = format!("{stored:?}");
    assert!(!stored_dbg.contains("BEGIN PRIVATE KEY"));
    assert!(stored_dbg.contains("<REDACTED>"));

    let client = AppStoreConnectClient::from_stored_key(stored).unwrap();
    assert_eq!(client.api_base_url(), DEFAULT_ASC_API_BASE_URL);
    let client_dbg = format!("{client:?}");
    assert!(!client_dbg.contains("BEGIN PRIVATE KEY"));
    assert!(client_dbg.contains("<REDACTED>"));
}

#[derive(Default)]
struct MockAscState {
    localization_created: bool,
    localization_whats_new: String,
    attached_group_posts: Vec<(String, String)>,
    seen_auth_headers: Vec<String>,
    seen_paths: Vec<String>,
}

async fn spawn_mock_asc_server() -> (String, Arc<Mutex<MockAscState>>) {
    let state = Arc::new(Mutex::new(MockAscState::default()));

    let app = Router::new()
        .route(
            "/v1/apps/{app_id}",
            get(
                |AxumPath(app_id): AxumPath<String>,
                 headers: HeaderMap,
                 State(st): State<Arc<Mutex<MockAscState>>>| async move {
                    record_req(&st, &headers, &format!("/v1/apps/{app_id}"));
                    Json(json!({
                        "data": {
                            "id": app_id,
                            "type": "apps",
                            "attributes": {
                                "name": "SpokenShelf",
                                "bundleId": "com.example.SpokenShelf"
                            }
                        }
                    }))
                },
            ),
        )
        .route(
            "/v1/builds",
            get(
                |Query(params): Query<std::collections::HashMap<String, String>>,
                 headers: HeaderMap,
                 State(st): State<Arc<Mutex<MockAscState>>>| async move {
                    record_req(&st, &headers, "/v1/builds");
                    let filter_ver = params.get("filter[version]").cloned();
                    let all_builds = vec![
                        json!({
                            "id": "build-10",
                            "type": "builds",
                            "attributes": {
                                "version": "10",
                                "processingState": "VALID",
                                "usesNonExemptEncryption": false
                            }
                        }),
                        json!({
                            "id": "build-12",
                            "type": "builds",
                            "attributes": {
                                "version": "12",
                                "processingState": "PROCESSING"
                            }
                        }),
                    ];
                    let filtered: Vec<Value> = match filter_ver {
                        Some(v) => all_builds
                            .into_iter()
                            .filter(|b| b["attributes"]["version"].as_str() == Some(v.as_str()))
                            .collect(),
                        None => all_builds,
                    };
                    Json(json!({ "data": filtered }))
                },
            ),
        )
        .route(
            "/v1/builds/{build_id}",
            get(
                |AxumPath(build_id): AxumPath<String>,
                 headers: HeaderMap,
                 State(st): State<Arc<Mutex<MockAscState>>>| async move {
                    record_req(&st, &headers, &format!("/v1/builds/{build_id}"));
                    let attrs = match build_id.as_str() {
                        "build-processing" => json!({"version": "20", "processingState": "PROCESSING"}),
                        "build-valid" => json!({"version": "20", "processingState": "VALID", "usesNonExemptEncryption": false}),
                        "build-failed" => json!({"version": "20", "processingState": "FAILED"}),
                        "build-invalid" => json!({"version": "20", "processingState": "INVALID"}),
                        "build-no-compliance" => json!({"version": "20", "processingState": "VALID", "usesNonExemptEncryption": null}),
                        _ => json!({"version": "20", "processingState": "VALID"}),
                    };
                    Json(json!({
                        "data": {
                            "id": build_id,
                            "type": "builds",
                            "attributes": attrs
                        }
                    }))
                },
            ),
        )
        .route(
            "/v1/builds/{build_id}/betaBuildLocalizations",
            get(
                |AxumPath(build_id): AxumPath<String>,
                 headers: HeaderMap,
                 State(st): State<Arc<Mutex<MockAscState>>>| async move {
                    record_req(
                        &st,
                        &headers,
                        &format!("/v1/builds/{build_id}/betaBuildLocalizations"),
                    );
                    let guard = st.lock().unwrap();
                    if guard.localization_created {
                        Json(json!({
                            "data": [{
                                "id": "loc-en-us",
                                "type": "betaBuildLocalizations",
                                "attributes": {
                                    "locale": "en-US",
                                    "whatsNew": guard.localization_whats_new
                                }
                            }]
                        }))
                    } else {
                        Json(json!({ "data": [] }))
                    }
                },
            ),
        )
        .route(
            "/v1/betaBuildLocalizations",
            post(
                |headers: HeaderMap,
                 State(st): State<Arc<Mutex<MockAscState>>>,
                 Json(body): Json<Value>| async move {
                    record_req(&st, &headers, "/v1/betaBuildLocalizations");
                    let whats_new = body["data"]["attributes"]["whatsNew"]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    let locale = body["data"]["attributes"]["locale"]
                        .as_str()
                        .unwrap_or("en-US")
                        .to_string();
                    let mut guard = st.lock().unwrap();
                    guard.localization_created = true;
                    guard.localization_whats_new = whats_new.clone();
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "data": {
                                "id": "loc-en-us",
                                "type": "betaBuildLocalizations",
                                "attributes": {
                                    "locale": locale,
                                    "whatsNew": whats_new
                                }
                            }
                        })),
                    )
                },
            ),
        )
        .route(
            "/v1/betaBuildLocalizations/{loc_id}",
            patch(
                |AxumPath(loc_id): AxumPath<String>,
                 headers: HeaderMap,
                 State(st): State<Arc<Mutex<MockAscState>>>,
                 Json(body): Json<Value>| async move {
                    record_req(&st, &headers, &format!("/v1/betaBuildLocalizations/{loc_id}"));
                    let whats_new = body["data"]["attributes"]["whatsNew"]
                        .as_str()
                        .unwrap_or("")
                        .to_string();
                    let mut guard = st.lock().unwrap();
                    guard.localization_whats_new = whats_new.clone();
                    Json(json!({
                        "data": {
                            "id": loc_id,
                            "type": "betaBuildLocalizations",
                            "attributes": {
                                "locale": "en-US",
                                "whatsNew": whats_new
                            }
                        }
                    }))
                },
            ),
        )
        .route(
            "/v1/betaGroups/{group_id}",
            get(
                |AxumPath(group_id): AxumPath<String>,
                 headers: HeaderMap,
                 State(st): State<Arc<Mutex<MockAscState>>>| async move {
                    record_req(&st, &headers, &format!("/v1/betaGroups/{group_id}"));
                    let (name, is_internal, public_link, app_id) = match group_id.as_str() {
                        "group-internal-ok" => ("Internal QA", true, false, "6500000001"),
                        "group-external-bad" => ("Public Beta", false, false, "6500000001"),
                        "group-public-link-bad" => ("Internal With Link", true, true, "6500000001"),
                        "group-wrong-app" => ("Other App Internal", true, false, "9999999999"),
                        _ => ("Unknown", false, false, "6500000001"),
                    };
                    Json(json!({
                        "data": {
                            "id": group_id,
                            "type": "betaGroups",
                            "attributes": {
                                "name": name,
                                "isInternalGroup": is_internal,
                                "publicLinkEnabled": public_link
                            },
                            "relationships": {
                                "app": {
                                    "data": {
                                        "type": "apps",
                                        "id": app_id
                                    }
                                }
                            }
                        }
                    }))
                },
            ),
        )
        .route(
            "/v1/betaGroups/{group_id}/relationships/builds",
            post(
                |AxumPath(group_id): AxumPath<String>,
                 headers: HeaderMap,
                 State(st): State<Arc<Mutex<MockAscState>>>,
                 Json(body): Json<Value>| async move {
                    record_req(
                        &st,
                        &headers,
                        &format!("/v1/betaGroups/{group_id}/relationships/builds"),
                    );
                    let build_id = body["data"][0]["id"].as_str().unwrap_or("").to_string();
                    st.lock()
                        .unwrap()
                        .attached_group_posts
                        .push((group_id, build_id));
                    StatusCode::NO_CONTENT
                },
            ),
        )
        .route(
            "/v1/apps/rate-limited",
            get(|| async {
                (
                    StatusCode::TOO_MANY_REQUESTS,
                    [("retry-after", "17")],
                    Json(json!({
                        "errors": [{"code": "RATE_LIMIT_EXCEEDED", "title": "Too Many Requests", "detail": "slow down"}]
                    })),
                )
            }),
        )
        .route(
            "/v1/apps/redirect-trap",
            get(|| async {
                (
                    StatusCode::FOUND,
                    [("location", "https://evil.example/steal-jwt")],
                    "",
                )
            }),
        )
        .with_state(Arc::clone(&state));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{addr}"), state)
}

fn record_req(st: &Arc<Mutex<MockAscState>>, headers: &HeaderMap, path: &str) {
    let mut guard = st.lock().unwrap();
    guard.seen_paths.push(path.to_string());
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        guard.seen_auth_headers.push(auth.to_string());
    }
}

#[tokio::test]
async fn asc_client_build_listing_reconciliation_polling_what_to_test_and_internal_group_guard() {
    let (priv_pem, pub_pem) = generate_test_p256_keypair();
    let (base_url, state) = spawn_mock_asc_server().await;

    let store = Arc::new(InMemorySecretStore::new());
    let stored = StoredAscKey::new(
        "KID9876543",
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        priv_pem,
    )
    .unwrap();
    store
        .set_secret(
            "tsf-asc-key-audiobookshelf-ios",
            stored.to_keychain_bytes().unwrap().as_slice(),
        )
        .unwrap();

    let client = AppStoreConnectClient::from_secret_store(
        store,
        "tsf-asc-key-audiobookshelf-ios",
        None,
        None,
    )
    .unwrap()
    .with_api_base_url(base_url);

    let now_secs = 1_750_000_000u64;

    // 1. App access verification
    let app = client
        .verify_app_access("6500000001", now_secs)
        .await
        .expect("verify_app_access");
    assert_eq!(app.id, "6500000001");
    assert_eq!(app.bundle_id, "com.example.SpokenShelf");

    // Verify bearer JWT sent on wire validates with P-256 public key.
    {
        let guard = state.lock().unwrap();
        let auth = guard.seen_auth_headers.first().unwrap();
        let token = auth.strip_prefix("Bearer ").expect("Bearer prefix");
        let mut val = Validation::new(Algorithm::ES256);
        val.validate_exp = false;
        val.set_audience(&[ASC_JWT_AUDIENCE]);
        let claims = decode::<DecodedAscClaims>(
            token,
            &DecodingKey::from_ec_pem(pub_pem.as_bytes()).unwrap(),
            &val,
        )
        .expect("wire JWT must verify");
        assert_eq!(claims.claims.iss, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    }

    // 2. Build listing & max build number query
    let max_bn = client
        .max_build_number_for_version("6500000001", "v1.4.0", now_secs)
        .await
        .expect("max_build_number_for_version");
    assert_eq!(max_bn, Some(12));

    // 3. UploadOutcomeUnknown reconciliation by (version, build_number)
    let found = client
        .reconcile_build_by_version_and_number("6500000001", "1.4.0", 12, now_secs)
        .await
        .expect("reconcile existing build");
    assert_eq!(found.as_ref().map(|b| b.id.as_str()), Some("build-12"));
    assert_eq!(
        found.as_ref().map(|b| b.processing_state),
        Some(AscBuildProcessingState::Processing)
    );

    let absent = client
        .reconcile_build_by_version_and_number("6500000001", "1.4.0", 99, now_secs)
        .await
        .expect("reconcile absent build");
    assert!(absent.is_none());

    // 4. Processing state mapping (all 5 variants)
    assert_eq!(
        client
            .get_build_processing_state("build-processing", now_secs)
            .await
            .unwrap()
            .processing_state,
        AscBuildProcessingState::Processing
    );
    assert_eq!(
        client
            .get_build_processing_state("build-valid", now_secs)
            .await
            .unwrap()
            .processing_state,
        AscBuildProcessingState::Valid
    );
    assert_eq!(
        client
            .get_build_processing_state("build-failed", now_secs)
            .await
            .unwrap()
            .processing_state,
        AscBuildProcessingState::Failed
    );
    assert_eq!(
        client
            .get_build_processing_state("build-invalid", now_secs)
            .await
            .unwrap()
            .processing_state,
        AscBuildProcessingState::Invalid
    );
    assert_eq!(
        client
            .get_build_processing_state("build-no-compliance", now_secs)
            .await
            .unwrap()
            .processing_state,
        AscBuildProcessingState::ExportComplianceMissing
    );

    // 5. betaBuildLocalizations "What to Test" upsert (POST then idempotent PATCH)
    let created = client
        .upsert_beta_build_localization("build-valid", "en-US", "Test CarPlay queue", now_secs)
        .await
        .expect("create What to Test");
    assert_eq!(created.id, "loc-en-us");
    assert_eq!(created.whats_new, "Test CarPlay queue");

    let updated = client
        .upsert_beta_build_localization("build-valid", "en-US", "Test CarPlay + Watch", now_secs)
        .await
        .expect("update What to Test");
    assert_eq!(updated.id, "loc-en-us");
    assert_eq!(updated.whats_new, "Test CarPlay + Watch");

    // 6. Strict rejection of non-internal beta group (isInternalGroup == false)
    let ext_err = client
        .add_build_to_beta_group(
            "build-valid",
            "group-external-bad",
            Some("6500000001"),
            now_secs,
        )
        .await
        .expect_err("external beta group MUST fail closed");
    assert!(matches!(
        ext_err,
        AscError::ExternalBetaGroupForbidden { .. }
    ));

    // Reject public-link group and wrong-app group
    let pub_err = client
        .add_build_to_beta_group(
            "build-valid",
            "group-public-link-bad",
            Some("6500000001"),
            now_secs,
        )
        .await
        .expect_err("public link group MUST fail closed");
    assert!(matches!(
        pub_err,
        AscError::PublicLinkBetaGroupForbidden { .. }
    ));

    let wrong_app_err = client
        .add_build_to_beta_group(
            "build-valid",
            "group-wrong-app",
            Some("6500000001"),
            now_secs,
        )
        .await
        .expect_err("mismatched app beta group MUST fail closed");
    assert!(matches!(
        wrong_app_err,
        AscError::BetaGroupAppMismatch { .. }
    ));

    // Confirm ZERO builds were posted to any rejected group!
    assert!(state.lock().unwrap().attached_group_posts.is_empty());

    // Internal group succeeds
    let attached = client
        .add_build_to_beta_group(
            "build-valid",
            "group-internal-ok",
            Some("6500000001"),
            now_secs,
        )
        .await
        .expect("verified internal beta group must succeed");
    assert!(attached.is_internal_group);
    assert_eq!(
        state.lock().unwrap().attached_group_posts,
        vec![("group-internal-ok".into(), "build-valid".into())]
    );

    // 7. HTTP 429 Retry-After handling and Policy::none() redirect refusal
    let rl_err = client
        .verify_app_access("rate-limited", now_secs)
        .await
        .expect_err("HTTP 429 must map to RateLimited");
    assert!(matches!(
        rl_err,
        AscError::RateLimited {
            status: 429,
            retry_after,
            ..
        } if retry_after.as_secs() == 17
    ));

    let redir_err = client
        .verify_app_access("redirect-trap", now_secs)
        .await
        .expect_err("HTTP 302 redirect MUST NOT be followed");
    assert!(matches!(redir_err, AscError::Api { status: 302, .. }));
}

#[test]
fn zero_app_store_submission_endpoints_exist_compile_and_runtime_verified() {
    let (priv_pem, _) = generate_test_p256_keypair();
    let stored = StoredAscKey::new("KID1", "11111111-1111-1111-1111-111111111111", priv_pem).unwrap();
    let client = AppStoreConnectClient::from_stored_key(stored).unwrap();

    // Runtime defense-in-depth rejects every forbidden submission endpoint.
    for forbidden in FORBIDDEN_ASC_ENDPOINTS {
        let err = client
            .build_safe_endpoint_url(&format!("/v1/{forbidden}"))
            .expect_err("forbidden ASC submission endpoint must fail closed");
        assert!(matches!(err, AscError::ForbiddenEndpoint(_)));
    }

    // Source-level invariant check: no HTTP request path in app_store_connect.rs calls submission endpoints.
    let src = include_str!("../src/app_store_connect.rs");
    for line in src.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with("\"appStoreVersion") || trimmed.starts_with("\"betaAppReview") || trimmed.starts_with("\"reviewSubmission") {
            continue;
        }
        assert!(
            !trimmed.contains("/v1/appStoreVersionSubmissions")
                && !trimmed.contains("/v1/betaAppReviewSubmissions")
                && !trimmed.contains("/v1/reviewSubmissions")
                && !trimmed.contains("/v1/appStoreVersions"),
            "FORBIDDEN App Store submission endpoint found in app_store_connect.rs: {trimmed}"
        );
    }
}
