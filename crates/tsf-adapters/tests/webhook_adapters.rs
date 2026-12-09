use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::Path as AxumPath;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_adapters::crypto::{
    compute_github_webhook_signature, verify_github_webhook_signature,
    verify_webhook_signature_across_secrets,
};
use tsf_adapters::github::{GitHubAppClient, WebhookDeliverySource};
use tsf_adapters::host_checks::{CheckStatus, check_swag_webhook_reachability};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::{RunsLedger, WebhookDeliveryRow};
use tsf_policy::config::GitHubAppConfig;
use zeroize::Zeroizing;

fn generate_test_rsa_pem() -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let priv_path = dir.path().join("app.pem");
    let status = Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
        .status()
        .expect("openssl genrsa failed");
    assert!(status.success());
    std::fs::read(&priv_path).unwrap()
}

#[test]
fn hmac_sha256_webhook_signature_verifies_raw_bytes_and_rejects_tamper() {
    // Known GitHub docs test vector: secret="It's a Secret to Everybody", payload="Hello, World!"
    let secret = b"It's a Secret to Everybody";
    let payload = b"Hello, World!";
    let expected = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";

    let computed = compute_github_webhook_signature(secret, payload);
    assert_eq!(computed, expected);
    assert!(verify_github_webhook_signature(secret, payload, &computed));

    // Tampered payload, wrong prefix, malformed hex, or wrong secret must fail
    assert!(!verify_github_webhook_signature(secret, b"Hello, World?", &computed));
    assert!(!verify_github_webhook_signature(b"wrong-secret", payload, &computed));
    assert!(!verify_github_webhook_signature(secret, payload, "sha1=757107ea"));
    assert!(!verify_github_webhook_signature(secret, payload, "sha256=zzzz"));

    // Multi-owner secret lookup returns matching owner
    let secrets = vec![
        ("mikeacjones".to_string(), Zeroizing::new(b"secret-a".to_vec())),
        ("temporal-sa".to_string(), Zeroizing::new(secret.to_vec())),
    ];
    assert_eq!(
        verify_webhook_signature_across_secrets(&secrets, payload, expected),
        Some("temporal-sa".to_string())
    );
    assert_eq!(
        verify_webhook_signature_across_secrets(&secrets, b"tampered", expected),
        None
    );
}

#[test]
fn ledger_webhook_delivery_has_and_delete_support_atomic_claim_and_rollback() {
    let ledger = RunsLedger::open_in_memory().unwrap();
    let row = WebhookDeliveryRow {
        delivery_guid: "guid-123".into(),
        owner_app: "mikeacjones".into(),
        event_type: "issues".into(),
        repo: "mikeacjones/demo".into(),
        received_at_ms: 1_765_300_000_000,
        dispatched_workflow_id: Some("workitem/mikeacjones/demo/issue/1".into()),
    };

    assert!(!ledger.has_webhook_delivery("guid-123").unwrap());
    assert!(ledger.record_webhook_delivery(&row).unwrap());
    assert!(ledger.has_webhook_delivery("guid-123").unwrap());
    assert!(!ledger.record_webhook_delivery(&row).unwrap());

    // Rollback removes claim so retry/replay can re-claim it
    assert_eq!(ledger.delete_webhook_delivery("guid-123").unwrap(), 1);
    assert!(!ledger.has_webhook_delivery("guid-123").unwrap());
    assert!(ledger.record_webhook_delivery(&row).unwrap());
}

#[tokio::test]
async fn github_app_client_lists_and_fetches_hook_deliveries_with_app_jwt() {
    let priv_pem = generate_test_rsa_pem();

    let app = Router::new()
        .route(
            "/app/hook/deliveries",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if !auth.starts_with("Bearer ") {
                    return (StatusCode::UNAUTHORIZED, Json(json!({"message": "missing jwt"})));
                }
                (
                    StatusCode::OK,
                    Json(json!([
                        {
                            "id": 9901,
                            "guid": "deliv-guid-9901",
                            "delivered_at": "2026-12-09T18:00:00Z",
                            "redelivery": false,
                            "duration": 0.12,
                            "status": "failed",
                            "status_code": 502,
                            "event": "issues",
                            "action": "labeled",
                            "installation_id": 555,
                            "repository_id": 777
                        }
                    ])),
                )
            }),
        )
        .route(
            "/app/hook/deliveries/{delivery_id}",
            get(|AxumPath(delivery_id): AxumPath<u64>, headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if !auth.starts_with("Bearer ") {
                    return (StatusCode::UNAUTHORIZED, Json(json!({"message": "missing jwt"})));
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "id": delivery_id,
                        "guid": "deliv-guid-9901",
                        "delivered_at": "2026-12-09T18:00:00Z",
                        "event": "issues",
                        "action": "labeled",
                        "status": "failed",
                        "status_code": 502,
                        "request": {
                            "headers": {
                                "X-GitHub-Event": "issues",
                                "X-GitHub-Delivery": "deliv-guid-9901"
                            },
                            "payload": {
                                "action": "labeled",
                                "repository": { "name": "demo", "owner": { "login": "mikeacjones" } },
                                "issue": { "number": 42 }
                            }
                        }
                    })),
                )
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let store = Arc::new(InMemorySecretStore::new());
    store.set_secret("pem-mike", &priv_pem).unwrap();

    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".to_string(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 12345,
            installation_id: 555,
            private_key_keychain_account: "pem-mike".into(),
            webhook_secret_keychain_account: "wh-mike".into(),
        },
    );

    let client = GitHubAppClient::new(apps, store)
        .unwrap()
        .with_api_base_url(format!("http://{addr}"));

    let now_secs = 1_796_839_300;
    let summaries = client
        .list_hook_deliveries("mikeacjones", 50, now_secs)
        .await
        .expect("list_hook_deliveries should succeed");
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].id, 9901);
    assert_eq!(summaries[0].guid, "deliv-guid-9901");
    assert_eq!(summaries[0].status_code, 502);

    let detail = client
        .get_hook_delivery("mikeacjones", 9901, now_secs)
        .await
        .expect("get_hook_delivery should succeed");
    assert_eq!(detail.guid, "deliv-guid-9901");
    assert_eq!(detail.event, "issues");
    assert_eq!(detail.request.payload["issue"]["number"], Value::from(42));
}

#[tokio::test]
async fn swag_reachability_probe_verifies_404_on_root_and_401_on_unsigned_post() {
    // Compliant mock SWAG + :7335 server
    let compliant = Router::new()
        .route(
            "/webhooks/github",
            post(|headers: HeaderMap| async move {
                if headers.contains_key("x-hub-signature-256") {
                    StatusCode::ACCEPTED
                } else {
                    StatusCode::UNAUTHORIZED
                }
            }),
        )
        .method_not_allowed_fallback(|| async { StatusCode::NOT_FOUND })
        .fallback(|| async { StatusCode::NOT_FOUND });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, compliant).await;
    });

    let pass = check_swag_webhook_reachability(
        &format!("http://{addr}/webhooks/github"),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(pass.status, CheckStatus::Pass, "detail: {}", pass.detail);

    // Misconfigured proxy returning 200 on GET / and 200 on unsigned POST must FAIL
    let broken = Router::new()
        .route("/", get(|| async { StatusCode::OK }))
        .route("/webhooks/github", post(|| async { StatusCode::OK }));
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener2, broken).await;
    });

    let fail = check_swag_webhook_reachability(
        &format!("http://{addr2}/webhooks/github"),
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(fail.status, CheckStatus::Fail, "detail: {}", fail.detail);
}
