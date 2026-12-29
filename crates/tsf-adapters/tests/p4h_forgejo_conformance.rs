//! Phase 4 / P4H (`#135`) — Forgejo Adapter Pair & 3-Matrix Cross-Provider Conformance Suite.
//!
//! Exercises the EXACT SAME `tsf-policy` (`route_normalized_trigger`, `evaluate_protection_floor`,
//! `WorkItemState`, `WorkItemIdentity`) across all three required live/adapter configurations:
//! 1. `GitHub + GitHub` (GitHub Git host + GitHub Ticket tracker)
//! 2. `GitHub + Forgejo` (GitHub Git host + LIVE disposable Forgejo Ticket tracker with REAL
//!    Forgejo-delivered signed webhooks routed via `ForgejoTrackerProjectBinding`)
//! 3. `Forgejo + Forgejo` (LIVE disposable Forgejo Git host + LIVE disposable Forgejo Ticket tracker
//!    with REAL Forgejo-delivered signed webhooks across issue, comment slash command, duplicate
//!    delivery deduplication, PR open/sync, PR review approval, PR conditional merge, and blocker
//!    resolution!)
//!
//! Every disposable Forgejo container binds strictly to `127.0.0.1:<ephemeral_port>` with `--rm`
//! and is forcefully stopped and removed via a RAII `Drop` guard installed immediately after
//! `docker run` (even on test panic or startup failure).

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tsf_adapters::forgejo_client::{ForgejoClient, ForgejoError};
use tsf_adapters::forgejo_git_host::ForgejoGitHost;
use tsf_adapters::forgejo_ticket_tracker::ForgejoTicketTracker;
use tsf_adapters::forgejo_webhook::{
    ForgejoTrackerProjectBinding, ForgejoWebhookDecoded, ForgejoWebhookIngressOutcome,
    decode_and_route_forgejo_webhook, decode_and_route_forgejo_webhook_with_bindings,
    decode_forgejo_webhook, extract_forgejo_delivery_id, extract_forgejo_event_type,
    extract_forgejo_signature, process_forgejo_webhook_with_dedupe,
    verify_forgejo_webhook_signature,
};
use tsf_adapters::gh_operator::GhCliOperatorClient;
use tsf_adapters::gh_rulesets::GhCliRulesetClient;
use tsf_adapters::git_host::{
    BrakePublicationRequest, ConditionalMergeRequest, GitHost, GitHostError, PullRequestMutation,
};
use tsf_adapters::github::GitHubAppClient;
use tsf_adapters::github_git_host::GitHubGitHost;
use tsf_adapters::github_ticket_tracker::GitHubTicketTracker;
use tsf_adapters::github_webhook::decode_and_route_github_webhook;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_adapters::ticket_tracker::{
    AuthorizedTicketPlan, PlannedTicketItem, TicketTracker, TicketTrackerError, TicketUpdate,
    TicketUpdateKind,
};
use tsf_policy::config::{
    AutonomyMode, GitHostAdapterKind, GitHubAppConfig, MergeMethod, ProjectsConfig,
    TicketTrackerAdapterKind,
};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::identity::{
    GitHostId, RepositoryRef, TicketRef, TicketTrackerId, VerificationTarget, WorkItemIdentity,
};
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::protection::{
    NativeGuaranteeLevel, ProtectionCapability, ProtectionIntent, evaluate_protection_floor,
};
use tsf_policy::trigger::{
    AuthorityContext, BrakePublicationPolicy, CheckoutTarget, NormalizedTrigger,
    TriggerDeliveryMetadata, deterministic_brake_external_id,
};
use tsf_policy::webhook::{
    RoutedWebhookDetail, WebhookRouteDecision, route_normalized_trigger,
};
use tsf_policy::workitem::{
    BlockerCloseReason, BrakeOutcome, CheckOutcome, ImplementOutcome, SlashCommand, WorkItemEffect,
    WorkItemEvent, WorkItemKind, WorkItemPhase, WorkItemPolicyConfig, WorkItemState, WorkItemTask,
};

const FORGEJO_IMAGE: &str = "codeberg.org/forgejo/forgejo:11";
static CONTAINER_SEQ: AtomicU64 = AtomicU64::new(1);

// =============================================================================
// Disposable OrbStack Forgejo Harness with Immediate Panic-Safe RAII Drop Guard
// =============================================================================

struct DisposableForgejo {
    container_id: String,
    port: u16,
    base_url: String,
    version: String,
    operator_user: String,
    operator_token: String,
    factory_user: String,
    factory_token: String,
    http: reqwest::Client,
}

impl Drop for DisposableForgejo {
    fn drop(&mut self) {
        match Command::new("docker")
            .args(["rm", "-f", &self.container_id])
            .output()
        {
            Ok(out) if !out.status.success() => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if !stderr.contains("No such container") {
                    eprintln!(
                        "[P4H] WARNING: failed to remove disposable Forgejo container '{}': {}",
                        self.container_id,
                        stderr.trim()
                    );
                }
            }
            Err(err) => {
                eprintln!(
                    "[P4H] WARNING: failed to invoke docker rm -f for '{}': {err}",
                    self.container_id
                );
            }
            Ok(_) => {}
        }
    }
}

impl DisposableForgejo {
    async fn start() -> Self {
        // Construct HTTP client BEFORE spawning the container so any client-build failure
        // never leaks a started container.
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client");

        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);

        let seq = CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed);
        let container_name = format!("tsf-p4h-forgejo-{}-{seq}", std::process::id());
        let base_url = format!("http://127.0.0.1:{port}");

        let output = Command::new("docker")
            .args([
                "run",
                "-d",
                "--rm",
                "--name",
                &container_name,
                "-p",
                &format!("127.0.0.1:{port}:3000"),
                "-e",
                "FORGEJO__security__INSTALL_LOCK=true",
                "-e",
                "FORGEJO__database__DB_TYPE=sqlite3",
                "-e",
                &format!("FORGEJO__server__ROOT_URL={base_url}/"),
                "-e",
                "FORGEJO__server__HTTP_PORT=3000",
                "-e",
                "FORGEJO__service__DISABLE_REGISTRATION=true",
                "-e",
                "FORGEJO__webhook__ALLOWED_HOST_LIST=loopback,127.0.0.1,localhost",
                FORGEJO_IMAGE,
            ])
            .output()
            .expect("spawn disposable Forgejo container");

        assert!(
            output.status.success(),
            "docker run Forgejo failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let container_id = String::from_utf8_lossy(&output.stdout).trim().to_string();
        assert!(
            !container_id.is_empty(),
            "docker run -d must return the newly created container ID"
        );

        // Install the RAII Drop guard bound strictly to the exact newly created container ID
        // so a name collision can NEVER remove a pre-existing container.
        let mut harness = Self {
            container_id,
            port,
            base_url: base_url.clone(),
            version: String::new(),
            operator_user: "operator".to_string(),
            operator_token: String::new(),
            factory_user: "tsf-factory".to_string(),
            factory_token: String::new(),
            http,
        };

        // Wait for Forgejo HTTP API readiness.
        let version_url = format!("{base_url}/api/v1/version");
        let mut ready = false;
        for _ in 0..80 {
            if let Ok(resp) = harness.http.get(&version_url).send().await
                && resp.status().is_success()
                && let Ok(val) = resp.json::<Value>().await
                && let Some(ver) = val.get("version").and_then(Value::as_str)
            {
                harness.version = ver.to_string();
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(ready, "Forgejo container did not become ready at {version_url}");

        // Bootstrap distinct Operator (admin) and Factory (non-admin) users + API tokens.
        harness.exec_forgejo(&[
            "admin",
            "user",
            "create",
            "--username",
            &harness.operator_user,
            "--password",
            "OperatorPass123!",
            "--email",
            "operator@example.test",
            "--admin",
            "--must-change-password=false",
        ]);
        harness.operator_token = harness
            .exec_forgejo(&[
                "admin",
                "user",
                "generate-access-token",
                "--username",
                &harness.operator_user,
                "--token-name",
                "tsf-operator-token",
                "--scopes",
                "all",
                "--raw",
            ])
            .lines()
            .last()
            .expect("operator token line")
            .trim()
            .to_string();
        assert!(!harness.operator_token.is_empty());

        harness.exec_forgejo(&[
            "admin",
            "user",
            "create",
            "--username",
            &harness.factory_user,
            "--password",
            "FactoryPass123!",
            "--email",
            "factory@example.test",
            "--must-change-password=false",
        ]);
        harness.factory_token = harness
            .exec_forgejo(&[
                "admin",
                "user",
                "generate-access-token",
                "--username",
                &harness.factory_user,
                "--token-name",
                "tsf-factory-token",
                "--scopes",
                "write:repository,write:issue,write:user",
                "--raw",
            ])
            .lines()
            .last()
            .expect("factory token line")
            .trim()
            .to_string();
        assert!(!harness.factory_token.is_empty());
        assert_ne!(harness.operator_token, harness.factory_token);

        harness
    }

    fn exec_forgejo(&self, args: &[&str]) -> String {
        let mut cmd = Command::new("docker");
        cmd.args(["exec", "-u", "git", &self.container_id, "forgejo"]);
        cmd.args(args);
        let out = cmd.output().expect("docker exec forgejo");
        assert!(
            out.status.success(),
            "forgejo {:?} failed: stdout={} stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    }

    fn client(&self) -> Arc<ForgejoClient> {
        Arc::new(
            ForgejoClient::new(&self.base_url)
                .expect("forgejo client")
                .with_factory_token(&self.factory_token)
                .with_operator_token(&self.operator_token),
        )
    }

    fn factory_only_client(&self) -> Arc<ForgejoClient> {
        Arc::new(
            ForgejoClient::new(&self.base_url)
                .expect("forgejo client")
                .with_factory_token(&self.factory_token),
        )
    }

    async fn create_private_repo(&self, repo_name: &str) -> String {
        let resp = self
            .http
            .post(format!("{}/api/v1/user/repos", self.base_url))
            .header("Authorization", format!("token {}", self.operator_token))
            .json(&json!({
                "name": repo_name,
                "auto_init": true,
                "default_branch": "main",
                "private": true
            }))
            .send()
            .await
            .expect("create Forgejo repo");
        assert!(
            resp.status().is_success(),
            "create repo failed: {} {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );

        let collab = self
            .http
            .put(format!(
                "{}/api/v1/repos/{}/{repo_name}/collaborators/{}",
                self.base_url, self.operator_user, self.factory_user
            ))
            .header("Authorization", format!("token {}", self.operator_token))
            .json(&json!({ "permission": "write" }))
            .send()
            .await
            .expect("add collaborator");
        assert!(
            collab.status().is_success(),
            "add collaborator failed: {}",
            collab.status()
        );

        format!("{}/{repo_name}", self.operator_user)
    }

    async fn create_issue(&self, repo_name: &str, title: &str, body: &str) -> u64 {
        let resp = self
            .http
            .post(format!(
                "{}/api/v1/repos/{}/{repo_name}/issues",
                self.base_url, self.operator_user
            ))
            .header("Authorization", format!("token {}", self.operator_token))
            .json(&json!({ "title": title, "body": body }))
            .send()
            .await
            .expect("create issue");
        assert!(resp.status().is_success());
        let val: Value = resp.json().await.expect("issue json");
        val["number"].as_u64().expect("issue number")
    }

    async fn submit_pr_approval_review(&self, repo_name: &str, pr_num: u64, body: &str) {
        let resp = self
            .http
            .post(format!(
                "{}/api/v1/repos/{}/{repo_name}/pulls/{pr_num}/reviews",
                self.base_url, self.operator_user
            ))
            .header("Authorization", format!("token {}", self.operator_token))
            .json(&json!({
                "event": "APPROVED",
                "body": body
            }))
            .send()
            .await
            .expect("submit Forgejo PR approval review");
        assert!(
            resp.status().is_success(),
            "submit PR approval review failed: {} {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
    }

    async fn create_webhook(
        &self,
        repo_name: &str,
        target_url: &str,
        secret: &str,
        events: &[&str],
    ) {
        let resp = self
            .http
            .post(format!(
                "{}/api/v1/repos/{}/{repo_name}/hooks",
                self.base_url, self.operator_user
            ))
            .header("Authorization", format!("token {}", self.operator_token))
            .json(&json!({
                "type": "forgejo",
                "active": true,
                "events": events,
                "config": {
                    "url": target_url,
                    "content_type": "json",
                    "secret": secret
                }
            }))
            .send()
            .await
            .expect("create webhook");
        assert!(
            resp.status().is_success(),
            "create webhook failed: {} {}",
            resp.status(),
            resp.text().await.unwrap_or_default()
        );
    }

    /// Start a container-loopback (`127.0.0.1:18080`) HTTP webhook capture server inside the
    /// disposable Forgejo container so Forgejo's real webhook worker delivers signed HTTP requests
    /// with zero container-to-host egress required.
    fn start_loopback_webhook_capture(&self) {
        let script = r#"#!/bin/sh
f="/tmp/hook-$$-$(date +%s%N).http"
cl=0
while IFS= read -r line; do
  printf '%s\n' "$line" >> "$f"
  clean=$(printf '%s' "$line" | tr -d '\r')
  [ -z "$clean" ] && break
  case "$clean" in
    [Cc]ontent-[Ll]ength:*) cl=$(printf '%s' "${clean#*:}" | tr -d ' ') ;;
  esac
done
if [ "$cl" -gt 0 ]; then
  dd bs=1 count="$cl" 2>/dev/null >> "$f"
fi
mv "$f" "${f%.http}.done"
printf 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'
"#;
        let setup = Command::new("docker")
            .args([
                "exec",
                &self.container_id,
                "sh",
                "-c",
                &format!("cat <<'EOF' > /tmp/capture.sh\n{script}EOF\nchmod +x /tmp/capture.sh"),
            ])
            .output()
            .expect("install webhook capture script");
        assert!(
            setup.status.success(),
            "capture.sh setup failed: {}",
            String::from_utf8_lossy(&setup.stderr)
        );
        let start = Command::new("docker")
            .args([
                "exec",
                "-d",
                &self.container_id,
                "nc",
                "-lk",
                "-s",
                "127.0.0.1",
                "-p",
                "18080",
                "-e",
                "/tmp/capture.sh",
            ])
            .output()
            .expect("start nc webhook capture");
        assert!(
            start.status.success(),
            "nc capture failed: {}",
            String::from_utf8_lossy(&start.stderr)
        );
    }

    /// Read all completed raw HTTP webhook deliveries captured inside the Forgejo container.
    fn read_captured_webhooks(&self) -> Vec<(HeaderMap, Vec<u8>)> {
        let list = Command::new("docker")
            .args([
                "exec",
                &self.container_id,
                "sh",
                "-c",
                "ls -1 /tmp/hook-*.done 2>/dev/null || true",
            ])
            .output()
            .expect("list captured hooks");
        let files = String::from_utf8_lossy(&list.stdout);
        let mut out = Vec::new();
        for path in files.lines().map(str::trim).filter(|s| !s.is_empty()) {
            let raw = Command::new("docker")
                .args(["exec", &self.container_id, "cat", path])
                .output()
                .expect("read captured hook");
            if raw.status.success()
                && let Some(parsed) = parse_raw_http_request(&raw.stdout)
            {
                out.push(parsed);
            }
        }
        out
    }

    /// Poll captured live Forgejo webhooks until one verifies HMAC-SHA256 and matches `predicate`.
    async fn wait_for_signed_webhook<F, T>(
        &self,
        webhook_secret: &str,
        description: &str,
        mut predicate: F,
    ) -> T
    where
        F: FnMut(&HeaderMap, &[u8], &str, &str, &Value) -> Option<T>,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while tokio::time::Instant::now() < deadline {
            for (headers, raw_body) in self.read_captured_webhooks() {
                let sig = extract_forgejo_signature(&headers).expect("X-Forgejo-Signature header");
                let deliv_id =
                    extract_forgejo_delivery_id(&headers).expect("X-Forgejo-Delivery header");
                let event = extract_forgejo_event_type(&headers).expect("X-Forgejo-Event header");

                assert!(
                    verify_forgejo_webhook_signature(webhook_secret.as_bytes(), &raw_body, &sig),
                    "live Forgejo HMAC-SHA256 signature must verify"
                );
                assert!(
                    !verify_forgejo_webhook_signature(b"wrong-secret", &raw_body, &sig),
                    "wrong secret must fail verification"
                );
                let mut tampered = raw_body.clone();
                tampered.push(b' ');
                assert!(
                    !verify_forgejo_webhook_signature(webhook_secret.as_bytes(), &tampered, &sig),
                    "tampered payload must fail verification"
                );

                let payload: Value = serde_json::from_slice(&raw_body).expect("json payload");
                if let Some(matched) = predicate(&headers, &raw_body, &event, &deliv_id, &payload) {
                    return matched;
                }
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
        }
        panic!("timed out waiting for live signed Forgejo webhook: {description}");
    }

    fn authenticated_git_url(&self, repo_slug: &str, authority: AuthorityContext) -> String {
        let (user, tok) = match authority {
            AuthorityContext::Factory => (&self.factory_user, &self.factory_token),
            AuthorityContext::Operator => (&self.operator_user, &self.operator_token),
        };
        format!("http://{user}:{tok}@127.0.0.1:{}/{repo_slug}.git", self.port)
    }

    /// Push a real commit on `branch_name` branched from `main` using real `git`.
    fn push_real_branch_commit(
        &self,
        repo_slug: &str,
        branch_name: &str,
        file_name: &str,
        file_content: &str,
        commit_msg: &str,
    ) -> (String, String) {
        let tmp = TempDir::new().expect("tempdir");
        let workdir = tmp.path().join("work");
        let url = self.authenticated_git_url(repo_slug, AuthorityContext::Factory);

        run_git(tmp.path(), &["clone", &url, workdir.to_str().unwrap()]);
        run_git(&workdir, &["config", "user.name", "TSF Factory"]);
        run_git(&workdir, &["config", "user.email", "factory@example.test"]);
        let base_sha = run_git(&workdir, &["rev-parse", "HEAD"]).trim().to_string();

        run_git(&workdir, &["checkout", "-b", branch_name]);
        fs::write(workdir.join(file_name), file_content).expect("write file");
        run_git(&workdir, &["add", file_name]);
        run_git(&workdir, &["commit", "-m", commit_msg]);
        let head_sha = run_git(&workdir, &["rev-parse", "HEAD"]).trim().to_string();
        run_git(&workdir, &["push", "-u", "origin", branch_name]);

        (base_sha, head_sha)
    }
}

fn parse_raw_http_request(raw: &[u8]) -> Option<(HeaderMap, Vec<u8>)> {
    let (split_idx, sep_len) = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2)))?;
    let head_str = std::str::from_utf8(&raw[..split_idx]).ok()?;
    let body = raw[split_idx + sep_len..].to_vec();
    let mut headers = HeaderMap::new();
    for line in head_str.lines().skip(1) {
        let trimmed = line.trim_end_matches('\r');
        if let Some((k, v)) = trimmed.split_once(':')
            && let (Ok(name), Ok(val)) = (
                HeaderName::from_bytes(k.trim().as_bytes()),
                HeaderValue::from_str(v.trim()),
            )
        {
            headers.insert(name, val);
        }
    }
    Some((headers, body))
}

fn run_git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

// =============================================================================
// Mock GitHub REST + CLI Harness (for GitHub+GitHub and GitHub+Forgejo pairs)
// =============================================================================

fn generate_test_rsa_pem() -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let priv_path = dir.path().join("app.pem");
    let status = Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
        .status()
        .expect("openssl genrsa");
    assert!(status.success());
    fs::read(&priv_path).unwrap()
}

fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[derive(Default)]
struct MockGitHubState {
    check_runs: Vec<(u64, Value)>,
    check_run_posts: usize,
    created_prs: Vec<Value>,
    issues: Vec<Value>,
    sub_issue_links: Vec<(u64, u64)>,
    blocked_by_links: Vec<(u64, u64)>,
    comments: Vec<(u64, u64, String)>,
    next_comment_id: u64,
    next_issue_number: u64,
}

async fn spawn_mock_github(
    state: Arc<Mutex<MockGitHubState>>,
) -> (Arc<GitHubGitHost>, Arc<GitHubTicketTracker>, TempDir) {
    {
        let mut g = state.lock().unwrap();
        if g.next_issue_number == 0 {
            g.next_issue_number = 10;
        }
        if g.next_comment_id == 0 {
            g.next_comment_id = 500;
        }
    }

    let app = Router::new()
        .route(
            "/app/installations/{inst_id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_p4h_test_token",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}",
            get(|AxumPath((owner, repo)): AxumPath<(String, String)>| async move {
                (
                    StatusCode::OK,
                    Json(json!({
                        "default_branch": "main",
                        "private": true,
                        "html_url": format!("https://github.com/{owner}/{repo}"),
                        "clone_url": format!("https://github.com/{owner}/{repo}.git")
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/git/ref/heads/{branch}",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "ref": "refs/heads/main",
                        "object": { "type": "commit", "sha": "1111111111111111111111111111111111111111" }
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/commits/{sha}/check-runs",
            get(|State(st): State<Arc<Mutex<MockGitHubState>>>| async move {
                let g = st.lock().unwrap();
                let runs: Vec<Value> = g
                    .check_runs
                    .iter()
                    .map(|(id, body)| {
                        json!({
                            "id": id,
                            "name": body["name"],
                            "external_id": body["external_id"],
                            "head_sha": body["head_sha"],
                            "status": body["status"],
                            "conclusion": body["conclusion"]
                        })
                    })
                    .collect();
                (StatusCode::OK, Json(json!({ "check_runs": runs })))
            }),
        )
        .route(
            "/repos/{owner}/{repo}/check-runs",
            post(
                |State(st): State<Arc<Mutex<MockGitHubState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.check_run_posts += 1;
                    let id = 8000 + g.check_runs.len() as u64 + 1;
                    g.check_runs.push((id, body));
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": id,
                            "html_url": format!("https://github.com/mikeacjones/demo/runs/{id}")
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls",
            get(|State(st): State<Arc<Mutex<MockGitHubState>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.created_prs)))
            })
            .post(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((owner, repo)): AxumPath<(String, String)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let num = 100 + g.created_prs.len() as u64 + 1;
                    let pr = json!({
                        "number": num,
                        "title": body["title"],
                        "body": body["body"],
                        "draft": body["draft"].as_bool().unwrap_or(false),
                        "html_url": format!("https://github.com/{owner}/{repo}/pull/{num}"),
                        "head": { "ref": body["head"], "sha": "2222222222222222222222222222222222222222" },
                        "base": { "ref": body["base"], "sha": "1111111111111111111111111111111111111111" }
                    });
                    g.created_prs.push(pr.clone());
                    (StatusCode::CREATED, Json(pr))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}",
            get(
                |AxumPath((owner, repo, num)): AxumPath<(String, String, u64)>| async move {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "number": num,
                            "title": "Feature PR",
                            "body": "Body",
                            "state": "open",
                            "draft": false,
                            "merged": false,
                            "html_url": format!("https://github.com/{owner}/{repo}/pull/{num}"),
                            "merge_commit_sha": "3333333333333333333333333333333333333333",
                            "mergeable": true,
                            "head": { "ref": "tsf/issue-42", "sha": "2222222222222222222222222222222222222222" },
                            "base": { "ref": "main", "sha": "1111111111111111111111111111111111111111" }
                        })),
                    )
                },
            )
            .patch(
                |AxumPath((owner, repo, num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "number": num,
                            "title": body.get("title").and_then(Value::as_str).unwrap_or("Updated"),
                            "body": body.get("body").and_then(Value::as_str).unwrap_or(""),
                            "draft": false,
                            "html_url": format!("https://github.com/{owner}/{repo}/pull/{num}"),
                            "head": { "ref": "tsf/issue-42", "sha": "2222222222222222222222222222222222222222" },
                            "base": { "ref": "main", "sha": "1111111111111111111111111111111111111111" }
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls/{num}/merge",
            put(|Json(body): Json<Value>| async move {
                let sha = body.get("sha").and_then(Value::as_str).unwrap_or("");
                if sha == "2222222222222222222222222222222222222222" {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "sha": "4444444444444444444444444444444444444444",
                            "merged": true,
                            "message": "Pull Request successfully merged"
                        })),
                    )
                } else {
                    (
                        StatusCode::CONFLICT,
                        Json(json!({
                            "message": "Head branch was modified. Review and try the merge again."
                        })),
                    )
                }
            }),
        )
        .route(
            "/repos/{owner}/{repo}/issues",
            get(|State(st): State<Arc<Mutex<MockGitHubState>>>| async move {
                let g = st.lock().unwrap();
                (StatusCode::OK, Json(json!(g.issues)))
            })
            .post(
                |State(st): State<Arc<Mutex<MockGitHubState>>>, Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.next_issue_number += 1;
                    let num = g.next_issue_number;
                    let id = 10_000 + num;
                    let labels: Vec<Value> = body
                        .get("labels")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(|n| json!({ "name": n }))
                                .collect()
                        })
                        .unwrap_or_default();
                    let iss = json!({
                        "id": id,
                        "number": num,
                        "title": body["title"],
                        "body": body["body"],
                        "state": "open",
                        "labels": labels
                    });
                    g.issues.push(iss.clone());
                    (StatusCode::CREATED, Json(iss))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}",
            get(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                    let g = st.lock().unwrap();
                    if let Some(iss) = g
                        .issues
                        .iter()
                        .find(|i| i["number"].as_u64() == Some(num))
                    {
                        return (StatusCode::OK, Json(iss.clone()));
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": 10_000 + num,
                            "number": num,
                            "title": format!("Ticket #{num}"),
                            "body": "Body",
                            "state": "open",
                            "labels": [{ "name": "tsf:ready" }]
                        })),
                    )
                },
            )
            .patch(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if let Some(iss) = g
                        .issues
                        .iter_mut()
                        .find(|i| i["number"].as_u64() == Some(num))
                    {
                        if let Some(t) = body.get("title") {
                            iss["title"] = t.clone();
                        }
                        if let Some(b) = body.get("body") {
                            iss["body"] = b.clone();
                        }
                        if let Some(s) = body.get("state") {
                            iss["state"] = s.clone();
                        }
                        return (StatusCode::OK, Json(iss.clone()));
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": 10_000 + num,
                            "number": num,
                            "title": body.get("title").and_then(Value::as_str).unwrap_or("Updated"),
                            "body": body.get("body").and_then(Value::as_str).unwrap_or(""),
                            "state": body.get("state").and_then(Value::as_str).unwrap_or("open"),
                            "labels": []
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/sub_issues",
            get(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                    let g = st.lock().unwrap();
                    let sub_ids: Vec<u64> = g
                        .sub_issue_links
                        .iter()
                        .filter(|(p, _)| *p == num)
                        .map(|(_, id)| *id)
                        .collect();
                    let subs: Vec<Value> = g
                        .issues
                        .iter()
                        .filter(|i| {
                            i["id"]
                                .as_u64()
                                .is_some_and(|id| sub_ids.contains(&id))
                        })
                        .cloned()
                        .collect();
                    (StatusCode::OK, Json(json!(subs)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if let Some(sub_id) = body.get("sub_issue_id").and_then(Value::as_u64)
                        && !g.sub_issue_links.contains(&(num, sub_id))
                    {
                        g.sub_issue_links.push((num, sub_id));
                    }
                    (StatusCode::CREATED, Json(json!({ "ok": true })))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/dependencies/blocked_by",
            get(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                    let g = st.lock().unwrap();
                    let dep_ids: Vec<u64> = g
                        .blocked_by_links
                        .iter()
                        .filter(|(child, _)| *child == num)
                        .map(|(_, dep)| *dep)
                        .collect();
                    let blockers: Vec<Value> = g
                        .issues
                        .iter()
                        .filter(|i| {
                            i["id"]
                                .as_u64()
                                .is_some_and(|id| dep_ids.contains(&id))
                        })
                        .cloned()
                        .collect();
                    (StatusCode::OK, Json(json!(blockers)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    if let Some(issue_id) = body.get("issue_id").and_then(Value::as_u64)
                        && !g.blocked_by_links.contains(&(num, issue_id))
                    {
                        g.blocked_by_links.push((num, issue_id));
                    }
                    (StatusCode::CREATED, Json(json!({ "ok": true })))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/comments",
            get(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>| async move {
                    let g = st.lock().unwrap();
                    let out: Vec<Value> = g
                        .comments
                        .iter()
                        .filter(|(n, _, _)| *n == num)
                        .map(|(_, cid, body)| {
                            json!({
                                "id": cid,
                                "body": body,
                                "user": { "login": "tsf-factory[bot]", "type": "Bot" }
                            })
                        })
                        .collect();
                    (StatusCode::OK, Json(json!(out)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_o, _r, num)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    g.next_comment_id += 1;
                    let cid = g.next_comment_id;
                    let text = body["body"].as_str().unwrap_or("").to_string();
                    g.comments.push((num, cid, text));
                    (StatusCode::CREATED, Json(json!({ "id": cid })))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/comments/{cid}",
            patch(
                |State(st): State<Arc<Mutex<MockGitHubState>>>,
                 AxumPath((_o, _r, cid)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut g = st.lock().unwrap();
                    let text = body["body"].as_str().unwrap_or("").to_string();
                    for (_, id, b) in &mut g.comments {
                        if *id == cid {
                            *b = text.clone();
                        }
                    }
                    (StatusCode::OK, Json(json!({ "id": cid })))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels",
            post(|| async { (StatusCode::OK, Json(json!([]))) }),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{num}/labels/{label}",
            delete(|| async { (StatusCode::OK, Json(json!([]))) }),
        )
        .with_state(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("tsf-p4h-gh-key", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".to_string(),
        GitHubAppConfig {
            app_slug: "tsf-factory".into(),
            app_id: 99_123,
            installation_id: 77_456,
            private_key_keychain_account: "tsf-p4h-gh-key".into(),
            webhook_secret_keychain_account: "unused".into(),
        },
    );
    let app_client = Arc::new(
        GitHubAppClient::new(apps, secrets)
            .unwrap()
            .with_api_base_url(format!("http://{addr}")),
    );

    let bin_dir = TempDir::new().unwrap();
    let gh_script = write_executable_script(
        bin_dir.path(),
        "gh",
        r#"#!/bin/sh
if [ "$1" = "api" ]; then
    endpoint=""
    method="GET"
    while [ $# -gt 0 ]; do
        case "$1" in
            --method) shift; method="$1" ;;
            --input) shift ;;
            api) ;;
            -*) ;;
            *) endpoint="$1" ;;
        esac
        shift
    done
    case "$endpoint" in
        user) echo '{"login":"mikeacjones"}' ;;
        repos/*/rulesets)
            if [ "$method" = "POST" ]; then
                echo '{"id":42}'
            else
                echo '[{"id":10,"name":"tsf-default-branch"},{"id":11,"name":"tsf-immutable-tags"}]'
            fi
            ;;
        repos/*/rulesets/10)
            echo '{"id":10,"name":"tsf-default-branch","target":"branch","enforcement":"active","conditions":{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}},"bypass_actors":[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"pull_request"}],"rules":[{"type":"deletion"},{"type":"non_fast_forward"},{"type":"required_signatures"},{"type":"pull_request","parameters":{"required_approving_review_count":0,"required_review_thread_resolution":true}},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"tsf/check","integration_id":99123},{"context":"tsf/automated-review","integration_id":99123},{"context":"tsf/adversarial-verify","integration_id":99123}]}}]}'
            ;;
        repos/*/rulesets/11)
            echo '{"id":11,"name":"tsf-immutable-tags","target":"tag","enforcement":"active","conditions":{"ref_name":{"include":["~ALL"],"exclude":[]}},"bypass_actors":[],"rules":[{"type":"update"},{"type":"deletion"},{"type":"non_fast_forward"}]}'
            ;;
        repos/*/immutable-releases)
            echo '{"enabled":true}'
            ;;
        *) echo '{}' ;;
    esac
    exit 0
fi
echo '{}'
exit 0
"#,
    );
    let ruleset_client = GhCliRulesetClient::new(&gh_script);
    let op_client = Arc::new(GhCliOperatorClient::new(&gh_script, "mikeacjones"));
    let mut integration_ids = BTreeMap::new();
    integration_ids.insert("mikeacjones".to_string(), 99_123);

    let git_host = Arc::new(
        GitHubGitHost::new(Arc::clone(&app_client))
            .with_rulesets_client(ruleset_client)
            .with_operator_client(Arc::clone(&op_client))
            .with_app_integration_ids(integration_ids),
    );
    let ticket_tracker = Arc::new(
        GitHubTicketTracker::new(app_client)
            .with_operator_client(op_client)
            .with_default_repository(
                RepositoryRef::new(GitHostId::github(), "mikeacjones/demo", None).unwrap(),
            ),
    );

    (git_host, ticket_tracker, bin_dir)
}

// =============================================================================
// Shared Provider-Agnostic Conformance Core (ZERO Provider Branches!)
// =============================================================================

struct RoutedLifecycleInputs<'a> {
    expected_workflow_id: &'a str,
    autonomy_mode: AutonomyMode,
    operator_login: &'a str,
    initial_open_blockers: u32,
    remaining_open_blockers_after_close: u32,
    ticket_ready: &'a WebhookRouteDecision,
    dependency_resolved: &'a WebhookRouteDecision,
    slash_command: Option<&'a WebhookRouteDecision>,
    pr_sync: &'a WebhookRouteDecision,
    review_approved: Option<&'a WebhookRouteDecision>,
    pr_merged: &'a WebhookRouteDecision,
    pr_merged_flag: bool,
}

struct TicketTrackerConformanceOutcome {
    step_a: TicketRef,
    step_b: TicketRef,
    open_blockers_before: u32,
    remaining_open_blockers_after_close: u32,
}

/// Drive `tsf_policy::workitem::WorkItemState` end-to-end strictly from decoded & routed
/// [`WebhookRouteDecision`] outputs and live `TicketTracker` blocker counts (zero provider
/// branches, zero hardcoded blocker counts, zero synthetic state bypasses).
fn assert_deterministic_work_item_lifecycle_from_routed(inputs: &RoutedLifecycleInputs<'_>) {
    assert!(
        inputs.initial_open_blockers > 0,
        "live blocker count before close must be > 0"
    );
    assert_eq!(
        inputs.remaining_open_blockers_after_close, 0,
        "live blocker count after closing blocker must be 0"
    );

    // 1. Ticket ready (blocked on live `initial_open_blockers` count)
    let (issue_body_sha, has_ready) = match inputs.ticket_ready {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, inputs.expected_workflow_id);
            assert!(
                !d.is_companion_source(),
                "primary ticket dispatch must NOT be flagged as companion_source"
            );
            match &d.detail {
                RoutedWebhookDetail::Issue {
                    issue_body_sha256,
                    has_tsf_ready_label,
                    ..
                } => (
                    issue_body_sha256
                        .clone()
                        .unwrap_or_else(|| compute_issue_body_sha256("fallback")),
                    *has_tsf_ready_label,
                ),
                other => panic!("expected Issue detail, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch for ticket_ready, got {other:?}"),
    };
    assert!(has_ready, "routed ticket must carry tsf:ready");

    let mut sm = WorkItemState::new(
        WorkItemPolicyConfig {
            kind: WorkItemKind::Delivery,
            autonomy_mode: inputs.autonomy_mode,
            operator_login: inputs.operator_login.to_string(),
            ..WorkItemPolicyConfig::default()
        },
        issue_body_sha.clone(),
    );

    let eff = sm.apply(
        1_000,
        WorkItemEvent::TicketReady {
            issue_body_sha256: issue_body_sha,
            open_blockers: inputs.initial_open_blockers,
        },
    );
    assert_eq!(
        *sm.phase(),
        WorkItemPhase::BlockedOnDependencies {
            open_blockers: inputs.initial_open_blockers
        }
    );
    assert!(
        eff.iter()
            .any(|e| matches!(e, WorkItemEffect::UpdatePinnedComment { .. }))
    );

    // 2. Blocker resolved -> extracted strictly from routed `DependencyResolved` decision +
    //    live `remaining_open_blockers_after_close` queried from TicketTracker!
    let close_reason = match inputs.dependency_resolved {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, inputs.expected_workflow_id);
            assert_eq!(d.event_type, "dependency_resolved");
            match &d.detail {
                RoutedWebhookDetail::Issue { close_reason, .. } => {
                    close_reason.unwrap_or(BlockerCloseReason::Completed)
                }
                other => panic!("expected Issue detail for dependency_resolved, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch for dependency_resolved, got {other:?}"),
    };
    let eff = sm.apply(
        2_000,
        WorkItemEvent::BlockerClosed {
            reason: close_reason,
            remaining_open_blockers: inputs.remaining_open_blockers_after_close,
        },
    );
    assert!(eff.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Implement,
            ..
        }
    )));

    // 3. Optional operator slash command comment routed from live webhook!
    if let Some(cmd_dec) = inputs.slash_command {
        match cmd_dec {
            WebhookRouteDecision::Dispatch(d) => {
                assert_eq!(d.workflow_id, inputs.expected_workflow_id);
                assert!(!d.is_companion_source());
                match &d.detail {
                    RoutedWebhookDetail::IssueComment {
                        slash_command: Some(_),
                        comment_body: Some(body),
                        ..
                    } => {
                        let author = d.sender.clone().unwrap_or_default();
                        let _ = sm.apply(
                            2_500,
                            WorkItemEvent::SlashCommandComment {
                                author,
                                body: body.clone(),
                            },
                        );
                    }
                    other => panic!("expected IssueComment with slash command, got {other:?}"),
                }
            }
            other => panic!("expected Dispatch for slash_command, got {other:?}"),
        }
    }

    // 4. PR opened/synchronized -> extracted strictly from routed `PullRequest` decision!
    let (head_sha, base_sha, is_draft) = match inputs.pr_sync {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, inputs.expected_workflow_id);
            match &d.detail {
                RoutedWebhookDetail::PullRequest {
                    head_sha,
                    base_sha,
                    is_draft,
                    ..
                } => (
                    head_sha.clone().expect("head_sha"),
                    base_sha.clone().unwrap_or_else(|| "base".into()),
                    *is_draft,
                ),
                other => panic!("expected PullRequest detail for pr_sync, got {other:?}"),
            }
        }
        other => panic!("expected Dispatch for pr_sync, got {other:?}"),
    };

    let eff = sm.apply(
        3_000,
        WorkItemEvent::ImplementFinished(ImplementOutcome::CodeChange {
            head_sha: head_sha.clone(),
            base_sha: base_sha.clone(),
        }),
    );
    assert!(eff.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::Check,
            ..
        }
    )));

    let _ = sm.apply(
        3_500,
        WorkItemEvent::PrUpdated {
            head_sha: head_sha.clone(),
            base_sha,
            is_draft,
            by_human: false,
        },
    );

    // 5. Check passes -> AutomatedReview starts -> AutomatedReview passes
    let eff = sm.apply(4_000, WorkItemEvent::CheckFinished(CheckOutcome::Passed));
    assert!(eff.iter().any(|e| matches!(
        e,
        WorkItemEffect::StartRun {
            task: WorkItemTask::AutomatedReview,
            ..
        }
    )));

    let eff = sm.apply(
        5_000,
        WorkItemEvent::AutomatedReviewFinished(BrakeOutcome::Passed),
    );
    match inputs.autonomy_mode {
        AutonomyMode::HumanMerge => {
            assert!(matches!(
                sm.phase(),
                WorkItemPhase::AwaitingHumanReview { pr_head_sha, .. } if pr_head_sha == &head_sha
            ));
            let rev_dec = inputs
                .review_approved
                .expect("human_merge lifecycle MUST supply routed review_approved decision");
            let (approved, changes_requested) = match rev_dec {
                WebhookRouteDecision::Dispatch(d) => {
                    assert_eq!(d.workflow_id, inputs.expected_workflow_id);
                    assert_eq!(d.event_type, "pull_request_review");
                    match &d.detail {
                        RoutedWebhookDetail::PullRequestReview { state, .. } => {
                            let s = state.as_deref().unwrap_or("");
                            (s == "approved", s == "changes_requested")
                        }
                        other => panic!("expected PullRequestReview detail, got {other:?}"),
                    }
                }
                other => panic!("expected Dispatch for review_approved, got {other:?}"),
            };
            assert!(approved && !changes_requested);
            let rev_eff = sm.apply(
                6_000,
                WorkItemEvent::HumanReviewSubmitted {
                    changes_requested,
                    approved,
                },
            );
            assert!(
                rev_eff
                    .iter()
                    .any(|e| matches!(e, WorkItemEffect::UpdatePinnedComment { .. }))
            );
        }
        AutonomyMode::AutonomousSquash => {
            assert_eq!(
                *sm.phase(),
                WorkItemPhase::ReadyToAutonomousMerge {
                    pr_head_sha: head_sha.clone()
                }
            );
            assert!(eff.iter().any(|e| matches!(
                e,
                WorkItemEffect::TriggerAutonomousSquashMerge { head_sha: s } if s == &head_sha
            )));
        }
    }

    // 6. PR merged -> strict `event_type == "pull_request"`, `action == Some("closed")`, and
    //    `pr_merged_flag == true` (matching `tsf-activities/src/webhook.rs:1253-1260` verbatim!).
    assert!(inputs.pr_merged_flag, "merged PR flag must be true");
    match inputs.pr_merged {
        WebhookRouteDecision::Dispatch(d) => {
            assert_eq!(d.workflow_id, inputs.expected_workflow_id);
            assert_eq!(d.event_type, "pull_request");
            assert_eq!(
                d.action.as_deref(),
                Some("closed"),
                "merged PR must emit action=closed matching tsf-activities & WorkItemWorkflow"
            );
        }
        other => panic!("expected Dispatch for pr_merged, got {other:?}"),
    }
    let _ = sm.apply(7_000, WorkItemEvent::PrMerged);
    assert_eq!(*sm.phase(), WorkItemPhase::Completed);
}

/// Shared TicketTracker conformance test runnable against BOTH `GitHubTicketTracker` and LIVE
/// `ForgejoTicketTracker` through the `&dyn TicketTracker` trait object!
async fn run_ticket_tracker_conformance(
    tracker: &dyn TicketTracker,
    repo_ref: &RepositoryRef,
    parent_ticket: &TicketRef,
    expected_kind: TicketTrackerAdapterKind,
    expected_url_prefix: &str,
) -> TicketTrackerConformanceOutcome {
    assert_eq!(tracker.adapter_kind(), expected_kind);
    let url = tracker.ticket_web_url(&repo_ref.repository, &parent_ticket.ticket_id);
    assert!(
        url.starts_with(expected_url_prefix),
        "expected ticket web URL '{url}' to start with '{expected_url_prefix}'"
    );

    // 1. Reconcile a 2-ticket plan with a native dependency edge (step-b blocked_by step-a).
    let plan = AuthorizedTicketPlan {
        repository: repo_ref.clone(),
        parent: parent_ticket.clone(),
        items: vec![
            PlannedTicketItem {
                stable_key: "p4h-step-a".into(),
                title: "Step A: Schema migration".into(),
                body: "First sub-ticket in DAG.".into(),
                labels: vec!["tsf:ready".into()],
                blocked_by_keys: vec![],
            },
            PlannedTicketItem {
                stable_key: "p4h-step-b".into(),
                title: "Step B: Consumer update".into(),
                body: "Second sub-ticket blocked by Step A.".into(),
                labels: vec!["tsf:intake".into()],
                blocked_by_keys: vec!["p4h-step-a".into()],
            },
        ],
        authority: AuthorityContext::Factory,
    };

    let receipt_first = tracker
        .reconcile_plan(&plan)
        .await
        .expect("initial reconcile_plan");
    assert_eq!(receipt_first.created_tickets.len(), 2);
    assert_eq!(receipt_first.updated_tickets.len(), 0);
    assert_eq!(receipt_first.linked_dependencies, 1);
    for t in &receipt_first.created_tickets {
        assert_eq!(t.tracker, *tracker.tracker_id());
        assert!(
            t.web_url
                .as_deref()
                .is_some_and(|u| u.starts_with(expected_url_prefix)),
            "created ticket web_url must use provider base URL: {:?}",
            t.web_url
        );
    }

    // 2. Re-run exact same plan -> MUST be 100% idempotent (0 created, 2 updated).
    let receipt_second = tracker
        .reconcile_plan(&plan)
        .await
        .expect("idempotent reconcile_plan");
    assert_eq!(receipt_second.created_tickets.len(), 0);
    assert_eq!(receipt_second.updated_tickets.len(), 2);
    assert_eq!(
        receipt_second.updated_tickets[0].ticket_id,
        receipt_first.created_tickets[0].ticket_id
    );
    assert_eq!(
        receipt_second.updated_tickets[1].ticket_id,
        receipt_first.created_tickets[1].ticket_id
    );

    let step_a = receipt_first.created_tickets[0].clone();
    let step_b = receipt_first.created_tickets[1].clone();

    // 3. Reconcile dependencies -> native edge (step_b blocked_by step_a, blocker_open == true).
    let deps = tracker
        .reconcile_dependencies(parent_ticket)
        .await
        .expect("reconcile_dependencies");
    assert!(deps.native_dependencies_supported);
    assert_eq!(deps.sub_tickets.len(), 2);
    assert!(
        deps.edges.iter().any(|e| {
            e.ticket.ticket_id == step_b.ticket_id
                && e.blocked_by.ticket_id == step_a.ticket_id
                && e.blocker_open
        }),
        "expected open dependency edge step_b -> step_a, got {:?}",
        deps.edges
    );

    // 4. Read blocked ticket -> open_blocker_count == Some(1).
    let snap_b_before = tracker
        .read(&step_b)
        .await
        .expect("read step_b before close");
    assert_eq!(snap_b_before.open_blocker_count, Some(1));
    assert!(
        snap_b_before
            .ticket
            .web_url
            .as_deref()
            .is_some_and(|u| u.starts_with(expected_url_prefix))
    );

    // 5. Pinned status comment upsert idempotency + strict Operator authority rejection.
    let op_pinned_err = tracker
        .publish_update(&TicketUpdate {
            repository: repo_ref.clone(),
            ticket: step_b.clone(),
            kind: TicketUpdateKind::PinnedStatusComment {
                workitem_id: "wi-conformance".into(),
                body: "should fail".into(),
            },
            authority: AuthorityContext::Operator,
            include_workflows_write: false,
        })
        .await
        .unwrap_err();
    assert!(matches!(
        op_pinned_err,
        TicketTrackerError::UnauthorizedAuthority {
            expected: AuthorityContext::Factory,
            actual: AuthorityContext::Operator,
            ..
        }
    ));

    let pin1 = tracker
        .publish_update(&TicketUpdate {
            repository: repo_ref.clone(),
            ticket: step_b.clone(),
            kind: TicketUpdateKind::PinnedStatusComment {
                workitem_id: "wi-conformance".into(),
                body: "Status: waiting on blocker".into(),
            },
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .expect("create pinned comment");
    let pin2 = tracker
        .publish_update(&TicketUpdate {
            repository: repo_ref.clone(),
            ticket: step_b.clone(),
            kind: TicketUpdateKind::PinnedStatusComment {
                workitem_id: "wi-conformance".into(),
                body: "Status: blocker resolved!".into(),
            },
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .expect("update pinned comment");
    assert_eq!(
        pin1.external_check_id, pin2.external_check_id,
        "pinned status comment MUST update in place without duplicating"
    );

    // 6. Add/remove labels + close blocker -> step_b open_blocker_count drops to 0.
    tracker
        .publish_update(&TicketUpdate {
            repository: repo_ref.clone(),
            ticket: step_b.clone(),
            kind: TicketUpdateKind::AddLabels {
                labels: vec!["tsf:ready".into()],
            },
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .expect("add label");
    tracker
        .publish_update(&TicketUpdate {
            repository: repo_ref.clone(),
            ticket: step_b.clone(),
            kind: TicketUpdateKind::RemoveLabel {
                label: "tsf:intake".into(),
            },
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .expect("remove label");
    tracker
        .publish_update(&TicketUpdate {
            repository: repo_ref.clone(),
            ticket: step_a.clone(),
            kind: TicketUpdateKind::Close {
                reason: Some("completed".into()),
            },
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .expect("close blocker");

    let open_blockers_before = deps
        .edges
        .iter()
        .filter(|e| e.ticket.ticket_id == step_b.ticket_id && e.blocker_open)
        .count() as u32;
    assert_eq!(open_blockers_before, 1);

    let snap_b_after = tracker
        .read(&step_b)
        .await
        .expect("read step_b after close");
    let deps_after_parent = tracker
        .reconcile_dependencies(parent_ticket)
        .await
        .expect("reconcile_dependencies(parent) after close");
    let remaining_from_parent = deps_after_parent
        .edges
        .iter()
        .filter(|e| e.ticket.ticket_id == step_b.ticket_id && e.blocker_open)
        .count() as u32;
    let remaining_open_blockers_after_close = if expected_kind == TicketTrackerAdapterKind::Forgejo {
        let deps_after_step_b = tracker
            .reconcile_dependencies(&step_b)
            .await
            .expect("reconcile_dependencies(step_b) after close");
        let count = deps_after_step_b
            .edges
            .iter()
            .filter(|e| e.ticket.ticket_id == step_b.ticket_id && e.blocker_open)
            .count() as u32;
        assert_eq!(count, remaining_from_parent);
        count
    } else {
        remaining_from_parent
    };
    assert_eq!(snap_b_after.open_blocker_count, Some(remaining_open_blockers_after_close));
    assert_eq!(remaining_open_blockers_after_close, 0);
    assert!(
        snap_b_after
            .comments
            .iter()
            .any(|c| c.body.contains("Status: blocker resolved!"))
    );

    TicketTrackerConformanceOutcome {
        step_a,
        step_b,
        open_blockers_before,
        remaining_open_blockers_after_close,
    }
}

// =============================================================================
// MATRIX 1: GitHub (Git host) + GitHub (Ticket tracker)
// =============================================================================

#[tokio::test]
async fn matrix_1_github_git_host_plus_github_ticket_tracker_conformance() {
    let state = Arc::new(Mutex::new(MockGitHubState::default()));
    let (gh_host, gh_tracker, _bin_dir) = spawn_mock_github(Arc::clone(&state)).await;

    let repo_ref = RepositoryRef::new(GitHostId::github(), "mikeacjones/demo", None).unwrap();
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "gh-demo"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo"
role = "primary"
"#,
    )
    .unwrap();

    // 1. GitHost::inspect + web URLs
    let snap = gh_host.inspect(&repo_ref).await.expect("gh inspect");
    assert_eq!(snap.default_branch, "main");
    assert!(snap.is_private);
    assert_eq!(
        snap.repository.web_url.as_deref(),
        Some("https://github.com/mikeacjones/demo")
    );

    // 2. GitHost::open_or_update_pr + prepare_checkout + resolve_verification_target
    let pr_snap = gh_host
        .open_or_update_pr(
            &PullRequestMutation {
                repository: repo_ref.clone(),
                base_branch: "main".into(),
                head_branch: "tsf/issue-42".into(),
                title: "Implement #42".into(),
                body: "<!-- tsf-workitem: issue/42 -->".into(),
                draft: false,
                existing_pull_request_id: None,
            },
            AuthorityContext::Factory,
        )
        .await
        .expect("gh open_or_update_pr");

    let checkout = gh_host
        .prepare_checkout(&CheckoutTarget::PullRequestHead {
            pull_request: pr_snap.pull_request.clone(),
            expected_sha: Some(pr_snap.head_sha.clone()),
        })
        .await
        .expect("gh prepare_checkout");
    assert_eq!(
        checkout.fetch_refspecs,
        vec![format!(
            "+refs/pull/{}/head:refs/tsf/pr/{}/head",
            pr_snap.pull_request.pull_request_id, pr_snap.pull_request.pull_request_id
        )]
    );

    let resolved = gh_host
        .resolve_verification_target(&pr_snap.pull_request, VerificationTarget::PullRequestHead)
        .await
        .expect("gh resolve_verification_target");
    assert_eq!(resolved.resolved_sha, pr_snap.head_sha);

    // 3. Idempotent Brake publication
    let ext_id =
        deterministic_brake_external_id("gh-demo", "workitem/mikeacjones/demo/issue/42", "run-1");
    let brake_req = BrakePublicationRequest {
        external_id: ext_id,
        repository: repo_ref.clone(),
        head_sha: pr_snap.head_sha.clone(),
        context_name: "tsf/check".into(),
        conclusion: CheckRunConclusion::Success,
        summary_title: "All checks passed".into(),
        summary_markdown: "1 check group passed".into(),
        details_text: None,
        policy: BrakePublicationPolicy::PullRequest,
    };
    let r1 = gh_host.publish_brake(&brake_req).await.expect("brake 1");
    let r2 = gh_host.publish_brake(&brake_req).await.expect("brake 2");
    assert_eq!(r1.external_check_id, r2.external_check_id);
    assert_eq!(state.lock().unwrap().check_run_posts, 1);

    // 4. Protections: Factory rejected, Operator verified -> autonomous_squash eligible!
    let intent = ProtectionIntent::for_working_repository(AutonomyMode::AutonomousSquash);
    let fac_err = gh_host
        .reconcile_protections(&repo_ref, &intent, AuthorityContext::Factory)
        .await
        .unwrap_err();
    assert!(matches!(
        fac_err,
        GitHostError::UnauthorizedAuthority { .. }
    ));
    let report = gh_host
        .reconcile_protections(&repo_ref, &intent, AuthorityContext::Operator)
        .await
        .expect("gh reconcile_protections");
    assert!(report.integration_id_verified);
    let eval = evaluate_protection_floor(&intent, &report, AutonomyMode::AutonomousSquash, false);
    assert!(
        eval.eligible,
        "GitHub with verified integration_id should qualify for autonomous_squash: {eval:?}"
    );

    // 5. Conditional expected-SHA merge
    let bad_merge = gh_host
        .merge_pr(&ConditionalMergeRequest {
            pull_request: pr_snap.pull_request.clone(),
            expected_head_sha: "0000000000000000000000000000000000000000".into(),
            merge_method: MergeMethod::Squash,
            commit_title: Some("Squash #42".into()),
            commit_message: None,
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .expect("bad sha merge");
    assert!(!bad_merge.merged && bad_merge.head_sha_mismatch);

    let ok_merge = gh_host
        .merge_pr(&ConditionalMergeRequest {
            pull_request: pr_snap.pull_request.clone(),
            expected_head_sha: pr_snap.head_sha.clone(),
            merge_method: MergeMethod::Squash,
            commit_title: Some("Squash #42".into()),
            commit_message: None,
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .expect("ok sha merge");
    assert!(ok_merge.merged && ok_merge.merge_commit_sha.is_some());

    // 6. TicketTracker conformance via trait object (returns live Step A / Step B & blocker counts!)
    let parent = TicketRef {
        tracker: TicketTrackerId::github(),
        ticket_id: "42".into(),
        display_key: "#42".into(),
        web_url: Some("https://github.com/mikeacjones/demo/issues/42".into()),
    };
    let tracker_out = run_ticket_tracker_conformance(
        gh_tracker.as_ref(),
        &repo_ref,
        &parent,
        TicketTrackerAdapterKind::Github,
        "https://github.com/mikeacjones/demo/issues/",
    )
    .await;
    let step_b_num: u64 = tracker_out.step_b.ticket_id.parse().unwrap();

    // Round-9 P1-5: Verify `GitHubTicketTracker::list_open_tickets` enumerates open GitHub
    // tickets cleanly so production multi-provider scheduled Explore has zero GitHub regression!
    let open_gh_tickets = gh_tracker
        .list_open_tickets(&repo_ref)
        .await
        .expect("GitHubTicketTracker::list_open_tickets must succeed");
    assert!(
        open_gh_tickets
            .iter()
            .any(|t| t.ticket.display_key == format!("#{step_b_num}")),
        "expected Step B (#{step_b_num}) in GitHubTicketTracker::list_open_tickets, got {open_gh_tickets:?}"
    );

    // 7. Webhook decoding -> route_normalized_trigger (legacy workflow ID on blocked Step B!) -> WorkItemState
    let issue_payload = json!({
        "action": "labeled",
        "repository": {
            "name": "demo",
            "full_name": "mikeacjones/demo",
            "default_branch": "main",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" },
        "label": { "name": "tsf:ready" },
        "issue": {
            "number": step_b_num,
            "state": "open",
            "body": "Deliver Step B",
            "labels": [{ "name": "tsf:ready" }]
        }
    });
    let pr_sync_payload = json!({
        "action": "synchronize",
        "repository": {
            "name": "demo",
            "full_name": "mikeacjones/demo",
            "default_branch": "main",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "tsf-factory[bot]" },
        "pull_request": {
            "number": 101,
            "draft": false,
            "body": format!("<!-- tsf-workitem: issue/{step_b_num} -->"),
            "head": { "ref": format!("tsf/issue-{step_b_num}"), "sha": pr_snap.head_sha },
            "base": { "ref": "main", "sha": "1111111111111111111111111111111111111111" }
        }
    });
    let pr_merged_payload = json!({
        "action": "closed",
        "repository": {
            "name": "demo",
            "full_name": "mikeacjones/demo",
            "default_branch": "main",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "tsf-factory[bot]" },
        "pull_request": {
            "number": 101,
            "merged": true,
            "draft": false,
            "body": format!("<!-- tsf-workitem: issue/{step_b_num} -->"),
            "head": { "ref": format!("tsf/issue-{step_b_num}"), "sha": pr_snap.head_sha },
            "base": { "ref": "main", "sha": "1111111111111111111111111111111111111111" }
        }
    });

    let ticket_ready = decode_and_route_github_webhook(
        "issues",
        "gh-deliv-1",
        1_766_000_000_000,
        &issue_payload,
        &projects,
        "mikeacjones",
        None,
    )
    .unwrap();
    let dep_resolved = route_normalized_trigger(
        &NormalizedTrigger::DependencyResolved {
            repository: repo_ref.clone(),
            ticket: tracker_out.step_b.clone(),
            resolved_dependency: tracker_out.step_a,
            delivery: TriggerDeliveryMetadata {
                provider_delivery_id: "gh-dep-1".into(),
                received_at_ms: 1_766_000_000_500,
                actor: Some("mikeacjones".into()),
                replayed: false,
            },
        },
        &projects,
    );
    let pr_sync = decode_and_route_github_webhook(
        "pull_request",
        "gh-deliv-2",
        1_766_000_001_000,
        &pr_sync_payload,
        &projects,
        "mikeacjones",
        None,
    )
    .unwrap();
    let pr_merged = decode_and_route_github_webhook(
        "pull_request",
        "gh-deliv-3",
        1_766_000_002_000,
        &pr_merged_payload,
        &projects,
        "mikeacjones",
        None,
    )
    .unwrap();

    // Legacy workflow ID preserved for GitHub + GitHub!
    let expected_wf_id = format!("workitem/mikeacjones/demo/issue/{step_b_num}");
    assert_deterministic_work_item_lifecycle_from_routed(&RoutedLifecycleInputs {
        expected_workflow_id: &expected_wf_id,
        autonomy_mode: AutonomyMode::AutonomousSquash,
        operator_login: "mikeacjones",
        initial_open_blockers: tracker_out.open_blockers_before,
        remaining_open_blockers_after_close: tracker_out.remaining_open_blockers_after_close,
        ticket_ready: &ticket_ready,
        dependency_resolved: &dep_resolved,
        slash_command: None,
        pr_sync: &pr_sync,
        review_approved: None,
        pr_merged: &pr_merged,
        pr_merged_flag: pr_merged_payload["pull_request"]["merged"].as_bool().unwrap_or(false),
    });
}

// =============================================================================
// MATRIX 2: GitHub (Git host) + LIVE Forgejo (Ticket tracker)
// =============================================================================

#[tokio::test]
async fn matrix_2_github_git_host_plus_live_forgejo_ticket_tracker_conformance() {
    let forgejo = DisposableForgejo::start().await;
    let forgejo_repo_name = "tickets-only";
    let forgejo_repo_slug = forgejo.create_private_repo(forgejo_repo_name).await;

    // Start real Forgejo loopback webhook capture on the live Forgejo Ticket tracker repo!
    let webhook_secret = "tsf-p4h-hybrid-webhook-secret-456";
    forgejo.start_loopback_webhook_capture();
    forgejo
        .create_webhook(
            forgejo_repo_name,
            "http://127.0.0.1:18080/webhooks/forgejo",
            webhook_secret,
            &["issues", "issue_label", "issue_comment"],
        )
        .await;

    let parent_num = forgejo
        .create_issue(
            forgejo_repo_name,
            "Parent feature tracked in Forgejo",
            "Code lives on GitHub; tickets live in Forgejo.",
        )
        .await;

    let gh_state = Arc::new(Mutex::new(MockGitHubState::default()));
    let (gh_host, _unused_gh_tracker, _bin_dir) = spawn_mock_github(Arc::clone(&gh_state)).await;

    let forgejo_host_id = GitHostId::new("forgejo_local").unwrap();
    let forgejo_tracker_id = TicketTrackerId::new("forgejo_local").unwrap();
    let forgejo_repo_ref = RepositoryRef::new(
        forgejo_host_id.clone(),
        forgejo_repo_slug.clone(),
        Some(format!("{}/{forgejo_repo_slug}", forgejo.base_url)),
    )
    .unwrap();
    let forgejo_tracker = Arc::new(
        ForgejoTicketTracker::new(forgejo_tracker_id.clone(), forgejo.client())
            .with_default_repository(forgejo_repo_ref.clone()),
    );

    // 1. Run full TicketTracker conformance against LIVE Forgejo!
    let parent_ticket = TicketRef {
        tracker: forgejo_tracker_id.clone(),
        ticket_id: parent_num.to_string(),
        display_key: format!("#{parent_num}"),
        web_url: Some(
            forgejo_tracker.ticket_web_url(&forgejo_repo_slug, &parent_num.to_string()),
        ),
    };
    let tracker_out = run_ticket_tracker_conformance(
        forgejo_tracker.as_ref(),
        &forgejo_repo_ref,
        &parent_ticket,
        TicketTrackerAdapterKind::Forgejo,
        &format!("{}/{forgejo_repo_slug}/issues/", forgejo.base_url),
    )
    .await;
    let step_b_num: u64 = tracker_out.step_b.ticket_id.parse().unwrap();

    // 2. Prove parent-scoped plan markers on LIVE Forgejo: a second parent with identical
    //    `stable_key = "p4h-step-a"` creates a distinct child without overwriting parent 1's child!
    let second_parent_num = forgejo
        .create_issue(
            forgejo_repo_name,
            "Second parent in Forgejo",
            "Must never collide with parent 1's stable_key.",
        )
        .await;
    let second_parent_ticket = TicketRef {
        tracker: forgejo_tracker_id.clone(),
        ticket_id: second_parent_num.to_string(),
        display_key: format!("#{second_parent_num}"),
        web_url: Some(
            forgejo_tracker.ticket_web_url(&forgejo_repo_slug, &second_parent_num.to_string()),
        ),
    };
    let second_receipt = forgejo_tracker
        .reconcile_plan(&AuthorizedTicketPlan {
            repository: forgejo_repo_ref.clone(),
            parent: second_parent_ticket,
            items: vec![PlannedTicketItem {
                stable_key: "p4h-step-a".into(),
                title: "Parent 2 Step A".into(),
                body: "Independent child under parent 2.".into(),
                labels: vec![],
                blocked_by_keys: vec![],
            }],
            authority: AuthorityContext::Factory,
            include_workflows_write: false,
        })
        .await
        .expect("reconcile second parent plan");
    assert_eq!(second_receipt.created_tickets.len(), 1);
    assert_eq!(second_receipt.updated_tickets.len(), 0);
    assert_ne!(
        second_receipt.created_tickets[0].ticket_id,
        tracker_out.step_a.ticket_id
    );

    // 3. Hybrid Project: GitHub Git host (`mikeacjones/demo`) + Forgejo Ticket tracker (`forgejo_local`)!
    let projects = ProjectsConfig::from_toml_str(
        r#"
version = 1

[[projects]]
project_id = "hybrid-demo"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"

[[projects.repos]]
git_host = "github"
repository = "mikeacjones/demo"
role = "primary"
"#,
    )
    .unwrap();

    let tracker_bindings = vec![ForgejoTrackerProjectBinding {
        tracker_id: forgejo_tracker_id.clone(),
        tracker_repository: forgejo_repo_slug.clone(),
        project_id: "hybrid-demo".into(),
    }];

    // Capture REAL signed Forgejo webhook delivered for Step B labeled `tsf:ready`!
    let (raw_headers, raw_body) = forgejo
        .wait_for_signed_webhook(
            webhook_secret,
            "hybrid Forgejo 'issues' webhook for Step B with tsf:ready on operator/tickets-only",
            |headers, body, event, deliv_id, payload| {
                if event != "issues" {
                    return None;
                }
                assert_eq!(
                    payload["repository"]["full_name"].as_str(),
                    Some(forgejo_repo_slug.as_str())
                );
                let html_url = payload["issue"]["html_url"].as_str().unwrap_or("");
                assert!(
                    html_url.starts_with(&format!(
                        "{}/{forgejo_repo_slug}/issues/",
                        forgejo.base_url
                    )),
                    "Forgejo ticket URL must point to live Forgejo, got '{html_url}'"
                );
                let dec = decode_and_route_forgejo_webhook_with_bindings(
                    &forgejo_host_id,
                    &forgejo.base_url,
                    event,
                    deliv_id,
                    1_766_000_000_000,
                    payload,
                    &projects,
                    &tracker_bindings,
                    &forgejo.operator_user,
                    None,
                )
                .expect("route real hybrid Forgejo webhook");
                if let WebhookRouteDecision::Dispatch(ref d) = dec
                    && matches!(
                        d.detail,
                        RoutedWebhookDetail::Issue {
                            issue_number,
                            has_tsf_ready_label: true,
                            ..
                        } if issue_number == step_b_num
                    )
                {
                    return Some((headers.clone(), body.to_vec()));
                }
                None
            },
        )
        .await;

    // Exercise integrated HMAC -> RunsLedger dedupe -> route pipeline on the REAL live HTTP
    // delivery, proving exact replay short-circuits BEFORE routing (exactly 1 dispatch)!
    let ledger_dir = TempDir::new().unwrap();
    let ledger = RunsLedger::open(ledger_dir.path().join("runs-ledger.db")).unwrap();
    let mut dispatch_count = 0usize;
    let first_ingress = process_forgejo_webhook_with_dedupe(
        &ledger,
        webhook_secret.as_bytes(),
        &raw_headers,
        &raw_body,
        &forgejo_host_id,
        &forgejo.base_url,
        1_766_000_000_000,
        &projects,
        &tracker_bindings,
        &forgejo.operator_user,
        None,
    )
    .expect("first hybrid ingress");
    let ticket_ready_decision = match first_ingress {
        ForgejoWebhookIngressOutcome::Routed { decision, .. } => {
            if let WebhookRouteDecision::Dispatch(ref d) = decision {
                dispatch_count += 1;
                assert_eq!(d.owner, "mikeacjones");
                assert_eq!(d.repo, "demo");
                assert_eq!(d.source_owner, "mikeacjones");
                assert_eq!(d.source_repo_name, "demo");
                assert!(
                    !d.is_companion_source(),
                    "hybrid ticket dispatch MUST NOT be classified as companion_source"
                );
            }
            decision
        }
        other => panic!("expected Routed on first delivery, got {other:?}"),
    };
    let replay_ingress = process_forgejo_webhook_with_dedupe(
        &ledger,
        webhook_secret.as_bytes(),
        &raw_headers,
        &raw_body,
        &forgejo_host_id,
        &forgejo.base_url,
        1_766_000_000_100,
        &projects,
        &tracker_bindings,
        &forgejo.operator_user,
        None,
    )
    .expect("replay hybrid ingress");
    assert!(
        matches!(replay_ingress, ForgejoWebhookIngressOutcome::DuplicateDelivery { .. }),
        "replaying identical live Forgejo delivery MUST short-circuit as DuplicateDelivery"
    );
    assert_eq!(dispatch_count, 1);

    // Verify `ForgejoTicketTracker::read` resolves the live Forgejo ticket directly via
    // canonical numeric `ticket_id` + real Forgejo `web_url` (`http://.../operator/tickets-only/issues/<n>`)!
    let hybrid_step_b = TicketRef {
        tracker: forgejo_tracker_id.clone(),
        ticket_id: step_b_num.to_string(),
        display_key: format!("#{step_b_num}"),
        web_url: tracker_out.step_b.web_url.clone(),
    };
    assert!(
        hybrid_step_b
            .web_url
            .as_deref()
            .is_some_and(|u| u == format!("{}/{forgejo_repo_slug}/issues/{step_b_num}", forgejo.base_url))
    );
    let read_live = forgejo_tracker
        .read(&hybrid_step_b)
        .await
        .expect("read live Forgejo ticket via web_url");
    assert_eq!(read_live.open_blocker_count, Some(0));

    let gh_repo_ref = RepositoryRef::new(
        GitHostId::github(),
        "mikeacjones/demo",
        Some("https://github.com/mikeacjones/demo".into()),
    )
    .unwrap();
    let pr_snap = gh_host
        .open_or_update_pr(
            &PullRequestMutation {
                repository: gh_repo_ref.clone(),
                base_branch: "main".into(),
                head_branch: format!("tsf/issue-{step_b_num}"),
                title: format!("Implement Forgejo #{step_b_num}"),
                body: format!("<!-- tsf-workitem: issue/{step_b_num} -->"),
                draft: false,
                existing_pull_request_id: None,
            },
            AuthorityContext::Factory,
        )
        .await
        .expect("gh open_or_update_pr");

    // Route GitHub PR sync, PR approval review, and PR merged webhooks + DependencyResolved!
    let gh_pr_sync_payload = json!({
        "action": "synchronize",
        "repository": {
            "name": "demo",
            "full_name": "mikeacjones/demo",
            "default_branch": "main",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "tsf-factory[bot]" },
        "pull_request": {
            "number": 101,
            "draft": false,
            "body": format!("<!-- tsf-workitem: issue/{step_b_num} -->"),
            "head": { "ref": format!("tsf/issue-{step_b_num}"), "sha": pr_snap.head_sha },
            "base": { "ref": "main", "sha": "1111111111111111111111111111111111111111" }
        }
    });
    let gh_review_payload = json!({
        "action": "submitted",
        "repository": {
            "name": "demo",
            "full_name": "mikeacjones/demo",
            "default_branch": "main",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" },
        "review": {
            "id": 9001,
            "state": "approved",
            "body": "LGTM",
            "user": { "login": "mikeacjones" }
        },
        "pull_request": {
            "number": 101,
            "body": format!("<!-- tsf-workitem: issue/{step_b_num} -->"),
            "head": { "ref": format!("tsf/issue-{step_b_num}"), "sha": pr_snap.head_sha },
            "base": { "ref": "main", "sha": "1111111111111111111111111111111111111111" }
        }
    });
    let gh_pr_merged_payload = json!({
        "action": "closed",
        "repository": {
            "name": "demo",
            "full_name": "mikeacjones/demo",
            "default_branch": "main",
            "owner": { "login": "mikeacjones" }
        },
        "sender": { "login": "mikeacjones" },
        "pull_request": {
            "number": 101,
            "merged": true,
            "draft": false,
            "body": format!("<!-- tsf-workitem: issue/{step_b_num} -->"),
            "head": { "ref": format!("tsf/issue-{step_b_num}"), "sha": pr_snap.head_sha },
            "base": { "ref": "main", "sha": "1111111111111111111111111111111111111111" }
        }
    });

    let dep_resolved = route_normalized_trigger(
        &NormalizedTrigger::DependencyResolved {
            repository: gh_repo_ref,
            ticket: hybrid_step_b,
            resolved_dependency: tracker_out.step_a,
            delivery: TriggerDeliveryMetadata {
                provider_delivery_id: "hybrid-dep-1".into(),
                received_at_ms: 1_766_000_000_500,
                actor: Some(forgejo.operator_user.clone()),
                replayed: false,
            },
        },
        &projects,
    );
    let pr_sync = decode_and_route_github_webhook(
        "pull_request",
        "gh-hybrid-sync",
        1_766_000_001_000,
        &gh_pr_sync_payload,
        &projects,
        "mikeacjones",
        None,
    )
    .unwrap();
    let review_approved = decode_and_route_github_webhook(
        "pull_request_review",
        "gh-hybrid-review",
        1_766_000_002_000,
        &gh_review_payload,
        &projects,
        "mikeacjones",
        None,
    )
    .unwrap();
    let pr_merged = decode_and_route_github_webhook(
        "pull_request",
        "gh-hybrid-merge",
        1_766_000_003_000,
        &gh_pr_merged_payload,
        &projects,
        "mikeacjones",
        None,
    )
    .unwrap();

    let expected_wf_id =
        format!("workitem/v2/ticket/github/forgejo_local/mikeacjones%2Fdemo/{step_b_num}");
    let parsed_identity = WorkItemIdentity::from_workflow_id(&expected_wf_id).unwrap();
    assert_eq!(parsed_identity.to_workflow_id().unwrap(), expected_wf_id);

    // Assert EXACT SINGLE WORKFLOW ID EQUALITY across Forgejo ticket webhook AND GitHub PR/review webhooks!
    let (
        WebhookRouteDecision::Dispatch(ticket_d),
        WebhookRouteDecision::Dispatch(pr_d),
        WebhookRouteDecision::Dispatch(review_d),
    ) = (&ticket_ready_decision, &pr_sync, &review_approved)
    else {
        panic!("expected Dispatch decisions for hybrid ticket, PR, and review");
    };
    assert_eq!(pr_d.workflow_id, ticket_d.workflow_id);
    assert_eq!(review_d.workflow_id, ticket_d.workflow_id);
    assert!(!ticket_d.is_companion_source());
    assert!(matches!(
        ticket_d.detail,
        RoutedWebhookDetail::Issue { issue_number, .. } if issue_number == step_b_num
    ));

    assert_deterministic_work_item_lifecycle_from_routed(&RoutedLifecycleInputs {
        expected_workflow_id: &expected_wf_id,
        autonomy_mode: AutonomyMode::HumanMerge,
        operator_login: "mikeacjones",
        initial_open_blockers: tracker_out.open_blockers_before,
        remaining_open_blockers_after_close: tracker_out.remaining_open_blockers_after_close,
        ticket_ready: &ticket_ready_decision,
        dependency_resolved: &dep_resolved,
        slash_command: None,
        pr_sync: &pr_sync,
        review_approved: Some(&review_approved),
        pr_merged: &pr_merged,
        pr_merged_flag: gh_pr_merged_payload["pull_request"]["merged"]
            .as_bool()
            .unwrap_or(false),
    });
}

// =============================================================================
// MATRIX 3: LIVE Forgejo (Git host) + LIVE Forgejo (Ticket tracker)
// =============================================================================

#[tokio::test]
async fn matrix_3_live_forgejo_git_host_plus_live_forgejo_ticket_tracker_conformance() {
    let forgejo = DisposableForgejo::start().await;
    eprintln!(
        "[P4H] Live disposable Forgejo started: version={} base_url={}",
        forgejo.version, forgejo.base_url
    );
    assert!(
        !forgejo.version.is_empty(),
        "live Forgejo version must be populated"
    );

    let repo_name = "factory-conformance";
    let repo_slug = forgejo.create_private_repo(repo_name).await;
    let host_id = GitHostId::new("forgejo_local").unwrap();
    let tracker_id = TicketTrackerId::new("forgejo_local").unwrap();
    let repo_ref = RepositoryRef::new(
        host_id.clone(),
        repo_slug.clone(),
        Some(format!("{}/{repo_slug}", forgejo.base_url)),
    )
    .unwrap();

    let client = forgejo.client();
    let git_host = Arc::new(ForgejoGitHost::new(host_id.clone(), Arc::clone(&client)));
    let ticket_tracker = Arc::new(
        ForgejoTicketTracker::new(tracker_id.clone(), Arc::clone(&client))
            .with_default_repository(repo_ref.clone()),
    );

    assert_eq!(git_host.adapter_kind(), GitHostAdapterKind::Forgejo);
    assert_eq!(
        ticket_tracker.adapter_kind(),
        TicketTrackerAdapterKind::Forgejo
    );

    let projects = ProjectsConfig::from_toml_str(&format!(
        r#"
version = 1

[[projects]]
project_id = "forgejo-live"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"

[[projects.repos]]
git_host = "forgejo_local"
repository = "{repo_slug}"
role = "primary"
"#
    ))
    .unwrap();

    // 1. Live Forgejo webhook capture subscribing to the FULL lifecycle event set!
    let webhook_secret = "tsf-p4h-live-webhook-secret-987654";
    forgejo.start_loopback_webhook_capture();
    forgejo
        .create_webhook(
            repo_name,
            "http://127.0.0.1:18080/webhooks/forgejo",
            webhook_secret,
            &[
                "issues",
                "issue_label",
                "issue_comment",
                "pull_request",
                "pull_request_approved",
                "pull_request_rejected",
                "pull_request_comment",
                "push",
            ],
        )
        .await;

    // 2. Live GitHost::inspect (zero hardcoded github.com URLs!)
    let snap = git_host.inspect(&repo_ref).await.expect("forgejo inspect");
    assert_eq!(snap.default_branch, "main");
    assert!(snap.default_branch_head_sha.is_some());
    assert!(snap.is_private);
    assert_eq!(
        snap.repository.web_url.as_deref(),
        Some(format!("{}/{repo_slug}", forgejo.base_url).as_str())
    );
    assert!(
        !snap
            .repository
            .web_url
            .as_deref()
            .unwrap()
            .contains("github.com")
    );

    // 3. Create parent ticket & run TicketTracker conformance on LIVE Forgejo (creating Step A
    //    and Step B with native Forgejo `/dependencies`, observing live blocker count 1 -> 0!)
    let parent_num = forgejo
        .create_issue(
            repo_name,
            "Parent Work item in Forgejo",
            "End-to-end Forgejo Git host + Ticket tracker conformance test.",
        )
        .await;
    let parent_ticket = TicketRef {
        tracker: tracker_id.clone(),
        ticket_id: parent_num.to_string(),
        display_key: format!("#{parent_num}"),
        web_url: Some(ticket_tracker.ticket_web_url(&repo_slug, &parent_num.to_string())),
    };

    let tracker_out = run_ticket_tracker_conformance(
        ticket_tracker.as_ref(),
        &repo_ref,
        &parent_ticket,
        TicketTrackerAdapterKind::Forgejo,
        &format!("{}/{repo_slug}/issues/", forgejo.base_url),
    )
    .await;
    let step_a_num: u64 = tracker_out.step_a.ticket_id.parse().unwrap();
    let step_b_num: u64 = tracker_out.step_b.ticket_id.parse().unwrap();

    // Capture REAL Forgejo webhook for Step B labeled `tsf:ready` and run through integrated
    // HMAC -> RunsLedger dedupe -> routing pipeline (replaying to verify exactly 1 dispatch!).
    let (ready_headers, ready_body) = forgejo
        .wait_for_signed_webhook(
            webhook_secret,
            "live Forgejo 'issues' webhook for Step B with tsf:ready",
            |headers, body, event, deliv_id, payload| {
                if event != "issues" {
                    return None;
                }
                let dec = decode_and_route_forgejo_webhook(
                    &host_id,
                    &forgejo.base_url,
                    event,
                    deliv_id,
                    1_766_000_000_000,
                    payload,
                    &projects,
                    &forgejo.operator_user,
                    None,
                )
                .expect("route live Forgejo issue webhook");
                if let WebhookRouteDecision::Dispatch(ref d) = dec
                    && matches!(
                        d.detail,
                        RoutedWebhookDetail::Issue {
                            issue_number,
                            has_tsf_ready_label: true,
                            ..
                        } if issue_number == step_b_num
                    )
                {
                    return Some((headers.clone(), body.to_vec()));
                }
                None
            },
        )
        .await;

    let ledger_dir = TempDir::new().unwrap();
    let ledger = RunsLedger::open(ledger_dir.path().join("runs-ledger.db")).unwrap();
    let mut dispatches = 0usize;
    let first_live = process_forgejo_webhook_with_dedupe(
        &ledger,
        webhook_secret.as_bytes(),
        &ready_headers,
        &ready_body,
        &host_id,
        &forgejo.base_url,
        1_766_000_000_000,
        &projects,
        &[],
        &forgejo.operator_user,
        None,
    )
    .expect("first live ingress");
    let ticket_ready_decision = match first_live {
        ForgejoWebhookIngressOutcome::Routed { decision, .. } => {
            if matches!(decision, WebhookRouteDecision::Dispatch(_)) {
                dispatches += 1;
            }
            decision
        }
        other => panic!("expected Routed on first live Forgejo delivery, got {other:?}"),
    };
    let replay_live = process_forgejo_webhook_with_dedupe(
        &ledger,
        webhook_secret.as_bytes(),
        &ready_headers,
        &ready_body,
        &host_id,
        &forgejo.base_url,
        1_766_000_000_100,
        &projects,
        &[],
        &forgejo.operator_user,
        None,
    )
    .expect("replay live ingress");
    assert!(
        matches!(replay_live, ForgejoWebhookIngressOutcome::DuplicateDelivery { .. }),
        "replaying exact live Forgejo HTTP delivery must short-circuit before routing"
    );
    assert_eq!(dispatches, 1);

    // Verify REAL Forgejo `issues` closed webhook arrived for blocker `step_a` and route
    // `NormalizedTrigger::DependencyResolved` targeting **Step B**!
    let blocker_closed_deliv = forgejo
        .wait_for_signed_webhook(
            webhook_secret,
            "live Forgejo 'issues' closed webhook for blocker step_a",
            |_headers, _body, event, deliv_id, payload| {
                if event != "issues" {
                    return None;
                }
                let dec = decode_and_route_forgejo_webhook(
                    &host_id,
                    &forgejo.base_url,
                    event,
                    deliv_id,
                    1_766_000_000_200,
                    payload,
                    &projects,
                    &forgejo.operator_user,
                    None,
                )
                .expect("route blocker closed webhook");
                if let WebhookRouteDecision::Dispatch(ref d) = dec
                    && d.action.as_deref() == Some("closed")
                    && matches!(
                        d.detail,
                        RoutedWebhookDetail::Issue { issue_number, .. } if issue_number == step_a_num
                    )
                {
                    return Some(deliv_id.to_string());
                }
                None
            },
        )
        .await;
    let dep_resolved_decision = route_normalized_trigger(
        &NormalizedTrigger::DependencyResolved {
            repository: repo_ref.clone(),
            ticket: tracker_out.step_b.clone(),
            resolved_dependency: tracker_out.step_a,
            delivery: TriggerDeliveryMetadata {
                provider_delivery_id: blocker_closed_deliv,
                received_at_ms: 1_766_000_000_300,
                actor: Some(forgejo.factory_user.clone()),
                replayed: false,
            },
        },
        &projects,
    );

    // Post an operator slash command `/tsf retry` comment on Step B & capture real webhook!
    ticket_tracker
        .publish_update(&TicketUpdate {
            repository: repo_ref.clone(),
            ticket: tracker_out.step_b.clone(),
            kind: TicketUpdateKind::Comment {
                body: "/tsf retry".into(),
            },
            authority: AuthorityContext::Operator,
            include_workflows_write: false,
        })
        .await
        .expect("post operator /tsf retry comment on Step B");

    let slash_command_decision = forgejo
        .wait_for_signed_webhook(
            webhook_secret,
            "live Forgejo 'issue_comment' webhook with operator /tsf retry on Step B",
            |_headers, _body, event, deliv_id, payload| {
                if event != "issue_comment" {
                    return None;
                }
                let dec = decode_and_route_forgejo_webhook(
                    &host_id,
                    &forgejo.base_url,
                    event,
                    deliv_id,
                    1_766_000_000_500,
                    payload,
                    &projects,
                    &forgejo.operator_user,
                    None,
                )
                .expect("route live Forgejo issue_comment webhook");
                if let WebhookRouteDecision::Dispatch(ref d) = dec
                    && matches!(
                        d.detail,
                        RoutedWebhookDetail::IssueComment {
                            issue_number,
                            slash_command: Some(SlashCommand::Retry),
                            ..
                        } if issue_number == step_b_num
                    )
                {
                    return Some(dec);
                }
                None
            },
        )
        .await;

    // 4. Real git push + ForgejoGitHost::open_or_update_pr for Step B (draft -> ready idempotent update!)
    let branch_name = format!("tsf/issue-{step_b_num}");
    let (base_sha, head_sha) = forgejo.push_real_branch_commit(
        &repo_slug,
        &branch_name,
        "feature.txt",
        "hello from live Forgejo conformance\n",
        "feat: implement conformance change",
    );

    let draft_pr = git_host
        .open_or_update_pr(
            &PullRequestMutation {
                repository: repo_ref.clone(),
                base_branch: "main".into(),
                head_branch: branch_name.clone(),
                title: format!("Implement #{step_b_num}"),
                body: format!("<!-- tsf-workitem: issue/{step_b_num} -->\n\nInitial draft"),
                draft: true,
                existing_pull_request_id: None,
            },
            AuthorityContext::Factory,
        )
        .await
        .expect("open draft PR");
    assert!(draft_pr.is_draft, "draft PR should be marked draft (WIP:)");
    assert_eq!(draft_pr.head_sha, head_sha);
    assert!(
        draft_pr
            .pull_request
            .web_url
            .as_deref()
            .is_some_and(|u| u.starts_with(&format!("{}/{repo_slug}/pulls/", forgejo.base_url)))
    );

    // Promote same PR to ready-for-review idempotently
    let ready_pr = git_host
        .open_or_update_pr(
            &PullRequestMutation {
                repository: repo_ref.clone(),
                base_branch: "main".into(),
                head_branch: branch_name.clone(),
                title: format!("Implement #{step_b_num}"),
                body: format!("<!-- tsf-workitem: issue/{step_b_num} -->\n\nReady for review"),
                draft: false,
                existing_pull_request_id: None,
            },
            AuthorityContext::Factory,
        )
        .await
        .expect("update PR to ready");
    assert_eq!(
        ready_pr.pull_request.pull_request_id,
        draft_pr.pull_request.pull_request_id
    );
    assert!(!ready_pr.is_draft);
    let pr_num: u64 = ready_pr.pull_request.pull_request_id.parse().unwrap();

    // Capture REAL Forgejo-delivered `pull_request` webhook for the opened/edited PR!
    let pr_sync_decision = forgejo
        .wait_for_signed_webhook(
            webhook_secret,
            "live Forgejo 'pull_request' webhook for opened PR",
            |_headers, _body, event, deliv_id, payload| {
                if event != "pull_request" {
                    return None;
                }
                let act = payload["action"].as_str().unwrap_or("");
                if act == "closed" {
                    return None;
                }
                let dec = decode_and_route_forgejo_webhook(
                    &host_id,
                    &forgejo.base_url,
                    event,
                    deliv_id,
                    1_766_000_001_000,
                    payload,
                    &projects,
                    &forgejo.operator_user,
                    None,
                )
                .expect("route live Forgejo pull_request webhook");
                if let WebhookRouteDecision::Dispatch(ref d) = dec
                    && matches!(
                        d.detail,
                        RoutedWebhookDetail::PullRequest {
                            pr_number,
                            linked_issue: Some(linked),
                            ..
                        } if pr_number == pr_num && linked == step_b_num
                    )
                {
                    return Some(dec);
                }
                None
            },
        )
        .await;

    // 5. Real `prepare_checkout` + real `git fetch` using returned Forgejo `refs/pull/<n>/head`!
    let checkout = git_host
        .prepare_checkout(&CheckoutTarget::PullRequestHead {
            pull_request: ready_pr.pull_request.clone(),
            expected_sha: Some(head_sha.clone()),
        })
        .await
        .expect("forgejo prepare_checkout");
    assert_eq!(
        checkout.fetch_refspecs,
        vec![format!(
            "+refs/pull/{pr_num}/head:refs/tsf/pr/{pr_num}/head"
        )]
    );

    let fetch_dir = TempDir::new().unwrap();
    run_git(fetch_dir.path(), &["init", "--bare"]);
    let auth_remote = forgejo.authenticated_git_url(&repo_slug, AuthorityContext::Factory);
    let mut fetch_args = vec!["fetch", auth_remote.as_str()];
    for spec in &checkout.fetch_refspecs {
        fetch_args.push(spec.as_str());
    }
    run_git(fetch_dir.path(), &fetch_args);
    let fetched_sha = run_git(
        fetch_dir.path(),
        &["rev-parse", &format!("refs/tsf/pr/{pr_num}/head")],
    )
    .trim()
    .to_string();
    assert_eq!(
        fetched_sha, head_sha,
        "real git fetch via Forgejo prepare_checkout refspec must match pushed HEAD SHA"
    );

    // 6. Real `resolve_verification_target`
    let resolved = git_host
        .resolve_verification_target(&ready_pr.pull_request, VerificationTarget::PullRequestHead)
        .await
        .expect("resolve_verification_target");
    assert_eq!(resolved.resolved_sha, head_sha);
    assert_eq!(resolved.base_sha, base_sha);

    // 7. Real `publish_brake` + idempotent reconciliation (2 calls -> 1 commit status in Forgejo!)
    let ext_id = deterministic_brake_external_id(
        "forgejo-live",
        &format!(
            "workitem/v2/ticket/forgejo_local/forgejo_local/operator%2F{repo_name}/{parent_num}"
        ),
        "run-live-1",
    );
    let brake_req = BrakePublicationRequest {
        external_id: ext_id,
        repository: repo_ref.clone(),
        head_sha: head_sha.clone(),
        context_name: "tsf/check".into(),
        conclusion: CheckRunConclusion::Success,
        summary_title: "All checks passed".into(),
        summary_markdown: "Verified on local Runner".into(),
        details_text: None,
        policy: BrakePublicationPolicy::PullRequest,
    };
    let pub1 = git_host
        .publish_brake(&brake_req)
        .await
        .expect("publish brake 1");
    let pub2 = git_host
        .publish_brake(&brake_req)
        .await
        .expect("publish brake 2");
    assert!(pub1.external_check_id.is_some());
    assert_eq!(
        pub1.external_check_id, pub2.external_check_id,
        "idempotent Forgejo publish_brake must reconcile existing commit status by external_id"
    );
    let live_statuses = client
        .list_commit_statuses(
            &forgejo.operator_user,
            repo_name,
            &head_sha,
            AuthorityContext::Factory,
        )
        .await
        .expect("list live commit statuses");
    assert_eq!(
        live_statuses.len(),
        1,
        "idempotent retry must NOT duplicate commit statuses on live Forgejo"
    );
    assert_eq!(live_statuses[0].status, "success");
    assert_eq!(live_statuses[0].context, "tsf/check");

    // 8. Real `reconcile_protections` + Protection Floor Invariant!
    let intent_auto = ProtectionIntent::for_working_repository(AutonomyMode::AutonomousSquash);
    let fac_prot_err = git_host
        .reconcile_protections(&repo_ref, &intent_auto, AuthorityContext::Factory)
        .await
        .unwrap_err();
    assert!(matches!(
        fac_prot_err,
        GitHostError::UnauthorizedAuthority {
            expected: AuthorityContext::Operator,
            actual: AuthorityContext::Factory,
            ..
        }
    ));

    let fac_only_host = ForgejoGitHost::new(host_id.clone(), forgejo.factory_only_client());
    let missing_tok_err = fac_only_host
        .reconcile_protections(&repo_ref, &intent_auto, AuthorityContext::Operator)
        .await
        .unwrap_err();
    assert!(
        missing_tok_err.to_string().contains("missing Forgejo token"),
        "factory-only client must fail closed without falling back: {missing_tok_err}"
    );
    assert!(matches!(
        forgejo
            .factory_only_client()
            .token_for(AuthorityContext::Operator, "reconcile_protections"),
        Err(ForgejoError::MissingAuthorityToken {
            authority: AuthorityContext::Operator,
            ..
        })
    ));

    let intent_human = ProtectionIntent {
        required_approving_review_count: 1,
        require_signed_commits: false,
        ..ProtectionIntent::for_working_repository(AutonomyMode::HumanMerge)
    };
    let report = git_host
        .reconcile_protections(&repo_ref, &intent_human, AuthorityContext::Operator)
        .await
        .expect("forgejo reconcile_protections");
    assert_eq!(
        report.default_branch_protection,
        NativeGuaranteeLevel::VerifiedNative
    );
    assert_eq!(
        report.conditional_expected_sha_merge,
        NativeGuaranteeLevel::VerifiedNative
    );
    assert_eq!(
        report.required_checks,
        NativeGuaranteeLevel::SoftwareFallbackOnly
    );
    assert!(!report.integration_id_verified);
    assert_eq!(
        report.immutable_tags,
        NativeGuaranteeLevel::SoftwareFallbackOnly
    );
    assert_eq!(
        report.immutable_releases,
        NativeGuaranteeLevel::SoftwareFallbackOnly
    );

    let live_bps = client
        .list_branch_protections(&forgejo.operator_user, repo_name, AuthorityContext::Operator)
        .await
        .expect("list branch protections");
    assert!(
        live_bps
            .iter()
            .any(|bp| bp.branch_name == "main" && !bp.enable_push && bp.required_approvals == 1)
    );

    // P1-4 invariant: Reconciling an `autonomous_squash` intent (`required_approving_review_count = 0`)
    // against a protected Forgejo branch MUST fail `evaluate_protection_floor` AND MUST NEVER
    // weaken the existing human `required_approvals = 1` branch protection on Forgejo!
    let auto_report = git_host
        .reconcile_protections(&repo_ref, &intent_auto, AuthorityContext::Operator)
        .await
        .expect("forgejo reconcile_protections under autonomous intent");
    let eval_auto_unacked = evaluate_protection_floor(
        &intent_auto,
        &auto_report,
        AutonomyMode::AutonomousSquash,
        false,
    );
    assert!(!eval_auto_unacked.eligible);
    assert!(
        eval_auto_unacked
            .degraded_guarantees
            .iter()
            .any(|d| d.capability == ProtectionCapability::SourcePinnedRequiredChecks)
    );
    assert!(
        eval_auto_unacked
            .degraded_guarantees
            .iter()
            .any(|d| d.capability == ProtectionCapability::ImmutableReleases)
    );

    let eval_auto_acked = evaluate_protection_floor(
        &intent_auto,
        &auto_report,
        AutonomyMode::AutonomousSquash,
        true,
    );
    assert!(
        !eval_auto_acked.eligible,
        "Forgejo MUST ALWAYS refuse autonomous_squash even when operator_acknowledged_limitations=true!"
    );

    let live_bps_after_auto = client
        .list_branch_protections(&forgejo.operator_user, repo_name, AuthorityContext::Operator)
        .await
        .expect("list branch protections after autonomous reconcile");
    assert!(
        live_bps_after_auto
            .iter()
            .any(|bp| bp.branch_name == "main" && !bp.enable_push && bp.required_approvals == 1),
        "failed autonomous_squash reconciliation MUST preserve existing required_approvals=1 on Forgejo: {live_bps_after_auto:?}"
    );

    // P1-6 invariant: Even an existing branch protection with `required_approvals = 0`,
    // extra mandatory CI context `"custom/security"`, and `block_on_outdated_branch = true`
    // MUST remain 100% untouched when an ineligible `autonomous_squash` intent is reconciled!
    let custom_repo_name = "protection-preserve";
    forgejo.create_private_repo(custom_repo_name).await;
    let custom_repo_ref = RepositoryRef::new(
        host_id.clone(),
        format!("{}/{custom_repo_name}", forgejo.operator_user),
        Some(format!(
            "{}/{}/{custom_repo_name}",
            forgejo.base_url, forgejo.operator_user
        )),
    )
    .unwrap();
    client
        .create_branch_protection(
            &forgejo.operator_user,
            custom_repo_name,
            &tsf_adapters::forgejo_client::ForgejoBranchProtectionPayload {
                branch_name: "main".into(),
                rule_name: "main".into(),
                enable_push: false,
                enable_status_check: true,
                status_check_contexts: vec!["custom/security".into()],
                required_approvals: 0,
                dismiss_stale_approvals: true,
                block_on_rejected_reviews: true,
                block_on_official_review_requests: true,
                block_on_outdated_branch: true,
                require_signed_commits: true,
            },
            AuthorityContext::Operator,
        )
        .await
        .expect("seed stronger zero-approval protection");
    let custom_auto_report = git_host
        .reconcile_protections(&custom_repo_ref, &intent_auto, AuthorityContext::Operator)
        .await
        .expect("non-mutating autonomous reconcile");
    assert!(!evaluate_protection_floor(
        &intent_auto,
        &custom_auto_report,
        AutonomyMode::AutonomousSquash,
        true
    )
    .eligible);
    let preserved_bps = client
        .list_branch_protections(
            &forgejo.operator_user,
            custom_repo_name,
            AuthorityContext::Operator,
        )
        .await
        .expect("list preserved branch protections");
    let preserved = preserved_bps
        .iter()
        .find(|bp| bp.branch_name == "main")
        .expect("main protection preserved");
    assert!(preserved.block_on_outdated_branch);
    assert!(preserved.require_signed_commits);
    assert!(
        preserved
            .status_check_contexts
            .iter()
            .any(|c| c == "custom/security"),
        "existing custom CI context must remain intact: {:?}",
        preserved.status_check_contexts
    );

    let eval_human_unacked =
        evaluate_protection_floor(&intent_human, &report, AutonomyMode::HumanMerge, false);
    assert!(!eval_human_unacked.eligible);
    let eval_human_acked =
        evaluate_protection_floor(&intent_human, &report, AutonomyMode::HumanMerge, true);
    assert!(eval_human_acked.eligible);
    assert!(!eval_human_acked.degraded_guarantees.is_empty());

    // 9. Real PR approval review by Operator (distinct user from Factory PR author!) ->
    //    capture REAL Forgejo `pull_request_approved` webhook routed to Step B!
    forgejo
        .submit_pr_approval_review(repo_name, pr_num, "Approved on live Forgejo")
        .await;
    let review_approved_decision = forgejo
        .wait_for_signed_webhook(
            webhook_secret,
            "live Forgejo 'pull_request_approved' webhook routed to Step B",
            |_headers, _body, event, deliv_id, payload| {
                if event != "pull_request_approved" && event != "pull_request_review" {
                    return None;
                }
                let dec = decode_and_route_forgejo_webhook(
                    &host_id,
                    &forgejo.base_url,
                    event,
                    deliv_id,
                    1_766_000_002_000,
                    payload,
                    &projects,
                    &forgejo.operator_user,
                    None,
                )
                .expect("route live Forgejo PR approval review webhook");
                if let WebhookRouteDecision::Dispatch(ref d) = dec
                    && matches!(
                        d.detail,
                        RoutedWebhookDetail::PullRequestReview {
                            pr_number,
                            linked_issue: Some(linked),
                            state: Some(ref st),
                            ..
                        } if pr_number == pr_num && linked == step_b_num && st == "approved"
                    )
                {
                    return Some(dec);
                }
                None
            },
        )
        .await;

    // 11. Real conditional expected-SHA merge on LIVE Forgejo!
    let mut is_mergeable = false;
    for _ in 0..40 {
        let pr = client
            .get_pull_request(
                &forgejo.operator_user,
                repo_name,
                pr_num,
                AuthorityContext::Operator,
            )
            .await
            .expect("poll PR mergeability");
        if pr.mergeable == Some(true) {
            is_mergeable = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    assert!(is_mergeable, "live Forgejo PR should become mergeable");

    //     First verify real Forgejo branch protection blocks merge while `tsf/automated-review` is missing!
    let blocked_by_check = git_host
        .merge_pr(&ConditionalMergeRequest {
            pull_request: ready_pr.pull_request.clone(),
            expected_head_sha: head_sha.clone(),
            merge_method: MergeMethod::Squash,
            commit_title: Some("Squash conformance PR".into()),
            commit_message: None,
            authority: AuthorityContext::Operator,
            include_workflows_write: false,
        })
        .await
        .expect("merge blocked by missing required status");
    assert!(
        !blocked_by_check.merged && blocked_by_check.not_mergeable,
        "missing required status check should block merge via Forgejo branch protection, got {blocked_by_check:?}"
    );

    //     Publish `tsf/automated-review` so all required branch protection statuses pass.
    git_host
        .publish_brake(&BrakePublicationRequest {
            external_id: deterministic_brake_external_id("forgejo-live", "wi", "review-1"),
            repository: repo_ref.clone(),
            head_sha: head_sha.clone(),
            context_name: "tsf/automated-review".into(),
            conclusion: CheckRunConclusion::Success,
            summary_title: "Automated review passed".into(),
            summary_markdown: "No blocking findings".into(),
            details_text: None,
            policy: BrakePublicationPolicy::PullRequest,
        })
        .await
        .expect("publish automated-review status");

    //     Next attempt with WRONG expected_head_sha -> MUST fail with head_sha_mismatch == true!
    let mismatch_merge = git_host
        .merge_pr(&ConditionalMergeRequest {
            pull_request: ready_pr.pull_request.clone(),
            expected_head_sha: "0000000000000000000000000000000000000000".into(),
            merge_method: MergeMethod::Squash,
            commit_title: Some("Squash conformance PR".into()),
            commit_message: None,
            authority: AuthorityContext::Operator,
            include_workflows_write: false,
        })
        .await
        .expect("wrong sha merge call");
    assert!(
        !mismatch_merge.merged && mismatch_merge.head_sha_mismatch,
        "wrong expected_head_sha must report head_sha_mismatch=true, got {mismatch_merge:?}"
    );

    //     Finally attempt with RIGHT expected_head_sha -> MUST merge cleanly!
    let ok_merge = git_host
        .merge_pr(&ConditionalMergeRequest {
            pull_request: ready_pr.pull_request.clone(),
            expected_head_sha: head_sha.clone(),
            merge_method: MergeMethod::Squash,
            commit_title: Some("Squash conformance PR".into()),
            commit_message: None,
            authority: AuthorityContext::Operator,
            include_workflows_write: false,
        })
        .await
        .expect("right sha merge call");
    assert!(
        ok_merge.merged && !ok_merge.head_sha_mismatch && ok_merge.merge_commit_sha.is_some(),
        "expected conditional expected-SHA merge to succeed on live Forgejo, got {ok_merge:?}"
    );

    //     Capture REAL Forgejo-delivered `pull_request` closed/merged webhook!
    let (pr_merged_flag, pr_merged_decision) = forgejo
        .wait_for_signed_webhook(
            webhook_secret,
            "live Forgejo 'pull_request' closed+merged webhook",
            |_headers, _body, event, deliv_id, payload| {
                if event != "pull_request" {
                    return None;
                }
                if payload["action"].as_str() != Some("closed") {
                    return None;
                }
                let decoded = decode_forgejo_webhook(
                    &host_id,
                    &tracker_id,
                    &forgejo.base_url,
                    event,
                    deliv_id,
                    1_766_000_003_000,
                    payload,
                )
                .expect("decode live Forgejo closed PR webhook");
                let merged_flag = matches!(
                    decoded,
                    ForgejoWebhookDecoded::PullRequestClosed(ref c) if c.merged
                );
                let dec = decode_and_route_forgejo_webhook(
                    &host_id,
                    &forgejo.base_url,
                    event,
                    deliv_id,
                    1_766_000_003_000,
                    payload,
                    &projects,
                    &forgejo.operator_user,
                    None,
                )
                .expect("route live Forgejo merged PR webhook");
                if let WebhookRouteDecision::Dispatch(ref d) = dec
                    && d.action.as_deref() == Some("closed")
                    && merged_flag
                    && matches!(
                        d.detail,
                        RoutedWebhookDetail::PullRequest {
                            pr_number,
                            linked_issue: Some(linked),
                            ..
                        } if pr_number == pr_num && linked == step_b_num
                    )
                {
                    return Some((merged_flag, dec));
                }
                None
            },
        )
        .await;

    // 11. Drive the EXACT SAME deterministic `WorkItemState` end-to-end strictly from the REAL
    //     Forgejo-delivered, HMAC-verified, routed webhook decisions & live Step B blocker counts!
    let expected_wf_id = format!(
        "workitem/v2/ticket/forgejo_local/forgejo_local/operator%2F{repo_name}/{step_b_num}"
    );
    assert_deterministic_work_item_lifecycle_from_routed(&RoutedLifecycleInputs {
        expected_workflow_id: &expected_wf_id,
        autonomy_mode: AutonomyMode::HumanMerge,
        operator_login: &forgejo.operator_user,
        initial_open_blockers: tracker_out.open_blockers_before,
        remaining_open_blockers_after_close: tracker_out.remaining_open_blockers_after_close,
        ticket_ready: &ticket_ready_decision,
        dependency_resolved: &dep_resolved_decision,
        slash_command: Some(&slash_command_decision),
        pr_sync: &pr_sync_decision,
        review_approved: Some(&review_approved_decision),
        pr_merged: &pr_merged_decision,
        pr_merged_flag,
    });
}
