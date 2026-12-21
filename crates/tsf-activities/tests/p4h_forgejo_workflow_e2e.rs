//! Phase 4 / P4H (`#135`) — End-to-End Live Forgejo 11 -> `WebhookProcessor` -> Real Temporal
//! `WorkItemWorkflow` Conformance Suite.
//!
//! Proves that real signed HTTP webhooks emitted by a live disposable Forgejo 11 container flow
//! through `WebhookProcessor::process_verified_forgejo_http_delivery` (HMAC verification,
//! `RunsLedger` deduplication, `decode_and_route_forgejo_webhook_with_bindings`,
//! `ForgejoBlockerDependencyResolver`) directly into the real production Temporal
//! `WorkItemWorkflow` across BOTH `Forgejo + Forgejo` and hybrid `GitHub + Forgejo` projects,
//! with zero provider-specific branches in `tsf-policy` or `tsf-workflows`.

use std::collections::BTreeMap;
use std::future::Future;
use std::net::TcpListener as StdTcpListener;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use tempfile::TempDir;
use temporalio_client::{ClientOptions, WorkflowQueryOptions};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::task::LocalSet;
use tsf_activities::agent::AgentRunExecutor;
use tsf_activities::check::{CheckEffectsPublisher, LiveCheckEffectsPublisher};
use tsf_activities::implement::{
    ImplementEffectsPublisher, LiveImplementEffectsPublisher, LiveWorkItemContextFetcher,
    WorkItemContextFetcher,
};
use tsf_activities::runner_common::{MirrorRunSyncParams, sync_bare_mirror_for_run};
use tsf_activities::webhook::{
    BlockerDependencyResolver, ForgejoBlockerDependencyResolver, StaticProjectsProvider,
    TemporalTriggerClient, WebhookProcessError, WebhookProcessOutcome, WebhookProcessor,
};
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::forgejo_client::{ForgejoClient, ForgejoIssueDependencyRef};
use tsf_adapters::forgejo_git_host::ForgejoGitHost;
use tsf_adapters::forgejo_ticket_tracker::ForgejoTicketTracker;
use tsf_adapters::forgejo_webhook::{
    decode_and_route_forgejo_webhook_with_bindings, extract_forgejo_event_type,
};
use tsf_adapters::git_host::GitHost;
use tsf_adapters::keychain::{FactoryKeychain, SecretStore};
use tsf_adapters::ledger::{RunsLedger, WebhookDeliveryRow};
use tsf_adapters::ticket_tracker::{
    AuthorizedTicketPlan, BoxTicketTrackerFuture, DependencySnapshot, PlanReceipt, TicketSnapshot,
    TicketTracker, TicketTrackerError, TicketUpdate,
};
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{ProjectsConfig, RunnerPool, TicketTrackerAdapterKind};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::id::RunId;
use tsf_policy::identity::{GitHostId, TicketRef, TicketTrackerId};
use tsf_policy::mcp::{NeedsClarificationProposal, RunProposal};
use tsf_policy::trigger::{AuthorityContext, PublicationReceipt};
use tsf_policy::webhook::{WebhookDropReason, WebhookRouteDecision};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    CiHealthKind, ExecuteAgentRunInput, ExecuteAgentRunOutput, FetchWorkItemContextInput,
    PersistBrakeOutcomeInput, PublishBrakeInput, PublishCheckEffectsInput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{WorkItemWorkflow, WorkItemWorkflowSnapshot};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE, WorkflowTimingConfig,
};

const FORGEJO_IMAGE: &str = "codeberg.org/forgejo/forgejo:11";
static CONTAINER_SEQ: AtomicU64 = AtomicU64::new(1);

struct DisposableForgejo {
    container_id: String,
    base_url: String,
    operator_user: String,
    operator_token: String,
    factory_user: String,
    factory_token: String,
    http: reqwest::Client,
}

impl Drop for DisposableForgejo {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container_id])
            .output();
    }
}

impl DisposableForgejo {
    async fn start() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .expect("reqwest client");

        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
        let port = listener.local_addr().expect("local addr").port();
        drop(listener);

        let seq = CONTAINER_SEQ.fetch_add(1, Ordering::Relaxed);
        let container_name = format!("tsf-p4h-wf-forgejo-{}-{seq}", std::process::id());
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
        assert!(!container_id.is_empty());

        let mut harness = Self {
            container_id,
            base_url: base_url.clone(),
            operator_user: "operator".to_string(),
            operator_token: String::new(),
            factory_user: "tsf-factory".to_string(),
            factory_token: String::new(),
            http,
        };

        let version_url = format!("{base_url}/api/v1/version");
        let mut ready = false;
        for _ in 0..80 {
            if let Ok(resp) = harness.http.get(&version_url).send().await
                && resp.status().is_success()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(ready, "Forgejo container did not become ready at {version_url}");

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

        harness.start_loopback_webhook_capture();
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
                .expect("ForgejoClient")
                .with_factory_token(&self.factory_token)
                .with_operator_token(&self.operator_token),
        )
    }

    async fn create_repo(&self, repo_name: &str) {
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
        assert!(resp.status().is_success(), "create repo failed: {}", resp.status());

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
        assert!(collab.status().is_success());
    }

    async fn create_webhook(&self, repo_name: &str, secret: &str) {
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
                "events": ["issues", "issue_comment", "pull_request", "push"],
                "config": {
                    "url": "http://127.0.0.1:18080/webhook",
                    "content_type": "json",
                    "secret": secret
                }
            }))
            .send()
            .await
            .expect("create webhook");
        assert!(resp.status().is_success(), "create webhook failed: {}", resp.status());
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

    async fn close_issue(&self, repo_name: &str, index: u64) {
        let resp = self
            .http
            .patch(format!(
                "{}/api/v1/repos/{}/{repo_name}/issues/{index}",
                self.base_url, self.operator_user
            ))
            .header("Authorization", format!("token {}", self.operator_token))
            .json(&json!({ "state": "closed" }))
            .send()
            .await
            .expect("close issue");
        assert!(resp.status().is_success(), "close issue failed: {}", resp.status());
    }

    async fn reopen_issue(&self, repo_name: &str, index: u64) {
        let resp = self
            .http
            .patch(format!(
                "{}/api/v1/repos/{}/{repo_name}/issues/{index}",
                self.base_url, self.operator_user
            ))
            .header("Authorization", format!("token {}", self.operator_token))
            .json(&json!({ "state": "open" }))
            .send()
            .await
            .expect("reopen issue");
        assert!(resp.status().is_success(), "reopen issue failed: {}", resp.status());
    }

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
        assert!(setup.status.success());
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
        assert!(start.status.success());
    }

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
            .expect("list hooks");
        let mut out = Vec::new();
        for file in String::from_utf8_lossy(&list.stdout)
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let raw = Command::new("docker")
                .args(["exec", &self.container_id, "cat", file])
                .output()
                .expect("cat hook")
                .stdout;
            if let Some((headers, body)) = parse_raw_http_request(&raw) {
                out.push((headers, body));
            }
        }
        out
    }

    async fn wait_for_webhook<F>(&self, mut pred: F) -> (HeaderMap, Vec<u8>)
    where
        F: FnMut(&HeaderMap, &Value) -> bool,
    {
        for _ in 0..80 {
            for (headers, body) in self.read_captured_webhooks() {
                if let Ok(val) = serde_json::from_slice::<Value>(&body)
                    && pred(&headers, &val)
                {
                    return (headers, body);
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        panic!("timed out waiting for matching live Forgejo webhook delivery");
    }
}

fn parse_raw_http_request(raw: &[u8]) -> Option<(HeaderMap, Vec<u8>)> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2)))?;
    let header_bytes = &raw[..split.0];
    let body = raw[split.0 + split.1..].to_vec();
    let header_str = std::str::from_utf8(header_bytes).ok()?;
    let mut headers = HeaderMap::new();
    for line in header_str.lines().skip(1) {
        let clean = line.trim_end_matches('\r');
        if let Some((name, val)) = clean.split_once(':')
            && let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(name.trim().as_bytes()),
                HeaderValue::from_str(val.trim()),
            )
        {
            headers.insert(hn, hv);
        }
    }
    Some((headers, body))
}

async fn query_workitem_snapshot(
    client: &temporalio_client::Client,
    workflow_id: &str,
) -> WorkItemWorkflowSnapshot {
    let handle = client.get_workflow_handle::<WorkItemWorkflow>(workflow_id.to_string());
    for _ in 0..40 {
        if let Ok(snap) = handle
            .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
            .await
        {
            return snap;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    handle
        .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
        .await
        .expect("query WorkItemWorkflow::snapshot")
}

struct UnknownBlockerCountTracker {
    id: TicketTrackerId,
    fail_rate_limited: bool,
}

impl TicketTracker for UnknownBlockerCountTracker {
    fn tracker_id(&self) -> &TicketTrackerId {
        &self.id
    }

    fn adapter_kind(&self) -> TicketTrackerAdapterKind {
        TicketTrackerAdapterKind::Forgejo
    }

    fn ticket_web_url(&self, _repository: &str, _ticket_id: &str) -> String {
        "http://127.0.0.1:1/ticket".into()
    }

    fn read<'a>(&'a self, ticket: &'a TicketRef) -> BoxTicketTrackerFuture<'a, TicketSnapshot> {
        let fail_rl = self.fail_rate_limited;
        Box::pin(async move {
            if fail_rl {
                return Err(TicketTrackerError::RateLimited {
                    retry_after_secs: 7,
                    message: "slow down".into(),
                });
            }
            Ok(TicketSnapshot {
                ticket: ticket.clone(),
                repository: None,
                title: "Unknown blockers".into(),
                body: "Body".into(),
                state: "open".into(),
                labels: vec!["tsf:ready".into()],
                comments: Vec::new(),
                open_blocker_count: None,
            })
        })
    }

    fn reconcile_plan<'a>(
        &'a self,
        _plan: &'a AuthorizedTicketPlan,
    ) -> BoxTicketTrackerFuture<'a, PlanReceipt> {
        Box::pin(async { Err(TicketTrackerError::Configuration("unused".into())) })
    }

    fn reconcile_dependencies<'a>(
        &'a self,
        _parent: &'a TicketRef,
    ) -> BoxTicketTrackerFuture<'a, DependencySnapshot> {
        Box::pin(async { Err(TicketTrackerError::Configuration("unused".into())) })
    }

    fn publish_update<'a>(
        &'a self,
        _update: &'a TicketUpdate,
    ) -> BoxTicketTrackerFuture<'a, PublicationReceipt> {
        Box::pin(async { Err(TicketTrackerError::Configuration("unused".into())) })
    }
}

struct StubImplementAgentExecutor;

impl AgentRunExecutor for StubImplementAgentExecutor {
    fn execute_agent<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
        _drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteAgentRunOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Agy),
                model: Some("gemini-4-neon-high".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::NeedsClarification(
                    NeedsClarificationProposal {
                        question_md: "Confirm E2E Forgejo execution".into(),
                        options: vec!["Proceed".into()],
                    },
                )),
                failure_bucket: None,
                fault_code: None,
                error_detail: None,
                quota_exhausted_reset_ms: None,
                runner_failure: None,
                disk_floor_refused: None,
                bundle_path: None,
                proposal_path: None,
                transcript_path: None,
                hooks_path: None,
                manifest_path: None,
                staged_artifact_ids: Vec::new(),
                discoveries_recorded: 0,
                num_turns: 1,
                usage: UsageStats::default(),
                duration_ms: 10,
                started_at_ms: 1_700_000_000_000,
                finished_at_ms: 1_700_000_000_010,
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_forgejo_webhooks_drive_real_workitem_workflow_and_blocker_wakeups_across_same_provider_and_hybrid()
{
    let forgejo = DisposableForgejo::start().await;
    let client = forgejo.client();
    let webhook_secret = b"p4h-live-temporal-e2e-secret";

    // 1. Create two real repositories on live Forgejo 11:
    //    - `operator/forgejo-app`: Forgejo + Forgejo project
    //    - `operator/hybrid-tickets`: GitHub (github_com:mikeacjones/code-repo) + Forgejo Ticket tracker
    forgejo.create_repo("forgejo-app").await;
    forgejo
        .create_webhook("forgejo-app", std::str::from_utf8(webhook_secret).unwrap())
        .await;
    forgejo.create_repo("hybrid-tickets").await;
    forgejo
        .create_webhook(
            "hybrid-tickets",
            std::str::from_utf8(webhook_secret).unwrap(),
        )
        .await;

    // 2. Start a real ephemeral Temporal server running the production `WorkItemWorkflow`.
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("factory").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start ephemeral Temporal dev server");
    let temporal_client = env.client().clone();
    let runtime = Runtime::from_current_tokio(Default::default()).expect("Temporal runtime");

    let tmp = TempDir::new().expect("tempdir");
    let state_dir = tmp.path().to_path_buf();
    let ledger = Arc::new(Mutex::new(
        RunsLedger::open(state_dir.join("runs.db")).expect("open RunsLedger"),
    ));
    let projects_toml = r#"
version = 1

[[projects]]
project_id = "forgejo-proj"
enabled = true
autonomy_mode = "human_merge"
operator_acknowledged_protection_limitations = true
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"

[projects.ci]
publish_base_checks = true

[[projects.repos]]
git_host = "forgejo_local"
owner = "operator"
name = "forgejo-app"
role = "primary"

[[projects]]
project_id = "hybrid-proj"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_local"
ticket_tracker_repository = "operator/hybrid-tickets"

[[projects.repos]]
git_host = "github"
owner = "mikeacjones"
name = "code-repo"
role = "primary"
"#;
    std::fs::write(state_dir.join("projects.toml"), projects_toml).expect("write projects.toml");

    // Write `host.toml` + Keychain secret in `state_dir` so `sync_bare_mirror_for_run` proves
    // cold bare-mirror syncing directly against the private Forgejo 11 repository (P1-4)!
    let host_toml = format!(
        r#"version = 1

[temporal]
profile = "factory"

[ingress]
webhook_bind = "0.0.0.0:7335"
ui_bind = "0.0.0.0:7334"
trusted_webhook_proxies = ["127.0.0.1"]
ui_allowed_cidrs = ["127.0.0.0/8"]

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
committer_name = "TSF Test"
committer_email = "tsf@example.test"
ssh_signing_keychain_account = "github-ssh-signing-ed25519"
codesign_cert_sha1 = ""

[github]

[git_hosts.forgejo_local]
adapter = "forgejo"
base_url = "{}"
credential_account = "forgejo-factory-token-forgejo_local"

[ticket_trackers.forgejo_local]
adapter = "forgejo"
base_url = "{}"
credential_account = "forgejo-factory-token-forgejo_local"

[observability]
ops_repo = "operator/tsf-ops"
desktop_notifications = false
"#,
        forgejo.base_url, forgejo.base_url
    );
    tsf_policy::config::HostConfig::from_toml_str(&host_toml)
        .expect("host_toml must parse cleanly as valid HostConfig");
    std::fs::write(state_dir.join("host.toml"), host_toml).expect("write host.toml");
    let kc = Arc::new(
        FactoryKeychain::in_dir(&state_dir)
            .with_trusted_bin(std::env::current_exe().expect("current test exe")),
    );
    kc.init().expect("init isolated FactoryKeychain");
    kc.set_secret(
        "forgejo-factory-token-forgejo_local",
        forgejo.factory_token.as_bytes(),
    )
    .expect("write Forgejo factory token to keychain");
    assert_eq!(
        std::str::from_utf8(
            &kc.read_secret("forgejo-factory-token-forgejo_local")
                .expect("verify readable Forgejo token in isolated keychain")
        )
        .unwrap(),
        forgejo.factory_token
    );

    // Wire REAL production multi-provider `LiveWorkItemContextFetcher` + REAL production
    // `LiveImplementEffectsPublisher::new_multi_provider` (NO GitHub client, NO stub publisher —
    // reads AND writes directly to live Forgejo 11!).
    let forgejo_host_id = GitHostId::new("forgejo_local").unwrap();
    let forgejo_tracker_id = TicketTrackerId::new("forgejo_local").unwrap();
    let forgejo_git_host: Arc<dyn GitHost> = Arc::new(ForgejoGitHost::new(
        forgejo_host_id.clone(),
        Arc::clone(&client),
    ));
    let forgejo_ticket_tracker: Arc<dyn TicketTracker> = Arc::new(
        ForgejoTicketTracker::new(forgejo_tracker_id.clone(), Arc::clone(&client))
            .with_git_host_id(forgejo_host_id.clone()),
    );
    let mut git_hosts_map: BTreeMap<GitHostId, Arc<dyn GitHost>> = BTreeMap::new();
    git_hosts_map.insert(forgejo_host_id.clone(), Arc::clone(&forgejo_git_host));
    let mut trackers_map: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>> = BTreeMap::new();
    trackers_map.insert(forgejo_tracker_id, forgejo_ticket_tracker);

    let live_context_fetcher = Arc::new(LiveWorkItemContextFetcher::new_multi_provider(
        state_dir.clone(),
        Arc::clone(&ledger),
        None,
        git_hosts_map.clone(),
        trackers_map.clone(),
    ));
    let live_implement_publisher = Arc::new(LiveImplementEffectsPublisher::new_multi_provider(
        state_dir.clone(),
        Arc::clone(&ledger),
        None,
        kc,
        "unused-signing-key".into(),
        "TSF Test".into(),
        "tsf@example.test".into(),
        None,
        None,
        None,
        git_hosts_map.clone(),
        trackers_map.clone(),
    ));
    let orch_activities = OrchestratorActivitiesImpl::default()
        .with_context_fetcher(live_context_fetcher as Arc<dyn WorkItemContextFetcher>)
        .with_implement_publisher(live_implement_publisher as Arc<dyn ImplementEffectsPublisher>);
    let runner_activities =
        RunnerActivitiesImpl::default().with_agent_executor(Arc::new(StubImplementAgentExecutor));

    let worker_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
        .detect_nondeterministic_futures(true)
        .register_workflow::<CapacityCoordinatorWorkflow>()
        .expect("register CapacityCoordinatorWorkflow")
        .register_workflow::<RunWorkflow>()
        .expect("register RunWorkflow")
        .register_workflow::<WorkItemWorkflow>()
        .expect("register WorkItemWorkflow")
        .register_activities(orch_activities)
        .register_activities(runner_activities.clone())
        .build();
    let mut worker =
        Worker::new(&runtime, temporal_client.clone(), worker_opts).expect("build Temporal worker");
    let worker_shutdown = worker.shutdown_handle();

    let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
        .register_activities(runner_activities)
        .build();
    let mut runner_worker = Worker::new(&runtime, temporal_client.clone(), runner_opts)
        .expect("build runner worker");
    let runner_shutdown = runner_worker.shutdown_handle();

    let local = LocalSet::new();
    let worker_task = local.spawn_local(async move {
        let _ = worker.run().await;
    });
    let runner_task = local.spawn_local(async move {
        let _ = runner_worker.run().await;
    });

    let test_result = local
        .run_until(async {
            // Start the real singleton CapacityCoordinatorWorkflow so `enable_implement_execution`
            // actively transitions `WorkItemWorkflow` out of idle on Forgejo `label_updated`!
            use temporalio_client::WorkflowStartOptions;
            temporal_client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::fast_test(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .expect("start CapacityCoordinatorWorkflow");

            let projects = ProjectsConfig::from_toml_str(projects_toml).expect("parse projects");
            let trigger_client = Arc::new(
                TemporalTriggerClient::new(temporal_client.clone())
                    .with_timing(WorkflowTimingConfig::fast_test())
                    .with_coordinator(COORDINATOR_WORKFLOW_ID)
                    .with_explore_execution(false),
            );
            let forgejo_dep_resolver =
                Arc::new(ForgejoBlockerDependencyResolver::new(Arc::clone(&client)));
            let processor = WebhookProcessor::new(
                Arc::clone(&ledger),
                Arc::new(StaticProjectsProvider::new(projects.clone())),
                trigger_client,
            )
            .with_operator_login("operator")
            .with_provider_dependency_resolver(
                "forgejo_local",
                Arc::clone(&forgejo_dep_resolver) as Arc<dyn BlockerDependencyResolver>,
            );

            let forgejo_host = forgejo_host_id.clone();
            // P1-1: Pass EMPTY `tracker_bindings` just like production `tsf ingress` — hybrid
            // `GitHub + Forgejo` bindings MUST be derived automatically from `projects.toml`!
            let hybrid_bindings = Vec::new();

            // =========================================================================
            // PART A: Forgejo + Forgejo (HMAC rejection, signal_with_start, dedupe, blocker wakeup)
            // =========================================================================
            let blocker_num = forgejo
                .create_issue("forgejo-app", "Blocker issue", "Unblocks dependent ticket.")
                .await;
            let ready_ids = client
                .ensure_label_ids(
                    "operator",
                    "forgejo-app",
                    &["tsf:ready".to_string()],
                    AuthorityContext::Factory,
                )
                .await
                .expect("ensure tsf:ready");
            client
                .add_issue_labels(
                    "operator",
                    "forgejo-app",
                    blocker_num,
                    &ready_ids,
                    AuthorityContext::Factory,
                )
                .await
                .expect("label blocker tsf:ready");

            let (hdr_blocker, body_blocker) = forgejo
                .wait_for_webhook(|h, v| {
                    extract_forgejo_event_type(h).as_deref() == Some("issues")
                        && v["repository"]["name"].as_str() == Some("forgejo-app")
                        && v["issue"]["number"].as_u64() == Some(blocker_num)
                        && matches!(v["action"].as_str(), Some("labeled" | "label_updated"))
                })
                .await;

            // 1. Tampered HMAC signature fails closed BEFORE touching ledger or Temporal.
            let mut bad_headers = hdr_blocker.clone();
            bad_headers.insert(
                HeaderName::from_static("x-forgejo-signature"),
                HeaderValue::from_static(
                    "0000000000000000000000000000000000000000000000000000000000000000",
                ),
            );
            let bad_err = processor
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &bad_headers,
                    &body_blocker,
                    forgejo_host.clone(),
                    forgejo.base_url.clone(),
                    1_700_000_000_000,
                    hybrid_bindings.clone(),
                )
                .await
                .expect_err("tampered signature must fail closed");
            assert!(matches!(bad_err, WebhookProcessError::InvalidSignature));

            // 2. Seed a colliding GitHub UI echo row in `RunsLedger` (P2-1) and prove it NEVER
            //    suppresses the authentic Forgejo delivery; also verify real `WorkItemWorkflow`
            //    actively transitions out of idle (`phase_label != "idle"`) on Forgejo `label_updated`!
            {
                let guard = ledger.lock().unwrap();
                let _ = guard.record_webhook_delivery(&WebhookDeliveryRow {
                    delivery_guid: format!("ui-echo:label:operator/forgejo-app:issue-{blocker_num}:tsf:ready"),
                    owner_app: "operator".into(),
                    event_type: "issues".into(),
                    repo: "operator/forgejo-app".into(),
                    received_at_ms: 1_700_000_000_050,
                    dispatched_workflow_id: None,
                });
            }
            let expected_blocker_wf = format!(
                "workitem/v2/ticket/forgejo_local/forgejo_local/operator%2Fforgejo-app/{blocker_num}"
            );
            let outcome1 = processor
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &hdr_blocker,
                    &body_blocker,
                    forgejo_host.clone(),
                    forgejo.base_url.clone(),
                    1_700_000_000_100,
                    hybrid_bindings.clone(),
                )
                .await
                .expect("valid Forgejo webhook dispatches");
            assert_eq!(
                outcome1,
                WebhookProcessOutcome::Dispatched {
                    workflow_id: expected_blocker_wf.clone(),
                    workitem_kind: WorkItemKind::Delivery,
                }
            );
            // Poll snapshot until WorkItemWorkflow finishes `PublishImplementEffects` and parks
            // on `awaiting_clarification` (proving Forgejo `label_updated` drives real end-to-end
            // `FetchWorkItemContext` -> `RunWorkflow` -> `LiveImplementEffectsPublisher`!).
            let mut snap1 = query_workitem_snapshot(&temporal_client, &expected_blocker_wf).await;
            for _ in 0..80 {
                if snap1.awaiting_clarification {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
                snap1 = query_workitem_snapshot(&temporal_client, &expected_blocker_wf).await;
            }
            assert_eq!(snap1.workitem_id, expected_blocker_wf);
            assert_eq!(snap1.received_signals, 1);
            assert!(
                snap1.completed_implement_runs >= 1 || snap1.awaiting_clarification,
                "Forgejo label_updated(tsf:ready) MUST drive real WorkItemWorkflow Implement execution via LiveWorkItemContextFetcher, got snapshot={snap1:?}"
            );
            assert!(
                snap1.branch_name.as_deref().is_some_and(|b| b.contains("blocker-issue")),
                "real LiveWorkItemContextFetcher MUST derive branch name from live Forgejo issue title, got {:?}",
                snap1.branch_name
            );
            // P1-5: Verify REAL `LiveImplementEffectsPublisher::new_multi_provider` actually wrote
            // the `needs-human` label, clarification comment, and pinned status comment onto live
            // Forgejo 11 issue #1 (note: `WorkItemWorkflow` sets `awaiting_clarification = true`
            // immediately before scheduling `publish_implement_effects`, so poll briefly until the
            // live Forgejo activity commits all three writes).
            let mut live_comments_after = Vec::new();
            for _ in 0..40 {
                live_comments_after = client
                    .list_issue_comments(
                        "operator",
                        "forgejo-app",
                        blocker_num,
                        AuthorityContext::Factory,
                    )
                    .await
                    .expect("list live Forgejo comments after NeedsClarification");
                if live_comments_after
                    .iter()
                    .any(|c| c.body.contains("Confirm E2E Forgejo execution"))
                    && live_comments_after
                        .iter()
                        .any(|c| c.body.contains("tsf-status:"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let live_issue_after = client
                .get_issue("operator", "forgejo-app", blocker_num, AuthorityContext::Factory)
                .await
                .expect("read live Forgejo issue after NeedsClarification");
            assert!(
                live_issue_after.labels.iter().any(|l| l.name == "needs-human"),
                "real LiveImplementEffectsPublisher MUST apply needs-human label on Forgejo, got {:?}",
                live_issue_after.labels
            );
            assert!(
                live_comments_after
                    .iter()
                    .any(|c| c.body.contains("Confirm E2E Forgejo execution")),
                "real LiveImplementEffectsPublisher MUST publish clarification comment to Forgejo, got {:?}",
                live_comments_after
            );

            // P1-4: Verify cold bare-mirror sync against PRIVATE Forgejo 11 repo resolves remote
            // URL + scoped Forgejo token from `projects.toml` + `host.toml` + `FactoryKeychain::in_dir`
            // with NO `git_remote_base_url` override and NO GitHub App client!
            let live_head_for_mirror = client
                .get_branch("operator", "forgejo-app", "main", AuthorityContext::Factory)
                .await
                .expect("live main branch")
                .commit
                .id;
            let mirror_sync_out = sync_bare_mirror_for_run(MirrorRunSyncParams {
                state_dir: &state_dir,
                github_client: None,
                git_remote_base_url: None,
                owner: "operator",
                repo: "forgejo-app",
                target_sha: &live_head_for_mirror,
                extra_refspecs: &[],
            })
            .await
            .expect("sync_bare_mirror_for_run activity ok");
            assert!(
                mirror_sync_out.is_ok(),
                "cold private Forgejo bare mirror sync MUST succeed via host.toml + keychain, got {mirror_sync_out:?}"
            );

            // P1-5: Adding an unrelated label (`priority:low`) while `tsf:ready` is ALREADY present
            // on the awaiting-clarification issue MUST NOT synthesize a `tsf:ready` re-trigger or
            // clear `awaiting_clarification` / launch a second Implement Run!
            let prio_ids = client
                .ensure_label_ids(
                    "operator",
                    "forgejo-app",
                    &["priority:low".to_string()],
                    AuthorityContext::Factory,
                )
                .await
                .expect("ensure priority:low");
            client
                .add_issue_labels(
                    "operator",
                    "forgejo-app",
                    blocker_num,
                    &prio_ids,
                    AuthorityContext::Factory,
                )
                .await
                .expect("add unrelated label priority:low");
            let (hdr_prio, body_prio) = forgejo
                .wait_for_webhook(|h, v| {
                    extract_forgejo_event_type(h).as_deref() == Some("issues")
                        && v["repository"]["name"].as_str() == Some("forgejo-app")
                        && v["issue"]["number"].as_u64() == Some(blocker_num)
                        && matches!(v["action"].as_str(), Some("labeled" | "label_updated"))
                        && v["issue"]["labels"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|l| l["name"] == "priority:low"))
                })
                .await;
            let _ = processor
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &hdr_prio,
                    &body_prio,
                    forgejo_host.clone(),
                    forgejo.base_url.clone(),
                    1_700_000_000_150,
                    hybrid_bindings.clone(),
                )
                .await
                .expect("unrelated label webhook processed");
            tokio::time::sleep(Duration::from_millis(200)).await;
            let snap_after_unrelated =
                query_workitem_snapshot(&temporal_client, &expected_blocker_wf).await;
            assert!(
                snap_after_unrelated.awaiting_clarification,
                "unrelated label update on Forgejo MUST NOT clear awaiting_clarification or restart work!"
            );
            assert_eq!(
                snap_after_unrelated.completed_implement_runs, snap1.completed_implement_runs,
                "unrelated label update MUST NOT schedule a second Implement Run"
            );

            // P1-2: Prove production `LiveCheckEffectsPublisher::with_git_hosts` persists and
            // publishes a real `tsf/check` commit status Brake directly to live Forgejo 11 via
            // the Phase 4B durable 2-step `persist_brake_outcome` -> `publish_brake` pipeline!
            let live_main_branch = client
                .get_branch("operator", "forgejo-app", "main", AuthorityContext::Factory)
                .await
                .expect("live Forgejo main branch");
            let check_publisher = LiveCheckEffectsPublisher::new(
                Arc::clone(&ledger),
                None,
                None,
            )
            .with_state_dir(state_dir.clone())
            .with_git_hosts(git_hosts_map.clone());
            let run_id = RunId::from_parts(1_700_000_000_160, 77);
            let persisted = check_publisher
                .persist_brake_outcome(PersistBrakeOutcomeInput {
                    effects: PublishCheckEffectsInput {
                        run_id,
                        workitem_id: expected_blocker_wf.clone(),
                        project_id: "forgejo-proj".into(),
                        owner: "operator".into(),
                        repo: "forgejo-app".into(),
                        pr_number: None,
                        issue_number: Some(blocker_num),
                        head_sha: live_main_branch.commit.id.clone(),
                        base_sha: Some(live_main_branch.commit.id.clone()),
                        epoch_id: 1,
                        pool: RunnerPool::LinuxStandard,
                        check_config_sha: "cfg-sha-e2e".into(),
                        is_base_check: true,
                        publish_github_check: true,
                        conclusion: CheckRunConclusion::Success,
                        ci_health_kind: CiHealthKind::Pass,
                        fault_code: None,
                        failing_step: None,
                        failure_sig_hash: None,
                        title: "tsf/check passed".into(),
                        summary: "All checks passed on Forgejo".into(),
                        excerpt: "all green".into(),
                        duration_ms: 42,
                        started_at_ms: 1_700_000_000_160,
                        finished_at_ms: 1_700_000_000_202,
                        pinned_status_message: None,
                        loud_escalation_message: None,
                        add_labels: Vec::new(),
                        trigger_global_ops: false,
                        step_results: Vec::new(),
                        verified_companions: Vec::new(),
                    },
                    is_base_comparison: false,
                    repo_role: None,
                    publish_base_checks_override: None,
                })
                .await
                .expect("persist_brake_outcome for live Forgejo");
            assert!(persisted.ledger_recorded);
            let pub_out = check_publisher
                .publish_brake(PublishBrakeInput {
                    run_id,
                    workitem_id: expected_blocker_wf.clone(),
                    project_id: "forgejo-proj".into(),
                    owner: "operator".into(),
                    repo: "forgejo-app".into(),
                    git_host: Some("forgejo_local".into()),
                    head_sha: live_main_branch.commit.id.clone(),
                    external_id: persisted.external_id.clone(),
                    policy: persisted.policy,
                    conclusion: CheckRunConclusion::Success,
                    title: "tsf/check passed".into(),
                    summary: "All checks passed on Forgejo".into(),
                    excerpt: "all green".into(),
                    is_base_check: true,
                    pr_number: None,
                    issue_number: Some(blocker_num),
                    pinned_status_message: None,
                    loud_escalation_message: None,
                    add_labels: Vec::new(),
                    verified_companions: Vec::new(),
                })
                .await
                .expect("publish_brake to live Forgejo");
            assert_eq!(
                pub_out.status,
                tsf_policy::trigger::BrakePublicationStatus::Published
            );
            let live_statuses = client
                .list_commit_statuses(
                    "operator",
                    "forgejo-app",
                    &live_main_branch.commit.id,
                    AuthorityContext::Factory,
                )
                .await
                .expect("live Forgejo commit statuses");
            assert!(
                live_statuses
                    .iter()
                    .any(|s| s.context == "tsf/check" && s.status == "success"),
                "expected published tsf/check status on live Forgejo, got {live_statuses:?}"
            );

            // 3. Replaying the exact same Forgejo HTTP delivery short-circuits as Duplicate
            //    and proves Temporal WorkItemWorkflow received ZERO duplicate signals.
            let dup_outcome = processor
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &hdr_blocker,
                    &body_blocker,
                    forgejo_host.clone(),
                    forgejo.base_url.clone(),
                    1_700_000_000_200,
                    hybrid_bindings.clone(),
                )
                .await
                .expect("duplicate delivery returns Duplicate");
            assert_eq!(dup_outcome, WebhookProcessOutcome::Duplicate);
            tokio::time::sleep(Duration::from_millis(150)).await;
            let snap1_after_dup =
                query_workitem_snapshot(&temporal_client, &expected_blocker_wf).await;
            assert_eq!(
                snap1_after_dup.received_signals, snap_after_unrelated.received_signals,
                "duplicate Forgejo HTTP delivery must NOT re-signal Temporal WorkItemWorkflow"
            );

            // 4. Native Forgejo reverse-dependency wakeup on `issues.closed`:
            //    Dependent `#2` (`tsf:ready`) is blocked by `#1`. Closing `#1` wakes up `#2`!
            let dep_num = forgejo
                .create_issue("forgejo-app", "Dependent issue", "Waits on blocker #1.")
                .await;
            client
                .add_issue_labels(
                    "operator",
                    "forgejo-app",
                    dep_num,
                    &ready_ids,
                    AuthorityContext::Factory,
                )
                .await
                .expect("label dependent tsf:ready");
            client
                .add_issue_dependency(
                    "operator",
                    "forgejo-app",
                    dep_num,
                    ForgejoIssueDependencyRef {
                        owner: "operator",
                        repo: "forgejo-app",
                        index: blocker_num,
                    },
                    AuthorityContext::Factory,
                )
                .await
                .expect("link Forgejo native dependency");

            forgejo.close_issue("forgejo-app", blocker_num).await;
            let (hdr_closed, body_closed) = forgejo
                .wait_for_webhook(|h, v| {
                    extract_forgejo_event_type(h).as_deref() == Some("issues")
                        && v["repository"]["name"].as_str() == Some("forgejo-app")
                        && v["issue"]["number"].as_u64() == Some(blocker_num)
                        && v["action"].as_str() == Some("closed")
                })
                .await;

            let closed_outcome = processor
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &hdr_closed,
                    &body_closed,
                    forgejo_host.clone(),
                    forgejo.base_url.clone(),
                    1_700_000_000_300,
                    hybrid_bindings.clone(),
                )
                .await
                .expect("issues.closed dispatches and wakes dependent");
            assert_eq!(
                closed_outcome,
                WebhookProcessOutcome::Dispatched {
                    workflow_id: expected_blocker_wf.clone(),
                    workitem_kind: WorkItemKind::Delivery,
                }
            );

            let expected_dep_wf = format!(
                "workitem/v2/ticket/forgejo_local/forgejo_local/operator%2Fforgejo-app/{dep_num}"
            );
            let dep_snap = query_workitem_snapshot(&temporal_client, &expected_dep_wf).await;
            assert_eq!(dep_snap.workitem_id, expected_dep_wf);
            assert_eq!(dep_snap.received_signals, 1);
            assert!(
                dep_snap
                    .last_delivery_id
                    .as_deref()
                    .is_some_and(|id| id.ends_with(&format!(":unblock-{dep_num}"))),
                "expected blocker_closed wakeup delivery ID, got {:?}",
                dep_snap.last_delivery_id
            );

            // =========================================================================
            // PART B: Hybrid GitHub Git host + Forgejo Ticket tracker -> WorkItemWorkflow
            // =========================================================================
            let hyb_blocker = forgejo
                .create_issue("hybrid-tickets", "Hybrid blocker", "Blocks hybrid ticket.")
                .await;
            let hyb_dep = forgejo
                .create_issue(
                    "hybrid-tickets",
                    "Hybrid dependent",
                    "Lives on Forgejo, code lives on GitHub.",
                )
                .await;
            let hyb_ready_ids = client
                .ensure_label_ids(
                    "operator",
                    "hybrid-tickets",
                    &["tsf:ready".to_string()],
                    AuthorityContext::Factory,
                )
                .await
                .expect("ensure hybrid tsf:ready");
            client
                .add_issue_labels(
                    "operator",
                    "hybrid-tickets",
                    hyb_blocker,
                    &hyb_ready_ids,
                    AuthorityContext::Factory,
                )
                .await
                .expect("label hyb_blocker");
            client
                .add_issue_labels(
                    "operator",
                    "hybrid-tickets",
                    hyb_dep,
                    &hyb_ready_ids,
                    AuthorityContext::Factory,
                )
                .await
                .expect("label hyb_dep");
            client
                .add_issue_dependency(
                    "operator",
                    "hybrid-tickets",
                    hyb_dep,
                    ForgejoIssueDependencyRef {
                        owner: "operator",
                        repo: "hybrid-tickets",
                        index: hyb_blocker,
                    },
                    AuthorityContext::Factory,
                )
                .await
                .expect("link hybrid dependency");

            let (hdr_hyb_open, body_hyb_open) = forgejo
                .wait_for_webhook(|h, v| {
                    extract_forgejo_event_type(h).as_deref() == Some("issues")
                        && v["repository"]["name"].as_str() == Some("hybrid-tickets")
                        && v["issue"]["number"].as_u64() == Some(hyb_blocker)
                        && matches!(v["action"].as_str(), Some("labeled" | "label_updated"))
                })
                .await;

            let expected_hyb_blocker_wf = format!(
                "workitem/v2/ticket/github/forgejo_local/mikeacjones%2Fcode-repo/{hyb_blocker}"
            );
            let hyb_open_outcome = processor
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &hdr_hyb_open,
                    &body_hyb_open,
                    forgejo_host.clone(),
                    forgejo.base_url.clone(),
                    1_700_000_000_400,
                    hybrid_bindings.clone(),
                )
                .await
                .expect("hybrid Forgejo issue routes to canonical GitHub+Forgejo workflow");
            assert_eq!(
                hyb_open_outcome,
                WebhookProcessOutcome::Dispatched {
                    workflow_id: expected_hyb_blocker_wf.clone(),
                    workitem_kind: WorkItemKind::Delivery,
                }
            );
            let hyb_blocker_snap =
                query_workitem_snapshot(&temporal_client, &expected_hyb_blocker_wf).await;
            assert_eq!(hyb_blocker_snap.workitem_id, expected_hyb_blocker_wf);
            assert_eq!(hyb_blocker_snap.received_signals, 1);

            forgejo.close_issue("hybrid-tickets", hyb_blocker).await;
            let (hdr_hyb_closed, body_hyb_closed) = forgejo
                .wait_for_webhook(|h, v| {
                    extract_forgejo_event_type(h).as_deref() == Some("issues")
                        && v["repository"]["name"].as_str() == Some("hybrid-tickets")
                        && v["issue"]["number"].as_u64() == Some(hyb_blocker)
                        && v["action"].as_str() == Some("closed")
                })
                .await;

            let hyb_closed_outcome = processor
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &hdr_hyb_closed,
                    &body_hyb_closed,
                    forgejo_host.clone(),
                    forgejo.base_url.clone(),
                    1_700_000_000_500,
                    hybrid_bindings,
                )
                .await
                .expect("hybrid blocker close wakes dependent WorkItemWorkflow");
            assert_eq!(
                hyb_closed_outcome,
                WebhookProcessOutcome::Dispatched {
                    workflow_id: expected_hyb_blocker_wf,
                    workitem_kind: WorkItemKind::Delivery,
                }
            );

            let expected_hyb_dep_wf = format!(
                "workitem/v2/ticket/github/forgejo_local/mikeacjones%2Fcode-repo/{hyb_dep}"
            );
            let hyb_dep_snap =
                query_workitem_snapshot(&temporal_client, &expected_hyb_dep_wf).await;
            assert_eq!(hyb_dep_snap.workitem_id, expected_hyb_dep_wf);
            assert_eq!(hyb_dep_snap.received_signals, 1);
            assert!(
                hyb_dep_snap
                    .last_delivery_id
                    .as_deref()
                    .is_some_and(|id| id.ends_with(&format!(":unblock-{hyb_dep}"))),
                "expected hybrid blocker_closed wakeup delivery ID, got {:?}",
                hyb_dep_snap.last_delivery_id
            );

            // P2-5: Verify reopened blocker is STILL counted as an open blocker by
            // `ForgejoBlockerDependencyResolver` (never blindly excluded by issue number).
            forgejo.reopen_issue("forgejo-app", blocker_num).await;
            let reopened_deps = forgejo_dep_resolver
                .resolve_ready_dependents("operator", "forgejo-app", blocker_num)
                .await
                .expect("resolve dependents after blocker reopen");
            let reopened_dep = reopened_deps
                .iter()
                .find(|d| d.issue_number == dep_num)
                .expect("dependent issue still present");
            assert_eq!(
                reopened_dep.remaining_open_blockers, 1,
                "reopened blocker MUST be counted so stale close webhooks never prematurely unblock"
            );

            // P1-3: Missing Forgejo provider resolver MUST fail closed on `issues.closed` instead
            // of falling back to GitHub's default resolver!
            let missing_resolver_ledger = Arc::new(Mutex::new(
                RunsLedger::open(state_dir.join("runs-missing-resolver.db")).unwrap(),
            ));
            let missing_resolver_proc = WebhookProcessor::new(
                missing_resolver_ledger,
                Arc::new(StaticProjectsProvider::new(projects.clone())),
                Arc::new(TemporalTriggerClient::new(temporal_client.clone())),
            )
            .with_operator_login("operator");
            let missing_err = missing_resolver_proc
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &hdr_closed,
                    &body_closed,
                    forgejo_host.clone(),
                    forgejo.base_url.clone(),
                    1_700_000_000_600,
                    Vec::new(),
                )
                .await
                .expect_err("missing Forgejo dependency resolver must fail closed");
            assert!(matches!(missing_err, WebhookProcessError::Dispatch { .. }));

            // P1-4: Reciprocal authoritative Ticket tracker guard: Forgejo `issues.closed` on a
            // Forgejo Git repo whose authoritative `ticket_tracker = "github"` MUST be dropped!
            let reciprocal_projects = ProjectsConfig::from_toml_str(
                r#"
version = 1

[[projects]]
project_id = "fj-git-gh-tickets"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "github"

[[projects.repos]]
git_host = "forgejo_local"
owner = "operator"
name = "forgejo-app"
role = "primary"
"#,
            )
            .unwrap();
            let closed_json: Value = serde_json::from_slice(&body_closed).unwrap();
            let reciprocal_drop = decode_and_route_forgejo_webhook_with_bindings(
                &forgejo_host,
                &forgejo.base_url,
                "issues",
                "reciprocal-guard-1",
                1_700_000_000_650,
                &closed_json,
                &reciprocal_projects,
                &[],
                "operator",
                None,
            )
            .unwrap();
            assert!(
                matches!(
                    reciprocal_drop,
                    WebhookRouteDecision::Drop {
                        reason: WebhookDropReason::IgnoredAction { ref action, .. }
                    } if action.contains("non_authoritative_ticket_tracker:github")
                ),
                "Forgejo issues.closed must be dropped when project's authoritative tracker is GitHub, got {reciprocal_drop:?}"
            );

            // P1-1: Cross-Forgejo A/B binding isolation — a webhook arriving from `forgejo_b` MUST
            // NOT match a project whose `ticket_tracker = "forgejo_local"`, even when
            // `ticket_tracker_repository` has the exact same `<owner>/<repo>` slug!
            let forgejo_b_ledger = Arc::new(Mutex::new(
                RunsLedger::open(state_dir.join("runs-forgejo-b.db")).unwrap(),
            ));
            let forgejo_b_proc = WebhookProcessor::new(
                forgejo_b_ledger,
                Arc::new(StaticProjectsProvider::new(projects.clone())),
                Arc::new(TemporalTriggerClient::new(temporal_client.clone())),
            )
            .with_operator_login("operator");
            let cross_provider_outcome = forgejo_b_proc
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &hdr_hyb_open,
                    &body_hyb_open,
                    GitHostId::new("forgejo_b").unwrap(),
                    forgejo.base_url.clone(),
                    1_700_000_000_700,
                    Vec::new(),
                )
                .await
                .expect("cross-provider webhook drops cleanly");
            assert_eq!(
                cross_provider_outcome,
                WebhookProcessOutcome::Dropped {
                    reason: WebhookDropReason::UnenrolledOrPausedRepo
                },
                "webhook from forgejo_b MUST NOT match forgejo_local hybrid binding"
            );

            // P1-3: Unacknowledged Forgejo Project MUST be refused at webhook admission, and
            // `ProjectsConfig::from_toml_str` MUST reject Forgejo working repo with `autonomous_squash`!
            let bad_auto_toml = projects_toml.replace(
                "autonomy_mode = \"human_merge\"\noperator_acknowledged_protection_limitations = true",
                "autonomy_mode = \"autonomous_squash\"\noperator_acknowledged_protection_limitations = true",
            );
            assert!(
                ProjectsConfig::from_toml_str(&bad_auto_toml).is_err(),
                "ProjectsConfig::validate MUST reject enabled Forgejo working repo with autonomous_squash"
            );
            let unack_projects = ProjectsConfig::from_toml_str(
                &projects_toml.replace(
                    "operator_acknowledged_protection_limitations = true",
                    "operator_acknowledged_protection_limitations = false",
                ),
            )
            .expect("unacknowledged human_merge parses");
            let unack_ledger = Arc::new(Mutex::new(
                RunsLedger::open(state_dir.join("runs-unack.db")).unwrap(),
            ));
            let unack_proc = WebhookProcessor::new(
                unack_ledger,
                Arc::new(StaticProjectsProvider::new(unack_projects)),
                Arc::new(TemporalTriggerClient::new(temporal_client.clone())),
            )
            .with_operator_login("operator");
            let unack_outcome = unack_proc
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &hdr_blocker,
                    &body_blocker,
                    forgejo_host.clone(),
                    forgejo.base_url.clone(),
                    1_700_000_000_710,
                    Vec::new(),
                )
                .await
                .expect("unacknowledged Forgejo delivery drops fail-closed");
            assert_eq!(
                unack_outcome,
                WebhookProcessOutcome::Dropped {
                    reason: WebhookDropReason::UnenrolledOrPausedRepo
                },
                "unacknowledged Forgejo project MUST NOT dispatch WorkItemWorkflow"
            );

            // P1-2, P1-6, P1-7 & P2-1: Context fetcher fail-closed regressions:
            // - Unknown `open_blocker_count: None` returns RETRYABLE ActivityError (never 0)
            // - `TicketTrackerError::RateLimited` returns RETRYABLE ActivityError
            // - Missing `projects.toml` on non-GitHub worker returns NON-RETRYABLE ActivityError
            // - Non-default `base_branch` that doesn't exist in mirror does NOT silently use `main`
            let mut unknown_map: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>> = BTreeMap::new();
            unknown_map.insert(
                TicketTrackerId::new("forgejo_local").unwrap(),
                Arc::new(UnknownBlockerCountTracker {
                    id: TicketTrackerId::new("forgejo_local").unwrap(),
                    fail_rate_limited: false,
                }),
            );
            let unknown_fetcher = LiveWorkItemContextFetcher::new_multi_provider(
                state_dir.clone(),
                Arc::clone(&ledger),
                None,
                git_hosts_map.clone(),
                unknown_map,
            );
            let unknown_err = unknown_fetcher
                .fetch_workitem_context(FetchWorkItemContextInput {
                    workitem_id: expected_blocker_wf.clone(),
                    project_id: "forgejo-proj".into(),
                    owner: "operator".into(),
                    repo: "forgejo-app".into(),
                    issue_number: blocker_num,
                    base_branch: "main".into(),
                    branch_prefix: "tsf/".into(),
                })
                .await
                .expect_err("open_blocker_count=None must fail closed");
            assert!(
                format!("{unknown_err:?}").contains("open_blocker_count"),
                "expected open_blocker_count error, got {unknown_err:?}"
            );

            let mut rl_map: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>> = BTreeMap::new();
            rl_map.insert(
                TicketTrackerId::new("forgejo_local").unwrap(),
                Arc::new(UnknownBlockerCountTracker {
                    id: TicketTrackerId::new("forgejo_local").unwrap(),
                    fail_rate_limited: true,
                }),
            );
            let rl_fetcher = LiveWorkItemContextFetcher::new_multi_provider(
                state_dir.clone(),
                Arc::clone(&ledger),
                None,
                git_hosts_map.clone(),
                rl_map,
            );
            let rl_err = rl_fetcher
                .fetch_workitem_context(FetchWorkItemContextInput {
                    workitem_id: expected_blocker_wf.clone(),
                    project_id: "forgejo-proj".into(),
                    owner: "operator".into(),
                    repo: "forgejo-app".into(),
                    issue_number: blocker_num,
                    base_branch: "main".into(),
                    branch_prefix: "tsf/".into(),
                })
                .await
                .expect_err("RateLimited must propagate retryable ActivityError");
            assert!(
                format!("{rl_err:?}").contains("rate limited"),
                "expected rate limited error, got {rl_err:?}"
            );

            let non_default_branch_fetcher = LiveWorkItemContextFetcher::new_multi_provider(
                state_dir.clone(),
                Arc::clone(&ledger),
                None,
                git_hosts_map.clone(),
                trackers_map.clone(),
            );
            let non_default_err = non_default_branch_fetcher
                .fetch_workitem_context(FetchWorkItemContextInput {
                    workitem_id: expected_blocker_wf.clone(),
                    project_id: "forgejo-proj".into(),
                    owner: "operator".into(),
                    repo: "forgejo-app".into(),
                    issue_number: blocker_num,
                    base_branch: "release/nonexistent".into(),
                    branch_prefix: "tsf/".into(),
                })
                .await
                .expect_err("non-default base_branch must NOT silently substitute main SHA");
            assert!(
                format!("{non_default_err:?}").contains("release/nonexistent"),
                "expected release/nonexistent error, got {non_default_err:?}"
            );

            let empty_dir = TempDir::new().unwrap();
            let missing_cfg_fetcher = LiveWorkItemContextFetcher::new_multi_provider(
                empty_dir.path().to_path_buf(),
                Arc::clone(&ledger),
                None,
                git_hosts_map,
                trackers_map,
            );
            let missing_cfg_err = missing_cfg_fetcher
                .fetch_workitem_context(FetchWorkItemContextInput {
                    workitem_id: expected_blocker_wf,
                    project_id: "forgejo-proj".into(),
                    owner: "operator".into(),
                    repo: "forgejo-app".into(),
                    issue_number: blocker_num,
                    base_branch: "main".into(),
                    branch_prefix: "tsf/".into(),
                })
                .await
                .expect_err("missing projects.toml on multi-provider worker must fail closed");
            assert!(
                format!("{missing_cfg_err:?}").contains("projects.toml"),
                "expected missing projects.toml error, got {missing_cfg_err:?}"
            );

            worker_shutdown();
            runner_shutdown();
            let _ = worker_task.await;
            let _ = runner_task.await;
            Ok::<(), String>(())
        })
        .await;

    env.shutdown().await.expect("shutdown ephemeral Temporal server");
    test_result.expect("P4H live Forgejo -> Temporal WorkItemWorkflow E2E");
}
