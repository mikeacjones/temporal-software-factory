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
use tsf_activities::explore::{
    ExploreContextFetcher, ExploreEffectsPublisher, LiveExploreContextFetcher,
    LiveExploreEffectsPublisher,
};
use tsf_activities::implement::{
    ImplementEffectsPublisher, LiveImplementEffectsPublisher, LiveWorkItemContextFetcher,
    WorkItemContextFetcher,
};
use tsf_activities::review::{
    LiveReviewContextFetcher, LiveReviewEffectsPublisher, ReviewContextFetcher,
    ReviewEffectsPublisher,
};
use tsf_activities::rework::{LiveReworkContextFetcher, ReworkContextFetcher};
use tsf_activities::runner_common::{
    MirrorRunSyncParams, sync_bare_mirror_for_run_with_host,
};
use tsf_activities::webhook::{
    BlockerDependencyResolver, ForgejoBlockerDependencyResolver, StaticProjectsProvider,
    TemporalTriggerClient, WebhookProcessError, WebhookProcessOutcome, WebhookProcessor,
    WebhookTriggerClient,
};
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::forgejo_client::{
    ForgejoClient, ForgejoCreatePullRequest, ForgejoIssueDependencyRef,
};
use tsf_adapters::forgejo_git_host::ForgejoGitHost;
use tsf_adapters::forgejo_ticket_tracker::ForgejoTicketTracker;
use tsf_adapters::forgejo_webhook::{
    decode_and_route_forgejo_webhook_with_bindings, extract_forgejo_event_type,
};
use tsf_adapters::git_host::GitHost;
use tsf_adapters::git_mirror::{BareMirrorStore, CheckoutStreamRequest};
use tsf_adapters::keychain::{FactoryKeychain, SecretStore};
use tsf_adapters::ledger::{RunsLedger, WebhookDeliveryRow};
use tsf_adapters::ticket_tracker::{
    AuthorizedTicketPlan, BoxTicketTrackerFuture, DependencySnapshot, PlanReceipt, TicketSnapshot,
    TicketTracker, TicketTrackerError, TicketUpdate,
};
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{ProjectsConfig, RunnerPool, TicketTrackerAdapterKind};
use tsf_policy::explore::ExploreTriggerMode;
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::harness::{HarnessKind, UsageStats};
use tsf_policy::id::RunId;
use tsf_policy::identity::{GitHostId, TicketRef, TicketTrackerId};
use tsf_policy::implement::render_draft_pr_body_for_tracker;
use tsf_policy::mcp::{
    CodeChangeProposal, ExploreOutcome, ExploreProposal, NeedsClarificationProposal,
    ReviewVerdictProposal, RunProposal,
};
use tsf_policy::trigger::{AuthorityContext, PublicationReceipt};
use tsf_policy::webhook::{WebhookDropReason, WebhookRouteDecision};
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    CiHealthKind, ExecuteAgentRunInput, ExecuteAgentRunOutput, ExploreEffectKind,
    FetchExploreContextInput, FetchReviewContextInput, FetchWorkItemContextInput,
    ImplementEffectKind, PersistBrakeOutcomeInput, PublishBrakeInput, PublishCheckEffectsInput,
    PublishExploreEffectsInput, PublishImplementEffectsInput, PublishReviewEffectsInput,
    ReviewEffectKind,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
};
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
max_scheduled_runs_per_day = 4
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
        .with_implement_publisher(
            Arc::clone(&live_implement_publisher) as Arc<dyn ImplementEffectsPublisher>,
        );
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

            // P1-2 & P1-4: Verify cold bare-mirror sync against PRIVATE Forgejo 11 repo resolves
            // remote URL + scoped Forgejo token from `projects.toml` + `host.toml` +
            // `FactoryKeychain::in_dir` AND stores the mirror under the provider-namespaced path
            // `mirrors/_hosts/forgejo_local/operator__forgejo-app.git`!
            let live_head_for_mirror = client
                .get_branch("operator", "forgejo-app", "main", AuthorityContext::Factory)
                .await
                .expect("live main branch")
                .commit
                .id;
            let mirror_sync_out = sync_bare_mirror_for_run_with_host(
                MirrorRunSyncParams {
                    state_dir: &state_dir,
                    github_client: None,
                    git_remote_base_url: None,
                    owner: "operator",
                    repo: "forgejo-app",
                    target_sha: &live_head_for_mirror,
                    extra_refspecs: &[],
                },
                Some(&forgejo_host_id),
            )
            .await
            .expect("sync_bare_mirror_for_run_with_host activity ok");
            assert!(
                mirror_sync_out.is_ok(),
                "cold private Forgejo bare mirror sync MUST succeed via host.toml + keychain, got {mirror_sync_out:?}"
            );
            let mirrors_check = BareMirrorStore::in_state_dir(&state_dir);
            let namespaced_mirror = mirrors_check
                .repo_mirror_path_for_host(&forgejo_host_id, "operator", "forgejo-app")
                .unwrap();
            assert!(
                namespaced_mirror.exists() && namespaced_mirror.to_string_lossy().contains("_hosts/forgejo_local"),
                "Forgejo mirror MUST live under provider-namespaced path, got {}",
                namespaced_mirror.display()
            );
            // Round-8 P1-1: Verify provider-qualified mirror reads & tar checkout streaming work
            // directly against the provider-namespaced Forgejo bare mirror!
            let resolved_sha = mirrors_check
                .resolve_commit_sha_for_host(&forgejo_host_id, "operator", "forgejo-app", "HEAD")
                .expect("resolve_commit_sha_for_host on Forgejo mirror");
            assert_eq!(resolved_sha, live_head_for_mirror);
            let mut tar_buf = Vec::new();
            let tar_summary = mirrors_check
                .stream_checkout_tar_for_host(
                    &forgejo_host_id,
                    &CheckoutStreamRequest {
                        owner: "operator".into(),
                        repo: "forgejo-app".into(),
                        commit_sha: live_head_for_mirror.clone(),
                        extra_shas: Vec::new(),
                        extra_refs: Vec::new(),
                        workspace_dir_name: Some("forgejo-app".into()),
                        remote_url: None,
                    },
                    &mut tar_buf,
                )
                .expect("stream_checkout_tar_for_host on Forgejo mirror");
            assert_eq!(tar_summary.commit_sha, live_head_for_mirror);
            assert!(!tar_buf.is_empty(), "streamed Forgejo checkout tar must be non-empty");

            // Round-8 P1-8: Verify scheduled Explore enumerates live Forgejo `tsf:intake` tickets
            // via `TicketTracker::list_open_tickets` (zero GitHub client)!
            let sched_intake_num = forgejo
                .create_issue(
                    "forgejo-app",
                    "Scheduled Explore Forgejo Intake",
                    "Should be picked by fetch_scheduled_explore_target.",
                )
                .await;
            let intake_ids = client
                .ensure_label_ids(
                    "operator",
                    "forgejo-app",
                    &["tsf:intake".to_string()],
                    AuthorityContext::Factory,
                )
                .await
                .expect("ensure tsf:intake");
            client
                .add_issue_labels(
                    "operator",
                    "forgejo-app",
                    sched_intake_num,
                    &intake_ids,
                    AuthorityContext::Factory,
                )
                .await
                .expect("label scheduled intake issue");
            let explore_fetcher = LiveExploreContextFetcher::new_multi_provider(
                state_dir.clone(),
                Arc::clone(&ledger),
                None,
                git_hosts_map.clone(),
                trackers_map.clone(),
            );
            let sched_target = explore_fetcher
                .fetch_scheduled_explore_target(
                    tsf_workflows::activities::FetchScheduledExploreTargetInput {
                        run_id: RunId::from_parts(1_700_000_000_164, 19),
                        project_id: "forgejo-proj".into(),
                        owner: "operator".into(),
                        repo: "forgejo-app".into(),
                        schedule_name: "nightly-intake".into(),
                        prompt_file: String::new(),
                        pool: RunnerPool::LinuxStandard,
                        schedule_ticket_policy: None,
                        manual_trigger: true,
                        now_ms: 1_700_000_000_164,
                    },
                )
                .await
                .expect("scheduled Explore target fetch on live Forgejo 11");
            assert_eq!(
                sched_target.target_issue_number,
                Some(sched_intake_num),
                "scheduled Explore MUST select live Forgejo tsf:intake ticket via TicketTracker::list_open_tickets, got {sched_target:?}"
            );

            // P1-5: Verify REAL multi-provider `LiveExploreContextFetcher` + `LiveExploreEffectsPublisher`
            // (zero GitHub client) read and publish Explore findings directly onto live Forgejo 11!
            let explore_fetcher = LiveExploreContextFetcher::new_multi_provider(
                state_dir.clone(),
                Arc::clone(&ledger),
                None,
                git_hosts_map.clone(),
                trackers_map.clone(),
            );
            let explore_ctx = explore_fetcher
                .fetch_explore_context(FetchExploreContextInput {
                    workitem_id: expected_blocker_wf.clone(),
                    project_id: "forgejo-proj".into(),
                    owner: "operator".into(),
                    repo: "forgejo-app".into(),
                    issue_number: blocker_num,
                    base_branch: "main".into(),
                    mode: ExploreTriggerMode::PreCodeSynthesis,
                    operator_login: "operator".into(),
                })
                .await
                .expect("Explore context fetch on live Forgejo 11");
            assert_eq!(explore_ctx.issue_title, "Blocker issue");
            let explore_pub = LiveExploreEffectsPublisher::new_multi_provider(
                state_dir.clone(),
                Arc::clone(&ledger),
                None,
                None,
                trackers_map.clone(),
            );
            let explore_out = explore_pub
                .publish_explore_effects(PublishExploreEffectsInput {
                    run_id: RunId::from_parts(1_700_000_000_165, 11),
                    workitem_id: expected_blocker_wf.clone(),
                    project_id: "forgejo-proj".into(),
                    owner: "operator".into(),
                    repo: "forgejo-app".into(),
                    issue_number: blocker_num,
                    epoch_id: 1,
                    pool: RunnerPool::LinuxStandard,
                    harness: Some(HarnessKind::Agy),
                    model: Some("gemini-4-neon-high".into()),
                    duration_ms: 15,
                    num_turns: 1,
                    started_at_ms: 1_700_000_000_165,
                    finished_at_ms: 1_700_000_000_180,
                    usage: UsageStats::default(),
                    discoveries_recorded: 0,
                    effect: ExploreEffectKind::Proposal {
                        proposal: Box::new(ExploreProposal {
                            outcome: ExploreOutcome::ReadyWithFindings,
                            findings_md: "Verified Forgejo Explore contract path.".into(),
                            close_reason: None,
                            repro_cmd: None,
                            contract: None,
                        }),
                        mode: ExploreTriggerMode::PreCodeSynthesis,
                        explore_auto_ready: false,
                        has_tsf_intake_label: false,
                        has_tsf_ready_label: true,
                        prompt_rev: 1,
                        issue_body_sha256: explore_ctx.issue_body_sha256.clone(),
                        base_sha: explore_ctx.base_sha.clone(),
                        operator_login: "operator".into(),
                    },
                })
                .await
                .expect("Explore effects publish on live Forgejo 11");
            assert!(explore_out.comment_id.is_some());

            // P1-6: Verify REAL multi-provider `LiveReviewContextFetcher` + `LiveReviewEffectsPublisher`
            // (zero GitHub client) publish `tsf/automated-review` onto a real Forgejo 11 PR so
            // BOTH required `human_merge` contexts (`tsf/check` + `tsf/automated-review`) succeed!
            // Create a feature branch + commit + PR on live Forgejo 11 via REST API.
            let file_resp = forgejo
                .http
                .post(format!(
                    "{}/api/v1/repos/operator/forgejo-app/contents/review-test.txt",
                    forgejo.base_url
                ))
                .header("Authorization", format!("token {}", forgejo.factory_token))
                .json(&json!({
                    "branch": "main",
                    "new_branch": "tsf/p4h-review-branch",
                    "content": "aGVsbG8K",
                    "message": "add review-test.txt"
                }))
                .send()
                .await
                .expect("create feature branch commit on Forgejo");
            assert!(file_resp.status().is_success(), "create file failed: {}", file_resp.status());
            let fj_pr = client
                .create_pull_request(
                    "operator",
                    "forgejo-app",
                    &ForgejoCreatePullRequest {
                        title: "WIP: P4H review verification PR".into(),
                        body: format!("<!-- tsf-workitem: issue/{blocker_num} -->\nCloses #{blocker_num}"),
                        head: "tsf/p4h-review-branch".into(),
                        base: "main".into(),
                    },
                    AuthorityContext::Factory,
                )
                .await
                .expect("create PR on live Forgejo 11");
            let review_fetcher = LiveReviewContextFetcher::new_multi_provider(
                state_dir.clone(),
                None,
                git_hosts_map.clone(),
                trackers_map.clone(),
            );
            let rev_ctx = review_fetcher
                .fetch_review_context(FetchReviewContextInput {
                    workitem_id: expected_blocker_wf.clone(),
                    project_id: "forgejo-proj".into(),
                    owner: "operator".into(),
                    repo: "forgejo-app".into(),
                    git_host: Some("forgejo_local".into()),
                    pr_number: fj_pr.number,
                    kind: WorkItemKind::Delivery,
                    issue_number: Some(blocker_num),
                    base_sha_hint: Some(fj_pr.base.sha.clone()),
                    head_sha_hint: Some(fj_pr.head.sha.clone()),
                })
                .await
                .expect("FetchReviewContext on live Forgejo 11 PR");
            assert_eq!(rev_ctx.head_sha, fj_pr.head.sha);
            // Round-8 P1-4: Real Forgejo PR metadata (head/base branches, title, draft state)!
            assert_eq!(rev_ctx.head_branch, "tsf/p4h-review-branch");
            assert_eq!(rev_ctx.base_branch, "main");
            assert_eq!(rev_ctx.pr_title, "WIP: P4H review verification PR");
            assert!(
                rev_ctx.pr_is_draft,
                "WIP: Forgejo PR MUST report pr_is_draft=true in FetchReviewContext"
            );
            let review_pub = LiveReviewEffectsPublisher::new_multi_provider(
                state_dir.clone(),
                Arc::clone(&ledger),
                None,
                None,
                git_hosts_map.clone(),
                trackers_map.clone(),
            );
            let rev_out = review_pub
                .publish_review_effects(PublishReviewEffectsInput {
                    run_id: RunId::from_parts(1_700_000_000_170, 22),
                    workitem_id: expected_blocker_wf.clone(),
                    project_id: "forgejo-proj".into(),
                    owner: "operator".into(),
                    repo: "forgejo-app".into(),
                    git_host: Some("forgejo_local".into()),
                    pr_number: fj_pr.number,
                    issue_number: Some(blocker_num),
                    kind: WorkItemKind::Delivery,
                    base_sha: fj_pr.base.sha.clone(),
                    head_sha: fj_pr.head.sha.clone(),
                    epoch_id: 1,
                    pool: RunnerPool::LinuxStandard,
                    harness: Some(HarnessKind::Codex),
                    model: Some("gpt-6.3-astra".into()),
                    duration_ms: 20,
                    started_at_ms: 1_700_000_000_170,
                    finished_at_ms: 1_700_000_000_190,
                    usage: UsageStats::default(),
                    effect: ReviewEffectKind::Verdict {
                        verdict: ReviewVerdictProposal {
                            blocking: Vec::new(),
                            judgement_calls: Vec::new(),
                        },
                        handoff_to_human_review: true,
                        operator_login: "operator".into(),
                    },
                })
                .await
                .expect("PublishReviewEffects on live Forgejo 11 PR");
            assert_eq!(rev_out.conclusion, Some(CheckRunConclusion::Success));
            // Round-8 P1-5: Verify Forgejo PR was genuinely undrafted (`WIP:` stripped)!
            assert!(
                rev_out.undrafted,
                "handoff_to_human_review MUST undraft WIP: Forgejo PR"
            );
            assert!(
                rev_out.review_requested,
                "handoff_to_human_review MUST request reviewer 'operator' on live Forgejo PR"
            );
            let pr_after_handoff = client
                .get_pull_request("operator", "forgejo-app", fj_pr.number, AuthorityContext::Factory)
                .await
                .expect("refetch Forgejo PR after handoff");
            assert!(
                !pr_after_handoff.draft && !pr_after_handoff.title.starts_with("WIP:"),
                "Forgejo PR MUST be undrafted after human review handoff, got title='{}' draft={}",
                pr_after_handoff.title,
                pr_after_handoff.draft
            );
            assert!(
                pr_after_handoff
                    .requested_reviewers
                    .iter()
                    .any(|u| u.effective_login().eq_ignore_ascii_case("operator")),
                "Forgejo PR MUST list 'operator' in requested_reviewers, got {:?}",
                pr_after_handoff.requested_reviewers
            );

            // Round-9 P1-7: Decoupled Forgejo Git host (`forgejo_code`) + separate Ticket tracker
            // (`forgejo_tickets`, with NO tracker named `forgejo_code`) MUST publish standalone PR
            // discussion updates directly via `GitHost::publish_pr_discussion_update`!
            let decoupled_dir = TempDir::new().expect("decoupled tempdir");
            std::fs::write(
                decoupled_dir.path().join("projects.toml"),
                r#"
version = 1

[[projects]]
project_id = "decoupled-proj"
enabled = true
autonomy_mode = "human_merge"
operator_acknowledged_protection_limitations = true
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"
ticket_tracker = "forgejo_tickets"

[[projects.repos]]
git_host = "forgejo_code"
owner = "operator"
name = "forgejo-app"
role = "primary"
"#,
            )
            .expect("write decoupled projects.toml");
            let mut decoupled_git_hosts: BTreeMap<GitHostId, Arc<dyn GitHost>> = BTreeMap::new();
            let code_host_id = GitHostId::new("forgejo_code").unwrap();
            decoupled_git_hosts.insert(
                code_host_id.clone(),
                Arc::new(ForgejoGitHost::new(code_host_id, Arc::clone(&client))),
            );
            let decoupled_pub = LiveImplementEffectsPublisher::new_multi_provider(
                decoupled_dir.path().to_path_buf(),
                Arc::clone(&ledger),
                None,
                Arc::new(FactoryKeychain::in_dir(decoupled_dir.path())),
                "unused".into(),
                "TSF".into(),
                "tsf@example.test".into(),
                None,
                None,
                None,
                decoupled_git_hosts,
                BTreeMap::new(),
            );
            let decoupled_out = decoupled_pub
                .publish_implement_effects(PublishImplementEffectsInput {
                    run_id: RunId::from_parts(1_700_000_000_172, 44),
                    workitem_id: format!(
                        "workitem/v2/pr/forgejo_code/operator%2Fforgejo-app/{}",
                        fj_pr.number
                    ),
                    project_id: "decoupled-proj".into(),
                    owner: "operator".into(),
                    repo: "forgejo-app".into(),
                    issue_number: fj_pr.number,
                    epoch_id: 1,
                    pool: RunnerPool::LinuxStandard,
                    task_role: None,
                    harness: None,
                    model: None,
                    duration_ms: 1,
                    started_at_ms: 1,
                    finished_at_ms: 2,
                    usage: UsageStats::default(),
                    effect: ImplementEffectKind::OperatorPaused {
                        pr_number: Some(fj_pr.number),
                    },
                })
                .await
                .expect("standalone Forgejo PR discussion MUST succeed via GitHost even when git_host != ticket_tracker");
            assert!(
                decoupled_out.pinned_comment_id.is_some(),
                "standalone Forgejo PR discussion update must publish pinned status via GitHost"
            );

            // Round-9 P1-5: Verify production-style `ticket_trackers` registry containing
            // `TicketTrackerId::github()` routes scheduled Explore via `TicketTracker::list_open_tickets`
            // (paired with Matrix 1 conformance testing `GitHubTicketTracker::list_open_tickets` directly)!
            struct StubRegisteredGithubTracker;
            impl TicketTracker for StubRegisteredGithubTracker {
                fn tracker_id(&self) -> &TicketTrackerId {
                    static ID: std::sync::OnceLock<TicketTrackerId> = std::sync::OnceLock::new();
                    ID.get_or_init(TicketTrackerId::github)
                }
                fn ticket_web_url(&self, repository: &str, ticket_id: &str) -> String {
                    format!("https://github.com/{repository}/issues/{ticket_id}")
                }
                fn read<'a>(
                    &'a self,
                    ticket: &'a TicketRef,
                ) -> BoxTicketTrackerFuture<'a, TicketSnapshot> {
                    let ticket = ticket.clone();
                    Box::pin(async move {
                        Ok(TicketSnapshot {
                            ticket,
                            repository: None,
                            title: "Scheduled GitHub Intake".into(),
                            body: "GitHub intake body".into(),
                            state: "open".into(),
                            labels: vec!["tsf:intake".into()],
                            comments: Vec::new(),
                            open_blocker_count: Some(0),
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
                ) -> BoxTicketTrackerFuture<'a, tsf_policy::trigger::PublicationReceipt> {
                    Box::pin(async { Err(TicketTrackerError::Configuration("unused".into())) })
                }
                fn list_open_tickets<'a>(
                    &'a self,
                    repository: &'a tsf_policy::identity::RepositoryRef,
                ) -> BoxTicketTrackerFuture<'a, Vec<TicketSnapshot>> {
                    let repo_clone = repository.clone();
                    Box::pin(async move {
                        Ok(vec![TicketSnapshot {
                            ticket: TicketRef {
                                tracker: TicketTrackerId::github(),
                                ticket_id: format!("{}#55", repo_clone.repository),
                                display_key: "#55".into(),
                                web_url: Some(format!(
                                    "https://github.com/{}/issues/55",
                                    repo_clone.repository
                                )),
                            },
                            repository: Some(repo_clone),
                            title: "Scheduled GitHub Intake".into(),
                            body: "GitHub intake body".into(),
                            state: "open".into(),
                            labels: vec!["tsf:intake".into()],
                            comments: Vec::new(),
                            open_blocker_count: Some(0),
                        }])
                    })
                }
            }
            let gh_sched_dir = TempDir::new().expect("gh sched tempdir");
            std::fs::write(
                gh_sched_dir.path().join("projects.toml"),
                r#"
version = 1

[[projects]]
project_id = "gh-sched-proj"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = true
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "gh-app"
role = "primary"
"#,
            )
            .expect("write gh sched projects.toml");
            // Seed a tiny bare mirror with HEAD so `fetch_explore_context` resolves base_sha cleanly.
            let gh_mirror_path = BareMirrorStore::in_state_dir(gh_sched_dir.path())
                .repo_mirror_path("mikeacjones", "gh-app")
                .unwrap();
            std::fs::create_dir_all(gh_mirror_path.parent().unwrap()).unwrap();
            let tmp_src = TempDir::new().unwrap();
            let _ = Command::new("git").args(["init", "-b", "main"]).current_dir(tmp_src.path()).output();
            std::fs::write(tmp_src.path().join("README.md"), "hi\n").unwrap();
            let _ = Command::new("git").args(["add", "."]).current_dir(tmp_src.path()).output();
            let _ = Command::new("git")
                .args(["-c", "user.name=T", "-c", "user.email=t@t", "commit", "-m", "init"])
                .current_dir(tmp_src.path())
                .output();
            let _ = Command::new("git")
                .args(["clone", "--bare", tmp_src.path().to_str().unwrap(), gh_mirror_path.to_str().unwrap()])
                .output();

            let mut gh_trackers: BTreeMap<TicketTrackerId, Arc<dyn TicketTracker>> = BTreeMap::new();
            gh_trackers.insert(
                TicketTrackerId::github(),
                Arc::new(StubRegisteredGithubTracker),
            );
            let gh_explore_fetcher = LiveExploreContextFetcher::new_multi_provider(
                gh_sched_dir.path().to_path_buf(),
                Arc::clone(&ledger),
                None,
                BTreeMap::new(),
                gh_trackers,
            );
            let gh_sched_out = gh_explore_fetcher
                .fetch_scheduled_explore_target(
                    tsf_workflows::activities::FetchScheduledExploreTargetInput {
                        run_id: RunId::from_parts(1_700_000_000_173, 55),
                        project_id: "gh-sched-proj".into(),
                        owner: "mikeacjones".into(),
                        repo: "gh-app".into(),
                        schedule_name: "nightly-gh".into(),
                        prompt_file: String::new(),
                        pool: RunnerPool::LinuxStandard,
                        schedule_ticket_policy: None,
                        manual_trigger: true,
                        now_ms: 1_700_000_000_173,
                    },
                )
                .await
                .expect("production-style GitHubTicketTracker scheduled Explore must succeed");
            assert_eq!(
                gh_sched_out.target_issue_number,
                Some(55),
                "registered GitHub TicketTracker::list_open_tickets MUST select GitHub tsf:intake issue #55"
            );

            // Round-8 P1-7: Verify multi-provider `LiveReworkContextFetcher::new_multi_provider`
            // (zero GitHub client) fetches real Forgejo PR + ticket context cleanly!
            let rework_fetcher = LiveReworkContextFetcher::new_multi_provider(
                state_dir.clone(),
                Arc::clone(&ledger),
                None,
                git_hosts_map.clone(),
                trackers_map.clone(),
            );
            let rework_ctx = rework_fetcher
                .fetch_rework_context(tsf_workflows::activities::FetchReworkContextInput {
                    workitem_id: expected_blocker_wf.clone(),
                    project_id: "forgejo-proj".into(),
                    owner: "operator".into(),
                    repo: "forgejo-app".into(),
                    pr_number: fj_pr.number,
                    kind: WorkItemKind::Delivery,
                    issue_number: Some(blocker_num),
                    epoch_id: 1,
                    attempt_in_epoch: 1,
                    max_attempts_in_epoch: 3,
                    head_sha_hint: Some(fj_pr.head.sha.clone()),
                    base_sha_hint: Some(fj_pr.base.sha.clone()),
                    branch_name_hint: None,
                    trigger: tsf_workflows::activities::ReworkTriggerSpec::CheckFailed {
                        check_run_id: "check-forgejo-1".into(),
                        failing_step: "unit-tests".into(),
                        exit_code: Some(1),
                        excerpt: "assert failed".into(),
                    },
                    rework_mode: Default::default(),
                })
                .await
                .expect("LiveReworkContextFetcher on live Forgejo 11 PR + ticket");
            assert_eq!(rework_ctx.head_branch, "tsf/p4h-review-branch");
            assert_eq!(rework_ctx.base_branch, "main");
            assert!(
                rework_ctx.prompt_packet_md.contains("Blocker issue"),
                "Forgejo Rework prompt packet MUST contain originating Forgejo ticket title"
            );

            // Round-11 P1-1 & P1-2: Companion A -> B race with intervening mirror refresh MUST
            // reject certification AND MUST NOT hand off the primary PR before companion checks!
            {
                let race_dir = TempDir::new().expect("companion race tempdir");
                std::fs::write(
                    race_dir.path().join("projects.toml"),
                    r#"
version = 1

[[projects]]
project_id = "comp-race-proj"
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

[[projects.repos]]
git_host = "forgejo_local"
owner = "operator"
name = "forgejo-app"
role = "primary"

[[projects.repos]]
git_host = "forgejo_local"
owner = "operator"
name = "hybrid-tickets"
role = "companion_working"
"#,
                )
                .expect("write comp-race projects.toml");
                // Create matching feature branch + open PR on companion repo `operator/hybrid-tickets` at commit B!
                let comp_file_resp = forgejo
                    .http
                    .post(format!(
                        "{}/api/v1/repos/operator/hybrid-tickets/contents/comp-b.txt",
                        forgejo.base_url
                    ))
                    .header("Authorization", format!("token {}", forgejo.factory_token))
                    .json(&json!({
                        "branch": "main",
                        "new_branch": "tsf/p4h-review-branch",
                        "content": "Y29tcC1iCg==",
                        "message": "companion commit B"
                    }))
                    .send()
                    .await
                    .expect("create companion branch commit B");
                assert!(comp_file_resp.status().is_success());
                let comp_pr = client
                    .create_pull_request(
                        "operator",
                        "hybrid-tickets",
                        &ForgejoCreatePullRequest {
                            title: "WIP: Companion PR at B".into(),
                            body: "Companion PR".into(),
                            head: "tsf/p4h-review-branch".into(),
                            base: "main".into(),
                        },
                        AuthorityContext::Factory,
                    )
                    .await
                    .expect("create companion PR on live Forgejo 11");
                // Persist a review snapshot recording stale commit A (`1111...`) while live PR is at B!
                let mut stale_comp_map = BTreeMap::new();
                stale_comp_map.insert(
                    "forgejo_local/operator/hybrid-tickets".to_string(),
                    "1111111111111111111111111111111111111111".to_string(),
                );
                tsf_activities::runner_common::write_reviewed_companion_shas_atomic(
                    race_dir.path(),
                    "review",
                    &expected_blocker_wf,
                    &fj_pr.head.sha,
                    &stale_comp_map,
                )
                .expect("persist stale companion snapshot A");
                let race_pub = LiveReviewEffectsPublisher::new_multi_provider(
                    race_dir.path().to_path_buf(),
                    Arc::clone(&ledger),
                    None,
                    None,
                    git_hosts_map.clone(),
                    trackers_map.clone(),
                );
                let race_err = race_pub
                    .publish_review_effects(PublishReviewEffectsInput {
                        run_id: RunId::from_parts(1_700_000_000_174, 88),
                        workitem_id: expected_blocker_wf.clone(),
                        project_id: "comp-race-proj".into(),
                        owner: "operator".into(),
                        repo: "forgejo-app".into(),
                        git_host: None,
                        pr_number: fj_pr.number,
                        issue_number: Some(blocker_num),
                        kind: WorkItemKind::Delivery,
                        base_sha: fj_pr.base.sha.clone(),
                        head_sha: fj_pr.head.sha.clone(),
                        epoch_id: 1,
                        pool: RunnerPool::LinuxStandard,
                        harness: Some(HarnessKind::Codex),
                        model: Some("gpt-6.3-astra".into()),
                        duration_ms: 10,
                        started_at_ms: 1_700_000_000_174,
                        finished_at_ms: 1_700_000_000_184,
                        usage: UsageStats::default(),
                        effect: ReviewEffectKind::Verdict {
                            verdict: ReviewVerdictProposal {
                                blocking: Vec::new(),
                                judgement_calls: Vec::new(),
                            },
                            handoff_to_human_review: true,
                            operator_login: "operator".into(),
                        },
                    })
                    .await
                    .expect_err("companion head SHA A -> B race MUST fail closed before certifying B");
                assert!(
                    format!("{race_err:?}").contains("head SHA moved"),
                    "expected companion head SHA mismatch error, got {race_err:?}"
                );
                // Verify companion PR commit B did NOT receive `tsf/automated-review`!
                let comp_statuses = client
                    .list_commit_statuses(
                        "operator",
                        "hybrid-tickets",
                        &comp_pr.head.sha,
                        AuthorityContext::Factory,
                    )
                    .await
                    .expect("list companion statuses");
                assert!(
                    !comp_statuses.iter().any(|s| s.context == "tsf/automated-review"),
                    "moved companion commit B MUST NOT receive tsf/automated-review status, got {comp_statuses:?}"
                );

                // Round-12 P1-2: Deferred `HandoffToHumanReview` MUST ALSO fail closed on moved
                // companion head SHA BEFORE undrafting primary PR!
                let deferred_err = race_pub
                    .publish_review_effects(PublishReviewEffectsInput {
                        run_id: RunId::from_parts(1_700_000_000_185, 89),
                        workitem_id: expected_blocker_wf.clone(),
                        project_id: "comp-race-proj".into(),
                        owner: "operator".into(),
                        repo: "forgejo-app".into(),
                        git_host: None,
                        pr_number: fj_pr.number,
                        issue_number: Some(blocker_num),
                        kind: WorkItemKind::Delivery,
                        base_sha: fj_pr.base.sha.clone(),
                        head_sha: fj_pr.head.sha.clone(),
                        epoch_id: 1,
                        pool: RunnerPool::LinuxStandard,
                        harness: Some(HarnessKind::Codex),
                        model: Some("gpt-6.3-astra".into()),
                        duration_ms: 10,
                        started_at_ms: 1_700_000_000_185,
                        finished_at_ms: 1_700_000_000_195,
                        usage: UsageStats::default(),
                        effect: ReviewEffectKind::HandoffToHumanReview {
                            operator_login: "operator".into(),
                            summary_note: Some("Deferred handoff".into()),
                        },
                    })
                    .await
                    .expect_err("deferred HandoffToHumanReview MUST fail closed on moved companion head SHA");
                assert!(
                    format!("{deferred_err:?}").contains("head SHA moved"),
                    "expected deferred handoff companion head SHA error, got {deferred_err:?}"
                );

                // Round-13 P1-1:
                // (a) Stage 1-only execution (`AdversarialEffectKind::Stage1Outcome`) ONLY verifies
                //     the primary PR: it MUST SUCCEED publishing `tsf/adversarial-verify` on primary
                //     while WITHHOLDING unverified certification from companion PR commit B!
                // (b) Stage 2 execution (`AdversarialEffectKind::Stage2Outcome`) with NO persisted
                //     adversarial companion snapshot MUST FAIL CLOSED and NEVER certify comp_pr!
                use tsf_activities::adversarial::{
                    AdversarialEffectsPublisher as _, AdversarialPublisherConfig,
                    LiveAdversarialEffectsPublisher,
                };
                use tsf_workflows::activities::{
                    AdversarialEffectKind, ExecuteAdversarialStage1Output,
                    PublishAdversarialEffectsInput,
                };
                let adv_publisher_no_snap = LiveAdversarialEffectsPublisher::new(
                    AdversarialPublisherConfig {
                        ledger: Arc::clone(&ledger),
                        github: None,
                        ops_sink: None,
                    },
                )
                .with_state_dir(race_dir.path().to_path_buf())
                .with_git_hosts(git_hosts_map.clone())
                .with_ticket_trackers(trackers_map.clone());
                let stage1_out: ExecuteAdversarialStage1Output = serde_json::from_value(
                    serde_json::json!({
                        "run_id": RunId::from_parts(1_700_000_000_196, 90),
                        "passed": true,
                        "summary": "Stage 1 passed"
                    }),
                )
                .expect("stage1 output fixture");
                let stage1_pub_ok = adv_publisher_no_snap
                    .publish_adversarial_effects(PublishAdversarialEffectsInput {
                        run_id: RunId::from_parts(1_700_000_000_196, 90),
                        workitem_id: expected_blocker_wf.clone(),
                        project_id: "comp-race-proj".into(),
                        owner: "operator".into(),
                        repo: "forgejo-app".into(),
                        git_host: None,
                        pr_number: fj_pr.number,
                        issue_number: Some(blocker_num),
                        head_sha: fj_pr.head.sha.clone(),
                        base_sha: fj_pr.base.sha.clone(),
                        epoch_id: 1,
                        pool: RunnerPool::LinuxStandard,
                        contract_sha256: None,
                        issue_body_sha256: None,
                        effect: AdversarialEffectKind::Stage1Outcome {
                            outcome: Box::new(stage1_out),
                            conclusion: tsf_policy::fault::CheckRunConclusion::Success,
                            fault_code: None,
                            title: "Stage 1 verified".into(),
                            summary: "Stage 1 only".into(),
                            pinned_status_message: None,
                            loud_escalation_message: None,
                            add_labels: Vec::new(),
                            trigger_global_ops: false,
                        },
                    })
                    .await
                    .expect("Stage 1-only adversarial publication must succeed for primary while withholding unverified companion certification");
                assert!(stage1_pub_ok.ledger_recorded);
                let comp_adv_statuses = client
                    .list_commit_statuses(
                        "operator",
                        "hybrid-tickets",
                        &comp_pr.head.sha,
                        AuthorityContext::Factory,
                    )
                    .await
                    .expect("list companion statuses after Stage 1-only check");
                assert!(
                    !comp_adv_statuses
                        .iter()
                        .any(|s| s.context == "tsf/adversarial-verify"),
                    "Stage 1-only MUST NOT certify unverified companion commit B, got {comp_adv_statuses:?}"
                );
                let adv_stage2_no_snap_err = adv_publisher_no_snap
                    .publish_adversarial_effects(PublishAdversarialEffectsInput {
                        run_id: RunId::from_parts(1_700_000_000_197, 90),
                        workitem_id: expected_blocker_wf.clone(),
                        project_id: "comp-race-proj".into(),
                        owner: "operator".into(),
                        repo: "forgejo-app".into(),
                        git_host: None,
                        pr_number: fj_pr.number,
                        issue_number: Some(blocker_num),
                        head_sha: fj_pr.head.sha.clone(),
                        base_sha: fj_pr.base.sha.clone(),
                        epoch_id: 1,
                        pool: RunnerPool::LinuxStandard,
                        contract_sha256: None,
                        issue_body_sha256: None,
                        effect: AdversarialEffectKind::Stage2Outcome {
                            proposal: None,
                            ui_grant: tsf_policy::adversarial::Stage2UiRuntimeToolGrant::None,
                            harness: Some(HarnessKind::Codex),
                            model: Some("gpt-6.3-astra".into()),
                            duration_ms: 10,
                            started_at_ms: 1_700_000_000_197,
                            finished_at_ms: 1_700_000_000_207,
                            usage: UsageStats::default(),
                            conclusion: tsf_policy::fault::CheckRunConclusion::Success,
                            fault_code: None,
                            title: "Stage 2 verified".into(),
                            summary: "Stage 2".into(),
                            pinned_status_message: None,
                            loud_escalation_message: None,
                            add_labels: Vec::new(),
                            trigger_global_ops: false,
                        },
                    })
                    .await
                    .expect_err("Stage 2 adversarial publication without companion snapshot MUST fail closed");
                assert!(
                    format!("{adv_stage2_no_snap_err:?}")
                        .contains("missing persisted verified companion SHA snapshot"),
                    "expected missing companion snapshot error in Stage 2 adversarial publication, got {adv_stage2_no_snap_err:?}"
                );
                let comp_adv_statuses_after_s2 = client
                    .list_commit_statuses(
                        "operator",
                        "hybrid-tickets",
                        &comp_pr.head.sha,
                        AuthorityContext::Factory,
                    )
                    .await
                    .expect("list companion statuses after Stage 2 missing-snapshot check");
                assert!(
                    !comp_adv_statuses_after_s2
                        .iter()
                        .any(|s| s.context == "tsf/adversarial-verify"),
                    "Stage 2 missing snapshot MUST NOT certify companion commit B, got {comp_adv_statuses_after_s2:?}"
                );

                // Round-13 P1-2: GitHub primary + companion with mirror miss AND unresolved primary
                // PR head branch MUST fail closed instead of silently bypassing companion validation!
                struct NoBranchGitHubSurface;
                impl tsf_adapters::github::CheckPublishSurface for NoBranchGitHubSurface {
                    fn create_check_run<'a>(
                        &'a self,
                        _owner: &'a str,
                        _repo: &'a str,
                        _req: &'a tsf_adapters::github::CreateCheckRunRequest,
                    ) -> std::pin::Pin<
                        Box<
                            dyn std::future::Future<
                                    Output = Result<
                                        tsf_adapters::github::CheckRunResponse,
                                        tsf_adapters::github::GitHubError,
                                    >,
                                > + Send
                                + 'a,
                        >,
                    > {
                        Box::pin(async {
                            Ok(tsf_adapters::github::CheckRunResponse {
                                id: 42,
                                html_url: None,
                            })
                        })
                    }
                    fn upsert_pinned_status_comment<'a>(
                        &'a self,
                        _owner: &'a str,
                        _repo: &'a str,
                        _issue_number: u64,
                        _workitem_id: &'a str,
                        _body: &'a str,
                    ) -> std::pin::Pin<
                        Box<
                            dyn std::future::Future<
                                    Output = Result<u64, tsf_adapters::github::GitHubError>,
                                > + Send
                                + 'a,
                        >,
                    > {
                        Box::pin(async { Ok(1) })
                    }
                    fn create_escalation_comment<'a>(
                        &'a self,
                        _owner: &'a str,
                        _repo: &'a str,
                        _issue_number: u64,
                        _body: &'a str,
                    ) -> std::pin::Pin<
                        Box<
                            dyn std::future::Future<
                                    Output = Result<(), tsf_adapters::github::GitHubError>,
                                > + Send
                                + 'a,
                        >,
                    > {
                        Box::pin(async { Ok(()) })
                    }
                    fn add_labels<'a>(
                        &'a self,
                        _owner: &'a str,
                        _repo: &'a str,
                        _issue_number: u64,
                        _labels: &'a [String],
                    ) -> std::pin::Pin<
                        Box<
                            dyn std::future::Future<
                                    Output = Result<(), tsf_adapters::github::GitHubError>,
                                > + Send
                                + 'a,
                        >,
                    > {
                        Box::pin(async { Ok(()) })
                    }
                }
                let gh_comp_dir = TempDir::new().expect("gh comp tempdir");
                std::fs::write(
                    gh_comp_dir.path().join("projects.toml"),
                    r#"
version = 1

[[projects]]
project_id = "gh-comp-proj"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "org"
name = "primary"
role = "primary"

[[projects.repos]]
owner = "org"
name = "comp"
role = "companion_working"
"#,
                )
                .unwrap();
                let gh_adv_pub = LiveAdversarialEffectsPublisher::new(
                    AdversarialPublisherConfig {
                        ledger: Arc::clone(&ledger),
                        github: Some(Arc::new(NoBranchGitHubSurface)),
                        ops_sink: None,
                    },
                )
                .with_state_dir(gh_comp_dir.path().to_path_buf());
                let gh_miss_err = gh_adv_pub
                    .publish_adversarial_effects(PublishAdversarialEffectsInput {
                        run_id: RunId::from_parts(1_700_000_000_198, 90),
                        workitem_id: "workitem/org/primary/issue/1".into(),
                        project_id: "gh-comp-proj".into(),
                        owner: "org".into(),
                        repo: "primary".into(),
                        git_host: None,
                        pr_number: 5,
                        issue_number: Some(1),
                        head_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                        base_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                        epoch_id: 1,
                        pool: RunnerPool::LinuxStandard,
                        contract_sha256: None,
                        issue_body_sha256: None,
                        effect: AdversarialEffectKind::Stage2Outcome {
                            proposal: None,
                            ui_grant: tsf_policy::adversarial::Stage2UiRuntimeToolGrant::None,
                            harness: Some(HarnessKind::Codex),
                            model: Some("gpt-6.3-astra".into()),
                            duration_ms: 10,
                            started_at_ms: 1_700_000_000_198,
                            finished_at_ms: 1_700_000_000_208,
                            usage: UsageStats::default(),
                            conclusion: tsf_policy::fault::CheckRunConclusion::Success,
                            fault_code: None,
                            title: "Stage 2".into(),
                            summary: "Stage 2".into(),
                            pinned_status_message: None,
                            loud_escalation_message: None,
                            add_labels: Vec::new(),
                            trigger_global_ops: false,
                        },
                    })
                    .await
                    .expect_err("GitHub mirror miss + unresolved primary PR head branch MUST fail closed when companions exist");
                assert!(
                    format!("{gh_miss_err:?}").contains("unable to resolve head branch"),
                    "expected unresolved primary head branch error on GitHub mirror miss, got {gh_miss_err:?}"
                );

                // Round-11/12/13 P1-3 & P1-4: Same-slug primary (github) + companion (forgejo_local)
                // MUST fail closed on ambiguous legacy workitem IDs, while provider-qualified v2 PR
                // IDs (`workitem/v2/pr/forgejo_local/...`) resolve deterministically through:
                //  (1) `resolve_workitem_repo_git_host`,
                //  (2) `LiveExecutionPlanResolver::resolve_direct`, AND
                //  (3) `LiveCheckEffectsPublisher::persist_brake_outcome` + `publish_brake` (even
                //      with `git_host: None`) all the way to a durable receipt + live Forgejo status!
                let ambig_dir = TempDir::new().expect("ambig tempdir");
                std::fs::write(
                    ambig_dir.path().join("projects.toml"),
                    r#"
version = 1

[[projects]]
project_id = "same-slug-proj"
enabled = true
autonomy_mode = "human_merge"
operator_acknowledged_protection_limitations = true
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"

[[projects.repos]]
git_host = "github"
owner = "operator"
name = "forgejo-app"
role = "primary"

[[projects.repos]]
git_host = "forgejo_local"
owner = "operator"
name = "forgejo-app"
role = "companion_working"
"#,
                )
                .unwrap();
                assert!(
                    tsf_activities::runner_common::resolve_workitem_repo_git_host(
                        ambig_dir.path(),
                        "workitem/operator/forgejo-app/pr/9",
                        "same-slug-proj",
                        "operator",
                        "forgejo-app",
                    )
                    .is_err(),
                    "legacy ambiguous same-slug workitem ID MUST fail closed"
                );
                let v2_same_slug_wid = format!(
                    "workitem/v2/pr/forgejo_local/operator%2Fforgejo-app/{}",
                    fj_pr.number
                );
                let resolved_v2 = tsf_activities::runner_common::resolve_workitem_repo_git_host(
                    ambig_dir.path(),
                    &v2_same_slug_wid,
                    "same-slug-proj",
                    "operator",
                    "forgejo-app",
                )
                .expect("provider-qualified v2 PR ID must disambiguate cleanly");
                assert_eq!(resolved_v2.as_str(), "forgejo_local");

                // Seed a real `forgejo_local` bare mirror for `operator/forgejo-app` with `.tsf.toml`
                // and invoke `LiveExecutionPlanResolver::resolve_direct` on BOTH legacy & v2 IDs!
                let seed_work = ambig_dir.path().join("seed-work");
                std::fs::create_dir_all(&seed_work).unwrap();
                let run_git = |cwd: &std::path::Path, args: &[&str]| {
                    let out = std::process::Command::new("git")
                        .current_dir(cwd)
                        .args(args)
                        .output()
                        .expect("git command");
                    assert!(
                        out.status.success(),
                        "git {:?} failed: {}",
                        args,
                        String::from_utf8_lossy(&out.stderr)
                    );
                    String::from_utf8_lossy(&out.stdout).trim().to_string()
                };
                run_git(&seed_work, &["init", "-b", "main"]);
                run_git(&seed_work, &["config", "user.email", "tsf@example.com"]);
                run_git(&seed_work, &["config", "user.name", "TSF Test"]);
                std::fs::write(
                    seed_work.join(".tsf.toml"),
                    "version = 1\n[runner]\npool = \"linux-standard\"\ntimeout_minutes = 20\n[git]\nbase_branch = \"main\"\nbranch_prefix = \"tsf/\"\n[[checks]]\nname = \"unit\"\ntier = \"hermetic\"\ncmd = \"true\"\n",
                )
                .unwrap();
                run_git(&seed_work, &["add", ".tsf.toml"]);
                run_git(&seed_work, &["commit", "-m", "add tsf.toml"]);
                let seed_sha = run_git(&seed_work, &["rev-parse", "HEAD"]);
                let fj_mirror_path = BareMirrorStore::in_state_dir(ambig_dir.path())
                    .repo_mirror_path_for_host(&forgejo_host_id, "operator", "forgejo-app")
                    .expect("forgejo mirror path");
                std::fs::create_dir_all(fj_mirror_path.parent().unwrap()).unwrap();
                run_git(
                    ambig_dir.path(),
                    &[
                        "clone",
                        "--bare",
                        seed_work.to_str().unwrap(),
                        fj_mirror_path.to_str().unwrap(),
                    ],
                );
                let host_cfg = tsf_policy::config::HostConfig::from_toml_str(
                    &std::fs::read_to_string(state_dir.join("host.toml")).unwrap(),
                )
                .unwrap();
                let backend_registry = Arc::new(
                    tsf_adapters::runner_backend::RunnerBackendRegistry::from_host_config(
                        &host_cfg,
                        None,
                        None,
                        None,
                    ),
                );
                let plan_resolver = tsf_activities::execution_plan::LiveExecutionPlanResolver::new(
                    ambig_dir.path().to_path_buf(),
                    backend_registry,
                    &host_cfg,
                );
                let legacy_plan_err = plan_resolver
                    .resolve_direct(tsf_workflows::activities::ResolveExecutionPlanInput {
                        run_id: RunId::from_parts(1_700_000_000_200, 91),
                        workitem_id: Some("workitem/operator/forgejo-app/pr/9".into()),
                        project_id: "same-slug-proj".into(),
                        owner: Some("operator".into()),
                        repo: Some("forgejo-app".into()),
                        git_host: None,
                        commit_sha: Some(seed_sha.clone()),
                        base_sha: None,
                        task_kind: tsf_workflows::activities::ExecutionPlanTaskKind::Check,
                        task_name: None,
                        check_group_name: None,
                        fallback_pool: RunnerPool::LinuxStandard,
                        requested_timeout_minutes: None,
                        explicit_requirements: None,
                    })
                    .await
                    .expect_err("legacy ambiguous PR workitem ID MUST fail closed in execution planning");
                assert!(
                    format!("{legacy_plan_err:?}").contains("ambiguous"),
                    "expected ambiguity error from execution planning, got {legacy_plan_err:?}"
                );
                let v2_plan = plan_resolver
                    .resolve_direct(tsf_workflows::activities::ResolveExecutionPlanInput {
                        run_id: RunId::from_parts(1_700_000_000_201, 92),
                        workitem_id: Some(v2_same_slug_wid.clone()),
                        project_id: "same-slug-proj".into(),
                        owner: Some("operator".into()),
                        repo: Some("forgejo-app".into()),
                        git_host: None,
                        commit_sha: Some(seed_sha),
                        base_sha: None,
                        task_kind: tsf_workflows::activities::ExecutionPlanTaskKind::Check,
                        task_name: None,
                        check_group_name: None,
                        fallback_pool: RunnerPool::LinuxStandard,
                        requested_timeout_minutes: None,
                        explicit_requirements: None,
                    })
                    .await
                    .expect("provider-qualified v2 PR ID MUST resolve execution plan cleanly from forgejo_local mirror");
                assert!(!v2_plan.plan.platform_id.as_str().is_empty());

                // P1-4 (Round 13): Exercise `PersistBrakeOutcome` + `PublishBrake` (with `git_host: None`)
                // on the exact same-slug dual-host config -> durable receipt + live Forgejo `tsf/check`!
                use tsf_activities::check::{CheckEffectsPublisher as _, LiveCheckEffectsPublisher};
                use tsf_workflows::activities::{
                    CiHealthKind, PersistBrakeOutcomeInput, PublishBrakeInput,
                    PublishCheckEffectsInput,
                };
                let same_slug_check_pub =
                    LiveCheckEffectsPublisher::new(Arc::clone(&ledger), None, None)
                        .with_state_dir(ambig_dir.path().to_path_buf())
                        .with_git_hosts(git_hosts_map.clone());
                let brake_run_id = RunId::from_parts(1_700_000_000_202, 93);
                let persisted = same_slug_check_pub
                    .persist_brake_outcome(PersistBrakeOutcomeInput {
                        effects: PublishCheckEffectsInput {
                            run_id: brake_run_id,
                            workitem_id: v2_same_slug_wid.clone(),
                            project_id: "same-slug-proj".into(),
                            owner: "operator".into(),
                            repo: "forgejo-app".into(),
                            git_host: None,
                            pr_number: Some(fj_pr.number),
                            issue_number: None,
                            head_sha: fj_pr.head.sha.clone(),
                            base_sha: Some(fj_pr.base.sha.clone()),
                            epoch_id: 1,
                            pool: RunnerPool::LinuxStandard,
                            check_config_sha: "cfg-sha-p1-4".into(),
                            is_base_check: false,
                            publish_github_check: true,
                            conclusion: tsf_policy::fault::CheckRunConclusion::Success,
                            ci_health_kind: CiHealthKind::Pass,
                            fault_code: None,
                            failing_step: None,
                            failure_sig_hash: None,
                            title: "tsf/check passed".into(),
                            summary: "Same-slug Forgejo PR check passed".into(),
                            excerpt: String::new(),
                            duration_ms: 50,
                            started_at_ms: 1_700_000_000_202,
                            finished_at_ms: 1_700_000_000_252,
                            pinned_status_message: None,
                            loud_escalation_message: None,
                            trigger_global_ops: false,
                            add_labels: Vec::new(),
                            step_results: Vec::new(),
                            verified_companions: Vec::new(),
                        },
                        is_base_comparison: false,
                        repo_role: None,
                        publish_base_checks_override: None,
                    })
                    .await
                    .expect("PersistBrakeOutcome MUST succeed for provider-qualified v2 PR ID on same-slug dual-host Project");
                assert!(persisted.ledger_recorded);
                let published = same_slug_check_pub
                    .publish_brake(PublishBrakeInput {
                        run_id: brake_run_id,
                        workitem_id: v2_same_slug_wid.clone(),
                        project_id: "same-slug-proj".into(),
                        owner: "operator".into(),
                        repo: "forgejo-app".into(),
                        git_host: None, // Intentionally None to prove v2 workitem_id + ledger intent disambiguate!
                        head_sha: fj_pr.head.sha.clone(),
                        external_id: persisted.external_id.clone(),
                        policy: persisted.policy,
                        conclusion: tsf_policy::fault::CheckRunConclusion::Success,
                        title: "tsf/check passed".into(),
                        summary: "Same-slug Forgejo PR check passed".into(),
                        excerpt: String::new(),
                        is_base_check: false,
                        pr_number: Some(fj_pr.number),
                        issue_number: None,
                        pinned_status_message: None,
                        loud_escalation_message: None,
                        add_labels: Vec::new(),
                        verified_companions: Vec::new(),
                    })
                    .await
                    .expect("PublishBrake with git_host: None MUST publish durable Forgejo status for provider-qualified v2 PR ID");
                let receipt = published
                    .receipt
                    .expect("expected durable PublicationReceipt from PublishBrake");
                assert_eq!(receipt.published_sha, fj_pr.head.sha);
                let brake_row = ledger
                    .lock()
                    .unwrap()
                    .get_brake_publication(&persisted.external_id)
                    .expect("get_brake_publication")
                    .expect("durable brake_publications row");
                assert_eq!(brake_row.repository.git_host.as_str(), "forgejo_local");
                let live_check_statuses = client
                    .list_commit_statuses(
                        "operator",
                        "forgejo-app",
                        &fj_pr.head.sha,
                        AuthorityContext::Factory,
                    )
                    .await
                    .expect("list Forgejo statuses after same-slug PublishBrake");
                assert!(
                    live_check_statuses
                        .iter()
                        .any(|s| s.context == "tsf/check" && s.status == "success"),
                    "expected live Forgejo tsf/check success status on same-slug PR head, got {live_check_statuses:?}"
                );

                // Round-14 P1-3: Provider-qualified TICKET workflow ID
                // (`workitem/v2/ticket/forgejo_local/github/operator%2Fforgejo-app/42`) MUST ALSO
                // disambiguate cleanly across resolver, PersistBrakeOutcome, AND PublishBrake(git_host: None)!
                let v2_ticket_wid =
                    "workitem/v2/ticket/forgejo_local/github/operator%2Fforgejo-app/42";
                let resolved_v2_ticket =
                    tsf_activities::runner_common::resolve_workitem_repo_git_host(
                        ambig_dir.path(),
                        v2_ticket_wid,
                        "same-slug-proj",
                        "operator",
                        "forgejo-app",
                    )
                    .expect("provider-qualified v2 TICKET ID must disambiguate cleanly");
                assert_eq!(resolved_v2_ticket.as_str(), "forgejo_local");
                let ticket_brake_run_id = RunId::from_parts(1_700_000_000_203, 94);
                let ticket_persisted = same_slug_check_pub
                    .persist_brake_outcome(PersistBrakeOutcomeInput {
                        effects: PublishCheckEffectsInput {
                            run_id: ticket_brake_run_id,
                            workitem_id: v2_ticket_wid.into(),
                            project_id: "same-slug-proj".into(),
                            owner: "operator".into(),
                            repo: "forgejo-app".into(),
                            git_host: None,
                            pr_number: Some(fj_pr.number),
                            issue_number: Some(42),
                            head_sha: fj_pr.head.sha.clone(),
                            base_sha: Some(fj_pr.base.sha.clone()),
                            epoch_id: 1,
                            pool: RunnerPool::LinuxStandard,
                            check_config_sha: "cfg-sha-p1-3-ticket".into(),
                            is_base_check: false,
                            publish_github_check: true,
                            conclusion: tsf_policy::fault::CheckRunConclusion::Success,
                            ci_health_kind: CiHealthKind::Pass,
                            fault_code: None,
                            failing_step: None,
                            failure_sig_hash: None,
                            title: "tsf/check passed".into(),
                            summary: "Same-slug v2 ticket Forgejo check passed".into(),
                            excerpt: String::new(),
                            duration_ms: 40,
                            started_at_ms: 1_700_000_000_203,
                            finished_at_ms: 1_700_000_000_243,
                            pinned_status_message: None,
                            loud_escalation_message: None,
                            trigger_global_ops: false,
                            add_labels: Vec::new(),
                            step_results: Vec::new(),
                            verified_companions: Vec::new(),
                        },
                        is_base_comparison: false,
                        repo_role: None,
                        publish_base_checks_override: None,
                    })
                    .await
                    .expect("PersistBrakeOutcome MUST succeed for provider-qualified v2 TICKET ID");
                let ticket_published = same_slug_check_pub
                    .publish_brake(PublishBrakeInput {
                        run_id: ticket_brake_run_id,
                        workitem_id: v2_ticket_wid.into(),
                        project_id: "same-slug-proj".into(),
                        owner: "operator".into(),
                        repo: "forgejo-app".into(),
                        git_host: None,
                        head_sha: fj_pr.head.sha.clone(),
                        external_id: ticket_persisted.external_id.clone(),
                        policy: ticket_persisted.policy,
                        conclusion: tsf_policy::fault::CheckRunConclusion::Success,
                        title: "tsf/check passed".into(),
                        summary: "Same-slug v2 ticket Forgejo check passed".into(),
                        excerpt: String::new(),
                        is_base_check: false,
                        pr_number: Some(fj_pr.number),
                        issue_number: Some(42),
                        pinned_status_message: None,
                        loud_escalation_message: None,
                        add_labels: Vec::new(),
                        verified_companions: Vec::new(),
                    })
                    .await
                    .expect("PublishBrake MUST succeed for provider-qualified v2 TICKET ID");
                assert!(ticket_published.receipt.is_some());

                // Round-14 P1-2 & P2-1:
                // (a) Preflight companion branch lookup runs STRICTLY BEFORE creating the primary
                //     GitHub Check Run (so a 403/unresolved branch creates 0 GitHub Check Runs AND
                //     permanent 403 fails non-retryably!).
                // (b) Receipt-backed Stage 2 retry invokes primary `create_check_run` AT MOST ONCE!
                struct CountingIdempotentGitHubSurface {
                    primary_creates: std::sync::atomic::AtomicUsize,
                    fail_head_ref_403: bool,
                }
                impl tsf_adapters::github::CheckPublishSurface for CountingIdempotentGitHubSurface {
                    fn create_check_run<'a>(
                        &'a self,
                        _owner: &'a str,
                        _repo: &'a str,
                        _req: &'a tsf_adapters::github::CreateCheckRunRequest,
                    ) -> std::pin::Pin<
                        Box<
                            dyn std::future::Future<
                                    Output = Result<
                                        tsf_adapters::github::CheckRunResponse,
                                        tsf_adapters::github::GitHubError,
                                    >,
                                > + Send
                                + 'a,
                        >,
                    > {
                        let count = self
                            .primary_creates
                            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                            + 1;
                        Box::pin(async move {
                            Ok(tsf_adapters::github::CheckRunResponse {
                                id: 700 + count as u64,
                                html_url: None,
                            })
                        })
                    }
                    fn upsert_pinned_status_comment<'a>(
                        &'a self,
                        _owner: &'a str,
                        _repo: &'a str,
                        _issue_number: u64,
                        _workitem_id: &'a str,
                        _body: &'a str,
                    ) -> std::pin::Pin<
                        Box<
                            dyn std::future::Future<
                                    Output = Result<u64, tsf_adapters::github::GitHubError>,
                                > + Send
                                + 'a,
                        >,
                    > {
                        Box::pin(async { Ok(1) })
                    }
                    fn create_escalation_comment<'a>(
                        &'a self,
                        _owner: &'a str,
                        _repo: &'a str,
                        _issue_number: u64,
                        _body: &'a str,
                    ) -> std::pin::Pin<
                        Box<
                            dyn std::future::Future<
                                    Output = Result<(), tsf_adapters::github::GitHubError>,
                                > + Send
                                + 'a,
                        >,
                    > {
                        Box::pin(async { Ok(()) })
                    }
                    fn add_labels<'a>(
                        &'a self,
                        _owner: &'a str,
                        _repo: &'a str,
                        _issue_number: u64,
                        _labels: &'a [String],
                    ) -> std::pin::Pin<
                        Box<
                            dyn std::future::Future<
                                    Output = Result<(), tsf_adapters::github::GitHubError>,
                                > + Send
                                + 'a,
                        >,
                    > {
                        Box::pin(async { Ok(()) })
                    }
                    fn get_pull_request_head_ref<'a>(
                        &'a self,
                        _owner: &'a str,
                        _repo: &'a str,
                        _pr_number: u64,
                    ) -> std::pin::Pin<
                        Box<
                            dyn std::future::Future<
                                    Output = Result<
                                        Option<String>,
                                        tsf_adapters::github::GitHubError,
                                    >,
                                > + Send
                                + 'a,
                        >,
                    > {
                        if self.fail_head_ref_403 {
                            Box::pin(async {
                                Err(tsf_adapters::github::GitHubError::Api {
                                    status: 403,
                                    message: "Resource not accessible by integration".into(),
                                })
                            })
                        } else {
                            Box::pin(async { Ok(Some("tsf/p4h-idempotent-branch".into())) })
                        }
                    }
                }
                let surface_403 = Arc::new(CountingIdempotentGitHubSurface {
                    primary_creates: std::sync::atomic::AtomicUsize::new(0),
                    fail_head_ref_403: true,
                });
                let gh_adv_403 = LiveAdversarialEffectsPublisher::new(
                    AdversarialPublisherConfig {
                        ledger: Arc::clone(&ledger),
                        github: Some(Arc::clone(&surface_403) as Arc<dyn tsf_adapters::github::CheckPublishSurface>),
                        ops_sink: None,
                    },
                )
                .with_state_dir(gh_comp_dir.path().to_path_buf());
                let err_403 = gh_adv_403
                    .publish_adversarial_effects(PublishAdversarialEffectsInput {
                        run_id: RunId::from_parts(1_700_000_000_204, 95),
                        workitem_id: "workitem/org/primary/issue/2".into(),
                        project_id: "gh-comp-proj".into(),
                        owner: "org".into(),
                        repo: "primary".into(),
                        git_host: None,
                        pr_number: 6,
                        issue_number: Some(2),
                        head_sha: "cccccccccccccccccccccccccccccccccccccccc".into(),
                        base_sha: "dddddddddddddddddddddddddddddddddddddddd".into(),
                        epoch_id: 1,
                        pool: RunnerPool::LinuxStandard,
                        contract_sha256: None,
                        issue_body_sha256: None,
                        effect: AdversarialEffectKind::Stage2Outcome {
                            proposal: None,
                            ui_grant: tsf_policy::adversarial::Stage2UiRuntimeToolGrant::None,
                            harness: Some(HarnessKind::Codex),
                            model: Some("gpt-6.3-astra".into()),
                            duration_ms: 10,
                            started_at_ms: 1_700_000_000_204,
                            finished_at_ms: 1_700_000_000_214,
                            usage: UsageStats::default(),
                            conclusion: tsf_policy::fault::CheckRunConclusion::Success,
                            fault_code: None,
                            title: "Stage 2".into(),
                            summary: "Stage 2".into(),
                            pinned_status_message: None,
                            loud_escalation_message: None,
                            add_labels: Vec::new(),
                            trigger_global_ops: false,
                        },
                    })
                    .await
                    .expect_err("403 on companion branch preflight MUST fail closed non-retryably");
                assert_eq!(
                    surface_403
                        .primary_creates
                        .load(std::sync::atomic::Ordering::SeqCst),
                    0,
                    "preflight branch error MUST occur BEFORE creating primary GitHub Check Run"
                );
                assert!(
                    format!("{err_403:?}").contains("non_retryable: true"),
                    "permanent HTTP 403 lookup error MUST be non-retryable, got {err_403:?}"
                );

                // Verify idempotency: retrying identical Stage 2 publication with same run_id calls
                // primary `create_check_run` ONCE and reuses the persisted receipt on retry!
                let surface_ok = Arc::new(CountingIdempotentGitHubSurface {
                    primary_creates: std::sync::atomic::AtomicUsize::new(0),
                    fail_head_ref_403: false,
                });
                let gh_adv_idem = LiveAdversarialEffectsPublisher::new(
                    AdversarialPublisherConfig {
                        ledger: Arc::clone(&ledger),
                        github: Some(Arc::clone(&surface_ok) as Arc<dyn tsf_adapters::github::CheckPublishSurface>),
                        ops_sink: None,
                    },
                )
                .with_state_dir(gh_comp_dir.path().to_path_buf());
                let idem_run_id = RunId::from_parts(1_700_000_000_205, 96);
                let make_idem_input = || PublishAdversarialEffectsInput {
                    run_id: idem_run_id,
                    workitem_id: "workitem/org/primary/issue/3".into(),
                    project_id: "gh-comp-proj".into(),
                    owner: "org".into(),
                    repo: "primary".into(),
                    git_host: None,
                    pr_number: 7,
                    issue_number: Some(3),
                    head_sha: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee".into(),
                    base_sha: "ffffffffffffffffffffffffffffffffffffffff".into(),
                    epoch_id: 1,
                    pool: RunnerPool::LinuxStandard,
                    contract_sha256: None,
                    issue_body_sha256: None,
                    effect: AdversarialEffectKind::Stage2Outcome {
                        proposal: None,
                        ui_grant: tsf_policy::adversarial::Stage2UiRuntimeToolGrant::None,
                        harness: Some(HarnessKind::Codex),
                        model: Some("gpt-6.3-astra".into()),
                        duration_ms: 10,
                        started_at_ms: 1_700_000_000_205,
                        finished_at_ms: 1_700_000_000_215,
                        usage: UsageStats::default(),
                        conclusion: tsf_policy::fault::CheckRunConclusion::Success,
                        fault_code: None,
                        title: "Stage 2".into(),
                        summary: "Stage 2".into(),
                        pinned_status_message: None,
                        loud_escalation_message: None,
                        add_labels: Vec::new(),
                        trigger_global_ops: false,
                    },
                };
                let first_pub = gh_adv_idem
                    .publish_adversarial_effects(make_idem_input())
                    .await
                    .expect("first Stage 2 publication succeeds");
                let second_pub = gh_adv_idem
                    .publish_adversarial_effects(make_idem_input())
                    .await
                    .expect("retried Stage 2 publication must be idempotent");
                assert_eq!(first_pub.check_run_id, second_pub.check_run_id);
                assert_eq!(
                    surface_ok
                        .primary_creates
                        .load(std::sync::atomic::Ordering::SeqCst),
                    1,
                    "receipt-backed retry MUST NOT create duplicate GitHub Check Runs"
                );

                // Round-15/16 P1-1, P1-2, P1-3, P1-4, P1-5:
                // (a) Coordinated primary (`github:operator/forgejo-app`) discovers the same-slug
                //     Forgejo companion (`forgejo_local:operator/forgejo-app`).
                // (b) Standalone companion PR (`forgejo_local:operator/forgejo-app`) excludes ITSELF!
                // (c) Shared workspace dir & bundle filename helpers allocate collision-free names.
                // (d) PersistedCompanionBundleMeta round-trips `git_host`.
                let same_slug_companions =
                    tsf_activities::runner_common::load_companion_working_repos_excluding_host(
                        ambig_dir.path(),
                        "same-slug-proj",
                        &GitHostId::github(),
                        "operator",
                        "forgejo-app",
                    );
                assert_eq!(
                    same_slug_companions.len(),
                    1,
                    "same-slug companion on distinct git_host must be discovered from primary, got {same_slug_companions:?}"
                );
                assert_eq!(
                    same_slug_companions[0].effective_git_host_id().as_str(),
                    "forgejo_local"
                );
                let self_excluded_companions =
                    tsf_activities::runner_common::load_companion_working_repos_excluding_host(
                        ambig_dir.path(),
                        "same-slug-proj",
                        &forgejo_host_id,
                        "operator",
                        "forgejo-app",
                    );
                assert!(
                    self_excluded_companions.is_empty(),
                    "standalone Forgejo companion PR MUST NOT discover itself as its own companion, got {self_excluded_companions:?}"
                );
                let all_same_slug_working =
                    tsf_activities::runner_common::load_project_working_repos(
                        ambig_dir.path(),
                        "same-slug-proj",
                        "operator",
                        "forgejo-app",
                    );
                assert_eq!(
                    tsf_activities::runner_common::companion_workspace_dir_name(
                        &all_same_slug_working,
                        "forgejo-app",
                        &forgejo_host_id,
                        "operator",
                        "forgejo-app",
                    ),
                    "forgejo_local-operator-forgejo-app"
                );
                assert_eq!(
                    tsf_activities::runner_common::companion_bundle_filename(
                        &all_same_slug_working,
                        "forgejo-app",
                        &forgejo_host_id,
                        "operator",
                        "forgejo-app",
                    ),
                    "workspace-forgejo_local-operator-forgejo-app.bundle"
                );

                // Round-17 P1-2 & P1-6:
                // (a) Multi-companion same-name repos (`github:org/lib` + `forgejo_local:org/lib`)
                //     allocate distinct workspace dirs and bundle filenames!
                // (b) Canonical Phase 4 §2.3 `repository = "<owner>/<repo>"` entries (empty raw
                //     owner/name) normalize cleanly in `load_companion_working_repos_excluding_host`!
                let multi_comp_dir = TempDir::new().expect("multi comp tempdir");
                std::fs::write(
                    multi_comp_dir.path().join("projects.toml"),
                    r#"
version = 1

[[projects]]
project_id = "multi-comp-proj"
enabled = true
autonomy_mode = "human_merge"
operator_acknowledged_protection_limitations = true
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 0
scheduled_ticket_policy = "intake"

[[projects.repos]]
git_host = "github"
repository = "org/app"
role = "primary"

[[projects.repos]]
git_host = "github"
repository = "org/lib"
role = "companion_working"

[[projects.repos]]
git_host = "forgejo_local"
repository = "org/lib"
role = "companion_working"
"#,
                )
                .unwrap();
                let multi_working = tsf_activities::runner_common::load_project_working_repos(
                    multi_comp_dir.path(),
                    "multi-comp-proj",
                    "org",
                    "app",
                );
                let multi_comps =
                    tsf_activities::runner_common::load_companion_working_repos_excluding_host(
                        multi_comp_dir.path(),
                        "multi-comp-proj",
                        &GitHostId::github(),
                        "org",
                        "app",
                    );
                assert_eq!(multi_comps.len(), 2);
                assert!(multi_comps.iter().all(|c| c.owner == "org" && c.name == "lib"));
                let gh_lib_dir = tsf_activities::runner_common::companion_workspace_dir_name(
                    &multi_working,
                    "app",
                    &GitHostId::github(),
                    "org",
                    "lib",
                );
                let fj_lib_dir = tsf_activities::runner_common::companion_workspace_dir_name(
                    &multi_working,
                    "app",
                    &forgejo_host_id,
                    "org",
                    "lib",
                );
                assert_ne!(
                    gh_lib_dir, fj_lib_dir,
                    "two same-name companions on different Git hosts MUST receive distinct workspace dirs"
                );
                let gh_lib_bundle = tsf_activities::runner_common::companion_bundle_filename(
                    &multi_working,
                    "app",
                    &GitHostId::github(),
                    "org",
                    "lib",
                );
                let fj_lib_bundle = tsf_activities::runner_common::companion_bundle_filename(
                    &multi_working,
                    "app",
                    &forgejo_host_id,
                    "org",
                    "lib",
                );
                assert_ne!(
                    gh_lib_bundle, fj_lib_bundle,
                    "two same-name companions on different Git hosts MUST receive distinct bundle filenames"
                );

                // Round-17 P1-4: Explicit `git_host: Some("forgejo_local")` on
                // `ResolveExecutionPlanInput` & `PublishCheckEffectsInput` disambiguates a
                // companion-only Check even when the parent `workitem_id` is unqualified!
                let explicit_host_plan = plan_resolver
                    .resolve_direct(tsf_workflows::activities::ResolveExecutionPlanInput {
                        run_id: RunId::from_parts(1_700_000_000_211, 98),
                        workitem_id: Some("workitem/operator/forgejo-app/issue/1".into()),
                        project_id: "same-slug-proj".into(),
                        owner: Some("operator".into()),
                        repo: Some("forgejo-app".into()),
                        git_host: Some("forgejo_local".into()),
                        commit_sha: Some(
                            BareMirrorStore::in_state_dir(ambig_dir.path())
                                .resolve_commit_sha_for_host(
                                    &forgejo_host_id,
                                    "operator",
                                    "forgejo-app",
                                    "HEAD",
                                )
                                .unwrap(),
                        ),
                        base_sha: None,
                        task_kind: tsf_workflows::activities::ExecutionPlanTaskKind::Check,
                        task_name: None,
                        check_group_name: None,
                        fallback_pool: RunnerPool::LinuxStandard,
                        requested_timeout_minutes: None,
                        explicit_requirements: None,
                    })
                    .await
                    .expect("explicit git_host on ResolveExecutionPlanInput must disambiguate companion-only Check");
                assert!(!explicit_host_plan.plan.platform_id.as_str().is_empty());
                let bundle_meta_run = RunId::from_parts(1_700_000_000_209, 99);
                tsf_activities::runner_common::write_companion_bundles_atomic(
                    ambig_dir.path(),
                    bundle_meta_run,
                    &[(
                        tsf_activities::runner_common::PersistedCompanionBundleMeta {
                            owner: "operator".into(),
                            repo: "forgejo-app".into(),
                            git_host: Some("forgejo_local".into()),
                            base_branch: "main".into(),
                            base_sha: "1111111111111111111111111111111111111111".into(),
                            expected_remote_tip: None,
                            bundle_filename: "workspace-forgejo_local-forgejo-app.bundle".into(),
                            immutable_globs: Vec::new(),
                            require_pr_screenshots_on_globs: Vec::new(),
                        },
                        b"fake-bundle".to_vec(),
                    )],
                )
                .expect("write companion bundle meta with git_host");
                let reloaded_meta = tsf_activities::runner_common::read_companion_bundles_meta(
                    ambig_dir.path(),
                    bundle_meta_run,
                )
                .expect("valid companion-bundles.json must parse cleanly");
                assert_eq!(reloaded_meta.len(), 1);
                assert_eq!(
                    reloaded_meta[0].git_host.as_deref(),
                    Some("forgejo_local"),
                    "PersistedCompanionBundleMeta must preserve git_host across persistence"
                );

                // Round-18 P2-1: Invalid explicit `git_host` on `ExecuteCheckRun` returns a
                // classified `RunnerFailureKind::StartFailed` outcome (NOT `Err(ActivityError)`)!
                let mut bad_host_cfg = tsf_activities::check::RunnerCheckRunConfig::new(
                    ambig_dir.path().to_path_buf(),
                    ambig_dir.path().join("cache"),
                    tsf_adapters::runner::DockerRunner::new(
                        tsf_adapters::runner::DockerRunnerConfig::default(),
                    ),
                );
                bad_host_cfg.free_ssd_floor_gib = 0;
                bad_host_cfg.verify_egress_guard = false;
                bad_host_cfg.sync_mirror_before_checkout = false;
                let bad_host_runner = tsf_activities::check::RunnerCheckRunExecutor::new(bad_host_cfg);
                let bad_host_out = bad_host_runner
                    .run_without_temporal_ctx(
                        tsf_workflows::activities::ExecuteCheckRunInput {
                            run_id: RunId::from_parts(1_700_000_000_212, 18),
                            workitem_id: Some("workitem/operator/forgejo-app/issue/1".into()),
                            project_id: "same-slug-proj".into(),
                            owner: "operator".into(),
                            repo: "forgejo-app".into(),
                            git_host: Some("bad host!".into()),
                            head_sha: "1111111111111111111111111111111111111111".into(),
                            base_sha: None,
                            pr_number: None,
                            is_base_check: false,
                            pool: RunnerPool::LinuxStandard,
                            timeout_minutes: None,
                            extra_refspecs: Vec::new(),
                            checkout_target: None,
                            verification_contract: None,
                            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                            climb_name: None,
                            resolved_plan: None,
                            check_group_name: None,
                        },
                        None,
                    )
                    .await
                    .expect("invalid explicit git_host must return classified Ok(runner_failed_output)");
                assert!(!bad_host_out.passed);
                assert_eq!(
                    bad_host_out.runner_failure,
                    Some(tsf_policy::triage::RunnerFailureKind::StartFailed),
                    "invalid explicit git_host must classify as RunnerFailureKind::StartFailed"
                );

                // Round-18 P2-2: Missing staged companion `.bundle` file on disk fails closed
                // BEFORE pushing any commits!
                let key_tmp = TempDir::new().expect("signing key tempdir");
                let key_file = key_tmp.path().join("id_ed25519");
                let keygen_ok = std::process::Command::new("ssh-keygen")
                    .args(["-t", "ed25519", "-N", "", "-q", "-f"])
                    .arg(&key_file)
                    .status()
                    .expect("run ssh-keygen")
                    .success();
                assert!(keygen_ok, "ssh-keygen must succeed");
                let ed25519_pem = std::fs::read_to_string(&key_file).expect("read ed25519 key");
                let test_kc = FactoryKeychain::in_dir(&state_dir)
                    .with_trusted_bin(std::env::current_exe().expect("current test exe"));
                test_kc
                    .set_secret("unused-signing-key", ed25519_pem.as_bytes())
                    .expect("store test signing key in isolated keychain");
                let missing_bundle_run = RunId::from_parts(1_700_000_000_213, 18);
                let missing_run_dir = state_dir.join("runs").join(missing_bundle_run.to_string());
                std::fs::create_dir_all(&missing_run_dir).unwrap();
                std::fs::write(
                    missing_run_dir.join("companion-bundles.json"),
                    serde_json::to_vec_pretty(&serde_json::json!([{
                        "owner": "operator",
                        "repo": "missing-comp",
                        "git_host": "forgejo_local",
                        "base_branch": "main",
                        "base_sha": "1111111111111111111111111111111111111111",
                        "expected_remote_tip": null,
                        "bundle_filename": "workspace-missing-comp.bundle",
                        "immutable_globs": [],
                        "require_pr_screenshots_on_globs": []
                    }]))
                    .unwrap(),
                )
                .unwrap();
                let missing_bundle_err = live_implement_publisher
                    .publish_implement_effects(PublishImplementEffectsInput {
                        run_id: missing_bundle_run,
                        workitem_id: "workitem/v2/ticket/forgejo_local/operator%2Fforgejo-app/issue/1".into(),
                        project_id: "forgejo-proj".into(),
                        owner: "operator".into(),
                        repo: "forgejo-app".into(),
                        issue_number: 1,
                        epoch_id: 1,
                        pool: RunnerPool::LinuxStandard,
                        task_role: None,
                        harness: None,
                        model: None,
                        duration_ms: 1,
                        started_at_ms: 1,
                        finished_at_ms: 2,
                        usage: UsageStats::default(),
                        effect: ImplementEffectKind::CodeChange {
                            proposal: Box::new(CodeChangeProposal {
                                pr_title: "Missing bundle test".into(),
                                summary_md: "Summary".into(),
                                evidence_md: "Evidence".into(),
                                merge_danger_md: "Low".into(),
                                change_kind: tsf_policy::mcp::ChangeKind::Bugfix,
                                review_replies: Vec::new(),
                            }),
                            base_branch: "main".into(),
                            base_sha: "1111111111111111111111111111111111111111".into(),
                            branch_name: "tsf/issue-1".into(),
                            expected_remote_tip: None,
                            bundle_path: None,
                            proposal_path: None,
                            staged_artifact_ids: Vec::new(),
                            immutable_globs: Vec::new(),
                            task_role: None,
                            pr_number_hint: None,
                            allow_force_with_lease_rebase: false,
                            verification_contract: None,
                            contract_sha256: None,
                            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                        },
                    })
                    .await
                    .expect_err("missing staged companion .bundle file must fail closed before push");
                assert!(
                    format!("{missing_bundle_err:?}").contains("missing on disk"),
                    "expected missing-on-disk error, got: {missing_bundle_err:?}"
                );

                // Round-19 P1-2: Explicit primary `bundle_path` missing on disk MUST fail closed
                // BEFORE pushing any companion commits!
                let missing_primary_run = RunId::from_parts(1_700_000_000_214, 19);
                let missing_primary_err = live_implement_publisher
                    .publish_implement_effects(PublishImplementEffectsInput {
                        run_id: missing_primary_run,
                        workitem_id: "workitem/v2/ticket/forgejo_local/operator%2Fforgejo-app/issue/1".into(),
                        project_id: "forgejo-proj".into(),
                        owner: "operator".into(),
                        repo: "forgejo-app".into(),
                        issue_number: 1,
                        epoch_id: 1,
                        pool: RunnerPool::LinuxStandard,
                        task_role: None,
                        harness: None,
                        model: None,
                        duration_ms: 1,
                        started_at_ms: 1,
                        finished_at_ms: 2,
                        usage: UsageStats::default(),
                        effect: ImplementEffectKind::CodeChange {
                            proposal: Box::new(CodeChangeProposal {
                                pr_title: "Missing primary bundle test".into(),
                                summary_md: "Summary".into(),
                                evidence_md: "Evidence".into(),
                                merge_danger_md: "Low".into(),
                                change_kind: tsf_policy::mcp::ChangeKind::Bugfix,
                                review_replies: Vec::new(),
                            }),
                            base_branch: "main".into(),
                            base_sha: "1111111111111111111111111111111111111111".into(),
                            branch_name: "tsf/issue-1".into(),
                            expected_remote_tip: None,
                            bundle_path: Some(
                                state_dir
                                    .join("runs")
                                    .join(missing_primary_run.to_string())
                                    .join("workspace-forgejo-app.bundle")
                                    .display()
                                    .to_string(),
                            ),
                            proposal_path: None,
                            staged_artifact_ids: Vec::new(),
                            immutable_globs: Vec::new(),
                            task_role: None,
                            pr_number_hint: None,
                            allow_force_with_lease_rebase: false,
                            verification_contract: None,
                            contract_sha256: None,
                            autonomy_mode: tsf_policy::config::AutonomyMode::HumanMerge,
                        },
                    })
                    .await
                    .expect_err("missing explicit primary bundle must fail closed before push");
                assert!(
                    format!("{missing_primary_err:?}").contains("primary workspace bundle"),
                    "expected missing primary bundle error, got: {missing_primary_err:?}"
                );

                // Round-15/16 P2-2 & P2-3: Legacy GitHub owner `"v2"` IDs (including repos named
                // `"pr"` or `"ticket"`, 5 segments) MUST NOT be misclassified as v2 provider-qualified!
                for legacy_v2_owner in [
                    "workitem/v2/demo/issue/7",
                    "workitem/v2/pr/issue/7",
                    "workitem/v2/ticket/pr/7",
                ] {
                    assert!(
                        tsf_activities::runner_common::extract_git_host_and_repo_from_workitem_id(
                            legacy_v2_owner
                        )
                        .is_none(),
                        "legacy GitHub owner 'v2' workflow ID '{legacy_v2_owner}' must return None"
                    );
                }
            }
            let pr_statuses = client
                .list_commit_statuses(
                    "operator",
                    "forgejo-app",
                    &fj_pr.head.sha,
                    AuthorityContext::Factory,
                )
                .await
                .expect("list PR head commit statuses on live Forgejo 11");
            assert!(
                pr_statuses
                    .iter()
                    .any(|s| s.context == "tsf/automated-review" && s.status == "success"),
                "expected published tsf/automated-review status on live Forgejo PR head, got {pr_statuses:?}"
            );

            // P2-2: Verify ForgejoGitHost::raw_blob_url generates Forgejo raw URL (zero github.com).
            let raw_url = forgejo_git_host.raw_blob_url(
                "operator/forgejo-app",
                "_tsf-artifacts/pr-1",
                "shot.png",
            );
            assert!(
                raw_url.starts_with(&forgejo.base_url)
                    && raw_url.ends_with("/operator/forgejo-app/raw/branch/_tsf-artifacts/pr-1/shot.png")
                    && !raw_url.contains("github"),
                "Forgejo raw_blob_url must point to Forgejo origin, got {raw_url}"
            );

            // P1-7: Verify hybrid PR body omits `Closes #N` and emits canonical `Tracks ...` link!
            let hybrid_pr_body = render_draft_pr_body_for_tracker(
                42,
                false,
                "operator/hybrid-tickets",
                Some(&format!("{}/operator/hybrid-tickets/issues/42", forgejo.base_url)),
                &CodeChangeProposal {
                    pr_title: "Fix hybrid".into(),
                    summary_md: "Summary".into(),
                    evidence_md: "Evidence".into(),
                    merge_danger_md: "Low".into(),
                    change_kind: tsf_policy::mcp::ChangeKind::Bugfix,
                    review_replies: Vec::new(),
                },
                &BTreeMap::new(),
                &[],
            );
            assert!(
                !hybrid_pr_body.contains("Closes #42")
                    && hybrid_pr_body.contains("Tracks [operator/hybrid-tickets#42]"),
                "hybrid PR body MUST NOT emit local Closes #42, got:\n{hybrid_pr_body}"
            );

            // P1-8: Standalone PR Rework (`workitem/v2/pr/github/mikeacjones%2Fcode-repo/7`) on a
            // hybrid GitHub+Forgejo project MUST NOT route labels/comments to Forgejo ticket #7!
            let standalone_pub = LiveImplementEffectsPublisher::new_multi_provider(
                state_dir.clone(),
                Arc::clone(&ledger),
                None,
                Arc::new(FactoryKeychain::in_dir(&state_dir)),
                "unused".into(),
                "TSF".into(),
                "tsf@example.test".into(),
                None,
                None,
                None,
                git_hosts_map.clone(),
                trackers_map.clone(),
            );
            let standalone_err = standalone_pub
                .publish_implement_effects(PublishImplementEffectsInput {
                    run_id: RunId::from_parts(1_700_000_000_175, 33),
                    workitem_id: "workitem/v2/pr/github/mikeacjones%2Fcode-repo/7".into(),
                    project_id: "hybrid-proj".into(),
                    owner: "mikeacjones".into(),
                    repo: "code-repo".into(),
                    issue_number: 7,
                    epoch_id: 1,
                    pool: RunnerPool::LinuxStandard,
                    task_role: None,
                    harness: None,
                    model: None,
                    duration_ms: 1,
                    started_at_ms: 1,
                    finished_at_ms: 2,
                    usage: UsageStats::default(),
                    effect: ImplementEffectKind::OperatorPaused { pr_number: Some(7) },
                })
                .await
                .expect_err("standalone GitHub PR must fail closed on missing GitHub surface rather than mutating Forgejo ticket #7");
            assert!(
                format!("{standalone_err:?}").contains("github"),
                "standalone GitHub PR must target github (NOT forgejo_local), got {standalone_err:?}"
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
                        git_host: None,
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
                trackers_map.clone(),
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

            // P1-1: Fail-once Temporal dispatch MUST preserve the Forgejo `label_updated` ->
            // `tsf:ready` transition across retries (never advancing `forgejo_issue_labels` before
            // Temporal accepts the signal!).
            struct FailOnceTriggerClient {
                failed_once: AtomicBool,
                received_labels: Mutex<Vec<Option<String>>>,
            }
            impl WebhookTriggerClient for FailOnceTriggerClient {
                fn signal_with_start_workitem<'a>(
                    &'a self,
                    _input: WorkItemWorkflowInput,
                    signal: WorkItemSignal,
                ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                    Box::pin(async move {
                        if !self.failed_once.swap(true, Ordering::SeqCst) {
                            return Err("simulated transient Temporal outage".into());
                        }
                        self.received_labels.lock().unwrap().push(signal.label);
                        Ok(())
                    })
                }
            }
            let fail_once_client = Arc::new(FailOnceTriggerClient {
                failed_once: AtomicBool::new(false),
                received_labels: Mutex::new(Vec::new()),
            });
            let fail_once_ledger = Arc::new(Mutex::new(
                RunsLedger::open(state_dir.join("runs-fail-once.db")).unwrap(),
            ));
            let fail_once_proc = WebhookProcessor::new(
                fail_once_ledger,
                Arc::new(StaticProjectsProvider::new(projects.clone())),
                Arc::clone(&fail_once_client) as Arc<dyn WebhookTriggerClient>,
            )
            .with_operator_login("operator");
            let first_err = fail_once_proc
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &hdr_blocker,
                    &body_blocker,
                    forgejo_host.clone(),
                    forgejo.base_url.clone(),
                    1_700_000_000_720,
                    Vec::new(),
                )
                .await
                .expect_err("first attempt fails transiently");
            assert!(matches!(first_err, WebhookProcessError::Dispatch { .. }));
            let retry_ok = fail_once_proc
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &hdr_blocker,
                    &body_blocker,
                    forgejo_host.clone(),
                    forgejo.base_url.clone(),
                    1_700_000_000_725,
                    Vec::new(),
                )
                .await
                .expect("retry after transient Temporal outage succeeds");
            assert!(matches!(retry_ok, WebhookProcessOutcome::Dispatched { .. }));
            assert_eq!(
                fail_once_client.received_labels.lock().unwrap().as_slice(),
                &[Some("tsf:ready".to_string())],
                "redelivery after failed Temporal dispatch MUST preserve the `tsf:ready` label transition!"
            );

            // P1-4: Hybrid `GitHub + Forgejo` project with OMITTED `ticket_tracker_repository`
            // (defaulting to primary repo slug) automatically derives its Forgejo binding!
            let default_hybrid_projects = ProjectsConfig::from_toml_str(
                r#"
version = 1

[[projects]]
project_id = "default-hybrid"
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
owner = "operator"
name = "hybrid-tickets"
role = "primary"
"#,
            )
            .unwrap();
            let default_hyb_ledger = Arc::new(Mutex::new(
                RunsLedger::open(state_dir.join("runs-default-hybrid.db")).unwrap(),
            ));
            let default_hyb_client = Arc::new(FailOnceTriggerClient {
                failed_once: AtomicBool::new(true),
                received_labels: Mutex::new(Vec::new()),
            });
            let default_hyb_proc = WebhookProcessor::new(
                default_hyb_ledger,
                Arc::new(StaticProjectsProvider::new(default_hybrid_projects)),
                default_hyb_client,
            )
            .with_operator_login("operator");
            let default_hyb_out = default_hyb_proc
                .process_verified_forgejo_http_delivery(
                    webhook_secret,
                    &hdr_hyb_open,
                    &body_hyb_open,
                    forgejo_host.clone(),
                    forgejo.base_url.clone(),
                    1_700_000_000_730,
                    Vec::new(),
                )
                .await
                .expect("default-slug hybrid project routes Forgejo ticket webhook");
            assert!(
                matches!(default_hyb_out, WebhookProcessOutcome::Dispatched { .. }),
                "hybrid project with omitted ticket_tracker_repository MUST route matching slug, got {default_hyb_out:?}"
            );

            // P1-7: Merging a hybrid GitHub PR via `WebhookProcessor::with_ticket_tracker`
            // automatically closes the authoritative external Forgejo ticket!
            let merge_close_issue = forgejo
                .create_issue("hybrid-tickets", "Hybrid merge-close target", "Closed on GitHub PR merge.")
                .await;
            let merge_close_ledger = Arc::new(Mutex::new(
                RunsLedger::open(state_dir.join("runs-merge-close.db")).unwrap(),
            ));
            let merge_close_client = Arc::new(FailOnceTriggerClient {
                failed_once: AtomicBool::new(true),
                received_labels: Mutex::new(Vec::new()),
            });
            let merge_close_proc = WebhookProcessor::new(
                Arc::clone(&merge_close_ledger),
                Arc::new(StaticProjectsProvider::new(projects.clone())),
                Arc::clone(&merge_close_client) as Arc<dyn WebhookTriggerClient>,
            )
            .with_operator_login("operator")
            .with_ticket_tracker(Arc::clone(
                trackers_map
                    .get(&TicketTrackerId::new("forgejo_local").unwrap())
                    .unwrap(),
            ));
            // Round-8 P1-3: Hybrid PR merge onto a NON-default branch MUST NOT close the external
            // Forgejo ticket; and missing external tracker on a default-branch merge MUST fail
            // closed and release `delivery_guid` so redelivery retries durably!
            let non_default_payload = json!({
                "action": "closed",
                "repository": {
                    "name": "code-repo",
                    "default_branch": "main",
                    "owner": { "login": "mikeacjones" }
                },
                "sender": { "login": "operator" },
                "pull_request": {
                    "number": 98,
                    "title": "Backport hybrid ticket",
                    "body": format!("<!-- tsf-workitem: issue/{merge_close_issue} -->\nTracks operator/hybrid-tickets#{merge_close_issue}"),
                    "merged": true,
                    "merge_commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "head": { "ref": "tsf/hybrid-98", "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
                    "base": { "ref": "release/v1", "sha": "cccccccccccccccccccccccccccccccccccccccc" }
                }
            });
            let _ = merge_close_proc
                .process_delivery(tsf_activities::webhook::IncomingWebhookDelivery {
                    delivery_guid: "gh-hybrid-merge-non-default-1".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "pull_request".into(),
                    payload: non_default_payload,
                    received_at_ms: 1_700_000_000_735,
                })
                .await
                .expect("non-default hybrid merge processed");
            let still_open_issue = client
                .get_issue(
                    "operator",
                    "hybrid-tickets",
                    merge_close_issue,
                    AuthorityContext::Factory,
                )
                .await
                .expect("fetch Forgejo ticket after non-default merge");
            assert_eq!(
                still_open_issue.state, "open",
                "hybrid PR merge into non-default branch MUST NOT close external Forgejo ticket"
            );

            let gh_merged_pr_payload = json!({
                "action": "closed",
                "repository": {
                    "name": "code-repo",
                    "default_branch": "main",
                    "owner": { "login": "mikeacjones" }
                },
                "sender": { "login": "operator" },
                "pull_request": {
                    "number": 99,
                    "title": "Implement hybrid ticket",
                    "body": format!("<!-- tsf-workitem: issue/{merge_close_issue} -->\nTracks operator/hybrid-tickets#{merge_close_issue}"),
                    "merged": true,
                    "merge_commit_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "head": { "ref": "tsf/hybrid-99", "sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
                    "base": { "ref": "main", "sha": "cccccccccccccccccccccccccccccccccccccccc" }
                }
            });
            // Missing tracker on WebhookProcessor MUST fail closed and release `delivery_guid`!
            let missing_tracker_proc = WebhookProcessor::new(
                Arc::clone(&merge_close_ledger),
                Arc::new(StaticProjectsProvider::new(projects.clone())),
                Arc::clone(&merge_close_client) as Arc<dyn WebhookTriggerClient>,
            )
            .with_operator_login("operator");
            let missing_err = missing_tracker_proc
                .process_delivery(tsf_activities::webhook::IncomingWebhookDelivery {
                    delivery_guid: "gh-hybrid-merge-close-1".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "pull_request".into(),
                    payload: gh_merged_pr_payload.clone(),
                    received_at_ms: 1_700_000_000_738,
                })
                .await
                .expect_err("missing external tracker on hybrid merge MUST fail closed");
            assert!(matches!(missing_err, WebhookProcessError::Dispatch { .. }));

            // Redelivery of the EXACT same `delivery_guid` once tracker is wired succeeds & closes!
            let _ = merge_close_proc
                .process_delivery(tsf_activities::webhook::IncomingWebhookDelivery {
                    delivery_guid: "gh-hybrid-merge-close-1".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "pull_request".into(),
                    payload: gh_merged_pr_payload,
                    received_at_ms: 1_700_000_000_740,
                })
                .await
                .expect("hybrid GitHub PR merge redelivery succeeds after delivery_guid release");
            let closed_hyb_issue = client
                .get_issue(
                    "operator",
                    "hybrid-tickets",
                    merge_close_issue,
                    AuthorityContext::Factory,
                )
                .await
                .expect("fetch Forgejo ticket after hybrid GitHub PR merge");
            assert_eq!(
                closed_hyb_issue.state, "closed",
                "hybrid GitHub PR merge MUST reconcile and close authoritative Forgejo ticket"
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
