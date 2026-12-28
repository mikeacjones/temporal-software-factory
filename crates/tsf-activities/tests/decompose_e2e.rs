#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tempfile::TempDir;
use temporalio_client::{
    ClientOptions, WorkflowQueryOptions, WorkflowSignalOptions, WorkflowStartOptions,
};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::LocalSet;
use tsf_activities::agent::AgentRunExecutor;
use tsf_activities::check::{CheckEffectsPublisher, CheckRunExecutor};
use tsf_activities::decompose::{
    LiveDecomposeConfig, LiveDecomposeExecutor, MutationPacer,
};
use tsf_activities::implement::{ImplementEffectsPublisher, LiveWorkItemContextFetcher};
use tsf_activities::review::{ReviewContextFetcher, ReviewEffectsPublisher};
use tsf_activities::webhook::{
    IncomingWebhookDelivery, LiveBlockerDependencyResolver, StaticProjectsProvider,
    TemporalTriggerClient, WebhookProcessor,
};
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::github::{GitHubAppClient, HumanSurface};
use tsf_adapters::github_subissues::SubIssueSummary;
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{CheckTier, GitHubAppConfig, ProjectsConfig};
use tsf_policy::contract::{ContractCheck, VerificationContract, parse_verification_contract};
use tsf_policy::decompose::parse_decompose_marker;
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::harness::{HarnessKind, RoutingTier, UsageStats};
use tsf_policy::mcp::{
    AgentTaskRole, ChangeKind, ChildSpec, CodeChangeProposal, DecomposePlanProposal,
    ReviewVerdictProposal, RunProposal,
};
use tsf_policy::triage::BaseCheckResult;
use tsf_workflows::activities::{
    BrokerContextSnapshot, ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteCheckRunInput,
    ExecuteCheckRunOutput, FetchReviewContextInput, FetchReviewContextOutput,
    LookupBaseCheckCacheInput, PublishCheckEffectsInput, PublishCheckEffectsOutput,
    PublishImplementEffectsInput, PublishImplementEffectsOutput, PublishReviewEffectsInput,
    PublishReviewEffectsOutput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    WorkItemWorkflow, WorkItemWorkflowSnapshot, workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};

fn generate_test_rsa_pem() -> Vec<u8> {
    let dir = TempDir::new().unwrap();
    let priv_path = dir.path().join("app.pem");
    let status = Command::new("/usr/bin/openssl")
        .args(["genrsa", "-out", priv_path.to_str().unwrap(), "2048"])
        .status()
        .expect("openssl genrsa");
    assert!(status.success());
    std::fs::read(&priv_path).unwrap()
}

fn sample_contract(cmd: &str) -> VerificationContract {
    VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "slice-test".into(),
            cmd: cmd.into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: vec![".tsf.toml".into()],
        behavioral_criteria: vec![
            "Positive: slice passes executable verification check.".into(),
            "Negative: slice leaves existing callers intact.".into(),
        ],
    }
}

struct RecordingPacer {
    delays: Arc<Mutex<Vec<Duration>>>,
}

impl MutationPacer for RecordingPacer {
    fn pace<'a>(&'a self, delay: Duration) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            self.delays.lock().unwrap().push(delay);
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordedGitHubMutation {
    CreateIssue { number: u64, labels: Vec<String> },
    UpdateIssue { number: u64 },
    LinkSubIssue { parent: u64, sub_issue_id: u64 },
    WireBlockedBy { child: u64, blocker_id: u64 },
    AddLabels { number: u64, labels: Vec<String> },
    RemoveLabel { number: u64, label: String },
}

#[derive(Default)]
struct MockDecomposeGitHubState {
    next_issue_number: u64,
    issues: BTreeMap<u64, SubIssueSummary>,
    comments_by_issue: BTreeMap<u64, Vec<(u64, String)>>,
    sub_issues_by_parent: BTreeMap<u64, Vec<u64>>,
    blocked_by_db_ids: BTreeMap<u64, Vec<u64>>,
    mutations: Vec<RecordedGitHubMutation>,
    /// Inject a single HTTP 429 (`Retry-After: 1`) on the 2nd `POST /sub_issues` call!
    rate_limit_on_sub_issue_link_call: Option<usize>,
    sub_issue_link_calls: usize,
}

impl MockDecomposeGitHubState {
    fn seed_parent_issue(&mut self, number: u64, title: &str, body: &str) {
        self.issues.insert(
            number,
            SubIssueSummary {
                id: 800_000 + number,
                number,
                title: title.into(),
                body: body.into(),
                state: "open".into(),
                labels: vec!["tsf:decompose".into()],
            },
        );
    }
}

async fn start_mock_decompose_github(state: Arc<Mutex<MockDecomposeGitHubState>>) -> String {
    let app = Router::new()
        .route(
            "/app/installations/{id}/access_tokens",
            post(|| async {
                (
                    StatusCode::CREATED,
                    Json(json!({
                        "token": "ghs_decompose_e2e_tok",
                        "expires_at": "2099-01-01T00:00:00Z"
                    })),
                )
            }),
        )
        .route(
            "/repos/{owner}/{repo}/git/ref/heads/{*branch}",
            get(
                |AxumPath((_o, _r, branch)): AxumPath<(String, String, String)>| async move {
                    if branch == "main" {
                        (
                            StatusCode::OK,
                            Json(json!({ "object": { "sha": "base-sha-main-49" } })),
                        )
                            .into_response()
                    } else {
                        StatusCode::NOT_FOUND.into_response()
                    }
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/pulls",
            get(|| async { (StatusCode::OK, Json(json!([]))) }),
        )
        .route(
            "/repos/{owner}/{repo}/issues",
            get(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>| async move {
                    let guard = st.lock().unwrap();
                    let items: Vec<Value> = guard
                        .issues
                        .values()
                        .map(|iss| {
                            json!({
                                "id": iss.id,
                                "number": iss.number,
                                "title": iss.title,
                                "body": iss.body,
                                "state": iss.state,
                                "labels": iss.labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
                            })
                        })
                        .collect();
                    (StatusCode::OK, Json(Value::Array(items)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    if guard.next_issue_number < 101 {
                        guard.next_issue_number = 101;
                    }
                    let number = guard.next_issue_number;
                    guard.next_issue_number += 1;
                    let db_id = 900_000 + number;
                    let title = body["title"].as_str().unwrap_or("").to_string();
                    let issue_body = body["body"].as_str().unwrap_or("").to_string();
                    let labels: Vec<String> = body["labels"]
                        .as_array()
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    guard.issues.insert(
                        number,
                        SubIssueSummary {
                            id: db_id,
                            number,
                            title: title.clone(),
                            body: issue_body.clone(),
                            state: "open".into(),
                            labels: labels.clone(),
                        },
                    );
                    guard.mutations.push(RecordedGitHubMutation::CreateIssue {
                        number,
                        labels: labels.clone(),
                    });
                    (
                        StatusCode::CREATED,
                        Json(json!({
                            "id": db_id,
                            "number": number,
                            "title": title,
                            "body": issue_body,
                            "state": "open",
                            "labels": labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}",
            get(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 AxumPath((_o, _r, number)): AxumPath<(String, String, u64)>| async move {
                    let guard = st.lock().unwrap();
                    let Some(iss) = guard.issues.get(&number) else {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({"message": "not found"})),
                        );
                    };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": iss.id,
                            "number": iss.number,
                            "title": iss.title,
                            "body": iss.body,
                            "state": iss.state,
                            "labels": iss.labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
                        })),
                    )
                },
            )
            .patch(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 AxumPath((_o, _r, number)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    let Some(iss) = guard.issues.get_mut(&number) else {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({"message": "not found"})),
                        );
                    };
                    if let Some(t) = body["title"].as_str() {
                        iss.title = t.to_string();
                    }
                    if let Some(b) = body["body"].as_str() {
                        iss.body = b.to_string();
                    }
                    if let Some(s) = body["state"].as_str() {
                        iss.state = s.to_string();
                    }
                    let cloned = iss.clone();
                    guard
                        .mutations
                        .push(RecordedGitHubMutation::UpdateIssue { number });
                    (
                        StatusCode::OK,
                        Json(json!({
                            "id": cloned.id,
                            "number": cloned.number,
                            "title": cloned.title,
                            "body": cloned.body,
                            "state": cloned.state,
                            "labels": cloned.labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
                        })),
                    )
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}/comments",
            get(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 AxumPath((_o, _r, number)): AxumPath<(String, String, u64)>| async move {
                    let guard = st.lock().unwrap();
                    let list = guard
                        .comments_by_issue
                        .get(&number)
                        .cloned()
                        .unwrap_or_default();
                    let items: Vec<Value> = list
                        .into_iter()
                        .map(|(cid, b)| {
                            json!({
                                "id": cid,
                                "body": b,
                                "user": { "login": "tsf-factory[bot]", "type": "Bot" }
                            })
                        })
                        .collect();
                    (StatusCode::OK, Json(Value::Array(items)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 AxumPath((_o, _r, number)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    let list = guard.comments_by_issue.entry(number).or_default();
                    let cid = 50_000 + (number * 100) + (list.len() as u64 + 1);
                    list.push((cid, body["body"].as_str().unwrap_or("").to_string()));
                    (StatusCode::CREATED, Json(json!({ "id": cid })))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/comments/{cid}",
            patch(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 AxumPath((_o, _r, cid)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    for list in guard.comments_by_issue.values_mut() {
                        for (id, existing_body) in list.iter_mut() {
                            if *id == cid {
                                *existing_body = body["body"].as_str().unwrap_or("").to_string();
                            }
                        }
                    }
                    (StatusCode::OK, Json(json!({ "id": cid })))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}/labels",
            post(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 AxumPath((_o, _r, number)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    let added: Vec<String> = body["labels"]
                        .as_array()
                        .or_else(|| body.as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    if let Some(iss) = guard.issues.get_mut(&number) {
                        for l in &added {
                            if !iss.labels.contains(l) {
                                iss.labels.push(l.clone());
                            }
                        }
                    }
                    guard.mutations.push(RecordedGitHubMutation::AddLabels {
                        number,
                        labels: added,
                    });
                    (StatusCode::OK, Json(json!([])))
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{number}/labels/{label}",
            delete(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 AxumPath((_o, _r, number, label)): AxumPath<(String, String, u64, String)>| async move {
                    let mut guard = st.lock().unwrap();
                    let decoded = label.replace("%3A", ":").replace("%3a", ":");
                    if let Some(iss) = guard.issues.get_mut(&number) {
                        iss.labels.retain(|l| l != &decoded);
                    }
                    guard.mutations.push(RecordedGitHubMutation::RemoveLabel {
                        number,
                        label: decoded,
                    });
                    StatusCode::OK
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{parent}/sub_issues",
            get(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 AxumPath((_o, _r, parent)): AxumPath<(String, String, u64)>| async move {
                    let guard = st.lock().unwrap();
                    let ids = guard
                        .sub_issues_by_parent
                        .get(&parent)
                        .cloned()
                        .unwrap_or_default();
                    let items: Vec<Value> = ids
                        .into_iter()
                        .filter_map(|db_id| guard.issues.values().find(|i| i.id == db_id))
                        .map(|iss| {
                            json!({
                                "id": iss.id,
                                "number": iss.number,
                                "title": iss.title,
                                "body": iss.body,
                                "state": iss.state,
                                "labels": iss.labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
                            })
                        })
                        .collect();
                    (StatusCode::OK, Json(Value::Array(items)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 AxumPath((_o, _r, parent)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    guard.sub_issue_link_calls += 1;
                    if guard.rate_limit_on_sub_issue_link_call == Some(guard.sub_issue_link_calls) {
                        return (
                            StatusCode::TOO_MANY_REQUESTS,
                            [(header::RETRY_AFTER, HeaderValue::from_static("1"))],
                            Json(json!({"message": "secondary rate limit"})),
                        )
                            .into_response();
                    }
                    let sub_id = body["sub_issue_id"].as_u64().unwrap_or(0);
                    if !guard.issues.values().any(|i| i.id == sub_id) {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({"message": "unknown sub_issue_id database ID"})),
                        )
                            .into_response();
                    }
                    let list = guard.sub_issues_by_parent.entry(parent).or_default();
                    if list.contains(&sub_id) {
                        return (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({"message": "already a sub-issue"})),
                        )
                            .into_response();
                    }
                    list.push(sub_id);
                    guard.mutations.push(RecordedGitHubMutation::LinkSubIssue {
                        parent,
                        sub_issue_id: sub_id,
                    });
                    (StatusCode::CREATED, Json(json!({ "sub_issue_id": sub_id }))).into_response()
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{child}/dependencies/blocked_by",
            get(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 AxumPath((_o, _r, child)): AxumPath<(String, String, u64)>| async move {
                    let guard = st.lock().unwrap();
                    let ids = guard
                        .blocked_by_db_ids
                        .get(&child)
                        .cloned()
                        .unwrap_or_default();
                    let items: Vec<Value> = ids
                        .into_iter()
                        .filter_map(|db_id| guard.issues.values().find(|i| i.id == db_id))
                        .map(|iss| {
                            json!({
                                "id": iss.id,
                                "number": iss.number,
                                "title": iss.title,
                                "body": iss.body,
                                "state": iss.state,
                                "labels": iss.labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
                            })
                        })
                        .collect();
                    (StatusCode::OK, Json(Value::Array(items)))
                },
            )
            .post(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 AxumPath((_o, _r, child)): AxumPath<(String, String, u64)>,
                 Json(body): Json<Value>| async move {
                    let mut guard = st.lock().unwrap();
                    let blocker_id = body["issue_id"].as_u64().unwrap_or(0);
                    if !guard.issues.values().any(|i| i.id == blocker_id) {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(json!({"message": "unknown issue_id database ID"})),
                        )
                            .into_response();
                    }
                    let list = guard.blocked_by_db_ids.entry(child).or_default();
                    if list.contains(&blocker_id) {
                        return (
                            StatusCode::UNPROCESSABLE_ENTITY,
                            Json(json!({"message": "dependency already exists"})),
                        )
                            .into_response();
                    }
                    list.push(blocker_id);
                    guard.mutations.push(RecordedGitHubMutation::WireBlockedBy {
                        child,
                        blocker_id,
                    });
                    (StatusCode::CREATED, Json(json!({ "issue_id": blocker_id }))).into_response()
                },
            ),
        )
        .route(
            "/repos/{owner}/{repo}/issues/{blocker}/dependencies/blocking",
            get(
                |State(st): State<Arc<Mutex<MockDecomposeGitHubState>>>,
                 AxumPath((_o, _r, blocker)): AxumPath<(String, String, u64)>| async move {
                    let guard = st.lock().unwrap();
                    let Some(blocker_iss) = guard.issues.get(&blocker) else {
                        return (StatusCode::OK, Json(json!([])));
                    };
                    let blocker_db_id = blocker_iss.id;
                    let mut dependents = Vec::new();
                    for (&child_num, b_ids) in &guard.blocked_by_db_ids {
                        if b_ids.contains(&blocker_db_id)
                            && let Some(child_iss) = guard.issues.get(&child_num)
                        {
                            dependents.push(json!({
                                "id": child_iss.id,
                                "number": child_iss.number,
                                "title": child_iss.title,
                                "body": child_iss.body,
                                "state": child_iss.state,
                                "labels": child_iss.labels.iter().map(|l| json!({"name": l})).collect::<Vec<_>>(),
                            }));
                        }
                    }
                    (StatusCode::OK, Json(Value::Array(dependents)))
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

fn build_gh_client(base_url: &str) -> Arc<GitHubAppClient> {
    let secrets = Arc::new(InMemorySecretStore::new());
    secrets
        .set_secret("gh-pem", &generate_test_rsa_pem())
        .unwrap();
    let mut apps = BTreeMap::new();
    apps.insert(
        "mikeacjones".to_string(),
        GitHubAppConfig {
            app_id: 1,
            app_slug: "tsf-factory".into(),
            installation_id: 2,
            private_key_keychain_account: "gh-pem".into(),
            webhook_secret_keychain_account: "wh-sec".into(),
        },
    );
    Arc::new(
        GitHubAppClient::new(apps, secrets)
            .unwrap()
            .with_api_base_url(base_url),
    )
}

#[derive(Default)]
struct E2eRunnerTrack {
    in_flight_implement: usize,
    max_in_flight_implement: usize,
    implemented_workitems: Vec<String>,
    decompose_roles_seen: Vec<(AgentTaskRole, RoutingTier)>,
}

struct ScriptedAgentExecutor {
    plan: DecomposePlanProposal,
    track: Arc<Mutex<E2eRunnerTrack>>,
    two_in_flight_notify: Arc<Notify>,
    release_implement_gate: Arc<Notify>,
    gate_implement: bool,
}

impl AgentRunExecutor for ScriptedAgentExecutor {
    fn execute_agent<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
        _drain: Arc<std::sync::atomic::AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteAgentRunOutput, ActivityError>> + Send + 'a>> {
        Box::pin(async move {
            if input.role == AgentTaskRole::Decompose {
                self.track
                    .lock()
                    .unwrap()
                    .decompose_roles_seen
                    .push((input.role, input.tier));
                return Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Agy),
                    model: Some("gemini-4-carbon-high".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::DecomposePlan(self.plan.clone())),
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
                    staged_artifact_ids: vec![],
                    discoveries_recorded: 0,
                    num_turns: 2,
                    usage: UsageStats::default(),
                    duration_ms: 40,
                    started_at_ms: 1000,
                    finished_at_ms: 1040,
                });
            }

            if input.role == AgentTaskRole::Implement {
                {
                    let mut st = self.track.lock().unwrap();
                    st.in_flight_implement += 1;
                    if st.in_flight_implement > st.max_in_flight_implement {
                        st.max_in_flight_implement = st.in_flight_implement;
                    }
                    if let Some(wi) = &input.workitem_id {
                        st.implemented_workitems.push(wi.clone());
                    }
                    if st.in_flight_implement == 2 {
                        self.two_in_flight_notify.notify_waiters();
                    }
                }
                if self.gate_implement {
                    self.release_implement_gate.notified().await;
                }
                {
                    let mut st = self.track.lock().unwrap();
                    st.in_flight_implement = st.in_flight_implement.saturating_sub(1);
                }
                return Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Agy),
                    model: Some("gemini-4-neon-high".into()),
                    observed_model_family: None,
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                        pr_title: "feat: implement child slice".into(),
                        summary_md: "summary".into(),
                        evidence_md: "evidence".into(),
                        merge_danger_md: "low".into(),
                        change_kind: ChangeKind::NewFeature,
                        review_replies: vec![],
                    })),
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
                    staged_artifact_ids: vec![],
                    discoveries_recorded: 0,
                    num_turns: 1,
                    usage: UsageStats::default(),
                    duration_ms: 30,
                    started_at_ms: 1000,
                    finished_at_ms: 1030,
                });
            }

            Ok(ExecuteAgentRunOutput {
                run_id: input.run_id,
                succeeded: true,
                harness: Some(HarnessKind::Claude),
                model: Some("opus".into()),
                observed_model_family: None,
                rebind_cli_slot: None,
                proposal: Some(RunProposal::ReviewVerdict(ReviewVerdictProposal {
                    blocking: vec![],
                    judgement_calls: vec![],
                })),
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
                staged_artifact_ids: vec![],
                discoveries_recorded: 0,
                num_turns: 1,
                usage: UsageStats::default(),
                duration_ms: 20,
                started_at_ms: 1000,
                finished_at_ms: 1020,
            })
        })
    }
}

struct StubCheckExecutor;
impl CheckRunExecutor for StubCheckExecutor {
    fn execute_check<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
        _drain: Arc<std::sync::atomic::AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteCheckRunOutput, ActivityError>> + Send + 'a>> {
        Box::pin(async move {
            Ok(ExecuteCheckRunOutput {
                run_id: input.run_id,
                passed: true,
                check_config_sha: "cfg".into(),
                flaky_reruns_allowed: 0,
                failing_step: None,
                exit_code: Some(0),
                raw_excerpt: "ok".into(),
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                duration_ms: 5,
                step_results: vec![],
                archive_path: None,
                started_at_ms: 0,
                finished_at_ms: 5,
                adversarial_enabled: false,
                force_human_merge: false,
                policy_floor_relaxations: vec![],
                forbidden_path_failure: None,
                climb_measurement: None,
                executed_tests: None,
                perf_guard_results: Vec::new(),
                perf_evidence: None,
                verified_companions: Vec::new(),
                check_group_name: None,
                failure_artifact_paths: Vec::new(),
            })
        })
    }
}

struct StubCheckPublisher;
impl CheckEffectsPublisher for StubCheckPublisher {
    fn lookup_base_check_cache<'a>(
        &'a self,
        _input: LookupBaseCheckCacheInput,
    ) -> Pin<Box<dyn Future<Output = Result<Option<BaseCheckResult>, ActivityError>> + Send + 'a>>
    {
        Box::pin(async { Ok(None) })
    }

    fn publish_check_effects<'a>(
        &'a self,
        input: PublishCheckEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishCheckEffectsOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            Ok(PublishCheckEffectsOutput {
                run_id: input.run_id,
                check_run_id: Some(1),
                ledger_recorded: true,
                base_cache_written: false,
                pinned_comment_id: Some(1),
            })
        })
    }
}

struct StubImplementPublisher;
impl ImplementEffectsPublisher for StubImplementPublisher {
    fn publish_implement_effects<'a>(
        &'a self,
        input: PublishImplementEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishImplementEffectsOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let published_pr = matches!(
                input.effect,
                tsf_workflows::activities::ImplementEffectKind::CodeChange { .. }
            );
            Ok(PublishImplementEffectsOutput {
                run_id: input.run_id,
                published_pr,
                pr_number: published_pr.then_some(300 + input.issue_number),
                pr_url: published_pr
                    .then(|| format!("https://github.com/o/r/pull/{}", 300 + input.issue_number)),
                head_sha: published_pr.then(|| format!("head-{}", input.issue_number)),
                base_sha: published_pr.then(|| "base-sha-main-49".into()),
                branch_name: published_pr.then(|| format!("tsf/issue-{}", input.issue_number)),
                pinned_comment_id: Some(1),
                fault_code: None,
                fault_detail: None,
                observed_remote_head_sha: None,
                published_repos: vec![],
                force_human_merge: false,
            })
        })
    }
}

struct StubReviewContext;
impl ReviewContextFetcher for StubReviewContext {
    fn fetch_review_context<'a>(
        &'a self,
        input: FetchReviewContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchReviewContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            Ok(FetchReviewContextOutput {
                pr_number: input.pr_number,
                pr_node_id: format!("PR_{}", input.pr_number),
                pr_title: "PR".into(),
                pr_state: "open".into(),
                pr_is_draft: true,
                has_tsf_review_label: false,
                head_branch: "tsf/branch".into(),
                head_sha: input.head_sha_hint.unwrap_or_else(|| "head".into()),
                base_branch: "main".into(),
                base_sha: "base-sha-main-49".into(),
                changed_paths: vec!["src/lib.rs".into()],
                has_tsf_toml_diff: false,
                prompt_packet_md: "# Review".into(),
                broker_context: BrokerContextSnapshot::default(),
                contract_sha256: None,
                verification_contract: None,
            })
        })
    }
}

struct StubReviewPublisher;
impl ReviewEffectsPublisher for StubReviewPublisher {
    fn publish_review_effects<'a>(
        &'a self,
        input: PublishReviewEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishReviewEffectsOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            Ok(PublishReviewEffectsOutput {
                run_id: input.run_id,
                check_run_id: Some(2),
                conclusion: Some(CheckRunConclusion::Success),
                review_id: Some(3),
                undrafted: true,
                review_requested: true,
                merge_conflict: false,
                pinned_comment_id: Some(1),
            })
        })
    }
}

async fn wait_for_snapshot<F>(
    client: &temporalio_client::Client,
    workflow_id: &str,
    pred: F,
) -> WorkItemWorkflowSnapshot
where
    F: Fn(&WorkItemWorkflowSnapshot) -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let handle = client.get_workflow_handle::<WorkItemWorkflow>(workflow_id.to_string());
        if let Ok(snap) = handle
            .query(WorkItemWorkflow::snapshot, (), WorkflowQueryOptions::default())
            .await
            && pred(&snap)
        {
            return snap;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for snapshot on {workflow_id}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

fn build_projects_toml(autonomy: &str) -> ProjectsConfig {
    ProjectsConfig::from_toml_str(&format!(
        r#"
version = 1
[[projects]]
project_id = "demo-proj"
enabled = true
autonomy_mode = "{autonomy}"
max_concurrent_workitems = 2
max_timeout_minutes = 30
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 2
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo"
role = "primary"
"#
    ))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn human_merge_decompose_reconciles_retry_without_duplicates_promotes_on_approve_plan_caps_concurrency_at_2_and_cascades_on_close()
{
    let tmp = TempDir::new().unwrap();
    let gh_state = Arc::new(Mutex::new(MockDecomposeGitHubState {
        next_issue_number: 101,
        // Inject a 429 rate-limit failure on the 2nd `POST /sub_issues` call AFTER issue #102 was created!
        rate_limit_on_sub_issue_link_call: Some(2),
        ..Default::default()
    }));
    gh_state.lock().unwrap().seed_parent_issue(
        49,
        "Decompose spec-to-sub-issue DAG planner",
        "Full approved specification for #49.",
    );

    let base_url = start_mock_decompose_github(Arc::clone(&gh_state)).await;
    let gh = build_gh_client(&base_url);
    let human_surface: Arc<dyn HumanSurface> = gh.clone();

    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("decompose-e2e-human").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .unwrap();
    let client = env.client().clone();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let pacing_delays = Arc::new(Mutex::new(Vec::new()));
    let trigger_client = Arc::new(
        TemporalTriggerClient::new(client.clone())
            .with_timing(WorkflowTimingConfig {
                stall_deadline_secs: 0,
                ..WorkflowTimingConfig::default()
            })
            .with_coordinator(COORDINATOR_WORKFLOW_ID)
            .with_explore_execution(false),
    );

    let decompose_exec = Arc::new(
        LiveDecomposeExecutor::new(LiveDecomposeConfig {
            state_dir: tmp.path().to_path_buf(),
            ledger: Arc::clone(&ledger),
            github: Arc::clone(&human_surface),
            trigger_client: Some(trigger_client.clone()),
            ops_sink: None,
        })
        .with_mutation_pacing(
            Duration::from_millis(1_000),
            Arc::new(RecordingPacer {
                delays: Arc::clone(&pacing_delays),
            }),
        ),
    );

    let plan = DecomposePlanProposal {
        rationale_md: Some("3 independent frontier slices + 1 downstream join slice".into()),
        children: vec![
            ChildSpec {
                id: "slice-a".into(),
                title: "Slice A (Frontier 1)".into(),
                body_md: "Implement public seam A in `src/a.rs`.".into(),
                depends_on: vec![],
                external_blocked_by: Vec::new(),
                contract: Some(sample_contract("cargo test slice_a")),
            },
            ChildSpec {
                id: "slice-b".into(),
                title: "Slice B (Frontier 2)".into(),
                body_md: "Implement public seam B in `src/b.rs`.".into(),
                depends_on: vec![],
                external_blocked_by: Vec::new(),
                contract: Some(sample_contract("cargo test slice_b")),
            },
            ChildSpec {
                id: "slice-c".into(),
                title: "Slice C (Frontier 3)".into(),
                body_md: "Implement independent slice C in `src/c.rs`.".into(),
                depends_on: vec![],
                external_blocked_by: Vec::new(),
                contract: Some(sample_contract("cargo test slice_c")),
            },
            ChildSpec {
                id: "slice-d".into(),
                title: "Slice D (Blocked by A & B)".into(),
                body_md: "Compose seam A and seam B in `src/d.rs`.".into(),
                depends_on: vec!["slice-a".into(), "slice-b".into()],
                external_blocked_by: Vec::new(),
                contract: Some(sample_contract("cargo test slice_d")),
            },
        ],
    };

    let track = Arc::new(Mutex::new(E2eRunnerTrack::default()));
    let two_in_flight = Arc::new(Notify::new());
    let release_gate = Arc::new(Notify::new());

    let orch_acts = OrchestratorActivitiesImpl::default()
        .with_ledger(Arc::clone(&ledger))
        .with_decompose_executor(decompose_exec)
        .with_context_fetcher(Arc::new(LiveWorkItemContextFetcher::new(
            tmp.path().to_path_buf(),
            Arc::clone(&ledger),
            Arc::clone(&human_surface),
        )))
        .with_implement_publisher(Arc::new(StubImplementPublisher))
        .with_check_publisher(Arc::new(StubCheckPublisher))
        .with_review_context_fetcher(Arc::new(StubReviewContext))
        .with_review_publisher(Arc::new(StubReviewPublisher));

    let runner_acts = RunnerActivitiesImpl::default()
        .with_check_executor(Arc::new(StubCheckExecutor))
        .with_agent_executor(Arc::new(ScriptedAgentExecutor {
            plan,
            track: Arc::clone(&track),
            two_in_flight_notify: Arc::clone(&two_in_flight),
            release_implement_gate: Arc::clone(&release_gate),
            gate_implement: true,
        }));

    let processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(StaticProjectsProvider::new(build_projects_toml("human_merge"))),
        trigger_client,
    )
    .with_dependency_resolver(Arc::new(LiveBlockerDependencyResolver::new(Arc::clone(
        &human_surface,
    ))));

    let local = LocalSet::new();
    local
        .run_until(async {
            let runtime = Runtime::from_current_tokio(Default::default()).unwrap();
            let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
                .detect_nondeterministic_futures(true)
                .register_workflow::<CapacityCoordinatorWorkflow>()
                .unwrap()
                .register_workflow::<RunWorkflow>()
                .unwrap()
                .register_workflow::<WorkItemWorkflow>()
                .unwrap()
                .register_activities(orch_acts)
                .build();
            let linux_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
                .register_activities(runner_acts)
                .build();

            let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let mut linux_worker = Worker::new(&runtime, client.clone(), linux_opts).unwrap();
            let orch_sh = orch_worker.shutdown_handle();
            let linux_sh = linux_worker.shutdown_handle();
            let orch_task = tokio::task::spawn_local(async move { orch_worker.run().await });
            let linux_task = tokio::task::spawn_local(async move { linux_worker.run().await });

            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::default(),
                        budget: CapacityBudget {
                            max_concurrent_agy: 4,
                            max_concurrent_claude: 4,
                            ..CapacityBudget::default()
                        },
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // --- Step A: Label parent #49 `tsf:decompose`; survives HTTP 429 retry with 0 duplicates! ---
            processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "guid-decompose-49".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issues".into(),
                    received_at_ms: 1_765_400_000_000,
                    payload: json!({
                        "action": "labeled",
                        "repository": {
                            "name": "demo",
                            "owner": { "login": "mikeacjones" }
                        },
                        "sender": { "login": "mikeacjones" },
                        "label": { "name": "tsf:decompose" },
                        "issue": {
                            "number": 49,
                            "title": "Decompose spec-to-sub-issue DAG planner",
                            "body": "Full approved specification for #49.",
                            "labels": [{ "name": "tsf:decompose" }]
                        }
                    }),
                })
                .await
                .unwrap();

            let parent_wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 49);
            let parent_snap = wait_for_snapshot(&client, &parent_wf_id, |s| {
                s.completed_decompose_runs == 1
            })
            .await;
            assert_eq!(parent_snap.phase_label, "awaiting_plan_approval");
            assert_eq!(parent_snap.decomposed_child_issues, vec![101, 102, 103, 104]);

            // Verify heavy routing tier, exact 4 created sub-issues (no duplicate #102 despite 429 before link!),
            // database IDs on /sub_issues and /dependencies/blocked_by, markers + contracts, and tsf:intake labels!
            assert_eq!(
                track.lock().unwrap().decompose_roles_seen,
                vec![(AgentTaskRole::Decompose, RoutingTier::Heavy)]
            );
            assert!(
                track.lock().unwrap().implemented_workitems.is_empty(),
                "human_merge children must remain parked at tsf:intake until /tsf approve-plan"
            );
            {
                let gh_guard = gh_state.lock().unwrap();
                let child_numbers: Vec<u64> = gh_guard
                    .issues
                    .keys()
                    .copied()
                    .filter(|&n| n >= 100)
                    .collect();
                assert_eq!(
                    child_numbers,
                    vec![101, 102, 103, 104],
                    "429 retry must reconcile <!-- tsf-decompose --> without filing duplicates"
                );
                let linked_db_ids = gh_guard.sub_issues_by_parent.get(&49).unwrap();
                assert_eq!(
                    linked_db_ids.iter().copied().collect::<BTreeSet<_>>(),
                    BTreeSet::from([900_101, 900_102, 900_103, 900_104])
                );
                assert_eq!(
                    gh_guard.blocked_by_db_ids.get(&104).unwrap(),
                    &vec![900_101, 900_102]
                );
                for (num, expected_slug) in [
                    (101u64, "slice-a"),
                    (102, "slice-b"),
                    (103, "slice-c"),
                    (104, "slice-d"),
                ] {
                    let iss = gh_guard.issues.get(&num).unwrap();
                    assert_eq!(iss.labels, vec!["tsf:intake".to_string()]);
                    let marker = parse_decompose_marker(&iss.body).expect("decompose marker");
                    assert_eq!(marker.parent_issue_number, 49);
                    assert_eq!(marker.node_slug, expected_slug);
                    let contract = parse_verification_contract(&iss.body)
                        .unwrap()
                        .expect("verification contract marker");
                    assert!(!contract.contract.verifications.is_empty());
                }
            }
            assert!(
                !pacing_delays.lock().unwrap().is_empty(),
                "secondary rate-limit pacer must be invoked between GitHub mutations"
            );
            {
                let ledger_guard = ledger.lock().unwrap();
                let events = ledger_guard.list_events_after(0, 20).unwrap();
                assert!(
                    events
                        .iter()
                        .all(|e| tsf_policy::ui::UiBlockSchema::parse(&e.block_schema).is_known()),
                    "Decompose must never emit non-spec events.block_schema rows"
                );
            }

            // --- Step B: Operator `/tsf approve-plan` promotes #101..=#104 to `tsf:ready` and kicks off frontier ---
            processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "guid-approve-plan-49".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issue_comment".into(),
                    received_at_ms: 1_765_400_010_000,
                    payload: json!({
                        "action": "created",
                        "repository": {
                            "name": "demo",
                            "owner": { "login": "mikeacjones" }
                        },
                        "sender": { "login": "mikeacjones" },
                        "issue": {
                            "number": 49,
                            "title": "Decompose spec-to-sub-issue DAG planner",
                            "body": "Full approved specification for #49."
                        },
                        "comment": {
                            "id": 7701,
                            "body": "/tsf approve-plan",
                            "user": { "login": "mikeacjones", "type": "User" }
                        }
                    }),
                })
                .await
                .unwrap();

            let _ = wait_for_snapshot(&client, &parent_wf_id, |s| {
                s.phase_label == "decompose_plan_approved"
            })
            .await;

            // Wait for 2 frontier Work items to enter `Implement` concurrently and verify the 3rd waits on ProjectCap (2)!
            tokio::time::timeout(Duration::from_secs(10), two_in_flight.notified())
                .await
                .expect("2 unblocked frontier items must start concurrently");
            tokio::time::sleep(Duration::from_millis(150)).await;
            {
                let st = track.lock().unwrap();
                assert_eq!(st.in_flight_implement, 2);
                assert_eq!(st.max_in_flight_implement, 2);
                assert_eq!(st.implemented_workitems.len(), 2);
            }

            // All 4 sub-issues carry `tsf:ready` (and no longer carry `tsf:intake`).
            {
                let gh_guard = gh_state.lock().unwrap();
                for num in 101..=104 {
                    let iss = gh_guard.issues.get(&num).unwrap();
                    assert!(iss.labels.contains(&"tsf:ready".to_string()));
                    assert!(!iss.labels.contains(&"tsf:intake".to_string()));
                }
            }

            // Release gated frontier runs so #101, #102, and #103 finish while max concurrency stays <= 2!
            for _ in 0..8 {
                release_gate.notify_waiters();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            for num in [101u64, 102, 103] {
                let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", num);
                let _ = wait_for_snapshot(&client, &wf_id, |s| s.completed_implement_runs == 1)
                    .await;
            }
            assert_eq!(track.lock().unwrap().max_in_flight_implement, 2);
            assert!(
                !track
                    .lock()
                    .unwrap()
                    .implemented_workitems
                    .contains(&"workitem/mikeacjones/demo/issue/104".to_string()),
                "#104 must remain blocked until both #101 and #102 close"
            );

            // --- Step C: Close #101 (`remaining_open_blockers = 1`), then close #102 (`remaining = 0` -> #104 cascades!) ---
            gh_state.lock().unwrap().issues.get_mut(&101).unwrap().state = "closed".into();
            processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "guid-close-101".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issues".into(),
                    received_at_ms: 1_765_400_020_000,
                    payload: json!({
                        "action": "closed",
                        "repository": {
                            "name": "demo",
                            "owner": { "login": "mikeacjones" }
                        },
                        "sender": { "login": "mikeacjones" },
                        "issue": {
                            "number": 101,
                            "state": "closed",
                            "state_reason": "completed",
                            "body": "closed",
                            "labels": [{ "name": "tsf:ready" }]
                        }
                    }),
                })
                .await
                .unwrap();

            let wf_104 = workitem_issue_workflow_id("mikeacjones", "demo", 104);
            let snap_104_partial = wait_for_snapshot(&client, &wf_104, |s| s.received_signals >= 1)
                .await;
            assert_eq!(snap_104_partial.open_blockers, 1);
            assert_eq!(snap_104_partial.completed_implement_runs, 0);

            // Now close #102 AND release the gate for #104's Implement Run!
            gh_state.lock().unwrap().issues.get_mut(&102).unwrap().state = "closed".into();
            let gate_releaser = Arc::clone(&release_gate);
            let ungate_task = tokio::spawn(async move {
                for _ in 0..20 {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    gate_releaser.notify_waiters();
                }
            });

            processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "guid-close-102".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issues".into(),
                    received_at_ms: 1_765_400_030_000,
                    payload: json!({
                        "action": "closed",
                        "repository": {
                            "name": "demo",
                            "owner": { "login": "mikeacjones" }
                        },
                        "sender": { "login": "mikeacjones" },
                        "issue": {
                            "number": 102,
                            "state": "closed",
                            "state_reason": "completed",
                            "body": "closed",
                            "labels": [{ "name": "tsf:ready" }]
                        }
                    }),
                })
                .await
                .unwrap();

            let snap_104_done = wait_for_snapshot(&client, &wf_104, |s| {
                s.completed_implement_runs == 1
            })
            .await;
            let _ = ungate_task.await;
            assert_eq!(snap_104_done.open_blockers, 0);
            assert_eq!(snap_104_done.completed_implement_runs, 1);

            for num in [49u64, 103, 104] {
                let wf_id = workitem_issue_workflow_id("mikeacjones", "demo", num);
                let h = client.get_workflow_handle::<WorkItemWorkflow>(wf_id);
                let _ = h
                    .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                    .await;
                let _ = h.get_result(Default::default()).await;
            }
            let coord_h = client
                .get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
            coord_h
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord_h.get_result(Default::default()).await;

            orch_sh();
            linux_sh();
            let _ = (orch_task.await, linux_task.await);
        })
        .await;

    env.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn autonomous_squash_decompose_wires_blocked_by_before_applying_tsf_ready_and_starts_frontier_directly()
{
    let tmp = TempDir::new().unwrap();
    let gh_state = Arc::new(Mutex::new(MockDecomposeGitHubState {
        next_issue_number: 101,
        ..Default::default()
    }));
    gh_state
        .lock()
        .unwrap()
        .seed_parent_issue(60, "Autonomous spec #60", "Autonomous spec body.");

    let base_url = start_mock_decompose_github(Arc::clone(&gh_state)).await;
    let gh = build_gh_client(&base_url);
    let human_surface: Arc<dyn HumanSurface> = gh.clone();

    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("decompose-e2e-auto").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .unwrap();
    let client = env.client().clone();

    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let trigger_client = Arc::new(
        TemporalTriggerClient::new(client.clone())
            .with_timing(WorkflowTimingConfig {
                stall_deadline_secs: 0,
                ..WorkflowTimingConfig::default()
            })
            .with_coordinator(COORDINATOR_WORKFLOW_ID)
            .with_explore_execution(false),
    );

    let decompose_exec = Arc::new(
        LiveDecomposeExecutor::new(LiveDecomposeConfig {
            state_dir: tmp.path().to_path_buf(),
            ledger: Arc::clone(&ledger),
            github: Arc::clone(&human_surface),
            trigger_client: Some(trigger_client.clone()),
            ops_sink: None,
        })
        .with_mutation_pacing(
            Duration::from_millis(10),
            Arc::new(RecordingPacer {
                delays: Arc::new(Mutex::new(Vec::new())),
            }),
        ),
    );

    let plan = DecomposePlanProposal {
        rationale_md: None,
        children: vec![
            ChildSpec {
                id: "root-slice".into(),
                title: "Root Slice".into(),
                body_md: "Root slice body".into(),
                depends_on: vec![],
                external_blocked_by: Vec::new(),
                contract: Some(sample_contract("cargo test root_slice")),
            },
            ChildSpec {
                id: "dependent-slice".into(),
                title: "Dependent Slice".into(),
                body_md: "Dependent slice body".into(),
                depends_on: vec!["root-slice".into()],
                external_blocked_by: Vec::new(),
                contract: Some(sample_contract("cargo test dependent_slice")),
            },
        ],
    };

    let track = Arc::new(Mutex::new(E2eRunnerTrack::default()));
    let orch_acts = OrchestratorActivitiesImpl::default()
        .with_ledger(Arc::clone(&ledger))
        .with_decompose_executor(decompose_exec)
        .with_context_fetcher(Arc::new(LiveWorkItemContextFetcher::new(
            tmp.path().to_path_buf(),
            Arc::clone(&ledger),
            Arc::clone(&human_surface),
        )))
        .with_implement_publisher(Arc::new(StubImplementPublisher))
        .with_check_publisher(Arc::new(StubCheckPublisher))
        .with_review_context_fetcher(Arc::new(StubReviewContext))
        .with_review_publisher(Arc::new(StubReviewPublisher));

    let runner_acts = RunnerActivitiesImpl::default()
        .with_check_executor(Arc::new(StubCheckExecutor))
        .with_agent_executor(Arc::new(ScriptedAgentExecutor {
            plan,
            track: Arc::clone(&track),
            two_in_flight_notify: Arc::new(Notify::new()),
            release_implement_gate: Arc::new(Notify::new()),
            gate_implement: false,
        }));

    let processor = WebhookProcessor::new(
        Arc::clone(&ledger),
        Arc::new(StaticProjectsProvider::new(build_projects_toml(
            "autonomous_squash",
        ))),
        trigger_client,
    );

    let local = LocalSet::new();
    local
        .run_until(async {
            let runtime = Runtime::from_current_tokio(Default::default()).unwrap();
            let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
                .detect_nondeterministic_futures(true)
                .register_workflow::<CapacityCoordinatorWorkflow>()
                .unwrap()
                .register_workflow::<RunWorkflow>()
                .unwrap()
                .register_workflow::<WorkItemWorkflow>()
                .unwrap()
                .register_activities(orch_acts)
                .build();
            let linux_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
                .register_activities(runner_acts)
                .build();

            let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let mut linux_worker = Worker::new(&runtime, client.clone(), linux_opts).unwrap();
            let orch_sh = orch_worker.shutdown_handle();
            let linux_sh = linux_worker.shutdown_handle();
            let orch_task = tokio::task::spawn_local(async move { orch_worker.run().await });
            let linux_task = tokio::task::spawn_local(async move { linux_worker.run().await });

            client
                .start_workflow(
                    CapacityCoordinatorWorkflow::run,
                    CoordinatorInput {
                        timing: WorkflowTimingConfig::default(),
                        budget: CapacityBudget::default(),
                    },
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, COORDINATOR_WORKFLOW_ID)
                        .build(),
                )
                .await
                .unwrap();

            // Trigger `/tsf decompose` on parent #60.
            processor
                .process_delivery(IncomingWebhookDelivery {
                    delivery_guid: "guid-slash-decompose-60".into(),
                    owner_app: "mikeacjones".into(),
                    event_type: "issue_comment".into(),
                    received_at_ms: 1_765_400_100_000,
                    payload: json!({
                        "action": "created",
                        "repository": {
                            "name": "demo",
                            "owner": { "login": "mikeacjones" }
                        },
                        "sender": { "login": "mikeacjones" },
                        "issue": {
                            "number": 60,
                            "title": "Autonomous spec #60",
                            "body": "Autonomous spec body."
                        },
                        "comment": {
                            "id": 8801,
                            "body": "/tsf decompose",
                            "user": { "login": "mikeacjones", "type": "User" }
                        }
                    }),
                })
                .await
                .unwrap();

            let parent_wf_id = workitem_issue_workflow_id("mikeacjones", "demo", 60);
            let parent_snap = wait_for_snapshot(&client, &parent_wf_id, |s| {
                s.completed_decompose_runs == 1
            })
            .await;
            assert_eq!(parent_snap.phase_label, "decompose_frontier_active");

            // Unblocked root child #101 starts automatically without `/tsf approve-plan`!
            let wf_101 = workitem_issue_workflow_id("mikeacjones", "demo", 101);
            let _ = wait_for_snapshot(&client, &wf_101, |s| s.completed_implement_runs == 1)
                .await;

            // Dependent child #102 received `tsf:ready` STRICTLY AFTER `blocked_by` was wired, and did NOT start Implement!
            {
                let gh_guard = gh_state.lock().unwrap();
                assert_eq!(
                    gh_guard.issues.get(&101).unwrap().labels,
                    vec!["tsf:ready".to_string()]
                );
                assert_eq!(
                    gh_guard.issues.get(&102).unwrap().labels,
                    vec!["tsf:ready".to_string()]
                );
                let wire_pos = gh_guard
                    .mutations
                    .iter()
                    .position(|m| {
                        matches!(
                            m,
                            RecordedGitHubMutation::WireBlockedBy {
                                child: 102,
                                blocker_id: 900_101
                            }
                        )
                    })
                    .expect("WireBlockedBy on #102");
                let ready_pos = gh_guard
                    .mutations
                    .iter()
                    .position(|m| {
                        matches!(
                            m,
                            RecordedGitHubMutation::AddLabels { number: 102, labels }
                                if labels.contains(&"tsf:ready".to_string())
                        )
                    })
                    .expect("AddLabels(tsf:ready) on #102");
                assert!(
                    wire_pos < ready_pos,
                    "blocked_by edge must be wired BEFORE applying tsf:ready on autonomous_squash"
                );
            }
            assert_eq!(
                track.lock().unwrap().implemented_workitems,
                vec![wf_101.clone()],
                "blocked child #102 must remain parked while #101 is still open"
            );

            for wf_id in [parent_wf_id, wf_101] {
                let h = client.get_workflow_handle::<WorkItemWorkflow>(wf_id);
                let _ = h
                    .signal(WorkItemWorkflow::close, (), WorkflowSignalOptions::default())
                    .await;
                let _ = h.get_result(Default::default()).await;
            }
            let coord_h = client
                .get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);
            coord_h
                .signal(
                    CapacityCoordinatorWorkflow::shutdown,
                    (),
                    WorkflowSignalOptions::default(),
                )
                .await
                .unwrap();
            let _ = coord_h.get_result(Default::default()).await;

            orch_sh();
            linux_sh();
            let _ = (orch_task.await, linux_task.await);
        })
        .await;

    env.shutdown().await.unwrap();
}
