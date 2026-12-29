//! Phase 3H (`#126`) End-to-End Acceptance Suite (Spec §6.2, §7.4, §7.5 Exit Criteria #14–#18, §8.7):
//!
//! 1. Full 3×2 Feature Involvement × Merge Autonomy Matrix across real `WorkItemWorkflow` +
//!    `RunWorkflow` + `CapacityCoordinatorWorkflow` + `RunsLedger` + live Console HTTP routes:
//!    - Cell 1: `hands_on` × `human_merge`
//!    - Cell 2: `hands_on` × `autonomous_squash`
//!    - Cell 3: `checkpoint` × `human_merge` + live `POST /api/v1/features/{id}/checkpoint/request-changes`
//!      (and `/request-changes` alias) driving real `WorkItemWorkflow::request_feature_plan_changes`
//!    - Cell 4: `checkpoint` × `autonomous_squash`
//!    - Cell 5: `autonomous` × `human_merge` (Spec §8.7 non-negotiable invariant: zero-intervention
//!      `PolicyAuthorized` planning, cross-model `DecisionArbiter`, zero-lease `HumanOnlyBlocker`
//!      branch parking + parallel branch delivery + verified resumption, native `blocked_by` DAG,
//!      and strictly ZERO merge authority!)
//!    - Cell 6: `autonomous` × `autonomous_squash` + live emergency `demote-autonomy`
//!    - `max_involvement` clamping enforcement (`autonomous` clamped to `checkpoint`)
//! 2. Crash-safe / retry-safe `POST /api/v1/features/{id}/checkpoint/request-changes` ordering
//!    under transient Temporal dispatch failures (`503 orchestrator_dispatch_failed`).
//! 3. Live `:7334` HTTPS TLS + ECDSA P-256 SPKI pin pairing over Local UDS (`console-local.sock`) +
//!    `ingress-control.sock`, equal remote authority matrix (iOS == LAN Mac vs Local-UDS-only `403`
//!    and CLI-only graduation `403`), immediate HTTPS TLS SSE revocation teardown (`< 2s`), and
//!    Primary/Secondary HTTPS (LAN + Tailscale) failover read + non-double-apply mutation safety.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{DigitallySignedStruct, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde_json::{Value, json};
use tempfile::TempDir;
use temporalio_client::{
    Client, ClientOptions, WorkflowGetResultOptions, WorkflowQueryOptions, WorkflowSignalOptions,
    WorkflowStartOptions,
};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use temporalio_sdk::error::ApplicationFailure;
use temporalio_sdk::testing::{EphemeralExe, LocalWorkflowEnvironmentOptions, WorkflowEnvironment};
use temporalio_sdk::{Runtime, Worker, WorkerOptions};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Notify, oneshot};
use tokio::task::LocalSet;
use tokio_rustls::TlsConnector;
use tower::ServiceExt as _;
use tsf_activities::adversarial::{
    AdversarialEffectsPublisher, AdversarialStage1Executor, AdversarialStage2ContextFetcher,
};
use tsf_activities::agent::AgentRunExecutor;
use tsf_activities::automerge::{AutonomousMergeExecutor, RulesetProtectionReconciler};
use tsf_activities::check::{
    CheckEffectsPublisher, CheckRunExecutor, aggregate_check_run_outcome,
    evaluate_perf_guard_to_check_outcome,
};
use tsf_activities::decompose::{
    DecomposeExecutor, FrontierDispatchSelection, HumanBlockerVerifier,
    kickoff_frontier_children_with_trigger, select_frontier_ready_issues_for_dispatch,
    sync_feature_ledger_state_with_ledger,
};
use tsf_activities::implement::{ImplementEffectsPublisher, WorkItemContextFetcher};
use tsf_activities::review::{ReviewContextFetcher, ReviewEffectsPublisher};
use tsf_activities::rework::ReworkContextFetcher;
use tsf_activities::webhook::{
    FileProjectsProvider, ProjectsProvider, StaticProjectsProvider, WebhookProcessor,
    WebhookTriggerClient,
};
use tsf_activities::{OrchestratorActivitiesImpl, RunnerActivitiesImpl};
use tsf_adapters::console_auth::{
    compute_der_cert_spki_sha256_hex, ensure_console_tls_identity,
};
use tsf_adapters::gh_rulesets::{
    ImmutableReleasesOutcome, ReconcileRepoProtectionsRequest, RepoProtectionReport,
    RulesetReconcileOutcome,
};
use tsf_adapters::keychain::{InMemorySecretStore, SecretStore};
use tsf_adapters::ledger::RunsLedger;
use tsf_bin::ingress::{
    ConsoleTlsAcceptor, IngressRuntimeConfig, RustlsConsoleTlsAcceptor, UiListenerState,
    build_ui_router_with_console, run_ingress_servers_with_tls,
};
use tsf_bin::ui::actions::{TemporalUiOrchestratorClient, UiOrchestratorClient};
use tsf_bin::ui::auth::LOCAL_CAPABILITY_HEADER;
use tsf_bin::ui::helper_uds::{send_http1_over_uds, spawn_console_helper_uds_server};
use tsf_bin::ui::{UiConsoleConfig, UiConsoleState};
use tsf_policy::adversarial::{RedOnBaseFailureKind, Stage2UiRuntimeToolGrant};
use tsf_policy::capacity::CapacityBudget;
use tsf_policy::config::{
    AutonomyMode, CheckTier, PerfDirection, PerfGuardConfig, PerfGuardMode, ProjectsConfig,
    RepoRole, RunnerPool,
};
use tsf_policy::console_contracts::{
    CallerAuthority, CheckpointPackageDto, ConsoleDevicePlatform, ConsoleFeatureInvolvement,
    ConsoleFeaturePlanningLimits, ConsoleHumanOnlyBlockerKind, ConsoleHumanOnlyBlockerStatus,
    ConsoleMetaResponse, ConsolePlanAuthorizationState, ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY,
    ERROR_CODE_LOCAL_UDS_REQUIRED, PairChallengeResponse, PairExchangeResponse,
    RequestFeaturePlanChangesResponse, RevokeDeviceResponse, SessionEventKind,
};
use tsf_policy::contract::{
    ContractCheck, VerificationContract, compute_contract_sha256, parse_verification_contract,
};
use tsf_policy::decompose::{
    DecomposeSubIssuePromotionCandidate, PromotedFrontierChild, ReconciledDecomposeNodeSummary,
    initial_decompose_child_label_with_plan_auth, render_decomposed_child_issue_body,
};
use tsf_policy::feature::{
    DecisionArbiterOutcome, DecisionObjection, DecisionVerdict, DecisionVerdictProposal,
    FeatureInvolvement, FeaturePlanningStage, HumanOnlyBlocker, HumanOnlyBlockerKind,
    PlanAuthorization, VerificationRequirement,
};
use tsf_policy::harness::{HarnessKind, ModelFamily, QuotaReserves, UsageStats};
use tsf_policy::implement::compute_issue_body_sha256;
use tsf_policy::mcp::{
    AdversarialProbeOutcome, AdversarialProbeProposal, AgentTaskRole, ChangeKind, ChildSpec,
    CodeChangeProposal, DecomposePlanProposal, ReviewVerdictProposal, RunProposal,
    SimplifyOutcomeProposal, WayfinderAction, WayfinderTurnProposal,
};
use tsf_policy::readiness::{
    AutonomousMergeEligibilityInput, is_eligible_for_autonomous_squash_merge,
};
use tsf_policy::fault::CheckRunConclusion;
use tsf_policy::perf_guard::{PerfGuardVerdict, compute_perf_fingerprint};
use tsf_policy::triage::BaseCheckResult;
use tsf_policy::webhook::CidrAllowlist;
use tsf_policy::workitem::WorkItemKind;
use tsf_workflows::activities::{
    ApproveDecomposePlanInput, ApproveDecomposePlanOutput, AutonomousMergeDisposition,
    BrokerContextSnapshot, CheckStepResult, DecomposeEffectKind, EnsureFeatureParentIssueInput,
    EnsureFeatureParentIssueOutput, ExecuteAdversarialStage1Input, ExecuteAdversarialStage1Output,
    ExecuteAgentRunInput, ExecuteAgentRunOutput, ExecuteAutonomousMergeInput,
    ExecuteAutonomousMergeOutput, ExecuteCheckRunInput, ExecuteCheckRunOutput,
    FetchAdversarialStage2ContextInput, FetchAdversarialStage2ContextOutput,
    FetchDecomposeContextInput, FetchDecomposeContextOutput, FetchReviewContextInput,
    FetchReviewContextOutput, FetchReworkContextInput, FetchReworkContextOutput,
    FetchWorkItemContextInput, FetchWorkItemContextOutput, ImplementEffectKind,
    LookupBaseCheckCacheInput, PerfEvidenceSnapshot,
    PublishAdversarialEffectsInput, PublishAdversarialEffectsOutput, PublishCheckEffectsInput,
    PublishCheckEffectsOutput, PublishDecomposeEffectsInput, PublishDecomposeEffectsOutput,
    PublishImplementEffectsInput, PublishImplementEffectsOutput, PublishReviewEffectsInput,
    PublishReviewEffectsOutput, ReconcileFeatureFrontierInput, ReconcileFeatureFrontierOutput,
    SyncFeatureLedgerStateInput, SyncFeatureLedgerStateOutput, VerifyHumanBlockerInput,
    VerifyHumanBlockerOutput,
};
use tsf_workflows::coordinator::{CapacityCoordinatorWorkflow, CoordinatorInput};
use tsf_workflows::run::RunWorkflow;
use tsf_workflows::workitem::{
    ApproveFeaturePlanSignal, FeaturePlanningStatus, NotifyChildMergedSignal,
    ParkBranchBlockerSignal, RequestFeaturePlanChangesSignal, ResolveHumanBlockerSignal,
    WorkItemSignal, WorkItemWorkflow, WorkItemWorkflowInput, WorkItemWorkflowSnapshot,
    workitem_issue_workflow_id,
};
use tsf_workflows::{
    COORDINATOR_WORKFLOW_ID, ORCHESTRATOR_TASK_QUEUE, RUNNER_LINUX_TASK_QUEUE,
    WorkflowTimingConfig,
};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Shared HTTP / TLS Helpers
// ---------------------------------------------------------------------------

fn req_with_peer(
    method: Method,
    uri: &str,
    peer_ip: &str,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> Request<Body> {
    let mut builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let mut req = builder.body(Body::from(body)).unwrap();
    let ip: IpAddr = peer_ip.parse().unwrap();
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(ip, 52345)));
    req
}

async fn read_json_body(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap_or_else(|e| {
        panic!(
            "invalid JSON response ({e}): {}",
            String::from_utf8_lossy(&bytes)
        )
    })
}

async fn api_json_request(
    router: &Router,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let auth = format!("Bearer {token}");
    let mut headers = vec![
        ("host", "192.168.1.201:7334"),
        ("authorization", auth.as_str()),
    ];
    let payload = if let Some(b) = body {
        headers.push(("content-type", "application/json"));
        serde_json::to_vec(&b).unwrap()
    } else {
        Vec::new()
    };
    let resp = router
        .clone()
        .oneshot(req_with_peer(
            method,
            path,
            "192.168.1.42",
            &headers,
            payload,
        ))
        .await
        .unwrap();
    let status = resp.status();
    let val = read_json_body(resp).await;
    (status, val)
}

#[derive(Debug)]
struct CapturingSelfSignedVerifier {
    captured_leaf_der: Arc<Mutex<Option<Vec<u8>>>>,
}

impl ServerCertVerifier for CapturingSelfSignedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.captured_leaf_der.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_tls_connector_capturing_leaf(
    captured_leaf: Arc<Mutex<Option<Vec<u8>>>>,
) -> TlsConnector {
    let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(CapturingSelfSignedVerifier {
        captured_leaf_der: captured_leaf,
    }))
    .with_no_client_auth();
    TlsConnector::from(Arc::new(client_cfg))
}

fn decode_http1_response(raw: &[u8]) -> (u16, Vec<u8>) {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "missing HTTP header terminator in response: {:?}",
                String::from_utf8_lossy(raw)
            )
        });
    let head = String::from_utf8_lossy(&raw[..header_end]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or_else(|| panic!("malformed HTTP status line: {head}"));
    let is_chunked = head.lines().any(|l| {
        let lower = l.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    let raw_body = &raw[header_end + 4..];
    let body = if is_chunked {
        let mut out = Vec::new();
        let mut data = raw_body;
        while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
            let len_str = String::from_utf8_lossy(&data[..pos]);
            let size = usize::from_str_radix(len_str.trim().split(';').next().unwrap_or("0"), 16)
                .unwrap_or(0);
            data = &data[pos + 2..];
            if size == 0 || data.len() < size {
                break;
            }
            out.extend_from_slice(&data[..size]);
            data = &data[size..];
            if data.starts_with(b"\r\n") {
                data = &data[2..];
            }
        }
        out
    } else {
        raw_body.to_vec()
    };
    (status, body)
}

async fn https_json_request(
    addr: SocketAddr,
    connector: &TlsConnector,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    https_json_request_with_headers(addr, connector, method, path, bearer_token, &[], body).await
}

async fn https_json_request_with_headers(
    addr: SocketAddr,
    connector: &TlsConnector,
    method: &str,
    path: &str,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> (u16, Value) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::from(addr.ip());
    let mut tls = connector.connect(server_name, tcp).await.unwrap();

    let payload = body
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(tok) = bearer_token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !payload.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    tls.write_all(req.as_bytes()).await.unwrap();
    if !payload.is_empty() {
        tls.write_all(&payload).await.unwrap();
    }
    tls.flush().await.unwrap();

    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await.unwrap();
    let (status, bytes) = decode_http1_response(&raw);
    let parsed: Value = serde_json::from_slice(&bytes).unwrap_or_else(|_| {
        json!({ "raw": String::from_utf8_lossy(&bytes).to_string() })
    });
    (status, parsed)
}

struct NoopTrigger;

impl WebhookTriggerClient for NoopTrigger {
    fn signal_with_start_workitem<'a>(
        &'a self,
        _input: WorkItemWorkflowInput,
        _signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

struct MockRulesetReconciler {
    calls: Arc<Mutex<Vec<ReconcileRepoProtectionsRequest>>>,
}

impl RulesetProtectionReconciler for MockRulesetReconciler {
    fn reconcile_protections(
        &self,
        req: &ReconcileRepoProtectionsRequest,
    ) -> Result<RepoProtectionReport, String> {
        self.calls.lock().unwrap().push(req.clone());
        Ok(RepoProtectionReport {
            repo: format!("{}/{}", req.owner, req.repo),
            role: RepoRole::Primary,
            dry_run: req.dry_run,
            default_branch: RulesetReconcileOutcome {
                name: "tsf-default-branch".into(),
                action: "update".into(),
                ruleset_id: Some(901),
                applied: true,
            },
            immutable_tags: RulesetReconcileOutcome {
                name: "tsf-immutable-tags".into(),
                action: "unchanged".into(),
                ruleset_id: Some(902),
                applied: true,
            },
            immutable_releases: ImmutableReleasesOutcome {
                action: "already_enabled".into(),
                applied: true,
            },
        })
    }
}

// ---------------------------------------------------------------------------
// Real Temporal + RunsLedger Activity Implementations for 3x2 Matrix
// ---------------------------------------------------------------------------

fn sample_contract(cmd: &str) -> VerificationContract {
    VerificationContract {
        expected_change_kind: ChangeKind::NewFeature,
        verifications: vec![ContractCheck {
            name: "unit".into(),
            cmd: cmd.into(),
            tier: CheckTier::Hermetic,
            expect_fail_on_base: false,
        }],
        must_touch_globs: vec!["src/**".into()],
        must_not_modify_globs: vec![],
        behavioral_criteria: vec!["Positive: verified by contract".into()],
    }
}

type ObservedAdv1Contracts = Vec<(Option<VerificationContract>, Option<String>)>;
type ReworkSyncGate = (Arc<AtomicBool>, Arc<Notify>, Arc<Notify>);

#[derive(Default)]
struct P3hActivityState {
    next_parent_issue: u64,
    next_pr_number: u64,
    agent_runs: Vec<ExecuteAgentRunInput>,
    arbiter_calls_by_workitem: BTreeMap<String, u32>,
    spec_calls_by_workitem: BTreeMap<String, u32>,
    publish_calls: Vec<PublishDecomposeEffectsInput>,
    approve_calls: Vec<ApproveDecomposePlanInput>,
    reconcile_calls: Vec<ReconcileFeatureFrontierInput>,
    verified_merged_prs: BTreeSet<u64>,
    /// Child issues observed as closed on GitHub (may include manually-closed unmerged issues!).
    closed_issues: BTreeSet<u64>,
    /// Child issues strictly verified merged onto the default branch via a merged PR.
    verified_merged_issues: BTreeSet<u64>,
    /// Per-parent child DAG `(child_issue_number, blocked_by_issue_numbers)` created by `Decompose`.
    children_by_parent: BTreeMap<u64, Vec<(u64, Vec<u64>)>>,
    /// Exact `(WorkItemWorkflowInput, WorkItemSignal)` kickoffs emitted by production
    /// `kickoff_frontier_children_with_trigger` directly inside `P3hDecomposeExecutor`.
    captured_kickoffs: Vec<(WorkItemWorkflowInput, WorkItemSignal)>,
    /// Exact `VerificationContract` propagated from `Decompose` -> `PublishDecomposeEffects`
    /// keyed by `(repo, child_issue_number)`.
    propagated_child_contracts: BTreeMap<(String, u64), VerificationContract>,
    /// Production-rendered GitHub issue body markdown (containing `<!-- tsf-decompose ... -->`
    /// and `<!-- tsf-verification-contract ... -->` blocks) produced by
    /// `render_decomposed_child_issue_body`, keyed by `(repo, child_issue_number)`.
    rendered_child_issue_bodies: BTreeMap<(String, u64), String>,
    /// Decompose child node slug keyed by `(repo, child_issue_number)` for production kickoff summary.
    child_node_slugs: BTreeMap<(String, u64), String>,
    /// Mapping from real PR number published by `PublishImplementEffects` to `(repo, issue_number)`.
    pr_to_issue: BTreeMap<u64, (String, u64)>,
    /// Monotonic push sequence per `(repo, issue_number)` so `Rework` pushes distinct `head_sha`s.
    issue_push_seq: BTreeMap<(String, u64), u32>,
    // Real child `WorkItemWorkflow` (`WorkItemKind::Delivery`) activity state keyed by `workitem_id`:
    delivery_fail_check_workitems: BTreeSet<String>,
    delivery_fail_perf_guard_workitems: BTreeSet<String>,
    delivery_rework_gates: BTreeMap<String, ReworkSyncGate>,
    delivery_check_runs: BTreeMap<String, u32>,
    delivery_check_outputs: BTreeMap<String, Vec<ExecuteCheckRunOutput>>,
    delivery_check_contracts: BTreeMap<String, Vec<Option<VerificationContract>>>,
    delivery_adversarial_stage1_runs: BTreeMap<String, u32>,
    delivery_adversarial_stage1_contracts: BTreeMap<String, ObservedAdv1Contracts>,
    delivery_adversarial_stage2_runs: BTreeMap<String, u32>,
    delivery_review_runs: BTreeMap<String, u32>,
    delivery_automerge_calls: BTreeMap<String, Vec<ExecuteAutonomousMergeInput>>,
}

/// Forwarding `WebhookTriggerClient` wired directly into `P3hDecomposeExecutor` so production
/// `kickoff_frontier_children_with_trigger` starts real child `WorkItemWorkflow`s on the local
/// Temporal test server directly from the parent workflow's `PromoteReadyTickets` activities!
struct TemporalChildKickoffTrigger {
    client: Client,
    state: Arc<Mutex<P3hActivityState>>,
}

impl WebhookTriggerClient for TemporalChildKickoffTrigger {
    fn signal_with_start_workitem<'a>(
        &'a self,
        input: WorkItemWorkflowInput,
        signal: WorkItemSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        let client = self.client.clone();
        let state = Arc::clone(&self.state);
        Box::pin(async move {
            state
                .lock()
                .unwrap()
                .captured_kickoffs
                .push((input.clone(), signal.clone()));
            let wf_id = input.workitem_id.clone();
            client
                .signal_with_start_workflow(
                    WorkItemWorkflow::run,
                    input,
                    WorkItemWorkflow::on_trigger,
                    signal,
                    WorkflowStartOptions::new(ORCHESTRATOR_TASK_QUEUE, wf_id).build(),
                )
                .await
                .map(|_| ())
                .map_err(|err| format!("signal_with_start_workflow failed: {err}"))
        })
    }
}

struct P3hAgentExecutor {
    state: Arc<Mutex<P3hActivityState>>,
}

impl AgentRunExecutor for P3hAgentExecutor {
    fn execute_agent<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteAgentRunInput,
        _drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteAgentRunOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let wf_key = input
                .workitem_id
                .clone()
                .unwrap_or_else(|| "unknown".to_string());
            let (arbiter_round, spec_rev) = {
                let mut st = self.state.lock().unwrap();
                st.agent_runs.push(input.clone());
                let arb = if input.role == AgentTaskRole::DecisionArbiter {
                    let c = st
                        .arbiter_calls_by_workitem
                        .entry(wf_key.clone())
                        .or_insert(0);
                    *c += 1;
                    *c
                } else {
                    0
                };
                let sp = if input.role == AgentTaskRole::Wayfinder
                    && input.prompt.contains("Author versioned specification")
                {
                    let c = st.spec_calls_by_workitem.entry(wf_key).or_insert(0);
                    *c += 1;
                    *c
                } else {
                    0
                };
                (arb, sp)
            };

            match input.role {
                AgentTaskRole::Wayfinder => {
                    let body = if spec_rev > 1 {
                        format!(
                            "## Versioned Spec (rev {spec_rev})\nIncorporated operator checkpoint feedback.\n\n## Assumptions and Risks\n- Risk: rev {spec_rev} preserves strict DAG ordering"
                        )
                    } else if spec_rev == 1 {
                        "## Versioned Spec (rev 1)\nInitial architecture specification.\n\n## Assumptions and Risks\n- Risk: keep webhook retries idempotent"
                            .to_string()
                    } else {
                        "Wayfinder research & architecture proposal using clean trait seams."
                            .to_string()
                    };
                    Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: true,
                        harness: Some(HarnessKind::Agy),
                        model: Some("gemini-4-neon-high".into()),
                        observed_model_family: Some(ModelFamily::Gemini),
                        rebind_cli_slot: None,
                        proposal: Some(RunProposal::WayfinderTurn(WayfinderTurnProposal {
                            action: WayfinderAction::ResolveTicket,
                            markdown_body: body,
                            new_tickets: vec![],
                            child_modes: BTreeMap::new(),
                            map_ready_for_decompose: true,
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
                        duration_ms: 10,
                        started_at_ms: 100,
                        finished_at_ms: 110,
                    })
                }
                AgentTaskRole::DecisionArbiter => {
                    // Round 1 challenges with concrete objection; Round 2 accepts (proves real
                    // cross-model Gemini Neon High -> Codex Astra 6.3 High revision loop <= 3 rounds).
                    let verdict_prop = if arbiter_round == 1 {
                        DecisionVerdictProposal {
                            summary: "Round 1: enforce native blocked_by ordering before promotion"
                                .into(),
                            evidence: vec!["ADR-0019".into()],
                            verdict: DecisionVerdict::Revise {
                                objections: vec![DecisionObjection {
                                    id: "obj-dag-1".into(),
                                    category: "dag_ordering".into(),
                                    summary: "Establish blocked_by edges prior to frontier promotion"
                                        .into(),
                                    required_resolution: "Decompose creates all edges first".into(),
                                    evidence: vec!["Spec §8.3".into()],
                                }],
                            },
                        }
                    } else {
                        DecisionVerdictProposal {
                            summary: "Round 2: DAG ordering & contract invariants verified; accepted"
                                .into(),
                            evidence: vec!["ADR-0019".into(), "Spec §8.4".into()],
                            verdict: DecisionVerdict::Accept,
                        }
                    };
                    Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: true,
                        harness: Some(HarnessKind::Codex),
                        model: Some("gpt-6.3-astra".into()),
                        observed_model_family: Some(ModelFamily::OpenAi),
                        rebind_cli_slot: None,
                        proposal: Some(RunProposal::DecisionVerdict(verdict_prop)),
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
                        duration_ms: 10,
                        started_at_ms: 100,
                        finished_at_ms: 110,
                    })
                }
                AgentTaskRole::Decompose => Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Agy),
                    model: Some("gemini-4-neon-high".into()),
                    observed_model_family: Some(ModelFamily::Gemini),
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::DecomposePlan(DecomposePlanProposal {
                        rationale_md: Some(
                            "3-slice parallel+chained DAG: child-a -> child-b, plus independent child-c"
                                .into(),
                        ),
                        children: vec![
                            ChildSpec {
                                id: "child-a".into(),
                                title: "Child A (root of chain)".into(),
                                body_md: "Implement root slice A".into(),
                                depends_on: vec![],
                                external_blocked_by: Vec::new(),
                                contract: Some(sample_contract("cargo test child_a")),
                            },
                            ChildSpec {
                                id: "child-b".into(),
                                title: "Child B (blocked_by Child A)".into(),
                                body_md: "Implement dependent slice B".into(),
                                depends_on: vec!["child-a".into()],
                                external_blocked_by: Vec::new(),
                                contract: Some(sample_contract("cargo test child_b")),
                            },
                            ChildSpec {
                                id: "child-c".into(),
                                title: "Child C (independent parallel branch)".into(),
                                body_md: "Implement independent parallel slice C".into(),
                                depends_on: vec![],
                                external_blocked_by: Vec::new(),
                                contract: Some(sample_contract("cargo test child_c")),
                            },
                        ],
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
                    duration_ms: 10,
                    started_at_ms: 100,
                    finished_at_ms: 110,
                }),
                AgentTaskRole::Implement | AgentTaskRole::Rework => {
                    if input.role == AgentTaskRole::Rework {
                        let gate = {
                            let st = self.state.lock().unwrap();
                            let key = input.workitem_id.clone().unwrap_or_default();
                            st.delivery_rework_gates.get(&key).cloned()
                        };
                        if let Some((armed, entered, release)) = gate
                            && armed.swap(false, Ordering::SeqCst)
                        {
                            entered.notify_one();
                            release.notified().await;
                        }
                    }
                    Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: true,
                        harness: Some(HarnessKind::Agy),
                        model: Some("gemini-4-neon-high".into()),
                        observed_model_family: Some(ModelFamily::Gemini),
                        rebind_cli_slot: None,
                        proposal: Some(RunProposal::CodeChange(CodeChangeProposal {
                            pr_title: "feat: implement child delivery slice".into(),
                            summary_md: "Implemented child ticket slice with verification tests."
                                .into(),
                            evidence_md: "All hermetic verification checks executed.".into(),
                            merge_danger_md: "Low risk scoped to slice module.".into(),
                            change_kind: ChangeKind::NewFeature,
                            review_replies: vec![],
                        })),
                        failure_bucket: None,
                        fault_code: None,
                        error_detail: None,
                        quota_exhausted_reset_ms: None,
                        runner_failure: None,
                        disk_floor_refused: None,
                        bundle_path: Some("/tmp/p3h-bundle".into()),
                        proposal_path: Some("/tmp/p3h-proposal.json".into()),
                        transcript_path: None,
                        hooks_path: None,
                        manifest_path: None,
                        staged_artifact_ids: vec![],
                        discoveries_recorded: 0,
                        num_turns: 2,
                        usage: UsageStats::default(),
                        duration_ms: 15,
                        started_at_ms: 100,
                        finished_at_ms: 115,
                    })
                }
                AgentTaskRole::AdversarialVerify => {
                    let key = input.workitem_id.clone().unwrap_or_default();
                    *self
                        .state
                        .lock()
                        .unwrap()
                        .delivery_adversarial_stage2_runs
                        .entry(key)
                        .or_insert(0) += 1;
                    Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: true,
                        harness: Some(HarnessKind::Codex),
                        model: Some("gpt-6.3-astra".into()),
                        observed_model_family: Some(ModelFamily::OpenAi),
                        rebind_cli_slot: None,
                        proposal: Some(RunProposal::AdversarialProbeResult(
                            AdversarialProbeProposal {
                                outcome: AdversarialProbeOutcome::Survived,
                                test_diff: None,
                                failing_step: None,
                                failure_excerpt: None,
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
                        staged_artifact_ids: vec![],
                        discoveries_recorded: 0,
                        num_turns: 1,
                        usage: UsageStats::default(),
                        duration_ms: 15,
                        started_at_ms: 200,
                        finished_at_ms: 215,
                    })
                }
                AgentTaskRole::AutomatedReview => {
                    let key = input.workitem_id.clone().unwrap_or_default();
                    *self
                        .state
                        .lock()
                        .unwrap()
                        .delivery_review_runs
                        .entry(key)
                        .or_insert(0) += 1;
                    Ok(ExecuteAgentRunOutput {
                        run_id: input.run_id,
                        succeeded: true,
                        harness: Some(HarnessKind::Codex),
                        model: Some("gpt-6.3-astra".into()),
                        observed_model_family: Some(ModelFamily::OpenAi),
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
                        duration_ms: 10,
                        started_at_ms: 250,
                        finished_at_ms: 260,
                    })
                }
                AgentTaskRole::Simplify => Ok(ExecuteAgentRunOutput {
                    run_id: input.run_id,
                    succeeded: true,
                    harness: Some(HarnessKind::Agy),
                    model: Some("gemini-4-neon-high".into()),
                    observed_model_family: Some(ModelFamily::Gemini),
                    rebind_cli_slot: None,
                    proposal: Some(RunProposal::SimplifyOutcome(SimplifyOutcomeProposal {
                        changed: false,
                        summary: "No simplification needed.".into(),
                        changes_made: vec![],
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
                    duration_ms: 10,
                    started_at_ms: 270,
                    finished_at_ms: 280,
                }),
                other => Err(ActivityError::application(
                    ApplicationFailure::non_retryable(format!("unexpected test role {other:?}")),
                )),
            }
        })
    }
}

struct P3hDeliveryExecutor {
    state: Arc<Mutex<P3hActivityState>>,
}

impl CheckRunExecutor for P3hDeliveryExecutor {
    fn execute_check<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteCheckRunInput,
        _drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<Box<dyn Future<Output = Result<ExecuteCheckRunOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let wf_key = input.workitem_id.clone().unwrap_or_default();
            let (fail_unit, fail_perf_guard) = {
                let mut st = self.state.lock().unwrap();
                *st.delivery_check_runs.entry(wf_key.clone()).or_insert(0) += 1;
                st.delivery_check_contracts
                    .entry(wf_key.clone())
                    .or_default()
                    .push(input.verification_contract.clone());
                (
                    st.delivery_fail_check_workitems.contains(&wf_key),
                    st.delivery_fail_perf_guard_workitems.contains(&wf_key),
                )
            };
            let base_sha = input
                .base_sha
                .clone()
                .unwrap_or_else(|| "base000000000000".into());
            let perf_config_sha = "perf-cfg-p3h".to_string();
            let harness_tree_sha = "perf-harness-p3h".to_string();
            let perf_fp = compute_perf_fingerprint(&base_sha, &perf_config_sha, &harness_tree_sha);

            let out = if fail_unit {
                let step_results = vec![CheckStepResult {
                    name: "unit".into(),
                    passed: false,
                    exit_code: Some(1),
                    duration_ms: 10,
                }];
                let (passed, failing_step, exit_code) =
                    aggregate_check_run_outcome(None, None, &step_results, &[], None, None);
                ExecuteCheckRunOutput {
                    run_id: input.run_id,
                    passed,
                    check_config_sha: "cfg-p3h-delivery".into(),
                    flaky_reruns_allowed: 0,
                    failing_step,
                    exit_code,
                    raw_excerpt: "synthetic failing unit check brake for P3H acceptance".into(),
                    preflight_failure: None,
                    runner_failure: None,
                    disk_floor_refused: None,
                    duration_ms: 10,
                    step_results,
                    archive_path: None,
                    started_at_ms: 100,
                    finished_at_ms: 110,
                    adversarial_enabled: true,
                    force_human_merge: false,
                    policy_floor_relaxations: vec![],
                    forbidden_path_failure: None,
                    climb_measurement: None,
                    executed_tests: Some(5),
                    perf_guard_results: vec![],
                    perf_evidence: None,
                    verified_companions: Vec::new(),
                    check_group_name: None,
                    failure_artifact_paths: Vec::new(),
                }
            } else {
                // Feed deterministic benchmark sample numbers through the ACTUAL production
                // Performance Guard evaluator (`evaluate_perf_guard_to_check_outcome` ->
                // `tsf_policy::perf_guard::evaluate_perf_guard_samples`) and production check-pass
                // aggregator (`aggregate_check_run_outcome`) instead of hardcoding verdicts!
                let perf_guard_cfg = PerfGuardConfig {
                    name: "p3h_latency_ms".into(),
                    tier: CheckTier::Hermetic,
                    cmd: "bench-p3h-latency".into(),
                    direction: PerfDirection::LowerIsBetter,
                    mode: PerfGuardMode::Blocking,
                    max_regression_abs: 0.0,
                    max_regression_rel: 0.10,
                    samples: 3,
                    warmup_samples: 0,
                    paired: Some(true),
                    warn_ratio: None,
                    trigger_globs: vec![],
                    immutable_globs: vec![],
                    harness_globs: vec![],
                };
                let baseline_samples = [100.0_f64, 100.0, 100.0];
                let candidate_samples = if fail_perf_guard {
                    [150.0_f64, 150.0, 150.0]
                } else {
                    [104.0_f64, 104.0, 104.0]
                };
                let perf_outcome = evaluate_perf_guard_to_check_outcome(
                    &perf_guard_cfg,
                    &baseline_samples,
                    &candidate_samples,
                    "ms",
                    None,
                    &[],
                    5,
                )
                .expect("production performance guard evaluation must succeed for finite samples");
                let step_results = vec![
                    CheckStepResult {
                        name: "unit".into(),
                        passed: true,
                        exit_code: Some(0),
                        duration_ms: 5,
                    },
                    perf_outcome.step_result,
                ];
                let perf_guard_results = vec![perf_outcome.result];
                let (passed, failing_step, exit_code) = aggregate_check_run_outcome(
                    None,
                    None,
                    &step_results,
                    &perf_guard_results,
                    None,
                    None,
                );
                let raw_excerpt = if passed {
                    "all check & performance guard brakes green".into()
                } else {
                    let r = &perf_guard_results[0];
                    format!(
                        "performance guard brake triggered ({} rel_delta={:+.1}% > tol={:.1}{})",
                        r.name,
                        r.rel_delta * 100.0,
                        r.tolerance,
                        r.unit
                    )
                };
                let perf_evidence = PerfEvidenceSnapshot {
                    base_sha,
                    head_sha: input.head_sha.clone(),
                    perf_config_sha,
                    harness_tree_sha,
                    perf_fingerprint: Some(perf_fp),
                    results: perf_guard_results.clone(),
                    optimize_enabled: false,
                    eligible_optimize_guards: vec![],
                    optimize_min_gain_rel: None,
                };
                ExecuteCheckRunOutput {
                    run_id: input.run_id,
                    passed,
                    check_config_sha: "cfg-p3h-delivery".into(),
                    flaky_reruns_allowed: 0,
                    failing_step,
                    exit_code,
                    raw_excerpt,
                    preflight_failure: None,
                    runner_failure: None,
                    disk_floor_refused: None,
                    duration_ms: 10,
                    step_results,
                    archive_path: None,
                    started_at_ms: 100,
                    finished_at_ms: 110,
                    adversarial_enabled: true,
                    force_human_merge: false,
                    policy_floor_relaxations: vec![],
                    forbidden_path_failure: None,
                    climb_measurement: None,
                    executed_tests: Some(5),
                    perf_guard_results,
                    perf_evidence: Some(perf_evidence),
                    verified_companions: Vec::new(),
                    check_group_name: None,
                    failure_artifact_paths: Vec::new(),
                }
            };
            self.state
                .lock()
                .unwrap()
                .delivery_check_outputs
                .entry(wf_key)
                .or_default()
                .push(out.clone());
            Ok(out)
        })
    }
}

impl AdversarialStage1Executor for P3hDeliveryExecutor {
    fn execute_adversarial_stage1<'a>(
        &'a self,
        _ctx: ActivityContext,
        input: ExecuteAdversarialStage1Input,
        _drain_deadline_expired: Arc<AtomicBool>,
    ) -> Pin<
        Box<dyn Future<Output = Result<ExecuteAdversarialStage1Output, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            {
                let mut st = self.state.lock().unwrap();
                *st.delivery_adversarial_stage1_runs
                    .entry(input.workitem_id.clone())
                    .or_insert(0) += 1;
                st.delivery_adversarial_stage1_contracts
                    .entry(input.workitem_id.clone())
                    .or_default()
                    .push((
                        input.verification_contract.clone(),
                        input.contract_sha256.clone(),
                    ));
            }
            Ok(ExecuteAdversarialStage1Output {
                run_id: input.run_id,
                passed: true,
                evaluated_change_kind: ChangeKind::NewFeature,
                untested_exempt: false,
                base_executed_tests: Some(4),
                head_executed_tests: Some(5),
                red_on_base_exit_code: Some(1),
                red_on_base_classification: Some(RedOnBaseFailureKind::RuntimeTestFailure),
                deleted_assertions: vec![],
                newly_added_skips: vec![],
                transplanted_test_paths: vec!["tests/slice.rs".into()],
                expect_fail_on_base_results: vec![],
                summary: "Stage-1 0-token adversarial check passed".into(),
                failure_reasons: vec![],
                raw_excerpt: "ok".into(),
                force_human_merge: false,
                policy_floor_relaxations: vec![],
                forbidden_path_failure: None,
                preflight_failure: None,
                runner_failure: None,
                disk_floor_refused: None,
                archive_path: None,
                duration_ms: 10,
                started_at_ms: 150,
                finished_at_ms: 160,
                stage2_required: true,
                stage2_ui_grant: Stage2UiRuntimeToolGrant::None,
            })
        })
    }
}

impl P3hDeliveryExecutor {
    /// Read the production-rendered child GitHub issue body markdown and parse the embedded
    /// `VerificationContract` back via the production parser (`parse_verification_contract`),
    /// matching how `implement.rs` / `adversarial.rs` / `review.rs` / `rework.rs` extract contracts.
    fn parse_child_issue_body_and_contract(
        &self,
        repo: &str,
        issue_number: u64,
    ) -> (String, VerificationContract, String) {
        let body = self
            .state
            .lock()
            .unwrap()
            .rendered_child_issue_bodies
            .get(&(repo.to_string(), issue_number))
            .cloned()
            .unwrap_or_else(|| {
                panic!(
                    "missing production-rendered GitHub issue body from Decompose for {repo}/#{issue_number}"
                )
            });
        let parsed = parse_verification_contract(&body)
            .unwrap_or_else(|err| {
                panic!("failed to parse VerificationContract from {repo}/#{issue_number} issue body: {err}")
            })
            .unwrap_or_else(|| {
                panic!("missing VerificationContract markdown block in {repo}/#{issue_number} issue body")
            });
        let body_sha = compute_issue_body_sha256(&body);
        (body_sha, parsed.contract, parsed.contract_sha256)
    }
}

impl WorkItemContextFetcher for P3hDeliveryExecutor {
    fn fetch_workitem_context<'a>(
        &'a self,
        input: FetchWorkItemContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchWorkItemContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let (issue_body_sha256, contract, contract_sha) =
                self.parse_child_issue_body_and_contract(&input.repo, input.issue_number);
            Ok(FetchWorkItemContextOutput {
                issue_number: input.issue_number,
                issue_title: format!("Child Delivery Slice #{}", input.issue_number),
                issue_body_sha256,
                open_blockers: 0,
                base_branch: "main".into(),
                base_sha: "base000000000000".into(),
                branch_name: format!("tsf/issue-{}", input.issue_number),
                existing_pr_number: None,
                existing_head_sha: None,
                prompt_packet_md: "# Child Delivery Packet\n".into(),
                included_discoveries: 0,
                stripped_bot_comments: 0,
                broker_context: BrokerContextSnapshot::default(),
                contract_sha256: Some(contract_sha),
                verification_contract: Some(contract),
            })
        })
    }
}

impl ImplementEffectsPublisher for P3hDeliveryExecutor {
    fn publish_implement_effects<'a>(
        &'a self,
        input: PublishImplementEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishImplementEffectsOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            match &input.effect {
                ImplementEffectKind::CodeChange {
                    base_sha,
                    branch_name,
                    pr_number_hint,
                    ..
                } => {
                    let (pr_num, head_sha) = {
                        let mut st = self.state.lock().unwrap();
                        let assigned = if let Some(existing_pr) = *pr_number_hint {
                            existing_pr
                        } else {
                            if st.next_pr_number == 0 {
                                st.next_pr_number = 10_000;
                            }
                            st.next_pr_number += 1;
                            st.next_pr_number
                        };
                        st.pr_to_issue
                            .insert(assigned, (input.repo.clone(), input.issue_number));
                        let seq = st
                            .issue_push_seq
                            .entry((input.repo.clone(), input.issue_number))
                            .or_insert(0);
                        *seq += 1;
                        let sha = if *seq == 1 {
                            format!("head-sha-{}", input.issue_number)
                        } else {
                            format!("head-sha-{}-r{}", input.issue_number, *seq)
                        };
                        (assigned, sha)
                    };
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: true,
                        pr_number: Some(pr_num),
                        pr_url: Some(format!(
                            "https://github.com/{}/{}/pull/{pr_num}",
                            input.owner, input.repo
                        )),
                        head_sha: Some(head_sha),
                        base_sha: Some(base_sha.clone()),
                        branch_name: Some(branch_name.clone()),
                        pinned_comment_id: Some(8800 + input.issue_number),
                        fault_code: None,
                        fault_detail: None,
                        observed_remote_head_sha: None,
                        published_repos: vec![],
                        force_human_merge: false,
                    })
                }
                _ => {
                    let pr_num = {
                        let mut st = self.state.lock().unwrap();
                        if st.next_pr_number == 0 {
                            st.next_pr_number = 10_000;
                        }
                        st.next_pr_number += 1;
                        let assigned = st.next_pr_number;
                        st.pr_to_issue
                            .insert(assigned, (input.repo.clone(), input.issue_number));
                        assigned
                    };
                    Ok(PublishImplementEffectsOutput {
                        run_id: input.run_id,
                        published_pr: false,
                        pr_number: Some(pr_num),
                        pr_url: None,
                        head_sha: None,
                        base_sha: None,
                        branch_name: None,
                        pinned_comment_id: Some(8800 + input.issue_number),
                        fault_code: None,
                        fault_detail: None,
                        observed_remote_head_sha: None,
                        published_repos: vec![],
                        force_human_merge: false,
                    })
                }
            }
        })
    }
}

impl CheckEffectsPublisher for P3hDeliveryExecutor {
    fn lookup_base_check_cache<'a>(
        &'a self,
        _input: LookupBaseCheckCacheInput,
    ) -> Pin<Box<dyn Future<Output = Result<Option<BaseCheckResult>, ActivityError>> + Send + 'a>>
    {
        Box::pin(async { Ok(Some(BaseCheckResult::Passed)) })
    }

    fn publish_check_effects<'a>(
        &'a self,
        input: PublishCheckEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishCheckEffectsOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            Ok(PublishCheckEffectsOutput {
                run_id: input.run_id,
                check_run_id: Some(7001),
                ledger_recorded: true,
                base_cache_written: false,
                pinned_comment_id: Some(8801),
            })
        })
    }
}

impl AdversarialEffectsPublisher for P3hDeliveryExecutor {
    fn publish_adversarial_effects<'a>(
        &'a self,
        input: PublishAdversarialEffectsInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<PublishAdversarialEffectsOutput, ActivityError>> + Send + 'a,
        >,
    > {
        Box::pin(async move {
            Ok(PublishAdversarialEffectsOutput {
                run_id: input.run_id,
                check_run_id: Some(8001),
                ledger_recorded: true,
                event_recorded: true,
                pinned_comment_id: Some(8802),
            })
        })
    }
}

impl AdversarialStage2ContextFetcher for P3hDeliveryExecutor {
    fn fetch_adversarial_stage2_context<'a>(
        &'a self,
        input: FetchAdversarialStage2ContextInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<FetchAdversarialStage2ContextOutput, ActivityError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move {
            let (repo, issue_num) = {
                let st = self.state.lock().unwrap();
                st.pr_to_issue
                    .get(&input.pr_number)
                    .cloned()
                    .unwrap_or_else(|| {
                        panic!("unknown PR #{} in fetch_adversarial_stage2_context", input.pr_number)
                    })
            };
            let (_, contract, contract_sha) =
                self.parse_child_issue_body_and_contract(&repo, issue_num);
            Ok(FetchAdversarialStage2ContextOutput {
                pr_number: input.pr_number,
                pr_title: format!("feat: child slice #{issue_num}"),
                pr_state: "open".into(),
                pr_is_draft: true,
                head_branch: format!("tsf/issue-{issue_num}"),
                head_sha: input
                    .head_sha_hint
                    .unwrap_or_else(|| format!("head-sha-{issue_num}")),
                base_branch: "main".into(),
                base_sha: "base000000000000".into(),
                changed_paths: vec!["src/lib.rs".into()],
                ui_grant: Stage2UiRuntimeToolGrant::None,
                matched_ui_paths: vec![],
                system_prompt: "Cold Stage-2 adversarial system prompt".into(),
                prompt_packet_md: "# Cold Stage-2 Packet\n".into(),
                broker_context: BrokerContextSnapshot::default(),
                contract_sha256: Some(contract_sha),
                verification_contract: Some(contract),
            })
        })
    }
}

impl ReviewContextFetcher for P3hDeliveryExecutor {
    fn fetch_review_context<'a>(
        &'a self,
        input: FetchReviewContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchReviewContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let (repo, issue_num) = {
                let st = self.state.lock().unwrap();
                st.pr_to_issue
                    .get(&input.pr_number)
                    .cloned()
                    .unwrap_or_else(|| {
                        panic!("unknown PR #{} in fetch_review_context", input.pr_number)
                    })
            };
            let (_, contract, contract_sha) =
                self.parse_child_issue_body_and_contract(&repo, issue_num);
            Ok(FetchReviewContextOutput {
                pr_number: input.pr_number,
                pr_node_id: format!("PR_{}", input.pr_number),
                pr_title: format!("feat: child slice #{issue_num}"),
                pr_state: "open".into(),
                pr_is_draft: true,
                has_tsf_review_label: false,
                head_branch: format!("tsf/issue-{issue_num}"),
                head_sha: input
                    .head_sha_hint
                    .unwrap_or_else(|| format!("head-sha-{issue_num}")),
                base_branch: "main".into(),
                base_sha: "base000000000000".into(),
                changed_paths: vec!["src/lib.rs".into()],
                has_tsf_toml_diff: false,
                prompt_packet_md: "# Cold Review Packet\n".into(),
                broker_context: BrokerContextSnapshot::default(),
                contract_sha256: Some(contract_sha),
                verification_contract: Some(contract),
            })
        })
    }
}

impl ReviewEffectsPublisher for P3hDeliveryExecutor {
    fn publish_review_effects<'a>(
        &'a self,
        input: PublishReviewEffectsInput,
    ) -> Pin<Box<dyn Future<Output = Result<PublishReviewEffectsOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            Ok(PublishReviewEffectsOutput {
                run_id: input.run_id,
                check_run_id: Some(9001),
                conclusion: Some(CheckRunConclusion::Success),
                review_id: None,
                undrafted: false,
                review_requested: false,
                merge_conflict: false,
                pinned_comment_id: Some(8803),
            })
        })
    }
}

impl ReworkContextFetcher for P3hDeliveryExecutor {
    fn fetch_rework_context<'a>(
        &'a self,
        input: FetchReworkContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchReworkContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let (repo, issue_num) = {
                let st = self.state.lock().unwrap();
                st.pr_to_issue
                    .get(&input.pr_number)
                    .cloned()
                    .unwrap_or_else(|| (input.repo.clone(), input.issue_number.unwrap_or(0)))
            };
            let (issue_body_sha256, contract, contract_sha) =
                self.parse_child_issue_body_and_contract(&repo, issue_num);
            Ok(FetchReworkContextOutput {
                pr_number: input.pr_number,
                issue_number: input.issue_number,
                pr_title: format!("feat: child slice #{issue_num}"),
                pr_is_draft: true,
                head_branch: format!("tsf/issue-{issue_num}"),
                head_sha: input
                    .head_sha_hint
                    .unwrap_or_else(|| format!("head-sha-{issue_num}")),
                base_branch: "main".into(),
                base_sha: "base000000000000".into(),
                issue_body_sha256: Some(issue_body_sha256),
                prompt_packet_md: "# Rework Packet\n".into(),
                included_prior_attempts: 1,
                included_discoveries: 0,
                broker_context: BrokerContextSnapshot::default(),
                contract_sha256: Some(contract_sha),
                verification_contract: Some(contract),
                thrash_detected: false,
                included_invariants: 0,
                structural_drift: None,
            })
        })
    }
}

impl AutonomousMergeExecutor for P3hDeliveryExecutor {
    fn execute_autonomous_merge<'a>(
        &'a self,
        input: ExecuteAutonomousMergeInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<ExecuteAutonomousMergeOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            let pr_num = input.pr_number;
            {
                let mut st = self.state.lock().unwrap();
                st.delivery_automerge_calls
                    .entry(input.workitem_id.clone())
                    .or_default()
                    .push(input.clone());
                st.verified_merged_prs.insert(pr_num);
            }
            Ok(ExecuteAutonomousMergeOutput {
                run_id: input.run_id,
                disposition: AutonomousMergeDisposition::Merged {
                    merge_commit_sha: format!("merged-sha-pr-{pr_num}"),
                    undrafted: true,
                    companion_merged_prs: vec![],
                    retro_watermark_dispatched: None,
                },
                pinned_comment_id: Some(9900 + pr_num),
            })
        })
    }
}

/// Observe a real child `WorkItemWorkflow` (`WorkItemKind::Delivery`) ALREADY STARTED directly by
/// the parent workflow's `PromoteReadyTickets` activity (`approve_decompose_plan` /
/// `reconcile_feature_frontier` -> production `kickoff_frontier_children_with_trigger`).
///
/// Verifies:
/// 1. The parent-emitted `(WorkItemWorkflowInput, WorkItemSignal)` carries the exact parent
///    `project_id`, `repo`, `autonomy_mode`, `WorkItemKind::Delivery`, `tsf:ready` label, and
///    production-rendered `issue_body_sha256` (zero test-side kickoff or hand-supplied autonomy!).
/// 2. The running child workflow executes Implement, propagated `VerificationContract`, Check,
///    Adversarial (Stage 1 & 2), AutomatedReview, and Merge Eligibility / `ExecuteAutonomousMerge`
///    matching `expected_autonomy_mode` and `expect_failing_check_brake`, then closes cleanly.
#[allow(clippy::too_many_arguments)]
async fn observe_parent_started_child_delivery_workflow(
    client: &Client,
    act_state: &Arc<Mutex<P3hActivityState>>,
    project_id: &str,
    repo: &str,
    issue_number: u64,
    expected_contract: &VerificationContract,
    expected_autonomy_mode: AutonomyMode,
    expect_failing_check_brake: bool,
) -> WorkItemWorkflowSnapshot {
    let wf_id = workitem_issue_workflow_id("mikeacjones", repo, issue_number);
    let expected_contract_sha = compute_contract_sha256(expected_contract);

    // 1. Verify production GitHub issue body serialization -> contract parser round-trip AND
    //    assert the parent's `PromoteReadyTickets` activity ALREADY emitted the exact kickoff via
    //    production `kickoff_frontier_children_with_trigger`!
    let rendered_issue_body = {
        let st = act_state.lock().unwrap();
        st.rendered_child_issue_bodies
            .get(&(repo.to_string(), issue_number))
            .cloned()
            .unwrap_or_else(|| {
                panic!(
                    "promoted child {repo}/#{issue_number} MUST have a production-rendered GitHub issue body from Decompose"
                )
            })
    };
    let parsed_contract = parse_verification_contract(&rendered_issue_body)
        .expect("production parser MUST parse serialized child VerificationContract markdown block")
        .expect("rendered child issue body MUST contain an embedded VerificationContract block");
    assert_eq!(
        parsed_contract.contract, *expected_contract,
        "parsed VerificationContract from rendered issue body MUST match Decompose contract for {repo}/#{issue_number}"
    );
    assert_eq!(
        parsed_contract.contract_sha256, expected_contract_sha,
        "parsed contract_sha256 from rendered issue body MUST match expected SHA for {repo}/#{issue_number}"
    );
    let issue_body_sha256 = compute_issue_body_sha256(&rendered_issue_body);

    {
        let st = act_state.lock().unwrap();
        let matching_kickoffs: Vec<&(WorkItemWorkflowInput, WorkItemSignal)> = st
            .captured_kickoffs
            .iter()
            .filter(|(wf_input, _)| wf_input.workitem_id == wf_id)
            .collect();
        assert_eq!(
            matching_kickoffs.len(),
            1,
            "parent PromoteReadyTickets/ReconcileFeatureFrontier activity MUST start child '{wf_id}' EXACTLY ONCE via kickoff_frontier_children_with_trigger (got {})",
            matching_kickoffs.len()
        );
        let (wf_input, wf_sig) = matching_kickoffs[0];
        assert_eq!(wf_input.workitem_id, wf_id);
        assert_eq!(wf_input.project_id, project_id);
        assert_eq!(wf_input.owner, "mikeacjones");
        assert_eq!(wf_input.repo, repo);
        assert_eq!(wf_input.kind, WorkItemKind::Delivery);
        assert_eq!(
            wf_input.autonomy_mode, expected_autonomy_mode,
            "parent-launched child '{wf_id}' MUST inherit parent's exact AutonomyMode"
        );
        assert_eq!(wf_input.base_branch, "main");
        assert_eq!(wf_input.branch_prefix, "tsf/");
        assert!(wf_input.enable_check_execution);
        assert!(wf_input.enable_implement_execution);
        assert!(wf_input.enable_rework_execution);
        assert!(wf_input.enable_explore_execution);
        assert_eq!(wf_sig.event_type, "issues");
        assert_eq!(wf_sig.action.as_deref(), Some("labeled"));
        assert_eq!(wf_sig.sender.as_deref(), Some("tsf-factory[bot]"));
        assert_eq!(wf_sig.issue_number, Some(issue_number));
        assert_eq!(wf_sig.label.as_deref(), Some("tsf:ready"));
        assert_eq!(wf_sig.has_tsf_ready_label, Some(true));
        assert_eq!(
            wf_sig.issue_body_sha256.as_deref(),
            Some(issue_body_sha256.as_str())
        );
    }

    let handle = client.get_workflow_handle::<WorkItemWorkflow>(&wf_id);

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut final_snap = None;
    while Instant::now() < deadline {
        if let Ok(snap) = handle
            .query(
                WorkItemWorkflow::snapshot,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
        {
            let done = if expect_failing_check_brake {
                snap.completed_check_runs >= 1
                    && snap.last_check_conclusion == Some(CheckRunConclusion::Failure)
            } else if expected_autonomy_mode == AutonomyMode::HumanMerge {
                snap.phase_label == "awaiting_human_review"
            } else {
                snap.phase_label == "merged"
            };
            if done {
                final_snap = Some(snap);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    let snap = final_snap.unwrap_or_else(|| {
        panic!(
            "parent-launched child delivery workflow '{wf_id}' (autonomy={expected_autonomy_mode:?}, fail_brake={expect_failing_check_brake}) timed out"
        )
    });

    {
        let st = act_state.lock().unwrap();
        let check_runs = st.delivery_check_runs.get(&wf_id).copied().unwrap_or(0);
        let adv1_runs = st
            .delivery_adversarial_stage1_runs
            .get(&wf_id)
            .copied()
            .unwrap_or(0);
        let adv2_runs = st
            .delivery_adversarial_stage2_runs
            .get(&wf_id)
            .copied()
            .unwrap_or(0);
        let review_runs = st.delivery_review_runs.get(&wf_id).copied().unwrap_or(0);
        let merge_calls = st
            .delivery_automerge_calls
            .get(&wf_id)
            .map(Vec::len)
            .unwrap_or(0);

        let observed_check_contracts = st
            .delivery_check_contracts
            .get(&wf_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        assert!(
            observed_check_contracts
                .iter()
                .any(|c| c.as_ref() == Some(expected_contract)),
            "child '{wf_id}' ExecuteCheckRun MUST receive the exact VerificationContract propagated from Decompose/PromoteReadyTickets"
        );

        assert!(
            check_runs >= 1,
            "child '{wf_id}' MUST execute Check Brake (got {check_runs})"
        );
        if expect_failing_check_brake {
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::Failure));
            assert!(snap.merged_commit_sha.is_none());
            assert_eq!(
                merge_calls, 0,
                "failing Brake MUST prevent ExecuteAutonomousMerge on '{wf_id}' even under {expected_autonomy_mode:?}"
            );
        } else {
            assert_eq!(snap.last_check_conclusion, Some(CheckRunConclusion::Success));
            assert_eq!(
                snap.last_adversarial_conclusion,
                Some(CheckRunConclusion::Success)
            );
            assert_eq!(
                snap.last_review_conclusion,
                Some(CheckRunConclusion::Success)
            );
            assert!(adv1_runs >= 1, "child '{wf_id}' MUST run Stage-1 Adversarial Brake");
            assert!(adv2_runs >= 1, "child '{wf_id}' MUST run Stage-2 Adversarial Brake");
            assert!(review_runs >= 1, "child '{wf_id}' MUST run AutomatedReview Brake");
            let latest_check = st
                .delivery_check_outputs
                .get(&wf_id)
                .and_then(|outs| outs.last())
                .unwrap_or_else(|| {
                    panic!("green child '{wf_id}' MUST record ExecuteCheckRunOutput")
                });
            assert!(
                !latest_check.perf_guard_results.is_empty(),
                "green child '{wf_id}' MUST record non-empty Performance Guard results"
            );
            assert!(
                latest_check
                    .perf_guard_results
                    .iter()
                    .all(|r| r.verdict == PerfGuardVerdict::Pass),
                "green child '{wf_id}' MUST have all passing Performance Guard verdicts (got {:?})",
                latest_check.perf_guard_results
            );
            let perf_ev = latest_check.perf_evidence.as_ref().unwrap_or_else(|| {
                panic!("green child '{wf_id}' MUST emit passing PerfEvidenceSnapshot")
            });
            assert!(
                !perf_ev.results.is_empty()
                    && perf_ev
                        .results
                        .iter()
                        .all(|r| r.verdict == PerfGuardVerdict::Pass),
                "green child '{wf_id}' PerfEvidenceSnapshot must contain passing verdicts"
            );

            let observed_adv1_contracts = st
                .delivery_adversarial_stage1_contracts
                .get(&wf_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            assert!(
                observed_adv1_contracts.iter().any(|(c, sha)| {
                    c.as_ref() == Some(expected_contract)
                        && sha.as_deref() == Some(expected_contract_sha.as_str())
                }),
                "child '{wf_id}' Stage-1 Adversarial Brake MUST receive exact propagated VerificationContract & SHA"
            );

            match expected_autonomy_mode {
                AutonomyMode::HumanMerge => {
                    assert_eq!(snap.phase_label, "awaiting_human_review");
                    assert!(
                        snap.merged_commit_sha.is_none(),
                        "human_merge child '{wf_id}' must never have a merged_commit_sha"
                    );
                    assert_eq!(
                        merge_calls, 0,
                        "human_merge child '{wf_id}' MUST NEVER invoke ExecuteAutonomousMerge even when ALL Brakes pass!"
                    );
                }
                AutonomyMode::AutonomousSquash => {
                    assert_eq!(snap.phase_label, "merged");
                    assert!(
                        snap.merged_commit_sha.is_some(),
                        "autonomous_squash child '{wf_id}' must land merged_commit_sha once all Brakes pass"
                    );
                    assert_eq!(
                        merge_calls, 1,
                        "autonomous_squash child '{wf_id}' MUST invoke ExecuteAutonomousMerge exactly once when ALL Brakes pass"
                    );
                }
            }
        }
    }

    handle
        .signal(
            WorkItemWorkflow::close,
            (),
            WorkflowSignalOptions::default(),
        )
        .await
        .expect("close child delivery workflow");
    let _ = handle
        .get_result(WorkflowGetResultOptions::default())
        .await
        .expect("join closed child delivery workflow");
    act_state
        .lock()
        .unwrap()
        .delivery_fail_check_workitems
        .remove(&wf_id);
    snap
}

struct P3hDecomposeExecutor {
    state: Arc<Mutex<P3hActivityState>>,
    ledger: Arc<Mutex<RunsLedger>>,
    secret_store: Arc<dyn SecretStore>,
    state_dir: std::path::PathBuf,
    kickoff_trigger: Arc<dyn WebhookTriggerClient>,
    /// Optional one-shot synchronization gate pausing `RecordHumanOnlyBlocker(ReplanCapExceeded)`
    /// BEFORE writing to SQLite so live regression tests can deterministically reproduce in-flight
    /// duplicate retries!
    blocker_sync_gate: Option<(Arc<AtomicBool>, Arc<Notify>, Arc<Notify>)>,
}

impl P3hDecomposeExecutor {
    fn build_promotion_candidates(
        st: &P3hActivityState,
        repo: &str,
        dag: &[(u64, Vec<u64>)],
        closed_set: &BTreeSet<u64>,
        verified_merged_set: &BTreeSet<u64>,
    ) -> Vec<DecomposeSubIssuePromotionCandidate> {
        dag.iter()
            .map(|(num, deps)| {
                let body = st
                    .rendered_child_issue_bodies
                    .get(&(repo.to_string(), *num))
                    .cloned()
                    .unwrap_or_else(|| {
                        panic!("missing rendered child issue body for {repo}/#{num}")
                    });
                let node_slug = st
                    .child_node_slugs
                    .get(&(repo.to_string(), *num))
                    .cloned();
                let is_open = !closed_set.contains(num);
                // Spec §8.3: a closed-but-unmerged blocker MUST still count as an open blocker
                // until its PR is strictly verified merged onto the default branch!
                let open_blockers = if is_open {
                    deps.iter()
                        .filter(|d| !verified_merged_set.contains(d))
                        .count() as u32
                } else {
                    0
                };
                DecomposeSubIssuePromotionCandidate {
                    issue_number: *num,
                    node_slug,
                    is_open,
                    labels: vec!["tsf:proposed".to_string()],
                    open_blockers,
                    issue_body_sha256: compute_issue_body_sha256(&body),
                }
            })
            .collect()
    }

    fn build_promoted_frontier_children(
        st: &P3hActivityState,
        repo: &str,
        issue_numbers: &[u64],
    ) -> Vec<PromotedFrontierChild> {
        issue_numbers
            .iter()
            .map(|&issue_number| {
                let body = st
                    .rendered_child_issue_bodies
                    .get(&(repo.to_string(), issue_number))
                    .cloned()
                    .unwrap_or_else(|| {
                        panic!("missing rendered child issue body for {repo}/#{issue_number}")
                    });
                let node_slug = st
                    .child_node_slugs
                    .get(&(repo.to_string(), issue_number))
                    .cloned();
                PromotedFrontierChild {
                    issue_number,
                    node_slug,
                    issue_body_sha256: compute_issue_body_sha256(&body),
                }
            })
            .collect()
    }
}

impl DecomposeExecutor for P3hDecomposeExecutor {
    fn fetch_decompose_context<'a>(
        &'a self,
        input: FetchDecomposeContextInput,
    ) -> Pin<Box<dyn Future<Output = Result<FetchDecomposeContextOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            assert!(
                input.parent_issue_number > 0,
                "parent issue must be provisioned before fetch_decompose_context"
            );
            Ok(FetchDecomposeContextOutput {
                parent_issue_number: input.parent_issue_number,
                parent_issue_title: format!("Feature Parent #{}", input.parent_issue_number),
                issue_body_sha256: format!("body-sha-{}", input.parent_issue_number),
                base_branch: input.base_branch,
                base_sha: "abc123def4567890abc123def4567890abc12345".into(),
                prompt_packet_md: "# Feature Context Packet".into(),
                existing_sub_issues_count: 0,
                included_discoveries: 0,
                broker_context: BrokerContextSnapshot::default(),
            })
        })
    }

    fn publish_decompose_effects<'a>(
        &'a self,
        input: PublishDecomposeEffectsInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<PublishDecomposeEffectsOutput, ActivityError>> + Send + 'a>,
    > {
        Box::pin(async move {
            struct PublishKickoffJob {
                delivery_prefix: String,
                project_id: String,
                owner: String,
                repo: String,
                autonomy_mode: AutonomyMode,
                default_pool: RunnerPool,
                max_project_workitems: u32,
                operator_login: String,
                base_branch: String,
                branch_prefix: String,
                frontier: Vec<PromotedFrontierChild>,
            }
            let mut kickoff_job: Option<PublishKickoffJob> = None;
            let (run_id, nodes) = {
                let mut st = self.state.lock().unwrap();
                let nodes = match &input.effect {
                    DecomposeEffectKind::Plan {
                        plan,
                        autonomy_mode,
                        max_project_workitems,
                        default_pool,
                        base_branch,
                        branch_prefix,
                        operator_login,
                        plan_authorization,
                        ..
                    } => {
                        let lbl = initial_decompose_child_label_with_plan_auth(
                            *autonomy_mode,
                            plan_authorization.clone(),
                        );
                        let base_child = input.parent_issue_number * 10;
                        let first_child = base_child + 1;
                        let mut nodes = Vec::with_capacity(plan.children.len());
                        let mut dag_edges = Vec::with_capacity(plan.children.len());
                        for (idx, c) in plan.children.iter().enumerate() {
                            let num = base_child + 1 + idx as u64;
                            let blocked_by = if c.depends_on.is_empty() {
                                vec![]
                            } else {
                                vec![first_child]
                            };
                            let contract = c.contract.clone().expect(
                                "Decompose child ticket MUST carry an immutable VerificationContract",
                            );
                            let contract_sha256 = compute_contract_sha256(&contract);
                            let rendered_body = render_decomposed_child_issue_body(
                                input.parent_issue_number,
                                c,
                                &contract,
                                &blocked_by,
                            );
                            let parsed_roundtrip = parse_verification_contract(&rendered_body)
                                .expect("rendered child issue body must contain valid VerificationContract")
                                .expect("rendered child issue body must embed VerificationContract");
                            assert_eq!(parsed_roundtrip.contract, contract);
                            assert_eq!(parsed_roundtrip.contract_sha256, contract_sha256);
                            st.rendered_child_issue_bodies
                                .insert((input.repo.clone(), num), rendered_body);
                            st.child_node_slugs
                                .insert((input.repo.clone(), num), c.id.clone());
                            st.propagated_child_contracts
                                .insert((input.repo.clone(), num), contract);
                            dag_edges.push((num, blocked_by.clone()));
                            nodes.push(ReconciledDecomposeNodeSummary {
                                node_slug: c.id.clone(),
                                issue_number: num,
                                issue_database_id: 900_000 + num,
                                title: c.title.clone(),
                                created: true,
                                blocked_by_issue_numbers: blocked_by,
                                initial_label: lbl.into(),
                                contract_sha256,
                            });
                        }
                        st.children_by_parent
                            .insert(input.parent_issue_number, dag_edges);
                        if lbl == "tsf:ready" {
                            let ready: Vec<u64> = nodes
                                .iter()
                                .filter(|n| n.blocked_by_issue_numbers.is_empty())
                                .map(|n| n.issue_number)
                                .collect();
                            let frontier = Self::build_promoted_frontier_children(
                                &st,
                                &input.repo,
                                &ready,
                            );
                            kickoff_job = Some(PublishKickoffJob {
                                delivery_prefix: format!("decompose-auto-{}", input.run_id),
                                project_id: input.project_id.clone(),
                                owner: input.owner.clone(),
                                repo: input.repo.clone(),
                                autonomy_mode: *autonomy_mode,
                                default_pool: *default_pool,
                                max_project_workitems: *max_project_workitems,
                                operator_login: operator_login.clone(),
                                base_branch: base_branch.clone(),
                                branch_prefix: branch_prefix.clone(),
                                frontier,
                            });
                        }
                        nodes
                    }
                    _ => vec![],
                };
                let run_id = input.run_id;
                st.publish_calls.push(input);
                (run_id, nodes)
            };

            let frontier_started = if let Some(job) = kickoff_job {
                kickoff_frontier_children_with_trigger(
                    self.kickoff_trigger.as_ref(),
                    &job.delivery_prefix,
                    &job.project_id,
                    &job.owner,
                    &job.repo,
                    job.autonomy_mode,
                    job.default_pool,
                    job.max_project_workitems,
                    &job.operator_login,
                    &job.base_branch,
                    &job.branch_prefix,
                    &job.frontier,
                )
                .await?
            } else {
                vec![]
            };

            Ok(PublishDecomposeEffectsOutput {
                run_id,
                reconciled_nodes: nodes,
                frontier_started,
                pinned_comment_id: Some(7101),
                fault_code: None,
                fault_detail: None,
                live_dag_sha256: None,
            })
        })
    }

    fn approve_decompose_plan<'a>(
        &'a self,
        input: ApproveDecomposePlanInput,
    ) -> Pin<Box<dyn Future<Output = Result<ApproveDecomposePlanOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let parent_issue_number = input.parent_issue_number;
            let (promoted_issue_numbers, blocked_issue_numbers, frontier) = {
                let mut st = self.state.lock().unwrap();
                st.approve_calls.push(input.clone());
                let dag = st
                    .children_by_parent
                    .get(&parent_issue_number)
                    .cloned()
                    .unwrap_or_default();
                let mut verified_merged: BTreeSet<u64> = st.verified_merged_issues.clone();
                verified_merged.extend(input.verified_merged_issue_numbers.iter().copied());
                let mut closed: BTreeSet<u64> = st.closed_issues.clone();
                closed.extend(verified_merged.iter().copied());
                let candidates = Self::build_promotion_candidates(
                    &st,
                    &input.repo,
                    &dag,
                    &closed,
                    &verified_merged,
                );
                let FrontierDispatchSelection {
                    promotion,
                    ready_to_dispatch,
                } = select_frontier_ready_issues_for_dispatch(
                    &candidates,
                    input.plan_authorization.as_ref(),
                    &input.already_dispatched_issue_numbers,
                    &input.parked_branch_issue_numbers,
                    &verified_merged,
                    input.max_parallel_tickets,
                );
                (
                    promotion.promoted_issue_numbers,
                    promotion.blocked_issue_numbers,
                    ready_to_dispatch,
                )
            };

            // Directly invoke production `kickoff_frontier_children_with_trigger` inside the
            // parent workflow's PromoteReadyTickets (`approve_decompose_plan`) activity using the
            // parent-supplied `autonomy_mode` and project config!
            let started_frontier_issue_numbers = kickoff_frontier_children_with_trigger(
                self.kickoff_trigger.as_ref(),
                &format!("approve-plan-{}", input.run_id),
                &input.project_id,
                &input.owner,
                &input.repo,
                input.autonomy_mode,
                input.default_pool,
                input.max_project_workitems,
                &input.operator_login,
                &input.base_branch,
                &input.branch_prefix,
                &frontier,
            )
            .await?;

            Ok(ApproveDecomposePlanOutput {
                parent_issue_number,
                promoted_issue_numbers,
                started_frontier_issue_numbers,
                blocked_issue_numbers,
                pinned_comment_id: Some(7102),
                failure_code: None,
            })
        })
    }

    fn reconcile_feature_frontier<'a>(
        &'a self,
        input: ReconcileFeatureFrontierInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<ReconcileFeatureFrontierOutput, ActivityError>> + Send + 'a,
        >,
    > {
        Box::pin(async move {
            let (
                verified_merged,
                merged_closed,
                newly_unblocked_frontier,
                blocked,
                unverified_detail,
            ) = {
                let mut st = self.state.lock().unwrap();
                st.reconcile_calls.push(input.clone());

                let dag = st
                    .children_by_parent
                    .get(&input.parent_issue_number)
                    .cloned()
                    .unwrap_or_default();
                let blocked_default: Vec<u64> = dag
                    .iter()
                    .filter(|(_, deps)| !deps.is_empty())
                    .map(|(n, _)| *n)
                    .collect();

                if let Some(pr_num) = input.merged_pr_number
                    && !st.verified_merged_prs.contains(&pr_num)
                {
                    let closed_for_parent: Vec<u64> = dag
                        .iter()
                        .map(|(n, _)| *n)
                        .filter(|n| {
                            st.closed_issues.contains(n) || st.verified_merged_issues.contains(n)
                        })
                        .collect();
                    (
                        vec![],
                        closed_for_parent,
                        vec![],
                        blocked_default,
                        Some(format!("PR #{pr_num} is NOT verified merged on main")),
                    )
                } else {
                    let mut verified_merged = Vec::new();
                    if let Some(child_num) = input.merged_child_issue_number {
                        st.verified_merged_issues.insert(child_num);
                        st.closed_issues.insert(child_num);
                        verified_merged.push(child_num);
                    }

                    let mut verified_merged_set = st.verified_merged_issues.clone();
                    verified_merged_set.extend(input.verified_merged_issue_numbers.iter().copied());
                    let mut closed_set = st.closed_issues.clone();
                    closed_set.extend(verified_merged_set.iter().copied());
                    let closed_for_parent: Vec<u64> = dag
                        .iter()
                        .map(|(n, _)| *n)
                        .filter(|n| closed_set.contains(n))
                        .collect();
                    let candidates = Self::build_promotion_candidates(
                        &st,
                        &input.repo,
                        &dag,
                        &closed_set,
                        &verified_merged_set,
                    );
                    // Invoke the EXACT production frontier filtering & capacity selection helper
                    // used by `LiveDecomposeExecutor::reconcile_feature_frontier`.
                    let FrontierDispatchSelection {
                        promotion,
                        ready_to_dispatch,
                    } = select_frontier_ready_issues_for_dispatch(
                        &candidates,
                        Some(&input.plan_authorization),
                        &input.already_dispatched_issue_numbers,
                        &input.parked_branch_issue_numbers,
                        &verified_merged_set,
                        input.max_parallel_tickets,
                    );
                    (
                        verified_merged,
                        closed_for_parent,
                        ready_to_dispatch,
                        promotion.blocked_issue_numbers,
                        None,
                    )
                }
            };

            if let Some(detail) = unverified_detail {
                return Ok(ReconcileFeatureFrontierOutput {
                    parent_issue_number: input.parent_issue_number,
                    merge_verified: false,
                    verification_detail: Some(detail),
                    failure_code: None,
                    promoted_issue_numbers: vec![],
                    started_frontier_issue_numbers: vec![],
                    blocked_issue_numbers: blocked,
                    closed_issue_numbers: merged_closed,
                    verified_merged_child_issues: vec![],
                });
            }

            // Directly invoke production `kickoff_frontier_children_with_trigger` inside the
            // parent workflow's frontier reconciliation activity using parent-supplied config!
            let started_frontier_issue_numbers = if newly_unblocked_frontier.is_empty() {
                vec![]
            } else {
                kickoff_frontier_children_with_trigger(
                    self.kickoff_trigger.as_ref(),
                    &format!("reconcile-frontier-{}", input.run_id),
                    &input.project_id,
                    &input.owner,
                    &input.repo,
                    input.autonomy_mode,
                    input.default_pool,
                    input.max_project_workitems,
                    &input.operator_login,
                    &input.base_branch,
                    &input.branch_prefix,
                    &newly_unblocked_frontier,
                )
                .await?
            };

            Ok(ReconcileFeatureFrontierOutput {
                parent_issue_number: input.parent_issue_number,
                merge_verified: true,
                verification_detail: Some("verified default-branch merge".into()),
                failure_code: None,
                promoted_issue_numbers: started_frontier_issue_numbers.clone(),
                started_frontier_issue_numbers,
                blocked_issue_numbers: blocked,
                closed_issue_numbers: merged_closed,
                verified_merged_child_issues: verified_merged,
            })
        })
    }

    fn verify_human_blocker<'a>(
        &'a self,
        input: VerifyHumanBlockerInput,
    ) -> Pin<Box<dyn Future<Output = Result<VerifyHumanBlockerOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let (verified, detail) = match &input.blocker.verification {
                VerificationRequirement::CredentialPresent { account } => {
                    match self.secret_store.read_secret(account) {
                        Ok(secret) if !secret.iter().all(|b| b.is_ascii_whitespace()) => {
                            (true, format!("verified credential_present:{account}"))
                        }
                        _ => (
                            false,
                            format!("credential '{account}' missing in secret store"),
                        ),
                    }
                }
                VerificationRequirement::OperatorConfirmation { confirmation_key } => {
                    if input.resolution_note.trim() == confirmation_key.trim() {
                        (
                            true,
                            format!("verified operator_confirmation:{confirmation_key}"),
                        )
                    } else {
                        (
                            false,
                            format!(
                                "resolution_note did not match confirmation_key '{confirmation_key}'"
                            ),
                        )
                    }
                }
                _ => (true, "verified test blocker".into()),
            };
            Ok(VerifyHumanBlockerOutput {
                blocker_id: input.blocker.blocker_id,
                verified,
                detail,
            })
        })
    }

    fn sync_feature_ledger_state<'a>(
        &'a self,
        input: SyncFeatureLedgerStateInput,
    ) -> Pin<
        Box<dyn Future<Output = Result<SyncFeatureLedgerStateOutput, ActivityError>> + Send + 'a>,
    > {
        let gate = self.blocker_sync_gate.clone();
        Box::pin(async move {
            if let Some((armed, entered, release)) = gate
                && matches!(
                    &input,
                    SyncFeatureLedgerStateInput::RecordHumanOnlyBlocker { blocker, .. }
                        if blocker.kind == HumanOnlyBlockerKind::ReplanCapExceeded
                )
                && armed.swap(false, Ordering::SeqCst)
            {
                entered.notify_one();
                release.notified().await;
            }
            sync_feature_ledger_state_with_ledger(&self.ledger, Some(&self.state_dir), input)
        })
    }

    fn ensure_feature_parent_issue<'a>(
        &'a self,
        input: EnsureFeatureParentIssueInput,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<EnsureFeatureParentIssueOutput, ActivityError>> + Send + 'a,
        >,
    > {
        Box::pin(async move {
            let num = {
                let mut st = self.state.lock().unwrap();
                st.next_parent_issue += 1;
                500 + st.next_parent_issue
            };
            {
                let guard = self.ledger.lock().unwrap();
                let _ = guard.record_feature_parent_issue_number(&input.feature_id, num, 1_797_700_000_000);
            }
            Ok(EnsureFeatureParentIssueOutput {
                parent_issue_number: num,
                base_branch: Some("main".into()),
            })
        })
    }
}

struct P3hBlockerVerifier {
    secret_store: Arc<dyn SecretStore>,
}

impl HumanBlockerVerifier for P3hBlockerVerifier {
    fn verify_human_blocker<'a>(
        &'a self,
        input: VerifyHumanBlockerInput,
    ) -> Pin<Box<dyn Future<Output = Result<VerifyHumanBlockerOutput, ActivityError>> + Send + 'a>>
    {
        Box::pin(async move {
            let (verified, detail) = match &input.blocker.verification {
                VerificationRequirement::CredentialPresent { account } => {
                    match self.secret_store.read_secret(account) {
                        Ok(secret) if !secret.iter().all(|b| b.is_ascii_whitespace()) => {
                            (true, format!("verified credential_present:{account}"))
                        }
                        _ => (
                            false,
                            format!("credential '{account}' missing in secret store"),
                        ),
                    }
                }
                VerificationRequirement::OperatorConfirmation { confirmation_key } => {
                    if input.resolution_note.trim() == confirmation_key.trim() {
                        (
                            true,
                            format!("verified operator_confirmation:{confirmation_key}"),
                        )
                    } else {
                        (false, "confirmation_key mismatch".into())
                    }
                }
                _ => (true, "verified".into()),
            };
            Ok(VerifyHumanBlockerOutput {
                blocker_id: input.blocker.blocker_id,
                verified,
                detail,
            })
        })
    }
}

async fn poll_feature_status<F>(
    client: &Client,
    workflow_id: &str,
    timeout: Duration,
    predicate: F,
) -> FeaturePlanningStatus
where
    F: Fn(&FeaturePlanningStatus) -> bool,
{
    let deadline = Instant::now() + timeout;
    let handle = client.get_workflow_handle::<WorkItemWorkflow>(workflow_id);
    let mut last: Option<FeaturePlanningStatus> = None;
    while Instant::now() < deadline {
        if let Ok(Some(st)) = handle
            .query(
                WorkItemWorkflow::feature_planning_status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
        {
            if predicate(&st) {
                return st;
            }
            last = Some(st);
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("timed out polling feature_planning_status for '{workflow_id}'; last={last:#?}");
}

async fn poll_ledger_condition<F>(timeout: Duration, condition: F)
where
    F: Fn() -> bool,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("timed out waiting for RunsLedger condition");
}

fn assert_merge_eligibility_matrix(
    autonomy_mode: AutonomyMode,
    expect_eligible_when_all_brakes_green: bool,
) {
    let all_green = AutonomousMergeEligibilityInput {
        autonomy_mode,
        kind: WorkItemKind::Delivery,
        force_human_merge: false,
        head_branch: Some("tsf/issue-101"),
        pr_body: Some("Implements child slice A"),
        paused: false,
        halted: false,
        check_conclusion: Some(CheckRunConclusion::Success),
        adversarial_conclusion: Some(CheckRunConclusion::Success),
        review_conclusion: Some(CheckRunConclusion::Success),
    };
    assert_eq!(
        is_eligible_for_autonomous_squash_merge(&all_green),
        expect_eligible_when_all_brakes_green,
        "autonomy_mode={autonomy_mode:?} all-green merge eligibility mismatch"
    );

    // Every Brake (Check, Adversarial, AutomatedReview) is ALWAYS mandatory in every cell!
    for mut missing_brake in [
        {
            let mut x = all_green.clone();
            x.check_conclusion = Some(CheckRunConclusion::Failure);
            x
        },
        {
            let mut x = all_green.clone();
            x.adversarial_conclusion = Some(CheckRunConclusion::Neutral);
            x
        },
        {
            let mut x = all_green.clone();
            x.review_conclusion = None;
            x
        },
        {
            let mut x = all_green.clone();
            x.force_human_merge = true;
            x
        },
    ] {
        assert!(
            !is_eligible_for_autonomous_squash_merge(&missing_brake),
            "failing/missing Brake or force_human_merge must ALWAYS block auto-merge"
        );
        missing_brake.paused = true;
        assert!(!is_eligible_for_autonomous_squash_merge(&missing_brake));
    }
}

// ---------------------------------------------------------------------------
// Test 1: Full 3x2 Matrix (All 6 Cells) + max_involvement Clamping
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p3h_3x2_matrix_all_six_cells_and_max_involvement_clamping() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let projects_toml_path = state_dir.join("projects.toml");
    fs::write(
        &projects_toml_path,
        r#"version = 1

[[projects]]
project_id = "demo-human-merge"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 4
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-human-merge"
role = "primary"

[projects.feature_planning]
default_involvement = "checkpoint"
max_involvement = "autonomous"
max_decision_rounds = 3
max_planning_turns = 30
max_delivery_tickets = 25
max_replans = 2

[[projects]]
project_id = "demo-auto-squash"
enabled = true
autonomy_mode = "autonomous_squash"
max_timeout_minutes = 30
max_concurrent_workitems = 4
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-auto-squash"
role = "primary"

[projects.feature_planning]
default_involvement = "checkpoint"
max_involvement = "autonomous"
max_decision_rounds = 3
max_planning_turns = 30
max_delivery_tickets = 25
max_replans = 2

[[projects]]
project_id = "demo-clamped"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-clamped"
role = "primary"

[projects.feature_planning]
default_involvement = "hands_on"
max_involvement = "checkpoint"
max_decision_rounds = 3
max_planning_turns = 30
max_delivery_tickets = 25
max_replans = 2
"#,
    )
    .unwrap();

    let db_path = state_dir.join("runs-ledger.db");
    let ledger = Arc::new(Mutex::new(RunsLedger::open(&db_path).unwrap()));
    let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let projects_provider = Arc::new(FileProjectsProvider::new(projects_toml_path.clone()));
    let ruleset_calls = Arc::new(Mutex::new(Vec::new()));
    let ruleset_reconciler = Arc::new(MockRulesetReconciler {
        calls: Arc::clone(&ruleset_calls),
    });

    let remote_token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Mike's iPhone 17 Pro",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                Some("spki-p3h-test"),
                1_797_700_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };

    let act_state = Arc::new(Mutex::new(P3hActivityState::default()));

    // Start real ephemeral Temporal dev server + Orchestrator & Runner workers!
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("p3h-acceptance").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal workflow environment");

    let client = env.client().clone();

    let delivery_exec = Arc::new(P3hDeliveryExecutor {
        state: Arc::clone(&act_state),
    });
    let kickoff_trigger = Arc::new(TemporalChildKickoffTrigger {
        client: client.clone(),
        state: Arc::clone(&act_state),
    });

    let decompose_exec = Arc::new(P3hDecomposeExecutor {
        state: Arc::clone(&act_state),
        ledger: Arc::clone(&ledger),
        secret_store: Arc::clone(&secret_store),
        state_dir: state_dir.clone(),
        kickoff_trigger,
        blocker_sync_gate: None,
    });

    let orch_activities = OrchestratorActivitiesImpl::default()
        .with_ledger(Arc::clone(&ledger))
        .with_decompose_executor(decompose_exec.clone())
        .with_human_blocker_verifier(Arc::new(P3hBlockerVerifier {
            secret_store: Arc::clone(&secret_store),
        }))
        .with_context_fetcher(delivery_exec.clone())
        .with_implement_publisher(delivery_exec.clone())
        .with_check_publisher(delivery_exec.clone())
        .with_adversarial_publisher(delivery_exec.clone())
        .with_adversarial_stage2_context_fetcher(delivery_exec.clone())
        .with_review_context_fetcher(delivery_exec.clone())
        .with_review_publisher(delivery_exec.clone())
        .with_rework_context_fetcher(delivery_exec.clone())
        .with_autonomous_merge_executor(delivery_exec.clone());

    let runner_activities = RunnerActivitiesImpl::default()
        .with_agent_executor(Arc::new(P3hAgentExecutor {
            state: Arc::clone(&act_state),
        }))
        .with_check_executor(delivery_exec.clone())
        .with_adversarial_executor(delivery_exec);

    let cidrs = vec![
        "127.0.0.0/8".to_string(),
        "192.168.1.0/24".to_string(),
    ];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let orch_client = Arc::new(
        TemporalUiOrchestratorClient::new(client.clone())
            .with_timing(WorkflowTimingConfig::default())
            .with_coordinator(COORDINATOR_WORKFLOW_ID),
    );
    let console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: projects_provider.clone(),
            secret_store: Arc::clone(&secret_store),
            ui_allowed_cidrs: allowlist.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_state_dir(state_dir.clone())
        .with_orchestrator(orch_client)
        .with_ruleset_reconciler(ruleset_reconciler),
    );
    let router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: allowlist,
        }),
        Some(Arc::clone(&console)),
    );

    let local = LocalSet::new();
    let test_result = local
        .run_until(async {
            let runtime = Runtime::from_current_tokio(Default::default()).expect("temporal runtime");
            let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
                .detect_nondeterministic_futures(true)
                .register_workflow::<CapacityCoordinatorWorkflow>()
                .unwrap()
                .register_workflow::<WorkItemWorkflow>()
                .unwrap()
                .register_workflow::<RunWorkflow>()
                .unwrap()
                .register_activities(orch_activities)
                .build();
            let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
                .register_activities(runner_activities)
                .build();

            let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
            let orch_shutdown = orch_worker.shutdown_handle();
            let runner_shutdown = runner_worker.shutdown_handle();

            let w_orch = tokio::task::spawn_local(async move { orch_worker.run().await });
            let w_runner = tokio::task::spawn_local(async move { runner_worker.run().await });

            // Start real CapacityCoordinatorWorkflow so every child Run acquires & releases real leases!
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
                .expect("start CapacityCoordinatorWorkflow");

            let coord_handle =
                client.get_workflow_handle::<CapacityCoordinatorWorkflow>(COORDINATOR_WORKFLOW_ID);

            // =========================================================================
            // CELL 1: hands_on × human_merge
            // =========================================================================
            let (st, feat1) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                "/api/v1/features",
                Some(json!({
                    "project_id": "demo-human-merge",
                    "request": "Cell 1 hands_on x human_merge feature",
                    "involvement": "hands_on",
                    "parent_issue_number": 601
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "cell 1 create: {feat1}");
            let feat1_id = feat1["feature_id"].as_str().unwrap().to_string();
            let wf1_id = feat1["workitem_id"].as_str().unwrap().to_string();

            // Wait for workflow to pause at AwaitingWayfinderApproval & sync stage to RunsLedger.
            let st1_wf = poll_feature_status(&client, &wf1_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::AwaitingWayfinderApproval
            })
            .await;
            assert_eq!(st1_wf.involvement, FeatureInvolvement::HandsOn);
            assert_eq!(st1_wf.project_autonomy_mode, AutonomyMode::HumanMerge);
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_feature_planning_stage(&feat1_id)
                    .ok()
                    .flatten()
                    .is_some_and(|(_, st)| st == "awaiting_wayfinder_approval")
            })
            .await;

            // Premature spec approval before wayfinder MUST fail closed (409 stage_not_ready).
            let (st_premature, body_premature) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat1_id}/approve-stage"),
                Some(json!({ "stage": "spec", "planning_revision": 1 })),
            )
            .await;
            assert_eq!(st_premature, StatusCode::CONFLICT, "{body_premature}");
            assert_eq!(body_premature["code"], "stage_not_ready");

            // Approve Wayfinder -> advances to AwaitingSpecApproval.
            let (st_wf_ok, _) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat1_id}/approve-stage"),
                Some(json!({ "stage": "wayfinder", "planning_revision": 1, "note": "wayfinder ok" })),
            )
            .await;
            assert_eq!(st_wf_ok, StatusCode::OK);

            poll_feature_status(&client, &wf1_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::AwaitingSpecApproval
            })
            .await;
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_feature_planning_stage(&feat1_id)
                    .ok()
                    .flatten()
                    .is_some_and(|(_, st)| st == "awaiting_spec_approval")
            })
            .await;

            // Approve Spec -> runs Decompose -> pauses at AwaitingPlanApproval.
            let (st_spec_ok, _) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat1_id}/approve-stage"),
                Some(json!({ "stage": "spec", "planning_revision": 1, "note": "spec ok" })),
            )
            .await;
            assert_eq!(st_spec_ok, StatusCode::OK);

            let st1_cp = poll_feature_status(&client, &wf1_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && s.checkpoint_package.is_some()
            })
            .await;
            let cp1_pkg = st1_cp.checkpoint_package.as_ref().unwrap();
            assert_eq!(cp1_pkg.ticket_dag.len(), 3);
            assert_eq!(
                cp1_pkg.verification_contracts.len(),
                3,
                "every child ticket must retain its immutable VerificationContract"
            );
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_pending_feature_checkpoint(&feat1_id)
                    .ok()
                    .flatten()
                    .is_some()
            })
            .await;

            // Approve Consolidated Checkpoint bound to exact (rev, sha, children).
            let (st_app1, app1_body) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat1_id}/checkpoint/approve"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": cp1_pkg.plan_sha256,
                    "approved_child_issue_numbers": [6011, 6012, 6013]
                })),
            )
            .await;
            assert_eq!(st_app1, StatusCode::OK, "cell 1 approve: {app1_body}");
            assert_eq!(app1_body["plan_authorization_state"], "operator_approved");

            let st1_active = poll_feature_status(&client, &wf1_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::FrontierActive
            })
            .await;
            assert!(matches!(
                st1_active.plan_authorization,
                PlanAuthorization::OperatorApproved {
                    planning_revision: 1,
                    ..
                }
            ));
            assert_eq!(st1_active.dispatched_child_issues, vec![6011, 6013]);
            assert_eq!(st1_active.blocked_child_issues, vec![6012]);
            // Cell 1 invariant: parent `PromoteReadyTickets` (`approve_decompose_plan`) directly
            // invoked production `kickoff_frontier_children_with_trigger` to launch real child
            // `WorkItemWorkflow`s #6011 and #6013 under `human_merge` -> BOTH run ALL Brakes and
            // NEVER call `ExecuteAutonomousMerge`!
            let (cell1_contract_a, cell1_contract_b, cell1_contract_c) = {
                let st = act_state.lock().unwrap();
                (
                    st.propagated_child_contracts
                        .get(&("demo-human-merge".into(), 6011))
                        .cloned()
                        .expect("propagated VerificationContract for promoted child #6011"),
                    st.propagated_child_contracts
                        .get(&("demo-human-merge".into(), 6012))
                        .cloned()
                        .expect("propagated VerificationContract for dependent child #6012"),
                    st.propagated_child_contracts
                        .get(&("demo-human-merge".into(), 6013))
                        .cloned()
                        .expect("propagated VerificationContract for promoted child #6013"),
                )
            };
            assert_eq!(cell1_contract_a, sample_contract("cargo test child_a"));
            assert_eq!(cell1_contract_b, sample_contract("cargo test child_b"));
            assert_eq!(cell1_contract_c, sample_contract("cargo test child_c"));
            assert_merge_eligibility_matrix(st1_active.project_autonomy_mode, false);
            let snap_cell1_a = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-human-merge",
                "demo-human-merge",
                6011,
                &cell1_contract_a,
                AutonomyMode::HumanMerge,
                false,
            )
            .await;
            let _snap_cell1_c = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-human-merge",
                "demo-human-merge",
                6013,
                &cell1_contract_c,
                AutonomyMode::HumanMerge,
                false,
            )
            .await;

            // Spec §8.3 & §8.7 end-to-end closed-but-unmerged parent reconciliation check on a
            // real `human_merge` parent (`wf1_id`) with unparked dependent `#6012`:
            // 1. Close upstream `#6011` while its PR awaits human merge (`verified_merged_prs`
            //    does NOT contain `pr_cell1_a`), trigger reconciliation THROUGH parent `wf1_id`,
            //    and assert `#6011` is NOT marked merged, `#6012` remains blocked, and `#6012`
            //    receives strictly ZERO kickoffs!
            let pr_cell1_a = snap_cell1_a
                .pr_number
                .expect("human_merge child #6011 must have an open PR awaiting human review");
            let wf_6012_id = workitem_issue_workflow_id("mikeacjones", "demo-human-merge", 6012);
            {
                let mut st = act_state.lock().unwrap();
                assert!(
                    !st.verified_merged_prs.contains(&pr_cell1_a)
                        && !st.verified_merged_issues.contains(&6011),
                    "#6011 PR #{pr_cell1_a} must be awaiting human merge (not verified merged)"
                );
                st.closed_issues.insert(6011);
            }
            let wf1_handle = client.get_workflow_handle::<WorkItemWorkflow>(&wf1_id);
            wf1_handle
                .signal(
                    WorkItemWorkflow::notify_child_merged,
                    NotifyChildMergedSignal {
                        child_issue_number: 6011,
                        pr_number: pr_cell1_a,
                        merged_commit_sha: None,
                        target_branch: Some("main".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("signal parent wf1 with closed-but-unmerged #6011");
            let st1_closed_unmerged =
                poll_feature_status(&client, &wf1_id, Duration::from_secs(15), |s| {
                    s.last_frontier_note
                        .as_deref()
                        .is_some_and(|n| n.contains("NOT verified merged on main"))
                })
                .await;
            assert!(
                !st1_closed_unmerged.merged_child_issues.contains(&6011),
                "parent WorkItemWorkflow MUST NOT treat manually-closed #6011 as merged"
            );
            assert!(
                !st1_closed_unmerged.dispatched_child_issues.contains(&6012),
                "parent WorkItemWorkflow MUST NOT dispatch #6012 while #6011 is closed-but-unmerged"
            );
            assert_eq!(
                st1_closed_unmerged.blocked_child_issues,
                vec![6012],
                "dependent #6012 MUST remain blocked on parent while #6011 is closed-but-unmerged"
            );
            {
                let st = act_state.lock().unwrap();
                let cell1_reconciles = st
                    .reconcile_calls
                    .iter()
                    .filter(|c| c.parent_issue_number == 601)
                    .count();
                assert_eq!(
                    cell1_reconciles, 1,
                    "parent wf1 must have executed real reconcile_feature_frontier for closed-but-unmerged #6011"
                );
                let wf_6012_kickoffs = st
                    .captured_kickoffs
                    .iter()
                    .filter(|(wf_in, _)| wf_in.workitem_id == wf_6012_id)
                    .count();
                assert_eq!(
                    wf_6012_kickoffs, 0,
                    "#6012 MUST have strictly 0 kickoffs while #6011 is closed-but-unmerged"
                );
            }

            // 2. Now verify human merge of PR `#pr_cell1_a`, trigger reconciliation THROUGH parent
            //    `wf1_id`, and assert `#6012` receives strictly ONE kickoff via production
            //    `kickoff_frontier_children_with_trigger` and parks at `awaiting_human_review`!
            {
                let mut st = act_state.lock().unwrap();
                st.verified_merged_prs.insert(pr_cell1_a);
            }
            wf1_handle
                .signal(
                    WorkItemWorkflow::notify_child_merged,
                    NotifyChildMergedSignal {
                        child_issue_number: 6011,
                        pr_number: pr_cell1_a,
                        merged_commit_sha: Some("human-merged-sha-6011".into()),
                        target_branch: Some("main".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("signal parent wf1 after verified human merge of #6011");
            let st1_after_merge =
                poll_feature_status(&client, &wf1_id, Duration::from_secs(15), |s| {
                    s.merged_child_issues.contains(&6011)
                        && s.dispatched_child_issues.contains(&6012)
                })
                .await;
            assert!(
                st1_after_merge.blocked_child_issues.is_empty(),
                "#6012 must be unblocked after verified merge of #6011"
            );
            let _snap_cell1_b = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-human-merge",
                "demo-human-merge",
                6012,
                &cell1_contract_b,
                AutonomyMode::HumanMerge,
                false,
            )
            .await;

            // =========================================================================
            // CELL 2: hands_on × autonomous_squash
            // =========================================================================
            let (st, feat2) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                "/api/v1/features",
                Some(json!({
                    "project_id": "demo-auto-squash",
                    "request": "Cell 2 hands_on x autonomous_squash feature",
                    "involvement": "hands_on",
                    "parent_issue_number": 602
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "cell 2 create: {feat2}");
            let feat2_id = feat2["feature_id"].as_str().unwrap().to_string();
            let wf2_id = feat2["workitem_id"].as_str().unwrap().to_string();

            poll_feature_status(&client, &wf2_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::AwaitingWayfinderApproval
            })
            .await;
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_feature_planning_stage(&feat2_id)
                    .ok()
                    .flatten()
                    .is_some_and(|(_, st)| st == "awaiting_wayfinder_approval")
            })
            .await;

            let (st, _) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat2_id}/approve-stage"),
                Some(json!({ "stage": "wayfinder", "planning_revision": 1 })),
            )
            .await;
            assert_eq!(st, StatusCode::OK);

            poll_feature_status(&client, &wf2_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::AwaitingSpecApproval
            })
            .await;
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_feature_planning_stage(&feat2_id)
                    .ok()
                    .flatten()
                    .is_some_and(|(_, st)| st == "awaiting_spec_approval")
            })
            .await;

            let (st, _) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat2_id}/approve-stage"),
                Some(json!({ "stage": "spec", "planning_revision": 1 })),
            )
            .await;
            assert_eq!(st, StatusCode::OK);

            let st2_cp = poll_feature_status(&client, &wf2_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && s.checkpoint_package.is_some()
            })
            .await;
            let cp2_sha = st2_cp
                .checkpoint_package
                .as_ref()
                .unwrap()
                .plan_sha256
                .clone();
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_pending_feature_checkpoint(&feat2_id)
                    .ok()
                    .flatten()
                    .is_some()
            })
            .await;

            // Pre-arm synthetic failing Check Brake on #6023 BEFORE approving so the parent's
            // `PromoteReadyTickets` launches BOTH #6021 (green -> auto-merge) and #6023 (failing
            // Check Brake -> 0 auto-merges) directly via `kickoff_frontier_children_with_trigger`!
            act_state
                .lock()
                .unwrap()
                .delivery_fail_check_workitems
                .insert(workitem_issue_workflow_id(
                    "mikeacjones",
                    "demo-auto-squash",
                    6023,
                ));

            let (st, body) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat2_id}/checkpoint/approve"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": cp2_sha,
                    "approved_child_issue_numbers": [6021, 6022, 6023]
                })),
            )
            .await;
            assert_eq!(st, StatusCode::OK, "cell 2 approve: {body}");
            let st2_active = poll_feature_status(&client, &wf2_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::FrontierActive
            })
            .await;
            assert!(matches!(
                st2_active.plan_authorization,
                PlanAuthorization::OperatorApproved { .. }
            ));
            assert_eq!(st2_active.project_autonomy_mode, AutonomyMode::AutonomousSquash);
            assert_eq!(st2_active.dispatched_child_issues, vec![6021, 6023]);
            let (cell2_contract_a, cell2_contract_c) = {
                let st = act_state.lock().unwrap();
                (
                    st.propagated_child_contracts
                        .get(&("demo-auto-squash".into(), 6021))
                        .cloned()
                        .expect("propagated VerificationContract for promoted child #6021"),
                    st.propagated_child_contracts
                        .get(&("demo-auto-squash".into(), 6023))
                        .cloned()
                        .expect("propagated VerificationContract for promoted child #6023"),
                )
            };
            assert_eq!(cell2_contract_a, sample_contract("cargo test child_a"));
            assert_eq!(cell2_contract_c, sample_contract("cargo test child_c"));
            assert_merge_eligibility_matrix(st2_active.project_autonomy_mode, true);
            let _snap_cell2_c_fail = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-auto-squash",
                "demo-auto-squash",
                6023,
                &cell2_contract_c,
                AutonomyMode::AutonomousSquash,
                true,
            )
            .await;
            let _snap_cell2_a_ok = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-auto-squash",
                "demo-auto-squash",
                6021,
                &cell2_contract_a,
                AutonomyMode::AutonomousSquash,
                false,
            )
            .await;

            // =========================================================================
            // CELL 3: checkpoint × human_merge + LIVE checkpoint/request-changes replan
            // =========================================================================
            let (st, feat3) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                "/api/v1/features",
                Some(json!({
                    "project_id": "demo-human-merge",
                    "request": "Cell 3 checkpoint x human_merge feature",
                    "involvement": "checkpoint",
                    "parent_issue_number": 603
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "cell 3 create: {feat3}");
            let feat3_id = feat3["feature_id"].as_str().unwrap().to_string();
            let wf3_id = feat3["workitem_id"].as_str().unwrap().to_string();

            // Auto-runs Wayfinder + cross-model DecisionArbiter + Spec + Decompose, pauses ONCE at rev 1.
            let st3_cp1 = poll_feature_status(&client, &wf3_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && s.planning_revision == 1
                    && s.checkpoint_package.is_some()
            })
            .await;
            assert_eq!(st3_cp1.involvement, FeatureInvolvement::Checkpoint);
            assert_eq!(st3_cp1.arbiter_summaries.len(), 1);
            let arb3 = &st3_cp1.arbiter_summaries[0];
            assert_eq!(arb3.outcome, DecisionArbiterOutcome::Converged);
            assert_eq!(arb3.rounds.len(), 2);
            assert!(arb3.rounds.len() <= 3);
            assert_eq!(arb3.proposer_model, "gemini-4-neon-high");
            assert_eq!(arb3.challenger_model, "gpt-6.3-astra");
            let sha3_rev1 = st3_cp1
                .checkpoint_package
                .as_ref()
                .unwrap()
                .plan_sha256
                .clone();
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_pending_feature_checkpoint(&feat3_id)
                    .ok()
                    .flatten()
                    .is_some_and(|cp| cp.planning_revision == 1 && cp.plan_sha256 == sha3_rev1)
            })
            .await;

            // 3a. Empty feedback -> 400 invalid_feedback.
            let (st_empty, body_empty) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat3_id}/checkpoint/request-changes"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha3_rev1,
                    "feedback": "   \n\t  "
                })),
            )
            .await;
            assert_eq!(st_empty, StatusCode::BAD_REQUEST, "{body_empty}");
            assert_eq!(body_empty["code"], "invalid_feedback");

            // 3b. Wrong plan_sha256 -> 409 plan_conflict.
            let (st_bad_sha, body_bad_sha) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat3_id}/checkpoint/request-changes"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
                    "feedback": "Please tighten rollback plan"
                })),
            )
            .await;
            assert_eq!(st_bad_sha, StatusCode::CONFLICT, "{body_bad_sha}");
            assert_eq!(body_bad_sha["code"], "plan_conflict");

            // 3c. Wrong planning_revision -> 409 plan_conflict.
            let (st_bad_rev, body_bad_rev) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat3_id}/checkpoint/request-changes"),
                Some(json!({
                    "expected_planning_revision": 99,
                    "expected_plan_sha256": sha3_rev1,
                    "feedback": "Please tighten rollback plan"
                })),
            )
            .await;
            assert_eq!(st_bad_rev, StatusCode::CONFLICT, "{body_bad_rev}");
            assert_eq!(body_bad_rev["code"], "plan_conflict");

            // 3d. Exact match (case-insensitive hex SHA) -> 200 OK `revision_requested` -> triggers real replan to rev 2!
            let (st_req_chg, body_req_chg) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat3_id}/checkpoint/request-changes"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha3_rev1.to_uppercase(),
                    "feedback": "Add explicit idempotency invariants to Child B"
                })),
            )
            .await;
            assert_eq!(st_req_chg, StatusCode::OK, "{body_req_chg}");
            let req_chg_dto: RequestFeaturePlanChangesResponse =
                serde_json::from_value(body_req_chg).unwrap();
            assert_eq!(req_chg_dto.feature_id, feat3_id);
            assert_eq!(req_chg_dto.workitem_id, wf3_id);
            assert_eq!(req_chg_dto.planning_revision, 1);
            assert_eq!(req_chg_dto.status, "revision_requested");

            // Immediately attempting stale rev 1 approve MUST fail with 409 Conflict!
            let (st_stale_app, _) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat3_id}/checkpoint/approve"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha3_rev1,
                    "approved_child_issue_numbers": [6031, 6032, 6033]
                })),
            )
            .await;
            assert_eq!(st_stale_app, StatusCode::CONFLICT);

            // Duplicate request-changes via `/request-changes` alias for rev 1 MUST also return 409!
            let (st_dup_chg, _) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat3_id}/request-changes"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha3_rev1,
                    "feedback": "Duplicate change request"
                })),
            )
            .await;
            assert_eq!(st_dup_chg, StatusCode::CONFLICT);

            // Wait for real WorkItemWorkflow to finish replanning to rev 2 with a fresh plan_sha256!
            let st3_cp2 = poll_feature_status(&client, &wf3_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && s.planning_revision == 2
                    && s.checkpoint_package.is_some()
            })
            .await;
            assert_eq!(st3_cp2.replan_count, 1);
            let sha3_rev2 = st3_cp2
                .checkpoint_package
                .as_ref()
                .unwrap()
                .plan_sha256
                .clone();
            assert_ne!(
                sha3_rev2, sha3_rev1,
                "replanned rev 2 spec must produce a distinct cryptographic plan_sha256"
            );
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_pending_feature_checkpoint(&feat3_id)
                    .ok()
                    .flatten()
                    .is_some_and(|cp| cp.planning_revision == 2 && cp.plan_sha256 == sha3_rev2)
            })
            .await;

            // Stale rev 1 approve still fails closed (409) after rev 2 lands!
            let (st_stale_after_rev2, _) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat3_id}/checkpoint/approve"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha3_rev1,
                    "approved_child_issue_numbers": [6031, 6032, 6033]
                })),
            )
            .await;
            assert_eq!(st_stale_after_rev2, StatusCode::CONFLICT);

            // Exact rev 2 approve succeeds -> FrontierActive!
            let (st_app3_rev2, body_app3_rev2) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat3_id}/checkpoint/approve"),
                Some(json!({
                    "expected_planning_revision": 2,
                    "expected_plan_sha256": sha3_rev2,
                    "approved_child_issue_numbers": [6031, 6032, 6033]
                })),
            )
            .await;
            assert_eq!(st_app3_rev2, StatusCode::OK, "{body_app3_rev2}");
            assert_eq!(body_app3_rev2["planning_revision"], 2);
            assert_eq!(body_app3_rev2["plan_authorization_state"], "operator_approved");

            let st3_active = poll_feature_status(&client, &wf3_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::FrontierActive
            })
            .await;
            assert_eq!(st3_active.planning_revision, 2);
            assert_eq!(st3_active.dispatched_child_issues, vec![6031, 6033]);
            let (cell3_contract_a, cell3_contract_c) = {
                let st = act_state.lock().unwrap();
                (
                    st.propagated_child_contracts
                        .get(&("demo-human-merge".into(), 6031))
                        .cloned()
                        .expect("propagated VerificationContract for promoted child #6031"),
                    st.propagated_child_contracts
                        .get(&("demo-human-merge".into(), 6033))
                        .cloned()
                        .expect("propagated VerificationContract for promoted child #6033"),
                )
            };
            assert_eq!(cell3_contract_a, sample_contract("cargo test child_a"));
            assert_eq!(cell3_contract_c, sample_contract("cargo test child_c"));
            assert_merge_eligibility_matrix(st3_active.project_autonomy_mode, false);
            let _snap_cell3_a = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-human-merge",
                "demo-human-merge",
                6031,
                &cell3_contract_a,
                AutonomyMode::HumanMerge,
                false,
            )
            .await;
            let _snap_cell3_c = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-human-merge",
                "demo-human-merge",
                6033,
                &cell3_contract_c,
                AutonomyMode::HumanMerge,
                false,
            )
            .await;

            // =========================================================================
            // CELL 4: checkpoint × autonomous_squash
            // =========================================================================
            let (st, feat4) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                "/api/v1/features",
                Some(json!({
                    "project_id": "demo-auto-squash",
                    "request": "Cell 4 checkpoint x autonomous_squash feature",
                    "involvement": "checkpoint",
                    "parent_issue_number": 604
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "cell 4 create: {feat4}");
            let feat4_id = feat4["feature_id"].as_str().unwrap().to_string();
            let wf4_id = feat4["workitem_id"].as_str().unwrap().to_string();

            let st4_cp = poll_feature_status(&client, &wf4_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && s.checkpoint_package.is_some()
            })
            .await;
            let sha4 = st4_cp
                .checkpoint_package
                .as_ref()
                .unwrap()
                .plan_sha256
                .clone();
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_pending_feature_checkpoint(&feat4_id)
                    .ok()
                    .flatten()
                    .is_some()
            })
            .await;

            // Pre-arm failing Check Brake on #6043 BEFORE approving Cell 4.
            act_state
                .lock()
                .unwrap()
                .delivery_fail_check_workitems
                .insert(workitem_issue_workflow_id(
                    "mikeacjones",
                    "demo-auto-squash",
                    6043,
                ));

            let (st_app4, _) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat4_id}/checkpoint/approve"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha4,
                    "approved_child_issue_numbers": [6041, 6042, 6043]
                })),
            )
            .await;
            assert_eq!(st_app4, StatusCode::OK);
            let st4_active = poll_feature_status(&client, &wf4_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::FrontierActive
            })
            .await;
            assert!(matches!(
                st4_active.plan_authorization,
                PlanAuthorization::OperatorApproved { .. }
            ));
            assert_eq!(st4_active.dispatched_child_issues, vec![6041, 6043]);
            let (cell4_contract_a, cell4_contract_c) = {
                let st = act_state.lock().unwrap();
                (
                    st.propagated_child_contracts
                        .get(&("demo-auto-squash".into(), 6041))
                        .cloned()
                        .expect("propagated VerificationContract for promoted child #6041"),
                    st.propagated_child_contracts
                        .get(&("demo-auto-squash".into(), 6043))
                        .cloned()
                        .expect("propagated VerificationContract for promoted child #6043"),
                )
            };
            assert_merge_eligibility_matrix(st4_active.project_autonomy_mode, true);
            let _snap_cell4_c_fail = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-auto-squash",
                "demo-auto-squash",
                6043,
                &cell4_contract_c,
                AutonomyMode::AutonomousSquash,
                true,
            )
            .await;
            let _snap_cell4_a_ok = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-auto-squash",
                "demo-auto-squash",
                6041,
                &cell4_contract_a,
                AutonomyMode::AutonomousSquash,
                false,
            )
            .await;

            // =========================================================================
            // CELL 5: autonomous × human_merge (Spec §8.7 NON-NEGOTIABLE INVARIANT)
            // =========================================================================
            let (st, feat5) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                "/api/v1/features",
                Some(json!({
                    "project_id": "demo-human-merge",
                    "request": "Cell 5 autonomous x human_merge feature",
                    "involvement": "autonomous",
                    "parent_issue_number": 605
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "cell 5 create: {feat5}");
            let feat5_id = feat5["feature_id"].as_str().unwrap().to_string();
            let wf5_id = feat5["workitem_id"].as_str().unwrap().to_string();

            // Zero human intervention: auto-runs Wayfinder -> DecisionArbiter (<=3 rounds) -> Spec
            // -> Decompose -> PolicyAuthorized -> FrontierActive, launching #6051 and #6053 directly!
            let st5_active = poll_feature_status(&client, &wf5_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::FrontierActive
            })
            .await;
            assert_eq!(st5_active.involvement, FeatureInvolvement::Autonomous);
            assert!(matches!(
                st5_active.plan_authorization,
                PlanAuthorization::PolicyAuthorized {
                    planning_revision: 1,
                    ..
                }
            ));
            assert_eq!(st5_active.arbiter_summaries.len(), 1);
            assert!(st5_active.arbiter_summaries[0].rounds.len() <= 3);
            assert_eq!(st5_active.dispatched_child_issues, vec![6051, 6053]);
            assert_eq!(st5_active.blocked_child_issues, vec![6052]);
            // NON-NEGOTIABLE: autonomous planning on human_merge grants STRICTLY ZERO merge authority!
            // Observe BOTH real child WorkItemWorkflows #6051 and #6053 launched directly by parent's
            // `PromoteReadyTickets` activity where EVERY Brake passes!
            assert_eq!(st5_active.project_autonomy_mode, AutonomyMode::HumanMerge);
            assert_merge_eligibility_matrix(st5_active.project_autonomy_mode, false);
            let (cell5_contract_a, cell5_contract_b, cell5_contract_c) = {
                let st = act_state.lock().unwrap();
                (
                    st.propagated_child_contracts
                        .get(&("demo-human-merge".into(), 6051))
                        .cloned()
                        .expect("propagated VerificationContract for promoted child #6051"),
                    st.propagated_child_contracts
                        .get(&("demo-human-merge".into(), 6052))
                        .cloned()
                        .expect("propagated VerificationContract for child #6052"),
                    st.propagated_child_contracts
                        .get(&("demo-human-merge".into(), 6053))
                        .cloned()
                        .expect("propagated VerificationContract for promoted child #6053"),
                )
            };
            assert_eq!(cell5_contract_a, sample_contract("cargo test child_a"));
            assert_eq!(cell5_contract_b, sample_contract("cargo test child_b"));
            assert_eq!(cell5_contract_c, sample_contract("cargo test child_c"));
            let snap_cell5_a = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-human-merge",
                "demo-human-merge",
                6051,
                &cell5_contract_a,
                AutonomyMode::HumanMerge,
                false,
            )
            .await;
            let snap_cell5_c = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-human-merge",
                "demo-human-merge",
                6053,
                &cell5_contract_c,
                AutonomyMode::HumanMerge,
                false,
            )
            .await;
            let pr_cell5_a = snap_cell5_a
                .pr_number
                .expect("real child #6051 delivery workflow must publish a PR");
            let pr_cell5_c = snap_cell5_c
                .pr_number
                .expect("real child #6053 delivery workflow must publish a PR");

            // Park branch #6052 on a typed HumanOnlyBlocker (MissingCredential) while keeping
            // independent parallel branch #6053 running at 0 idle capacity leases!
            let wf5_handle = client.get_workflow_handle::<WorkItemWorkflow>(&wf5_id);
            wf5_handle
                .signal(
                    WorkItemWorkflow::park_feature_branch_blocker,
                    ParkBranchBlockerSignal {
                        branch_issue_number: 6052,
                        blocker: HumanOnlyBlocker {
                            blocker_id: "blk-raw-cell5-6052".into(),
                            feature_id: feat5_id.clone(),
                            workitem_id: workitem_issue_workflow_id(
                                "mikeacjones",
                                "demo-human-merge",
                                6052,
                            ),
                            kind: HumanOnlyBlockerKind::MissingCredential,
                            summary: "Stripe webhook secret required for Child B".into(),
                            required_action: "Provision stripe-live-secret in Keychain".into(),
                            verification: VerificationRequirement::CredentialPresent {
                                account: "stripe-live-secret".into(),
                            },
                            planning_revision: 1,
                            created_at_ms: 1_797_700_001_000,
                        },
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("signal park branch 6052");

            let st5_parked = poll_feature_status(&client, &wf5_id, Duration::from_secs(15), |s| {
                s.parked_branch_issues == vec![6052] && !s.active_blockers.is_empty()
            })
            .await;
            let canonical_blocker_id = st5_parked.active_blockers[0].blocker_id.clone();
            assert!(
                canonical_blocker_id.starts_with("blk_"),
                "expected canonical RunsLedger blocker_id, got {canonical_blocker_id}"
            );

            // Prove ZERO idle capacity leases held on CapacityCoordinatorWorkflow while parked!
            let coord_status = coord_handle
                .query(
                    CapacityCoordinatorWorkflow::status,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query coordinator status");
            assert!(
                coord_status.active_leases.is_empty(),
                "parked HumanOnlyBlocker branch must hold 0 idle leases, found {:?}",
                coord_status.active_leases
            );

            // Independent parallel branch #6053 delivers & human-merges cleanly while #6052 stays parked!
            act_state.lock().unwrap().verified_merged_prs.insert(pr_cell5_c);
            wf5_handle
                .signal(
                    WorkItemWorkflow::notify_child_merged,
                    NotifyChildMergedSignal {
                        child_issue_number: 6053,
                        pr_number: pr_cell5_c,
                        merged_commit_sha: Some(format!("sha-human-merged-{pr_cell5_c}")),
                        target_branch: Some("main".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("notify child 6053 merged");
            let st5_parallel_done =
                poll_feature_status(&client, &wf5_id, Duration::from_secs(15), |s| {
                    s.merged_child_issues.contains(&6053)
                })
                .await;
            assert_eq!(st5_parallel_done.parked_branch_issues, vec![6052]);

            // Unverified PR for #6051 merge MUST fail closed and NOT unblock #6052.
            wf5_handle
                .signal(
                    WorkItemWorkflow::notify_child_merged,
                    NotifyChildMergedSignal {
                        child_issue_number: 6051,
                        pr_number: pr_cell5_a,
                        merged_commit_sha: None,
                        target_branch: Some("main".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("notify unverified child 6051");
            poll_feature_status(&client, &wf5_id, Duration::from_secs(15), |s| {
                s.last_frontier_note
                    .as_deref()
                    .is_some_and(|n| n.contains("NOT verified merged"))
            })
            .await;

            // Now verify human merge of PR for #6051 on main -> #6051 recorded merged, #6052 STILL parked!
            act_state.lock().unwrap().verified_merged_prs.insert(pr_cell5_a);
            wf5_handle
                .signal(
                    WorkItemWorkflow::notify_child_merged,
                    NotifyChildMergedSignal {
                        child_issue_number: 6051,
                        pr_number: pr_cell5_a,
                        merged_commit_sha: Some(format!("sha-human-merged-{pr_cell5_a}")),
                        target_branch: Some("main".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("notify verified child 6051");
            let st5_a_merged =
                poll_feature_status(&client, &wf5_id, Duration::from_secs(15), |s| {
                    s.merged_child_issues.contains(&6051)
                })
                .await;
            assert!(
                !st5_a_merged.dispatched_child_issues.contains(&6052),
                "#6052 must remain parked until its HumanOnlyBlocker is deterministically verified"
            );

            // Attempting to resolve blocker BEFORE credential exists MUST fail closed (409)!
            let (st_blk_fail, body_blk_fail) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat5_id}/blockers/{canonical_blocker_id}/resolve"),
                Some(json!({})),
            )
            .await;
            assert_eq!(st_blk_fail, StatusCode::CONFLICT, "{body_blk_fail}");
            assert_eq!(body_blk_fail["code"], "blocker_verification_failed");

            // Provision the required secret in Keychain/SecretStore -> resolve succeeds ->
            // workflow deterministically verifies, unparks #6052, and its `reconcile_feature_frontier`
            // activity ITSELF launches #6052 via production `kickoff_frontier_children_with_trigger`!
            secret_store
                .set_secret("stripe-live-secret", b"whsec_verified_test_value")
                .unwrap();
            let (st_blk_ok, body_blk_ok) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat5_id}/blockers/{canonical_blocker_id}/resolve"),
                Some(json!({})),
            )
            .await;
            assert_eq!(st_blk_ok, StatusCode::OK, "{body_blk_ok}");

            let st5_resumed =
                poll_feature_status(&client, &wf5_id, Duration::from_secs(15), |s| {
                    s.resolved_blocker_ids.contains(&canonical_blocker_id)
                        && s.parked_branch_issues.is_empty()
                        && s.dispatched_child_issues.contains(&6052)
                })
                .await;
            assert!(st5_resumed.active_blockers.is_empty());
            // Observe newly parent-launched child #6052 under `human_merge` with its propagated
            // VerificationContract: passes ALL Brakes and parks at `awaiting_human_review` (0 auto-merges)!
            let _snap_cell5_b = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-human-merge",
                "demo-human-merge",
                6052,
                &cell5_contract_b,
                AutonomyMode::HumanMerge,
                false,
            )
            .await;
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_human_only_blocker(&canonical_blocker_id)
                    .ok()
                    .flatten()
                    .is_some_and(|b| b.status == ConsoleHumanOnlyBlockerStatus::Resolved)
            })
            .await;

            // =========================================================================
            // CELL 6: autonomous × autonomous_squash + live emergency demote-autonomy
            // =========================================================================
            // Pre-arm failing Check Brake on #6063 BEFORE creating Cell 6 so the parent's
            // `PromoteReadyTickets` directly launches #6061 (green -> auto-merge) and #6063
            // (failing Check Brake -> 0 auto-merges)!
            act_state
                .lock()
                .unwrap()
                .delivery_fail_check_workitems
                .insert(workitem_issue_workflow_id(
                    "mikeacjones",
                    "demo-auto-squash",
                    6063,
                ));

            let (st, feat6) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                "/api/v1/features",
                Some(json!({
                    "project_id": "demo-auto-squash",
                    "request": "Cell 6 autonomous x autonomous_squash feature",
                    "involvement": "autonomous",
                    "parent_issue_number": 606
                })),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED, "cell 6 create: {feat6}");
            let wf6_id = feat6["workitem_id"].as_str().unwrap().to_string();

            let st6_active = poll_feature_status(&client, &wf6_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::FrontierActive
            })
            .await;
            assert_eq!(st6_active.involvement, FeatureInvolvement::Autonomous);
            assert!(matches!(
                st6_active.plan_authorization,
                PlanAuthorization::PolicyAuthorized { .. }
            ));
            assert_eq!(st6_active.dispatched_child_issues, vec![6061, 6063]);
            assert_eq!(st6_active.blocked_child_issues, vec![6062]);
            let (cell6_contract_a, cell6_contract_b, cell6_contract_c) = {
                let st = act_state.lock().unwrap();
                (
                    st.propagated_child_contracts
                        .get(&("demo-auto-squash".into(), 6061))
                        .cloned()
                        .expect("propagated VerificationContract for promoted child #6061"),
                    st.propagated_child_contracts
                        .get(&("demo-auto-squash".into(), 6062))
                        .cloned()
                        .expect("propagated VerificationContract for child #6062"),
                    st.propagated_child_contracts
                        .get(&("demo-auto-squash".into(), 6063))
                        .cloned()
                        .expect("propagated VerificationContract for promoted child #6063"),
                )
            };
            assert_eq!(cell6_contract_a, sample_contract("cargo test child_a"));
            assert_eq!(cell6_contract_b, sample_contract("cargo test child_b"));
            assert_eq!(cell6_contract_c, sample_contract("cargo test child_c"));
            assert_merge_eligibility_matrix(st6_active.project_autonomy_mode, true);

            // First observe parent-launched #6063 hitting failing Check Brake -> 0 auto-merges!
            let _snap_cell6_c_fail = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-auto-squash",
                "demo-auto-squash",
                6063,
                &cell6_contract_c,
                AutonomyMode::AutonomousSquash,
                true,
            )
            .await;

            // Observe parent-launched #6061 passing ALL Brakes -> real `ExecuteAutonomousMerge`
            // -> `phase_label == "merged"`, and ONLY THEN notify parent of #6061's merge!
            let snap_cell6_a = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-auto-squash",
                "demo-auto-squash",
                6061,
                &cell6_contract_a,
                AutonomyMode::AutonomousSquash,
                false,
            )
            .await;
            assert_eq!(snap_cell6_a.phase_label, "merged");
            let pr_cell6_a = snap_cell6_a
                .pr_number
                .expect("merged child #6061 must have a real PR number");
            let merged_sha_cell6_a = snap_cell6_a
                .merged_commit_sha
                .clone()
                .expect("merged child #6061 must have a real merged_commit_sha from ExecuteAutonomousMerge");

            // Pre-arm a failing Performance Guard Brake (regression above threshold) + Rework sync
            // gate on #6062 BEFORE signaling #6061 merged: unit/build checks, Stage 1/2 Adversarial,
            // and AutomatedReview are all green EXCEPT the Performance Guard Brake fails -> assert
            // `ExecuteAutonomousMerge` is strictly BLOCKED (`0` merge calls)! Then disarm the
            // regression so `Rework` re-checks with passing `perf_guard_results` & `perf_evidence`
            // -> assert `ExecuteAutonomousMerge` executes cleanly (`1` merge call)!
            let wf_6062_id = workitem_issue_workflow_id("mikeacjones", "demo-auto-squash", 6062);
            let perf_rework_armed = Arc::new(AtomicBool::new(true));
            let perf_rework_entered = Arc::new(Notify::new());
            let perf_rework_release = Arc::new(Notify::new());
            {
                let mut st = act_state.lock().unwrap();
                st.delivery_fail_perf_guard_workitems
                    .insert(wf_6062_id.clone());
                st.delivery_rework_gates.insert(
                    wf_6062_id.clone(),
                    (
                        Arc::clone(&perf_rework_armed),
                        Arc::clone(&perf_rework_entered),
                        Arc::clone(&perf_rework_release),
                    ),
                );
            }

            // Verify native DAG ordering: real autonomous merge of #6061 causes parent's
            // `reconcile_feature_frontier` to directly launch #6062 via production kickoff!
            let wf6_handle = client.get_workflow_handle::<WorkItemWorkflow>(&wf6_id);
            wf6_handle
                .signal(
                    WorkItemWorkflow::notify_child_merged,
                    NotifyChildMergedSignal {
                        child_issue_number: 6061,
                        pr_number: pr_cell6_a,
                        merged_commit_sha: Some(merged_sha_cell6_a),
                        target_branch: Some("main".into()),
                    },
                    WorkflowSignalOptions::default(),
                )
                .await
                .expect("notify child 6061 merged for cell 6");
            poll_feature_status(&client, &wf6_id, Duration::from_secs(15), |s| {
                s.merged_child_issues.contains(&6061) && s.dispatched_child_issues.contains(&6062)
            })
            .await;

            // Wait until #6062 completes Check #1 (unit green, perf guard BlockingRegression) and
            // pauses inside automated `Rework` -> assert `ExecuteAutonomousMerge` is strictly BLOCKED!
            tokio::time::timeout(Duration::from_secs(20), perf_rework_entered.notified())
                .await
                .expect("child #6062 must hit failing Performance Guard Brake and enter Rework");
            let wf_6062_handle = client.get_workflow_handle::<WorkItemWorkflow>(&wf_6062_id);
            let snap_6062_perf_blocked = wf_6062_handle
                .query(
                    WorkItemWorkflow::snapshot,
                    (),
                    WorkflowQueryOptions::default(),
                )
                .await
                .expect("query #6062 snapshot while blocked by Performance Guard Brake");
            assert_eq!(snap_6062_perf_blocked.completed_check_runs, 1);
            assert_eq!(
                snap_6062_perf_blocked.last_check_conclusion,
                Some(CheckRunConclusion::Failure),
                "failing Performance Guard Brake MUST fail check conclusion on #6062"
            );
            assert!(
                snap_6062_perf_blocked.merged_commit_sha.is_none(),
                "failing Performance Guard Brake MUST prevent merge on #6062"
            );
            assert_eq!(
                snap_6062_perf_blocked.phase_label, "running_rework",
                "failing Performance Guard Brake MUST route #6062 to Rework instead of merging"
            );
            {
                let mut st = act_state.lock().unwrap();
                let merge_calls_blocked = st
                    .delivery_automerge_calls
                    .get(&wf_6062_id)
                    .map(Vec::len)
                    .unwrap_or(0);
                assert_eq!(
                    merge_calls_blocked, 0,
                    "failing Performance Guard Brake MUST strictly block ExecuteAutonomousMerge (0 merge calls)"
                );
                let check_outs = st
                    .delivery_check_outputs
                    .get(&wf_6062_id)
                    .expect("recorded ExecuteCheckRunOutput for #6062");
                assert_eq!(check_outs.len(), 1);
                let first_out = &check_outs[0];
                assert!(!first_out.passed);
                assert_eq!(
                    first_out.failing_step.as_deref(),
                    Some("perf-guard:p3h_latency_ms")
                );
                let failed_step = first_out
                    .step_results
                    .iter()
                    .find(|s| !s.passed)
                    .expect("failing Performance Guard Brake MUST record a failed CheckStepResult");
                assert_eq!(
                    Some(failed_step.name.as_str()),
                    first_out.failing_step.as_deref(),
                    "failing_step MUST match the recorded failed CheckStepResult.name"
                );
                assert!(
                    first_out
                        .step_results
                        .iter()
                        .any(|s| s.name == "unit" && s.passed),
                    "unit/build step MUST be green while Performance Guard Brake fails"
                );
                assert!(
                    first_out
                        .perf_guard_results
                        .iter()
                        .any(|r| r.verdict == PerfGuardVerdict::BlockingRegression),
                    "ExecuteCheckRunOutput MUST record BlockingRegression perf_guard_results"
                );
                // Now fix the regression so Rework -> Check #2 passes the Performance Guard Brake!
                st.delivery_fail_perf_guard_workitems.remove(&wf_6062_id);
                st.delivery_rework_gates.remove(&wf_6062_id);
            }
            perf_rework_release.notify_one();

            // Observe parent-launched #6062 finish Rework -> Check #2 (passing perf_guard_results
            // & perf_evidence) -> Stage 1/2 Adversarial -> AutomatedReview -> ExecuteAutonomousMerge!
            let snap_cell6_b = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-auto-squash",
                "demo-auto-squash",
                6062,
                &cell6_contract_b,
                AutonomyMode::AutonomousSquash,
                false,
            )
            .await;
            assert_eq!(snap_cell6_b.phase_label, "merged");
            {
                let st = act_state.lock().unwrap();
                assert_eq!(
                    st.delivery_check_runs.get(&wf_6062_id).copied(),
                    Some(2),
                    "#6062 MUST run Check #1 (perf guard failed) and Check #2 (perf guard passed)"
                );
                let check_outs = st.delivery_check_outputs.get(&wf_6062_id).unwrap();
                assert_eq!(check_outs.len(), 2);
                assert!(check_outs[1].passed);
                assert!(
                    !check_outs[1].perf_guard_results.is_empty()
                        && check_outs[1]
                            .perf_guard_results
                            .iter()
                            .all(|r| r.verdict == PerfGuardVerdict::Pass),
                    "Check #2 MUST emit non-empty passing perf_guard_results before merge"
                );
            }
            let pr_cell6_b = snap_cell6_b
                .pr_number
                .expect("merged child #6062 must have a real PR number");
            let merged_sha_cell6_b = snap_cell6_b
                .merged_commit_sha
                .clone()
                .expect("merged child #6062 must have a real merged_commit_sha");

            // P2 #3 regression: trigger repeated frontier reconciliation passes on active Cell 6
            // (while #6063 is still dispatched/unmerged) and verify already-dispatched children
            // are strictly filtered via parent `already_dispatched_issue_numbers` and NEVER kicked
            // off a second time (total kickoffs per child strictly == 1)!
            for _ in 0..2 {
                wf6_handle
                    .signal(
                        WorkItemWorkflow::notify_child_merged,
                        NotifyChildMergedSignal {
                            child_issue_number: 6062,
                            pr_number: pr_cell6_b,
                            merged_commit_sha: Some(merged_sha_cell6_b.clone()),
                            target_branch: Some("main".into()),
                        },
                        WorkflowSignalOptions::default(),
                    )
                    .await
                    .expect("trigger repeated frontier reconciliation pass on cell 6");
            }
            poll_feature_status(&client, &wf6_id, Duration::from_secs(15), |s| {
                s.merged_child_issues.contains(&6062)
            })
            .await;
            let reconcile_deadline = Instant::now() + Duration::from_secs(10);
            while Instant::now() < reconcile_deadline {
                let cell6_reconciles = act_state
                    .lock()
                    .unwrap()
                    .reconcile_calls
                    .iter()
                    .filter(|c| c.parent_issue_number == 606)
                    .count();
                if cell6_reconciles >= 3 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
            {
                let st = act_state.lock().unwrap();
                let cell6_reconciles: Vec<&ReconcileFeatureFrontierInput> = st
                    .reconcile_calls
                    .iter()
                    .filter(|c| c.parent_issue_number == 606)
                    .collect();
                assert!(
                    cell6_reconciles.len() >= 3,
                    "Cell 6 MUST execute repeated frontier reconciliation passes (got {})",
                    cell6_reconciles.len()
                );
                let last_reconcile = cell6_reconciles.last().unwrap();
                for child_num in [6061_u64, 6062, 6063] {
                    assert!(
                        last_reconcile
                            .already_dispatched_issue_numbers
                            .contains(&child_num),
                        "parent MUST supply already_dispatched_issue_numbers containing #{child_num}"
                    );
                    let child_wf_id =
                        workitem_issue_workflow_id("mikeacjones", "demo-auto-squash", child_num);
                    let kickoff_count = st
                        .captured_kickoffs
                        .iter()
                        .filter(|(wf_in, _)| wf_in.workitem_id == child_wf_id)
                        .count();
                    assert_eq!(
                        kickoff_count, 1,
                        "repeated frontier reconciliation MUST NEVER re-dispatch child #{child_num} (got {kickoff_count} kickoffs)"
                    );
                }
            }

            // Live emergency demotion immediately revokes merge authority back to human_merge!
            let (st_demote, body_demote) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                "/api/v1/projects/demo-auto-squash/demote-autonomy",
                Some(json!({ "reason": "P3H emergency demotion drill" })),
            )
            .await;
            assert_eq!(st_demote, StatusCode::OK, "demote-autonomy: {body_demote}");
            assert_eq!(body_demote["autonomy_mode"], "human_merge");
            assert!(
                !ruleset_calls.lock().unwrap().is_empty(),
                "demote-autonomy must reconcile GitHub Rulesets"
            );
            let reloaded_cfg = projects_provider.load_projects().unwrap();
            let demoted_proj = reloaded_cfg
                .projects
                .iter()
                .find(|p| p.project_id == "demo-auto-squash")
                .unwrap();
            assert_eq!(demoted_proj.autonomy_mode, AutonomyMode::HumanMerge);
            assert_merge_eligibility_matrix(demoted_proj.autonomy_mode, false);

            // Launch a post-demotion `autonomous` feature on `demo-auto-squash` via live Console
            // HTTP -> parent `WorkItemWorkflow` reads reloaded `human_merge` from `projects.toml`,
            // its `PromoteReadyTickets` activity directly launches real child `WorkItemWorkflow`s
            // #6081 and #6083 with `AutonomyMode::HumanMerge`, and BOTH pass ALL Brakes while
            // parking at `awaiting_human_review` with STRICTLY ZERO `ExecuteAutonomousMerge` calls!
            let (st_post_demote, feat6_post) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                "/api/v1/features",
                Some(json!({
                    "project_id": "demo-auto-squash",
                    "request": "Cell 6 post-demotion autonomous feature verifying zero merge authority",
                    "involvement": "autonomous",
                    "parent_issue_number": 608
                })),
            )
            .await;
            assert_eq!(
                st_post_demote,
                StatusCode::CREATED,
                "cell 6 post-demotion create: {feat6_post}"
            );
            let wf6_post_id = feat6_post["workitem_id"].as_str().unwrap().to_string();
            let st6_post_active =
                poll_feature_status(&client, &wf6_post_id, Duration::from_secs(20), |s| {
                    s.stage == FeaturePlanningStage::FrontierActive
                })
                .await;
            assert_eq!(st6_post_active.involvement, FeatureInvolvement::Autonomous);
            assert_eq!(
                st6_post_active.project_autonomy_mode,
                AutonomyMode::HumanMerge
            );
            assert_eq!(st6_post_active.dispatched_child_issues, vec![6081, 6083]);
            let (post_contract_a, post_contract_c) = {
                let st = act_state.lock().unwrap();
                (
                    st.propagated_child_contracts
                        .get(&("demo-auto-squash".into(), 6081))
                        .cloned()
                        .expect("propagated VerificationContract for post-demotion child #6081"),
                    st.propagated_child_contracts
                        .get(&("demo-auto-squash".into(), 6083))
                        .cloned()
                        .expect("propagated VerificationContract for post-demotion child #6083"),
                )
            };
            let _snap_cell6_post_a = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-auto-squash",
                "demo-auto-squash",
                6081,
                &post_contract_a,
                AutonomyMode::HumanMerge,
                false,
            )
            .await;
            let _snap_cell6_post_c = observe_parent_started_child_delivery_workflow(
                &client,
                &act_state,
                "demo-auto-squash",
                "demo-auto-squash",
                6083,
                &post_contract_c,
                AutonomyMode::HumanMerge,
                false,
            )
            .await;

            // =========================================================================
            // max_involvement CLAMPING: autonomous clamped to host-owned checkpoint ceiling
            // =========================================================================
            let (st_clamped, feat_clamped) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                "/api/v1/features",
                Some(json!({
                    "project_id": "demo-clamped",
                    "request": "Attempt autonomous against max_involvement=checkpoint project",
                    "involvement": "autonomous",
                    "parent_issue_number": 607
                })),
            )
            .await;
            assert_eq!(st_clamped, StatusCode::CREATED, "{feat_clamped}");
            assert_eq!(
                feat_clamped["involvement"], "checkpoint",
                "host-owned max_involvement=checkpoint must clamp autonomous request"
            );
            let wf_clamped_id = feat_clamped["workitem_id"].as_str().unwrap().to_string();
            let st_clamped_wf =
                poll_feature_status(&client, &wf_clamped_id, Duration::from_secs(20), |s| {
                    s.stage == FeaturePlanningStage::AwaitingPlanApproval
                })
                .await;
            assert_eq!(st_clamped_wf.involvement, FeatureInvolvement::Checkpoint);
            assert_eq!(
                st_clamped_wf.plan_authorization,
                PlanAuthorization::AwaitingOperator,
                "clamped feature MUST pause for operator checkpoint approval and never self-authorize"
            );

            orch_shutdown();
            runner_shutdown();
            let _ = w_orch.await;
            let _ = w_runner.await;
            Ok::<(), String>(())
        })
        .await;

    let _ = env.shutdown().await;
    test_result.unwrap();
}

// ---------------------------------------------------------------------------
// Test 2: Crash-Safe / Retry-Safe Checkpoint Revision Under Transient 503
// ---------------------------------------------------------------------------

struct FlakyRequestChangesOrchestrator {
    fail_next: AtomicBool,
    calls: Arc<Mutex<Vec<(String, RequestFeaturePlanChangesSignal)>>>,
    approve_calls: Arc<Mutex<Vec<(String, ApproveFeaturePlanSignal)>>>,
}

impl UiOrchestratorClient for FlakyRequestChangesOrchestrator {
    fn start_inception_workflow<'a>(
        &'a self,
        _input: WorkItemWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async { Ok("wf".into()) })
    }

    fn pick_inception_slug<'a>(
        &'a self,
        _workflow_id: String,
        _choice: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn signal_approve_feature_plan<'a>(
        &'a self,
        workflow_id: String,
        signal: ApproveFeaturePlanSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.approve_calls
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Ok(())
        })
    }

    fn signal_request_feature_plan_changes<'a>(
        &'a self,
        workflow_id: String,
        signal: RequestFeaturePlanChangesSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if self.fail_next.swap(false, Ordering::AcqRel) {
                return Err("synthetic transient Temporal gRPC unavailable".into());
            }
            self.calls.lock().unwrap().push((workflow_id, signal));
            Ok(())
        })
    }
}

#[tokio::test]
async fn p3h_checkpoint_request_changes_retry_safe_on_transient_temporal_503() {
    let cidrs = vec!["127.0.0.0/8".to_string(), "192.168.1.0/24".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"version = 1
[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
        )
        .unwrap(),
    ));
    let secrets = Arc::new(InMemorySecretStore::new());
    let token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Retry Test iPhone",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                None,
                1_797_700_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };

    let signal_calls = Arc::new(Mutex::new(Vec::new()));
    let approve_calls = Arc::new(Mutex::new(Vec::new()));
    let flaky_orch = Arc::new(FlakyRequestChangesOrchestrator {
        fail_next: AtomicBool::new(true),
        calls: Arc::clone(&signal_calls),
        approve_calls: Arc::clone(&approve_calls),
    });

    let console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_orchestrator(flaky_orch),
    );
    let router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: allowlist,
        }),
        Some(console),
    );

    let (st_create, created) = api_json_request(
        &router,
        &token,
        Method::POST,
        "/api/v1/features",
        Some(json!({
            "project_id": "temporal-sdk-zig",
            "request": "Verify crash-safe checkpoint revision",
            "involvement": "checkpoint",
            "parent_issue_number": 701
        })),
    )
    .await;
    assert_eq!(st_create, StatusCode::CREATED);
    let feature_id = created["feature_id"].as_str().unwrap().to_string();
    let plan_sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    {
        let guard = ledger.lock().unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feature_id.clone(),
                    planning_revision: 1,
                    plan_sha256: plan_sha.into(),
                    spec_summary_md: "## Spec v1".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                1_797_700_000_100,
            )
            .unwrap();
    }

    // 1. Ambiguous Temporal 503 -> checkpoint transitions to intent-locked `uncertain_revision`
    //    (NEVER back to `pending`): competing `approve` AND modified-feedback `request-changes`
    //    MUST fail closed with 409 `checkpoint_decision_uncertain` without signaling Temporal!
    let (st_503, body_503) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": plan_sha,
            "feedback": "Split slice 2 into smaller verification checks"
        })),
    )
    .await;
    assert_eq!(st_503, StatusCode::SERVICE_UNAVAILABLE, "{body_503}");
    assert_eq!(body_503["code"], "orchestrator_dispatch_failed");
    {
        let guard = ledger.lock().unwrap();
        let cp_state = guard
            .get_feature_checkpoint_state(&feature_id)
            .unwrap()
            .expect("checkpoint row must remain persisted");
        assert_eq!(
            cp_state.status, "uncertain_revision",
            "503 dispatch failure on request-changes MUST transition to intent-locked uncertain_revision"
        );
    }

    // 1a. Competing `approve` while `uncertain_revision` MUST return 409 and NEVER signal Temporal!
    let (st_opp_app, body_opp_app) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": plan_sha,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(st_opp_app, StatusCode::CONFLICT, "{body_opp_app}");
    assert_eq!(body_opp_app["code"], "checkpoint_decision_uncertain");
    assert_eq!(
        approve_calls.lock().unwrap().len(),
        0,
        "competing approve against uncertain_revision MUST NEVER signal Temporal"
    );

    // 1b. Different feedback while `uncertain_revision` MUST also return 409 without signaling Temporal!
    let (st_diff_fb, body_diff_fb) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": plan_sha,
            "feedback": "Different feedback while prior request-changes is uncertain"
        })),
    )
    .await;
    assert_eq!(st_diff_fb, StatusCode::CONFLICT, "{body_diff_fb}");
    assert_eq!(body_diff_fb["code"], "checkpoint_decision_uncertain");
    assert_eq!(signal_calls.lock().unwrap().len(), 0);

    // 2. Operator retries the EXACT same `request-changes` intent -> 200 OK `revision_requested`,
    //    Temporal signaled exactly once!
    let (st_ok, body_ok) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": plan_sha,
            "feedback": "Split slice 2 into smaller verification checks"
        })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "{body_ok}");
    assert_eq!(body_ok["status"], "revision_requested");
    assert_eq!(body_ok["planning_revision"], 1);
    assert_eq!(signal_calls.lock().unwrap().len(), 1);
    assert!(
        ledger
            .lock()
            .unwrap()
            .get_pending_feature_checkpoint(&feature_id)
            .unwrap()
            .is_none(),
        "successful request-changes must immediately invalidate pending rev 1 checkpoint"
    );
    // Ensure planning_revision was NOT prematurely incremented in RunsLedger (workflow owns rev N+1).
    let feat_row = ledger
        .lock()
        .unwrap()
        .get_feature_request(&feature_id)
        .unwrap()
        .unwrap();
    assert_eq!(feat_row.planning_revision, 1);
    assert_eq!(
        feat_row.plan_authorization_state,
        ConsolePlanAuthorizationState::AwaitingOperator
    );

    // 3. Stale rev 1 approve & duplicate rev 1 request-changes both return 409 Conflict!
    let (st_stale, _) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": plan_sha,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(st_stale, StatusCode::CONFLICT);

    let (st_dup, body_dup) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": plan_sha,
            "feedback": "Should conflict"
        })),
    )
    .await;
    assert_eq!(st_dup, StatusCode::CONFLICT, "{body_dup}");
    assert_eq!(body_dup["code"], "checkpoint_missing");
}

// ---------------------------------------------------------------------------
// Test 3: Live `:7334` TLS + SPKI Pin Pairing, Equal Remote Authority,
//         Immediate SSE Revocation, and Primary/Secondary Failover Safety
// ---------------------------------------------------------------------------

#[tokio::test]
async fn p3h_live_tls_7334_spki_pairing_equal_remote_authority_sse_revocation_and_failover() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let projects_toml_path = state_dir.join("projects.toml");
    fs::write(
        &projects_toml_path,
        r#"version = 1

[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
    )
    .unwrap();

    let tls_identity = ensure_console_tls_identity(
        &state_dir.join("tls"),
        &["127.0.0.1".into(), "::1".into()],
        &["localhost".into()],
    )
    .unwrap();
    let expected_pin = tls_identity.spki_pin_sha256.clone();
    let tls_acceptor_primary: Arc<dyn ConsoleTlsAcceptor> =
        Arc::new(RustlsConsoleTlsAcceptor::from_identity(tls_identity.clone()).unwrap());
    let tls_acceptor_secondary: Arc<dyn ConsoleTlsAcceptor> =
        Arc::new(RustlsConsoleTlsAcceptor::from_identity(tls_identity).unwrap());

    let db_path = state_dir.join("runs-ledger.db");
    let control_sock = state_dir.join("run").join("ingress-control.sock");
    let local_uds_sock = state_dir.join("run").join("console-local.sock");
    let local_uds_lock = state_dir.join("run").join("console-local.lock");

    let cidrs = vec!["127.0.0.0/8".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open(&db_path).unwrap()));
    let projects = Arc::new(FileProjectsProvider::new(projects_toml_path));
    let secrets = Arc::new(InMemorySecretStore::new());
    let processor = Arc::new(WebhookProcessor::new(
        Arc::clone(&ledger),
        projects.clone(),
        Arc::new(NoopTrigger),
    ));

    let shared_console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: projects.clone(),
            secret_store: secrets.clone(),
            ui_allowed_cidrs: allowlist.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_state_dir(state_dir.clone())
        .with_tls_spki_pin(expected_pin.clone()),
    );

    // 1. Spin up Primary HTTPS `:7334` (LAN) + `ingress-control.sock`.
    let (primary_shutdown_tx, primary_shutdown_rx) = oneshot::channel();
    let primary_bound = run_ingress_servers_with_tls(
        IngressRuntimeConfig {
            webhook_bind: "127.0.0.1:0".to_string(),
            ui_bind: "127.0.0.1:0".to_string(),
            trusted_webhook_proxies: vec!["127.0.0.1/32".to_string()],
            ui_allowed_cidrs: cidrs.clone(),
            webhook_secrets: Vec::new(),
            processor: Arc::clone(&processor),
            startup_replayer: None,
            startup_replay_lookback_minutes: 0,
        },
        Some(Arc::clone(&shared_console)),
        Some(control_sock.clone()),
        tls_acceptor_primary,
        primary_shutdown_rx,
    )
    .await
    .unwrap();

    // 2. Spin up Secondary HTTPS endpoint (simulating Tailscale fallback) sharing the same host state!
    let (secondary_shutdown_tx, secondary_shutdown_rx) = oneshot::channel();
    let secondary_bound = run_ingress_servers_with_tls(
        IngressRuntimeConfig {
            webhook_bind: "127.0.0.1:0".to_string(),
            ui_bind: "127.0.0.1:0".to_string(),
            trusted_webhook_proxies: vec!["127.0.0.1/32".to_string()],
            ui_allowed_cidrs: cidrs,
            webhook_secrets: Vec::new(),
            processor,
            startup_replayer: None,
            startup_replay_lookback_minutes: 0,
        },
        Some(Arc::clone(&shared_console)),
        None,
        tls_acceptor_secondary,
        secondary_shutdown_rx,
    )
    .await
    .unwrap();

    // 3. Spin up Local Mac UDS helper (`console-local.sock`) connected to `ingress-control.sock`.
    let local_capability =
        Zeroizing::new("cap_p3h_0123456789abcdef0123456789abcdef0123456789abcdef".to_string());
    let helper_console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist,
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_state_dir(state_dir.clone())
        .with_tls_spki_pin(expected_pin.clone())
        .with_ingress_control_socket(control_sock.clone())
        .with_lan_host_override("192.168.1.201", primary_bound.ui_addr.port()),
    );
    let (uds_shutdown_tx, uds_shutdown_rx) = oneshot::channel();
    let helper_bound = spawn_console_helper_uds_server(
        local_uds_sock.clone(),
        local_uds_lock,
        helper_console,
        local_capability.clone(),
        uds_shutdown_rx,
    )
    .unwrap();

    let mut uds_headers = BTreeMap::new();
    uds_headers.insert(
        LOCAL_CAPABILITY_HEADER.to_string(),
        local_capability.to_string(),
    );

    // Step A: Issue single-use 120s pairing QR challenge via Local UDS (`POST /local/v1/devices/pair-challenge`).
    let (st_ch, ch_bytes) = send_http1_over_uds(
        &local_uds_sock,
        "POST",
        "/local/v1/devices/pair-challenge",
        &uds_headers,
        Some(
            serde_json::to_vec(&json!({
                "display_name": "Mike's iPhone 17",
                "platform_hint": "ios"
            }))
            .unwrap()
            .as_slice(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(st_ch, 201, "pair-challenge failed: {}", String::from_utf8_lossy(&ch_bytes));
    let challenge: PairChallengeResponse = serde_json::from_slice(&ch_bytes).unwrap();
    assert_eq!(challenge.spki_pin_sha256, expected_pin);
    assert!(challenge.pair_uri.contains(&format!("pin={expected_pin}")));
    assert!(challenge.pair_uri.contains(&format!("challenge={}", challenge.challenge)));

    // Step B: Verify live TLS server cert SPKI SHA-256 matches pairing challenge pin AND exchange challenge over TLS!
    let captured_leaf = Arc::new(Mutex::new(None));
    let tls_connector = build_tls_connector_capturing_leaf(Arc::clone(&captured_leaf));

    let (st_ex, ex_val) = https_json_request(
        primary_bound.ui_addr,
        &tls_connector,
        "POST",
        "/api/v1/devices/pair/exchange",
        None,
        Some(json!({
            "challenge": challenge.challenge,
            "display_name": "Mike's iPhone 17",
            "platform": "ios"
        })),
    )
    .await;
    assert_eq!(st_ex, 201, "pair exchange failed: {ex_val}");
    let leaf_der = captured_leaf
        .lock()
        .unwrap()
        .clone()
        .expect("TLS handshake must present leaf X.509 cert");
    let live_spki_pin = compute_der_cert_spki_sha256_hex(&leaf_der).unwrap();
    assert_eq!(
        live_spki_pin, challenge.spki_pin_sha256,
        "live TLS server certificate SPKI pin MUST match pairing QR pin"
    );

    let paired_ios: PairExchangeResponse = serde_json::from_value(ex_val).unwrap();
    assert_eq!(paired_ios.authority_tier, CallerAuthority::RemotePairedDevice);
    assert_eq!(paired_ios.spki_pin_sha256, expected_pin);
    let ios_device_id = paired_ios.device_id.clone();
    let ios_token = paired_ios.token.clone();

    // Replaying the same single-use challenge MUST fail closed (`401 Unauthorized`)!
    let (st_replay, _) = https_json_request(
        primary_bound.ui_addr,
        &tls_connector,
        "POST",
        "/api/v1/devices/pair/exchange",
        None,
        Some(json!({
            "challenge": challenge.challenge,
            "display_name": "Replay Attacker",
            "platform": "ios"
        })),
    )
    .await;
    assert_eq!(st_replay, 401, "replaying single-use pairing challenge must fail closed");

    // Step C: Equal Remote Authority over live HTTPS TLS!
    // Remote iOS succeeds on: POST /features, checkpoint/request-changes, checkpoint/approve,
    // POST /projects/{id}/pause, and remote-allowed sessions (project_assist, pipeline_authoring).
    let (st_f, feat_val) = https_json_request(
        primary_bound.ui_addr,
        &tls_connector,
        "POST",
        "/api/v1/features",
        Some(&ios_token),
        Some(json!({
            "project_id": "temporal-sdk-zig",
            "request": "Remote iOS feature over TLS",
            "involvement": "checkpoint",
            "parent_issue_number": 801
        })),
    )
    .await;
    assert_eq!(st_f, 201, "remote iOS create feature failed: {feat_val}");
    let feat_id = feat_val["feature_id"].as_str().unwrap().to_string();

    let sha_v1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    {
        let guard = ledger.lock().unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feat_id.clone(),
                    planning_revision: 1,
                    plan_sha256: sha_v1.into(),
                    spec_summary_md: "## Spec v1".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                1_797_700_010_000,
            )
            .unwrap();
    }

    // Remote iOS succeeds on checkpoint/request-changes over Primary HTTPS!
    let (st_rc, rc_val) = https_json_request(
        primary_bound.ui_addr,
        &tls_connector,
        "POST",
        &format!("/api/v1/features/{feat_id}/checkpoint/request-changes"),
        Some(&ios_token),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_v1,
            "feedback": "Add streaming backpressure checks"
        })),
    )
    .await;
    assert_eq!(st_rc, 200, "remote iOS request-changes failed: {rc_val}");
    assert_eq!(rc_val["status"], "revision_requested");

    // Failover retry of the SAME request-changes on Secondary HTTPS (Tailscale) MUST NOT double-apply (409)!
    let (st_rc_failover, _) = https_json_request(
        secondary_bound.ui_addr,
        &tls_connector,
        "POST",
        &format!("/api/v1/features/{feat_id}/checkpoint/request-changes"),
        Some(&ios_token),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_v1,
            "feedback": "Add streaming backpressure checks"
        })),
    )
    .await;
    assert_eq!(
        st_rc_failover, 409,
        "failover retry of already-applied request-changes MUST return 409 Conflict"
    );

    // Record rev 2 checkpoint -> approve over Primary HTTPS -> retry on Secondary HTTPS returns 409!
    let sha_v2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    {
        let guard = ledger.lock().unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feat_id.clone(),
                    planning_revision: 2,
                    plan_sha256: sha_v2.into(),
                    spec_summary_md: "## Spec v2".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                1_797_700_020_000,
            )
            .unwrap();
    }
    let (st_ap, ap_val) = https_json_request(
        primary_bound.ui_addr,
        &tls_connector,
        "POST",
        &format!("/api/v1/features/{feat_id}/checkpoint/approve"),
        Some(&ios_token),
        Some(json!({
            "expected_planning_revision": 2,
            "expected_plan_sha256": sha_v2,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(st_ap, 200, "remote iOS checkpoint/approve failed: {ap_val}");
    assert_eq!(ap_val["plan_authorization_state"], "operator_approved");

    let (st_ap_failover, _) = https_json_request(
        secondary_bound.ui_addr,
        &tls_connector,
        "POST",
        &format!("/api/v1/features/{feat_id}/checkpoint/approve"),
        Some(&ios_token),
        Some(json!({
            "expected_planning_revision": 2,
            "expected_plan_sha256": sha_v2,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(
        st_ap_failover, 409,
        "failover retry of already-committed checkpoint/approve MUST return 409 Conflict"
    );

    // Secondary HTTPS (Tailscale fallback) serves read snapshots cleanly with matching SPKI pin!
    let (st_sec_meta, sec_meta_val) = https_json_request(
        secondary_bound.ui_addr,
        &tls_connector,
        "GET",
        "/api/v1/meta",
        Some(&ios_token),
        None,
    )
    .await;
    assert_eq!(st_sec_meta, 200);
    let sec_meta: ConsoleMetaResponse = serde_json::from_value(sec_meta_val).unwrap();
    assert_eq!(sec_meta.tls_spki_pin.as_deref(), Some(expected_pin.as_str()));

    let (st_sec_snap, _) = https_json_request(
        secondary_bound.ui_addr,
        &tls_connector,
        "GET",
        "/api/v1/snapshot",
        Some(&ios_token),
        None,
    )
    .await;
    assert_eq!(st_sec_snap, 200);

    // Remote iOS succeeds on POST /projects/{id}/pause and remote-allowed sessions!
    let (st_pause, _) = https_json_request(
        primary_bound.ui_addr,
        &tls_connector,
        "POST",
        "/api/v1/projects/temporal-sdk-zig/pause",
        Some(&ios_token),
        Some(json!({})),
    )
    .await;
    assert_eq!(st_pause, 200);

    let mut sse_session_id = String::new();
    for (idx, profile) in ["project_assist", "pipeline_authoring"].iter().enumerate() {
        let idem_key = format!("idem-p3h-tls-sess-{idx}");
        let (st_s, s_val) = https_json_request_with_headers(
            primary_bound.ui_addr,
            &tls_connector,
            "POST",
            "/api/v1/sessions",
            Some(&ios_token),
            &[("Idempotency-Key", idem_key.as_str())],
            Some(json!({
                "profile": profile,
                "project_id": "temporal-sdk-zig",
                "title": format!("Remote iOS {profile}")
            })),
        )
        .await;
        assert_eq!(st_s, 201, "remote {profile} session failed: {s_val}");
        if sse_session_id.is_empty() {
            sse_session_id = s_val["session"]["session_id"].as_str().unwrap().to_string();
        }
    }

    // Remote iOS MUST return 403 `local_uds_required` on Local-UDS-only ops:
    for (idx, (method, path, payload)) in [
        (
            "POST",
            "/api/v1/sessions",
            json!({ "profile": "host_onboarding", "title": "Remote host bootstrap denied" }),
        ),
        (
            "POST",
            "/api/v1/sessions",
            json!({ "profile": "repo_onboarding", "title": "Remote repo onboard denied" }),
        ),
        (
            "POST",
            &format!("/api/v1/devices/{ios_device_id}/revoke"),
            json!({ "reason": "Remote revoke denied" }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let idem_key = format!("idem-p3h-denied-{idx}");
        let (st_403, val_403) = https_json_request_with_headers(
            primary_bound.ui_addr,
            &tls_connector,
            method,
            path,
            Some(&ios_token),
            &[("Idempotency-Key", idem_key.as_str())],
            Some(payload),
        )
        .await;
        assert_eq!(st_403, 403, "expected 403 for {method} {path}, got {val_403}");
        assert_eq!(val_403["code"], ERROR_CODE_LOCAL_UDS_REQUIRED);
    }

    // Pairing challenge endpoint is NOT exposed on remote `:7334` (returns 404).
    let (st_pair_remote, _) = https_json_request(
        primary_bound.ui_addr,
        &tls_connector,
        "POST",
        "/api/v1/devices/pair-challenge",
        Some(&ios_token),
        Some(json!({ "display_name": "Remote mint attempt" })),
    )
    .await;
    assert_eq!(st_pair_remote, 404);

    // Graduation to `autonomous_squash` MUST return 403 `autonomy_graduation_cli_only`
    // BOTH over remote `:7334` AND over Local UDS!
    let (st_grad_remote, val_grad_remote) = https_json_request(
        primary_bound.ui_addr,
        &tls_connector,
        "POST",
        "/api/v1/projects/temporal-sdk-zig/demote-autonomy",
        Some(&ios_token),
        Some(json!({ "target_mode": "autonomous_squash" })),
    )
    .await;
    assert_eq!(st_grad_remote, 403, "{val_grad_remote}");
    assert_eq!(
        val_grad_remote["code"],
        ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY
    );

    let (st_grad_uds, grad_uds_bytes) = send_http1_over_uds(
        &local_uds_sock,
        "PATCH",
        "/local/v1/projects/temporal-sdk-zig/settings",
        &uds_headers,
        Some(
            serde_json::to_vec(&json!({ "autonomy_mode": "autonomous_squash" }))
                .unwrap()
                .as_slice(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(st_grad_uds, 403);
    let grad_uds_val: Value = serde_json::from_slice(&grad_uds_bytes).unwrap();
    assert_eq!(grad_uds_val["code"], ERROR_CODE_AUTONOMY_GRADUATION_CLI_ONLY);

    // Step D: Immediate SSE Revocation over Live HTTPS TLS!
    // Open active TLS SSE stream to `/api/v1/sessions/{id}/stream?after=0` using paired iOS token.
    let sse_tcp = TcpStream::connect(primary_bound.ui_addr).await.unwrap();
    let sse_tls = tls_connector
        .connect(ServerName::from(primary_bound.ui_addr.ip()), sse_tcp)
        .await
        .unwrap();
    let (sse_read, mut sse_write) = tokio::io::split(sse_tls);
    let sse_req = format!(
        "GET /api/v1/sessions/{sse_session_id}/stream?after=0 HTTP/1.1\r\n\
         Host: {}\r\n\
         Authorization: Bearer {ios_token}\r\n\
         Accept: text/event-stream\r\n\r\n",
        primary_bound.ui_addr
    );
    sse_write.write_all(sse_req.as_bytes()).await.unwrap();
    sse_write.flush().await.unwrap();

    let mut sse_reader = BufReader::new(sse_read);
    let mut status_line = String::new();
    sse_reader.read_line(&mut status_line).await.unwrap();
    assert!(status_line.contains("200"), "TLS SSE status: {status_line}");
    loop {
        let mut hdr = String::new();
        sse_reader.read_line(&mut hdr).await.unwrap();
        if hdr == "\r\n" || hdr.is_empty() {
            break;
        }
    }

    // Confirm initial event + live wakeup-driven delta stream cleanly over TLS.
    let mut seen_created = false;
    for _ in 0..20 {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(2), sse_reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        if line.contains("session.created") {
            seen_created = true;
            break;
        }
    }
    assert!(seen_created, "expected initial session.created over TLS SSE");

    {
        let guard = ledger.lock().unwrap();
        guard
            .append_session_event(
                &sse_session_id,
                None,
                SessionEventKind::AssistantDelta,
                &json!({ "text": "live-tls-sse-frame", "chunk_index": 0 }),
                1_797_700_030_000,
            )
            .unwrap();
    }
    let mut seen_delta = false;
    for _ in 0..20 {
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(2), sse_reader.read_line(&mut line))
            .await
            .unwrap()
            .unwrap();
        if line.contains("live-tls-sse-frame") {
            seen_delta = true;
            break;
        }
    }
    assert!(seen_delta, "expected live assistant.delta over TLS SSE");

    // Revoke iOS device via Local UDS (`POST /local/v1/devices/{id}/revoke`)!
    let revoke_started = Instant::now();
    let (st_rev, rev_bytes) = send_http1_over_uds(
        &local_uds_sock,
        "POST",
        &format!("/local/v1/devices/{ios_device_id}/revoke"),
        &uds_headers,
        Some(
            serde_json::to_vec(&json!({ "reason": "P3H live TLS revocation acceptance" }))
                .unwrap()
                .as_slice(),
        ),
    )
    .await
    .unwrap();
    assert_eq!(st_rev, 200, "local UDS revoke failed: {}", String::from_utf8_lossy(&rev_bytes));
    let rev: RevokeDeviceResponse = serde_json::from_slice(&rev_bytes).unwrap();
    assert!(rev.revoked);
    assert_eq!(
        rev.closed_streams, 1,
        "active TLS SSE stream must be torn down immediately on revocation"
    );

    // Assert the live TLS SSE stream reaches EOF / chunked terminator within 2 seconds!
    let mut eof_reached = false;
    for _ in 0..20 {
        let mut line = String::new();
        match tokio::time::timeout(Duration::from_secs(2), sse_reader.read_line(&mut line)).await {
            Ok(Ok(0)) => {
                eof_reached = true;
                break;
            }
            Ok(Ok(_)) if line.trim() == "0" => {
                eof_reached = true;
                break;
            }
            Ok(Ok(_)) => continue,
            _ => break,
        }
    }
    assert!(
        eof_reached,
        "revoked TLS SSE stream must terminate promptly"
    );
    assert!(
        revoke_started.elapsed() < Duration::from_secs(2),
        "SSE teardown took too long: {:?}",
        revoke_started.elapsed()
    );

    // Immediate subsequent requests with revoked token return 401 Unauthorized (`device_revoked`)
    // on BOTH Primary AND Secondary HTTPS endpoints!
    for addr in [primary_bound.ui_addr, secondary_bound.ui_addr] {
        let (st_after, val_after) = https_json_request(
            addr,
            &tls_connector,
            "GET",
            "/api/v1/meta",
            Some(&ios_token),
            None,
        )
        .await;
        assert_eq!(st_after, 401, "expected 401 after revocation on {addr}: {val_after}");
        assert_eq!(val_after["code"], "device_revoked");
    }

    // Clean shutdown.
    let _ = uds_shutdown_tx.send(());
    let _ = primary_shutdown_tx.send(());
    let _ = secondary_shutdown_tx.send(());
    let _ = helper_bound.server_task.await;
    let _ = primary_bound.server_task.await;
    let _ = secondary_bound.server_task.await;
}

// ---------------------------------------------------------------------------
// Test 4 (P1 #1): Approval 503 Recovery (Claim -> Release -> Clean Retry -> 409 Dup)
// ---------------------------------------------------------------------------

struct FlakyApproveOrchestrator {
    fail_next: AtomicBool,
    approve_calls: Arc<Mutex<Vec<(String, ApproveFeaturePlanSignal)>>>,
    change_calls: Arc<Mutex<Vec<(String, RequestFeaturePlanChangesSignal)>>>,
}

impl UiOrchestratorClient for FlakyApproveOrchestrator {
    fn start_inception_workflow<'a>(
        &'a self,
        _input: WorkItemWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async { Ok("wf".into()) })
    }

    fn pick_inception_slug<'a>(
        &'a self,
        _workflow_id: String,
        _choice: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn signal_approve_feature_plan<'a>(
        &'a self,
        workflow_id: String,
        signal: ApproveFeaturePlanSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if self.fail_next.swap(false, Ordering::AcqRel) {
                return Err("synthetic transient Temporal approve dispatch error".into());
            }
            self.approve_calls
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Ok(())
        })
    }

    fn signal_request_feature_plan_changes<'a>(
        &'a self,
        workflow_id: String,
        signal: RequestFeaturePlanChangesSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.change_calls
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Ok(())
        })
    }
}

#[tokio::test]
async fn p3h_checkpoint_approve_retry_safe_on_transient_temporal_503() {
    let cidrs = vec!["127.0.0.0/8".to_string(), "192.168.1.0/24".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"version = 1
[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
        )
        .unwrap(),
    ));
    let secrets = Arc::new(InMemorySecretStore::new());
    let token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Approve 503 Retry Device",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                None,
                1_797_700_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };

    let approve_calls = Arc::new(Mutex::new(Vec::new()));
    let change_calls = Arc::new(Mutex::new(Vec::new()));
    let flaky_orch = Arc::new(FlakyApproveOrchestrator {
        fail_next: AtomicBool::new(true),
        approve_calls: Arc::clone(&approve_calls),
        change_calls: Arc::clone(&change_calls),
    });
    let console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_orchestrator(flaky_orch),
    );
    let router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: allowlist,
        }),
        Some(console),
    );

    let (st_create, created) = api_json_request(
        &router,
        &token,
        Method::POST,
        "/api/v1/features",
        Some(json!({
            "project_id": "temporal-sdk-zig",
            "request": "Verify approval 503 rollback and retry",
            "involvement": "checkpoint",
            "parent_issue_number": 711
        })),
    )
    .await;
    assert_eq!(st_create, StatusCode::CREATED);
    let feature_id = created["feature_id"].as_str().unwrap().to_string();
    let plan_sha = "1111111111111111111111111111111111111111111111111111111111111111";
    {
        let guard = ledger.lock().unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feature_id.clone(),
                    planning_revision: 1,
                    plan_sha256: plan_sha.into(),
                    spec_summary_md: "## Spec rev 1".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                1_797_700_000_100,
            )
            .unwrap();
    }

    // 1. Ambiguous Temporal 503 -> checkpoint moves to intent-locked `uncertain_approve`
    //    (NEVER back to `pending`) AND plan_authorization_state stays `AwaitingOperator`!
    let (st_503, body_503) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": plan_sha,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(st_503, StatusCode::SERVICE_UNAVAILABLE, "{body_503}");
    assert_eq!(body_503["code"], "orchestrator_dispatch_failed");
    assert_eq!(approve_calls.lock().unwrap().len(), 0);
    {
        let guard = ledger.lock().unwrap();
        let cp_state = guard
            .get_feature_checkpoint_state(&feature_id)
            .unwrap()
            .expect("checkpoint row must remain persisted");
        assert_eq!(
            cp_state.status, "uncertain_approve",
            "503 approval dispatch failure MUST transition checkpoint to intent-locked uncertain_approve"
        );
        let feat = guard.get_feature_request(&feature_id).unwrap().unwrap();
        assert_eq!(
            feat.plan_authorization_state,
            ConsolePlanAuthorizationState::AwaitingOperator,
            "503 approval dispatch failure MUST leave plan_authorization_state = AwaitingOperator"
        );
        assert!(feat.authorized_plan_sha256.is_none());
    }

    // 1a. Competing `request-changes` against `uncertain_approve` MUST be REJECTED with 409
    //     `checkpoint_decision_uncertain` and NEVER signal Temporal!
    let (st_opp_chg, body_opp_chg) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": plan_sha,
            "feedback": "Attempt opposite decision after uncertain approve"
        })),
    )
    .await;
    assert_eq!(st_opp_chg, StatusCode::CONFLICT, "{body_opp_chg}");
    assert_eq!(body_opp_chg["code"], "checkpoint_decision_uncertain");
    assert_eq!(
        change_calls.lock().unwrap().len(),
        0,
        "competing request-changes against uncertain_approve MUST NEVER signal Temporal"
    );

    // 2. Retry the EXACT same `approve` intent -> succeeds 200 OK with OperatorApproved!
    let (st_ok, body_ok) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": plan_sha,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK, "{body_ok}");
    assert_eq!(body_ok["plan_authorization_state"], "operator_approved");
    assert_eq!(body_ok["authorized_plan_sha256"], plan_sha);
    assert_eq!(approve_calls.lock().unwrap().len(), 1);
    {
        let guard = ledger.lock().unwrap();
        let feat = guard.get_feature_request(&feature_id).unwrap().unwrap();
        assert_eq!(
            feat.plan_authorization_state,
            ConsolePlanAuthorizationState::OperatorApproved
        );
    }

    // 3. Subsequent duplicate approve returns 409 Conflict and sends NO extra Temporal signal!
    let (st_dup, body_dup) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": plan_sha,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(st_dup, StatusCode::CONFLICT, "{body_dup}");
    assert_eq!(approve_calls.lock().unwrap().len(), 1);
}

// ---------------------------------------------------------------------------
// Test 5 (P1 #3): Concurrent `approve` + `request-changes` Mutual Exclusion
// ---------------------------------------------------------------------------

struct BarrierCheckpointOrchestrator {
    pause_approve: AtomicBool,
    pause_changes: AtomicBool,
    entered: Arc<Notify>,
    release: Arc<Notify>,
    approve_calls: Arc<Mutex<Vec<(String, ApproveFeaturePlanSignal)>>>,
    change_calls: Arc<Mutex<Vec<(String, RequestFeaturePlanChangesSignal)>>>,
}

impl UiOrchestratorClient for BarrierCheckpointOrchestrator {
    fn start_inception_workflow<'a>(
        &'a self,
        _input: WorkItemWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async { Ok("wf".into()) })
    }

    fn pick_inception_slug<'a>(
        &'a self,
        _workflow_id: String,
        _choice: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn signal_approve_feature_plan<'a>(
        &'a self,
        workflow_id: String,
        signal: ApproveFeaturePlanSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if self.pause_approve.swap(false, Ordering::AcqRel) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            self.approve_calls
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Ok(())
        })
    }

    fn signal_request_feature_plan_changes<'a>(
        &'a self,
        workflow_id: String,
        signal: RequestFeaturePlanChangesSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if self.pause_changes.swap(false, Ordering::AcqRel) {
                self.entered.notify_one();
                self.release.notified().await;
            }
            self.change_calls.lock().unwrap().push((workflow_id, signal));
            Ok(())
        })
    }
}

#[tokio::test]
async fn p3h_concurrent_checkpoint_approve_and_request_changes_mutually_exclusive() {
    let cidrs = vec!["127.0.0.0/8".to_string(), "192.168.1.0/24".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let ledger = Arc::new(Mutex::new(RunsLedger::open_in_memory().unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"version = 1
[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
        )
        .unwrap(),
    ));
    let secrets = Arc::new(InMemorySecretStore::new());
    let token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Concurrency Race Test Device",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                None,
                1_797_700_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let approve_calls = Arc::new(Mutex::new(Vec::new()));
    let change_calls = Arc::new(Mutex::new(Vec::new()));
    let barrier_orch = Arc::new(BarrierCheckpointOrchestrator {
        pause_approve: AtomicBool::new(true),
        pause_changes: AtomicBool::new(false),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        approve_calls: Arc::clone(&approve_calls),
        change_calls: Arc::clone(&change_calls),
    });
    let console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_orchestrator(barrier_orch.clone()),
    );
    let router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: allowlist,
        }),
        Some(console),
    );

    // Sub-case A: `approve` wins claim & pauses mid-Temporal-dispatch while competing
    // `request-changes` and duplicate `approve` fire concurrently.
    let (st_a, feat_a) = api_json_request(
        &router,
        &token,
        Method::POST,
        "/api/v1/features",
        Some(json!({
            "project_id": "temporal-sdk-zig",
            "request": "Concurrent race sub-case A (approve first)",
            "involvement": "checkpoint",
            "parent_issue_number": 721
        })),
    )
    .await;
    assert_eq!(st_a, StatusCode::CREATED);
    let feat_a_id = feat_a["feature_id"].as_str().unwrap().to_string();
    let sha_a = "2222222222222222222222222222222222222222222222222222222222222222";
    {
        let guard = ledger.lock().unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feat_a_id.clone(),
                    planning_revision: 1,
                    plan_sha256: sha_a.into(),
                    spec_summary_md: "## Spec A".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                1_797_700_000_100,
            )
            .unwrap();
    }

    let router_a = router.clone();
    let token_a = token.clone();
    let feat_a_cl = feat_a_id.clone();
    let approve_task = tokio::spawn(async move {
        api_json_request(
            &router_a,
            &token_a,
            Method::POST,
            &format!("/api/v1/features/{feat_a_cl}/checkpoint/approve"),
            Some(json!({
                "expected_planning_revision": 1,
                "expected_plan_sha256": sha_a,
                "approved_child_issue_numbers": [101, 102]
            })),
        )
        .await
    });

    // Wait until `approve` is actively inside Temporal signal dispatch!
    entered.notified().await;

    // Fire competing `request-changes` -> MUST fail immediately with 409 `checkpoint_decision_in_flight`
    // and NEVER dispatch to Temporal!
    let (st_lose_chg, body_lose_chg) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_a_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_a,
            "feedback": "Competing revision while approve is in flight"
        })),
    )
    .await;
    assert_eq!(st_lose_chg, StatusCode::CONFLICT, "{body_lose_chg}");
    assert_eq!(body_lose_chg["code"], "checkpoint_decision_in_flight");
    assert_eq!(change_calls.lock().unwrap().len(), 0);

    // Fire duplicate concurrent `approve` -> also 409 `checkpoint_decision_in_flight`!
    let (st_lose_app, body_lose_app) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_a_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_a,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(st_lose_app, StatusCode::CONFLICT, "{body_lose_app}");
    assert_eq!(body_lose_app["code"], "checkpoint_decision_in_flight");

    // Release the winning `approve` -> finishes 200 OK with OperatorApproved and 1 total signal!
    release.notify_one();
    let (st_win_app, body_win_app) = approve_task.await.unwrap();
    assert_eq!(st_win_app, StatusCode::OK, "{body_win_app}");
    assert_eq!(body_win_app["plan_authorization_state"], "operator_approved");
    assert_eq!(approve_calls.lock().unwrap().len(), 1);
    assert_eq!(change_calls.lock().unwrap().len(), 0);
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .get_feature_request(&feat_a_id)
            .unwrap()
            .unwrap()
            .plan_authorization_state,
        ConsolePlanAuthorizationState::OperatorApproved
    );

    // Sub-case B: `request-changes` wins claim & pauses mid-Temporal-dispatch while competing
    // `approve` fires concurrently -> `approve` gets 409 `checkpoint_decision_in_flight` and NEVER
    // dispatches to Temporal!
    barrier_orch.pause_changes.store(true, Ordering::Release);
    let (st_b, feat_b) = api_json_request(
        &router,
        &token,
        Method::POST,
        "/api/v1/features",
        Some(json!({
            "project_id": "temporal-sdk-zig",
            "request": "Concurrent race sub-case B (request-changes first)",
            "involvement": "checkpoint",
            "parent_issue_number": 722
        })),
    )
    .await;
    assert_eq!(st_b, StatusCode::CREATED);
    let feat_b_id = feat_b["feature_id"].as_str().unwrap().to_string();
    let sha_b = "3333333333333333333333333333333333333333333333333333333333333333";
    {
        let guard = ledger.lock().unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feat_b_id.clone(),
                    planning_revision: 1,
                    plan_sha256: sha_b.into(),
                    spec_summary_md: "## Spec B".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                1_797_700_000_200,
            )
            .unwrap();
    }

    let router_b = router.clone();
    let token_b = token.clone();
    let feat_b_cl = feat_b_id.clone();
    let changes_task = tokio::spawn(async move {
        api_json_request(
            &router_b,
            &token_b,
            Method::POST,
            &format!("/api/v1/features/{feat_b_cl}/checkpoint/request-changes"),
            Some(json!({
                "expected_planning_revision": 1,
                "expected_plan_sha256": sha_b,
                "feedback": "Revise before approval"
            })),
        )
        .await
    });

    entered.notified().await;

    let (st_lose_app_b, body_lose_app_b) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_b_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_b,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(st_lose_app_b, StatusCode::CONFLICT, "{body_lose_app_b}");
    assert_eq!(body_lose_app_b["code"], "checkpoint_decision_in_flight");
    assert_eq!(
        approve_calls.lock().unwrap().len(),
        1,
        "losing concurrent approve must NEVER dispatch a Temporal signal"
    );

    release.notify_one();
    let (st_win_chg, body_win_chg) = changes_task.await.unwrap();
    assert_eq!(st_win_chg, StatusCode::OK, "{body_win_chg}");
    assert_eq!(body_win_chg["status"], "revision_requested");
    assert_eq!(change_calls.lock().unwrap().len(), 1);
    assert_eq!(approve_calls.lock().unwrap().len(), 1);
    assert_eq!(
        ledger
            .lock()
            .unwrap()
            .get_feature_request(&feat_b_id)
            .unwrap()
            .unwrap()
            .plan_authorization_state,
        ConsolePlanAuthorizationState::AwaitingOperator
    );
}

// ---------------------------------------------------------------------------
// Test 6 (P1 #2): Replan Cap Exhaustion + Verified Cap-Override Recovery via HTTP API
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p3h_replan_cap_exhaustion_and_verified_override_recovers_checkpoint_via_http() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let projects_toml_path = state_dir.join("projects.toml");
    // Configure `max_replans = 0` so the very first `request-changes` parks on `ReplanCapExceeded`!
    fs::write(
        &projects_toml_path,
        r#"version = 1

[[projects]]
project_id = "demo-replan-cap"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 4
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-replan-cap"
role = "primary"

[projects.feature_planning]
default_involvement = "checkpoint"
max_involvement = "checkpoint"
max_decision_rounds = 3
max_planning_turns = 30
max_delivery_tickets = 25
max_replans = 0
"#,
    )
    .unwrap();

    let db_path = state_dir.join("runs-ledger.db");
    let ledger = Arc::new(Mutex::new(RunsLedger::open(&db_path).unwrap()));
    let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let projects_provider = Arc::new(FileProjectsProvider::new(projects_toml_path));

    let remote_token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Cap Override Test iPhone",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                None,
                1_797_700_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };

    let act_state = Arc::new(Mutex::new(P3hActivityState::default()));
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("p3h-replan-cap").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal workflow environment");
    let client = env.client().clone();

    let orch_activities = OrchestratorActivitiesImpl::default()
        .with_ledger(Arc::clone(&ledger))
        .with_decompose_executor(Arc::new(P3hDecomposeExecutor {
            state: Arc::clone(&act_state),
            ledger: Arc::clone(&ledger),
            secret_store: Arc::clone(&secret_store),
            state_dir: state_dir.clone(),
            kickoff_trigger: Arc::new(NoopTrigger),
            blocker_sync_gate: None,
        }))
        .with_human_blocker_verifier(Arc::new(P3hBlockerVerifier {
            secret_store: Arc::clone(&secret_store),
        }));
    let runner_activities = RunnerActivitiesImpl::default().with_agent_executor(Arc::new(
        P3hAgentExecutor {
            state: Arc::clone(&act_state),
        },
    ));

    let cidrs = vec!["127.0.0.0/8".to_string(), "192.168.1.0/24".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let orch_client = Arc::new(
        TemporalUiOrchestratorClient::new(client.clone())
            .with_timing(WorkflowTimingConfig::default())
            .with_coordinator(COORDINATOR_WORKFLOW_ID),
    );
    let console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: projects_provider,
            secret_store: Arc::clone(&secret_store),
            ui_allowed_cidrs: allowlist.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_state_dir(state_dir.clone())
        .with_orchestrator(orch_client),
    );
    let router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: allowlist,
        }),
        Some(console),
    );

    let local = LocalSet::new();
    let test_result = local
        .run_until(async {
            let runtime = Runtime::from_current_tokio(Default::default()).expect("temporal runtime");
            let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
                .detect_nondeterministic_futures(true)
                .register_workflow::<CapacityCoordinatorWorkflow>()
                .unwrap()
                .register_workflow::<WorkItemWorkflow>()
                .unwrap()
                .register_workflow::<RunWorkflow>()
                .unwrap()
                .register_activities(orch_activities)
                .build();
            let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
                .register_activities(runner_activities)
                .build();

            let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
            let orch_shutdown = orch_worker.shutdown_handle();
            let runner_shutdown = runner_worker.shutdown_handle();
            let w_orch = tokio::task::spawn_local(async move { orch_worker.run().await });
            let w_runner = tokio::task::spawn_local(async move { runner_worker.run().await });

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
                .expect("start CapacityCoordinatorWorkflow");

            // 1. Create checkpoint feature against `max_replans = 0` project and wait for rev 1 checkpoint.
            let (st_create, created) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                "/api/v1/features",
                Some(json!({
                    "project_id": "demo-replan-cap",
                    "request": "Verify ReplanCapExceeded override restores rev 1 checkpoint",
                    "involvement": "checkpoint",
                    "parent_issue_number": 731
                })),
            )
            .await;
            assert_eq!(st_create, StatusCode::CREATED, "{created}");
            let feature_id = created["feature_id"].as_str().unwrap().to_string();
            let wf_id = created["workitem_id"].as_str().unwrap().to_string();

            let st_cp1 = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && s.planning_revision == 1
                    && s.checkpoint_package.is_some()
            })
            .await;
            let sha_rev1 = st_cp1
                .checkpoint_package
                .as_ref()
                .unwrap()
                .plan_sha256
                .clone();
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_pending_feature_checkpoint(&feature_id)
                    .ok()
                    .flatten()
                    .is_some_and(|cp| cp.planning_revision == 1 && cp.plan_sha256 == sha_rev1)
            })
            .await;

            // 2. Submit `request-changes` at rev 1 -> hits `max_replans = 0` and parks on `ReplanCapExceeded`!
            let (st_chg1, body_chg1) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feature_id}/checkpoint/request-changes"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha_rev1,
                    "feedback": "Tighten DAG boundaries"
                })),
            )
            .await;
            assert_eq!(st_chg1, StatusCode::OK, "{body_chg1}");
            assert_eq!(body_chg1["status"], "revision_requested");

            let st_parked = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::ParkedOnHumanBlocker
                    && s.active_blockers
                        .iter()
                        .any(|b| b.kind == HumanOnlyBlockerKind::ReplanCapExceeded)
            })
            .await;
            assert_eq!(st_parked.planning_revision, 1);
            let blocker_id = st_parked.active_blockers[0].blocker_id.clone();

            // Fetch blocker via HTTP API to obtain the server-issued `confirmation_key`.
            let (st_get, body_get) = api_json_request(
                &router,
                &remote_token,
                Method::GET,
                &format!("/api/v1/features/{feature_id}"),
                None,
            )
            .await;
            assert_eq!(st_get, StatusCode::OK, "{body_get}");
            let blocker_json = body_get["blockers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|b| b["blocker_id"] == blocker_id)
                .expect("ReplanCapExceeded blocker must be visible in GET /api/v1/features/{id}");
            let confirmation_key = blocker_json["verification"]["confirmation_key"]
                .as_str()
                .expect("ReplanCapExceeded blocker must carry OperatorConfirmation key")
                .to_string();

            // 3. Resolve `ReplanCapExceeded` blocker via HTTP API with verified confirmation key!
            let (st_res, body_res) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feature_id}/blockers/{blocker_id}/resolve"),
                Some(json!({ "verification_note": confirmation_key })),
            )
            .await;
            assert_eq!(st_res, StatusCode::OK, "{body_res}");

            // Wait for authoritative worker resolution (`status = 'resolved'`) to restore rev 1
            // checkpoint to `pending` AND workflow to resume `AwaitingPlanApproval` at rev 1!
            let st_resumed = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && s.planning_revision == 1
                    && s.active_blockers.is_empty()
            })
            .await;
            assert_eq!(st_resumed.planning_revision, 1);
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_pending_feature_checkpoint(&feature_id)
                    .ok()
                    .flatten()
                    .is_some_and(|cp| cp.planning_revision == 1 && cp.plan_sha256 == sha_rev1)
            })
            .await;

            // 4. Retry `POST /api/v1/features/{id}/checkpoint/request-changes` at rev 1 ->
            //    MUST succeed cleanly and advance to rev 2!
            let (st_chg2, body_chg2) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feature_id}/checkpoint/request-changes"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha_rev1,
                    "feedback": "Tighten DAG boundaries after cap override"
                })),
            )
            .await;
            assert_eq!(st_chg2, StatusCode::OK, "{body_chg2}");
            assert_eq!(body_chg2["status"], "revision_requested");

            let st_cp2 = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && s.planning_revision == 2
                    && s.checkpoint_package.is_some()
            })
            .await;
            assert_eq!(st_cp2.replan_count, 1);
            let sha_rev2 = st_cp2
                .checkpoint_package
                .as_ref()
                .unwrap()
                .plan_sha256
                .clone();
            assert_ne!(sha_rev2, sha_rev1);
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_pending_feature_checkpoint(&feature_id)
                    .ok()
                    .flatten()
                    .is_some_and(|cp| cp.planning_revision == 2 && cp.plan_sha256 == sha_rev2)
            })
            .await;

            // Approve rev 2 -> FrontierActive!
            let (st_app2, body_app2) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feature_id}/checkpoint/approve"),
                Some(json!({
                    "expected_planning_revision": 2,
                    "expected_plan_sha256": sha_rev2,
                    "approved_child_issue_numbers": [7311, 7312, 7313]
                })),
            )
            .await;
            assert_eq!(st_app2, StatusCode::OK, "{body_app2}");
            poll_feature_status(&client, &wf_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::FrontierActive
            })
            .await;

            // 5. Second feature: after verified `ReplanCapExceeded` override, operator chooses
            //    `POST /api/v1/features/{id}/checkpoint/approve` at rev 1 directly -> ALSO succeeds!
            let (st_c2, created2) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                "/api/v1/features",
                Some(json!({
                    "project_id": "demo-replan-cap",
                    "request": "Verify approve at rev 1 succeeds after ReplanCapExceeded override",
                    "involvement": "checkpoint",
                    "parent_issue_number": 732
                })),
            )
            .await;
            assert_eq!(st_c2, StatusCode::CREATED, "{created2}");
            let feat2_id = created2["feature_id"].as_str().unwrap().to_string();
            let wf2_id = created2["workitem_id"].as_str().unwrap().to_string();

            let st2_cp1 = poll_feature_status(&client, &wf2_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && s.planning_revision == 1
                    && s.checkpoint_package.is_some()
            })
            .await;
            let sha2_rev1 = st2_cp1
                .checkpoint_package
                .as_ref()
                .unwrap()
                .plan_sha256
                .clone();
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_pending_feature_checkpoint(&feat2_id)
                    .ok()
                    .flatten()
                    .is_some_and(|cp| cp.planning_revision == 1 && cp.plan_sha256 == sha2_rev1)
            })
            .await;

            let (st_chg_f2, _) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat2_id}/checkpoint/request-changes"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha2_rev1,
                    "feedback": "Trigger cap"
                })),
            )
            .await;
            assert_eq!(st_chg_f2, StatusCode::OK);

            let st2_parked = poll_feature_status(&client, &wf2_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::ParkedOnHumanBlocker
                    && s.active_blockers
                        .iter()
                        .any(|b| b.kind == HumanOnlyBlockerKind::ReplanCapExceeded)
            })
            .await;
            let blk2_id = st2_parked.active_blockers[0].blocker_id.clone();
            let (_, body_get2) = api_json_request(
                &router,
                &remote_token,
                Method::GET,
                &format!("/api/v1/features/{feat2_id}"),
                None,
            )
            .await;
            let conf2 = body_get2["blockers"]
                .as_array()
                .unwrap()
                .iter()
                .find(|b| b["blocker_id"] == blk2_id)
                .unwrap()["verification"]["confirmation_key"]
                .as_str()
                .unwrap()
                .to_string();
            let (st_res2, body_res2) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat2_id}/blockers/{blk2_id}/resolve"),
                Some(json!({ "verification_note": conf2 })),
            )
            .await;
            assert_eq!(st_res2, StatusCode::OK, "{body_res2}");
            poll_feature_status(&client, &wf2_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && s.planning_revision == 1
                    && s.active_blockers.is_empty()
            })
            .await;
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_pending_feature_checkpoint(&feat2_id)
                    .ok()
                    .flatten()
                    .is_some_and(|cp| cp.planning_revision == 1 && cp.plan_sha256 == sha2_rev1)
            })
            .await;

            // Approve rev 1 directly via HTTP API -> MUST succeed cleanly!
            let (st_app_f2, body_app_f2) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feat2_id}/checkpoint/approve"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha2_rev1,
                    "approved_child_issue_numbers": [7321, 7322, 7323]
                })),
            )
            .await;
            assert_eq!(st_app_f2, StatusCode::OK, "{body_app_f2}");
            assert_eq!(body_app_f2["plan_authorization_state"], "operator_approved");
            poll_feature_status(&client, &wf2_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::FrontierActive
            })
            .await;

            orch_shutdown();
            runner_shutdown();
            let _ = w_orch.await;
            let _ = w_runner.await;
            Ok::<(), String>(())
        })
        .await;

    let _ = env.shutdown().await;
    test_result.unwrap();
}

// ---------------------------------------------------------------------------
// Test 7 (P1 #1 + P1 #2): Startup Recovery to Intent-Locked `uncertain_approve`
//                         & Codex 4-Step Claim-Bound Single-Shot Replan Cap Blocker Sequence
// ---------------------------------------------------------------------------

struct RecordingCheckpointBlockerOrchestrator {
    approve_calls: Arc<Mutex<Vec<(String, ApproveFeaturePlanSignal)>>>,
    change_calls: Arc<Mutex<Vec<(String, RequestFeaturePlanChangesSignal)>>>,
    blocker_resolve_calls: Arc<Mutex<Vec<(String, ResolveHumanBlockerSignal)>>>,
}

impl UiOrchestratorClient for RecordingCheckpointBlockerOrchestrator {
    fn start_inception_workflow<'a>(
        &'a self,
        _input: WorkItemWorkflowInput,
    ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
        Box::pin(async { Ok("wf".into()) })
    }

    fn pick_inception_slug<'a>(
        &'a self,
        _workflow_id: String,
        _choice: String,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn signal_approve_feature_plan<'a>(
        &'a self,
        workflow_id: String,
        signal: ApproveFeaturePlanSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.approve_calls
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Ok(())
        })
    }

    fn signal_request_feature_plan_changes<'a>(
        &'a self,
        workflow_id: String,
        signal: RequestFeaturePlanChangesSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.change_calls
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Ok(())
        })
    }

    fn signal_resolve_human_blocker<'a>(
        &'a self,
        workflow_id: String,
        signal: ResolveHumanBlockerSignal,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            self.blocker_resolve_calls
                .lock()
                .unwrap()
                .push((workflow_id, signal));
            Ok(())
        })
    }
}

#[tokio::test]
async fn p3h_startup_recovery_and_claim_bound_replan_cap_blocker_sequence() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let cidrs = vec!["127.0.0.0/8".to_string(), "192.168.1.0/24".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let db_path = state_dir.join("runs-ledger.db");
    let ledger = Arc::new(Mutex::new(RunsLedger::open(&db_path).unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"version = 1
[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
        )
        .unwrap(),
    ));
    let secrets = Arc::new(InMemorySecretStore::new());
    let token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Startup & Claim-Bound Test Device",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                None,
                1_797_700_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };

    // Part A (Fix 1): Process-safe startup recovery!
    //   1. Live sibling PID (`std::process::id()`) with fresh `< 60s` `dispatching_approve`:
    //      `UiConsoleState::with_state_dir` MUST leave it untouched in `dispatching_approve`
    //      (competing request gets `409 checkpoint_decision_in_flight`, finalization succeeds!).
    //   2. Demonstrably dead PID (spawn + wait `/usr/bin/true`) with fresh 10s `dispatching_approve`
    //      and `dispatching_revision`: `UiConsoleState::with_state_dir` MUST immediately transition
    //      BOTH to `uncertain_approve` / `uncertain_revision`!
    let sha_live = "1212121212121212121212121212121212121212121212121212121212121212";
    let sha_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let sha_a_rev = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    let now_wall_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    let fast_crash_ts = now_wall_ms.saturating_sub(10_000);
    let dead_pid = {
        let mut child = std::process::Command::new("/usr/bin/true")
            .spawn()
            .expect("spawn /usr/bin/true for guaranteed dead PID");
        let pid = i64::from(child.id());
        assert!(child.wait().expect("wait /usr/bin/true").success());
        assert!(tsf_adapters::ledger_sessions::is_pid_demonstrably_dead(Some(
            pid
        )));
        pid
    };
    let (feat_live_id, live_claim_id, feat_a_id, feat_a_rev_id) = {
        let guard = ledger.lock().unwrap();
        let feat_live = guard
            .create_feature_request(&tsf_adapters::ledger_sessions::CreateFeatureRequestParams {
                project_id: "temporal-sdk-zig".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                parent_issue_number: 740,
                workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue-740".into(),
                involvement: ConsoleFeatureInvolvement::Checkpoint,
                request_body: "Live sibling PID fresh dispatching_approve protection".into(),
                policy_revision: "pol_live_1".into(),
                limits: ConsoleFeaturePlanningLimits::default(),
                created_by_principal: "device:dev_live".into(),
                now_ms: fast_crash_ts - 20,
            })
            .unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feat_live.feature_id.clone(),
                    planning_revision: 1,
                    plan_sha256: sha_live.into(),
                    spec_summary_md: "## Spec Live Sibling".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                fast_crash_ts - 10,
            )
            .unwrap();
        let live_claim = guard
            .claim_feature_checkpoint_approval(
                &feat_live.feature_id,
                1,
                sha_live,
                &[101, 102],
                "clm_live_sibling_app",
                fast_crash_ts,
            )
            .unwrap();

        let feat_a = guard
            .create_feature_request(&tsf_adapters::ledger_sessions::CreateFeatureRequestParams {
                project_id: "temporal-sdk-zig".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                parent_issue_number: 741,
                workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue-741".into(),
                involvement: ConsoleFeatureInvolvement::Checkpoint,
                request_body: "Dead-PID fast-restart dispatching_approve crash recovery".into(),
                policy_revision: "pol_crash_1".into(),
                limits: ConsoleFeaturePlanningLimits::default(),
                created_by_principal: "device:dev_crash".into(),
                now_ms: fast_crash_ts - 20,
            })
            .unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feat_a.feature_id.clone(),
                    planning_revision: 1,
                    plan_sha256: sha_a.into(),
                    spec_summary_md: "## Spec Crash A".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                fast_crash_ts - 10,
            )
            .unwrap();
        guard
            .claim_feature_checkpoint_approval(
                &feat_a.feature_id,
                1,
                sha_a,
                &[101, 102],
                "clm_crashed_app",
                fast_crash_ts,
            )
            .unwrap();

        let feat_a_rev = guard
            .create_feature_request(&tsf_adapters::ledger_sessions::CreateFeatureRequestParams {
                project_id: "temporal-sdk-zig".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                parent_issue_number: 743,
                workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue-743".into(),
                involvement: ConsoleFeatureInvolvement::Checkpoint,
                request_body: "Dead-PID fast-restart dispatching_revision crash recovery".into(),
                policy_revision: "pol_crash_2".into(),
                limits: ConsoleFeaturePlanningLimits::default(),
                created_by_principal: "device:dev_crash".into(),
                now_ms: fast_crash_ts - 20,
            })
            .unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feat_a_rev.feature_id.clone(),
                    planning_revision: 1,
                    plan_sha256: sha_a_rev.into(),
                    spec_summary_md: "## Spec Crash A Rev".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                fast_crash_ts - 10,
            )
            .unwrap();
        guard
            .claim_feature_checkpoint_revision(
                &feat_a_rev.feature_id,
                1,
                sha_a_rev,
                "Fast-restart revision feedback",
                "clm_crashed_rev",
                fast_crash_ts,
            )
            .unwrap();
        (
            feat_live.feature_id,
            live_claim.claim_id,
            feat_a.feature_id,
            feat_a_rev.feature_id,
        )
    };
    // Mark `feat_a` and `feat_a_rev` as owned by the dead PID while leaving `feat_live` owned by
    // the LIVE current process PID!
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute(
            "UPDATE feature_checkpoints SET claimed_by_pid = ?1 WHERE feature_id IN (?2, ?3)",
            rusqlite::params![dead_pid, feat_a_id, feat_a_rev_id],
        )
        .unwrap();
    }

    let approve_calls = Arc::new(Mutex::new(Vec::new()));
    let change_calls = Arc::new(Mutex::new(Vec::new()));
    let blocker_resolve_calls = Arc::new(Mutex::new(Vec::new()));
    let orch = Arc::new(RecordingCheckpointBlockerOrchestrator {
        approve_calls: Arc::clone(&approve_calls),
        change_calls: Arc::clone(&change_calls),
        blocker_resolve_calls: Arc::clone(&blocker_resolve_calls),
    });

    // Startup recovery runs inside `UiConsoleState::with_state_dir`!
    let console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_state_dir(state_dir)
        .with_orchestrator(orch),
    );
    let router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: allowlist,
        }),
        Some(console),
    );

    // Assert live-PID claim remained untouched in `dispatching_approve` while BOTH dead-PID
    // 10-second-old `dispatching_*` claims transitioned immediately to `uncertain_*`!
    {
        let guard = ledger.lock().unwrap();
        let st_live = guard
            .get_feature_checkpoint_state(&feat_live_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            st_live.status, "dispatching_approve",
            "startup recovery MUST leave fresh (< 60s) live-PID sibling claim untouched"
        );
        assert_eq!(st_live.claim_id.as_deref(), Some(live_claim_id.as_str()));

        let st = guard
            .get_feature_checkpoint_state(&feat_a_id)
            .unwrap()
            .unwrap();
        assert_eq!(st.status, "uncertain_approve");
        assert_eq!(st.claim_id.as_deref(), Some("clm_crashed_app"));
        assert!(guard.get_pending_feature_checkpoint(&feat_a_id).unwrap().is_none());

        let st_rev = guard
            .get_feature_checkpoint_state(&feat_a_rev_id)
            .unwrap()
            .unwrap();
        assert_eq!(st_rev.status, "uncertain_revision");
        assert_eq!(st_rev.claim_id.as_deref(), Some("clm_crashed_rev"));
        assert!(guard.get_pending_feature_checkpoint(&feat_a_rev_id).unwrap().is_none());
    }

    // Competing request against the untouched live-PID claim gets `409 checkpoint_decision_in_flight`
    // and live sibling finalization succeeds cleanly!
    let (st_live_comp, body_live_comp) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_live_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_live,
            "feedback": "Competing revision against live sibling"
        })),
    )
    .await;
    assert_eq!(st_live_comp, StatusCode::CONFLICT, "{body_live_comp}");
    assert_eq!(body_live_comp["code"], "checkpoint_decision_in_flight");
    {
        let guard = ledger.lock().unwrap();
        let (finalized_live, _) = guard
            .finalize_feature_checkpoint_approval(
                &feat_live_id,
                1,
                sha_live,
                &[101, 102],
                &live_claim_id,
                now_wall_ms,
            )
            .expect("untouched live sibling claim must finalize cleanly");
        assert_eq!(
            finalized_live.plan_authorization_state,
            ConsolePlanAuthorizationState::OperatorApproved
        );
    }

    // Competing `request-changes` after crash recovery MUST return 409 and NEVER signal Temporal!
    let (st_blocked_rev, body_blocked_rev) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_a_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_a,
            "feedback": "Opposite decision after crash recovery"
        })),
    )
    .await;
    assert_eq!(st_blocked_rev, StatusCode::CONFLICT, "{body_blocked_rev}");
    assert_eq!(body_blocked_rev["code"], "checkpoint_decision_uncertain");
    assert_eq!(change_calls.lock().unwrap().len(), 0);

    // Exact same-intent `approve` retry after fast-restart recovery MUST succeed 200 OK -> `approved`!
    let (st_retry_app, body_retry_app) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_a_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_a,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(st_retry_app, StatusCode::OK, "{body_retry_app}");
    assert_eq!(body_retry_app["plan_authorization_state"], "operator_approved");
    assert_eq!(approve_calls.lock().unwrap().len(), 1);

    // Competing `approve` against fast-recovered `uncertain_revision` MUST return 409!
    let (st_blocked_app, body_blocked_app) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_a_rev_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_a_rev,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(st_blocked_app, StatusCode::CONFLICT, "{body_blocked_app}");
    assert_eq!(body_blocked_app["code"], "checkpoint_decision_uncertain");
    assert_eq!(approve_calls.lock().unwrap().len(), 1);

    // Exact same-intent `request-changes` retry after fast-restart recovery MUST succeed 200 OK!
    let (st_retry_rev, body_retry_rev) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_a_rev_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_a_rev,
            "feedback": "Fast-restart revision feedback"
        })),
    )
    .await;
    assert_eq!(st_retry_rev, StatusCode::OK, "{body_retry_rev}");
    assert_eq!(change_calls.lock().unwrap().len(), 1);

    // Part B (P1 #2): Reproduce Codex's exact 4-step sequence over real HTTP + worker calls!
    let (st_fb, feat_b) = api_json_request(
        &router,
        &token,
        Method::POST,
        "/api/v1/features",
        Some(json!({
            "project_id": "temporal-sdk-zig",
            "request": "Codex 4-step claim-bound replan cap blocker sequence",
            "involvement": "checkpoint",
            "parent_issue_number": 742
        })),
    )
    .await;
    assert_eq!(st_fb, StatusCode::CREATED, "{feat_b}");
    let feat_b_id = feat_b["feature_id"].as_str().unwrap().to_string();
    let wf_b_id = feat_b["workitem_id"].as_str().unwrap().to_string();
    let sha_b = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    {
        let guard = ledger.lock().unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feat_b_id.clone(),
                    planning_revision: 1,
                    plan_sha256: sha_b.into(),
                    spec_summary_md: "## Spec B rev 1".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                1_797_700_000_100,
            )
            .unwrap();
    }

    // Step 1: Operator submits first `request-changes` (`claim-1`), and worker records
    //         `ReplanCapExceeded` blocker `blk-1` for rev 1 capturing `claim-1`!
    let (st_chg1, body_chg1) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_b_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_b,
            "feedback": "First change request triggering replan cap"
        })),
    )
    .await;
    assert_eq!(st_chg1, StatusCode::OK, "{body_chg1}");
    let claim_1 = ledger
        .lock()
        .unwrap()
        .get_feature_checkpoint_state(&feat_b_id)
        .unwrap()
        .unwrap()
        .claim_id
        .expect("revision_requested checkpoint must preserve claim_1");
    let blk1 = {
        let guard = ledger.lock().unwrap();
        guard
            .create_human_only_blocker(&tsf_adapters::ledger_sessions::CreateHumanOnlyBlockerParams {
                feature_id: feat_b_id.clone(),
                workitem_id: wf_b_id.clone(),
                kind: ConsoleHumanOnlyBlockerKind::ReplanCapExceeded,
                summary: "max_replans reached".into(),
                required_action: "Confirm cap override".into(),
                verification: serde_json::to_value(VerificationRequirement::OperatorConfirmation {
                    confirmation_key: "cap_override:rev1:blk1".into(),
                })
                .unwrap(),
                planning_revision: 1,
                now_ms: 1_797_700_000_200,
            })
            .unwrap()
    };

    // Step 2a (Fix 2): HTTP `handle_resolve_feature_blocker` in live Temporal mode marks `blk-1`
    //         as `verifying` and signals Temporal, WITHOUT restoring the checkpoint prematurely!
    //         While `blk-1` is `verifying`, `checkpoint_restored` MUST stay `0`, checkpoint MUST
    //         stay `revision_requested`, and competing `approve` MUST be rejected with `409 Conflict`!
    let (st_res1, body_res1) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_b_id}/blockers/{}/resolve", blk1.blocker_id),
        Some(json!({ "verification_note": "cap_override:rev1:blk1" })),
    )
    .await;
    assert_eq!(st_res1, StatusCode::OK, "{body_res1}");
    assert_eq!(body_res1["status"], "verifying");
    assert_eq!(blocker_resolve_calls.lock().unwrap().len(), 1);
    {
        let guard = ledger.lock().unwrap();
        let cp_verifying = guard
            .get_feature_checkpoint_state(&feat_b_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            cp_verifying.status, "revision_requested",
            "checkpoint MUST stay revision_requested while ReplanCapExceeded blocker is only verifying"
        );
        assert!(
            guard
                .get_pending_feature_checkpoint(&feat_b_id)
                .unwrap()
                .is_none()
        );
        assert!(
            !guard
                .restore_feature_checkpoint_pending_for_blocker(
                    &feat_b_id,
                    1,
                    &blk1.blocker_id,
                    1_797_700_000_250,
                )
                .unwrap(),
            "restore helper MUST fail closed while blocker is still verifying"
        );
    }
    let approve_count_verifying = approve_calls.lock().unwrap().len();
    let (st_app_while_verifying, body_app_while_verifying) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_b_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_b,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(
        st_app_while_verifying,
        StatusCode::CONFLICT,
        "competing approve while blocker is only verifying MUST be rejected 409: {body_app_while_verifying}"
    );
    assert_eq!(approve_calls.lock().unwrap().len(), approve_count_verifying);

    // Step 2b: Authoritative worker `resolve_human_only_blocker(blk-1)` transitions
    //         `status -> 'resolved'` -> restores rev 1 to `pending` and marks `checkpoint_restored = 1`!
    {
        let guard = ledger.lock().unwrap();
        guard
            .resolve_human_only_blocker(
                &feat_b_id,
                &blk1.blocker_id,
                "device:dev_test",
                "cap_override:rev1:blk1",
                1_797_700_000_280,
            )
            .unwrap();
        assert!(
            guard
                .get_pending_feature_checkpoint(&feat_b_id)
                .unwrap()
                .is_some(),
            "authoritative worker resolution of blk-1 must restore rev 1 checkpoint to pending"
        );
    }

    // Step 3: Operator submits a NEW `request-changes` -> creates `claim-2` (`revision_requested`)!
    let (st_chg2, body_chg2) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_b_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_b,
            "feedback": "Second change request creating claim-2"
        })),
    )
    .await;
    assert_eq!(st_chg2, StatusCode::OK, "{body_chg2}");
    let claim_2 = ledger
        .lock()
        .unwrap()
        .get_feature_checkpoint_state(&feat_b_id)
        .unwrap()
        .unwrap()
        .claim_id
        .expect("second revision_requested checkpoint must preserve claim_2");
    assert_ne!(claim_1, claim_2);

    // Step 4: Late/replayed `restore_feature_checkpoint_pending_for_blocker(blk-1)` AND
    //         `record_feature_planning_stage("awaiting_plan_approval")` run ->
    //         rev 1 MUST STAY `revision_requested` (`claim-2`) and competing HTTP `approve`
    //         MUST be REJECTED with 409 Conflict (NEVER signaling Temporal)!
    {
        let guard = ledger.lock().unwrap();
        assert!(
            !guard
                .restore_feature_checkpoint_pending_for_blocker(
                    &feat_b_id,
                    1,
                    &blk1.blocker_id,
                    1_797_700_000_300,
                )
                .unwrap()
        );
        guard
            .record_feature_planning_stage(&feat_b_id, 1, "awaiting_plan_approval", 1_797_700_000_310)
            .unwrap();
        let cp_after = guard
            .get_feature_checkpoint_state(&feat_b_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            cp_after.status, "revision_requested",
            "late blocker restore + stage sync MUST NOT reopen claim-2 to pending"
        );
        assert_eq!(cp_after.claim_id.as_deref(), Some(claim_2.as_str()));
    }

    let approve_count_before = approve_calls.lock().unwrap().len();
    let (st_competing_app, body_competing_app) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feat_b_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_b,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(
        st_competing_app,
        StatusCode::CONFLICT,
        "competing approve against claim-2 revision_requested MUST be rejected with 409: {body_competing_app}"
    );
    assert_eq!(
        approve_calls.lock().unwrap().len(),
        approve_count_before,
        "rejected competing approve MUST NEVER signal Temporal"
    );
}

#[tokio::test]
async fn p3h_same_intent_retry_cannot_cross_verified_replan_cap_override() {
    // Live regression test covering Codex's exact Spec P1 #4 5-step sequence:
    // 1. Dispatch A reaches Temporal (recording `ReplanCapExceeded` blocker `blk-A` bound to `D1`)
    //    and returns ambiguous 503 (`uncertain_revision`, `D1`).
    // 2. Attempting retry B while `blk-A` is OPEN is rejected fail-closed (`409 replan_cap_exceeded`)
    //    without redundant Temporal dispatch, finalizing `uncertain_revision -> revision_requested`.
    // 3. Resolving `blk-A` while another revision is actively `dispatching_revision` is rejected
    //    fail-closed (`409 checkpoint_decision_in_flight`) without signaling Temporal!
    // 4. Once `blk-A` is resolved while `uncertain_revision` (or `revision_requested`), retry B
    //    gets a FRESH `decision_id = D2 != D1` (with `blk-A.checkpoint_restored == 1`), reaches
    //    Temporal cleanly, finalizes `revision_requested` (`D2`), and a competing `approve` is
    //    strictly rejected with `409`!
    struct FailFirstAndRecordBlockerOrchestrator {
        ledger: Arc<Mutex<RunsLedger>>,
        feature_id: String,
        workitem_id: String,
        fail_first_change: AtomicBool,
        change_calls: Arc<Mutex<Vec<(String, RequestFeaturePlanChangesSignal)>>>,
        approve_calls: Arc<Mutex<Vec<(String, ApproveFeaturePlanSignal)>>>,
        blocker_resolve_calls: Arc<Mutex<Vec<(String, ResolveHumanBlockerSignal)>>>,
        created_blocker_id: Arc<Mutex<Option<String>>>,
    }

    impl UiOrchestratorClient for FailFirstAndRecordBlockerOrchestrator {
        fn start_inception_workflow<'a>(
            &'a self,
            _input: WorkItemWorkflowInput,
        ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
            Box::pin(async { Ok("wf".into()) })
        }

        fn pick_inception_slug<'a>(
            &'a self,
            _workflow_id: String,
            _choice: String,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn signal_approve_feature_plan<'a>(
            &'a self,
            workitem_id: String,
            signal: ApproveFeaturePlanSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let calls = Arc::clone(&self.approve_calls);
            Box::pin(async move {
                calls.lock().unwrap().push((workitem_id, signal));
                Ok(())
            })
        }

        fn signal_request_feature_plan_changes<'a>(
            &'a self,
            workitem_id: String,
            signal: RequestFeaturePlanChangesSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let calls = Arc::clone(&self.change_calls);
            let ledger = Arc::clone(&self.ledger);
            let feature_id = self.feature_id.clone();
            let wf_id = self.workitem_id.clone();
            let created_blk = Arc::clone(&self.created_blocker_id);
            let should_fail = self.fail_first_change.swap(false, Ordering::SeqCst);
            Box::pin(async move {
                calls.lock().unwrap().push((workitem_id, signal));
                if should_fail {
                    // Dispatch A ACTUALLY reached Temporal and parked on `ReplanCapExceeded`
                    // bound to `D1` before the HTTP/gRPC reply was lost (503)!
                    let blk = ledger
                        .lock()
                        .unwrap()
                        .create_human_only_blocker(
                            &tsf_adapters::ledger_sessions::CreateHumanOnlyBlockerParams {
                                feature_id,
                                workitem_id: wf_id,
                                kind: ConsoleHumanOnlyBlockerKind::ReplanCapExceeded,
                                summary: "max_replans reached on Dispatch A".into(),
                                required_action: "Confirm cap override".into(),
                                verification: serde_json::to_value(
                                    VerificationRequirement::OperatorConfirmation {
                                        confirmation_key: "cap_override:p1_4".into(),
                                    },
                                )
                                .unwrap(),
                                planning_revision: 1,
                                now_ms: 1_797_750_000_200,
                            },
                        )
                        .unwrap();
                    *created_blk.lock().unwrap() = Some(blk.blocker_id);
                    return Err("simulated 503 after Temporal recorded ReplanCapExceeded".into());
                }
                Ok(())
            })
        }

        fn signal_resolve_human_blocker<'a>(
            &'a self,
            workitem_id: String,
            signal: ResolveHumanBlockerSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let calls = Arc::clone(&self.blocker_resolve_calls);
            Box::pin(async move {
                calls.lock().unwrap().push((workitem_id, signal));
                Ok(())
            })
        }
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let cidrs = vec!["127.0.0.0/8".to_string(), "192.168.1.0/24".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let db_path = state_dir.join("runs-ledger.db");
    let ledger = Arc::new(Mutex::new(RunsLedger::open(&db_path).unwrap()));
    let projects = Arc::new(StaticProjectsProvider::new(
        ProjectsConfig::from_toml_str(
            r#"version = 1
[[projects]]
project_id = "temporal-sdk-zig"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 2
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"
[[projects.repos]]
owner = "mikeacjones"
name = "temporal-sdk-zig"
role = "primary"
"#,
        )
        .unwrap(),
    ));
    let secrets = Arc::new(InMemorySecretStore::new());
    let token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Retry Cap Guard Device",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                None,
                1_797_750_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };

    let sha_rev1 = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";
    let (feature_id, workitem_id) = {
        let guard = ledger.lock().unwrap();
        let feat = guard
            .create_feature_request(&tsf_adapters::ledger_sessions::CreateFeatureRequestParams {
                project_id: "temporal-sdk-zig".into(),
                repo: "mikeacjones/temporal-sdk-zig".into(),
                parent_issue_number: 755,
                workitem_id: "workitem/mikeacjones/temporal-sdk-zig/issue-755".into(),
                involvement: ConsoleFeatureInvolvement::Checkpoint,
                request_body: "Spec P1 #4 retry vs replan cap override sequence".into(),
                policy_revision: "pol_p1_4".into(),
                limits: ConsoleFeaturePlanningLimits::default(),
                created_by_principal: "device:dev_p1_4".into(),
                now_ms: 1_797_750_000_050,
            })
            .unwrap();
        guard
            .record_pending_feature_checkpoint(
                &CheckpointPackageDto {
                    feature_id: feat.feature_id.clone(),
                    planning_revision: 1,
                    plan_sha256: sha_rev1.into(),
                    spec_summary_md: "## Spec P1 #4 rev 1".into(),
                    accepted_decisions: vec![],
                    child_issue_numbers: vec![101, 102],
                    prerequisites: vec![],
                    assumptions_and_risks: vec![],
                    limits: ConsoleFeaturePlanningLimits::default(),
                },
                1_797_750_000_100,
            )
            .unwrap();
        (feat.feature_id, feat.workitem_id)
    };

    let change_calls = Arc::new(Mutex::new(Vec::new()));
    let approve_calls = Arc::new(Mutex::new(Vec::new()));
    let blocker_resolve_calls = Arc::new(Mutex::new(Vec::new()));
    let created_blocker_id = Arc::new(Mutex::new(None));
    let orch = Arc::new(FailFirstAndRecordBlockerOrchestrator {
        ledger: Arc::clone(&ledger),
        feature_id: feature_id.clone(),
        workitem_id: workitem_id.clone(),
        fail_first_change: AtomicBool::new(true),
        change_calls: Arc::clone(&change_calls),
        approve_calls: Arc::clone(&approve_calls),
        blocker_resolve_calls: Arc::clone(&blocker_resolve_calls),
        created_blocker_id: Arc::clone(&created_blocker_id),
    });

    let console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects,
            secret_store: secrets,
            ui_allowed_cidrs: allowlist.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_state_dir(state_dir)
        .with_orchestrator(orch),
    );
    let router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: allowlist,
        }),
        Some(console),
    );

    // Step 1: Dispatch A reaches Temporal (recording `blk-A` bound to `D1`) and returns ambiguous
    //         503 -> checkpoint transitions to `uncertain_revision` with `decision_id = D1`!
    let (st_a, body_a) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_rev1,
            "feedback": "Split slice into smaller DAG nodes"
        })),
    )
    .await;
    assert_eq!(st_a, StatusCode::SERVICE_UNAVAILABLE, "{body_a}");
    assert_eq!(change_calls.lock().unwrap().len(), 1);
    let blk_a_id = created_blocker_id
        .lock()
        .unwrap()
        .clone()
        .expect("Dispatch A must have created ReplanCapExceeded blocker blk-A");
    let d1 = {
        let guard = ledger.lock().unwrap();
        let st = guard
            .get_feature_checkpoint_state(&feature_id)
            .unwrap()
            .unwrap();
        assert_eq!(st.status, "uncertain_revision");
        st.decision_id.expect("D1 must be persisted")
    };

    // Step 2: Attempting retry B while `blk-A` is OPEN MUST be rejected fail-closed with
    //         `409 replan_cap_exceeded` WITHOUT redundant Temporal dispatch, and atomically
    //         finalize `uncertain_revision -> revision_requested` (preserving `D1`)!
    let (st_b_blocked, body_b_blocked) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_rev1,
            "feedback": "Split slice into smaller DAG nodes"
        })),
    )
    .await;
    assert_eq!(st_b_blocked, StatusCode::CONFLICT, "{body_b_blocked}");
    assert_eq!(body_b_blocked["code"], "replan_cap_exceeded");
    assert_eq!(
        change_calls.lock().unwrap().len(),
        1,
        "rejected retry B while blk-A is open MUST NOT send a duplicate signal to Temporal"
    );
    {
        let guard = ledger.lock().unwrap();
        let st = guard
            .get_feature_checkpoint_state(&feature_id)
            .unwrap()
            .unwrap();
        assert_eq!(st.status, "revision_requested");
        assert_eq!(st.decision_id.as_deref(), Some(d1.as_str()));
    }

    // Step 3: Resolving `blk-A` while a live revision is actively `dispatching_revision` MUST be
    //         rejected fail-closed with `409 checkpoint_decision_in_flight` BEFORE signaling Temporal!
    let now_live_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64;
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute(
            "UPDATE feature_checkpoints
             SET status = 'dispatching_revision',
                 claimed_at_ms = ?2,
                 claimed_by_pid = ?3
             WHERE feature_id = ?1",
            rusqlite::params![feature_id, now_live_ms, i64::from(std::process::id())],
        )
        .unwrap();
    }
    let (st_res_inflight, body_res_inflight) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/blockers/{blk_a_id}/resolve"),
        Some(json!({ "verification_note": "cap_override:p1_4" })),
    )
    .await;
    assert_eq!(
        st_res_inflight,
        StatusCode::CONFLICT,
        "resolving ReplanCapExceeded while dispatching_revision is live MUST fail closed: {body_res_inflight}"
    );
    assert_eq!(body_res_inflight["code"], "checkpoint_decision_in_flight");
    assert_eq!(
        blocker_resolve_calls.lock().unwrap().len(),
        0,
        "rejected blocker resolution MUST NEVER signal Temporal"
    );

    // Step 4: Return checkpoint to `uncertain_revision` (`D1`), signal `blk-A` resolve via HTTP:
    //         - While `blk-A` is only `verifying`, `checkpoint_restored` MUST stay `0`, checkpoint
    //           MUST stay `uncertain_revision`, and competing `approve` MUST be rejected `409`!
    //         - Only AFTER authoritative worker `resolve_human_only_blocker` transitions `blk-A`
    //           to `resolved` does `checkpoint_restored` flip to `1` and checkpoint restore to
    //           `pending`!
    //         - Then retry B gets a FRESH `decision_id = D2 != D1`, reaches Temporal cleanly,
    //           finalizes `revision_requested` (`D2`), and competing `approve` is strictly rejected 409!
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        raw.execute(
            "UPDATE feature_checkpoints SET status = 'uncertain_revision' WHERE feature_id = ?1",
            rusqlite::params![feature_id],
        )
        .unwrap();
    }
    let (st_res_ok, body_res_ok) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/blockers/{blk_a_id}/resolve"),
        Some(json!({ "verification_note": "cap_override:p1_4" })),
    )
    .await;
    assert_eq!(st_res_ok, StatusCode::OK, "{body_res_ok}");
    assert_eq!(body_res_ok["status"], "verifying");
    assert_eq!(blocker_resolve_calls.lock().unwrap().len(), 1);
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        let restored: i64 = raw
            .query_row(
                "SELECT checkpoint_restored FROM human_only_blockers WHERE blocker_id = ?1",
                rusqlite::params![blk_a_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            restored, 0,
            "blk-A MUST keep checkpoint_restored = 0 while still verifying"
        );
        let guard = ledger.lock().unwrap();
        let st = guard
            .get_feature_checkpoint_state(&feature_id)
            .unwrap()
            .unwrap();
        assert_eq!(st.status, "uncertain_revision");
    }
    let (st_app_verifying, body_app_verifying) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_rev1,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(
        st_app_verifying,
        StatusCode::CONFLICT,
        "competing approve while blk-A is verifying MUST be rejected 409: {body_app_verifying}"
    );
    assert_eq!(approve_calls.lock().unwrap().len(), 0);

    // Authoritative worker resolution marks `status = 'resolved'` -> restores checkpoint to
    // `pending` and sets `checkpoint_restored = 1`!
    {
        let guard = ledger.lock().unwrap();
        guard
            .resolve_human_only_blocker(
                &feature_id,
                &blk_a_id,
                "device:dev_p1_4",
                "cap_override:p1_4",
                1_797_750_000_350,
            )
            .unwrap();
        let st = guard
            .get_feature_checkpoint_state(&feature_id)
            .unwrap()
            .unwrap();
        assert_eq!(st.status, "pending");
    }
    {
        let raw = rusqlite::Connection::open(&db_path).unwrap();
        let restored: i64 = raw
            .query_row(
                "SELECT checkpoint_restored FROM human_only_blockers WHERE blocker_id = ?1",
                rusqlite::params![blk_a_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            restored, 1,
            "blk-A must be marked checkpoint_restored = 1 after authoritative worker resolution"
        );
    }

    let (st_b_ok, body_b_ok) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/request-changes"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_rev1,
            "feedback": "Split slice into smaller DAG nodes"
        })),
    )
    .await;
    assert_eq!(st_b_ok, StatusCode::OK, "{body_b_ok}");
    assert_eq!(change_calls.lock().unwrap().len(), 2);
    let d2 = {
        let guard = ledger.lock().unwrap();
        let st = guard
            .get_feature_checkpoint_state(&feature_id)
            .unwrap()
            .unwrap();
        assert_eq!(st.status, "revision_requested");
        st.decision_id.expect("D2 must be persisted")
    };
    assert_ne!(
        d2, d1,
        "retry B after verified cap override MUST mint a brand-new decision_id (D2 != D1)"
    );

    // Replayed restore for `blk-A` MUST NOT reopen `D2`, and competing `approve` MUST 409!
    {
        let guard = ledger.lock().unwrap();
        assert!(
            !guard
                .restore_feature_checkpoint_pending_for_blocker(
                    &feature_id,
                    1,
                    &blk_a_id,
                    1_797_750_000_400,
                )
                .unwrap()
        );
        let st = guard
            .get_feature_checkpoint_state(&feature_id)
            .unwrap()
            .unwrap();
        assert_eq!(st.status, "revision_requested");
        assert_eq!(st.decision_id.as_deref(), Some(d2.as_str()));
    }
    let (st_comp_app, body_comp_app) = api_json_request(
        &router,
        &token,
        Method::POST,
        &format!("/api/v1/features/{feature_id}/checkpoint/approve"),
        Some(json!({
            "expected_planning_revision": 1,
            "expected_plan_sha256": sha_rev1,
            "approved_child_issue_numbers": [101, 102]
        })),
    )
    .await;
    assert_eq!(st_comp_app, StatusCode::CONFLICT, "{body_comp_app}");
    assert_eq!(
        approve_calls.lock().unwrap().len(),
        0,
        "competing approve against D2 revision_requested MUST NEVER signal Temporal"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p3h_live_workflow_deduplicates_duplicate_decision_id_plan_change_retry_and_honors_approval()
{
    // Live Temporal regression test reproducing Codex's exact 5-step sequence:
    // 1. Dispatch A (`decision_id = D1`) reaches live `WorkItemWorkflow` (hits `max_replans = 0`),
    //    and HTTP returns ambiguous 503 (`uncertain_revision`, `D1`) BEFORE A's blocker is
    //    persisted in SQLite!
    // 2. Retry B arrives BEFORE A's blocker is persisted and dispatches a SECOND signal with the
    //    EXACT SAME `decision_id = D1` to Temporal!
    // 3. A's `ReplanCapExceeded` blocker is persisted in SQLite and authoritatively resolved by
    //    the worker -> `max_replans` advances to 1, checkpoint restores to `pending` -> operator
    //    submits `POST /api/v1/features/{id}/checkpoint/approve`!
    // 4. Live `WorkItemWorkflow` deduplicates queued retry B (`D1` already in
    //    `processed_plan_change_decision_ids`), does NOT consume the increased replan allowance
    //    (`replan_count == 0`), and HONORS THE ACKNOWLEDGED APPROVAL (`FrontierActive` with
    //    `PlanAuthorization::OperatorApproved`)!
    struct AmbiguousFirstChangeWrapper {
        inner: Arc<TemporalUiOrchestratorClient>,
        fail_first_change: AtomicBool,
        sent_change_signals: Arc<Mutex<Vec<RequestFeaturePlanChangesSignal>>>,
    }

    impl UiOrchestratorClient for AmbiguousFirstChangeWrapper {
        fn start_inception_workflow<'a>(
            &'a self,
            input: WorkItemWorkflowInput,
        ) -> Pin<Box<dyn Future<Output = Result<String, String>> + Send + 'a>> {
            self.inner.start_inception_workflow(input)
        }

        fn pick_inception_slug<'a>(
            &'a self,
            workflow_id: String,
            choice: String,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.inner.pick_inception_slug(workflow_id, choice)
        }

        fn start_feature_workitem<'a>(
            &'a self,
            input: WorkItemWorkflowInput,
            signal: tsf_workflows::workitem::StartFeaturePlanningSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.inner.start_feature_workitem(input, signal)
        }

        fn signal_approve_feature_plan<'a>(
            &'a self,
            workflow_id: String,
            signal: ApproveFeaturePlanSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.inner.signal_approve_feature_plan(workflow_id, signal)
        }

        fn signal_request_feature_plan_changes<'a>(
            &'a self,
            workflow_id: String,
            signal: RequestFeaturePlanChangesSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            let inner = Arc::clone(&self.inner);
            let sent = Arc::clone(&self.sent_change_signals);
            let fail_after_send = self.fail_first_change.swap(false, Ordering::SeqCst);
            Box::pin(async move {
                sent.lock().unwrap().push(signal.clone());
                inner
                    .signal_request_feature_plan_changes(workflow_id, signal)
                    .await?;
                if fail_after_send {
                    return Err("simulated 503 after Dispatch A reached live Temporal".into());
                }
                Ok(())
            })
        }

        fn signal_resolve_human_blocker<'a>(
            &'a self,
            workflow_id: String,
            signal: ResolveHumanBlockerSignal,
        ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
            self.inner.signal_resolve_human_blocker(workflow_id, signal)
        }
    }

    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let projects_toml_path = state_dir.join("projects.toml");
    fs::write(
        &projects_toml_path,
        r#"version = 1

[[projects]]
project_id = "demo-dedup-cap"
enabled = true
autonomy_mode = "human_merge"
max_timeout_minutes = 30
max_concurrent_workitems = 4
explore_auto_ready = false
schedules_enabled = false
max_scheduled_runs_per_day = 4
scheduled_ticket_policy = "intake"

[[projects.repos]]
owner = "mikeacjones"
name = "demo-dedup-cap"
role = "primary"

[projects.feature_planning]
default_involvement = "checkpoint"
max_involvement = "checkpoint"
max_decision_rounds = 3
max_planning_turns = 30
max_delivery_tickets = 25
max_replans = 0
"#,
    )
    .unwrap();

    let db_path = state_dir.join("runs-ledger.db");
    let ledger = Arc::new(Mutex::new(RunsLedger::open(&db_path).unwrap()));
    let secret_store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let projects_provider = Arc::new(FileProjectsProvider::new(projects_toml_path));

    let remote_token = {
        let guard = ledger.lock().unwrap();
        guard
            .provision_console_device(
                "Dedup Live Device",
                ConsoleDevicePlatform::Ios,
                CallerAuthority::RemotePairedDevice,
                None,
                1_797_800_000_000,
            )
            .unwrap()
            .raw_token
            .to_string()
    };

    let act_state = Arc::new(Mutex::new(P3hActivityState::default()));
    let env = WorkflowEnvironment::start_local(
        LocalWorkflowEnvironmentOptions::builder()
            .client_options(ClientOptions::new("p3h-dedup-live").build())
            .server_executable(EphemeralExe::ExistingPath(
                "/opt/homebrew/bin/temporal".into(),
            ))
            .build(),
    )
    .await
    .expect("start local Temporal workflow environment");
    let client = env.client().clone();

    let delivery_exec = Arc::new(P3hDeliveryExecutor {
        state: Arc::clone(&act_state),
    });
    let kickoff_trigger = Arc::new(TemporalChildKickoffTrigger {
        client: client.clone(),
        state: Arc::clone(&act_state),
    });
    let gate_armed = Arc::new(AtomicBool::new(true));
    let blocker_sync_entered = Arc::new(Notify::new());
    let release_blocker_sync = Arc::new(Notify::new());

    let orch_activities = OrchestratorActivitiesImpl::default()
        .with_ledger(Arc::clone(&ledger))
        .with_decompose_executor(Arc::new(P3hDecomposeExecutor {
            state: Arc::clone(&act_state),
            ledger: Arc::clone(&ledger),
            secret_store: Arc::clone(&secret_store),
            state_dir: state_dir.clone(),
            kickoff_trigger,
            blocker_sync_gate: Some((
                Arc::clone(&gate_armed),
                Arc::clone(&blocker_sync_entered),
                Arc::clone(&release_blocker_sync),
            )),
        }))
        .with_human_blocker_verifier(Arc::new(P3hBlockerVerifier {
            secret_store: Arc::clone(&secret_store),
        }))
        .with_context_fetcher(delivery_exec.clone())
        .with_implement_publisher(delivery_exec.clone())
        .with_check_publisher(delivery_exec.clone())
        .with_adversarial_publisher(delivery_exec.clone())
        .with_adversarial_stage2_context_fetcher(delivery_exec.clone())
        .with_review_context_fetcher(delivery_exec.clone())
        .with_review_publisher(delivery_exec.clone())
        .with_rework_context_fetcher(delivery_exec.clone())
        .with_autonomous_merge_executor(delivery_exec.clone());

    let runner_activities = RunnerActivitiesImpl::default()
        .with_agent_executor(Arc::new(P3hAgentExecutor {
            state: Arc::clone(&act_state),
        }))
        .with_check_executor(delivery_exec.clone())
        .with_adversarial_executor(delivery_exec);

    let cidrs = vec!["127.0.0.0/8".to_string(), "192.168.1.0/24".to_string()];
    let allowlist = CidrAllowlist::from_strings(&cidrs).unwrap();
    let real_orch = Arc::new(
        TemporalUiOrchestratorClient::new(client.clone())
            .with_timing(WorkflowTimingConfig::default())
            .with_coordinator(COORDINATOR_WORKFLOW_ID),
    );
    let sent_change_signals = Arc::new(Mutex::new(Vec::new()));
    let wrapped_orch = Arc::new(AmbiguousFirstChangeWrapper {
        inner: real_orch,
        fail_first_change: AtomicBool::new(true),
        sent_change_signals: Arc::clone(&sent_change_signals),
    });

    let console = Arc::new(
        UiConsoleState::new(UiConsoleConfig {
            ledger: Arc::clone(&ledger),
            projects: projects_provider,
            secret_store,
            ui_allowed_cidrs: allowlist.clone(),
            quota_reserves: QuotaReserves::default(),
            poll_interval_ms: 50,
            default_long_poll_timeout_ms: 1_000,
        })
        .with_state_dir(state_dir)
        .with_orchestrator(wrapped_orch),
    );
    let router = build_ui_router_with_console(
        Arc::new(UiListenerState {
            ui_allowed_cidrs: allowlist,
        }),
        Some(console),
    );

    let local = LocalSet::new();
    let test_result = local
        .run_until(async {
            let runtime = Runtime::from_current_tokio(Default::default()).expect("temporal runtime");
            let orch_opts = WorkerOptions::new(ORCHESTRATOR_TASK_QUEUE)
                .detect_nondeterministic_futures(true)
                .register_workflow::<CapacityCoordinatorWorkflow>()
                .unwrap()
                .register_workflow::<WorkItemWorkflow>()
                .unwrap()
                .register_workflow::<RunWorkflow>()
                .unwrap()
                .register_activities(orch_activities)
                .build();
            let runner_opts = WorkerOptions::new(RUNNER_LINUX_TASK_QUEUE)
                .register_activities(runner_activities)
                .build();

            let mut orch_worker = Worker::new(&runtime, client.clone(), orch_opts).unwrap();
            let mut runner_worker = Worker::new(&runtime, client.clone(), runner_opts).unwrap();
            let orch_shutdown = orch_worker.shutdown_handle();
            let runner_shutdown = runner_worker.shutdown_handle();
            let w_orch = tokio::task::spawn_local(async move { orch_worker.run().await });
            let w_runner = tokio::task::spawn_local(async move { runner_worker.run().await });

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
                .expect("start CapacityCoordinatorWorkflow");

            // Create checkpoint feature with `max_replans = 0` and wait for rev 1 checkpoint.
            let (st_create, feat) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                "/api/v1/features",
                Some(json!({
                    "project_id": "demo-dedup-cap",
                    "request": "Live dedup test for duplicate decision_id plan-change retry",
                    "involvement": "checkpoint",
                    "parent_issue_number": 701
                })),
            )
            .await;
            assert_eq!(st_create, StatusCode::CREATED, "{feat}");
            let feature_id = feat["feature_id"].as_str().unwrap().to_string();
            let wf_id = feat["workitem_id"].as_str().unwrap().to_string();

            let st_cp = poll_feature_status(&client, &wf_id, Duration::from_secs(20), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval
                    && s.planning_revision == 1
                    && s.checkpoint_package.is_some()
            })
            .await;
            let sha_rev1 = st_cp
                .checkpoint_package
                .as_ref()
                .unwrap()
                .plan_sha256
                .clone();
            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_pending_feature_checkpoint(&feature_id)
                    .ok()
                    .flatten()
                    .is_some_and(|cp| cp.planning_revision == 1 && cp.plan_sha256 == sha_rev1)
            })
            .await;

            // Step 1: Dispatch A (`decision_id = D1`) reaches live Temporal (hits `max_replans = 0`)
            //         and pauses BEFORE persisting A's blocker in SQLite, while HTTP returns
            //         ambiguous 503 (`uncertain_revision`, `D1`).
            let (st_a, body_a) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feature_id}/checkpoint/request-changes"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha_rev1,
                    "feedback": "Tighten verification scope before execution"
                })),
            )
            .await;
            assert_eq!(st_a, StatusCode::SERVICE_UNAVAILABLE, "{body_a}");

            // Wait deterministically until worker enters `RecordHumanOnlyBlocker` (BEFORE SQLite write).
            tokio::time::timeout(Duration::from_secs(15), blocker_sync_entered.notified())
                .await
                .expect("Dispatch A must reach workflow and hit ReplanCapExceeded sync gate");
            assert!(
                ledger
                    .lock()
                    .unwrap()
                    .list_feature_blockers(&feature_id)
                    .unwrap()
                    .is_empty(),
                "SQLite must not yet contain A's blocker when Retry B arrives"
            );
            let d1 = ledger
                .lock()
                .unwrap()
                .get_feature_checkpoint_state(&feature_id)
                .unwrap()
                .unwrap()
                .decision_id
                .expect("D1 must be persisted on uncertain_revision checkpoint");

            // Step 2: Retry B arrives BEFORE A's blocker is persisted in SQLite and dispatches a
            //         SECOND signal with the EXACT SAME `decision_id = D1` to live Temporal!
            let (st_b, body_b) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feature_id}/checkpoint/request-changes"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha_rev1,
                    "feedback": "Tighten verification scope before execution"
                })),
            )
            .await;
            assert_eq!(st_b, StatusCode::OK, "{body_b}");
            {
                let sent = sent_change_signals.lock().unwrap();
                assert_eq!(sent.len(), 2, "both Dispatch A and Retry B must have signaled Temporal");
                assert_eq!(sent[0].decision_id.as_deref(), Some(d1.as_str()));
                assert_eq!(sent[1].decision_id.as_deref(), Some(d1.as_str()));
            }

            // Step 3: Release blocker sync gate -> A's `ReplanCapExceeded` blocker persists in SQLite
            //         and workflow parks in `ParkedOnHumanBlocker`!
            release_blocker_sync.notify_one();

            let st_parked = poll_feature_status(&client, &wf_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::ParkedOnHumanBlocker
                    && s.active_blockers
                        .iter()
                        .any(|b| b.kind == HumanOnlyBlockerKind::ReplanCapExceeded)
            })
            .await;
            let cap_blocker = st_parked
                .active_blockers
                .iter()
                .find(|b| b.kind == HumanOnlyBlockerKind::ReplanCapExceeded)
                .expect("ReplanCapExceeded blocker must be active");
            let confirmation_key = match &cap_blocker.verification {
                VerificationRequirement::OperatorConfirmation { confirmation_key } => {
                    confirmation_key.clone()
                }
                other => panic!("expected OperatorConfirmation on ReplanCapExceeded, got {other:?}"),
            };

            // Resolve A's `ReplanCapExceeded` blocker via HTTP -> worker verifies and resolves it
            // (`status = 'resolved'`), advancing `max_replans` to 1 and restoring checkpoint to `pending`!
            let (st_res, body_res) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!(
                    "/api/v1/features/{feature_id}/blockers/{}/resolve",
                    cap_blocker.blocker_id
                ),
                Some(json!({ "verification_note": confirmation_key })),
            )
            .await;
            assert_eq!(st_res, StatusCode::OK, "{body_res}");

            let st_resumed = poll_feature_status(&client, &wf_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::AwaitingPlanApproval && s.active_blockers.is_empty()
            })
            .await;
            assert_eq!(
                st_resumed.replan_count, 0,
                "queued duplicate retry B (same decision_id D1) MUST be deduplicated and NOT consume replan_count"
            );
            assert_eq!(st_resumed.planning_revision, 1);

            poll_ledger_condition(Duration::from_secs(5), || {
                ledger
                    .lock()
                    .unwrap()
                    .get_pending_feature_checkpoint(&feature_id)
                    .ok()
                    .flatten()
                    .is_some_and(|cp| cp.planning_revision == 1 && cp.plan_sha256 == sha_rev1)
            })
            .await;

            // Step 4: Operator submits `POST /api/v1/features/{id}/checkpoint/approve` -> live
            //         `WorkItemWorkflow` HONORS THE ACKNOWLEDGED APPROVAL and advances cleanly to
            //         `FrontierActive` with `PlanAuthorization::OperatorApproved`!
            let (st_app, body_app) = api_json_request(
                &router,
                &remote_token,
                Method::POST,
                &format!("/api/v1/features/{feature_id}/checkpoint/approve"),
                Some(json!({
                    "expected_planning_revision": 1,
                    "expected_plan_sha256": sha_rev1,
                    "approved_child_issue_numbers": [7011, 7012, 7013]
                })),
            )
            .await;
            assert_eq!(st_app, StatusCode::OK, "{body_app}");
            assert_eq!(body_app["plan_authorization_state"], "operator_approved");

            let st_active = poll_feature_status(&client, &wf_id, Duration::from_secs(15), |s| {
                s.stage == FeaturePlanningStage::FrontierActive
            })
            .await;
            assert_eq!(
                st_active.replan_count, 0,
                "replan_count must remain 0 after deduplicated duplicate decision_id D1"
            );
            assert_eq!(st_active.planning_revision, 1);
            assert!(matches!(
                st_active.plan_authorization,
                PlanAuthorization::OperatorApproved {
                    planning_revision: 1,
                    ..
                }
            ));
            assert_eq!(st_active.dispatched_child_issues, vec![7011, 7013]);

            // Close parent-launched child workflows cleanly before worker shutdown.
            for child_num in [7011_u64, 7013_u64] {
                let c_contract = act_state
                    .lock()
                    .unwrap()
                    .propagated_child_contracts
                    .get(&("demo-dedup-cap".into(), child_num))
                    .cloned()
                    .unwrap();
                let _ = observe_parent_started_child_delivery_workflow(
                    &client,
                    &act_state,
                    "demo-dedup-cap",
                    "demo-dedup-cap",
                    child_num,
                    &c_contract,
                    AutonomyMode::HumanMerge,
                    false,
                )
                .await;
            }

            orch_shutdown();
            runner_shutdown();
            let _ = w_orch.await;
            let _ = w_runner.await;
            Ok::<(), String>(())
        })
        .await;

    let _ = env.shutdown().await;
    test_result.unwrap();
}
